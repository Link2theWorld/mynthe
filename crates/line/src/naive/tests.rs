//! 和官方服务端（caddy 加 forwardproxy 的 naive 分支）对着跑。

use std::time::Duration;

use boring::hash::MessageDigest;
use boring::x509::X509;
use hello::{CertError, HelloError};
use model::{Dest, Host};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::time::{sleep, timeout};

use crate::testing::{
    NAME, Server, cert, exercise, free_port, front, line, line_over, open, target, wait_tcp, within,
};
use crate::{Line, LineError};

/// `hide` 决定密码不对时怎么回：真时装成普通网站，假时直说要密码。
async fn caddy(port: u16, certificate: &str, hide: bool) -> Server {
    let (pem, key) = (cert(&format!("{certificate}.pem")), cert(&format!("{certificate}.key")));
    let hide = if hide { "probe_resistance" } else { "" };
    let config = format!(
        "{{\nadmin off\nauto_https off\norder forward_proxy before respond\n}}\n\
         :{port} {{\ntls \"{pem}\" \"{key}\"\nforward_proxy {{\nbasic_auth user pass\n\
         hide_ip\nhide_via\n{hide}\nacl {{\nallow 127.0.0.0/8\n}}\n}}\nrespond 404\n}}\n"
    );
    let server = Server::start("caddy", &config, "caddyfile", &["run", "--config", "{}"]);
    wait_tcp(port).await;
    server
}

fn settings(password: &str) -> String {
    format!("username = \"user\"\npassword = \"{password}\"\nsni = \"{NAME}\"\n")
}

/// 发一句，等它原样回来。
async fn echo(line: &dyn Line, dest: &Dest, word: &str) {
    let mut s = open(line, dest).await;
    s.write_all(format!("E{word}").as_bytes()).await.unwrap();
    s.flush().await.unwrap();
    let mut back = vec![0; word.len()];
    within(s.read_exact(&mut back)).await.unwrap();
    assert_eq!(back, word.as_bytes());
}

/// 走 TCP，和走 QUIC。
const ROADS: [&str; 2] = ["", "quic = true\n"];

#[tokio::test]
async fn everything_works() {
    for road in ROADS {
        let port = free_port();
        let _server = caddy(port, "good", true).await;
        let line = line("naive", port, &(settings("pass") + road));
        exercise(&*line).await;
        line.close();
        assert!(matches!(line.open(&target().await).await, Err(LineError::Closed)));
    }
}

#[tokio::test]
async fn wrong_password_fails() {
    for (hide, road) in [(true, ROADS[0]), (false, ROADS[0]), (true, ROADS[1]), (false, ROADS[1])] {
        let port = free_port();
        let _server = caddy(port, "good", hide).await;
        let line = line("naive", port, &(settings("wrong") + road));
        let mut s = open(&*line, &target().await).await;
        let error = within(s.read_u8()).await.unwrap_err();
        let error = error.into_inner().unwrap().downcast::<LineError>().unwrap();
        let right = matches!((hide, &*error), (true, LineError::Target) | (false, LineError::Auth));
        assert!(right, "{hide} {road:?} {error}");
        assert!(s.write_all(b"again").await.is_err() && s.read_u8().await.is_err());
    }
}

#[tokio::test]
async fn bad_certificates_are_refused() {
    let dest = target().await;
    let cases = [
        ("expired", CertError::Expired),
        ("other", CertError::WrongName),
        ("self", CertError::Untrusted),
    ];
    for (road, (certificate, expected)) in ROADS.iter().flat_map(|r| cases.map(|c| (r, c))) {
        let port = free_port();
        let _server = caddy(port, certificate, true).await;
        let line = line("naive", port, &(settings("pass") + road));
        // 三个一起来，每个都要拿到真正的原因。
        let (a, b, c) = tokio::join!(line.open(&dest), line.open(&dest), line.open(&dest));
        for result in [a, b, c] {
            let error = result.err().unwrap();
            let LineError::Hello(HelloError::Cert(why)) = error else { panic!("{error}") };
            assert_eq!(why, expected);
        }
    }
}

/// 自己签的证书，写对指纹能用，写错不行。
#[tokio::test]
async fn a_pinned_certificate_is_trusted() {
    let port = free_port();
    let _server = caddy(port, "self", true).await;
    let pem = std::fs::read(cert("self.pem")).unwrap();
    let pin = X509::from_pem(&pem).unwrap().digest(MessageDigest::sha256()).unwrap();
    let pin: String = pin.iter().map(|b| format!("{b:02x}")).collect();
    let dest = target().await;
    let cases = [(pin, true), ("ab".repeat(32), false)];
    for (road, (pin, good)) in ROADS.iter().flat_map(|r| cases.clone().map(|c| (r, c))) {
        let extra = format!("pin_sha256 = \"{pin}\"\n{road}");
        let line = line("naive", port, &(settings("pass") + &extra));
        match line.open(&dest).await {
            Ok(_) => assert!(good),
            Err(e) => assert!(!good, "{e}"),
        }
    }
}

/// 这个服务端先答应再去连目标，所以连不上时表现为马上被断开。
#[tokio::test]
async fn unreachable_target_fails() {
    for road in ROADS {
        let port = free_port();
        let _server = caddy(port, "good", true).await;
        let line = line("naive", port, &(settings("pass") + road));
        echo(&*line, &target().await, "ok").await;
        let nobody = Dest::new(Host::parse("127.0.0.1").unwrap(), free_port());
        let mut s = open(&*line, &nobody).await;
        let _ = s.write_all(b"hello").await;
        let mut rest = Vec::new();
        let read = within(s.read_to_end(&mut rest)).await;
        assert!(rest.is_empty() && (read.is_err() || matches!(read, Ok(0))));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn two_hundred_at_once() {
    for road in ROADS {
        let port = free_port();
        let _server = caddy(port, "good", true).await;
        let line = line("naive", port, &(settings("pass") + road));
        let dest = target().await;
        let all: Vec<_> = (0..200)
            .map(|i| {
                let (line, dest) = (line.clone(), dest.clone());
                let word = format!("{i}-").repeat(i + 1);
                tokio::spawn(async move { echo(&*line, &dest, &word).await })
            })
            .collect();
        for one in all {
            one.await.unwrap();
        }
    }
}

#[tokio::test]
async fn dead_server_is_noticed_and_a_new_one_is_used() {
    let port = free_port();
    let mut server = caddy(port, "good", true).await;
    let line = line("naive", port, &settings("pass"));
    let dest = target().await;
    echo(&*line, &dest, "before").await;

    server.kill();
    sleep(Duration::from_millis(50)).await;
    let refused = timeout(Duration::from_secs(3), line.open(&dest)).await.expect("一直在等");
    assert!(matches!(refused, Err(LineError::Dial(_))));

    let mut server = caddy(port, "good", true).await;
    echo(&*line, &dest, "after").await;
    // 换了一个服务端，线路自己不知道，也要一次就成。
    server.kill();
    let _server = caddy(port, "good", true).await;
    echo(&*line, &dest, "again").await;
}

/// 先走另一条线路再到服务器，很多条一起也行。
#[tokio::test]
async fn works_through_another_line() {
    let (_server, front) = front().await;
    let port = free_port();
    let _server = caddy(port, "good", true).await;
    for road in ROADS {
        let line = line_over(&front, "naive", port, &(settings("pass") + road));
        exercise(&*line).await;
        line.close();
    }
}

/// 走 QUIC 时服务器重新启动过，旧连接没人应声了，要自己发现、换一条。
#[tokio::test(flavor = "multi_thread")]
async fn a_restarted_server_is_noticed_over_quic() {
    let port = free_port();
    let mut server = caddy(port, "good", true).await;
    let line = line("naive", port, &(settings("pass") + ROADS[1]));
    let dest = target().await;
    echo(&*line, &dest, "before").await;
    server.kill();
    let _server = caddy(port, "good", true).await;
    let again = async {
        loop {
            let mut s = open(&*line, &dest).await;
            let mut back = [0; 2];
            let sent = s.write_all(b"Eok").await.is_ok() && s.flush().await.is_ok();
            if sent && s.read_exact(&mut back).await.is_ok() {
                break;
            }
        }
    };
    timeout(Duration::from_secs(8), again).await.expect("一直没换过来");
}

/// 走 QUIC 时服务器不再收了：已经发来的照样读得到；是密码不对就说密码不对。
#[tokio::test(flavor = "multi_thread")]
async fn writing_to_a_finished_stream_loses_nothing() {
    let all = vec![7; 300_000];
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dest = Dest::from(listener.local_addr().unwrap());
    let reply = all.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let _ = (s.read_u8().await, s.write_all(&reply).await);
        }
    });
    let port = free_port();
    let _server = caddy(port, "good", false).await;
    for (password, good) in [("pass", true), ("wrong", false)] {
        let line = line("naive", port, &(settings(password) + ROADS[1]));
        let mut s = open(&*line, &dest).await;
        s.write_all(b"?").await.ok();
        let broken = async {
            loop {
                sleep(Duration::from_millis(50)).await;
                if let Err(e) = s.write_all(b"more").await {
                    break e;
                }
            }
        };
        let error = within(broken).await;
        let mut got = Vec::new();
        let read = within(s.read_to_end(&mut got)).await;
        if good {
            assert!(got == all, "{} {read:?}", got.len());
        } else {
            let error = error.into_inner().unwrap().downcast::<LineError>().unwrap();
            assert!(matches!(*error, LineError::Auth), "{error}");
        }
    }
}
