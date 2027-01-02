//! VMess 服务端：自己的客户端和官方 `xray` 的每种加密、每个选项都连得上；
//! 认不出来的、重放的、钟差太多的，一声不吭。

use std::sync::Arc;

use line::parts::vmess::crypto::cmd_key;
use line::parts::vmess::header::{CipherKind, Command as Ask, seal_request};
use model::Dest;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

use super::header::{Keys, MAX_SKEW, read_request};
use super::{build_with, uuid};
use crate::fresh::Clock;
use crate::testing::{
    Proc, TEST_NAME, free_port, start_door_relay, start_https_cover, start_tcp_target,
    start_udp_echo, wait_tcp, x25519_pair,
};
use crate::tests::exercise::{
    ProbeOutcome, exercise_datagrams, exercise_line, exercise_socks, line_to, run_probe,
    secure_tls, socks5_udp_echo, xray_ca,
};
use crate::tests::{build_door, door_parts};
use crate::{Arrival, Door, ServeError};

const ID: &str = "0d6c1a52-3b9e-4a57-8f2c-5b1f1d0c9a77";
const OTHER: &str = "7f1e2d3c-4b5a-4678-9abc-def012345678";

fn door(settings: &str) -> Arc<dyn Door> {
    build_door("vmess", vec![("别人", OTHER), ("甲", ID)], 1024, settings).unwrap()
}

#[test]
fn settings_are_checked() {
    for (users, settings) in [
        (vec![("甲", ID)], "alter_id = 64\n"),
        (vec![("甲", "not-a-uuid")], ""),
        (vec![("甲", ID), ("乙", ID)], ""),
    ] {
        let error = build_door("vmess", users, 8, settings).map(drop).unwrap_err();
        assert!(matches!(error, ServeError::Field(_)), "{error}");
    }
}

/// 收不齐的接着等；改动任何一个字节都认不出来。
#[test]
fn the_opening_is_all_or_nothing() {
    let id = uuid(ID).unwrap();
    let to = Dest::parse("a.example:443").unwrap();
    let key = cmd_key(&id).unwrap();
    let (head, session) =
        seal_request(&key, &to, Ask::Tcp, CipherKind::Aes128Gcm, true, false).unwrap();
    let keys = Keys::new(&id).unwrap();
    for cut in 0..head.len() {
        assert!(read_request(&head[..cut], &keys).unwrap().is_none(), "{cut}");
    }
    let request = read_request(&[&head[..], b"more"].concat(), &keys).unwrap().unwrap();
    assert_eq!((request.len, request.command), (head.len(), super::Command::Tcp(to)));
    assert_eq!(request.session.resp_key, session.resp_key);
    assert!(request.session.padding && request.session.masked);
    for at in 16..head.len() {
        let mut bad = head.clone();
        bad[at] ^= 1;
        assert!(read_request(&bad, &keys).is_err(), "{at}");
    }
}

#[tokio::test]
async fn our_client_works_with_every_cipher_and_option() {
    let bare = start_door_relay(door("")).await;
    let tls = start_door_relay(door(&secure_tls(""))).await;
    let outer = format!("[secure.tls]\nsni = \"{TEST_NAME}\"\n");
    for (port, cipher, options, secure) in [
        (bare, "aes-128-gcm", "", ""),
        (bare, "chacha20-poly1305", "padding = true\n", ""),
        (bare, "aes-128-gcm", "authenticated_length = true\n", ""),
        (tls, "auto", "", &*outer),
        (tls, "none", "", &*outer),
        (tls, "zero", "", &*outer),
    ] {
        let settings = format!("uuid = \"{ID}\"\ncipher = \"{cipher}\"\n{options}{secure}");
        let line = line_to("vmess", port, &settings);
        exercise_line(&*line).await;
        exercise_datagrams(&*line).await;
    }

    let cover = start_https_cover(None).await;
    let (key, public) = x25519_pair();
    let port = start_door_relay(door(&format!(
        "[secure.reality]\ncover = \"127.0.0.1:{cover}\"\nnames = [\"{TEST_NAME}\"]\n\
         key = \"{key}\"\nids = [\"0123abcd\"]\n"
    )))
    .await;
    let line = line_to(
        "vmess",
        port,
        &format!(
            "uuid = \"{ID}\"\n[secure.reality]\nsni = \"{TEST_NAME}\"\n\
             public_key = \"{public}\"\nshort_id = \"0123abcd\"\n"
        ),
    );
    exercise_line(&*line).await;
    exercise_datagrams(&*line).await;
}

#[tokio::test]
async fn official_xray_client_works_with_every_cipher_and_option() {
    let bare = start_door_relay(door("")).await;
    let tls = start_door_relay(door(&secure_tls(""))).await;
    let (target, echo) = (start_tcp_target().await, start_udp_echo().await);
    let outer = format!(
        r#","security":"tls","tlsSettings":{{"serverName":"{TEST_NAME}","certificates":[{}]}}"#,
        xray_ca()
    );
    let (long, quiet) = ("AuthenticatedLength", "AuthenticatedLength|NoTerminationSignal");
    for (port, cipher, experiments, secure) in [
        (bare, "auto", "", ""),
        (bare, "aes-128-gcm", "", ""),
        (bare, "chacha20-poly1305", "", ""),
        (bare, "aes-128-gcm", long, ""),
        (bare, "chacha20-poly1305", quiet, ""),
        (tls, "aes-128-gcm", "", &*outer),
        (tls, "none", "", &*outer),
        (tls, "zero", "", &*outer),
    ] {
        let socks = free_port();
        let _xray = Proc::start_xray(&format!(
            r#"{{"log":{{"loglevel":"warning"}},
            "inbounds":[{{"listen":"127.0.0.1","port":{socks},"protocol":"socks","settings":{{"udp":true}}}}],
            "outbounds":[{{"protocol":"vmess","settings":{{
                "address":"127.0.0.1","port":{port},
                "id":"{ID}","security":"{cipher}","experiments":"{experiments}"}},
              "streamSettings":{{"network":"raw"{secure}}}}}]}}"#
        ));
        wait_tcp(socks).await;
        exercise_socks(socks, &target).await;
        socks5_udp_echo(socks, echo.port).await;
    }
}

/// 外面没套加密时，认不出来的只看得到一个不说话、到点就断的端口。
#[tokio::test(start_paused = true)]
async fn strangers_get_only_silence() {
    let real = Clock::system().unix_secs();
    let clock = Clock::paused(real);
    let parts = door_parts("vmess", vec![("别人", OTHER), ("甲", ID)], 8, "");
    let door = Arc::new(build_with(parts, clock).unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, mut rx) = mpsc::channel(8);
    tokio::spawn(async move {
        while let Ok((conn, from)) = listener.accept().await {
            let (door, tx) = (door.clone(), tx.clone());
            tokio::spawn(async move { door.tcp(conn, from, tx).await });
        }
    });

    let to = Dest::parse("198.51.100.9:443").unwrap();
    let say = |id: &str, cipher| {
        let key = cmd_key(&uuid(id).unwrap()).unwrap();
        seal_request(&key, &to, Ask::Tcp, cipher, false, false).unwrap().0
    };
    let good = say(ID, CipherKind::Aes128Gcm);
    let mut friend = TcpStream::connect(addr).await.unwrap();
    friend.write_all(&good).await.unwrap();
    let Some(Arrival::Stream { mut stream, seat, to: asked, .. }) = rx.recv().await else {
        panic!()
    };
    assert_eq!((seat.name(), &asked), ("甲", &to));
    stream.write_all(b"an answer").await.unwrap();
    stream.flush().await.unwrap();
    assert!(friend.read_u8().await.is_ok());

    let wrong = say("11111111-2222-4333-8444-555555555555", CipherKind::Aes128Gcm);
    let mut broken = say(ID, CipherKind::Aes128Gcm);
    *broken.last_mut().unwrap() ^= 1;
    let (fresh, open) = (say(ID, CipherKind::Aes128Gcm), say(ID, CipherKind::None));
    for (what, said) in [
        ("什么都不说", &[][..]),
        ("说一半", &fresh[..30]),
        ("编号不对", &wrong),
        ("内容改过", &broken),
        ("重放", &good),
        ("内容不加密", &open),
    ] {
        let seen = run_probe(addr, &[said], false).await;
        let want = ProbeOutcome { bytes: 0, eof_clean: true, elapsed_secs: 60 };
        assert_eq!(seen, want, "{what}");
    }
    assert!(rx.try_recv().is_err());
}

/// 钟差在两分钟以内的认，多一秒就不认。
#[test]
fn clocks_may_differ_by_two_minutes() {
    let id = uuid(ID).unwrap();
    let to = Dest::parse("a.example:443").unwrap();
    let key = cmd_key(&id).unwrap();
    let users = [Keys::new(&uuid(OTHER).unwrap()).unwrap(), Keys::new(&id).unwrap()];
    let (head, _) = seal_request(&key, &to, Ask::Tcp, CipherKind::Aes128Gcm, false, false).unwrap();
    let id = head.first_chunk().unwrap();
    let now = Clock::system().unix_secs();
    for (skew, user) in [(0, Some(1)), (MAX_SKEW - 2, Some(1)), (MAX_SKEW + 2, None)] {
        assert_eq!(super::who(&users, id, now + skew), user, "{skew}");
        assert_eq!(super::who(&users, id, now - skew), user, "{skew}");
    }
}
