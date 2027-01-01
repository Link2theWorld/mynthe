//! 对着官方服务端（Xray）试这两种，再对着假服务器试出错的时候。

use bytes::Bytes;
use model::{Dest, Host};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use crate::testing::{
    self, Server, exercise, free_port, line, target, try_line, udp_target, wait_tcp, within,
};
use crate::{Line, LineError};

const LOGIN: &str = "username=\"me\"\npassword=\"p:w\"\n";

async fn xray(protocol: &str, settings: &str, tls: bool) -> (Server, u16) {
    let port = free_port();
    let stream = if tls {
        let (pem, key) = (testing::cert("good.pem"), testing::cert("good.key"));
        format!(
            r#","streamSettings":{{"security":"tls","tlsSettings":{{"alpn":["h2","http/1.1"],
               "certificates":[{{"certificateFile":"{pem}","keyFile":"{key}"}}]}}}}"#
        )
    } else {
        String::new()
    };
    let config = format!(
        r#"{{"log":{{"loglevel":"warning"}},
        "inbounds":[{{"listen":"127.0.0.1","port":{port},"protocol":"{protocol}",
          "settings":{settings}{stream}}}],
        "outbounds":[{{"sendThrough":"127.0.0.1","protocol":"freedom","settings":{{"finalRules":[{{"action":"allow"}}]}}}}]}}"#
    );
    let server = Server::start("xray", &config, "json", &["run", "-c", "{}"]);
    wait_tcp(port).await;
    (server, port)
}

fn secure() -> String {
    format!("secure={{tls={{sni=\"{}\"}}}}\n", testing::NAME)
}

async fn refused(line: &dyn Line) -> LineError {
    within(line.open(&target().await)).await.err().expect("不该开得了")
}

#[tokio::test]
async fn http_against_xray() {
    let users = r#"{"accounts":[{"user":"me","pass":"p:w"}]}"#;
    for tls in [false, true] {
        let (_server, port) = xray("http", users, tls).await;
        let secure = if tls { secure() } else { String::new() };
        let good = line("http", port, &format!("{LOGIN}headers={{X-Tag=\"a\"}}\n{secure}"));
        assert!(!good.carries_datagrams());
        exercise(&*good).await;
        let bad = line("http", port, &format!("username=\"me\"\npassword=\"x\"\n{secure}"));
        assert!(matches!(refused(&*bad).await, LineError::Auth));
        assert!(matches!(refused(&*line("http", port, &secure)).await, LineError::Auth));
    }
}

#[tokio::test]
async fn socks5_against_xray() {
    let users = r#"{"auth":"password","udp":true,"ip":"127.0.0.1",
                    "accounts":[{"user":"me","pass":"p:w"}]}"#;
    for tls in [false, true] {
        let (_server, port) = xray("socks", users, tls).await;
        let secure = if tls { secure() } else { String::new() };
        let good = line("socks5", port, &format!("{LOGIN}{secure}"));
        exercise(&*good).await;
        let bad = line("socks5", port, &format!("username=\"me\"\npassword=\"x\"\n{secure}"));
        assert!(matches!(refused(&*bad).await, LineError::Auth));
        assert!(matches!(refused(&*line("socks5", port, &secure)).await, LineError::Auth));
        if tls {
            continue; // 套了 TLS 的数据报还是走明文 UDP，官方服务端不这么用
        }
        let channel = within(good.datagrams()).await.unwrap();
        let (one, two) = (udp_target().await, udp_target().await);
        for round in 0..15u8 {
            for to in [&one, &two] {
                let data = Bytes::from(vec![round; 1100]);
                channel.send(to, data.clone()).await.unwrap();
                assert_eq!(within(channel.recv()).await.unwrap(), (to.clone(), data));
            }
        }
    }
    let (_server, port) = xray("socks", r#"{"auth":"noauth"}"#, false).await;
    exercise(&*line("socks5", port, "")).await;
}

/// 一来就把 `answers` 一段一段回过去的假服务器：每收到一些就回一段。
async fn fake(answers: &'static [&'static [u8]]) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut conn, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0; 1024];
                for answer in answers {
                    if conn.read(&mut buf).await? == 0 {
                        break;
                    }
                    conn.write_all(answer).await?;
                }
                conn.read(&mut buf).await
            });
        }
    });
    port
}

/// 回应和对面先说的话粘在一起来，一个字节也不能少。
#[tokio::test]
async fn words_right_behind_the_answer_are_kept() {
    let dest = Dest::new(Host::parse("a.example").unwrap(), 25);
    let http = fake(&[b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nX: y\r\n\r\nhello"]).await;
    let socks = fake(&[b"\x05\0", b"\x05\0\0\x01\0\0\0\0\0\0hello"]).await;
    let named = fake(&[b"\x05\0", b"\x05\0\0\x03\x04x.yz\0\0hello"]).await;
    for (kind, port) in [("http", http), ("socks5", socks), ("socks5", named)] {
        let mut conn = within(line(kind, port, "").open(&dest)).await.unwrap();
        let mut got = [0; 5];
        within(conn.read_exact(&mut got)).await.unwrap();
        assert_eq!(&got, b"hello", "{kind}");
    }
}

/// 目标的毛病和线路的毛病要分清：目标连不上，换一条线路也没有用。
#[tokio::test]
async fn troubles_are_told_apart() {
    let http: [(&[&[u8]], bool); 4] = [
        (&[b"HTTP/1.1 502 Bad Gateway\r\n\r\n"], false),
        (&[b"HTTP/1.1 403 Forbidden\r\n\r\n"], false),
        (&[b"HTTP/1.1 302 Found\r\n\r\n"], true),
        (&[b"SSH-2.0-x\r\n"], true),
    ];
    let socks: [(&[&[u8]], bool); 4] = [
        (&[b"\x05\0", b"\x05\x05\0\x01\0\0\0\0\0\0"], false),
        (&[b"\x05\0", b"\x05\x63\0\x01\0\0\0\0\0\0"], true),
        (&[b"\x05\xff"], true),
        (&[b"HTTP/1.1 400"], true),
    ];
    for (kind, cases) in [("http", http), ("socks5", socks)] {
        for (answers, blames) in cases {
            // 每一段都活到程序结束，测试里没关系。
            let answers: &'static [&'static [u8]] = Vec::leak(answers.to_vec());
            let failed = refused(&*line(kind, fake(answers).await, "")).await;
            assert_eq!(failed.blames_line(), blames, "{kind} {failed}");
        }
    }
}

#[test]
fn bad_settings_are_told() {
    for (kind, bad) in [
        ("http", "username=\"a:b\"\n"),
        ("http", "headers={\"a b\"=\"x\"}\n"),
        ("http", "headers={a=\"x\\r\\ny: z\"}\n"),
        ("http", "what=1\n"),
        ("http", "carry={ws={}}\n"),
        ("socks5", "headers={a=\"x\"}\n"),
    ] {
        assert!(try_line(kind, 1, bad).is_err(), "{kind} {bad}");
    }
    assert!(try_line("socks5", 1, &format!("username=\"{}\"\n", "x".repeat(256))).is_err());
}
