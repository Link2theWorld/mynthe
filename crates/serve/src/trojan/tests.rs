//! Trojan 服务端：自己的客户端和官方 `xray` 都连得上；外人只看得到一个普通网站。

use std::sync::Arc;

use line::parts::trojan::wire::{CMD_CONNECT, CMD_UDP, password_hash, request_head};
use model::Dest;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::{Ask, know};
use crate::front::Step;
use crate::testing::{
    Proc, TEST_NAME, free_port, start_door_relay, start_https_cover, start_tcp_target,
    start_udp_echo, wait_tcp, x25519_pair,
};
use crate::tests::build_door;
use crate::tests::exercise::{
    exercise_datagrams, exercise_line, exercise_socks, line_to, secure_tls, socks5_udp_echo,
    tls_to, within, xray_ca,
};
use crate::{Door, ServeError};

const USERS: [(&str, &str); 2] = [("甲", "first password"), ("乙", "第二个密码")];

fn door(settings: &str) -> Arc<dyn Door> {
    build_door("trojan", USERS.to_vec(), 1024, settings).unwrap()
}

#[test]
fn settings_are_checked() {
    let tls = secure_tls("");
    let build = |users: &[(&str, &str)], settings: &str| {
        build_door("trojan", users.to_vec(), 8, settings).map(drop)
    };
    build(&USERS, &tls).unwrap();
    for (users, settings) in [
        (&USERS[..], ""),
        (&USERS[..], "extra = 1\n"),
        (&[("甲", "")][..], &*tls),
        (&[("甲", "a"), ("乙", "a")][..], &*tls),
    ] {
        let error = build(users, settings).unwrap_err();
        assert!(matches!(error, ServeError::Field(_)), "{error}");
    }
}

/// 一个字节一个字节地来也认得；头一个不像的字节就看得出是外人。
#[test]
fn the_opening_is_recognised_as_early_as_possible() {
    let users = USERS.map(|(_, password)| password_hash(password));
    let to = Dest::parse("a.example:443").unwrap();
    for (command, ask) in [(CMD_CONNECT, Ask::Tcp(to.clone())), (CMD_UDP, Ask::Udp)] {
        let head = request_head(&users[1], command, &to);
        for cut in 0..head.len() {
            assert!(matches!(know(&head[..cut], &users), Step::More), "{cut}");
        }
        let whole = [&head[..], b"hello"].concat();
        let Step::Friend(said, used) = know(&whole, &users) else { panic!() };
        assert_eq!((said, used), ((1, ask), head.len()));
        for at in [0, 30, 56, 57, 58, 59, head.len() - 1] {
            let mut bad = head.clone();
            bad[at] = b'Z';
            let enough = head.len().min(at + 2);
            assert!(matches!(know(&bad[..enough], &users), Step::Stranger), "{at}");
        }
    }
    let nobody = password_hash("wrong");
    assert!(matches!(know(&nobody, &users), Step::Stranger));
    assert!(matches!(know(b"GET", &users), Step::Stranger));
    let nowhere = request_head(&users[0], CMD_CONNECT, &Dest::new(to.host, 0));
    assert!(matches!(know(&nowhere, &users), Step::Stranger));
}

#[tokio::test]
async fn our_client_works_over_tls_and_reality() {
    let port = start_door_relay(door(&secure_tls(""))).await;
    for (_, password) in USERS {
        let settings = format!("password = \"{password}\"\n[secure.tls]\nsni = \"{TEST_NAME}\"\n");
        let line = line_to("trojan", port, &settings);
        exercise_line(&*line).await;
        exercise_datagrams(&*line).await;
    }

    let cover = start_https_cover(None).await;
    let (key, public) = x25519_pair();
    let reality = format!(
        "[secure.reality]\ncover = \"127.0.0.1:{cover}\"\nnames = [\"{TEST_NAME}\"]\n\
         key = \"{key}\"\nids = [\"0123abcd\"]\n"
    );
    let port = start_door_relay(door(&reality)).await;
    let line = line_to(
        "trojan",
        port,
        &format!(
            "password = \"{}\"\n[secure.reality]\nsni = \"{TEST_NAME}\"\n\
             public_key = \"{public}\"\nshort_id = \"0123abcd\"\n",
            USERS[0].1
        ),
    );
    exercise_line(&*line).await;
    exercise_datagrams(&*line).await;
}

#[tokio::test]
async fn official_xray_client_works() {
    let port = start_door_relay(door(&secure_tls(""))).await;
    let socks = free_port();
    let _xray = Proc::start_xray(&format!(
        r#"{{"log":{{"loglevel":"warning"}},
        "inbounds":[{{"listen":"127.0.0.1","port":{socks},"protocol":"socks","settings":{{"udp":true}}}}],
        "outbounds":[{{"protocol":"trojan","settings":{{
            "address":"127.0.0.1","port":{port},"password":"{}"}},
          "streamSettings":{{"network":"raw","security":"tls","tlsSettings":{{
            "serverName":"{TEST_NAME}","certificates":[{}]}}}}}}]}}"#,
        USERS[1].1,
        xray_ca()
    ));
    wait_tcp(socks).await;
    exercise_socks(socks, &start_tcp_target().await).await;
    socks5_udp_echo(socks, start_udp_echo().await.port).await;
}

/// 密码不对的、来逛网站的、乱说一气的，拿到的都是普通网页服务会给的回答。
#[tokio::test]
async fn strangers_see_an_ordinary_site() {
    let port = start_door_relay(door(&secure_tls(""))).await;
    let to = start_tcp_target().await;
    let wrong = request_head(&password_hash("wrong"), CMD_CONNECT, &to);
    for (said, status) in [
        (&b"GET / HTTP/1.1\r\nHost: test.example\r\n\r\n"[..], "404"),
        (&b"deadbeef HTTP/1.1\r\n\r\n"[..], "400"),
        (&wrong[..], "400"),
    ] {
        let mut tls = tls_to(port).await;
        tls.write_all(said).await.unwrap();
        tls.flush().await.unwrap();
        let mut answer = String::new();
        within(tls.read_to_string(&mut answer)).await.unwrap();
        assert!(answer.starts_with(&format!("HTTP/1.1 {status} ")), "{answer}");
    }

    // 写了后备网站的，连密码的那几十个字节都原样转过去。
    let site = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cover = format!("cover = \"http://{}\"\n", site.local_addr().unwrap());
    let port = start_door_relay(door(&secure_tls(&cover))).await;
    let mut tls = tls_to(port).await;
    tls.write_all(&wrong).await.unwrap();
    tls.flush().await.unwrap();
    let (mut at_site, _) = within(site.accept()).await.unwrap();
    let mut got = vec![0; wrong.len()];
    within(at_site.read_exact(&mut got)).await.unwrap();
    assert_eq!(got, wrong);
    at_site.write_all(b"from the site").await.unwrap();
    drop(at_site);
    let mut answer = String::new();
    within(tls.read_to_string(&mut answer)).await.unwrap();
    assert_eq!(answer, "from the site");
}
