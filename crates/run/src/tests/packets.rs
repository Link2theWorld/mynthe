//! 数据报：来回、共用通道、换一条线路传、不许偷偷直连。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::Ordering;
use std::time::Duration;

use model::{Aim, Dest};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;

use super::rig::*;
use crate::engine::Engine;

/// 开一个 SOCKS5 的 UDP 口子。控制连接要一直留着。
pub async fn open(engine: &Engine) -> (TcpStream, UdpSocket) {
    let (control, answer) = ask(engine, 3, "0.0.0.0:0".parse().unwrap()).await;
    assert_eq!(answer[1], 0);
    let app = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    app.connect(("127.0.0.1", u16::from_be_bytes([answer[8], answer[9]]))).await.unwrap();
    (control, app)
}

async fn echo(app: &UdpSocket, to: &str, data: &[u8]) -> bool {
    let packet = intake::pack(&Dest::parse(to).unwrap(), data);
    app.send(&packet).await.unwrap();
    let mut buf = vec![0; 65535];
    let got = timeout(Duration::from_millis(500), app.recv(&mut buf)).await;
    got.is_ok_and(|n| buf[..n.unwrap()] == packet)
}

#[tokio::test]
async fn datagrams_round_trip() {
    let (engine, dial) = engine("[send]\nall = {line=\"通\"}").await;
    let (control, app) = open(&engine).await;
    for _ in 0..3 {
        assert!(echo(&app, "a.example:53", &[9; 3000]).await);
    }
    // 去好几个目标也只占一条线路通道，各记各的账。
    for port in 100..120 {
        assert!(echo(&app, &format!("192.0.2.7:{port}"), b"hi").await);
    }
    let flows = engine.flows();
    let moved = |port| flows.iter().find(|f| f.seen().port == port).unwrap().meter.read();
    assert_eq!(flows.len(), 21);
    assert_eq!((moved(53).up, moved(53).down), (9000, 9000));
    assert_eq!((moved(107).up, moved(107).down), (2, 2));
    drop(control);
    assert_eq!(dial.0.load(Ordering::SeqCst), 0);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(engine.flows().is_empty());
    engine.stop().await;
}

/// 两种地址都收的口子，程序从哪种地址连进来，就给它开哪种地址的 UDP 口子。
#[tokio::test]
async fn a_door_for_both_kinds_of_address_carries_datagrams() {
    let (engine, _) = engine(
        "[send]\nall = {line=\"通\"}\n[[listen]]\naddress=\"[::]:0\"\nopen=true\n\
         users=[{name=\"a\", password=\"b\"}]",
    )
    .await;
    let here: [IpAddr; 2] = [Ipv4Addr::LOCALHOST.into(), Ipv6Addr::LOCALHOST.into()];
    for here in here {
        let mut control = TcpStream::connect((here, gate(&engine).port())).await.unwrap();
        // 登录，再要一个 UDP 口子。
        control.write_all(&[5, 1, 2, 1, 1, b'a', 1, b'b']).await.unwrap();
        control.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
        let mut answer = [0; 8];
        control.read_exact(&mut answer).await.unwrap();
        let kind = if here.is_ipv4() { 1 } else { 4 };
        assert_eq!(answer, [5, 2, 1, 0, 5, 0, 0, kind], "{here}");
        let mut at = vec![0; if here.is_ipv4() { 4 } else { 16 }];
        control.read_exact(&mut at).await.unwrap();
        let app = UdpSocket::bind((here, 0)).await.unwrap();
        app.connect((here, control.read_u16().await.unwrap())).await.unwrap();
        assert!(echo(&app, "a.example:53", b"hi").await, "{here}");
    }
    engine.stop().await;
}

const NO_UDP: &str = "[send]\nall = {line=\"不传\"}\n[[line]]\nname=\"不传\"\nkind=\"tcp_only\"\n\
                      server=\"c.example\"\nport=1\n";

#[tokio::test]
async fn a_line_without_datagrams_needs_a_stand_in() {
    // 没写替它传的：当场拒绝。
    let (engine, dial) = engine(NO_UDP).await;
    let (_, answer) = ask(&engine, 3, "0.0.0.0:0".parse().unwrap()).await;
    assert_eq!((answer[1], dial.0.load(Ordering::SeqCst)), (2, 0));
    // 写了就走那一条，而且看得出来走的是哪条。
    engine.apply(plan(&format!("{NO_UDP}udp_via=\"通\"\n"))).await.unwrap();
    let (_control, app) = open(&engine).await;
    assert!(echo(&app, "a.example:53", b"hi").await);
    let udp = model::Transport::Udp;
    let verdict = engine.explain(udp, &Dest::parse("a.example:53").unwrap()).await;
    assert_eq!(verdict.way, Ok(Aim::Line("通".into())));
    engine.stop().await;
}

/// 写明直连的数据报，用一个端口对所有目标，回答也要认得出是谁的。
#[tokio::test]
async fn direct_datagrams_use_one_port() {
    let (engine, _) = engine("[send]\nall = \"direct\"").await;
    let (_control, app) = open(&engine).await;
    let mut ports = Vec::new();
    for _ in 0..2 {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dest = server.local_addr().unwrap().into();
        app.send(&intake::pack(&dest, b"ping")).await.unwrap();
        let mut buf = [0; 99];
        let (n, from) = server.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"ping");
        ports.push(from);
        server.send_to(b"pong", from).await.unwrap();
        let n = app.recv(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], intake::pack(&dest, b"pong"));
    }
    assert_eq!(ports[0], ports[1]);
    engine.stop().await;
}

/// 网页走 QUIC 时程序给的也是地址。开了“听一听”，从头一个包里认出域名来挑规则。
/// 用的是标准文档里的例子，去的是 `example.com`。
#[tokio::test]
async fn names_in_quic_are_overheard() {
    let text = include_str!("../../../peek/src/tests/rfc9001-a2.hex");
    let digits: Vec<u8> = text.chars().filter_map(|c| c.to_digit(16)).map(|d| d as u8).collect();
    let hello: Vec<u8> = digits.chunks(2).map(|d| d[0] << 4 | d[1]).collect();
    let rules = "[[rule]]\nwhen={name=[\"example.com\"]}\nto={line=\"通\"}\n";

    let (off, _) = engine(rules).await;
    let (_control, app) = open(&off).await;
    assert!(!echo(&app, "203.0.113.5:443", &hello).await, "没开就认不出来，没有规则，拒绝");
    off.stop().await;

    let (on, dial) = engine(&format!("[peek]\n{rules}")).await;
    let (_control, app) = open(&on).await;
    assert!(echo(&app, "203.0.113.5:443", &hello).await);
    // 后面的包不再听，照样走同一条。
    assert!(echo(&app, "203.0.113.5:443", b"more").await);
    let flow = on.flows().remove(0);
    assert_eq!(flow.seen().name().to_string(), "example.com");
    assert_eq!(flow.seen().host.to_string(), "203.0.113.5");
    // 认不出来的照旧没有规则。
    assert!(!echo(&app, "203.0.113.6:443", b"hi").await);
    assert_eq!(dial.0.load(Ordering::SeqCst), 0);
    on.stop().await;
}
