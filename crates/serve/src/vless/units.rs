//! VLESS TLS 服务端的小测试：配置校验、TCP/UDP/XUDP 读写、访客名额上限与回落。

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;

use bytes::Bytes;
use line::parts::vless::header::{Command as ClientCmd, request};
use model::{Dest, Secret, ServeSpec, User};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

use super::uuid;
use crate::front::parse_http_cover;
use crate::testing::{TEST_NAME, certs, local_dial};
use crate::{Arrival, Door, Parts, ServeError};

const USER_ID: &str = "0d6c1a52-3b9e-4a57-8f2c-5b1f1d0c9a77";

fn tls_door(flow: bool, cover: Option<String>, connections: usize) -> Arc<dyn Door> {
    let c = certs();
    let cover_line = cover.map_or(String::new(), |u| format!("cover = \"{u}\""));
    let settings = format!(
        "flow = {flow}\n[secure.tls]\nname = \"{TEST_NAME}\"\ncert = \"{}\"\nkey = \"{}\"\n{cover_line}\n",
        c.good_cert.display(),
        c.good_key.display(),
    );
    let spec = ServeSpec {
        name: "t".into(),
        kind: "vless".into(),
        address: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        users: vec![User { name: "小明".into(), password: Secret::new(USER_ID.into()) }],
        connections,
        allow_private: true,
        settings: toml::from_str(&settings).unwrap(),
    };
    crate::build(Parts { spec, dial: local_dial() }).unwrap()
}

async fn spawn_door(door: Arc<dyn Door>) -> (u16, mpsc::Receiver<Arrival>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = mpsc::channel(64);
    tokio::spawn(async move {
        while let Ok((conn, from)) = listener.accept().await {
            let door = door.clone();
            let tx = tx.clone();
            tokio::spawn(async move { door.tcp(conn, from, tx).await });
        }
    });
    (port, rx)
}

async fn tls_connect(port: u16) -> tokio_boring::SslStream<TcpStream> {
    let hello = hello::Hello::load(Some(certs().ca_pem.clone())).unwrap();
    let tcp = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await.unwrap();
    hello.browser().unwrap().connect_http1(TEST_NAME, tcp).await.unwrap()
}

#[test]
fn rejects_unknown_fields_and_bad_cover() {
    let c = certs();
    let bad = format!(
        "unknown = 1\n[secure.tls]\nname = \"{TEST_NAME}\"\ncert = \"{}\"\nkey = \"{}\"\n",
        c.good_cert.display(),
        c.good_key.display(),
    );
    let spec = ServeSpec {
        name: "t".into(),
        kind: "vless".into(),
        address: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        users: vec![User { name: "a".into(), password: Secret::new(USER_ID.into()) }],
        connections: 16,
        allow_private: false,
        settings: toml::from_str(&bad).unwrap(),
    };
    assert!(matches!(crate::build(Parts { spec, dial: local_dial() }), Err(ServeError::Field(_))));
    assert!(parse_http_cover("https://127.0.0.1:8080").is_none());
    assert_eq!(parse_http_cover("http://127.0.0.1:8080").unwrap().to_string(), "127.0.0.1:8080");
    assert_eq!(parse_http_cover("http://127.0.0.1/").unwrap().to_string(), "127.0.0.1:80");
}

#[tokio::test]
async fn tls_vless_tcp_udp_xudp_and_seat_limit() {
    let door = tls_door(false, None, 2);
    let (port, mut inbox) = spawn_door(door).await;
    let user = uuid(USER_ID).unwrap();

    // 1. TCP 流往返与半关闭。
    let mut client = tls_connect(port).await;
    let target = Dest::parse("example.com:80").unwrap();
    let mut head = request(&user, false, ClientCmd::Tcp(&target));
    head.extend_from_slice(b"hello server");
    client.write_all(&head).await.unwrap();
    client.flush().await.unwrap();

    let Arrival::Stream { seat: seat1, to, mut stream, .. } = inbox.recv().await.unwrap() else {
        panic!("应为 Stream");
    };
    assert_eq!(seat1.name(), "小明");
    assert_eq!(to, target);
    let mut got = [0u8; 12];
    stream.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"hello server");
    stream.write_all(b"reply").await.unwrap();
    stream.shutdown().await.unwrap();

    let mut resp = Vec::new();
    client.read_to_end(&mut resp).await.unwrap();
    assert_eq!(resp, b"\x00\x00reply");

    // 2. 普通 UDP（命令 2）。
    let mut c2 = tls_connect(port).await;
    let udp_dest = Dest::parse("8.8.8.8:53").unwrap();
    let mut pkt = vec![0];
    pkt.extend(user);
    pkt.extend([0, 2, 0, 53, 1, 8, 8, 8, 8, 0, 4]);
    pkt.extend(b"ping");
    c2.write_all(&pkt).await.unwrap();
    c2.flush().await.unwrap();

    let Arrival::Datagrams { seat: seat2, channel, .. } = inbox.recv().await.unwrap() else {
        panic!("应为 Datagrams");
    };
    let (to, data) = channel.recv().await.unwrap();
    assert_eq!((to, &data[..]), (udp_dest.clone(), &b"ping"[..]));
    channel.send(&udp_dest, Bytes::from_static(b"pong")).await.unwrap();
    let mut back = [0u8; 8];
    c2.read_exact(&mut back).await.unwrap();
    assert_eq!(&back, b"\x00\x00\x00\x04pong");

    // 3. 访客名额已满（2/2），第 3 条必须被拒绝。
    let mut c3 = tls_connect(port).await;
    c3.write_all(&request(&user, false, ClientCmd::Tcp(&target))).await.unwrap();
    c3.flush().await.unwrap();
    let mut eof = Vec::new();
    c3.read_to_end(&mut eof).await.unwrap();
    assert!(eof.is_empty());

    drop((seat1, seat2, stream, channel));

    // 4. XUDP（命令 3）。
    let mut c4 = tls_connect(port).await;
    let mut req = request(&user, false, ClientCmd::Mux);
    let d = Dest::parse("1.1.1.1:53").unwrap();
    let mut meta = vec![0, 0, 1, 1, 2];
    line::parts::vless::header::address(&mut meta, &d);
    meta.extend([9u8; 8]);
    req.extend((meta.len() as u16).to_be_bytes());
    req.extend(meta);
    req.extend(3u16.to_be_bytes());
    req.extend(b"dns");
    c4.write_all(&req).await.unwrap();
    c4.flush().await.unwrap();

    let Arrival::Datagrams { channel, .. } = inbox.recv().await.unwrap() else {
        panic!("应为 Datagrams");
    };
    let (to, data) = channel.recv().await.unwrap();
    assert_eq!((to, &data[..]), (d.clone(), &b"dns"[..]));
    channel.send(&d, Bytes::from_static(b"ans")).await.unwrap();
    let mut head_back = [0u8; 2];
    c4.read_exact(&mut head_back).await.unwrap();
    assert_eq!(head_back, [0, 0]);
    let mlen = c4.read_u16().await.unwrap() as usize;
    let mut mbuf = vec![0u8; mlen];
    c4.read_exact(&mut mbuf).await.unwrap();
    let dlen = c4.read_u16().await.unwrap() as usize;
    let mut dbuf = vec![0u8; dlen];
    c4.read_exact(&mut dbuf).await.unwrap();
    assert_eq!(dbuf, b"ans");
}

#[tokio::test]
async fn tls_fallback_forwards_to_cover_or_replies_404() {
    let (port_404, _rx) = spawn_door(tls_door(false, None, 16)).await;
    let mut c = tls_connect(port_404).await;
    c.write_all(b"GET /hello HTTP/1.1\r\nHost: test.example\r\n\r\n").await.unwrap();
    c.flush().await.unwrap();
    let mut resp = Vec::new();
    c.read_to_end(&mut resp).await.unwrap();
    let not_found = "HTTP/1.1 404 Not Found\r\nContent-Type: text/plain; charset=utf-8\r\n\
        Content-Length: 10\r\nConnection: close\r\n\r\nNot Found\n";
    assert_eq!(String::from_utf8(resp).unwrap(), not_found);

    let cover_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cover_port = cover_listener.local_addr().unwrap().port();
    const WEB_REPLY: &[u8] =
        b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\nConnection: close\r\n\r\nhello cover!";
    tokio::spawn(async move {
        while let Ok((mut s, _)) = cover_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 512];
                let _ = s.read(&mut buf).await;
                let _ = s.write_all(WEB_REPLY).await;
                let _ = s.shutdown().await;
            });
        }
    });

    let (port_cover, _rx) =
        spawn_door(tls_door(false, Some(format!("http://127.0.0.1:{cover_port}")), 16)).await;
    let mut c = tls_connect(port_cover).await;
    c.write_all(b"GET / HTTP/1.1\r\nHost: test.example\r\n\r\n").await.unwrap();
    c.flush().await.unwrap();
    let mut resp = Vec::new();
    c.read_to_end(&mut resp).await.unwrap();
    assert_eq!(resp, WEB_REPLY);
}
