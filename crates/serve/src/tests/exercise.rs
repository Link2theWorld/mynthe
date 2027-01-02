//! 各种协议的服务端共用的练习：客户端该做到的都做一遍；装成外人来探。

use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use line::Line;
use model::{Dest, Host};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::Instant;

use crate::testing::{
    TEST_NAME, certs, local_dial, pattern, start_talker, start_tcp_target, start_udp_echo,
};

pub async fn within<F: std::future::Future>(f: F) -> F::Output {
    tokio::time::timeout(Duration::from_secs(20), f).await.expect("等得太久")
}

pub async fn exercise_line(client: &dyn Line) {
    let target = start_tcp_target().await;
    // 小往返与大块往返。
    let mut s = within(client.open(&target)).await.unwrap();
    s.write_all(b"E").await.unwrap();
    for size in [1usize, 100, 5000, 70_000] {
        let data: Vec<u8> = (0..size).map(pattern).collect();
        s.write_all(&data).await.unwrap();
        s.flush().await.unwrap();
        let mut back = vec![0u8; size];
        within(s.read_exact(&mut back)).await.unwrap();
        assert_eq!(back, data, "往返 {size} 字节");
    }

    // 10 MB 下载。
    let total = 10 << 20;
    let mut s = within(client.open(&target)).await.unwrap();
    s.write_all(b"D").await.unwrap();
    s.write_u64(total as u64).await.unwrap();
    s.flush().await.unwrap();
    let mut back = Vec::with_capacity(total);
    within(s.read_to_end(&mut back)).await.unwrap();
    assert_eq!(back.len(), total);
    assert!(back.iter().enumerate().all(|(i, b)| *b == pattern(i)));

    // 10 MB 上传。
    let mut s = within(client.open(&target)).await.unwrap();
    s.write_all(b"U").await.unwrap();
    s.write_u64(total as u64).await.unwrap();
    let data: Vec<u8> = (0..total).map(pattern).collect();
    within(s.write_all(&data)).await.unwrap();
    s.flush().await.unwrap();
    assert_eq!(within(s.read_u8()).await.unwrap(), b'!');

    // 目标先开口。
    let mut s = within(client.open(&start_talker().await)).await.unwrap();
    s.flush().await.unwrap();
    let mut first = [0u8; 5];
    within(s.read_exact(&mut first)).await.unwrap();
    assert_eq!(&first, b"hello");

    // 多条并发连接。
    let mut tasks = Vec::new();
    for round in 0..16u8 {
        let target = target.clone();
        let mut s = within(client.open(&target)).await.unwrap();
        tasks.push(tokio::spawn(async move {
            let msg = vec![round; 4096];
            s.write_all(b"E").await.unwrap();
            s.write_all(&msg).await.unwrap();
            s.shutdown().await.unwrap();
            let mut got = Vec::new();
            s.read_to_end(&mut got).await.unwrap();
            assert_eq!(got, msg);
        }));
    }
    for t in tasks {
        within(t).await.unwrap();
    }
}

/// 连到 `port` 的一条线路，认得测试用的证书。
pub fn line_to(kind: &str, port: u16, settings: &str) -> Arc<dyn Line> {
    line::build(line::Parts {
        kind: kind.into(),
        server: Dest::new(Host::V4(Ipv4Addr::LOCALHOST), port),
        settings: toml::from_str(settings).unwrap(),
        dial: local_dial(),
        hello: Arc::new(hello::Hello::load(Some(certs().ca_pem.clone())).unwrap()),
    })
    .unwrap()
}

/// 服务端用测试证书的那一段设置。
pub fn secure_tls(more: &str) -> String {
    let (cert, key) = (certs().good_cert.display(), certs().good_key.display());
    format!("[secure.tls]\nname = \"{TEST_NAME}\"\ncert = \"{cert}\"\nkey = \"{key}\"\n{more}")
}

/// 官方 `xray` 设置里“只认这个根证书”的那一项。
pub fn xray_ca() -> String {
    let text = String::from_utf8(certs().ca_pem.clone()).unwrap();
    let lines: Vec<String> = text.lines().map(|line| format!("\"{line}\"")).collect();
    format!(r#"{{"usage":"verify","certificate":[{}]}}"#, lines.join(","))
}

/// 像浏览器那样用 TLS 连上去，里面说什么自己定。
pub async fn tls_to(port: u16) -> tokio_boring::SslStream<TcpStream> {
    let hello = hello::Hello::load(Some(certs().ca_pem.clone())).unwrap();
    let tcp = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await.unwrap();
    within(hello.browser().unwrap().connect_http1(TEST_NAME, tcp)).await.unwrap()
}

/// 穿过本机的 SOCKS5：来回、下载、上传、这边先说完。
pub async fn exercise_socks(socks: u16, target: &Dest) {
    let total = 2 << 20;
    let data: Vec<u8> = (0..total).map(pattern).collect();

    let mut s = socks5_to(socks, target).await;
    s.write_all(b"E").await.unwrap();
    s.write_all(&data[..50_000]).await.unwrap();
    s.shutdown().await.unwrap();
    let mut back = Vec::new();
    within(s.read_to_end(&mut back)).await.unwrap();
    assert!(back == data[..50_000], "来回不对，收到 {}", back.len());

    let mut s = socks5_to(socks, target).await;
    s.write_all(b"D").await.unwrap();
    s.write_u64(total as u64).await.unwrap();
    let mut back = Vec::new();
    within(s.read_to_end(&mut back)).await.unwrap();
    assert!(back == data, "下载不对，收到 {}", back.len());

    let mut s = socks5_to(socks, target).await;
    s.write_all(b"U").await.unwrap();
    s.write_u64(total as u64).await.unwrap();
    within(s.write_all(&data)).await.unwrap();
    assert_eq!(within(s.read_u8()).await.unwrap(), b'!');
}

/// 一个通道轮着跟两个目标说话，谁的回答是谁的。
pub async fn exercise_datagrams(client: &dyn Line) {
    let (one, two) = (start_udp_echo().await, start_udp_echo().await);
    let channel = within(client.datagrams()).await.unwrap();
    for round in 0..15u8 {
        for to in [&one, &two] {
            let data = Bytes::from(vec![round; 1100]);
            channel.send(to, data.clone()).await.unwrap();
            let (from, back) = within(channel.recv()).await.unwrap();
            assert_eq!((&from, back), (to, data));
        }
    }
}

pub async fn socks5_tcp(socks_port: u16, target_port: u16) -> TcpStream {
    socks5_to(socks_port, &Dest::new(Host::V4(Ipv4Addr::LOCALHOST), target_port)).await
}

/// 地址的写法：种类、四个字节、端口。
fn socks5_address(to: &Dest) -> Vec<u8> {
    let Host::V4(ip) = to.host else { panic!("只用 IPv4") };
    [&[1], &ip.octets()[..], &to.port.to_be_bytes()].concat()
}

async fn socks5_to(socks_port: u16, to: &Dest) -> TcpStream {
    let mut s = TcpStream::connect((Ipv4Addr::LOCALHOST, socks_port)).await.unwrap();
    s.set_nodelay(true).unwrap();
    s.write_all(&[5, 1, 0]).await.unwrap();
    let mut ans = [0u8; 2];
    within(s.read_exact(&mut ans)).await.unwrap();
    assert_eq!(ans, [5, 0]);
    s.write_all(&[&[5, 1, 0], &socks5_address(to)[..]].concat()).await.unwrap();
    let mut reply = [0u8; 10];
    within(s.read_exact(&mut reply)).await.unwrap();
    assert_eq!(reply[1], 0, "SOCKS5 连接目标失败");
    s
}

pub async fn socks5_udp_echo(socks_port: u16, udp_port: u16) {
    socks5_udp_echo_to(socks_port, &Dest::new(Host::V4(Ipv4Addr::LOCALHOST), udp_port)).await;
}

pub async fn socks5_udp_echo_to(socks_port: u16, to: &Dest) {
    let mut ctrl = TcpStream::connect((Ipv4Addr::LOCALHOST, socks_port)).await.unwrap();
    ctrl.write_all(&[5, 1, 0]).await.unwrap();
    let mut ans = [0u8; 2];
    within(ctrl.read_exact(&mut ans)).await.unwrap();
    ctrl.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
    let mut reply = [0u8; 10];
    within(ctrl.read_exact(&mut reply)).await.unwrap();
    assert_eq!(reply[1], 0);
    let relay_port = u16::from_be_bytes([reply[8], reply[9]]);

    let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let pkt = [&[0, 0, 0], &socks5_address(to)[..], b"hello-xray-udp"].concat();
    sock.send_to(&pkt, (Ipv4Addr::LOCALHOST, relay_port)).await.unwrap();
    let mut buf = [0u8; 256];
    let (n, _) = within(sock.recv_from(&mut buf)).await.unwrap();
    assert_eq!(&buf[10..n], b"hello-xray-udp");
}

#[derive(Debug, PartialEq, Eq)]
pub struct ProbeOutcome {
    pub bytes: usize,
    pub eof_clean: bool,
    pub elapsed_secs: u64,
}

pub async fn run_probe(addr: SocketAddr, chunks: &[&[u8]], close_write: bool) -> ProbeOutcome {
    let start = Instant::now();
    let mut s = TcpStream::connect(addr).await.unwrap();
    for chunk in chunks {
        s.write_all(chunk).await.unwrap();
        if chunks.len() > 1 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
    if close_write {
        s.shutdown().await.unwrap();
    }
    let mut buf = Vec::new();
    let eof_clean = match s.read_to_end(&mut buf).await {
        Ok(_) => true,
        Err(e) if e.kind() == io::ErrorKind::ConnectionReset => false,
        Err(e) => panic!("意外读错: {e}"),
    };
    ProbeOutcome { bytes: buf.len(), eof_clean, elapsed_secs: start.elapsed().as_secs() }
}
