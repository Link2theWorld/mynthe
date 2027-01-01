//! 和官方服务端（Xray）真的连：六种加密方式、2022 多用户、TCP 完整测试、UDP 来回/大包/多目标、密码错误。

mod mock;
mod mux_units;
pub mod server;
pub mod udp_server;
mod v2ray;

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use bytes::Bytes;
use model::{Dest, Host};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

use crate::testing::{
    self, Server, exercise, free_port, open, target, udp_target, wait_tcp, within,
};
use crate::{BoxFuture, BuildError, Dial, Line, Parts};

struct LocalDial;

impl Dial for LocalDial {
    fn tcp<'a>(&'a self, to: &'a Dest) -> BoxFuture<'a, io::Result<TcpStream>> {
        Box::pin(async move {
            let ip = self.resolve(&to.host).await?;
            let s = TcpStream::connect((ip, to.port)).await?;
            s.set_nodelay(true)?;
            Ok(s)
        })
    }

    fn resolve<'a>(&'a self, host: &'a Host) -> BoxFuture<'a, io::Result<IpAddr>> {
        Box::pin(async move { host.ip().ok_or_else(|| io::Error::other("只用 IP")) })
    }

    fn udp(&self, _to: SocketAddr) -> io::Result<UdpSocket> {
        let s = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        s.set_nonblocking(true)?;
        UdpSocket::from_std(s)
    }
}

/// 不读 `e2e/certs` 的本地 `Parts`（Shadowsocks 不用 TLS 证书，单测可完全在沙盒内跑）。
pub fn ss_parts(port: u16, settings: &str) -> Parts {
    Parts {
        kind: "ss".into(),
        server: Dest::new(Host::V4(Ipv4Addr::LOCALHOST), port),
        settings: toml::from_str(settings).unwrap(),
        dial: Arc::new(LocalDial),
        hello: Arc::new(hello::Hello::load(None).unwrap()),
    }
}

pub fn try_ss_line(port: u16, settings: &str) -> Result<Arc<dyn Line>, BuildError> {
    crate::build(ss_parts(port, settings))
}

pub fn ss_line(port: u16, settings: &str) -> Arc<dyn Line> {
    try_ss_line(port, settings).unwrap()
}

const K16_SERVER: &str = "AAAAAAAAAAAAAAAAAAAAAA==";
const K16_USER: &str = "AQEBAQEBAQEBAQEBAQEBAQ==";
const K16_WRONG: &str = "AgICAgICAgICAgICAgICAg==";
const K32_SERVER: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
const K32_USER: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
const K32_WRONG: &str = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=";

struct Setup {
    _xray: Server,
    port: u16,
    method: &'static str,
    password: String,
}

async fn start_xray(method: &'static str, server_pass: &str, client_pass: Option<&str>) -> Setup {
    let port = free_port();
    let settings = match client_pass {
        Some(user) => format!(
            r#"{{"method":"{method}","password":"{server_pass}","network":"tcp,udp","clients":[{{"password":"{user}","email":"u@test"}}]}}"#
        ),
        None => {
            format!(r#"{{"method":"{method}","password":"{server_pass}","network":"tcp,udp"}}"#)
        }
    };
    let config = format!(
        r#"{{"log":{{"loglevel":"warning"}},
        "inbounds":[{{"listen":"127.0.0.1","port":{port},"protocol":"shadowsocks","settings":{settings}}}],
        "outbounds":[{{"sendThrough":"127.0.0.1","protocol":"freedom","settings":{{"finalRules":[{{"action":"allow"}}]}}}}]}}"#
    );
    let xray = Server::start("xray", &config, "json", &["run", "-c", "{}"]);
    wait_tcp(port).await;
    let password = match client_pass {
        Some(user) => format!("{server_pass}:{user}"),
        None => server_pass.to_string(),
    };
    Setup { _xray: xray, port, method, password }
}

impl Setup {
    fn line(&self, override_pass: Option<&str>) -> Arc<dyn Line> {
        let pass = override_pass.unwrap_or(&self.password);
        let cfg = format!("method = \"{}\"\npassword = \"{pass}\"\n", self.method);
        ss_line(self.port, &cfg)
    }
}

async fn check_udp(line: &dyn Line) {
    let (one, two, three) = (udp_target().await, udp_target().await, udp_target().await);
    let d = within(line.datagrams()).await.unwrap();

    // 多个目标交替往返 + 小包/普通包/大包（Xray 单个 UDP 包缓冲上限为 8192 字节，含协议头）
    for (round, size) in [(0u8, 12usize), (1, 1200), (2, 4096), (3, 7500)] {
        for to in [&one, &two, &three] {
            let data: Vec<u8> =
                (0..size).map(|i| testing::pattern(i + usize::from(round))).collect();
            let bytes = Bytes::from(data);
            d.send(to, bytes.clone()).await.unwrap();
            let (from, back) = within(d.recv()).await.unwrap();
            assert_eq!((&from, back), (to, bytes), "UDP round={round} size={size}");
        }
    }

    // 同时发给多个目标，再一起收回（顺序不限，全部核对）
    let sent = [
        (one.clone(), Bytes::from_static(b"concurrent-target-one")),
        (two.clone(), Bytes::from_static(b"concurrent-target-two")),
        (three.clone(), Bytes::from_static(b"concurrent-target-three")),
    ];
    for (to, body) in &sent {
        d.send(to, body.clone()).await.unwrap();
    }
    let mut got = Vec::new();
    for _ in 0..sent.len() {
        got.push(within(d.recv()).await.unwrap());
    }
    for pair in &sent {
        assert!(got.contains(pair), "缺少目标回包");
    }
}

#[tokio::test]
async fn xray_all_six_ciphers_tcp_and_udp() {
    let cases: [(&str, &str); 6] = [
        ("2022-blake3-aes-128-gcm", K16_SERVER),
        ("2022-blake3-aes-256-gcm", K32_SERVER),
        ("2022-blake3-chacha20-poly1305", K32_SERVER),
        ("aes-128-gcm", "legacy-aes128-pass"),
        ("aes-256-gcm", "legacy-aes256-pass"),
        ("chacha20-ietf-poly1305", "legacy-chacha-pass"),
    ];
    for (method, pass) in cases {
        let s = start_xray(method, pass, None).await;
        let line = s.line(None);
        exercise(&*line).await;
        check_udp(&*line).await;
    }
}

#[tokio::test]
async fn xray_2022_multi_user_tcp_and_udp() {
    for (method, srv_key, user_key) in [
        ("2022-blake3-aes-128-gcm", K16_SERVER, K16_USER),
        ("2022-blake3-aes-256-gcm", K32_SERVER, K32_USER),
    ] {
        let s = start_xray(method, srv_key, Some(user_key)).await;
        let line = s.line(None);
        exercise(&*line).await;
        check_udp(&*line).await;
    }
}

#[tokio::test]
async fn xray_wrong_password_fails_without_hanging() {
    let dest = target().await;
    for (method, srv_key, user_key, wrong_pass, legacy) in [
        ("2022-blake3-aes-128-gcm", K16_SERVER, None, K16_WRONG.to_string(), false),
        ("2022-blake3-aes-256-gcm", K32_SERVER, None, K32_WRONG.to_string(), false),
        ("2022-blake3-chacha20-poly1305", K32_SERVER, None, K32_WRONG.to_string(), false),
        (
            "2022-blake3-aes-128-gcm",
            K16_SERVER,
            Some(K16_USER),
            format!("{K16_SERVER}:{K16_WRONG}"),
            false,
        ),
        ("aes-128-gcm", "right-pass", None, "wrong-pass".to_string(), true),
        ("chacha20-ietf-poly1305", "right-pass", None, "wrong-pass".to_string(), true),
    ] {
        let s = start_xray(method, srv_key, user_key).await;
        let line = s.line(Some(&wrong_pass));
        let mut c = open(&*line, &dest).await;
        let _ = c.write_all(b"Ehi").await;
        let _ = c.flush().await;
        if legacy {
            // Xray 对旧版 AEAD 开着防探测 drain，半关写端后服务端立刻拒绝断开。
            let _ = c.shutdown().await;
        }
        let mut buf = [0u8; 2];
        let res = within(c.read_exact(&mut buf)).await;
        assert!(res.is_err(), "{method} 密码错误应当报错而不是成功或卡住");
    }
}

/// 先走另一条线路再到服务器，数据报也一样。
#[tokio::test]
async fn works_through_another_line() {
    let (_server, front) = testing::front().await;
    let s = start_xray("2022-blake3-aes-128-gcm", K16_SERVER, None).await;
    let settings = format!("method = \"{}\"\npassword = \"{}\"\n", s.method, s.password);
    let line = testing::line_over(&front, "ss", s.port, &settings);
    exercise(&*line).await;
    check_udp(&*line).await;
}
