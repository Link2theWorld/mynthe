//! 组网全套测试夹具：密钥生成、本地测试拨号口、端口分配、回声服务与状态等待。

mod direct;
mod nat;
mod relay_meet;
mod security;
mod sim_net;
mod start;
mod xray_bench;

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use boringtun::x25519::{PublicKey, StaticSecret};
use line::{BoxFuture, Dial};
use model::{Dest, Host, MeshPeer, MeshSpec, Net, Secret};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

use crate::{Arrival, Arrivals, Mesh, Parts, Path};

pub fn encode_key(bytes: &[u8; 32]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(44);
    let (mut bits, mut have) = (0u32, 0u32);
    for &b in bytes {
        bits = (bits << 8) | u32::from(b);
        have += 8;
        while have >= 6 {
            have -= 6;
            out.push(char::from(TABLE[((bits >> have) & 0x3f) as usize]));
        }
    }
    if have > 0 {
        out.push(char::from(TABLE[((bits << (6 - have)) & 0x3f) as usize]));
    }
    out.push('=');
    out
}

pub fn keypair(seed: u8) -> (String, String, [u8; 32], [u8; 32]) {
    let mut raw = [seed; 32];
    raw[0] &= 248;
    raw[31] = (raw[31] & 127) | 64;
    let sec = StaticSecret::from(raw);
    let pubk = PublicKey::from(&sec);
    (encode_key(&sec.to_bytes()), encode_key(&pubk.to_bytes()), sec.to_bytes(), pubk.to_bytes())
}

pub use spare::port as free_port;

/// 仅连 127.0.0.1 的测试拨号口：支持把 `to.port()` 当作本地绑定端口（0 为系统挑）。
pub struct LocalDial;

impl Dial for LocalDial {
    fn tcp<'a>(&'a self, _to: &'a Dest) -> BoxFuture<'a, io::Result<TcpStream>> {
        Box::pin(async { Err(io::ErrorKind::Unsupported.into()) })
    }

    fn resolve<'a>(&'a self, host: &'a Host) -> BoxFuture<'a, io::Result<IpAddr>> {
        let ip = host.ip().unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
        Box::pin(async move { Ok(ip) })
    }

    fn udp(&self, to: SocketAddr) -> io::Result<UdpSocket> {
        let bind_ip: IpAddr = if to.is_ipv6() {
            std::net::Ipv6Addr::LOCALHOST.into()
        } else {
            Ipv4Addr::LOCALHOST.into()
        };
        let sock = std::net::UdpSocket::bind(SocketAddr::new(bind_ip, to.port()))?;
        sock.set_nonblocking(true)?;
        UdpSocket::from_std(sock)
    }
}

pub fn make_peer(
    name: &str,
    public: &str,
    nets: &[&str],
    endpoint: Option<String>,
    host: bool,
) -> MeshPeer {
    MeshPeer {
        name: name.into(),
        public: public.into(),
        shared: None,
        address: nets.iter().map(|s| Net::parse(s).unwrap()).collect(),
        endpoint: endpoint.map(Into::into),
        host,
    }
}

pub fn make_spec(
    name: &str,
    priv_key: &str,
    addrs: &[&str],
    port: u16,
    host: bool,
    peers: Vec<MeshPeer>,
) -> MeshSpec {
    MeshSpec {
        name: name.into(),
        key: Secret::new(priv_key.to_string()),
        address: addrs.iter().map(|s| s.parse().unwrap()).collect(),
        port,
        host,
        share: Vec::new(),
        open: Vec::new(),
        peer: peers,
    }
}

pub fn parts_local(spec: MeshSpec, locals: Vec<IpAddr>) -> Parts {
    Parts {
        spec,
        dial: Arc::new(LocalDial),
        bind: Arc::new(|port| LocalDial.udp(SocketAddr::new(Ipv4Addr::LOCALHOST.into(), port))),
        locals: Arc::new(move || locals.clone()),
    }
}

pub fn spawn_tcp_echo(mut arrivals: Arrivals) -> tokio::task::AbortHandle {
    tokio::spawn(async move {
        while let Some(arrival) = arrivals.next().await {
            if let Arrival::Tcp(knock) = arrival {
                tokio::spawn(async move {
                    if let Ok(mut s) = knock.accept().await {
                        let mut buf = vec![0u8; 32 * 1024];
                        loop {
                            match s.read(&mut buf).await {
                                Ok(0) | Err(_) => break,
                                Ok(n) => {
                                    if s.write_all(&buf[..n]).await.is_err() {
                                        break;
                                    }
                                }
                            }
                        }
                        let _ = s.shutdown().await;
                    }
                });
            }
        }
    })
    .abort_handle()
}

pub async fn start_echo_node(
    spec: MeshSpec,
    locals: Vec<IpAddr>,
) -> (Arc<Mesh>, tokio::task::AbortHandle) {
    let (m, arrivals) = Mesh::start(parts_local(spec, locals)).await.unwrap();
    let h = spawn_tcp_echo(arrivals);
    (m, h)
}

pub async fn wait_peer_path(mesh: &Mesh, name: &str, want: Path) {
    within(async {
        loop {
            if mesh.peers().iter().any(|p| &*p.name == name && p.path == want) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
}

pub async fn echo_bytes(mesh: &Mesh, dest: &str, len: usize) {
    use line::Line;
    let s = within(mesh.open(&Dest::parse(dest).unwrap())).await.unwrap();
    let data: Vec<u8> = (0..len).map(pattern).collect();
    let expected = data.clone();
    let (mut rd, mut wr) = tokio::io::split(s);
    let w = tokio::spawn(async move {
        wr.write_all(&data).await.unwrap();
        wr.shutdown().await.unwrap();
    });
    let mut got = Vec::new();
    within(rd.read_to_end(&mut got)).await.unwrap();
    w.await.unwrap();
    assert_eq!(got, expected);
}

pub async fn within<F: std::future::Future>(f: F) -> F::Output {
    tokio::time::timeout(Duration::from_secs(15), f).await.expect("等待超时")
}

pub fn pattern(at: usize) -> u8 {
    (at.wrapping_mul(31) ^ (at >> 11)) as u8
}
