//! 服务端集成测试公共脚手架：动态生成测试证书、模拟 `run` 转发和测速目标。

mod cover;
pub mod exercise;
mod hy2;
mod limits;
mod naive;
mod strangers;

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use boring::asn1::{Asn1Integer, Asn1Time};
use boring::bn::BigNum;
use boring::ec::{EcGroup, EcKey};
use boring::hash::MessageDigest;
use boring::nid::Nid;
use boring::pkey::{PKey, Private};
use boring::x509::extension::{
    BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAlternativeName,
};
use boring::x509::{X509, X509NameBuilder};
use line::{BoxFuture, Dial, Line, Parts as LineParts};
use model::{Dest, Host, Secret, ServeSpec, User};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::{Arrival, Door, Inbox, Parts as ServeParts};

pub const TEST_NAME: &str = "test.example";

/// 临时目录里的测试证书包，丢掉自动清理。
pub struct CertBundle {
    dir: PathBuf,
    pub root_pem: Vec<u8>,
    pub root_path: String,
    pub cert_path: String,
    pub key_path: String,
}

impl Drop for CertBundle {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn new_ec_key() -> PKey<Private> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    let ec = EcKey::generate(&group).unwrap();
    PKey::from_ec_key(ec).unwrap()
}

fn make_name(cn: &str) -> boring::x509::X509Name {
    let mut b = X509NameBuilder::new().unwrap();
    b.append_entry_by_text("CN", cn).unwrap();
    b.build()
}

fn make_serial(n: u32) -> Asn1Integer {
    BigNum::from_u32(n).unwrap().to_asn1_integer().unwrap()
}

fn now_unix() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64
}

fn sign_cert(
    cn: &str,
    ca_cert: &X509,
    ca_key: &PKey<Private>,
    not_before_offset: i64,
    not_after_offset: i64,
    serial: u32,
) -> (Vec<u8>, Vec<u8>) {
    let key = new_ec_key();
    let mut b = X509::builder().unwrap();
    b.set_version(2).unwrap();
    b.set_serial_number(&make_serial(serial)).unwrap();
    let name = make_name(cn);
    b.set_subject_name(&name).unwrap();
    b.set_issuer_name(ca_cert.subject_name()).unwrap();
    b.set_pubkey(&key).unwrap();
    let now = now_unix();
    b.set_not_before(&Asn1Time::from_unix(now + not_before_offset).unwrap()).unwrap();
    b.set_not_after(&Asn1Time::from_unix(now + not_after_offset).unwrap()).unwrap();
    b.append_extension(&BasicConstraints::new().build().unwrap()).unwrap();
    b.append_extension(&KeyUsage::new().digital_signature().build().unwrap()).unwrap();
    b.append_extension(&ExtendedKeyUsage::new().server_auth().build().unwrap()).unwrap();
    let ctx = b.x509v3_context(Some(ca_cert), None);
    let san = SubjectAlternativeName::new().dns(cn).build(&ctx).unwrap();
    b.append_extension(&san).unwrap();
    b.sign(ca_key, MessageDigest::sha256()).unwrap();
    let leaf = b.build();
    let mut chain = leaf.to_pem().unwrap();
    chain.extend_from_slice(&ca_cert.to_pem().unwrap());
    let key_pem = key.private_key_to_pem_pkcs8().unwrap();
    (chain, key_pem)
}

/// 要写进设置里，反斜杠在 TOML 里有别的意思。Windows 也认正斜杠。
fn slashes(path: &std::path::Path) -> String {
    path.to_str().unwrap().replace('\\', "/")
}

impl CertBundle {
    pub fn generate() -> Self {
        static SEQ: AtomicU32 = AtomicU32::new(1);
        let id = format!(
            "mynthe-serve-test-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        );
        let dir = std::env::temp_dir().join(id);
        std::fs::create_dir_all(&dir).unwrap();

        let ca_key = new_ec_key();
        let mut ca = X509::builder().unwrap();
        ca.set_version(2).unwrap();
        ca.set_serial_number(&make_serial(1)).unwrap();
        let ca_name = make_name("mynthe serve test root");
        ca.set_subject_name(&ca_name).unwrap();
        ca.set_issuer_name(&ca_name).unwrap();
        ca.set_pubkey(&ca_key).unwrap();
        let now = now_unix();
        ca.set_not_before(&Asn1Time::from_unix(now - 3600).unwrap()).unwrap();
        ca.set_not_after(&Asn1Time::from_unix(now + 86400 * 365).unwrap()).unwrap();
        ca.append_extension(&BasicConstraints::new().critical().ca().build().unwrap()).unwrap();
        ca.append_extension(&KeyUsage::new().critical().key_cert_sign().build().unwrap()).unwrap();
        ca.sign(&ca_key, MessageDigest::sha256()).unwrap();
        let ca_cert = ca.build();
        let root_pem = ca_cert.to_pem().unwrap();

        let (chain, key_pem) = sign_cert(TEST_NAME, &ca_cert, &ca_key, -3600, 86400 * 30, 2);
        let root_path = dir.join("root.pem");
        let cert_path = dir.join("good.pem");
        let key_path = dir.join("good.key");
        std::fs::write(&root_path, &root_pem).unwrap();
        std::fs::write(&cert_path, &chain).unwrap();
        std::fs::write(&key_path, &key_pem).unwrap();

        Self {
            dir,
            root_pem,
            root_path: slashes(&root_path),
            cert_path: slashes(&cert_path),
            key_path: slashes(&key_path),
        }
    }
}

pub struct LoopbackDial;

impl Dial for LoopbackDial {
    fn tcp<'a>(&'a self, to: &'a Dest) -> BoxFuture<'a, io::Result<TcpStream>> {
        Box::pin(async move {
            let ip = self.resolve(&to.host).await?;
            let stream = TcpStream::connect((ip, to.port)).await?;
            stream.set_nodelay(true)?;
            Ok(stream)
        })
    }

    fn resolve<'a>(&'a self, host: &'a Host) -> BoxFuture<'a, io::Result<IpAddr>> {
        Box::pin(async move {
            match host.ip() {
                Some(ip) if ip.is_loopback() => Ok(ip),
                _ => Err(io::Error::other("测试拨号只允许 127.0.0.1")),
            }
        })
    }

    fn udp(&self, _to: SocketAddr) -> io::Result<UdpSocket> {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0")?;
        socket.set_nonblocking(true)?;
        UdpSocket::from_std(socket)
    }
}

pub fn build_client_line(kind: &str, port: u16, settings: &str, root_pem: &[u8]) -> Arc<dyn Line> {
    let parts = LineParts {
        kind: kind.into(),
        server: Dest::new(Host::V4(Ipv4Addr::LOCALHOST), port),
        settings: toml::from_str(settings).unwrap(),
        dial: Arc::new(LoopbackDial),
        hello: Arc::new(hello::Hello::load(Some(root_pem.to_vec())).unwrap()),
    };
    line::build(parts).unwrap()
}

pub fn build_door(
    kind: &str,
    users: Vec<(&str, &str)>,
    connections: usize,
    settings: &str,
) -> Result<Arc<dyn Door>, crate::ServeError> {
    crate::build(door_parts(kind, users, connections, settings))
}

pub fn door_parts(
    kind: &str,
    users: Vec<(&str, &str)>,
    connections: usize,
    settings: &str,
) -> ServeParts {
    let spec = ServeSpec {
        name: "test".into(),
        kind: kind.into(),
        address: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        users: users
            .into_iter()
            .map(|(n, p)| User { name: n.into(), password: Secret::new(p.into()) })
            .collect(),
        connections,
        allow_private: true,
        settings: toml::from_str(settings).unwrap(),
    };
    ServeParts { spec, dial: Arc::new(LoopbackDial) }
}

/// 模拟 `run` 消费 `Inbox`：把 `Arrival::Stream` 接到本地目标，把 `Arrival::Datagrams` 接到本地 UDP。
pub fn spawn_inbox() -> (Inbox, JoinHandle<()>) {
    let (tx, mut rx) = mpsc::channel::<Arrival>(128);
    let handle = tokio::spawn(async move {
        while let Some(arrival) = rx.recv().await {
            match arrival {
                Arrival::Stream { seat, to, mut stream, answer, .. } => {
                    tokio::spawn(async move {
                        let _seat = seat;
                        let Ok(mut target) = LoopbackDial.tcp(&to).await else {
                            answer.tell(false);
                            return;
                        };
                        answer.tell(true);
                        let _ = tokio::io::copy_bidirectional(&mut stream, &mut target).await;
                    });
                }
                Arrival::Datagrams { seat, channel, .. } => {
                    tokio::spawn(async move {
                        let _seat = seat;
                        let Ok(sock) = UdpSocket::bind("127.0.0.1:0").await else { return };
                        let sock = Arc::new(sock);
                        let up = sock.clone();
                        let ch_up = channel.clone();
                        let t1 = tokio::spawn(async move {
                            while let Ok((to, data)) = ch_up.recv().await {
                                if let Some(ip) = to.host.ip() {
                                    let _ = up.send_to(&data, (ip, to.port)).await;
                                }
                            }
                        });
                        let mut buf = vec![0u8; 65536];
                        while let Ok((n, from)) = spare::hear(&sock, &mut buf).await {
                            let dest = Dest::from(from);
                            if channel.send(&dest, buf[..n].to_vec().into()).await.is_err() {
                                break;
                            }
                        }
                        t1.abort();
                    });
                }
                Arrival::Ping { ping, .. } => ping.answer_as_self(),
            }
        }
    });
    (tx, handle)
}

pub fn pattern(at: usize) -> u8 {
    (at.wrapping_mul(31) ^ (at >> 11)) as u8
}

/// 测试 TCP 目标：`E` 回显，`D`+u64 下载，`U`+u64 上传校验后回 `!`，`H` 读到 EOF 后回总字节数。
pub async fn tcp_target() -> Dest {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut conn, _)) = listener.accept().await {
            tokio::spawn(async move {
                let Ok(cmd) = conn.read_u8().await else { return };
                match cmd {
                    b'E' => {
                        let (mut r, mut w) = conn.split();
                        let _ = tokio::io::copy(&mut r, &mut w).await;
                        let _ = w.shutdown().await;
                    }
                    b'D' => {
                        let Ok(total) = conn.read_u64().await else { return };
                        let total = total as usize;
                        let mut at = 0;
                        while at < total {
                            let n = (total - at).min(1 << 16);
                            let block: Vec<u8> = (at..at + n).map(pattern).collect();
                            if conn.write_all(&block).await.is_err() {
                                return;
                            }
                            at += n;
                        }
                        let _ = conn.shutdown().await;
                    }
                    b'U' => {
                        let Ok(total) = conn.read_u64().await else { return };
                        let total = total as usize;
                        let (mut at, mut buf) = (0, vec![0u8; 1 << 16]);
                        while at < total {
                            let Ok(n) = conn.read(&mut buf).await else { return };
                            if n == 0
                                || buf[..n].iter().enumerate().any(|(i, b)| *b != pattern(at + i))
                            {
                                return;
                            }
                            at += n;
                        }
                        let _ = conn.write_all(b"!").await;
                    }
                    b'H' => {
                        let mut all = Vec::new();
                        if conn.read_to_end(&mut all).await.is_ok() {
                            let _ = conn.write_u64(all.len() as u64).await;
                            let _ = conn.shutdown().await;
                        }
                    }
                    _ => {}
                }
            });
        }
    });
    addr.into()
}

pub async fn udp_target() -> Dest {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65_536];
        while let Ok((n, from)) = spare::hear(&sock, &mut buf).await {
            let _ = sock.send_to(&buf[..n], from).await;
        }
    });
    addr.into()
}

pub async fn within<F: std::future::Future>(f: F) -> F::Output {
    tokio::time::timeout(Duration::from_secs(20), f).await.expect("等待超时")
}
