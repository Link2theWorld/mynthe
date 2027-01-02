//! 测试用的公用夹具：在内存里现签一套证书（根、正常、过期、错域名、自签）、本机拨号口、
//! 本地 TLS 1.3 后备网站、测试目标与简易转发泵。
#![allow(dead_code)]

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use boring::asn1::{Asn1Integer, Asn1Time};
use boring::bn::BigNum;
use boring::ec::{EcGroup, EcKey};
use boring::hash::MessageDigest;
use boring::nid::Nid;
use boring::pkey::{PKey, Private};
use boring::ssl::{AlpnError, AlpnProtocolList, SslAcceptor, SslMethod, SslVersion};
use boring::x509::extension::{
    BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAlternativeName,
};
use boring::x509::{X509, X509NameBuilder};
use line::{BoxFuture, Dial};
use model::{Dest, Host};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;

use crate::{Arrival, Door, Inbox};

pub const TEST_NAME: &str = "test.example";
pub const COVER_HTTP_REPLY: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 14\r\nConnection: close\r\n\r\nhello reality\n";

pub struct TestCerts {
    pub dir: PathBuf,
    pub ca_pem: Vec<u8>,
    pub ca_path: PathBuf,
    pub good_cert: PathBuf,
    pub good_key: PathBuf,
    pub alt_cert: PathBuf,
    pub alt_key: PathBuf,
    pub expired_cert: PathBuf,
    pub expired_key: PathBuf,
    pub other_cert: PathBuf,
    pub other_key: PathBuf,
    pub self_cert: PathBuf,
    pub self_key: PathBuf,
}

pub fn certs() -> &'static TestCerts {
    static CERTS: OnceLock<TestCerts> = OnceLock::new();
    CERTS.get_or_init(make_certs)
}

fn ec_key() -> PKey<Private> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    let ec = EcKey::generate(&group).unwrap();
    PKey::from_ec_key(ec).unwrap()
}

fn name_cn(cn: &str) -> boring::x509::X509Name {
    let mut b = X509NameBuilder::new().unwrap();
    b.append_entry_by_text("CN", cn).unwrap();
    b.build()
}

fn serial(n: u32) -> Asn1Integer {
    BigNum::from_u32(n).unwrap().to_asn1_integer().unwrap()
}

fn make_ca() -> (X509, PKey<Private>) {
    let key = ec_key();
    let mut b = X509::builder().unwrap();
    b.set_version(2).unwrap();
    b.set_serial_number(&serial(1)).unwrap();
    let subject = name_cn("mynthe test root");
    b.set_subject_name(&subject).unwrap();
    b.set_issuer_name(&subject).unwrap();
    b.set_pubkey(&key).unwrap();
    b.set_not_before(&Asn1Time::from_unix(1_700_000_000).unwrap()).unwrap();
    b.set_not_after(&Asn1Time::from_unix(2_100_000_000).unwrap()).unwrap();
    b.append_extension(&BasicConstraints::new().critical().ca().build().unwrap()).unwrap();
    b.append_extension(&KeyUsage::new().critical().key_cert_sign().build().unwrap()).unwrap();
    b.sign(&key, MessageDigest::sha256()).unwrap();
    (b.build(), key)
}

fn sign_leaf(
    ca: Option<(&X509, &PKey<Private>)>,
    dns: &str,
    id: u32,
    from: i64,
    to: i64,
) -> (Vec<u8>, Vec<u8>) {
    let key = ec_key();
    let mut b = X509::builder().unwrap();
    b.set_version(2).unwrap();
    b.set_serial_number(&serial(id)).unwrap();
    let subject = name_cn(dns);
    b.set_subject_name(&subject).unwrap();
    b.set_issuer_name(ca.map_or(&subject, |(c, _)| c.subject_name())).unwrap();
    b.set_pubkey(&key).unwrap();
    b.set_not_before(&Asn1Time::from_unix(from).unwrap()).unwrap();
    b.set_not_after(&Asn1Time::from_unix(to).unwrap()).unwrap();
    b.append_extension(&BasicConstraints::new().build().unwrap()).unwrap();
    b.append_extension(&KeyUsage::new().digital_signature().build().unwrap()).unwrap();
    b.append_extension(&ExtendedKeyUsage::new().server_auth().build().unwrap()).unwrap();
    let san = {
        let ctx = b.x509v3_context(ca.map(|(c, _)| c.as_ref()), None);
        SubjectAlternativeName::new().dns(dns).build(&ctx).unwrap()
    };
    b.append_extension(&san).unwrap();
    let signer = ca.map_or(&key, |(_, k)| k);
    b.sign(signer, MessageDigest::sha256()).unwrap();
    let leaf = b.build();
    let mut pem = leaf.to_pem().unwrap();
    if let Some((ca_cert, _)) = ca {
        pem.extend_from_slice(&ca_cert.to_pem().unwrap());
    }
    let key_pem = key.private_key_to_pem_pkcs8().unwrap();
    (pem, key_pem)
}

fn make_certs() -> TestCerts {
    let dir = std::env::temp_dir().join(format!("mynthe-serve-certs-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let (ca, ca_key) = make_ca();
    let ca_pem = ca.to_pem().unwrap();
    // 这些路径要写进设置里，反斜杠在 TOML 里有别的意思。Windows 也认正斜杠。
    let at = |name: &str| PathBuf::from(format!("{}/{name}", dir.display()).replace('\\', "/"));
    let ca_path = at("ca.pem");
    std::fs::write(&ca_path, &ca_pem).unwrap();

    let write_pair = |name: &str, (c, k): (Vec<u8>, Vec<u8>)| {
        let cp = at(&format!("{name}.pem"));
        let kp = at(&format!("{name}.key"));
        std::fs::write(&cp, c).unwrap();
        std::fs::write(&kp, k).unwrap();
        (cp, kp)
    };

    let (good_cert, good_key) = write_pair(
        "good",
        sign_leaf(Some((&ca, &ca_key)), TEST_NAME, 2, 1_700_000_000, 2_100_000_000),
    );
    let (alt_cert, alt_key) = write_pair(
        "alt",
        sign_leaf(Some((&ca, &ca_key)), TEST_NAME, 3, 1_700_000_000, 2_100_000_000),
    );
    let (expired_cert, expired_key) = write_pair(
        "expired",
        sign_leaf(Some((&ca, &ca_key)), TEST_NAME, 4, 1_577_836_800, 1_609_459_200),
    );
    let (other_cert, other_key) = write_pair(
        "other",
        sign_leaf(Some((&ca, &ca_key)), "other.example", 5, 1_700_000_000, 2_100_000_000),
    );
    let (self_cert, self_key) =
        write_pair("self", sign_leaf(None, TEST_NAME, 6, 1_700_000_000, 2_100_000_000));

    TestCerts {
        dir,
        ca_pem,
        ca_path,
        good_cert,
        good_key,
        alt_cert,
        alt_key,
        expired_cert,
        expired_key,
        other_cert,
        other_key,
        self_cert,
        self_key,
    }
}

/// 只连 127.0.0.1 的测试拨号口。
pub struct LocalDial;

impl Dial for LocalDial {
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
                _ => Ok(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            }
        })
    }

    fn udp(&self, _to: SocketAddr) -> io::Result<UdpSocket> {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0")?;
        socket.set_nonblocking(true)?;
        UdpSocket::from_std(socket)
    }
}

pub fn local_dial() -> Arc<dyn Dial> {
    Arc::new(LocalDial)
}

pub fn b64url(bytes: &[u8]) -> String {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let a = usize::from(chunk[0]);
        let b = usize::from(*chunk.get(1).unwrap_or(&0));
        let c = usize::from(*chunk.get(2).unwrap_or(&0));
        let n = (a << 16) | (b << 8) | c;
        out.push(TABLE[(n >> 18) & 63] as char);
        out.push(TABLE[(n >> 12) & 63] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(n >> 6) & 63] as char);
        }
        if chunk.len() > 2 {
            out.push(TABLE[n & 63] as char);
        }
    }
    out
}

/// 生成一对 X25519 私钥和公钥（43 字符 base64url），和 `xray x25519` 格式一致。
pub fn x25519_pair() -> (String, String) {
    let mut priv_raw = [0u8; 32];
    hello::random(&mut priv_raw).unwrap();
    let key = hello::tls13::share::X25519Key::from_raw(&priv_raw).unwrap();
    let pub_raw = key.public().unwrap();
    (b64url(&priv_raw), b64url(&pub_raw))
}

/// 在本机起一个真 TLS 1.3 HTTPS 后备网站（可用来当 REALITY 的 `cover` 或内层 HTTPS 测试目标）。
pub async fn start_https_cover(big_body: Option<usize>) -> u16 {
    let c = certs();
    let mut builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
    builder.set_min_proto_version(Some(SslVersion::TLS1_3)).unwrap();
    builder.set_session_cache_mode(boring::ssl::SslSessionCacheMode::SERVER);
    let chain = X509::stack_from_pem(&std::fs::read(&c.good_cert).unwrap()).unwrap();
    builder.set_certificate(&chain[0]).unwrap();
    for extra in chain.into_iter().skip(1) {
        builder.add_extra_chain_cert(extra).unwrap();
    }
    let key = PKey::private_key_from_pem(&std::fs::read(&c.good_key).unwrap()).unwrap();
    builder.set_private_key(&key).unwrap();
    let alpn = AlpnProtocolList::new(&[b"http/1.1"]).unwrap();
    builder.set_alpn_protocol_list_callback(move |_, offered| {
        alpn.select_list_preferred(offered).ok_or(AlpnError::NOACK)
    });
    let acceptor = Arc::new(builder.build());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((conn, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = tokio_boring::accept(&acceptor, conn).await else { return };
                let mut req = Vec::new();
                let mut buf = [0u8; 1024];
                while !req.windows(4).any(|w| w == b"\r\n\r\n") && req.len() < 8192 {
                    match tls.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => req.extend_from_slice(&buf[..n]),
                    }
                }
                if req.starts_with(b"POST /echo ") {
                    // 把后续所有收到的字节原样回给客户端，用于测内层 TLS 1.3 双向大流量脱壳。
                    let _ = tls.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await;
                    let _ = tls.flush().await;
                    let mut buf = vec![0u8; 32_768];
                    loop {
                        match tls.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if tls.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                    let _ = tls.shutdown().await;
                    return;
                }
                if let Some(total) = big_body
                    && req.starts_with(b"GET /big ")
                {
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {total}\r\nConnection: close\r\n\r\n"
                    );
                    if tls.write_all(head.as_bytes()).await.is_err() {
                        return;
                    }
                    let chunk = vec![7u8; 65_536];
                    let mut left = total;
                    while left > 0 {
                        let n = left.min(chunk.len());
                        if tls.write_all(&chunk[..n]).await.is_err() {
                            return;
                        }
                        left -= n;
                    }
                    let _ = tls.shutdown().await;
                    return;
                }
                let _ = tls.write_all(COVER_HTTP_REPLY).await;
                let _ = tls.shutdown().await;
            });
        }
    });
    port
}

/// 起一个 `Door`，访客要的都接到 127.0.0.1 上。
pub async fn start_door_relay(door: Arc<dyn Door>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let inbox = relay();
    tokio::spawn(async move {
        while let Ok((conn, from)) = listener.accept().await {
            let (door, inbox) = (door.clone(), inbox.clone());
            tokio::spawn(async move { door.tcp(conn, from, inbox).await });
        }
    });
    port
}

/// 模拟 `run`：把访客要的都接到 127.0.0.1 上。
pub fn relay() -> Inbox {
    let (tx, mut rx) = mpsc::channel::<Arrival>(128);
    tokio::spawn(async move {
        while let Some(arrival) = rx.recv().await {
            match arrival {
                Arrival::Stream { seat, to, mut stream, answer, .. } => {
                    tokio::spawn(async move {
                        let _seat = seat;
                        let Ok(mut target) = TcpStream::connect(("127.0.0.1", to.port)).await
                        else {
                            answer.tell(false);
                            return;
                        };
                        let _ = target.set_nodelay(true);
                        answer.tell(true);
                        let _ = tokio::io::copy_bidirectional(&mut stream, &mut target).await;
                    });
                }
                Arrival::Datagrams { seat, channel, .. } => {
                    tokio::spawn(async move {
                        let _seat = seat;
                        let Ok(sock) = UdpSocket::bind("127.0.0.1:0").await else { return };
                        let sock = Arc::new(sock);
                        let s_recv = sock.clone();
                        let ch_send = channel.clone();
                        // 都接到本机了，回来时还要写成他原来问的那个地址。
                        let asked = Arc::new(Mutex::new(HashMap::new()));
                        let names = asked.clone();
                        let up = tokio::spawn(async move {
                            while let Ok((to, data)) = channel.recv().await {
                                let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, to.port));
                                names.lock().unwrap().insert(addr.port(), to);
                                if sock.send_to(&data, addr).await.is_err() {
                                    break;
                                }
                            }
                        });
                        let mut buf = vec![0u8; 65_536];
                        while let Ok((n, from)) = spare::hear(&s_recv, &mut buf).await {
                            let dest = asked.lock().unwrap().get(&from.port()).cloned();
                            let dest = dest.unwrap_or_else(|| from.into());
                            if ch_send
                                .send(&dest, bytes::Bytes::copy_from_slice(&buf[..n]))
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                        up.abort();
                    });
                }
                Arrival::Ping { ping, .. } => ping.answer_as_self(),
            }
        }
    });
    tx
}

pub fn pattern(at: usize) -> u8 {
    (at.wrapping_mul(31) ^ (at >> 11)) as u8
}

/// 测试 TCP 目标：`E` 回显，`D`+u64 下载，`U`+u64 上传校验。
pub async fn start_tcp_target() -> Dest {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut conn, _)) = listener.accept().await {
            tokio::spawn(async move {
                let _ = conn.set_nodelay(true);
                let Ok(cmd) = conn.read_u8().await else { return };
                match cmd {
                    b'E' => {
                        let (mut r, mut w) = conn.split();
                        let _ = tokio::io::copy(&mut r, &mut w).await;
                        let _ = w.shutdown().await;
                    }
                    b'D' => {
                        let Ok(total) = conn.read_u64().await else { return };
                        let total = usize::try_from(total).unwrap();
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
                        let total = usize::try_from(total).unwrap();
                        let (mut at, mut buf) = (0, vec![0; 1 << 16]);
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
                    _ => {}
                }
            });
        }
    });
    addr.into()
}

pub async fn start_talker() -> Dest {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut conn, _)) = listener.accept().await {
            tokio::spawn(async move {
                if conn.write_all(b"hello").await.is_err() {
                    return;
                }
                let (mut r, mut w) = conn.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    addr.into()
}

pub async fn start_udp_echo() -> Dest {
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

pub use spare::port as free_port;

pub async fn wait_tcp(port: u16) {
    let start = Instant::now();
    while TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await.is_err() {
        assert!(start.elapsed() < Duration::from_secs(10), "端口未启动");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

/// 外部测试进程（如官方 `xray`），丢掉就停。
pub struct Proc {
    child: Child,
    folder: PathBuf,
}

impl Proc {
    pub fn start_xray(config_json: &str) -> Self {
        let folder = std::env::temp_dir().join(format!(
            "mynthe-xray-{}-{}",
            std::process::id(),
            free_port()
        ));
        std::fs::create_dir_all(&folder).unwrap();
        let file = folder.join("config.json");
        std::fs::write(&file, config_json).unwrap();
        let log = || {
            if std::env::var_os("XRAY_LOG").is_some() { Stdio::inherit() } else { Stdio::null() }
        };
        let child = Command::new("xray")
            .args(["run", "-c", file.to_str().unwrap()])
            .stdout(log())
            .stderr(log())
            .spawn()
            .expect("找不到 xray");
        Self { child, folder }
    }

    /// 官方 2Simple 客户端，在 `socks` 上开本机 SOCKS5。
    pub fn start_2simple_client(server: u16, socks: u16, password: &str) -> Self {
        let id = format!("mynthe-2simple-client-{}-{}", std::process::id(), free_port());
        let folder = std::env::temp_dir().join(id);
        std::fs::create_dir_all(&folder).unwrap();
        // 它只认 DER 格式的根证书。
        let root = X509::from_pem(&certs().ca_pem).unwrap().to_der().unwrap();
        let root_path = folder.join("ca.der");
        std::fs::write(&root_path, root).unwrap();
        let log = || {
            if std::env::var_os("CLIENT_LOG").is_some() { Stdio::inherit() } else { Stdio::null() }
        };
        let (server, socks) = (format!("127.0.0.1:{server}"), format!("127.0.0.1:{socks}"));
        let child = Command::new("2simple")
            .args(["client", "-server", &server, "-name", TEST_NAME, "-listen", &socks])
            .args(["-udp", "off"])
            .env("TS_PASSWORD", password)
            .env("TS_TEST_CA", &root_path)
            .stdout(log())
            .stderr(log())
            .spawn()
            .expect("找不到 2simple");
        Self { child, folder }
    }
}

impl Drop for Proc {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.folder);
    }
}
