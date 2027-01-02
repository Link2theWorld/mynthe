//! 走 QUIC 的两种加密解析，对着照标准写的假服务器。

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use hickory_proto::op::Message;
use hickory_proto::serialize::binary::BinDecodable;
use model::{Dest, Names, To};
use pool::{BoxFuture, Stream};
use quinn::crypto::rustls::QuicServerConfig;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use three::{Path, data_head, qpack, wire};
use tokio::net::UdpSocket;

use super::{TEST_CERT_NAME, cert_path, encode_msg, ns, reply_ips, test_hello};
use crate::{Checks, Resolver, Road, Whose};

const ANSWER: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));

/// 不管要去哪里，都送到本机的假服务器。`dead` 里的地址送到没人听的地方。
struct Lane {
    to: Mutex<SocketAddr>,
    dead: Vec<IpAddr>,
    opened: AtomicUsize,
    /// 服务器写成域名时，先查到这几个地址。
    first: Vec<IpAddr>,
}

impl Road for Lane {
    fn open<'a>(&'a self, _: To, _: &'a Dest) -> BoxFuture<'a, io::Result<Stream>> {
        Box::pin(async { Err(io::ErrorKind::Unsupported.into()) })
    }

    fn ask<'a>(&'a self, _: To, _: &'a Dest, query: Bytes) -> BoxFuture<'a, io::Result<Bytes>> {
        Box::pin(async move {
            let asked = Message::from_bytes(&query).unwrap();
            Ok(encode_msg(&reply_ips(&asked, &self.first, 600)))
        })
    }

    fn packets<'a>(&'a self, _: To, to: &'a Dest) -> BoxFuture<'a, io::Result<Path>> {
        Box::pin(async move {
            self.opened.fetch_add(1, Ordering::SeqCst);
            let dead = to.host.ip().is_some_and(|ip| self.dead.contains(&ip));
            let to = if dead { ([127, 0, 0, 1], 9).into() } else { *self.to.lock().unwrap() };
            Path::own(UdpSocket::bind("127.0.0.1:0").await?, to)
        })
    }

    fn system(&self) -> Vec<SocketAddr> {
        Vec::new()
    }
}

fn frame(kind: u64, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    wire::put_number(&mut out, kind);
    wire::put_sized(&mut out, body);
    out
}

fn answer(query: &[u8]) -> Bytes {
    assert_eq!(query[..2], [0, 0], "编号要填 0");
    encode_msg(&reply_ips(&Message::from_bytes(query).unwrap(), &[ANSWER], 0))
}

/// 两种协议都会的假服务器。丢掉返回的东西，它就一声不吭地没了。
fn server() -> quinn::Endpoint {
    let chain = CertificateDer::pem_file_iter(cert_path("good.pem")).unwrap();
    let chain = chain.collect::<Result<_, _>>().unwrap();
    let key = PrivateKeyDer::from_pem_file(cert_path("good.key")).unwrap();
    #[expect(deprecated, reason = "测试用不着抗量子的密钥交换")]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let tls = rustls::ServerConfig::builder_with_provider(provider);
    let tls = tls.with_protocol_versions(&[&rustls::version::TLS13]).unwrap();
    let mut tls = tls.with_no_client_auth().with_single_cert(chain, key).unwrap();
    tls.alpn_protocols = vec![b"h3".to_vec(), b"doq".to_vec()];
    let tls = QuicServerConfig::try_from(tls).unwrap();
    let config = quinn::ServerConfig::with_crypto(Arc::new(tls));
    let door = quinn::Endpoint::server(config, "127.0.0.1:0".parse().unwrap()).unwrap();
    let listen = door.clone();
    tokio::spawn(async move {
        while let Some(caller) = listen.accept().await {
            let Ok(quic) = caller.await else { continue };
            tokio::spawn(serve(quic));
        }
    });
    door
}

async fn serve(quic: quinn::Connection) {
    let data = quic.handshake_data().unwrap();
    let data = data.downcast::<quinn::crypto::rustls::HandshakeData>().unwrap();
    let http = data.protocol.as_deref() == Some(b"h3");
    while let Ok((mut send, mut recv)) = quic.accept_bi().await {
        let asked = recv.read_to_end(1 << 16).await.unwrap();
        let reply = if http {
            // 头在前面，后面整个就是问题。
            let mut r = hello::wire::Reader::new(&asked);
            assert_eq!(wire::number(&mut r), Some(1));
            let head = qpack::unpack(wire::sized(&mut r).unwrap()).unwrap();
            let find = |name: &str| {
                let found = head.iter().find(|(n, _)| **n == *name.as_bytes()).unwrap();
                String::from_utf8(found.1.to_vec()).unwrap()
            };
            assert_eq!((&*find(":method"), &*find(":path")), ("POST", "/dns-query?x=1"));
            assert_eq!(find(":authority"), format!("{TEST_CERT_NAME}:8443"));
            assert_eq!(wire::number(&mut r), Some(0));
            let body = answer(wire::sized(&mut r).unwrap());
            [frame(1, &qpack::pack(&[(":status", b"200")])), data_head(body.len()), body.into()]
                .concat()
        } else {
            let length = usize::from(u16::from_be_bytes([asked[0], asked[1]]));
            assert_eq!(length, asked.len() - 2);
            let body = answer(&asked[2..]);
            [&(body.len() as u16).to_be_bytes()[..], &body].concat()
        };
        send.write_all(&reply).await.unwrap();
        let _ = send.finish();
    }
}

fn lane(to: SocketAddr, dead: &[[u8; 4]], first: &[[u8; 4]]) -> Arc<Lane> {
    let ips = |list: &[[u8; 4]]| list.iter().map(|ip| IpAddr::from(*ip)).collect();
    let (to, opened) = (Mutex::new(to), AtomicUsize::new(0));
    Arc::new(Lane { to, dead: ips(dead), opened, first: ips(first) })
}

fn resolver(lane: &Arc<Lane>, address: &str) -> Resolver {
    let spec = Names {
        first: vec!["boot".into()],
        ask: vec!["q".into()],
        server: vec![ns("boot", "udp://10.0.0.2:53"), ns("q", address)],
        ..Names::empty()
    };
    Resolver::build(spec, Checks::default(), lane.clone(), test_hello(), None).unwrap()
}

fn both() -> [String; 2] {
    [format!("h3://{TEST_CERT_NAME}:8443/dns-query?x=1"), format!("quic://{TEST_CERT_NAME}")]
}

#[tokio::test(flavor = "multi_thread")]
async fn one_connection_answers_many() {
    for address in both() {
        let server = server();
        let lane = lane(server.local_addr().unwrap(), &[], &[[10, 0, 0, 3]]);
        let r = resolver(&lane, &address);
        for name in ["a.example", "b.example", "c.example"] {
            assert_eq!(&*r.find(name, Whose::Target).await.unwrap(), &[ANSWER], "{address}");
        }
        assert_eq!(lane.opened.load(Ordering::SeqCst), 1);
    }
}

/// 服务器没打招呼就不见了（重新启动、换了网络），下一次查照样要查得到，不能等到超时。
#[tokio::test(flavor = "multi_thread")]
async fn a_silent_connection_is_replaced() {
    for address in both() {
        let old = server();
        let lane = lane(old.local_addr().unwrap(), &[], &[[10, 0, 0, 3]]);
        let r = resolver(&lane, &address);
        assert_eq!(&*r.find("a.example", Whose::Target).await.unwrap(), &[ANSWER]);
        // 旧的那条路从此没有声音：换到一个不收包的地方，再把它停掉。
        old.rebind(std::net::UdpSocket::bind("127.0.0.1:0").unwrap()).unwrap();
        let new = server();
        *lane.to.lock().unwrap() = new.local_addr().unwrap();
        let start = Instant::now();
        assert_eq!(&*r.find("b.example", Whose::Target).await.unwrap(), &[ANSWER], "{address}");
        assert!(start.elapsed() < Duration::from_secs(4), "{:?}", start.elapsed());
        assert_eq!(lane.opened.load(Ordering::SeqCst), 2);
    }
}

/// 服务器有两个地址，头一个不通就试第二个。
#[tokio::test(flavor = "multi_thread")]
async fn a_dead_address_is_passed_over() {
    for address in both() {
        let server = server();
        let first = [[10, 0, 0, 3], [10, 0, 0, 4]];
        let lane = lane(server.local_addr().unwrap(), &first[..1], &first);
        let r = resolver(&lane, &address);
        assert_eq!(&*r.find("a.example", Whose::Target).await.unwrap(), &[ANSWER], "{address}");
    }
}
