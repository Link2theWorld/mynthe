//! `names` 测试共用脚手架：假 `Road`、可编程假 DNS 服务器（UDP/TCP/DoT/DoH/system）。

mod answer_fake;
mod quic;
mod resolve;
mod seal;
mod transport;
mod watch;

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use boring::ssl::{AlpnError, SslAcceptor, SslFiletype, SslMethod};
use bytes::Bytes;
use hello::Hello;
use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA, CNAME, SOA, TXT};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use hickory_proto::serialize::binary::{BinDecodable, BinEncodable, BinEncoder};
use model::{Dest, NameServer, Names, To};
use pool::{BoxFuture, Stream};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

use crate::{Checks, Resolver, Road};

pub(super) const TEST_CERT_NAME: &str = "test.example";

pub(super) fn cert_path(name: &str) -> PathBuf {
    let start = Path::new(env!("CARGO_MANIFEST_DIR"));
    start
        .ancestors()
        .map(|p| p.join("e2e/certs").join(name))
        .find(|p| p.exists())
        .unwrap_or_else(|| panic!("找不到测试证书 {name}，请先跑 bash e2e/make_certs.sh"))
}

pub(super) fn test_hello() -> Arc<Hello> {
    Arc::new(Hello::load(Some(std::fs::read(cert_path("root.pem")).unwrap())).unwrap())
}

pub(super) fn tls_acceptor(alpn: &'static [u8]) -> SslAcceptor {
    let mut tls = SslAcceptor::mozilla_modern(SslMethod::tls()).unwrap();
    tls.set_certificate_chain_file(cert_path("good.pem")).unwrap();
    tls.set_private_key_file(cert_path("good.key"), SslFiletype::PEM).unwrap();
    tls.set_alpn_select_callback(move |_, offered| {
        boring::ssl::select_next_proto(alpn, offered).ok_or(AlpnError::NOACK)
    });
    tls.build()
}

pub(super) type Handler = Arc<dyn Fn(&Message, usize) -> ReplyAction + Send + Sync>;

#[derive(Clone)]
pub(super) enum ReplyAction {
    /// 正常编码并回传报文。
    Message(Message),
    /// 故意发回指定原始字节（测乱码、编号错误、问题不对）。
    Raw(Bytes),
    /// 丢包（永不回复，等调用方超时）。
    Drop,
    /// 延迟一段时间再按动作处理。
    Delay(Duration, Box<ReplyAction>),
}

#[derive(Clone, Copy)]
pub(super) enum StreamMode {
    Tcp,
    Dot,
    Doh,
}

struct Endpoint {
    handler: Handler,
    mode: StreamMode,
    udp_calls: AtomicUsize,
    open_calls: AtomicUsize,
    stream_queries: AtomicUsize,
    /// 每收到这么多条流查询就主动断一次连接，用来测自动重连（0 表示不断）。
    drop_after: AtomicUsize,
}

/// 进程内假 `Road`，不占任何本机端口，可对每台假服务器独立设置行为和计数。
pub(super) struct FakeRoad {
    endpoints: Mutex<HashMap<SocketAddr, Arc<Endpoint>>>,
    system_addrs: Mutex<Vec<SocketAddr>>,
}

impl FakeRoad {
    pub(super) fn new() -> Arc<Self> {
        Arc::new(Self {
            endpoints: Mutex::new(HashMap::new()),
            system_addrs: Mutex::new(Vec::new()),
        })
    }

    pub(super) fn add(&self, addr: SocketAddr, mode: StreamMode, handler: Handler) {
        self.endpoints.lock().unwrap().insert(
            addr,
            Arc::new(Endpoint {
                handler,
                mode,
                udp_calls: AtomicUsize::new(0),
                open_calls: AtomicUsize::new(0),
                stream_queries: AtomicUsize::new(0),
                drop_after: AtomicUsize::new(0),
            }),
        );
    }

    pub(super) fn set_handler(&self, addr: SocketAddr, handler: Handler) {
        let mut map = self.endpoints.lock().unwrap();
        let old = map.get(&addr).unwrap();
        let updated = Arc::new(Endpoint {
            handler,
            mode: old.mode,
            udp_calls: AtomicUsize::new(old.udp_calls.load(Ordering::SeqCst)),
            open_calls: AtomicUsize::new(old.open_calls.load(Ordering::SeqCst)),
            stream_queries: AtomicUsize::new(old.stream_queries.load(Ordering::SeqCst)),
            drop_after: AtomicUsize::new(old.drop_after.load(Ordering::SeqCst)),
        });
        map.insert(addr, updated);
    }

    pub(super) fn set_drop_after(&self, addr: SocketAddr, n: usize) {
        self.endpoints.lock().unwrap().get(&addr).unwrap().drop_after.store(n, Ordering::SeqCst);
    }

    pub(super) fn set_system(&self, addrs: Vec<SocketAddr>) {
        *self.system_addrs.lock().unwrap() = addrs;
    }

    pub(super) fn udp_calls(&self, addr: SocketAddr) -> usize {
        self.endpoints.lock().unwrap().get(&addr).map_or(0, |e| e.udp_calls.load(Ordering::SeqCst))
    }

    pub(super) fn open_calls(&self, addr: SocketAddr) -> usize {
        self.endpoints.lock().unwrap().get(&addr).map_or(0, |e| e.open_calls.load(Ordering::SeqCst))
    }

    pub(super) fn stream_queries(&self, addr: SocketAddr) -> usize {
        self.endpoints
            .lock()
            .unwrap()
            .get(&addr)
            .map_or(0, |e| e.stream_queries.load(Ordering::SeqCst))
    }
}

impl Road for FakeRoad {
    fn open<'a>(&'a self, _via: To, to: &'a Dest) -> BoxFuture<'a, io::Result<Stream>> {
        Box::pin(async move {
            let ip = to.host.ip().ok_or_else(|| io::Error::other("fake road 需要 IP"))?;
            let sa = SocketAddr::new(ip, to.port);
            let ep =
                self.endpoints.lock().unwrap().get(&sa).cloned().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::ConnectionRefused, "无此假服务器")
                })?;
            ep.open_calls.fetch_add(1, Ordering::SeqCst);
            let (client, server) = tokio::io::duplex(64 << 10);
            match ep.mode {
                StreamMode::Tcp => {
                    tokio::spawn(serve_framed(server, ep));
                }
                StreamMode::Dot => {
                    tokio::spawn(async move {
                        let tls = tls_acceptor(b"\x03dot");
                        if let Ok(s) = tokio_boring::accept(&tls, server).await {
                            serve_framed(s, ep).await;
                        }
                    });
                }
                StreamMode::Doh => {
                    tokio::spawn(serve_doh(server, ep));
                }
            }
            Ok(Box::new(client) as Stream)
        })
    }

    fn ask<'a>(&'a self, _via: To, to: &'a Dest, query: Bytes) -> BoxFuture<'a, io::Result<Bytes>> {
        Box::pin(async move {
            let ip = to.host.ip().ok_or_else(|| io::Error::other("fake road 需要 IP"))?;
            let sa = SocketAddr::new(ip, to.port);
            let ep =
                self.endpoints.lock().unwrap().get(&sa).cloned().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::ConnectionRefused, "无此假服务器")
                })?;
            let seq = ep.udp_calls.fetch_add(1, Ordering::SeqCst) + 1;
            let req = Message::from_bytes(&query).map_err(|_| io::Error::other("bad query"))?;
            let action = (ep.handler)(&req, seq);
            run_action(action).await
        })
    }

    fn system(&self) -> Vec<SocketAddr> {
        self.system_addrs.lock().unwrap().clone()
    }
}

async fn run_action(mut action: ReplyAction) -> io::Result<Bytes> {
    loop {
        match action {
            ReplyAction::Delay(d, inner) => {
                tokio::time::sleep(d).await;
                action = *inner;
            }
            ReplyAction::Drop => std::future::pending::<()>().await,
            ReplyAction::Raw(raw) => return Ok(raw),
            ReplyAction::Message(msg) => return Ok(encode_msg(&msg)),
        }
    }
}

async fn serve_framed<S: AsyncReadExt + AsyncWriteExt + Unpin>(mut io: S, ep: Arc<Endpoint>) {
    let mut handled = 0usize;
    loop {
        let mut len_buf = [0u8; 2];
        if io.read_exact(&mut len_buf).await.is_err() {
            return;
        }
        let len = usize::from(u16::from_be_bytes(len_buf));
        let mut raw = vec![0u8; len];
        if io.read_exact(&mut raw).await.is_err() {
            return;
        }
        let seq = ep.stream_queries.fetch_add(1, Ordering::SeqCst) + 1;
        let Ok(req) = Message::from_bytes(&raw) else { return };
        let drop_after = ep.drop_after.load(Ordering::SeqCst);
        if drop_after > 0 && handled >= drop_after {
            return;
        }
        handled += 1;
        let Ok(reply) = run_action((ep.handler)(&req, seq)).await else { return };
        let rlen = u16::try_from(reply.len()).unwrap();
        if io.write_all(&rlen.to_be_bytes()).await.is_err()
            || io.write_all(&reply).await.is_err()
            || io.flush().await.is_err()
        {
            return;
        }
    }
}

async fn serve_doh(server: DuplexStream, ep: Arc<Endpoint>) {
    let tls = tls_acceptor(b"\x08http/1.1");
    let Ok(mut io) = tokio_boring::accept(&tls, server).await else { return };
    let mut handled = 0usize;
    let mut buf = Vec::new();
    let mut tmp = [0u8; 2048];
    loop {
        let head_end = loop {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
            let Ok(n) = io.read(&mut tmp).await else { return };
            if n == 0 {
                return;
            }
            buf.extend_from_slice(&tmp[..n]);
        };
        let head = String::from_utf8(buf[..head_end].to_vec()).unwrap();
        assert!(head.starts_with("POST "));
        assert!(head.to_ascii_lowercase().contains("content-type: application/dns-message"));
        let cl = head
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.eq_ignore_ascii_case("content-length").then(|| v.trim().parse::<usize>().ok())?
            })
            .unwrap_or(0);
        buf.drain(..head_end);
        while buf.len() < cl {
            let Ok(n) = io.read(&mut tmp).await else { return };
            if n == 0 {
                return;
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        let body: Vec<u8> = buf.drain(..cl).collect();
        let seq = ep.stream_queries.fetch_add(1, Ordering::SeqCst) + 1;
        let drop_after = ep.drop_after.load(Ordering::SeqCst);
        if drop_after > 0 && handled >= drop_after {
            return;
        }
        handled += 1;
        let msg = Message::from_bytes(&body).unwrap();
        assert_eq!(msg.metadata.id, 0, "RFC 8484 DoH 查询编号必须为 0");
        let Ok(reply) = run_action((ep.handler)(&msg, seq)).await else { return };
        let header = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\n\r\n",
            reply.len()
        );
        if io.write_all(header.as_bytes()).await.is_err()
            || io.write_all(&reply).await.is_err()
            || io.flush().await.is_err()
        {
            return;
        }
    }
}

pub(super) fn encode_msg(msg: &Message) -> Bytes {
    let mut buf = Vec::new();
    let mut enc = BinEncoder::new(&mut buf);
    msg.emit(&mut enc).unwrap();
    buf.into()
}

pub(super) fn make_query_bytes(name: &str, qtype: RecordType) -> Bytes {
    let mut msg = Message::new(0x1234, MessageType::Query, OpCode::Query);
    msg.metadata.recursion_desired = true;
    msg.add_query(Query::query(Name::from_ascii(format!("{name}.")).unwrap(), qtype));
    encode_msg(&msg)
}

pub(super) fn reply_ips(req: &Message, ips: &[IpAddr], ttl: u32) -> Message {
    let mut resp = Message::response(req.metadata.id, OpCode::Query);
    resp.metadata.recursion_desired = req.metadata.recursion_desired;
    resp.metadata.recursion_available = true;
    resp.add_queries(req.queries.iter().cloned());
    let q = &req.queries[0];
    for &ip in ips {
        match (ip, q.query_type()) {
            (IpAddr::V4(v4), RecordType::A) => {
                resp.add_answer(Record::from_rdata(q.name().clone(), ttl, RData::A(A(v4))));
            }
            (IpAddr::V6(v6), RecordType::AAAA) => {
                resp.add_answer(Record::from_rdata(q.name().clone(), ttl, RData::AAAA(AAAA(v6))));
            }
            _ => {}
        }
    }
    resp
}

pub(super) fn reply_cname(req: &Message, target: &str, ttl: u32, extra: Vec<Record>) -> Message {
    let mut resp = Message::response(req.metadata.id, OpCode::Query);
    resp.metadata.recursion_available = true;
    resp.add_queries(req.queries.iter().cloned());
    let q = &req.queries[0];
    let cname = CNAME(Name::from_ascii(format!("{target}.")).unwrap());
    resp.add_answer(Record::from_rdata(q.name().clone(), ttl, RData::CNAME(cname)));
    resp.add_answers(extra);
    resp
}

pub(super) fn reply_nxdomain(req: &Message, soa_min: u32) -> Message {
    let mut resp = Message::response(req.metadata.id, OpCode::Query);
    resp.metadata.response_code = ResponseCode::NXDomain;
    resp.add_queries(req.queries.iter().cloned());
    let soa = SOA::new(
        Name::from_ascii("ns.example.").unwrap(),
        Name::from_ascii("host.example.").unwrap(),
        1,
        3600,
        600,
        86400,
        soa_min,
    );
    resp.authorities.push(Record::from_rdata(
        Name::from_ascii("example.").unwrap(),
        soa_min,
        RData::SOA(soa),
    ));
    resp
}

pub(super) fn reply_txt(req: &Message, items: &[&str], ttl: u32) -> Message {
    let mut resp = Message::response(req.metadata.id, OpCode::Query);
    resp.add_queries(req.queries.iter().cloned());
    let q = &req.queries[0];
    for &t in items {
        let txt = TXT::try_new(std::iter::once(t.as_bytes())).unwrap();
        resp.add_answer(Record::from_rdata(q.name().clone(), ttl, RData::TXT(txt)));
    }
    resp
}

pub(super) fn ns(name: &str, address: &str) -> NameServer<To> {
    NameServer { name: name.into(), address: address.into(), via: To::Direct }
}

pub(super) fn addr4(a: u8, b: u8, c: u8, d: u8, port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(a, b, c, d)), port)
}

pub(super) fn simple_resolver(
    road: Arc<FakeRoad>,
    server: Vec<NameServer<To>>,
    ask: Vec<&str>,
    ipv6: bool,
) -> Resolver {
    let spec =
        Names { ipv6, ask: ask.into_iter().map(Into::into).collect(), server, ..Names::empty() };
    Resolver::build(spec, Checks::default(), road, test_hello(), None).unwrap()
}
