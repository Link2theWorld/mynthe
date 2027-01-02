//! WireGuard 单元测试：配置校验、最长前缀选路、reserved 三字节、IPv4-only 拒 IPv6、
//! 懒握手与空闲静默、多对端与源地址过滤、本机解析域名以及乱数据入口。

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use bytes::{Bytes, BytesMut};
use model::{Dest, Host};
use stack::{Arrival, Packets, Shape, Stack};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::{Mutex as AsyncMutex, mpsc};
use tokio::time::{sleep, timeout};

use super::config::{WgConfig, decode_base64_32};
use super::tunnel::{apply_reserved, strip_reserved};
use super::{KIND, make};
use crate::testing::within;
use crate::{Ask, BoxFuture, BuildError, Dial, Line, LineError, Parts, Pong};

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

fn wg_parts(port: u16, settings: &str) -> Parts {
    Parts {
        kind: "wireguard".into(),
        server: Dest::new(Host::V4(Ipv4Addr::LOCALHOST), port),
        settings: toml::from_str(settings).unwrap(),
        dial: Arc::new(NoNames),
        hello: Arc::new(hello::Hello::load(None).unwrap()),
    }
}

#[test]
fn settings_validation_and_debug_hides_keys() {
    let (priv_k, _, _, _) = keypair(1);
    let (_, pub_k, _, _) = keypair(2);
    let (psk, _, _, _) = keypair(3);
    let ok_toml = format!(
        "private_key = \"{priv_k}\"\naddresses = [\"10.0.0.2/24\"]\n\
         [[peers]]\npublic_key = \"{pub_k}\"\nshared_key = \"{psk}\"\n\
         allowed = [\"0.0.0.0/0\"]\n"
    );
    let cfg = WgConfig::parse(&wg_parts(51820, &ok_toml)).unwrap();
    assert_eq!(cfg.mtu, 1420);
    assert_eq!(cfg.reserved, [0, 0, 0]);
    assert_eq!(cfg.addresses, vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))]);
    let dbg = format!("{cfg:?} {:?}", cfg.peers);
    assert!(!dbg.contains(&priv_k) && !dbg.contains(&pub_k) && !dbg.contains(&psk));

    // 校验各种非法配置。
    let bad_unknown = format!("{ok_toml}extra_field = 1\n");
    assert!(matches!(WgConfig::parse(&wg_parts(51820, &bad_unknown)), Err(BuildError::Settings)));
    let bad_mtu = format!("mtu = 1000\n{ok_toml}");
    assert!(matches!(WgConfig::parse(&wg_parts(51820, &bad_mtu)), Err(BuildError::Field("mtu"))));
    let bad_key = ok_toml.replace(&priv_k, "not-a-valid-key");
    assert!(matches!(
        WgConfig::parse(&wg_parts(51820, &bad_key)),
        Err(BuildError::Field("private_key"))
    ));
    let no_peers =
        format!("private_key = \"{priv_k}\"\naddresses = [\"10.0.0.2/32\"]\npeers = []\n");
    assert!(matches!(
        WgConfig::parse(&wg_parts(51820, &no_peers)),
        Err(BuildError::Field("peers"))
    ));
}

#[test]
fn base64_and_reserved_and_longest_prefix_match() {
    let (priv_k, pub_k, raw_priv, _) = keypair(11);
    assert_eq!(decode_base64_32(&priv_k).unwrap().bytes(), &raw_priv);
    assert!(decode_base64_32("AAAA").is_none());
    // 非零尾位拒绝（RFC 4648 第 3.5 节）。
    let mut bad = priv_k.clone();
    bad.replace_range(42..43, "B");
    assert!(decode_base64_32(&bad).is_none());

    // reserved 照填照收，不匹配的丢弃。
    let mut pkt = [4u8, 0, 0, 0, 9, 9];
    apply_reserved(&mut pkt, [1, 2, 3]);
    assert_eq!(&pkt[1..4], &[1, 2, 3]);
    assert!(strip_reserved(&mut pkt, [1, 2, 3]));
    assert_eq!(&pkt[1..4], &[0, 0, 0]);
    pkt[1..4].copy_from_slice(&[9, 9, 9]);
    assert!(!strip_reserved(&mut pkt, [1, 2, 3]));

    // 多对端最长前缀匹配 + 源地址 allowed 检查。
    let (_, pub_b, _, _) = keypair(12);
    let toml = format!(
        "private_key = \"{priv_k}\"\naddresses = [\"10.0.0.2/32\"]\n\
         [[peers]]\npublic_key = \"{pub_k}\"\nallowed = [\"0.0.0.0/0\"]\n\
         [[peers]]\npublic_key = \"{pub_b}\"\nallowed = [\"10.50.0.0/16\"]\n"
    );
    let cfg = WgConfig::parse(&wg_parts(51820, &toml)).unwrap();
    assert_eq!(cfg.select_peer(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))), Some(0));
    assert_eq!(cfg.select_peer(IpAddr::V4(Ipv4Addr::new(10, 50, 1, 2))), Some(1));
    assert!(!cfg.peer_allows(1, IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))));
    assert!(cfg.peer_allows(1, IpAddr::V4(Ipv4Addr::new(10, 50, 9, 9))));
}

#[tokio::test]
async fn ipv4_only_rejects_ipv6_and_idle_stays_silent() {
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = udp.local_addr().unwrap().port();
    let (priv_k, _, _, _) = keypair(21);
    let (_, pub_k, _, _) = keypair(22);
    let toml = format!(
        "private_key = \"{priv_k}\"\naddresses = [\"10.0.0.2/32\"]\n\
         [[peers]]\npublic_key = \"{pub_k}\"\nallowed = [\"0.0.0.0/0\", \"::/0\"]\n"
    );
    let line = Arc::new(make(wg_parts(port, &toml)).unwrap());

    // 刚建好线路还没用过，绝不发任何握手或保活包。
    let mut buf = [0u8; 256];
    assert!(timeout(Duration::from_millis(350), udp.recv(&mut buf)).await.is_err());

    // 只有 IPv4 地址时，IPv6 目标直接报错，也不会发包。
    let v6_dest = Dest::parse("[2001:db8::1]:80").unwrap();
    assert!(matches!(line.open(&v6_dest).await, Err(LineError::Target)));
    assert!(timeout(Duration::from_millis(100), udp.recv(&mut buf)).await.is_err());

    let d = line.datagrams().await.unwrap();
    assert!(matches!(d.send(&v6_dest, Bytes::from_static(b"hi")).await, Err(LineError::Target)));
    assert!(timeout(Duration::from_millis(100), udp.recv(&mut buf)).await.is_err());
    line.close();
}

/// 用 `boringtun` + `stack` 搭的纯内存对端，用来测多对端、reserved、源地址过滤与域名解析。
struct FakePeer {
    port: u16,
    seen_packets: Arc<AtomicUsize>,
    _task: tokio::task::AbortHandle,
}

impl Drop for FakePeer {
    fn drop(&mut self) {
        self._task.abort();
    }
}

struct PeerPackets {
    rx: AsyncMutex<mpsc::Receiver<BytesMut>>,
    tx: mpsc::Sender<BytesMut>,
}

impl Packets for PeerPackets {
    fn recv<'a>(&'a self, into: &'a mut Vec<BytesMut>) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            let Some(first) = self.rx.lock().await.recv().await else {
                return Err(io::ErrorKind::BrokenPipe.into());
            };
            into.push(first);
            Ok(())
        })
    }

    fn send<'a>(&'a self, from: &'a mut Vec<BytesMut>) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            for pkt in std::mem::take(from) {
                let _ = self.tx.send(pkt).await;
            }
            Ok(())
        })
    }
}

async fn serve_peer_loop(
    udp: Arc<UdpSocket>,
    mut tunn: Tunn,
    reserved: [u8; 3],
    seen: Arc<AtomicUsize>,
    to_stack_tx: mpsc::Sender<BytesMut>,
    mut from_stack_rx: mpsc::Receiver<BytesMut>,
) {
    let (mut client_addr, mut raw, mut out, mut replies) =
        (None, vec![0u8; 2048], vec![0u8; 2048], Vec::new());
    loop {
        tokio::select! {
            Ok((n, from)) = udp.recv_from(&mut raw) => {
                seen.fetch_add(1, Ordering::Relaxed);
                client_addr = Some(from);
                let pkt = &mut raw[..n];
                if !strip_reserved(pkt, reserved) { continue; }
                replies.clear();
                let mut first = true;
                loop {
                    let inp = if first { first = false; &*pkt } else { &[] };
                    match tunn.decapsulate(None, inp, &mut out) {
                        TunnResult::WriteToNetwork(reply) => {
                            apply_reserved(reply, reserved);
                            replies.push(reply.to_vec());
                        }
                        TunnResult::WriteToTunnelV4(ip, _) | TunnResult::WriteToTunnelV6(ip, _) => {
                            let _ = to_stack_tx.try_send(BytesMut::from(&*ip));
                            break;
                        }
                        _ => break,
                    }
                }
                for reply in &replies {
                    let _ = udp.send_to(reply, from).await;
                }
            }
            Some(ip_pkt) = from_stack_rx.recv() => {
                if let Some(to) = client_addr
                    && let TunnResult::WriteToNetwork(enc) = tunn.encapsulate(&ip_pkt, &mut out)
                {
                    apply_reserved(enc, reserved);
                    let _ = udp.send_to(enc, to).await;
                }
            }
        }
    }
}

async fn start_fake_peer(
    server_priv: [u8; 32],
    client_pub: [u8; 32],
    reserved: [u8; 3],
    tag: &'static [u8],
) -> FakePeer {
    let udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let port = udp.local_addr().unwrap().port();
    let seen = Arc::new(AtomicUsize::new(0));
    let (to_stack_tx, to_stack_rx) = mpsc::channel(256);
    let (from_stack_tx, from_stack_rx) = mpsc::channel::<BytesMut>(256);
    let pkt_iface = Arc::new(PeerPackets { rx: AsyncMutex::new(to_stack_rx), tx: from_stack_tx });
    let (stack, mut arrivals) = Stack::start(
        Shape {
            own: vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))],
            mtu: 1420,
            accept: true,
            connections: 64,
            sparing: false,
        },
        pkt_iface,
    );
    let tunn = Tunn::new(
        StaticSecret::from(server_priv),
        PublicKey::from(client_pub),
        None,
        None,
        7,
        None,
    );
    let seen_c = seen.clone();
    let handle = tokio::spawn(async move {
        let stack = Arc::new(stack);
        let stack_c = stack.clone();
        tokio::spawn(async move {
            while let Some(arrival) = arrivals.next().await {
                match arrival {
                    Arrival::Tcp(k) => {
                        tokio::spawn(async move {
                            if let Ok(mut s) = k.accept().await {
                                let _ = s.write_all(tag).await;
                                let _ = s.shutdown().await;
                            }
                        });
                    }
                    Arrival::Udp { from, to, data } => {
                        let _ = stack_c.send_from(to, from, &data);
                    }
                    // 装成离得有点远的。
                    Arrival::Ping(p) => {
                        p.answer(&Pong { hops: Some(p.ask.hops - 9), data: p.ask.data.clone() });
                    }
                }
            }
        });
        serve_peer_loop(udp, tunn, reserved, seen_c, to_stack_tx, from_stack_rx).await;
    });
    FakePeer { port, seen_packets: seen, _task: handle.abort_handle() }
}

/// 测试用拨号口：不许拿域名来问。要去的网站由总控查好，线路自己查就是漏。
struct NoNames;

impl Dial for NoNames {
    fn tcp<'a>(&'a self, _to: &'a Dest) -> BoxFuture<'a, io::Result<tokio::net::TcpStream>> {
        Box::pin(async { Err(io::ErrorKind::Unsupported.into()) })
    }

    fn resolve<'a>(&'a self, host: &'a Host) -> BoxFuture<'a, io::Result<IpAddr>> {
        let ip = host.ip().expect("线路自己去查域名了");
        Box::pin(async move { Ok(ip) })
    }

    fn udp(&self, _to: SocketAddr) -> io::Result<UdpSocket> {
        let s = std::net::UdpSocket::bind("127.0.0.1:0")?;
        s.set_nonblocking(true)?;
        UdpSocket::from_std(s)
    }
}

#[tokio::test]
async fn multi_peer_reserved_no_names_and_idle_silence() {
    let (c_priv, _, _, c_pub_raw) = keypair(31);
    let (_, a_pub, a_priv_raw, _) = keypair(32);
    let (_, b_pub, b_priv_raw, _) = keypair(33);
    let reserved = [7, 42, 99];

    let peer_a = start_fake_peer(a_priv_raw, c_pub_raw, reserved, b"PEER-A").await;
    let peer_b = start_fake_peer(b_priv_raw, c_pub_raw, reserved, b"PEER-B").await;

    let toml = format!(
        "private_key = \"{c_priv}\"\naddresses = [\"10.0.0.2/32\"]\nreserved = [7, 42, 99]\n\
         [[peers]]\npublic_key = \"{a_pub}\"\nallowed = [\"0.0.0.0/0\"]\nport = {}\n\
         [[peers]]\npublic_key = \"{b_pub}\"\nallowed = [\"10.99.0.0/16\"]\nport = {}\n",
        peer_a.port, peer_b.port
    );
    let mut p = wg_parts(peer_a.port, &toml);
    p.dial = Arc::new(NoNames);
    let line = Arc::new(make(p).unwrap());

    // 1. 发往 10.1.1.1 命中 0.0.0.0/0 -> Peer A。
    let mut s = within(line.open(&Dest::parse("10.1.1.1:80").unwrap())).await.unwrap();
    let mut out = Vec::new();
    within(s.read_to_end(&mut out)).await.unwrap();
    assert_eq!(out, b"PEER-A");
    drop(s);

    // 2. 10.99.1.2 命中更长的 10.99.0.0/16 -> Peer B。域名一律不收。
    let name = within(line.open(&Dest::parse("peer.local:80").unwrap())).await;
    assert!(matches!(name, Err(LineError::Target)));
    let mut s2 = within(line.open(&Dest::parse("10.99.1.2:80").unwrap())).await.unwrap();
    let mut out2 = Vec::new();
    within(s2.read_to_end(&mut out2)).await.unwrap();
    assert_eq!(out2, b"PEER-B");
    drop(s2);

    // 3. 同一条数据报通道复用发往不同对端、不同目标地址的 UDP 包，源地址和数据都原样回。
    let d = within(line.datagrams()).await.unwrap();
    let u1 = Dest::parse("10.1.1.1:8001").unwrap();
    let u2 = Dest::parse("10.99.1.2:8002").unwrap();
    for size in [1usize, 300, 1200] {
        for (to, fill) in [(&u1, 0x33u8), (&u2, 0x77u8)] {
            let data = Bytes::from(vec![fill; size]);
            within(d.send(to, data.clone())).await.unwrap();
            let (from, back) = within(d.recv()).await.unwrap();
            assert_eq!((&from, back), (to, data), "单通道多对端 UDP {size} 字节");
        }
    }
    drop(d);

    // ping 也真的送到对端，回音的远近和内容都带回来。
    for (to, size) in [("10.1.1.1", 56), ("10.99.1.2", 1300), ("10.1.1.1", 4000)] {
        let ask = Ask { hops: 50, seq: 3, data: Bytes::from(vec![9; size]) };
        let pong = within(line.ping(to.parse().unwrap(), &ask)).await.unwrap();
        assert_eq!(pong, Pong { hops: Some(41), data: ask.data }, "{to} {size}");
    }
    let (v6, ask) = ("2001:db8::1", Ask { hops: 50, seq: 3, data: Bytes::new() });
    assert!(matches!(line.ping(v6.parse().unwrap(), &ask).await, Err(LineError::Target)));

    // 4. 闲着没有流量、没设 keepalive 时不发任何东西。
    sleep(Duration::from_millis(300)).await;
    let before = peer_a.seen_packets.load(Ordering::Relaxed);
    sleep(Duration::from_millis(900)).await;
    let after = peer_a.seen_packets.load(Ordering::Relaxed);
    assert_eq!(before, after, "空闲且无 keepalive 时不许发包");
    line.close();
}

fn build_ipv4_udp(src: Ipv4Addr, dst: Ipv4Addr, sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    let total = 28 + payload.len();
    let mut pkt = vec![0u8; total];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 17;
    pkt[12..16].copy_from_slice(&src.octets());
    pkt[16..20].copy_from_slice(&dst.octets());
    let mut sum = 0u32;
    for &chunk in pkt[..20].as_chunks::<2>().0 {
        sum += u32::from(u16::from_be_bytes(chunk));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    pkt[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    pkt[20..22].copy_from_slice(&sport.to_be_bytes());
    pkt[22..24].copy_from_slice(&dport.to_be_bytes());
    pkt[24..26].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    pkt[28..].copy_from_slice(payload);
    pkt
}

#[tokio::test]
async fn drops_incoming_packet_outside_peer_allowed() {
    let (c_priv, _, _, c_pub_raw) = keypair(36);
    let (_, s_pub, s_priv_raw, _) = keypair(37);
    let udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let port = udp.local_addr().unwrap().port();
    let mut tunn =
        Tunn::new(StaticSecret::from(s_priv_raw), PublicKey::from(c_pub_raw), None, None, 9, None);
    let peer_task = tokio::spawn(async move {
        let (mut raw, mut out) = (vec![0u8; 2048], vec![0u8; 2048]);
        loop {
            let Ok((n, from)) = udp.recv_from(&mut raw).await else { break };
            let mut first = true;
            loop {
                let inp = if first {
                    first = false;
                    &raw[..n]
                } else {
                    &[]
                };
                match tunn.decapsulate(None, inp, &mut out) {
                    TunnResult::WriteToNetwork(reply) => {
                        let _ = udp.send_to(reply, from).await;
                    }
                    TunnResult::WriteToTunnelV4(ip, _) if ip.len() >= 28 => {
                        let client_port = u16::from_be_bytes([ip[20], ip[21]]);
                        let spoof = build_ipv4_udp(
                            Ipv4Addr::new(10, 88, 1, 2),
                            Ipv4Addr::new(10, 0, 0, 2),
                            9000,
                            client_port,
                            b"SPOOF",
                        );
                        let valid = build_ipv4_udp(
                            Ipv4Addr::new(10, 99, 1, 2),
                            Ipv4Addr::new(10, 0, 0, 2),
                            9000,
                            client_port,
                            b"VALID",
                        );
                        let mut enc = vec![0u8; 256];
                        if let TunnResult::WriteToNetwork(p) = tunn.encapsulate(&spoof, &mut enc) {
                            let _ = udp.send_to(p, from).await;
                        }
                        if let TunnResult::WriteToNetwork(p) = tunn.encapsulate(&valid, &mut enc) {
                            let _ = udp.send_to(p, from).await;
                        }
                        break;
                    }
                    _ => break,
                }
            }
        }
    });

    let toml = format!(
        "private_key = \"{c_priv}\"\naddresses = [\"10.0.0.2/32\"]\n\
         [[peers]]\npublic_key = \"{s_pub}\"\nallowed = [\"10.99.0.0/16\"]\n"
    );
    let line = Arc::new(make(wg_parts(port, &toml)).unwrap());
    let d = line.datagrams().await.unwrap();
    let dest = Dest::parse("10.99.1.2:9000").unwrap();
    within(d.send(&dest, Bytes::from_static(b"hi"))).await.unwrap();
    let (from, data) = within(d.recv()).await.unwrap();
    assert_eq!(from, dest);
    assert_eq!(&data[..], b"VALID", "不在 allowed 内的源地址报文必须被丢弃");
    line.close();
    peer_task.abort();
}

#[test]
fn fuzz_udp_never_panics() {
    let mut seed = 0x1234_5678_9abc_def0u64;
    let mut next_u8 = || {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
        (seed >> 56) as u8
    };
    for (_, f) in KIND.fuzz {
        for len in [0, 1, 3, 4, 16, 32, 64, 92, 148, 512, 1500] {
            for _ in 0..32 {
                let buf: Vec<u8> = (0..len).map(|_| next_u8()).collect();
                f(&buf);
            }
        }
    }
}
