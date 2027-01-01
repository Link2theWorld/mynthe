//! 网络栈单元测试：内存假网线、TCP 握手/半关闭/背压/超时/SYN 去重与过期、UDP 大包、ICMP 与乱数据。

mod bulk;
mod patience;

use std::collections::VecDeque;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use pool::BoxFuture;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Notify;
use tokio::time::{Instant, sleep, timeout};

use crate::packet::{
    IPV4_MAX_UDP_PAYLOAD, IPV4_MIN_HDR, IPV6_HDR, PROTO_ICMPV4, PROTO_ICMPV6, ParsedIp,
    build_ip_packet, checksum_add, checksum_finish, parse_ip, pseudo_sum,
};
use crate::tcp_wire::{TCP_RST, parse_tcp};
use crate::{Arrival, Packets, Shape, Stack};

/// 内存里的假网线配置：可设延迟、丢包、乱序、带宽和断网开关。
#[derive(Clone)]
struct WireConfig {
    delay: Duration,
    loss_pct: f64,
    reorder_pct: f64,
    bandwidth_bps: Option<u64>,
    blackhole: Arc<AtomicBool>,
}

impl Default for WireConfig {
    fn default() -> Self {
        Self {
            delay: Duration::ZERO,
            loss_pct: 0.0,
            reorder_pct: 0.0,
            bandwidth_bps: None,
            blackhole: Arc::new(AtomicBool::new(false)),
        }
    }
}

struct WireHalf {
    inbox: Mutex<VecDeque<BytesMut>>,
    notify: Notify,
    closed: AtomicBool,
    peer: Mutex<Option<Arc<WireHalf>>>,
    cfg: WireConfig,
    rng: AtomicU64,
    next_depart: Mutex<Option<Instant>>,
    observed: Mutex<Vec<BytesMut>>,
    record: AtomicBool,
}

impl WireHalf {
    fn new(cfg: WireConfig, seed: u64) -> Arc<Self> {
        Arc::new(Self {
            inbox: Mutex::new(VecDeque::new()),
            notify: Notify::new(),
            closed: AtomicBool::new(false),
            peer: Mutex::new(None),
            cfg,
            rng: AtomicU64::new(seed),
            next_depart: Mutex::new(None),
            observed: Mutex::new(Vec::new()),
            record: AtomicBool::new(false),
        })
    }

    fn rand_unit(&self) -> f64 {
        let mut x = self.rng.fetch_add(0x9e37_79b9_7f4a_7c15, Ordering::Relaxed);
        x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        x ^= x >> 31;
        (x as f64) / (u64::MAX as f64)
    }

    fn push_inbox(&self, pkt: BytesMut) {
        self.inbox.lock().unwrap().push_back(pkt);
        self.notify.notify_one();
    }
}

impl Packets for WireHalf {
    fn recv<'a>(&'a self, into: &'a mut Vec<BytesMut>) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            loop {
                let notified = self.notify.notified();
                {
                    let mut q = self.inbox.lock().unwrap();
                    while into.len() < 64 {
                        let Some(p) = q.pop_front() else { break };
                        into.push(p);
                    }
                }
                if !into.is_empty() {
                    return Ok(());
                }
                if self.closed.load(Ordering::Acquire) {
                    return Err(io::ErrorKind::BrokenPipe.into());
                }
                notified.await;
            }
        })
    }

    fn send<'a>(&'a self, from: &'a mut Vec<BytesMut>) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            let peer = self.peer.lock().unwrap().clone();
            let Some(peer) = peer else {
                from.clear();
                return Ok(());
            };
            let packets = std::mem::take(from);
            if self.record.load(Ordering::Relaxed) {
                self.observed.lock().unwrap().extend(packets.iter().cloned());
            }
            if self.cfg.blackhole.load(Ordering::Acquire) {
                return Ok(());
            }
            let fast = self.cfg.delay.is_zero()
                && self.cfg.loss_pct == 0.0
                && self.cfg.reorder_pct == 0.0
                && self.cfg.bandwidth_bps.is_none();
            if fast {
                let mut q = peer.inbox.lock().unwrap();
                q.extend(packets);
                drop(q);
                peer.notify.notify_one();
                return Ok(());
            }
            for pkt in packets {
                if self.cfg.loss_pct > 0.0 && self.rand_unit() * 100.0 < self.cfg.loss_pct {
                    continue;
                }
                let mut wait = self.cfg.delay;
                if let Some(bps) = self.cfg.bandwidth_bps {
                    let now = Instant::now();
                    let ser = Duration::from_secs_f64((pkt.len() as f64) / (bps as f64));
                    let mut guard = self.next_depart.lock().unwrap();
                    let depart = guard.map_or(now, |t| t.max(now)) + ser;
                    *guard = Some(depart);
                    wait += depart.saturating_duration_since(now);
                }
                if self.cfg.reorder_pct > 0.0 && self.rand_unit() * 100.0 < self.cfg.reorder_pct {
                    wait += Duration::from_millis(5);
                }
                if wait.is_zero() {
                    peer.push_inbox(pkt);
                } else {
                    let peer = peer.clone();
                    tokio::spawn(async move {
                        sleep(wait).await;
                        peer.push_inbox(pkt);
                    });
                }
            }
            Ok(())
        })
    }
}

fn wire_pair(cfg: WireConfig) -> (Arc<WireHalf>, Arc<WireHalf>) {
    let a = WireHalf::new(cfg.clone(), 0x1111_2222_3333_4444);
    let b = WireHalf::new(cfg, 0x5555_6666_7777_8888);
    *a.peer.lock().unwrap() = Some(b.clone());
    *b.peer.lock().unwrap() = Some(a.clone());
    (a, b)
}

fn shape_client(mtu: u16) -> Shape {
    Shape {
        own: vec![
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            IpAddr::V6("fd00::2".parse::<Ipv6Addr>().unwrap()),
        ],
        mtu,
        accept: false,
        connections: 2048,
    }
}

fn shape_server(mtu: u16) -> Shape {
    Shape {
        own: vec![
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V6("fd00::1".parse::<Ipv6Addr>().unwrap()),
        ],
        mtu,
        accept: true,
        connections: 2048,
    }
}

#[tokio::test]
async fn tcp_small_v4_and_v6_any_address() {
    let (wa, wb) = wire_pair(WireConfig::default());
    let (client, _ca) = Stack::start(shape_client(1500), wa);
    let (_server, mut arrivals) = Stack::start(shape_server(1500), wb);

    // 虚拟网卡模式下发给任意地址和端口都要收下。
    for target in ["198.51.100.77:8443", "[2001:db8::99]:443"] {
        let to: SocketAddr = target.parse().unwrap();
        let srv = tokio::spawn(async move {
            let Arrival::Tcp(knock) = arrivals.next().await.unwrap() else {
                panic!("应收到 Tcp Knock");
            };
            assert_eq!(knock.to, to);
            let mut s = knock.accept().await.unwrap();
            let mut buf = [0u8; 16];
            let n = s.read(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"hello stack");
            s.write_all(b"world reply").await.unwrap();
            s.shutdown().await.unwrap();
            arrivals
        });
        let mut c = timeout(Duration::from_secs(5), client.connect(to)).await.unwrap().unwrap();
        c.write_all(b"hello stack").await.unwrap();
        c.flush().await.unwrap();
        let mut reply = Vec::new();
        c.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, b"world reply");
        arrivals = srv.await.unwrap();
    }
}

#[tokio::test]
async fn knock_holds_synack_rejects_on_drop_dedups_and_expires() {
    tokio::time::pause();
    let (wa, wb) = wire_pair(WireConfig::default());
    wb.record.store(true, Ordering::Relaxed);
    let (client, _ca) = Stack::start(shape_client(1500), wa);
    let (_server, mut arrivals) = Stack::start(shape_server(1500), wb.clone());

    // 1. 没 accept 之前不能回 SYN-ACK，且重发 SYN 不变两条。
    let to: SocketAddr = "203.0.113.10:80".parse().unwrap();
    let dial = tokio::spawn({
        let c = client.clone();
        async move { c.connect(to).await }
    });
    let Arrival::Tcp(knock) = arrivals.next().await.unwrap() else { panic!("expected knock") };
    // 等几秒让客户端重发 SYN，期间对端不应发任何 SYN-ACK，也不应出现第二条 Knock。
    sleep(Duration::from_secs(3)).await;
    assert!(wb.observed.lock().unwrap().is_empty(), "没 accept 前不许回 SYN-ACK");
    assert!(
        timeout(Duration::from_millis(20), arrivals.next()).await.is_err(),
        "重发 SYN 不许变两条"
    );

    // 丢掉 Knock 立刻回 RST，客户端马上报错。
    drop(knock);
    let err = timeout(Duration::from_secs(2), dial).await.unwrap().unwrap().err().unwrap();
    assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused);
    assert!(
        wb.observed.lock().unwrap().iter().any(|p| {
            parse_tcp(to.ip(), IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), &p[IPV4_MIN_HDR..])
                .is_some_and(|m| m.flags & TCP_RST != 0)
        }),
        "丢掉 Knock 要回 RST"
    );

    // 2. 没人理的 SYN 最多留 30 秒，到期后自动清理并回 RST，之后 accept 报错。
    let to2: SocketAddr = "203.0.113.11:81".parse().unwrap();
    let dial2 = tokio::spawn({
        let c = client.clone();
        async move { c.connect(to2).await }
    });
    let Arrival::Tcp(knock2) = arrivals.next().await.unwrap() else { panic!("expected knock2") };
    // 客户端自己 10 秒超时，但服务端这边 SYN 放满 31 秒要被清掉。
    sleep(Duration::from_secs(31)).await;
    assert!(dial2.await.unwrap().is_err());
    assert!(knock2.accept().await.is_err(), "超时后的 Knock 不能再接受");
}

#[tokio::test]
async fn tcp_half_close_both_directions_and_drop_rst() {
    let (wa, wb) = wire_pair(WireConfig::default());
    let (client, _ca) = Stack::start(shape_client(1500), wa);
    let (_server, mut arrivals) = Stack::start(shape_server(1500), wb);

    let to: SocketAddr = "10.0.0.1:9000".parse().unwrap();
    let srv = tokio::spawn(async move {
        let Arrival::Tcp(k) = arrivals.next().await.unwrap() else { panic!() };
        let mut s = k.accept().await.unwrap();
        let mut got = Vec::new();
        s.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"client-half");
        // 对端已半关闭写端，我们仍然可以继续发大量数据。
        let reply = vec![b'R'; 32 * 1024];
        s.write_all(&reply).await.unwrap();
        s.shutdown().await.unwrap();
        arrivals
    });
    let mut c = client.connect(to).await.unwrap();
    c.write_all(b"client-half").await.unwrap();
    c.shutdown().await.unwrap();
    let mut back = Vec::new();
    c.read_to_end(&mut back).await.unwrap();
    assert_eq!(back.len(), 32 * 1024);
    assert!(back.iter().all(|&b| b == b'R'));
    let mut arrivals = srv.await.unwrap();

    // 有未读数据时丢掉句柄要发 RST。
    let srv2 = tokio::spawn(async move {
        let Arrival::Tcp(k) = arrivals.next().await.unwrap() else { panic!() };
        let mut s = k.accept().await.unwrap();
        s.write_all(&vec![b'X'; 4096]).await.unwrap();
        s.flush().await.unwrap();
        // 继续读直到对端丢弃后发来 RST。
        let mut b = [0u8; 8];
        s.read(&mut b).await
    });
    let mut c2 = client.connect("10.0.0.1:9001".parse().unwrap()).await.unwrap();
    // 等一些数据到达对端接收队列但不读完就丢掉。
    let mut one = [0u8; 1];
    c2.read_exact(&mut one).await.unwrap();
    drop(c2);
    let res = timeout(Duration::from_secs(5), srv2).await.unwrap().unwrap();
    assert!(res.is_err(), "未读丢弃应发 RST 让对端报错，实际：{res:?}");
}

#[tokio::test]
async fn tcp_backpressure_blocks_writer_until_reader_drains() {
    let (wa, wb) = wire_pair(WireConfig::default());
    let (client, _ca) = Stack::start(shape_client(1500), wa);
    let (_server, mut arrivals) = Stack::start(shape_server(1500), wb);

    let to: SocketAddr = "10.0.0.1:9100".parse().unwrap();
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<()>();
    let srv = tokio::spawn(async move {
        let Arrival::Tcp(k) = arrivals.next().await.unwrap() else { panic!() };
        let mut s = k.accept().await.unwrap();
        // 故意先不读，等写端被背压顶住后再开始读。
        ready_rx.await.unwrap();
        let mut all = Vec::new();
        s.read_to_end(&mut all).await.unwrap();
        all.len()
    });
    let mut c = client.connect(to).await.unwrap();
    let big = vec![0x5au8; 8 << 20];
    let write_task = tokio::spawn(async move {
        c.write_all(&big).await.unwrap();
        c.shutdown().await.unwrap();
    });
    // 8 MiB 远超双方最大缓冲（2 MiB 级），对端不读时写端不可能直接写完。
    sleep(Duration::from_millis(80)).await;
    assert!(!write_task.is_finished(), "对端不收时写端必须背压阻塞");
    let _ = ready_tx.send(());
    timeout(Duration::from_secs(10), write_task).await.unwrap().unwrap();
    assert_eq!(timeout(Duration::from_secs(10), srv).await.unwrap().unwrap(), 8 << 20);
}

#[tokio::test]
async fn peer_disappears_reports_timeout_in_known_bounds() {
    tokio::time::pause();
    let blackhole = Arc::new(AtomicBool::new(false));
    let cfg = WireConfig { blackhole: blackhole.clone(), ..WireConfig::default() };
    let (wa, wb) = wire_pair(cfg);
    let (client, _ca) = Stack::start(shape_client(1500), wa);
    let (_server, mut arrivals) = Stack::start(shape_server(1500), wb);

    // 1. 正在发数据时对端消失：一分钟没有回音才算断。
    let to: SocketAddr = "10.0.0.1:9200".parse().unwrap();
    let srv = tokio::spawn(async move {
        let Arrival::Tcp(k) = arrivals.next().await.unwrap() else { panic!() };
        let mut s = k.accept().await.unwrap();
        let mut b = [0u8; 4];
        s.read_exact(&mut b).await.unwrap();
        s.write_all(b"pong").await.unwrap();
        (s, arrivals)
    });
    let mut c = client.connect(to).await.unwrap();
    c.write_all(b"ping").await.unwrap();
    let mut b = [0u8; 4];
    c.read_exact(&mut b).await.unwrap();
    let (_s_hold, mut arrivals) = srv.await.unwrap();

    blackhole.store(true, Ordering::Release);
    let t0 = Instant::now();
    c.write_all(b"after-vanish").await.unwrap();
    let err = c.read(&mut b).await.unwrap_err();
    let elapsed = t0.elapsed();
    assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    assert!(
        elapsed >= Duration::from_secs(59) && elapsed <= Duration::from_secs(62),
        "发送中对端消失应在 ~60s 报错，实际 {elapsed:?}"
    );

    // 2. 握手时对端消失：应在 10 秒左右报错。
    let t1 = Instant::now();
    let err = client.connect("10.0.0.1:9201".parse().unwrap()).await.err().unwrap();
    let elapsed = t1.elapsed();
    assert!(
        elapsed >= Duration::from_secs(9) && elapsed <= Duration::from_secs(13),
        "握手对端消失应在 ~10s 报错，实际 {elapsed:?} ({err:?})"
    );

    // 3. 完全空闲时对端消失：问了几次都没有回音，五分钟后报错。
    blackhole.store(false, Ordering::Release);
    let srv2 = tokio::spawn(async move {
        let Arrival::Tcp(k) = arrivals.next().await.unwrap() else { panic!() };
        k.accept().await.unwrap()
    });
    let mut c2 = client.connect("10.0.0.1:9202".parse().unwrap()).await.unwrap();
    let _s2 = srv2.await.unwrap();
    blackhole.store(true, Ordering::Release);
    let t2 = Instant::now();
    let err = c2.read(&mut b).await.unwrap_err();
    let elapsed = t2.elapsed();
    assert!(
        elapsed >= Duration::from_secs(299) && elapsed <= Duration::from_secs(302),
        "空闲对端消失应在 ~300s 报错，实际 {elapsed:?} ({err:?})"
    );
}

#[tokio::test]
async fn udp_roundtrip_v4_v6_and_65507_bytes() {
    let (wa, wb) = wire_pair(WireConfig::default());
    let (client, _ca) = Stack::start(shape_client(1500), wa);
    let (server, mut arrivals) = Stack::start(shape_server(1500), wb);

    let srv = tokio::spawn(async move {
        while let Some(arrival) = arrivals.next().await {
            if let Arrival::Udp { from, to, data } = arrival {
                server.send_from(to, from, &data).unwrap();
            }
        }
    });

    // IPv4 小包 + 65507 字节最大分片包。
    let port4 = client.bind(false).unwrap();
    let dst4: SocketAddr = "198.51.100.5:5353".parse().unwrap();
    for size in [1usize, 512, 1472, 4000, IPV4_MAX_UDP_PAYLOAD] {
        let data: Vec<u8> = (0..size).map(|i| (i.wrapping_mul(37) ^ (i >> 7)) as u8).collect();
        port4.send(dst4, &data).unwrap();
        let (from, back) = timeout(Duration::from_secs(5), port4.recv()).await.unwrap().unwrap();
        assert_eq!(from, dst4);
        assert_eq!(back.as_ref(), data.as_slice(), "IPv4 UDP {size} 字节不符");
    }

    // IPv6 来回（不超过 MTU 1500 - 48 = 1452）。
    let port6 = client.bind(true).unwrap();
    let dst6: SocketAddr = "[2001:db8::5]:5353".parse().unwrap();
    let msg6 = vec![0xabu8; 1400];
    port6.send(dst6, &msg6).unwrap();
    let (from6, back6) = timeout(Duration::from_secs(5), port6.recv()).await.unwrap().unwrap();
    assert_eq!((from6, back6), (dst6, Bytes::from(msg6)));
    // IPv6 超 MTU 拒绝发送。
    assert!(port6.send(dst6, &vec![0u8; 1500]).is_err());

    drop(client);
    srv.abort();
}

#[tokio::test]
async fn icmp_echo_replies_and_ipv6_fragments_dropped() {
    // 1. accept = false：只答 ping 我们自己的地址，不答别人。
    let (wa, wb) = wire_pair(WireConfig::default());
    let (s_no_accept, _a1) = Stack::start(shape_client(1500), wa);

    let ping_own =
        make_icmpv4_echo(Ipv4Addr::new(10, 0, 0, 9), Ipv4Addr::new(10, 0, 0, 2), 1, 2, b"ok");
    let ping_other =
        make_icmpv4_echo(Ipv4Addr::new(10, 0, 0, 9), Ipv4Addr::new(1, 1, 1, 1), 1, 3, b"no");
    wb.send(&mut vec![ping_other, ping_own]).await.unwrap();
    let mut got = Vec::new();
    timeout(Duration::from_secs(2), wb.recv(&mut got)).await.unwrap().unwrap();
    assert_eq!(got.len(), 1);
    let ParsedIp::Complete(h) = parse_ip(&got[0]).unwrap() else { panic!() };
    assert_eq!(
        (h.src, h.dst, h.proto),
        (
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9)),
            PROTO_ICMPV4
        )
    );
    assert_eq!(got[0][h.header_len], 0); // Echo Reply
    drop(s_no_accept);

    // 2. accept = true：ping 任意 IPv4/IPv6 地址都直接回答；IPv6 分片丢弃。
    let (wa2, wb2) = wire_pair(WireConfig::default());
    let (s_accept, _a2) = Stack::start(shape_server(1500), wa2);
    let ping_any4 =
        make_icmpv4_echo(Ipv4Addr::new(10, 0, 0, 9), Ipv4Addr::new(8, 8, 8, 8), 7, 8, b"v4");
    let ping_any6 = make_icmpv6_echo(
        "fd00::9".parse().unwrap(),
        "2001:4860:4860::8888".parse().unwrap(),
        9,
        10,
        b"v6",
    );
    // 构造一个 IPv6 分片报文（Next Header = 44），应当安静丢弃。
    let mut frag6 = BytesMut::zeroed(IPV6_HDR + 16);
    frag6[0] = 0x60;
    frag6[4..6].copy_from_slice(&16u16.to_be_bytes());
    frag6[6] = 44; // Fragment Header
    frag6[7] = 64;
    frag6[8..24].copy_from_slice(&"fd00::9".parse::<Ipv6Addr>().unwrap().octets());
    frag6[24..40].copy_from_slice(&"fd00::1".parse::<Ipv6Addr>().unwrap().octets());

    wb2.send(&mut vec![frag6, ping_any4, ping_any6]).await.unwrap();
    let mut replies = Vec::new();
    while replies.len() < 2 {
        timeout(Duration::from_secs(2), wb2.recv(&mut replies)).await.unwrap().unwrap();
    }
    assert_eq!(replies.len(), 2);
    let mut seen_v4 = false;
    let mut seen_v6 = false;
    for p in replies {
        let ParsedIp::Complete(h) = parse_ip(&p).unwrap() else { panic!() };
        match h.proto {
            PROTO_ICMPV4 => {
                assert_eq!(h.src, IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)));
                assert_eq!(p[h.header_len], 0);
                seen_v4 = true;
            }
            PROTO_ICMPV6 => {
                assert_eq!(h.src, IpAddr::V6("2001:4860:4860::8888".parse().unwrap()));
                assert_eq!(p[h.header_len], 129);
                seen_v6 = true;
            }
            other => panic!("unexpected proto {other}"),
        }
    }
    assert!(seen_v4 && seen_v6);
    drop(s_accept);
}

#[tokio::test]
async fn dropping_last_stack_stops_arrivals_and_streams() {
    let (wa, wb) = wire_pair(WireConfig::default());
    let (client, _ca) = Stack::start(shape_client(1500), wa);
    let (server, mut arrivals) = Stack::start(shape_server(1500), wb);

    let to: SocketAddr = "10.0.0.1:9300".parse().unwrap();
    let srv = tokio::spawn(async move {
        let Arrival::Tcp(k) = arrivals.next().await.unwrap() else { panic!() };
        (k.accept().await.unwrap(), arrivals)
    });
    let mut c = client.connect(to).await.unwrap();
    let port = client.bind(false).unwrap();
    let (_s, mut arrivals) = srv.await.unwrap();

    drop(client);
    drop(server);
    assert!(timeout(Duration::from_secs(2), c.read(&mut [0u8; 8])).await.unwrap().is_err());
    assert!(timeout(Duration::from_secs(2), port.recv()).await.unwrap().is_err());
    assert!(timeout(Duration::from_secs(2), arrivals.next()).await.unwrap().is_none());
}

fn make_icmpv4_echo(src: Ipv4Addr, dst: Ipv4Addr, id: u16, seq: u16, data: &[u8]) -> BytesMut {
    let mut body = Vec::with_capacity(8 + data.len());
    body.extend_from_slice(&[8, 0, 0, 0]);
    body.extend_from_slice(&id.to_be_bytes());
    body.extend_from_slice(&seq.to_be_bytes());
    body.extend_from_slice(data);
    let csum = checksum_finish(checksum_add(0, &body));
    body[2..4].copy_from_slice(&csum.to_be_bytes());
    build_ip_packet(IpAddr::V4(src), IpAddr::V4(dst), PROTO_ICMPV4, &body).unwrap()
}

fn make_icmpv6_echo(src: Ipv6Addr, dst: Ipv6Addr, id: u16, seq: u16, data: &[u8]) -> BytesMut {
    let mut body = Vec::with_capacity(8 + data.len());
    body.extend_from_slice(&[128, 0, 0, 0]);
    body.extend_from_slice(&id.to_be_bytes());
    body.extend_from_slice(&seq.to_be_bytes());
    body.extend_from_slice(data);
    let pseudo = pseudo_sum(IpAddr::V6(src), IpAddr::V6(dst), PROTO_ICMPV6, body.len()).unwrap();
    let csum = checksum_finish(checksum_add(pseudo, &body));
    body[2..4].copy_from_slice(&csum.to_be_bytes());
    build_ip_packet(IpAddr::V6(src), IpAddr::V6(dst), PROTO_ICMPV6, &body).unwrap()
}
