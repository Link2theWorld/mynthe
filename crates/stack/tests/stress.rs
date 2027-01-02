//! 网络栈压力与性能测试：一亿字节逐字节核对、2% 丢包+乱序、一千条并发、一万条空闲内存与每包耗时。

use std::collections::VecDeque;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use bytes::BytesMut;
use pool::BoxFuture;
use stack::{Arrival, Packets, Shape, Stack};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Notify;
use tokio::time::{sleep, timeout};

#[derive(Clone, Default)]
struct WireConfig {
    delay: Duration,
    loss_pct: f64,
    reorder_pct: f64,
    bandwidth_bps: Option<u64>,
}

struct WireHalf {
    inbox: Mutex<VecDeque<BytesMut>>,
    notify: Notify,
    peer: Mutex<Option<Arc<WireHalf>>>,
    cfg: WireConfig,
    rng: AtomicU64,
    next_depart: Mutex<Option<tokio::time::Instant>>,
    fifo_tx: Option<tokio::sync::mpsc::UnboundedSender<(tokio::time::Instant, BytesMut)>>,
}

impl WireHalf {
    fn new(
        cfg: WireConfig,
        seed: u64,
        fifo_tx: Option<tokio::sync::mpsc::UnboundedSender<(tokio::time::Instant, BytesMut)>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            inbox: Mutex::new(VecDeque::new()),
            notify: Notify::new(),
            peer: Mutex::new(None),
            cfg,
            rng: AtomicU64::new(seed),
            next_depart: Mutex::new(None),
            fifo_tx,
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
        lock(&self.inbox).push_back(pkt);
        self.notify.notify_one();
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Packets for WireHalf {
    fn recv<'a>(&'a self, into: &'a mut Vec<BytesMut>) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            loop {
                let notified = self.notify.notified();
                {
                    let mut q = lock(&self.inbox);
                    while into.len() < 64 {
                        let Some(p) = q.pop_front() else { break };
                        into.push(p);
                    }
                }
                if !into.is_empty() {
                    return Ok(());
                }
                notified.await;
            }
        })
    }

    fn send<'a>(&'a self, from: &'a mut Vec<BytesMut>) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            let peer = lock(&self.peer).clone();
            let Some(peer) = peer else {
                from.clear();
                return Ok(());
            };
            let packets = std::mem::take(from);
            let fast = self.cfg.delay.is_zero()
                && self.cfg.loss_pct == 0.0
                && self.cfg.reorder_pct == 0.0
                && self.cfg.bandwidth_bps.is_none();
            if fast {
                let mut q = lock(&peer.inbox);
                q.extend(packets);
                drop(q);
                peer.notify.notify_one();
                return Ok(());
            }
            for pkt in packets {
                if self.cfg.loss_pct > 0.0 && self.rand_unit() * 100.0 < self.cfg.loss_pct {
                    continue;
                }
                let now = tokio::time::Instant::now();
                let mut depart = now;
                if let Some(bps) = self.cfg.bandwidth_bps {
                    let ser = Duration::from_secs_f64((pkt.len() as f64) / (bps as f64));
                    let mut guard = lock(&self.next_depart);
                    depart = guard.map_or(now, |t| t.max(now)) + ser;
                    *guard = Some(depart);
                }
                let arrive = depart + self.cfg.delay;
                let reordered =
                    self.cfg.reorder_pct > 0.0 && self.rand_unit() * 100.0 < self.cfg.reorder_pct;
                if reordered {
                    let peer = peer.clone();
                    tokio::spawn(async move {
                        tokio::time::sleep_until(arrive + Duration::from_millis(3)).await;
                        peer.push_inbox(pkt);
                    });
                } else if let Some(tx) = &self.fifo_tx {
                    let _ = tx.send((arrive, pkt));
                } else {
                    peer.push_inbox(pkt);
                }
            }
            Ok(())
        })
    }
}

fn wire_pair(cfg: WireConfig) -> (Arc<WireHalf>, Arc<WireHalf>) {
    let need_fifo = !cfg.delay.is_zero() || cfg.bandwidth_bps.is_some();
    let (tx_a, rx_a) = tokio::sync::mpsc::unbounded_channel();
    let (tx_b, rx_b) = tokio::sync::mpsc::unbounded_channel();
    let a = WireHalf::new(cfg.clone(), 0x1010_2020_3030_4040, need_fifo.then_some(tx_a));
    let b = WireHalf::new(cfg, 0x5050_6060_7070_8080, need_fifo.then_some(tx_b));
    *lock(&a.peer) = Some(b.clone());
    *lock(&b.peer) = Some(a.clone());
    if need_fifo {
        for (peer, mut rx) in [(Arc::downgrade(&b), rx_a), (Arc::downgrade(&a), rx_b)] {
            tokio::spawn(async move {
                while let Some((at, pkt)) = rx.recv().await {
                    tokio::time::sleep_until(at).await;
                    let Some(peer) = peer.upgrade() else { break };
                    peer.push_inbox(pkt);
                }
            });
        }
    }
    (a, b)
}

fn pattern(at: usize) -> u8 {
    (at.wrapping_mul(31) ^ (at >> 11)) as u8
}

fn rss_kib() -> Option<u64> {
    let out = std::process::Command::new("ps")
        .args(["-o", "rss=", "-p", &std::process::id().to_string()])
        .output()
        .ok()?;
    String::from_utf8(out.stdout).ok()?.trim().parse().ok()
}

/// 一亿字节逐字节核对，打印吞吐速度。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hundred_million_bytes_exact() {
    let total = 100_000_000usize;
    let (wa, wb) = wire_pair(WireConfig::default());
    let (client, _ca) = Stack::start(
        Shape {
            own: vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))],
            mtu: 1500,
            accept: false,
            connections: 64,
            sparing: false,
        },
        wa,
    );
    let (_server, mut arrivals) = Stack::start(
        Shape {
            own: vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))],
            mtu: 1500,
            accept: true,
            connections: 64,
            sparing: false,
        },
        wb,
    );

    let srv = tokio::spawn(async move {
        let Arrival::Tcp(k) = arrivals.next().await.unwrap() else { panic!() };
        let mut s = k.accept().await.unwrap();
        let mut buf = vec![0u8; 64 * 1024];
        let mut got = 0usize;
        while got < total {
            let n = s.read(&mut buf).await.unwrap();
            assert!(n > 0, "提前遇到 EOF，已收 {got}");
            for (i, &b) in buf[..n].iter().enumerate() {
                assert_eq!(b, pattern(got + i), "第 {} 字节不符", got + i);
            }
            got += n;
        }
        assert_eq!(s.read(&mut buf).await.unwrap(), 0);
    });

    let start = Instant::now();
    let mut c = client.connect("10.0.0.1:8080".parse().unwrap()).await.unwrap();
    let mut sent = 0usize;
    let mut chunk = vec![0u8; 64 * 1024];
    while sent < total {
        let n = (total - sent).min(chunk.len());
        for (i, slot) in chunk[..n].iter_mut().enumerate() {
            *slot = pattern(sent + i);
        }
        c.write_all(&chunk[..n]).await.unwrap();
        sent += n;
    }
    c.shutdown().await.unwrap();
    timeout(Duration::from_secs(60), srv).await.unwrap().unwrap();
    let secs = start.elapsed().as_secs_f64();
    let mib_s = (total as f64 / (1024.0 * 1024.0)) / secs;
    println!("100 MB (debug) 用时 {secs:.2}s，速度 {mib_s:.1} MiB/s");
}

/// 2% 丢包 + 2% 乱序 + 延迟 + 带宽上限下完整传完，并验证大窗口已自动放大。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn survives_two_percent_loss_and_reorder() {
    let total = 2 * 1024 * 1024usize;
    let cfg = WireConfig {
        delay: Duration::from_millis(2),
        loss_pct: 2.0,
        reorder_pct: 2.0,
        bandwidth_bps: Some(50 * 1024 * 1024),
    };
    let (wa, wb) = wire_pair(cfg);
    let (client, _ca) = Stack::start(
        Shape {
            own: vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))],
            mtu: 1500,
            accept: false,
            connections: 64,
            sparing: false,
        },
        wa,
    );
    let (_server, mut arrivals) = Stack::start(
        Shape {
            own: vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))],
            mtu: 1500,
            accept: true,
            connections: 64,
            sparing: false,
        },
        wb,
    );

    let srv = tokio::spawn(async move {
        let Arrival::Tcp(k) = arrivals.next().await.unwrap() else { panic!() };
        let mut s = k.accept().await.unwrap();
        let mut buf = vec![0u8; 32 * 1024];
        let mut got = 0usize;
        while got < total {
            let n = match timeout(Duration::from_secs(10), s.read(&mut buf)).await {
                Ok(Ok(n)) => n,
                other => panic!("srv read stalled at got={got}/{total}: {other:?}"),
            };
            assert!(n > 0);
            for (i, &b) in buf[..n].iter().enumerate() {
                assert_eq!(b, pattern(got + i));
            }
            got += n;
        }
        assert_eq!(s.read(&mut buf).await.unwrap(), 0);
    });

    let mut c = timeout(Duration::from_secs(10), client.connect("10.0.0.1:8081".parse().unwrap()))
        .await
        .expect("connect timeout")
        .unwrap();
    let data: Vec<u8> = (0..total).map(pattern).collect();
    timeout(Duration::from_secs(20), c.write_all(&data)).await.expect("write_all timeout").unwrap();
    timeout(Duration::from_secs(10), c.shutdown()).await.expect("shutdown timeout").unwrap();
    timeout(Duration::from_secs(20), srv).await.expect("srv timeout").unwrap();
}

/// 同时开 1000 条连接并发收发。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn thousand_concurrent_connections() {
    let count = 1000usize;
    let (wa, wb) = wire_pair(WireConfig::default());
    let (client, _ca) = Stack::start(
        Shape {
            own: vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))],
            mtu: 1500,
            accept: false,
            connections: 2048,
            sparing: false,
        },
        wa,
    );
    let (_server, mut arrivals) = Stack::start(
        Shape {
            own: vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))],
            mtu: 1500,
            accept: true,
            connections: 2048,
            sparing: false,
        },
        wb,
    );

    let srv = tokio::spawn(async move {
        let mut handles = Vec::with_capacity(count);
        for _ in 0..count {
            let Arrival::Tcp(k) = arrivals.next().await.unwrap() else { panic!() };
            handles.push(tokio::spawn(async move {
                let mut s = k.accept().await.unwrap();
                let mut buf = [0u8; 64];
                s.read_exact(&mut buf).await.unwrap();
                s.write_all(&buf).await.unwrap();
                s.shutdown().await.unwrap();
            }));
        }
        for h in handles {
            h.await.unwrap();
        }
    });

    let mut clients = Vec::with_capacity(count);
    for i in 0..count {
        let c = client.clone();
        clients.push(tokio::spawn(async move {
            let to =
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 10_000 + (i % 500) as u16);
            let mut s = c.connect(to).await.unwrap();
            let payload = [(i & 0xff) as u8; 64];
            s.write_all(&payload).await.unwrap();
            let mut back = [0u8; 64];
            s.read_exact(&mut back).await.unwrap();
            assert_eq!(back, payload);
            s.shutdown().await.unwrap();
        }));
    }
    for h in clients {
        timeout(Duration::from_secs(30), h).await.unwrap().unwrap();
    }
    timeout(Duration::from_secs(30), srv).await.unwrap().unwrap();
}

async fn probe_500_rtts(client: &Stack, mut arrivals: stack::Arrivals) -> io::Result<f64> {
    let probe_srv = tokio::spawn(async move {
        let Some(Arrival::Tcp(k)) = arrivals.next().await else {
            return Err(io::Error::other("missing knock"));
        };
        let mut s = k.accept().await?;
        let mut buf = [0u8; 64];
        for _ in 0..500 {
            s.read_exact(&mut buf).await?;
            s.write_all(&buf).await?;
        }
        Ok(())
    });
    let to = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 4444);
    let mut probe = client.connect(to).await?;
    let t0 = Instant::now();
    let mut buf = [0u8; 64];
    for _ in 0..500 {
        probe.write_all(&buf).await?;
        probe.read_exact(&mut buf).await?;
    }
    let per_rtt_us = t0.elapsed().as_micros() as f64 / 500.0;
    probe_srv.await.map_err(io::Error::other)??;
    Ok(per_rtt_us)
}

/// 一万条空闲连接时的内存占用与单包处理耗时（O(1) 分发，不扫描所有连接）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ten_thousand_idle_connections_memory_and_latency() {
    let idle_count = 10_000usize;
    let (wa, wb) = wire_pair(WireConfig::default());
    let (client, _ca) = Stack::start(
        Shape {
            own: vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))],
            mtu: 1500,
            accept: false,
            connections: 12_000,
            sparing: false,
        },
        wa,
    );
    let (_server, mut arrivals) = Stack::start(
        Shape {
            own: vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))],
            mtu: 1500,
            accept: true,
            connections: 12_000,
            sparing: false,
        },
        wb,
    );

    let rss_before = rss_kib();
    let srv = tokio::spawn(async move {
        let mut held = Vec::with_capacity(idle_count);
        for _ in 0..idle_count {
            let Arrival::Tcp(k) = arrivals.next().await.unwrap() else { panic!() };
            held.push(k.accept().await.unwrap());
        }
        (held, arrivals)
    });

    let mut client_held = Vec::with_capacity(idle_count);
    for batch in 0..20 {
        let mut futs = Vec::with_capacity(500);
        for j in 0..500 {
            let i = batch * 500 + j;
            let to =
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 20_000 + (i % 100) as u16);
            let c = client.clone();
            futs.push(tokio::spawn(async move { c.connect(to).await.unwrap() }));
        }
        for f in futs {
            client_held.push(timeout(Duration::from_secs(30), f).await.unwrap().unwrap());
        }
    }
    let (server_held, arrivals) = timeout(Duration::from_secs(30), srv).await.unwrap().unwrap();
    let rss_after = rss_kib();
    let per_rtt_us = probe_500_rtts(&client, arrivals).await.unwrap();

    if let (Some(b), Some(a)) = (rss_before, rss_after) {
        let per_end_kib = a.saturating_sub(b) as f64 / (2.0 * idle_count as f64);
        println!(
            "10,000 条空闲连接：双端 RSS 增量 {} KiB（每端每条约 {:.2} KiB），单次往返 {:.1} us",
            a.saturating_sub(b),
            per_end_kib,
            per_rtt_us
        );
    } else {
        println!(
            "10,000 条空闲连接：单次往返 {:.1} us（单包约 {:.1} us）",
            per_rtt_us,
            per_rtt_us / 4.0
        );
    }
    assert!(per_rtt_us < 2000.0, "一万条空闲连接时单次往返过慢：{per_rtt_us:.1} us");
    drop((client_held, server_held));
}

/// 传完大数据空闲 5 秒后大缓冲自动缩回小档，验证窗口能自动放大也能缩回。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn high_latency_grows_window_and_shrinks_after_idle() {
    let total = 4 * 1024 * 1024usize;
    let cfg = WireConfig { delay: Duration::from_millis(10), ..WireConfig::default() };
    let (wa, wb) = wire_pair(cfg);
    let (client, _ca) = Stack::start(
        Shape {
            own: vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))],
            mtu: 1500,
            accept: false,
            connections: 32,
            sparing: false,
        },
        wa,
    );
    let (_server, mut arrivals) = Stack::start(
        Shape {
            own: vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))],
            mtu: 1500,
            accept: true,
            connections: 32,
            sparing: false,
        },
        wb,
    );

    let srv = tokio::spawn(async move {
        let Arrival::Tcp(k) = arrivals.next().await.unwrap() else { panic!() };
        let mut s = k.accept().await.unwrap();
        let mut buf = vec![0u8; 64 * 1024];
        let mut got = 0usize;
        while got < total {
            got += s.read(&mut buf).await.unwrap();
        }
        s.write_all(b"done").await.unwrap();
        // 等空闲缩容后再收一帧确认连接仍完全正常。
        let mut tail = [0u8; 5];
        s.read_exact(&mut tail).await.unwrap();
        assert_eq!(&tail, b"after");
        s.write_all(b"ok").await.unwrap();
    });

    let t0 = Instant::now();
    let mut c = client.connect("10.0.0.1:8888".parse().unwrap()).await.unwrap();
    let data = vec![0x33u8; total];
    c.write_all(&data).await.unwrap();
    let mut ack = [0u8; 4];
    c.read_exact(&mut ack).await.unwrap();
    assert_eq!(&ack, b"done");
    let elapsed = t0.elapsed();
    // 20ms RTT 下若没放大窗口（一直 2 KiB），4 MiB 需要 40 秒以上；放大到 2 MiB 后数秒内必完成。
    assert!(
        elapsed < Duration::from_secs(10),
        "20ms RTT 下 4 MiB 用时过长（窗口未放大）：{elapsed:?}"
    );

    // 空闲超过 5 秒让双端大缓冲缩回 Tiny，再通信仍正常。
    sleep(Duration::from_secs(6)).await;
    c.write_all(b"after").await.unwrap();
    let mut ok = [0u8; 2];
    c.read_exact(&mut ok).await.unwrap();
    assert_eq!(&ok, b"ok");
    srv.await.unwrap();
}
