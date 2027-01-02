//! 用户态网络栈发布模式测速程序：`cargo run --release -p stack --example speed`。
//!
//! 管：测量无延迟 100 MB 吞吐、20 ms RTT 100 MB 吞吐（检验大窗口自动放大）以及
//!     10,000 条空闲连接下的每包耗时和双端 RSS 增量。
//! 不管：协议正确性断言（那些在 `cargo test -p stack` 里）。

use std::collections::VecDeque;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::BytesMut;
use pool::BoxFuture;
use stack::{Arrival, Packets, Shape, Stack};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Notify;

struct Wire {
    inbox: Mutex<VecDeque<BytesMut>>,
    notify: Notify,
    peer: Mutex<Option<Arc<Wire>>>,
    delay: Duration,
    delay_tx: Option<tokio::sync::mpsc::UnboundedSender<(tokio::time::Instant, Vec<BytesMut>)>>,
}

impl Wire {
    fn pair(delay: Duration) -> (Arc<Self>, Arc<Self>) {
        let mk = |tx| {
            Arc::new(Self {
                inbox: Mutex::new(VecDeque::new()),
                notify: Notify::new(),
                peer: Mutex::new(None),
                delay,
                delay_tx: tx,
            })
        };
        let (tx_a, rx_a) = tokio::sync::mpsc::unbounded_channel();
        let (tx_b, rx_b) = tokio::sync::mpsc::unbounded_channel();
        let a = mk((!delay.is_zero()).then_some(tx_a));
        let b = mk((!delay.is_zero()).then_some(tx_b));
        if let Ok(mut g) = a.peer.lock() {
            *g = Some(b.clone());
        }
        if let Ok(mut g) = b.peer.lock() {
            *g = Some(a.clone());
        }
        if !delay.is_zero() {
            for (peer, mut rx) in [(Arc::downgrade(&b), rx_a), (Arc::downgrade(&a), rx_b)] {
                tokio::spawn(async move {
                    while let Some((at, pkts)) = rx.recv().await {
                        tokio::time::sleep_until(at).await;
                        let Some(peer) = peer.upgrade() else { break };
                        if let Ok(mut q) = peer.inbox.lock() {
                            q.extend(pkts);
                        }
                        peer.notify.notify_one();
                    }
                });
            }
        }
        (a, b)
    }
}

impl Packets for Wire {
    fn recv<'a>(&'a self, into: &'a mut Vec<BytesMut>) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            loop {
                let notified = self.notify.notified();
                if let Ok(mut q) = self.inbox.lock() {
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
            let peer = self.peer.lock().ok().and_then(|g| g.clone());
            let packets = std::mem::take(from);
            let Some(peer) = peer else { return Ok(()) };
            if let Some(tx) = &self.delay_tx {
                let _ = tx.send((tokio::time::Instant::now() + self.delay, packets));
            } else {
                if let Ok(mut q) = peer.inbox.lock() {
                    q.extend(packets);
                }
                peer.notify.notify_one();
            }
            Ok(())
        })
    }
}

async fn bench_bulk(label: &str, bytes: usize, one_way_delay: Duration) -> io::Result<()> {
    let (wa, wb) = Wire::pair(one_way_delay);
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
        let Some(Arrival::Tcp(k)) = arrivals.next().await else {
            return Err(io::Error::other("no knock"));
        };
        let mut s = k.accept().await?;
        let mut buf = vec![0u8; 64 * 1024];
        let mut got = 0usize;
        while got < bytes {
            let n = s.read(&mut buf).await?;
            if n == 0 {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
            }
            got += n;
        }
        Ok(())
    });

    let t0 = Instant::now();
    let to = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 8080);
    let mut c = client.connect(to).await?;
    let block = vec![0x55u8; 64 * 1024];
    let mut left = bytes;
    while left > 0 {
        let n = left.min(block.len());
        if let Some(slice) = block.get(..n) {
            c.write_all(slice).await?;
        }
        left -= n;
    }
    c.shutdown().await?;
    srv.await.map_err(io::Error::other)??;
    let secs = t0.elapsed().as_secs_f64();
    let mib_s = (bytes as f64 / (1024.0 * 1024.0)) / secs;
    println!("{label}: {bytes} 字节，用时 {secs:.3}s，吞吐 {mib_s:.1} MiB/s");
    Ok(())
}

async fn measure_probe_rtt(client: &Stack, mut arrivals: stack::Arrivals) -> io::Result<f64> {
    let probe_srv = tokio::spawn(async move {
        let Some(Arrival::Tcp(k)) = arrivals.next().await else { return };
        let Ok(mut s) = k.accept().await else { return };
        let mut b = [0u8; 64];
        for _ in 0..2000 {
            if s.read_exact(&mut b).await.is_err() || s.write_all(&b).await.is_err() {
                break;
            }
        }
    });
    let mut probe =
        client.connect(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 5555)).await?;
    let t0 = Instant::now();
    let mut b = [0u8; 64];
    for _ in 0..2000 {
        probe.write_all(&b).await?;
        probe.read_exact(&mut b).await?;
    }
    let per_rtt_us = t0.elapsed().as_micros() as f64 / 2000.0;
    let _ = probe_srv.await;
    Ok(per_rtt_us)
}

async fn bench_idle_10k() -> io::Result<()> {
    let count = 10_000usize;
    let (wa, wb) = Wire::pair(Duration::ZERO);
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

    let before = rss_kib();
    let srv = tokio::spawn(async move {
        let mut held = Vec::with_capacity(count);
        for _ in 0..count {
            let Some(Arrival::Tcp(k)) = arrivals.next().await else { break };
            if let Ok(s) = k.accept().await {
                held.push(s);
            }
        }
        (held, arrivals)
    });
    let mut held_c = Vec::with_capacity(count);
    for batch in 0..20 {
        let mut futs = Vec::with_capacity(500);
        for j in 0..500 {
            let i = batch * 500 + j;
            let to =
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 20_000 + (i % 100) as u16);
            let c = client.clone();
            futs.push(tokio::spawn(async move { c.connect(to).await }));
        }
        for f in futs {
            if let Ok(Ok(s)) = f.await {
                held_c.push(s);
            }
        }
    }
    let (held_s, arrivals) = srv.await.map_err(io::Error::other)?;
    let after = rss_kib();
    let per_rtt_us = measure_probe_rtt(&client, arrivals).await?;
    if let (Some(b), Some(a)) = (before, after) {
        let per_end = a.saturating_sub(b) as f64 / (2.0 * count as f64);
        println!(
            "10,000 空闲连接: 双端 RSS 增量 {} KiB（每端每条 {:.2} KiB），单次往返 {:.1} us",
            a.saturating_sub(b),
            per_end,
            per_rtt_us
        );
    } else {
        println!(
            "10,000 空闲连接: 单次往返 {:.1} us（单包约 {:.1} us）",
            per_rtt_us,
            per_rtt_us / 4.0
        );
    }
    drop((held_c, held_s));
    Ok(())
}

fn rss_kib() -> Option<u64> {
    let out = std::process::Command::new("ps")
        .args(["-o", "rss=", "-p", &std::process::id().to_string()])
        .output()
        .ok()?;
    String::from_utf8(out.stdout).ok()?.trim().parse().ok()
}

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() -> io::Result<()> {
    bench_bulk("0ms RTT 100MB", 100_000_000, Duration::ZERO).await?;
    bench_bulk("20ms RTT 100MB", 100_000_000, Duration::from_millis(10)).await?;
    bench_idle_10k().await?;
    Ok(())
}
