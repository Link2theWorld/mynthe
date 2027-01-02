//! 又慢又丢包的路上，一条连接传得多快。时间是假的：跑得快，每次结果也一样。

use std::io;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::BytesMut;
use pool::BoxFuture;
use stack::{Arrival, Packets, Shape, Stack};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Mutex as AsyncMutex, mpsc};
use tokio::time::{Instant, sleep_until};

/// 一条路：来回多少毫秒，每个方向丢百分之几，每秒多少字节，路由器里最多攒多少字节（再多就丢）。
#[derive(Clone, Copy)]
struct Road {
    rtt_ms: u64,
    loss: f64,
    speed: f64,
    queue: f64,
}

struct End {
    road: Road,
    out: mpsc::UnboundedSender<(Instant, BytesMut)>,
    inbox: AsyncMutex<mpsc::UnboundedReceiver<(Instant, BytesMut)>>,
    /// 随机数，和这一头的线路空出来的时间。
    line: Mutex<(u64, Instant)>,
}

impl Packets for End {
    fn recv<'a>(&'a self, into: &'a mut Vec<BytesMut>) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            let mut inbox = self.inbox.lock().await;
            let (at, packet) = inbox.recv().await.ok_or(io::ErrorKind::BrokenPipe)?;
            sleep_until(at).await;
            into.push(packet);
            Ok(())
        })
    }

    fn send<'a>(&'a self, from: &'a mut Vec<BytesMut>) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            let now = Instant::now();
            let Ok(mut line) = self.line.lock() else { return Ok(()) };
            for packet in from.drain(..) {
                line.0 = line.0.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
                let lost = (line.0 >> 33) as f64 / (1u64 << 31) as f64 * 100.0 < self.road.loss;
                let free = line.1.max(now);
                let waiting = (free - now).as_secs_f64() * self.road.speed;
                if lost || waiting > self.road.queue {
                    continue;
                }
                line.1 = free + Duration::from_secs_f64(packet.len() as f64 / self.road.speed);
                let at = line.1 + Duration::from_micros(self.road.rtt_ms * 500);
                let _ = self.out.send((at, packet));
            }
            Ok(())
        })
    }
}

fn ends(road: Road, seed: u64) -> (Arc<End>, Arc<End>) {
    let ((a, from_a), (b, from_b)) = (mpsc::unbounded_channel(), mpsc::unbounded_channel());
    let end = |out, inbox, seed| {
        let (inbox, line) = (AsyncMutex::new(inbox), Mutex::new((seed, Instant::now())));
        Arc::new(End { road, out, inbox, line })
    };
    (end(a, from_b, seed), end(b, from_a, seed ^ 0xabcd_1234))
}

/// 传这么多要多久（从开始连算起），每秒多少兆。
#[cfg(test)]
async fn speed(road: Road, seed: u64, bytes: usize) -> f64 {
    let (left, right) = ends(road, seed);
    let shape = |ip: [u8; 4], accept| Shape {
        own: vec![IpAddr::from(ip)],
        mtu: 1400,
        accept,
        connections: 8,
        sparing: false,
    };
    let begun = Instant::now();
    let (client, _none) = Stack::start(shape([10, 0, 0, 1], false), left);
    let (_server, mut arrivals) = Stack::start(shape([10, 0, 0, 2], true), right);
    let sent = tokio::spawn(async move {
        let mut up = client.connect("10.0.0.2:80".parse().unwrap()).await.unwrap();
        up.write_all(&vec![7; bytes]).await.unwrap();
        up.shutdown().await.unwrap();
        up.read_to_end(&mut Vec::new()).await.unwrap();
    });
    let Some(Arrival::Tcp(knock)) = arrivals.next().await else { panic!() };
    let mut down = knock.accept().await.unwrap();
    let (mut got, mut buf) = (0, vec![0; 65536]);
    loop {
        match down.read(&mut buf).await.unwrap() {
            0 => break,
            n => got += n,
        }
    }
    assert_eq!(got, bytes);
    let took = begun.elapsed().as_secs_f64();
    down.shutdown().await.unwrap();
    sent.await.unwrap();
    bytes as f64 / took / 1e6
}

#[tokio::test(start_paused = true)]
async fn speed_on_bad_roads() {
    let wifi = Road { rtt_ms: 5, loss: 0.0, speed: 30e6, queue: 200e3 };
    let ocean = Road { rtt_ms: 150, loss: 0.0, speed: 25e6, queue: 2e6 };
    let roads = [
        ("家里无线网，路由器攒不下太多", wifi, 64 << 20, 25.0),
        ("跨洋", ocean, 64 << 20, 13.0),
        ("跨洋，丢千分之五", Road { loss: 0.5, ..ocean }, 16 << 20, 4.0),
        ("跨洋，丢百分之三", Road { loss: 3.0, ..ocean }, 8 << 20, 2.0),
    ];
    for (name, road, bytes, least) in roads {
        let mut all = vec![];
        for seed in 1..=5 {
            all.push(speed(road, seed * 7919, bytes).await);
        }
        all.sort_by(f64::total_cmp);
        println!("{name}：中位 {:.2} MB/s，最慢 {:.2}，最快 {:.2}", all[2], all[0], all[4]);
        assert!(all[2] > least, "{name}：只有 {:.2} MB/s", all[2]);
    }
}
