//! 路上乱来：丢包、重复、乱序、断一阵、对方缺这缺那，两边程序读写忽快忽慢。
//! 不管怎样，内容一字不差，不多不少，也不会卡死。时间是假的。

use std::io;
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::BytesMut;
use pool::BoxFuture;
use stack::{Arrival, Packets, Shape, Stack};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Mutex as AsyncMutex, mpsc};
use tokio::time::{Instant, sleep, sleep_until, timeout};

/// 可以重来的随机数。
struct Dice(u64);

impl Dice {
    /// 0 到 `most`（不含）。
    fn roll(&mut self, most: u64) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut n = self.0;
        n = (n ^ (n >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        n = (n ^ (n >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        (n ^ (n >> 31)) % most.max(1)
    }

    fn hits(&mut self, percent: u64) -> bool {
        self.roll(100) < percent
    }
}

/// 这一回路上是什么样。
#[derive(Debug, Clone, Copy)]
struct Mood {
    delay_us: u64,
    /// 晚到的最多再晚多少。
    late_us: u64,
    loss: u64,
    double: u64,
    late: u64,
    /// 隔这么多秒断一次，断这么多秒。
    gap: Option<(u64, u64)>,
    /// 把开头包里的这些选项抹掉：对方不会。
    strip: [Option<u8>; 2],
}

struct End {
    mood: Mood,
    begun: Instant,
    /// 一共发了几个包。
    count: AtomicUsize,
    dice: Mutex<Dice>,
    out: mpsc::UnboundedSender<(Instant, BytesMut)>,
    inbox: AsyncMutex<mpsc::UnboundedReceiver<BytesMut>>,
}

impl Packets for End {
    fn recv<'a>(&'a self, into: &'a mut Vec<BytesMut>) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            let mut inbox = self.inbox.lock().await;
            into.push(inbox.recv().await.ok_or(io::ErrorKind::BrokenPipe)?);
            while let Ok(more) = inbox.try_recv() {
                into.push(more);
            }
            Ok(())
        })
    }

    fn send<'a>(&'a self, from: &'a mut Vec<BytesMut>) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            let (now, mood) = (Instant::now(), self.mood);
            let passed = (now - self.begun).as_secs();
            let down = mood.gap.is_some_and(|(every, long)| passed % (every + long) >= every);
            let Ok(mut dice) = self.dice.lock() else { return Ok(()) };
            self.count.fetch_add(from.len(), Ordering::Relaxed);
            for mut packet in from.drain(..) {
                strip(&mut packet, mood.strip);
                for _ in 0..1 + u8::from(dice.hits(mood.double)) {
                    if down || dice.hits(mood.loss) {
                        continue;
                    }
                    let late = if dice.hits(mood.late) { dice.roll(mood.late_us) } else { 0 };
                    let at = now + Duration::from_micros(mood.delay_us + late);
                    let _ = self.out.send((at, packet.clone()));
                }
            }
            Ok(())
        })
    }
}

/// 开头包里的这些选项换成空的，校验和重算。
#[cfg(test)]
fn strip(packet: &mut BytesMut, kinds: [Option<u8>; 2]) {
    let Some(tcp) = packet.get_mut(20..).filter(|tcp| tcp.len() > 20 && tcp[13] & 2 != 0) else {
        return;
    };
    let (mut at, end) = (20, usize::from(tcp[12] >> 4) * 4);
    while at < end {
        let len = if tcp[at] < 2 { 1 } else { usize::from(tcp[at + 1]) };
        if kinds.contains(&Some(tcp[at])) {
            tcp[at..at + len].fill(1);
        }
        at += len;
    }
    tcp[16..18].fill(0);
    let len = tcp.len() as u32;
    let words = packet[12..].chunks(2);
    let sum = words.map(|w| u32::from(w[0]) << 8 | u32::from(*w.get(1).unwrap_or(&0)));
    let mut sum = sum.sum::<u32>() + 6 + len;
    while sum > 0xffff {
        sum = (sum >> 16) + (sum & 0xffff);
    }
    packet[36..38].copy_from_slice(&(!(sum as u16)).to_be_bytes());
}

fn end(
    mood: Mood,
    seed: u64,
    inbox: mpsc::UnboundedReceiver<BytesMut>,
    to: mpsc::UnboundedSender<BytesMut>,
) -> Arc<End> {
    let (out, mut road) = mpsc::unbounded_channel::<(Instant, BytesMut)>();
    tokio::spawn(async move {
        while let Some((at, packet)) = road.recv().await {
            let to = to.clone();
            tokio::spawn(async move {
                sleep_until(at).await;
                let _ = to.send(packet);
            });
        }
    });
    let (inbox, dice) = (AsyncMutex::new(inbox), Mutex::new(Dice(seed)));
    Arc::new(End { mood, begun: Instant::now(), count: AtomicUsize::new(0), dice, out, inbox })
}

fn letter(at: usize, side: u8) -> u8 {
    (at.wrapping_mul(0x9e37_79b1) >> 24) as u8 ^ side
}

/// 忽快忽慢地写完。
#[cfg(test)]
async fn pour(
    mut into: impl AsyncWrite + Unpin,
    total: usize,
    side: u8,
    mut dice: Dice,
    slow: u64,
) {
    let mut at = 0;
    while at < total {
        let n = (dice.roll(40_000) as usize + 1).min(total - at);
        let block: Vec<u8> = (at..at + n).map(|at| letter(at, side)).collect();
        into.write_all(&block).await.expect("写不下去");
        at += n;
        if dice.hits(slow) {
            sleep(Duration::from_millis(dice.roll(3000))).await;
        }
    }
    into.shutdown().await.expect("收不了尾");
}

/// 忽快忽慢地读，一个一个字节地对。
#[cfg(test)]
async fn drain(
    mut from: impl AsyncRead + Unpin,
    total: usize,
    side: u8,
    mut dice: Dice,
    slow: u64,
) {
    let (mut at, mut buf) = (0, vec![0; 50_000]);
    loop {
        let most = dice.roll(50_000) as usize + 1;
        let n = from.read(&mut buf[..most]).await.unwrap_or_else(|e| panic!("读到 {at}：{e}"));
        if n == 0 {
            break;
        }
        let same = buf[..n].iter().enumerate().all(|(i, b)| *b == letter(at + i, side));
        assert!(same, "从 {at} 起的 {n} 个字节里有错");
        at += n;
        if dice.hits(slow) {
            sleep(Duration::from_millis(dice.roll(5000))).await;
        }
    }
    assert_eq!(at, total, "不多不少");
}

#[cfg(test)]
fn mood(dice: &mut Dice) -> Mood {
    let strips = [Some(4), Some(8), Some(3)];
    let mut pick = || strips.get(dice.roll(6) as usize).copied().flatten();
    let strip = [pick(), pick()];
    Mood {
        delay_us: [20, 1000, 20_000, 150_000][dice.roll(4) as usize],
        late_us: [100, 5000, 60_000][dice.roll(3) as usize],
        loss: [0, 1, 3, 10][dice.roll(4) as usize],
        double: [0, 2, 20][dice.roll(3) as usize],
        late: [0, 1, 30][dice.roll(3) as usize],
        gap: dice.hits(30).then(|| (5 + dice.roll(20), 1 + dice.roll(12))),
        strip,
    }
}

/// 走一回。连都没连上（开头几个包全丢了）不算。
#[cfg(test)]
async fn once(seed: u64) -> bool {
    let mut dice = Dice(seed);
    let mood = mood(&mut dice);
    let ((to_a, a), (to_b, b)) = (mpsc::unbounded_channel(), mpsc::unbounded_channel());
    let (left, right) = (end(mood, seed ^ 1, a, to_b), end(mood, seed ^ 2, b, to_a));
    let shape = |ip: [u8; 4], accept| Shape {
        own: vec![IpAddr::from(ip)],
        mtu: 1400,
        accept,
        connections: 8,
        sparing: false,
    };
    let ends = [left.clone(), right.clone()];
    let (client, _none) = Stack::start(shape([10, 0, 0, 1], false), left);
    let (_server, mut arrivals) = Stack::start(shape([10, 0, 0, 2], true), right);
    let to = "10.0.0.2:80".parse().expect("写死的地址");
    let dialed = tokio::spawn(async move { (client.connect(to).await, client) });
    let knocked = tokio::spawn(async move {
        let first = timeout(Duration::from_secs(60), arrivals.next()).await.ok()?;
        let Some(Arrival::Tcp(knock)) = first else { return None };
        Some((knock.accept().await.ok()?, arrivals))
    });
    let ((Ok(ours), _client), Ok(Some((theirs, _arrivals)))) =
        (dialed.await.expect("连的那一半"), knocked.await)
    else {
        return false;
    };
    let (up, down) = (dice.roll(3_000_000) as usize, dice.roll(600_000) as usize);
    let slow = [0, 2, 20][dice.roll(3) as usize];
    let mut fresh = || Dice(dice.roll(u64::MAX));
    let (from_ours, to_theirs) = tokio::io::split(ours);
    let (from_theirs, to_ours) = tokio::io::split(theirs);
    let jobs = [
        tokio::spawn(pour(to_theirs, up, 1, fresh(), slow)),
        tokio::spawn(pour(to_ours, down, 2, fresh(), slow)),
        tokio::spawn(drain(from_theirs, up, 1, fresh(), slow)),
        tokio::spawn(drain(from_ours, down, 2, fresh(), slow)),
    ];
    let least = (up + down) / 1300;
    for job in jobs {
        tokio::pin!(job);
        // 一边等一边数：再怎么丢，也不该发疯一样地发。
        while let Err(_slow) = timeout(Duration::from_secs(1), &mut job).await.map(|done| {
            done.unwrap_or_else(|e| panic!("第 {seed} 回，{mood:?}：{e}"));
        }) {
            let sent: usize = ends.iter().map(|end| end.count.load(Ordering::Relaxed)).sum();
            assert!(
                sent < 8 * least + 3000,
                "第 {seed} 回，{mood:?}：{least} 个包的事发了 {sent} 个"
            );
        }
    }
    true
}

#[tokio::test(start_paused = true)]
async fn nothing_is_lost_or_changed_whatever_happens() {
    let told = |name| std::env::var(name).ok().and_then(|n| n.parse::<u64>().ok());
    let from = told("SEED").unwrap_or(1);
    let seeds = from..from + told("ROUNDS").unwrap_or(150);
    let (all, mut met) = (seeds.clone().count(), 0);
    for seed in seeds {
        met += usize::from(once(seed).await);
        if std::env::var("SHOW").is_ok() {
            println!("第 {seed} 回好了");
        }
    }
    println!("{all} 回里连上了 {met} 回，内容全对");
    assert!(met * 10 >= all * 9);
}
