//! Mux.Cool 连接池与 `SsStream` 的全内存测试（零套接字，沙箱内可直接完整执行）：
//! 8 并发、128 总流上限、空闲回收（虚拟时钟）、单流溢出隔离、丢弃停任务、空闲不攥池缓冲，
//! 以及 8 MB 来回逐字节核对、100 条并发、一边不读、半关闭、对端突然断开。

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use model::Dest;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::sync::{Notify, mpsc};
use tokio::time::{advance, timeout};

use super::super::Clock;
use super::super::addr::read_addr;
use super::super::crypto::{Keys, Method, SaltFilter};
use super::super::mux::{MAX_CONCURRENCY, MAX_TOTAL_STREAMS, MuxPool, MuxTiming};
use super::super::mux_stream::MAX_STREAM_BUF;
use super::super::mux_wire::{
    OPT_DATA, OPT_ERROR, STATUS_END, STATUS_KEEP, STATUS_NEW, encode_end, encode_keep,
};
use super::super::stream::SsStream;
use crate::testing::pattern;
use crate::{BoxFuture, LineError, Stream};

/// 服务端听到了什么。
#[derive(Default)]
struct Heard {
    /// 每一帧的编号和种类，按先后。
    frames: Vec<(u16, u8)>,
    /// 好好说完的那些，各说了什么。
    whole: Vec<Vec<u8>>,
    /// 中止的那些的编号。
    aborted: Vec<u16>,
}

struct MockPool {
    pool: Arc<MuxPool>,
    dials: Arc<AtomicUsize>,
    closed: Arc<Notify>,
    heard: Arc<std::sync::Mutex<Heard>>,
    kill: Arc<Notify>,
    reject_dials: Arc<AtomicBool>,
}

struct ServerState {
    tx: mpsc::UnboundedSender<Vec<u8>>,
    heard: Arc<std::sync::Mutex<Heard>>,
    flood_id: Option<u16>,
    ss_plain_mode: bool,
    half_bufs: HashMap<u16, Vec<u8>>,
    modes: HashMap<u16, u8>,
    addr_done: HashMap<u16, bool>,
    dl_hdr: HashMap<u16, Vec<u8>>,
}

impl ServerState {
    fn handle_frame(&mut self, id: u16, status: u8, opt: u8, mut payload: Vec<u8>) {
        self.heard.lock().unwrap().frames.push((id, status));
        if status == STATUS_NEW && self.flood_id == Some(id) {
            let tx = self.tx.clone();
            tokio::spawn(async move {
                let chunk = vec![0xABu8; 32 * 1024];
                let mut sent = 0;
                while sent <= MAX_STREAM_BUF + 128 * 1024 {
                    if tx.send(encode_keep(id, &chunk).unwrap()).is_err() {
                        break;
                    }
                    sent += chunk.len();
                }
            });
            return;
        }
        if self.ss_plain_mode
            && !payload.is_empty()
            && !self.addr_done.get(&id).copied().unwrap_or(false)
        {
            let mut r = hello::wire::Reader::new(&payload);
            let _ = read_addr(&mut r).expect("SS 明文目标地址头");
            let used = payload.len() - r.rest().len();
            payload.drain(..used);
            self.addr_done.insert(id, true);
        }
        if !payload.is_empty() && matches!(status, STATUS_NEW | STATUS_KEEP) {
            self.handle_data(id, payload);
        }
        if status == STATUS_END {
            self.handle_end(id, opt & OPT_ERROR != 0);
        }
    }

    fn handle_data(&mut self, id: u16, mut payload: Vec<u8>) {
        if !self.ss_plain_mode {
            let _ = self.tx.send(encode_keep(id, &payload).unwrap());
            return;
        }
        let mode = match self.modes.get(&id).copied() {
            Some(m) => m,
            None => {
                let first = payload.remove(0);
                self.modes.insert(id, first);
                first
            }
        };
        match mode {
            b'E' if !payload.is_empty() => {
                let _ = self.tx.send(encode_keep(id, &payload).unwrap());
            }
            b'H' => self.half_bufs.entry(id).or_default().extend_from_slice(&payload),
            b'D' => {
                let h = self.dl_hdr.entry(id).or_default();
                h.extend_from_slice(&payload);
                if h.len() >= 8 {
                    let want = u64::from_be_bytes(h[..8].try_into().unwrap()) as usize;
                    let tx = self.tx.clone();
                    tokio::spawn(async move {
                        let mut at = 0;
                        while at < want {
                            let take = (want - at).min(16 * 1024);
                            let blk: Vec<u8> = (at..at + take).map(pattern).collect();
                            if tx.send(encode_keep(id, &blk).unwrap()).is_err() {
                                return;
                            }
                            at += take;
                        }
                        let _ = tx.send(encode_end(id, false));
                    });
                }
            }
            _ => {}
        }
    }

    fn handle_end(&mut self, id: u16, is_err: bool) {
        if is_err {
            self.heard.lock().unwrap().aborted.push(id);
        } else {
            // 和官方服务端一样：收到“结束”就整条扔掉，什么都不回。
            self.heard.lock().unwrap().whole.extend(self.half_bufs.remove(&id));
        }
        self.modes.remove(&id);
        self.addr_done.remove(&id);
        self.dl_hdr.remove(&id);
    }
}

fn try_take_frame(buf: &mut Vec<u8>) -> Option<(u16, u8, u8, Vec<u8>)> {
    if buf.len() < 2 {
        return None;
    }
    let meta_len = u16::from_be_bytes([buf[0], buf[1]]) as usize;
    if buf.len() < 2 + meta_len {
        return None;
    }
    let id = u16::from_be_bytes([buf[2], buf[3]]);
    let status = buf[4];
    let opt = buf[5];
    let mut total = 2 + meta_len;
    let payload = if opt & OPT_DATA != 0 {
        if buf.len() < total + 2 {
            return None;
        }
        let dlen = u16::from_be_bytes([buf[total], buf[total + 1]]) as usize;
        total += 2;
        if buf.len() < total + dlen {
            return None;
        }
        let p = buf[total..total + dlen].to_vec();
        total += dlen;
        p
    } else {
        Vec::new()
    };
    buf.drain(..total);
    Some((id, status, opt, payload))
}

async fn run_mock_mux_server(
    io: DuplexStream,
    closed: Arc<Notify>,
    heard: Arc<std::sync::Mutex<Heard>>,
    flood_id: Option<u16>,
    kill: Arc<Notify>,
    ss_plain_mode: bool,
) {
    let (mut r, mut w) = tokio::io::split(io);
    let (tx, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let writer = tokio::spawn(async move {
        while let Some(frame) = rx.recv().await {
            if w.write_all(&frame).await.is_err() {
                break;
            }
            if rx.is_empty() && w.flush().await.is_err() {
                break;
            }
        }
    });
    let mut state = ServerState {
        tx,
        heard,
        flood_id,
        ss_plain_mode,
        half_bufs: HashMap::new(),
        modes: HashMap::new(),
        addr_done: HashMap::new(),
        dl_hdr: HashMap::new(),
    };
    let read_fut = async {
        let (mut buf, mut tmp) = (Vec::new(), [0u8; 16 * 1024]);
        while let Ok(n) = r.read(&mut tmp).await {
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
            while let Some((id, status, opt, payload)) = try_take_frame(&mut buf) {
                state.handle_frame(id, status, opt, payload);
            }
        }
    };
    tokio::select! {
        _ = read_fut => {}
        _ = kill.notified() => {}
    }
    drop(state);
    writer.abort();
    closed.notify_one();
}

fn mock_pool(timing: MuxTiming, flood_id: Option<u16>, ss_plain_mode: bool) -> MockPool {
    let dials = Arc::new(AtomicUsize::new(0));
    let closed = Arc::new(Notify::new());
    let heard = Arc::new(std::sync::Mutex::new(Heard::default()));
    let kill = Arc::new(Notify::new());
    let reject_dials = Arc::new(AtomicBool::new(false));
    let (d, c, a, k, rj) =
        (dials.clone(), closed.clone(), heard.clone(), kill.clone(), reject_dials.clone());
    let connect = Arc::new(move || {
        let (d, c, a, k, rj) = (d.clone(), c.clone(), a.clone(), k.clone(), rj.clone());
        Box::pin(async move {
            if rj.load(Ordering::SeqCst) {
                return Err(LineError::Closed);
            }
            d.fetch_add(1, Ordering::SeqCst);
            let (client, server) = tokio::io::duplex(256 * 1024);
            tokio::spawn(run_mock_mux_server(server, c, a, flood_id, k, ss_plain_mode));
            Ok(Box::new(client) as Stream)
        }) as BoxFuture<'static, Result<Stream, LineError>>
    });
    MockPool { pool: MuxPool::new(connect, timing), dials, closed, heard, kill, reject_dials }
}

#[tokio::test]
async fn mux_enforces_8_concurrency_and_128_total_limit() {
    let m = mock_pool(MuxTiming::default(), None, false);

    let mut held = Vec::new();
    for i in 0..MAX_CONCURRENCY {
        let mut s = m.pool.open().await.unwrap();
        let msg = format!("m{i}");
        s.write_all(msg.as_bytes()).await.unwrap();
        let mut back = vec![0u8; msg.len()];
        s.read_exact(&mut back).await.unwrap();
        assert_eq!(back, msg.as_bytes());
        held.push(s);
    }
    assert_eq!(m.dials.load(Ordering::SeqCst), 1, "8 条并发应共用一条底层连接");

    let mut s9 = m.pool.open().await.unwrap();
    s9.write_all(b"nine").await.unwrap();
    let mut b9 = [0u8; 4];
    s9.read_exact(&mut b9).await.unwrap();
    assert_eq!(&b9, b"nine");
    assert_eq!(m.dials.load(Ordering::SeqCst), 2, "第 9 条并发应新开底层连接");

    held.pop();
    let mut s_reuse = m.pool.open().await.unwrap();
    s_reuse.write_all(b"ok").await.unwrap();
    let mut b2 = [0u8; 2];
    s_reuse.read_exact(&mut b2).await.unwrap();
    assert_eq!(&b2, b"ok");
    assert_eq!(m.dials.load(Ordering::SeqCst), 2);
    drop((held, s9, s_reuse));
    m.pool.close();

    // 单条连接累计跑满 128 条后退池，空载立刻关闭，第 129 条必须换新连接
    let m2 = mock_pool(MuxTiming::default(), None, false);
    let closed_fut = m2.closed.notified();
    tokio::pin!(closed_fut);
    for i in 0..MAX_TOTAL_STREAMS {
        let mut s = m2.pool.open().await.unwrap();
        let tag = i.to_be_bytes();
        s.write_all(&tag).await.unwrap();
        let mut got = [0u8; 2];
        s.read_exact(&mut got).await.unwrap();
        assert_eq!(got, tag);
        drop(s);
    }
    assert_eq!(m2.dials.load(Ordering::SeqCst), 1);
    assert_eq!(m2.pool.pool_len(), 0);
    timeout(Duration::from_secs(2), closed_fut).await.expect("满 128 条且空载的连接应立刻关闭");

    let mut s129 = m2.pool.open().await.unwrap();
    s129.write_all(b"x").await.unwrap();
    let mut bx = [0u8; 1];
    s129.read_exact(&mut bx).await.unwrap();
    assert_eq!(&bx, b"x");
    assert_eq!(m2.dials.load(Ordering::SeqCst), 2);
    drop(s129);
    m2.pool.close();
}

#[tokio::test(start_paused = true)]
async fn mux_reclaims_idle_connection_and_stops_on_drop() {
    let m = mock_pool(MuxTiming { idle: Duration::from_secs(10) }, None, false);
    let closed_fut = m.closed.notified();
    tokio::pin!(closed_fut);

    let mut s = m.pool.open().await.unwrap();
    s.write_all(b"hi").await.unwrap();
    let mut b = [0u8; 2];
    s.read_exact(&mut b).await.unwrap();
    assert_eq!(&b, b"hi");
    drop(s);
    tokio::task::yield_now().await;
    assert_eq!(m.pool.pool_len(), 1);

    advance(Duration::from_secs(5)).await;
    tokio::task::yield_now().await;
    assert_eq!(m.pool.pool_len(), 1);

    advance(Duration::from_secs(6)).await;
    timeout(Duration::from_secs(2), closed_fut).await.expect("空闲连接超时后应自动关闭");
    assert_eq!(m.pool.pool_len(), 0);
    assert_eq!(m.dials.load(Ordering::SeqCst), 1);

    let m2 = mock_pool(MuxTiming { idle: Duration::from_secs(3600) }, None, false);
    let c2 = m2.closed.notified();
    tokio::pin!(c2);
    let mut s2 = m2.pool.open().await.unwrap();
    s2.write_all(b"a").await.unwrap();
    let mut ba = [0u8; 1];
    s2.read_exact(&mut ba).await.unwrap();
    drop(m2.pool);
    timeout(Duration::from_secs(2), c2).await.expect("丢掉 MuxPool 后后台任务应立刻停止");
    let mut more = [0u8; 1];
    assert!(s2.read(&mut more).await.is_err());
}

#[tokio::test]
async fn mux_overflow_aborts_only_unread_stream_and_keeps_sibling_alive() {
    let m = mock_pool(MuxTiming::default(), Some(1), false);
    let mut slow = m.pool.open().await.unwrap();
    let mut fast = m.pool.open().await.unwrap();
    assert_eq!(m.dials.load(Ordering::SeqCst), 1);

    slow.write_all(b"start-flood").await.unwrap();
    for round in 0..20u8 {
        let msg = [round; 128];
        fast.write_all(&msg).await.unwrap();
        let mut back = [0u8; 128];
        timeout(Duration::from_secs(5), fast.read_exact(&mut back))
            .await
            .expect("fast 不能被 slow 卡住")
            .unwrap();
        assert_eq!(back, msg);
    }

    let mut err_buf = [0u8; 64];
    let mut slow_failed = false;
    loop {
        match timeout(Duration::from_secs(5), slow.read(&mut err_buf)).await.unwrap() {
            Ok(0) => break,
            Ok(_) => continue,
            Err(_) => {
                slow_failed = true;
                break;
            }
        }
    }
    assert!(slow_failed, "溢出子流必须报错中止");
    timeout(Duration::from_secs(2), async {
        while !m.heard.lock().unwrap().aborted.contains(&1) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("应向对端发 OPT_ERROR 中止溢出子流");

    fast.write_all(b"still-alive").await.unwrap();
    let mut alive = [0u8; 11];
    fast.read_exact(&mut alive).await.unwrap();
    assert_eq!(&alive, b"still-alive");
    drop((slow, fast));
    m.pool.close();
}

#[tokio::test]
async fn ss_over_mux_8mb_and_100_concurrent() {
    let m = mock_pool(MuxTiming::default(), None, true);
    let keys = Arc::new(Keys::parse(Method::Plain, "").unwrap());
    let salts = Arc::new(SaltFilter::default());
    let dest = Dest::parse("127.0.0.1:443").unwrap();

    // 1. 8 MiB 下载 + 8 MiB 双向回显逐字节核对
    let eight_mb = 8usize << 20;
    let mut dl = SsStream::new(
        m.pool.open().await.unwrap(),
        keys.clone(),
        salts.clone(),
        dest.clone(),
        Clock::system(),
    )
    .unwrap();
    dl.write_all(b"D").await.unwrap();
    dl.write_u64(eight_mb as u64).await.unwrap();
    dl.flush().await.unwrap();
    let mut down = Vec::with_capacity(eight_mb);
    timeout(Duration::from_secs(15), dl.read_to_end(&mut down)).await.unwrap().unwrap();
    assert_eq!(down.len(), eight_mb);
    assert!(down.iter().enumerate().all(|(i, b)| *b == pattern(i)));
    drop(dl);

    let echo = SsStream::new(
        m.pool.open().await.unwrap(),
        keys.clone(),
        salts.clone(),
        dest.clone(),
        Clock::system(),
    )
    .unwrap();
    let big: Vec<u8> = (0..eight_mb).map(pattern).collect();
    let (mut er, mut ew) = tokio::io::split(echo);
    let writer = tokio::spawn(async move {
        ew.write_all(b"E").await.unwrap();
        ew.write_all(&big).await.unwrap();
        ew.flush().await.unwrap();
    });
    let mut back = vec![0u8; eight_mb];
    timeout(Duration::from_secs(15), er.read_exact(&mut back)).await.unwrap().unwrap();
    writer.await.unwrap();
    assert!(back.iter().enumerate().all(|(i, b)| *b == pattern(i)));

    // 2. 100 条并发同时收发
    let mut tasks = Vec::with_capacity(100);
    for i in 0..100usize {
        let (pool, keys, salts, dest) = (m.pool.clone(), keys.clone(), salts.clone(), dest.clone());
        tasks.push(tokio::spawn(async move {
            let io = pool.open().await.unwrap();
            let mut s = SsStream::new(io, keys, salts, dest, Clock::system()).unwrap();
            let data: Vec<u8> = (0..4096).map(|j| pattern(i * 4096 + j)).collect();
            s.write_all(b"E").await.unwrap();
            s.write_all(&data).await.unwrap();
            s.flush().await.unwrap();
            let mut got = vec![0u8; data.len()];
            timeout(Duration::from_secs(10), s.read_exact(&mut got)).await.unwrap().unwrap();
            assert_eq!(got, data);
        }));
    }
    for t in tasks {
        t.await.unwrap();
    }
    assert!(m.dials.load(Ordering::SeqCst) <= 20, "多路复用应显著减少底层连接数");
    m.pool.close();
}

#[tokio::test]
async fn ss_over_mux_slow_reader_half_close_and_abrupt_drop() {
    let m = mock_pool(MuxTiming::default(), None, true);
    let keys = Arc::new(Keys::parse(Method::Plain, "").unwrap());
    let salts = Arc::new(SaltFilter::default());
    let dest = Dest::parse("127.0.0.1:443").unwrap();
    let open_ss = || {
        let (pool, keys, salts, dest) = (m.pool.clone(), keys.clone(), salts.clone(), dest.clone());
        async move {
            let io = pool.open().await.unwrap();
            SsStream::new(io, keys, salts, dest, Clock::system()).unwrap()
        }
    };

    // 1. 一边不读：slow 请求 1 MiB 先不读，同连接 4 条 fast 流畅通，随后 slow 读完仍完整
    let slow_len = 1usize << 20;
    let mut slow = open_ss().await;
    slow.write_all(b"D").await.unwrap();
    slow.write_u64(slow_len as u64).await.unwrap();
    slow.flush().await.unwrap();
    for i in 0..4usize {
        let mut fast = open_ss().await;
        let msg: Vec<u8> = (0..32_768).map(|j| pattern(i * 1000 + j)).collect();
        fast.write_all(b"E").await.unwrap();
        fast.write_all(&msg).await.unwrap();
        fast.flush().await.unwrap();
        let mut got = vec![0u8; msg.len()];
        timeout(Duration::from_secs(5), fast.read_exact(&mut got)).await.unwrap().unwrap();
        assert_eq!(got, msg);
    }
    let mut slow_got = Vec::with_capacity(slow_len);
    timeout(Duration::from_secs(10), slow.read_to_end(&mut slow_got)).await.unwrap().unwrap();
    assert_eq!(slow_got.len(), slow_len);
    assert!(slow_got.iter().enumerate().all(|(i, b)| *b == pattern(i)));

    // 2. 我方先说完：对方还没说完的照样收得到
    let mut hc = open_ss().await;
    hc.write_all(b"D").await.unwrap();
    hc.write_u64(slow_len as u64).await.unwrap();
    hc.shutdown().await.unwrap();
    let mut hc_back = Vec::new();
    timeout(Duration::from_secs(5), hc.read_to_end(&mut hc_back)).await.unwrap().unwrap();
    assert!(hc_back.iter().enumerate().all(|(i, b)| *b == pattern(i)));
    assert_eq!(hc_back.len(), slow_len);

    // 说完就走、不等回答的：说过的都要送到，最后好好说一声结束
    let mut gone = open_ss().await;
    let said: Vec<u8> = (0..200_000).map(pattern).collect();
    gone.write_all(b"H").await.unwrap();
    gone.write_all(&said).await.unwrap();
    gone.shutdown().await.unwrap();
    drop(gone);
    let all = async {
        while m.heard.lock().unwrap().whole.is_empty() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    timeout(Duration::from_secs(5), all).await.unwrap();
    assert!(m.heard.lock().unwrap().whole == [said]);

    // 3. 对端突然断开：活跃流全部迅速报错而不是卡死
    let mut live1 = open_ss().await;
    let mut live2 = open_ss().await;
    for s in [&mut live1, &mut live2] {
        s.write_all(b"Eping").await.unwrap();
        s.flush().await.unwrap();
        let mut p = [0u8; 4];
        s.read_exact(&mut p).await.unwrap();
        assert_eq!(&p, b"ping");
    }
    m.reject_dials.store(true, Ordering::SeqCst);
    m.kill.notify_waiters();
    for s in [&mut live1, &mut live2] {
        let mut p = [0u8; 4];
        assert!(timeout(Duration::from_secs(5), s.read_exact(&mut p)).await.unwrap().is_err());
    }
    m.pool.close();
}

/// 刚开就不要了的：对方要么不知道有它，要么最后听到的是“结束”。不许先听到结束、再听到新开。
#[tokio::test]
async fn a_stream_dropped_at_once_is_never_left_open_over_there() {
    let m = mock_pool(MuxTiming::default(), None, false);
    let mut keep = m.pool.open().await.unwrap();
    for round in 0..200_u32 {
        let mut gone = m.pool.open().await.unwrap();
        gone.write_all(b"x").await.unwrap();
        if round % 2 == 0 {
            tokio::task::yield_now().await;
        }
        drop(gone);
        keep.write_all(b"y").await.unwrap();
        keep.read_exact(&mut [0]).await.unwrap();
    }
    let heard = m.heard.lock().unwrap();
    let mut last = HashMap::new();
    for (id, status) in &heard.frames {
        last.insert(*id, *status);
    }
    let left = last.values().filter(|status| **status != STATUS_END).count();
    assert!(left <= 1, "还留着 {left} 条");
}
