//! 分路接收端重组与双向协调器（`Receiver`、`Stripes`）。
//!
//! 管：按偏移重组多路块、严格限制乱序缓存总字节与块数、生成每路 `Ack`、统一路由分路帧。
//! 不管：发送端块调度（在 `stripe_tx`）、辅助连接建连与流读写（在 `multi`/`stream`）。

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use bytes::Bytes;
use tokio::sync::{Notify, watch};
use tokio::time::{Instant, sleep};

use super::stripe_tx::Sender;
use super::wire::{EXT_ACK, EXT_CHUNK, EXT_END, EXT_START, MAX_CHUNK};
use crate::LineError;

/// 通告给对方的乱序窗口大小（单位 MiB，填进 `Hello::room`）。
pub const ROOM: u8 = 16;
/// 接收端乱序缓存总字节上限。
pub const MAX_REORDER_BYTES: usize = ((ROOM as usize) << 20) + 2 * MAX_CHUNK;
/// 接收端乱序块个数上限，防止对方发大量 1 字节小块放大表开销。
pub const MAX_REORDER_CHUNKS: usize = 4096;

/// 回报进度阈值（2Simple `cmd/2simple/stripe.go`）。
pub const ACK_EVERY: u64 = 64 << 10;
pub const ACK_WAIT: Duration = Duration::from_millis(40);
/// 主连接在分路里的路径编号。
pub const MAIN_PATH: usize = 0;

const BAD: LineError = LineError::Protocol("分路帧不对");

/// 分路接收端：按偏移排好序交回应用，严格限制乱序缓存总量。
pub struct Receiver {
    max_bytes: usize,
    max_chunks: usize,
    inner: Mutex<ReceiverState>,
    ack_notify: Notify,
    done_tx: watch::Sender<bool>,
}

struct ReceiverState {
    next: u64,
    have: BTreeMap<u64, Bytes>,
    buffered: usize,
    total: Option<u64>,
    closed: bool,
    err: Option<LineError>,
    paths: HashMap<usize, PathRx>,
    read_waker: Option<Waker>,
}

#[derive(Default)]
struct PathRx {
    got: u64,
    reported: u64,
    since: Option<Instant>,
}

impl Receiver {
    pub fn new() -> Arc<Self> {
        Self::with_limits(MAX_REORDER_BYTES, MAX_REORDER_CHUNKS)
    }

    pub fn with_limits(max_bytes: usize, max_chunks: usize) -> Arc<Self> {
        Arc::new(Self {
            max_bytes,
            max_chunks,
            inner: Mutex::new(ReceiverState {
                next: 0,
                have: BTreeMap::new(),
                buffered: 0,
                total: None,
                closed: false,
                err: None,
                paths: HashMap::new(),
                read_waker: None,
            }),
            ack_notify: Notify::new(),
            done_tx: watch::Sender::new(false),
        })
    }

    fn lock(&self) -> MutexGuard<'_, ReceiverState> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn subscribe_done(&self) -> watch::Receiver<bool> {
        self.done_tx.subscribe()
    }

    pub fn stop(&self, err: Option<LineError>) {
        let mut g = self.lock();
        g.finish(err, &self.done_tx, &self.ack_notify);
    }

    /// 放入从 `path_id` 收到的一块数据。
    pub fn add(&self, path_id: usize, at: u64, data: Bytes) -> Result<(), LineError> {
        let mut g = self.lock();
        let now = Instant::now();
        let p = g.paths.entry(path_id).or_default();
        if p.got == p.reported && !data.is_empty() {
            p.since = Some(now);
        }
        p.got = p.got.saturating_add(data.len() as u64);
        if p.got.saturating_sub(p.reported) >= ACK_EVERY || p.since == Some(now) {
            self.ack_notify.notify_waiters();
        }
        if g.closed || data.is_empty() {
            return Ok(());
        }
        let end = at.checked_add(data.len() as u64).ok_or(BAD)?;
        if g.total.is_some_and(|total| end > total) {
            return Err(BAD);
        }
        if at < g.next || g.have.contains_key(&at) {
            return Ok(());
        }
        if at.saturating_sub(g.next) > self.max_bytes as u64 {
            return Err(BAD);
        }
        if g.buffered.saturating_add(data.len()) > self.max_bytes {
            return Err(BAD);
        }
        // 给紧邻的下一块（`at == g.next`）留一个名额，避免乱序块占满上限后缺口永远补不上。
        let chunk_limit =
            if at == g.next { self.max_chunks } else { self.max_chunks.saturating_sub(1) };
        if g.have.len() >= chunk_limit {
            return Err(BAD);
        }
        g.buffered += data.len();
        g.have.insert(at, data);
        if at == g.next
            && let Some(w) = g.read_waker.take()
        {
            w.wake();
        }
        Ok(())
    }

    /// 收到总长度声明（`End`）。
    pub fn end(&self, total: u64) -> Result<(), LineError> {
        let mut g = self.lock();
        if g.closed {
            return Ok(());
        }
        if total < g.next || g.total.is_some_and(|prev| prev != total) {
            return Err(BAD);
        }
        if let Some((&last_at, last_buf)) = g.have.iter().next_back()
            && last_at.saturating_add(last_buf.len() as u64) > total
        {
            return Err(BAD);
        }
        g.total = Some(total);
        if g.next == total {
            g.finish(None, &self.done_tx, &self.ack_notify);
        }
        Ok(())
    }

    /// 按顺序取出下一段已连续到齐的数据。
    pub fn poll_pop(&self, cx: &mut Context<'_>) -> Poll<Option<Result<Bytes, LineError>>> {
        let mut g = self.lock();
        let next = g.next;
        if let Some(chunk) = g.have.remove(&next) {
            g.buffered = g.buffered.saturating_sub(chunk.len());
            g.next = g.next.saturating_add(chunk.len() as u64);
            // 清理与已交付区间重叠的旧块，确保缓存统计精确。
            while let Some((&k, _)) = g.have.first_key_value() {
                if k >= g.next {
                    break;
                }
                if let Some(old) = g.have.remove(&k) {
                    g.buffered = g.buffered.saturating_sub(old.len());
                }
            }
            if g.total == Some(g.next) {
                g.finish(None, &self.done_tx, &self.ack_notify);
            } else {
                self.ack_notify.notify_waiters();
            }
            return Poll::Ready(Some(Ok(chunk)));
        }
        if g.closed {
            return match g.err.clone() {
                Some(e) => Poll::Ready(Some(Err(e))),
                None => Poll::Ready(None),
            };
        }
        g.read_waker = Some(cx.waker().clone());
        Poll::Pending
    }

    /// 等到该在 `path_id` 上发送下一条 `Ack` 时返回 `Some((at, got, is_final))`；异常中止返回 `None`。
    pub async fn next_ack(&self, path_id: usize, told: u64) -> Option<(u64, u64, bool)> {
        loop {
            let wait = {
                let mut g = self.lock();
                if g.closed && g.err.is_some() {
                    return None;
                }
                let next = g.next;
                let closed = g.closed;
                let p = g.paths.entry(path_id).or_default();
                let delta_got = p.got.saturating_sub(p.reported);
                let overdue = p.since.is_some_and(|s| s.elapsed() >= ACK_WAIT && delta_got > 0);
                if closed
                    || next.saturating_sub(told) >= 2 * ACK_EVERY
                    || delta_got >= ACK_EVERY
                    || overdue
                {
                    p.reported = p.got;
                    p.since = None;
                    return Some((next, p.got, closed));
                }
                p.since.filter(|_| delta_got > 0).map(|s| ACK_WAIT.saturating_sub(s.elapsed()))
            };
            let notified = self.ack_notify.notified();
            match wait {
                Some(d) => {
                    tokio::select! {
                        () = notified => {}
                        () = sleep(d) => {}
                    }
                }
                None => notified.await,
            }
        }
    }

    #[cfg(test)]
    pub fn buffered_bytes(&self) -> usize {
        self.lock().buffered
    }
}

impl ReceiverState {
    fn finish(&mut self, err: Option<LineError>, done_tx: &watch::Sender<bool>, notify: &Notify) {
        if self.closed {
            return;
        }
        self.closed = true;
        self.err = err;
        self.have.clear();
        self.buffered = 0;
        let _ = done_tx.send_replace(true);
        if let Some(w) = self.read_waker.take() {
            w.wake();
        }
        notify.notify_waiters();
    }
}

/// 一条隧道两个方向的分路协调器。
pub struct Stripes {
    inner: Mutex<StripesInner>,
    next_path: AtomicUsize,
    /// 对方最多能替没到齐的数据留多少兆字节。
    room: u8,
}

struct StripesInner {
    out: Option<Arc<Sender>>,
    rx: Option<Arc<Receiver>>,
    dead: bool,
}

impl Stripes {
    pub fn new(room: u8) -> Arc<Self> {
        Arc::new(Self {
            room,
            inner: Mutex::new(StripesInner { out: None, rx: None, dead: false }),
            next_path: AtomicUsize::new(1),
        })
    }

    pub fn alloc_path(&self) -> usize {
        self.next_path.fetch_add(1, Ordering::Relaxed)
    }

    pub fn start_send(&self) -> Result<Arc<Sender>, LineError> {
        let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if g.dead {
            return Err(LineError::Closed);
        }
        Ok(g.out.get_or_insert_with(|| Sender::new(u64::from(self.room) << 20)).clone())
    }

    pub fn start_recv(&self) -> Arc<Receiver> {
        let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        g.rx.get_or_insert_with(Receiver::new).clone()
    }

    pub fn sender(&self) -> Option<Arc<Sender>> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner).out.clone()
    }

    pub fn receiver(&self) -> Option<Arc<Receiver>> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner).rx.clone()
    }

    /// 处理任意一条路上收到的分路帧；遇到 `Start` 返回 `Ok(true)`。
    pub fn on_ext(
        &self,
        path_id: usize,
        kind: u8,
        at: u64,
        data: Bytes,
    ) -> Result<bool, LineError> {
        let (out, rx) = {
            let g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            (g.out.clone(), g.rx.clone())
        };
        match kind {
            EXT_START => Ok(true),
            EXT_ACK if out.is_some() && data.len() == 8 => {
                let got = u64::from_be_bytes(*data.first_chunk::<8>().ok_or(BAD)?);
                if let Some(s) = out {
                    s.ack(path_id, at, got)?;
                }
                Ok(false)
            }
            EXT_ACK if at == 0 && data.is_empty() => Ok(false),
            EXT_CHUNK if rx.is_some() => {
                if let Some(r) = rx {
                    r.add(path_id, at, data)?;
                }
                Ok(false)
            }
            EXT_END if rx.is_some() => {
                if let Some(r) = rx {
                    r.end(at)?;
                }
                Ok(false)
            }
            _ => Err(BAD),
        }
    }

    pub fn stop(&self, err: Option<LineError>) {
        let (out, rx) = {
            let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            g.dead = true;
            (g.out.clone(), g.rx.clone())
        };
        if let Some(s) = out {
            s.stop(err.clone());
        }
        if let Some(r) = rx {
            r.stop(err);
        }
    }
}

/// 乱数据测试：把任意字节解释成一串分路帧喂给接收端与发送端，不能崩溃、不能越上限。
pub fn fuzz(data: &[u8]) {
    let rx = Receiver::with_limits(4096, 32);
    let tx = Sender::new(4096);
    tx.register_path(0);
    let mut r = hello::wire::Reader::new(data);
    while !r.is_empty() {
        let Some(kind) = r.u8() else { break };
        let Some(at) = r.array::<8>().map(u64::from_be_bytes) else { break };
        let Some(body) = r.vec8() else { break };
        let bytes = Bytes::copy_from_slice(body.rest());
        match kind & 3 {
            0 => {
                let _ = rx.add(0, at, bytes);
                assert!(rx.lock().buffered <= 4096);
                assert!(rx.lock().have.len() <= 32);
            }
            1 => {
                let _ = rx.end(at);
            }
            2 => {
                let got = bytes.first_chunk::<8>().map_or(0, |b| u64::from_be_bytes(*b));
                let _ = tx.ack(0, at, got);
            }
            _ => {
                let waker = std::task::Waker::noop();
                let mut cx = Context::from_waker(waker);
                let _ = rx.poll_pop(&mut cx);
            }
        }
    }
}
