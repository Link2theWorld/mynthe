//! 分路发送端：大流量慢速检测（`BulkDetector`）与多路块调度/重发（`Sender`）。
//!
//! 管：检测单条连接上传被拖慢、把上行数据切块分派给多条路、按每路回报测速限流和慢块补发。
//! 不管：分路接收端重组（在 `stripe`）、HTTP/2 传输（在 `multi`）。
//!
//! 算法与阈值照 2Simple 原版（Apache-2.0，`cmd/2simple/stripe.go`）。

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use bytes::Bytes;
use tokio::sync::{Notify, watch};
use tokio::time::{Instant, sleep};

use super::wire::MAX_CHUNK;
use crate::LineError;

/// 发送端触发分路的阈值（2Simple `cmd/2simple/stripe.go`）。
const BULK_AFTER: usize = 1 << 20;
/// 服务端不急着分路：搬了这么多还是慢，才叫对方多开几条连接。
const DOWN_BULK_AFTER: usize = 4 << 20;
const SLOW_AFTER: Duration = Duration::from_millis(1500);
const SLOW_RATE: f64 = 2.5e6;
const STARVED_FOR: Duration = Duration::from_millis(200);
const PAUSED_FOR: Duration = Duration::from_millis(1500);
const STALE_LEAST: Duration = Duration::from_millis(250);

const BAD: LineError = LineError::Protocol("分路帧不对");

/// 检测是否进入“数据量大且被单条连接拖慢”的状态。
pub struct BulkDetector {
    /// 搬了这么多才算数据量大。
    least: usize,
    total: usize,
    window_bytes: usize,
    start: Option<Instant>,
    idle: Duration,
    last: Option<Instant>,
}

impl Default for BulkDetector {
    fn default() -> Self {
        Self::after(BULK_AFTER)
    }
}

impl BulkDetector {
    /// 服务端用的。
    pub fn down() -> Self {
        Self::after(DOWN_BULK_AFTER)
    }

    /// 对方不会分路。
    pub fn never() -> Self {
        Self::after(usize::MAX)
    }

    fn after(least: usize) -> Self {
        Self { least, total: 0, window_bytes: 0, start: None, idle: Duration::ZERO, last: None }
    }

    /// 每次准备写入 `len` 字节前调用；返回是否应该切换为分路。
    pub fn observe(&mut self, now: Instant, len: usize) -> bool {
        if let Some(last) = self.last {
            let gap = now.saturating_duration_since(last);
            if gap > PAUSED_FOR || gap > STARVED_FOR {
                self.start = Some(now);
                self.window_bytes = 0;
                self.idle = Duration::ZERO;
            } else {
                self.idle += gap;
            }
        } else {
            self.start = Some(now);
        }
        self.last = Some(now);
        self.total = self.total.saturating_add(len);
        self.window_bytes = self.window_bytes.saturating_add(len);
        self.due(now)
    }

    /// 写入因底层窗口满而耗时时，补记最新活动时间，避免把网络慢误判成应用空闲。
    pub fn wrote(&mut self, now: Instant) {
        self.last = Some(now);
    }

    fn due(&self, now: Instant) -> bool {
        let Some(start) = self.start else { return false };
        let elapsed = now.saturating_duration_since(start);
        if elapsed < Duration::from_millis(200) || self.idle.saturating_mul(2) > elapsed {
            return false;
        }
        let rate = (self.window_bytes as f64) / elapsed.as_secs_f64();
        self.total >= self.least && elapsed > SLOW_AFTER && rate < SLOW_RATE
    }
}

/// 分配给某一条路发送的一项任务。
pub enum SendWork {
    Chunk { at: u64, data: Bytes },
    End(u64),
}

/// 分路发送端：把上行数据切成带偏移的小块，由多条连接竞争搬运并在丢块或慢路时重发。
pub struct Sender {
    window: u64,
    inner: Mutex<SenderState>,
    send_notify: Notify,
    done_tx: watch::Sender<bool>,
}

struct SenderState {
    next: u64,
    acked: u64,
    wait: VecDeque<ChunkItem>,
    eof: bool,
    closed: bool,
    err: Option<LineError>,
    paths: HashMap<usize, PathTx>,
    lost: usize,
    base: Option<Duration>,
    push_waker: Option<Waker>,
    done_waker: Option<Waker>,
}

struct ChunkItem {
    at: u64,
    data: Bytes,
    owner: Option<usize>,
    sent: Option<Instant>,
    again: bool,
    there: bool,
}

struct PathTx {
    told: bool,
    sent: u64,
    seen: u64,
    rate: f64,
    lat: Option<Duration>,
    last: Instant,
    marks: VecDeque<Mark>,
}

struct Mark {
    at: u64,
    end: u64,
    seen: u64,
    sent_at: Instant,
}

impl Sender {
    pub fn new(window: u64) -> Arc<Self> {
        Arc::new(Self {
            window,
            inner: Mutex::new(SenderState {
                next: 0,
                acked: 0,
                wait: VecDeque::new(),
                eof: false,
                closed: false,
                err: None,
                paths: HashMap::new(),
                lost: 0,
                base: None,
                push_waker: None,
                done_waker: None,
            }),
            send_notify: Notify::new(),
            done_tx: watch::Sender::new(false),
        })
    }

    fn lock(&self) -> MutexGuard<'_, SenderState> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn subscribe_done(&self) -> watch::Receiver<bool> {
        self.done_tx.subscribe()
    }

    pub fn stop(&self, err: Option<LineError>) {
        let mut g = self.lock();
        g.finish(err, &self.done_tx, &self.send_notify);
    }

    pub fn register_path(&self, id: usize) {
        let mut g = self.lock();
        g.paths.entry(id).or_insert_with(|| PathTx {
            told: false,
            sent: 0,
            seen: 0,
            rate: 0.0,
            lat: None,
            last: Instant::now(),
            marks: VecDeque::new(),
        });
    }

    /// 某条路断开：把该路手上还没确认的块标为丢失，交给别的路重发。
    pub fn drop_path(&self, id: usize) {
        let mut g = self.lock();
        let mut dropped = 0usize;
        for c in &mut g.wait {
            if c.owner == Some(id) && !c.there {
                c.owner = None;
                c.again = true;
                dropped += 1;
            }
        }
        g.lost += dropped;
        g.paths.remove(&id);
        if g.paths.is_empty() && !g.closed {
            g.finish(Some(LineError::Closed), &self.done_tx, &self.send_notify);
        } else {
            self.send_notify.notify_waiters();
        }
    }

    /// 上层写入新数据，受 `window` 限制；返回这次吃进去了多少字节。
    pub fn poll_push(&self, cx: &mut Context<'_>, data: &[u8]) -> Poll<Result<usize, LineError>> {
        let mut g = self.lock();
        if g.closed {
            return Poll::Ready(Err(g.err.clone().unwrap_or(LineError::Closed)));
        }
        if g.eof {
            return Poll::Ready(Err(LineError::Closed));
        }
        let in_flight = g.next.saturating_sub(g.acked);
        if in_flight >= self.window {
            g.push_waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let room = usize::try_from(self.window - in_flight).unwrap_or(MAX_CHUNK).min(MAX_CHUNK);
        let take = data.len().min(room);
        if take > 0 {
            let at = g.next;
            g.next = g.next.saturating_add(take as u64);
            g.wait.push_back(ChunkItem {
                at,
                data: Bytes::copy_from_slice(data.get(..take).unwrap_or_default()),
                owner: None,
                sent: None,
                again: false,
                there: false,
            });
            self.send_notify.notify_waiters();
        }
        Poll::Ready(Ok(take))
    }

    /// 上层声明写完（半关闭），并等待全部数据都收到对方确认。
    pub fn poll_finish(&self, cx: &mut Context<'_>) -> Poll<Result<(), LineError>> {
        let mut g = self.lock();
        if !g.eof {
            g.eof = true;
            if g.acked == g.next {
                g.finish(None, &self.done_tx, &self.send_notify);
            } else {
                self.send_notify.notify_waiters();
            }
        }
        if g.closed {
            return Poll::Ready(g.err.clone().map_or(Ok(()), Err));
        }
        g.done_waker = Some(cx.waker().clone());
        Poll::Pending
    }

    /// 处理对方在 `path_id` 上发回的 `Ack(at, got)`。
    pub fn ack(&self, path_id: usize, at: u64, got: u64) -> Result<(), LineError> {
        let mut g = self.lock();
        if at > g.next {
            return Err(BAD);
        }
        let Some(p_sent) = g.paths.get(&path_id).map(|p| p.sent) else {
            return Ok(());
        };
        if got > p_sent {
            return Err(BAD);
        }
        let newly_acked = g.update_path_ack(path_id, got);
        g.mark_acked(newly_acked, at);
        if g.eof && g.acked == g.next {
            g.finish(None, &self.done_tx, &self.send_notify);
        } else {
            if let Some(w) = g.push_waker.take() {
                w.wake();
            }
            self.send_notify.notify_waiters();
        }
        Ok(())
    }

    /// 为 `path_id` 领取下一块任务；返回 `None` 表示已全部完成或已中止。
    pub async fn take(&self, path_id: usize) -> Option<SendWork> {
        loop {
            let wait_for = {
                let mut g = self.lock();
                if g.closed {
                    return None;
                }
                if let Some(work) = g.pick_work(path_id, self.window) {
                    return Some(work);
                }
                g.late_delay(path_id, self.window)
            };
            let notified = self.send_notify.notified();
            match wait_for {
                Some(delay) => {
                    tokio::select! {
                        () = notified => {}
                        () = sleep(delay) => {}
                    }
                }
                None => notified.await,
            }
        }
    }
}

impl SenderState {
    fn update_path_ack(&mut self, path_id: usize, got: u64) -> Vec<u64> {
        let now = Instant::now();
        let mut newly_acked = Vec::new();
        let mut new_base = self.base;
        if let Some(p) = self.paths.get_mut(&path_id) {
            while let Some(front) = p.marks.front() {
                if front.end > got {
                    break;
                }
                let Some(m) = p.marks.pop_front() else { break };
                newly_acked.push(m.at);
                let d = now.saturating_duration_since(m.sent_at).max(Duration::from_millis(1));
                p.lat = Some(d);
                if new_base.is_none_or(|b| d < b) {
                    new_base = Some(d);
                }
                if p.marks.front().is_none_or(|next| next.end > got) {
                    let decay = (-now.saturating_duration_since(p.last).as_secs_f64() / 2.0).exp2();
                    let sample = (got.saturating_sub(m.seen) as f64) / d.as_secs_f64();
                    p.rate = (p.rate * decay).max(sample);
                    p.last = now;
                }
            }
            p.seen = p.seen.max(got);
        }
        self.base = new_base;
        newly_acked
    }

    fn mark_acked(&mut self, newly_acked: Vec<u64>, at: u64) {
        for chunk_at in newly_acked {
            if let Some(c) = self.find_chunk_mut(chunk_at)
                && !c.there
            {
                c.there = true;
                c.data = Bytes::new();
                if c.owner.is_none() && c.again {
                    self.lost = self.lost.saturating_sub(1);
                }
            }
        }
        self.acked = self.acked.max(at);
        while let Some(front) = self.wait.front() {
            if !front.there && front.at >= self.acked {
                break;
            }
            if let Some(done) = self.wait.pop_front()
                && !done.there
                && done.owner.is_none()
                && done.again
            {
                self.lost = self.lost.saturating_sub(1);
            }
        }
    }

    fn finish(&mut self, err: Option<LineError>, done_tx: &watch::Sender<bool>, notify: &Notify) {
        if self.closed {
            return;
        }
        self.closed = true;
        self.err = err;
        self.wait.clear();
        let _ = done_tx.send_replace(true);
        if let Some(w) = self.push_waker.take() {
            w.wake();
        }
        if let Some(w) = self.done_waker.take() {
            w.wake();
        }
        notify.notify_waiters();
    }

    fn find_chunk_mut(&mut self, at: u64) -> Option<&mut ChunkItem> {
        let idx = self.wait.binary_search_by_key(&at, |c| c.at).ok()?;
        self.wait.get_mut(idx)
    }

    fn limit(&self, path_id: usize, window: u64) -> u64 {
        if self.paths.len() <= 1 {
            return window;
        }
        let Some(p) = self.paths.get(&path_id) else { return 0 };
        if p.rate == 0.0 {
            return 8 * (MAX_CHUNK as u64);
        }
        let base = self.base.unwrap_or(STALE_LEAST);
        let trips = if p.lat.is_some_and(|l| l <= base.saturating_mul(3)) { 5.0 } else { 2.0 };
        (trips * p.rate * base.as_secs_f64()) as u64 + 2 * (MAX_CHUNK as u64)
    }

    fn give(&mut self, path_id: usize, idx: usize) -> Option<SendWork> {
        let now = Instant::now();
        let (at, data) = {
            let c = self.wait.get_mut(idx)?;
            if c.owner.is_none() && c.again {
                self.lost = self.lost.saturating_sub(1);
            }
            c.owner = Some(path_id);
            c.sent = Some(now);
            (c.at, c.data.clone())
        };
        if let Some(p) = self.paths.get_mut(&path_id) {
            p.sent = p.sent.saturating_add(data.len() as u64);
            p.marks.push_back(Mark { at, end: p.sent, seen: p.seen, sent_at: now });
        }
        Some(SendWork::Chunk { at, data })
    }

    fn pick_work(&mut self, path_id: usize, window: u64) -> Option<SendWork> {
        if self.lost > 0
            && let Some(idx) =
                self.wait.iter().position(|c| c.owner.is_none() && c.again && !c.there)
        {
            return self.give(path_id, idx);
        }
        let free = self
            .paths
            .get(&path_id)
            .is_some_and(|p| p.sent.saturating_sub(p.seen) < self.limit(path_id, window));
        if free {
            let tight = self.eof || self.next.saturating_sub(self.acked) >= window;
            if let Some(idx) = self.stale_index(path_id, tight) {
                if let Some(c) = self.wait.get_mut(idx) {
                    c.again = true;
                }
                return self.give(path_id, idx);
            }
            if let Some(idx) =
                self.wait.iter().position(|c| c.owner.is_none() && !c.again && !c.there)
            {
                return self.give(path_id, idx);
            }
        }
        let has_unsent = self.wait.iter().any(|c| c.owner.is_none() && !c.there);
        if self.eof && !has_unsent {
            let next = self.next;
            if let Some(p) = self.paths.get_mut(&path_id)
                && !p.told
            {
                p.told = true;
                return Some(SendWork::End(next));
            }
        }
        None
    }

    fn stale_threshold(&self, path_id: usize, tight: bool) -> Duration {
        let fast = self.paths.values().filter_map(|p| p.lat).min();
        let mut stale = match fast {
            Some(f) if tight => STALE_LEAST.max(f.saturating_mul(2)),
            Some(f) => STALE_LEAST.saturating_mul(2).max(f.saturating_mul(3)),
            None if tight => STALE_LEAST,
            None => STALE_LEAST.saturating_mul(2),
        };
        if let Some(f) = fast {
            let self_slow = self
                .paths
                .get(&path_id)
                .is_none_or(|p| p.lat.is_none_or(|l| l > f.saturating_mul(2)));
            if self_slow {
                stale = stale.saturating_mul(4);
            }
        }
        stale
    }

    fn stale_index(&self, path_id: usize, tight: bool) -> Option<usize> {
        let stale = self.stale_threshold(path_id, tight);
        let now = Instant::now();
        for (idx, c) in self.wait.iter().enumerate() {
            if c.there || c.owner == Some(path_id) {
                continue;
            }
            let Some(sent) = c.sent else { continue };
            if now.saturating_duration_since(sent) >= stale {
                return Some(idx);
            }
            if !c.again {
                break;
            }
        }
        None
    }

    fn late_delay(&self, path_id: usize, window: u64) -> Option<Duration> {
        let tight = self.eof || self.next.saturating_sub(self.acked) >= window;
        let stale = self.stale_threshold(path_id, tight);
        let now = Instant::now();
        let mut best: Option<Duration> = None;
        for c in &self.wait {
            if c.there || c.owner == Some(path_id) {
                continue;
            }
            let Some(sent) = c.sent else { continue };
            let left = stale.saturating_sub(now.saturating_duration_since(sent));
            best = Some(best.map_or(left, |b| b.min(left)));
            if !c.again {
                break;
            }
        }
        best
    }
}
