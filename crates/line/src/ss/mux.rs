//! Mux.Cool 多路复用连接池（v2ray-plugin `mux = true`）。
//!
//! 管：按条复用底层 WebSocket / HTTPUpgrade 连接（单条最多 8 并发、累计 128 流后不再接新、
//! 空闲自动回收、换网/关闭时立刻停掉后台任务），以及底层的读写循环。
//! 不管：帧格式细节（见 `mux_wire.rs`）、单条子流读写与背压槽（见 `mux_stream.rs`）、
//! WebSocket/TLS 建连（由调用方传入的 `ConnectFn` 负责）。

use std::collections::{HashMap, VecDeque};
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use bytes::Bytes;
use pool::Held;
use tokio::io::{AsyncRead, AsyncWriteExt, ReadBuf, ReadHalf, WriteHalf};
use tokio::sync::{Notify, watch};
use tokio::time::{Instant, sleep_until, timeout};

use super::mux_stream::{MuxStream, StreamSlot};
use super::mux_wire::{FrameEvent, MuxFrameDecoder, encode_end, frame_id, is_new};
use crate::single::Single;
use crate::{BoxFuture, LineError, Stream};

/// 单条底层连接允许的最大同时活跃子流数。
/// 依据：V2Ray / Xray `mux.concurrency` 默认值为 8（公开文档 `config/outbound.html#muxobject`），
/// 兼顾连接复用和避免单条 TCP 上过多流互相队头阻塞。
pub const MAX_CONCURRENCY: usize = 8;

/// 单条底层连接累计服务这么多条子流后不再接新流，旧流用完即收。
/// 依据：V2Ray / Xray `common/mux/client.go` 的 `ClientStrategy` 约定上限为 `16 * concurrency = 128`，
/// 让长连接定期轮换并保证 16 位会话号绝不回绕。
pub const MAX_TOTAL_STREAMS: u16 = 128;

/// 单条底层连接待发送队列的字节上限（512 KiB），防止底层写阻塞时无限积压帧。
const MAX_OUT_BYTES: usize = 512 * 1024;

/// 空闲回收发关闭帧时的最长等待时间。
const GOODBYE: Duration = Duration::from_secs(1);

/// 拨号并建好底层传输流（WebSocket 或 HTTPUpgrade，含可选 TLS）。
pub type ConnectFn = Arc<dyn Fn() -> BoxFuture<'static, Result<Stream, LineError>> + Send + Sync>;

/// 连接池时限参数；测试里配合 `tokio::time::pause` 改短验证回收逻辑。
#[derive(Clone, Copy)]
pub struct MuxTiming {
    pub idle: Duration,
}

impl Default for MuxTiming {
    fn default() -> Self {
        Self { idle: Duration::from_secs(60) }
    }
}

/// 一条 Shadowsocks+v2ray 线路的 Mux.Cool 连接池。
pub struct MuxPool {
    connect: ConnectFn,
    timing: MuxTiming,
    conns: Mutex<Vec<Arc<MuxConn>>>,
    single: Single,
    /// 置真或丢弃时，所有后台连接任务立刻退出。
    stop: watch::Sender<bool>,
}

impl MuxPool {
    pub fn new(connect: ConnectFn, timing: MuxTiming) -> Arc<Self> {
        Arc::new(Self {
            connect,
            timing,
            conns: Mutex::default(),
            single: Single::default(),
            stop: watch::Sender::new(false),
        })
    }

    pub async fn open(self: &Arc<Self>) -> Result<MuxStream, LineError> {
        if *self.stop.borrow() {
            return Err(LineError::Closed);
        }
        self.single.get(|| self.take_seat(), self.dial_new()).await
    }

    fn take_seat(&self) -> Option<MuxStream> {
        let mut conns = self.lock();
        let mut picked = None;
        conns.retain(|conn| {
            if picked.is_some() {
                return conn.can_accept();
            }
            match conn.open_stream() {
                Some((stream, still_open)) => {
                    picked = Some(stream);
                    still_open
                }
                None => conn.can_accept(),
            }
        });
        picked
    }

    async fn dial_new(self: &Arc<Self>) -> Result<MuxStream, LineError> {
        if *self.stop.borrow() {
            return Err(LineError::Closed);
        }
        let io = (self.connect)().await?;
        let conn = Arc::new(MuxConn::new());
        let (stream, still_open) = conn.open_stream().ok_or(LineError::Closed)?;
        let mut conns = self.lock();
        if *self.stop.borrow() {
            return Err(LineError::Closed);
        }
        if still_open {
            conns.push(conn.clone());
        }
        drop(conns);
        let stop = self.stop.subscribe();
        tokio::spawn(drive_conn(io, conn, Arc::downgrade(self), stop, self.timing));
        Ok(stream)
    }

    fn retire(&self, conn: &Arc<MuxConn>) {
        self.lock().retain(|c| !Arc::ptr_eq(c, conn));
    }

    /// 锁顺序固定为 `pool.conns` -> `conn.state`，防止回收与新占位竞态或死锁。
    fn retire_if_empty(&self, conn: &Arc<MuxConn>) -> bool {
        let mut conns = self.lock();
        let empty = conn.close_if_empty();
        if empty {
            conns.retain(|c| !Arc::ptr_eq(c, conn));
        }
        empty
    }

    /// 网络切换：现有连接不再接新流，空闲的马上收掉，在跑的自然结束。
    pub fn leave(&self) {
        let old = std::mem::take(&mut *self.lock());
        for c in old {
            c.mark_retired();
        }
    }

    /// 线路关闭或丢弃：停止所有后台任务。
    pub fn close(&self) {
        self.stop.send_replace(true);
        let old = std::mem::take(&mut *self.lock());
        for c in old {
            c.mark_retired();
        }
    }

    fn lock(&self) -> MutexGuard<'_, Vec<Arc<MuxConn>>> {
        self.conns.lock().unwrap_or_else(PoisonError::into_inner)
    }

    #[cfg(test)]
    pub fn pool_len(&self) -> usize {
        self.lock().len()
    }
}

impl Drop for MuxPool {
    fn drop(&mut self) {
        self.close();
    }
}

struct ConnState {
    sessions: HashMap<u16, Arc<StreamSlot>>,
    total: u16,
    /// 不再接受新流（达到 128、换网退池、或已经关闭）。
    retired: bool,
    /// 底层连接已经结束，不再收发。
    closed: bool,
}

struct OutQueue {
    frames: VecDeque<Vec<u8>>,
    bytes: usize,
    /// 紧急中止帧（Drop 或单流接收溢出）：不占常规背压配额、不阻塞读任务。
    aborts: VecDeque<u16>,
    waiters: Vec<Waker>,
    closed: bool,
}

pub(super) struct MuxConn {
    state: Mutex<ConnState>,
    out: Mutex<OutQueue>,
    changed: Notify,
    out_notify: Notify,
    space_notify: Notify,
}

impl MuxConn {
    fn new() -> Self {
        Self {
            state: Mutex::new(ConnState {
                sessions: HashMap::new(),
                total: 0,
                retired: false,
                closed: false,
            }),
            out: Mutex::new(OutQueue {
                frames: VecDeque::new(),
                bytes: 0,
                aborts: VecDeque::new(),
                waiters: Vec::new(),
                closed: false,
            }),
            changed: Notify::new(),
            out_notify: Notify::new(),
            space_notify: Notify::new(),
        }
    }

    fn state_lock(&self) -> MutexGuard<'_, ConnState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn out_lock(&self) -> MutexGuard<'_, OutQueue> {
        self.out.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn can_accept(&self) -> bool {
        let s = self.state_lock();
        !s.closed && !s.retired && s.total < MAX_TOTAL_STREAMS
    }

    fn open_stream(self: &Arc<Self>) -> Option<(MuxStream, bool)> {
        let mut s = self.state_lock();
        if s.closed
            || s.retired
            || s.sessions.len() >= MAX_CONCURRENCY
            || s.total >= MAX_TOTAL_STREAMS
        {
            return None;
        }
        s.total += 1;
        let id = s.total;
        if s.total >= MAX_TOTAL_STREAMS {
            s.retired = true;
        }
        let still_open = !s.retired;
        let slot = Arc::new(StreamSlot::default());
        s.sessions.insert(id, slot.clone());
        drop(s);
        self.changed.notify_one();
        self.space_notify.notify_one();
        Some((MuxStream::new(id, self.clone(), slot), still_open))
    }

    /// 只有“所有活跃子流都超过软水位”时才暂停读底层，绝不耽误任何还在读的兄弟子流。
    fn all_sessions_above_soft(&self) -> bool {
        let s = self.state_lock();
        !s.sessions.is_empty() && s.sessions.values().all(|slot| slot.is_above_soft())
    }

    pub(super) fn notify_space(&self) {
        self.space_notify.notify_one();
    }

    fn empty_and_retired(&self) -> (bool, bool) {
        let s = self.state_lock();
        (s.sessions.is_empty(), s.retired || s.closed)
    }

    fn mark_retired(&self) {
        self.state_lock().retired = true;
        self.changed.notify_one();
    }

    fn close_if_empty(&self) -> bool {
        let mut s = self.state_lock();
        if !s.sessions.is_empty() {
            return false;
        }
        s.retired = true;
        s.closed = true;
        true
    }

    pub(super) fn is_closed(&self) -> bool {
        self.state_lock().closed
    }

    fn get_slot(&self, id: u16) -> Option<Arc<StreamSlot>> {
        self.state_lock().sessions.get(&id).cloned()
    }

    pub(super) fn remove_session(&self, id: u16) {
        let empty = {
            let mut s = self.state_lock();
            s.sessions.remove(&id);
            s.sessions.is_empty()
        };
        self.space_notify.notify_one();
        if empty {
            self.changed.notify_one();
        }
    }

    pub(super) fn poll_push_out(
        &self,
        cx: &mut Context<'_>,
        build: impl FnOnce() -> Result<Vec<u8>, &'static str>,
    ) -> Poll<io::Result<()>> {
        let mut out = self.out_lock();
        if out.closed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if out.bytes >= MAX_OUT_BYTES {
            let waker = cx.waker();
            if !out.waiters.iter().any(|w| w.will_wake(waker)) {
                out.waiters.push(waker.clone());
            }
            return Poll::Pending;
        }
        let frame = build().map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        out.bytes += frame.len();
        out.frames.push_back(frame);
        drop(out);
        self.out_notify.notify_one();
        Poll::Ready(Ok(()))
    }

    /// 好好说完了：排在已经写进去的内容后面，让它们都先送到。
    pub(super) fn push_end(&self, id: u16) {
        let mut out = self.out_lock();
        if out.closed {
            return;
        }
        let frame = encode_end(id, false);
        out.bytes += frame.len();
        out.frames.push_back(frame);
        drop(out);
        self.out_notify.notify_one();
    }

    /// 不要了：还没送出去的都不送，插到最前面通知对方。
    pub(super) fn push_abort(&self, id: u16) {
        let mut out = self.out_lock();
        if out.closed {
            return;
        }
        let mut unheard = false;
        out.frames.retain(|frame| {
            let mine = frame_id(frame) == Some(id);
            unheard |= mine && is_new(frame);
            !mine
        });
        out.bytes = out.frames.iter().map(Vec::len).sum();
        // 连“新开一条”都还没送出去的，对方根本不知道有它。先说中止、后说新开，对方会一直留着它。
        if !unheard {
            out.aborts.push_back(id);
        }
        let waiters = std::mem::take(&mut out.waiters);
        drop(out);
        for waker in waiters {
            waker.wake();
        }
        self.out_notify.notify_one();
    }

    fn take_next_out(&self) -> Option<Vec<u8>> {
        let mut out = self.out_lock();
        if let Some(id) = out.aborts.pop_front() {
            return Some(encode_end(id, true));
        }
        let frame = out.frames.pop_front()?;
        out.bytes = out.bytes.saturating_sub(frame.len());
        let waiters =
            if out.bytes < MAX_OUT_BYTES { std::mem::take(&mut out.waiters) } else { Vec::new() };
        drop(out);
        for w in waiters {
            w.wake();
        }
        Some(frame)
    }

    fn has_more_out(&self) -> bool {
        let out = self.out_lock();
        !out.aborts.is_empty() || !out.frames.is_empty()
    }

    fn teardown(&self, kind: io::ErrorKind) {
        let sessions = {
            let mut s = self.state_lock();
            s.retired = true;
            s.closed = true;
            std::mem::take(&mut s.sessions)
        };
        for (_, slot) in sessions {
            slot.fail(kind);
        }
        let waiters = {
            let mut out = self.out_lock();
            out.closed = true;
            out.frames.clear();
            out.bytes = 0;
            out.aborts.clear();
            std::mem::take(&mut out.waiters)
        };
        for w in waiters {
            w.wake();
        }
        self.out_notify.notify_one();
        self.changed.notify_one();
        self.space_notify.notify_one();
    }
}

async fn drive_conn(
    io: Stream,
    conn: Arc<MuxConn>,
    pool: Weak<MuxPool>,
    mut stop: watch::Receiver<bool>,
    timing: MuxTiming,
) {
    let (mut read_half, mut write_half) = tokio::io::split(io);
    let (clean_idle, err_kind) = tokio::select! {
        biased;
        clean = watch_idle_and_stop(&conn, &pool, &mut stop, timing) => {
            (clean, io::ErrorKind::BrokenPipe)
        }
        res = read_loop(&mut read_half, &conn) => {
            let kind = match res {
                Ok(()) => io::ErrorKind::UnexpectedEof,
                Err(k) => k,
            };
            (false, kind)
        }
        res = write_loop(&mut write_half, &conn) => {
            let kind = res.err().unwrap_or(io::ErrorKind::BrokenPipe);
            (false, kind)
        }
    };
    if let Some(p) = pool.upgrade() {
        p.retire(&conn);
    }
    if clean_idle {
        let _ = timeout(GOODBYE, async {
            while let Some(frame) = conn.take_next_out() {
                if write_half.write_all(&frame).await.is_err() {
                    return;
                }
            }
            let _ = write_half.shutdown().await;
        })
        .await;
    }
    conn.teardown(err_kind);
}

async fn watch_idle_and_stop(
    conn: &Arc<MuxConn>,
    pool: &Weak<MuxPool>,
    stop: &mut watch::Receiver<bool>,
    timing: MuxTiming,
) -> bool {
    let mut empty_since: Option<Instant> = None;
    loop {
        let notified = conn.changed.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if *stop.borrow() {
            return false;
        }
        let (empty, retired) = conn.empty_and_retired();
        if empty {
            if retired && pool.upgrade().is_none_or(|p| p.retire_if_empty(conn)) {
                return true;
            }
            let since = *empty_since.get_or_insert_with(Instant::now);
            tokio::select! {
                biased;
                changed = stop.changed() => {
                    if changed.is_err() || *stop.borrow() {
                        return false;
                    }
                }
                () = &mut notified => {}
                () = sleep_until(since + timing.idle) => {
                    if pool.upgrade().is_none_or(|p| p.retire_if_empty(conn)) {
                        return true;
                    }
                    empty_since = None;
                }
            }
        } else {
            empty_since = None;
            tokio::select! {
                biased;
                changed = stop.changed() => {
                    if changed.is_err() || *stop.borrow() {
                        return false;
                    }
                }
                () = &mut notified => {}
            }
        }
    }
}

async fn read_loop(read_half: &mut ReadHalf<Stream>, conn: &MuxConn) -> Result<(), io::ErrorKind> {
    let mut down = Held::default();
    let mut dec = MuxFrameDecoder::default();
    loop {
        let mut saw_soft = false;
        loop {
            match dec.step(down.data()).map_err(|_| io::ErrorKind::InvalidData)? {
                FrameEvent::NeedMore(used) => {
                    down.eat(used);
                    break;
                }
                FrameEvent::Data { id, skip, take, end, error } => {
                    let bytes =
                        Bytes::copy_from_slice(down.data().get(skip..skip + take).unwrap_or(&[]));
                    down.eat(skip + take);
                    saw_soft |= deliver_to(conn, id, Some(bytes), end, error);
                }
                FrameEvent::End { id, used, error } => {
                    down.eat(used);
                    saw_soft |= deliver_to(conn, id, None, true, error);
                }
            }
        }
        wait_if_all_full(conn).await;
        if saw_soft {
            // 让活跃的下游读任务及时拿到调度机会把队列抽干，不至于在多流高速传输时误触硬上限。
            tokio::task::yield_now().await;
        }
        // 每次 poll 临时借 `pool::Buf`，遇到 Pending 且没有半截数据时立刻还回缓冲池。
        let n = std::future::poll_fn(|cx| {
            down.compact();
            let mut rb = ReadBuf::new(down.room());
            let polled = Pin::new(&mut *read_half).poll_read(cx, &mut rb);
            let got = rb.filled().len();
            down.fill(got);
            down.release_if_empty();
            polled.map_ok(|()| got)
        })
        .await
        .map_err(|e| e.kind())?;
        if n == 0 {
            return if dec.at_boundary() { Ok(()) } else { Err(io::ErrorKind::UnexpectedEof) };
        }
    }
}

async fn wait_if_all_full(conn: &MuxConn) {
    while conn.all_sessions_above_soft() {
        let space = conn.space_notify.notified();
        tokio::pin!(space);
        space.as_mut().enable();
        if !conn.all_sessions_above_soft() {
            return;
        }
        space.await;
    }
}

fn deliver_to(conn: &MuxConn, id: u16, data: Option<Bytes>, end: bool, error: bool) -> bool {
    let Some(slot) = conn.get_slot(id) else {
        return false;
    };
    match slot.deliver(data, end, error) {
        Ok(above_soft) => above_soft,
        Err(()) => {
            // 单条子流读得太慢顶爆硬上限：只摘掉并中止这一条，整条底层连接和别的子流继续跑。
            conn.remove_session(id);
            conn.push_abort(id);
            false
        }
    }
}

async fn write_loop(
    write_half: &mut WriteHalf<Stream>,
    conn: &MuxConn,
) -> Result<(), io::ErrorKind> {
    loop {
        let notified = conn.out_notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if let Some(frame) = conn.take_next_out() {
            write_half.write_all(&frame).await.map_err(|e| e.kind())?;
            if !conn.has_more_out() {
                write_half.flush().await.map_err(|e| e.kind())?;
            }
            continue;
        }
        if conn.is_closed() {
            return Ok(());
        }
        notified.await;
    }
}
