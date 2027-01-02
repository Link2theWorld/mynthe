//! 客户端精简 HTTP/2 连接状态与名额管理（RFC 9113）。
//!
//! 管：Chrome 开场设置与窗口、流名额预约与发头、负载估算、连接失效通知。
//! 不管：流读写句柄（在 `h2_stream`）、底层收发循环（在 `h2_drive`）、连接池（在 `pool`）。

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::Waker;
use std::time::Duration;

use hello::wire::Put;
use tokio::time::Instant;

use super::h2_frame::{
    ERR_CANCEL, F_CONTINUATION, F_HEADERS, F_RST_STREAM, F_SETTINGS, F_WINDOW_UPDATE,
    FLAG_END_HEADERS, HEADER_TABLE_SIZE, MAX_FRAME, MAX_HEADER_LIST, write_frame_head,
};
use super::h2_stream::{H2Recv, H2Send, StreamState};
use super::head::Card;
use super::hpack::Encoder;
use super::shape::Shaper;
use super::wire::Hello;
use crate::LineError;
use crate::pulse::Pulse;

/// 客户端连接序言（RFC 9113 第 3.4 节）。
const PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// 开场窗口（与 Chrome 及 2Simple 原版一致）。
pub const STREAM_WINDOW: u32 = 6 << 20;
pub const CONN_WINDOW: u32 = 64 << 20;
/// 内存紧时，和 Chrome 一样。
const CONN_WINDOW_SPARING: u32 = 15 << 20;
/// 攒够一大段再补窗口，大流量时几乎没有零碎上行包（2Simple `cmd/2simple/h2.go`）。
pub(super) const CONN_STEP: u32 = 7680 << 10;
pub(super) const STREAM_STEP: u32 = 3 << 20;

/// 单个 HEADERS / CONTINUATION 帧正文上限，保证加 9 字节帧头后不超过一条 16 KiB TLS 记录。
const MAX_HEADER_FRAME: usize = MAX_FRAME - 9;
const INITIAL_WINDOW: i64 = 65_535;
const INITIAL_MAX_STREAMS: usize = 100;

/// 连接时限，测试时可调短。
#[derive(Clone, Copy)]
pub struct Timing {
    /// 一条流都没有的空闲连接留多久（比服务端 5 分钟短，避免撞上服务端强拆）。
    pub idle: Duration,
    /// 发了东西且有活跃流时，多久没回音就发 PING 问一声。空闲连接绝不发心跳。
    pub stale: Duration,
    /// 发了 PING 后最多等回音多久。
    pub patience: Duration,
    /// 新建连接至少活这么久才按请求上限换新，避免瞬时突发把连接全耗光。
    pub min_age: Duration,
    /// 拨号超过这么久还没建好，就再拨一次，用先成功的。
    pub race: Duration,
    /// 内存紧：窗口不放大。
    pub sparing: bool,
}

impl Timing {
    pub fn conn_window(&self) -> u32 {
        if self.sparing { CONN_WINDOW_SPARING } else { CONN_WINDOW }
    }
}

impl Default for Timing {
    fn default() -> Self {
        Self {
            idle: Duration::from_secs(240),
            stale: Duration::from_secs(10),
            patience: Duration::from_secs(5),
            min_age: Duration::from_secs(2),
            race: Duration::from_millis(250),
            sparing: false,
        }
    }
}

/// 一条已占好的流名额；若在真正发请求前丢掉，自动归还。
pub struct Seat {
    conn: Arc<Conn>,
    armed: bool,
}

impl Seat {
    pub fn conn(&self) -> &Arc<Conn> {
        &self.conn
    }

    fn disarm(&mut self) -> Arc<Conn> {
        self.armed = false;
        self.conn.clone()
    }
}

impl Drop for Seat {
    fn drop(&mut self) {
        if self.armed {
            let mut g = self.conn.lock();
            g.reserved = g.reserved.saturating_sub(1);
            g.opened = g.opened.saturating_sub(1);
            wake_opt(&mut g.driver_waker);
        }
    }
}

pub struct Conn {
    pub(super) state: Mutex<ConnState>,
    /// 串行化 HPACK 编码与请求帧入队，保证动态表顺序与线上字节一致。
    pub(super) enc: Mutex<Encoder>,
    pub(super) shaper: Shaper,
    pub(super) pulse: Arc<Pulse>,
    pub(super) born: Instant,
    /// 接满这么多条请求就不再接新的（10..=18）；为 0 表示辅助连接不按条数轮换。
    pub(super) quota: usize,
    pub(super) timing: Timing,
    busy: Mutex<Meter>,
    closed: AtomicBool,
}

pub(super) struct ConnState {
    pub streams: HashMap<u32, Arc<StreamState>>,
    pub reserved: usize,
    pub opened: usize,
    pub next_id: u32,
    pub conn_send_win: i64,
    pub conn_recv_win: i64,
    pub peer_init_win: i64,
    pub max_frame: usize,
    pub max_streams: usize,
    pub unacked: u32,
    pub extra: u32,
    pub draining: bool,
    pub err: Option<LineError>,
    pub driver_waker: Option<Waker>,
}

struct Meter {
    value: f64,
    last: Instant,
}

impl Meter {
    fn new() -> Self {
        Self { value: 0.0, last: Instant::now() }
    }

    fn add(&mut self, n: usize) -> f64 {
        let now = Instant::now();
        let gone = now.saturating_duration_since(self.last).as_secs_f64();
        self.value = if gone < 2.0 { self.value * (1.0 - gone / 2.0) } else { 0.0 };
        self.value += n as f64;
        self.last = now;
        self.value
    }
}

/// 构造 Chrome 顺序的初始序言 + SETTINGS + 连接级 WINDOW_UPDATE。
pub fn initial_hello(window: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(70);
    out.bytes(PREFACE);
    out.bytes(&[0, 0, 24, F_SETTINGS, 0, 0, 0, 0, 0]);
    for (id, val) in [(1u16, HEADER_TABLE_SIZE), (2, 0), (4, STREAM_WINDOW), (6, MAX_HEADER_LIST)] {
        out.u16(id);
        out.bytes(&val.to_be_bytes());
    }
    out.bytes(&[0, 0, 4, F_WINDOW_UPDATE, 0, 0, 0, 0, 0]);
    out.bytes(&(window - 65_535).to_be_bytes());
    out
}

impl Conn {
    pub fn new(pulse: Arc<Pulse>, timing: Timing, rotate: bool) -> Arc<Self> {
        let quota = if rotate {
            let mut r = [0u8; 1];
            let _ = hello::random(&mut r);
            10 + usize::from(r[0] % 9)
        } else {
            0
        };
        Arc::new(Self {
            state: Mutex::new(ConnState {
                streams: HashMap::new(),
                reserved: 0,
                opened: 0,
                next_id: 1,
                conn_send_win: INITIAL_WINDOW,
                conn_recv_win: i64::from(timing.conn_window()),
                peer_init_win: INITIAL_WINDOW,
                max_frame: MAX_FRAME,
                max_streams: INITIAL_MAX_STREAMS,
                unacked: 0,
                extra: 0,
                draining: false,
                err: None,
                driver_waker: None,
            }),
            enc: Mutex::new(Encoder::new()),
            shaper: Shaper::new(initial_hello(timing.conn_window())),
            pulse,
            born: Instant::now(),
            quota,
            timing,
            busy: Mutex::new(Meter::new()),
            closed: AtomicBool::new(false),
        })
    }

    pub(super) fn lock(&self) -> MutexGuard<'_, ConnState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn note_busy(&self, n: usize) {
        self.busy.lock().unwrap_or_else(PoisonError::into_inner).add(n);
    }

    pub fn is_dead(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    pub fn born(&self) -> Instant {
        self.born
    }

    pub fn opened(&self) -> usize {
        self.lock().opened
    }

    pub fn reached_quota(&self) -> bool {
        let g = self.lock();
        self.quota > 0 && g.opened == self.quota
    }

    /// 还能再开几条流；返回 `None` 表示已断开或正在排空。
    pub fn spare(&self) -> Option<usize> {
        let g = self.lock();
        if g.err.is_some() || g.draining {
            return None;
        }
        let free_slots = g.max_streams.saturating_sub(g.streams.len() + g.reserved);
        if self.quota == 0 {
            return Some(free_slots);
        }
        let mut left = self.quota.saturating_sub(g.opened);
        if left == 0 && self.born.elapsed() < self.timing.min_age {
            left = 1;
        }
        Some(left.min(free_slots))
    }

    pub fn load(&self) -> f64 {
        let rate = self.busy.lock().unwrap_or_else(PoisonError::into_inner).add(0);
        rate + (self.shaper.backlog() as f64) * 400.0
    }

    /// 占一个流名额。
    pub fn reserve(self: &Arc<Self>) -> Option<Seat> {
        let mut g = self.lock();
        if g.err.is_some() || g.draining || g.streams.len() + g.reserved >= g.max_streams {
            return None;
        }
        if self.quota > 0 && g.opened >= self.quota && self.born.elapsed() >= self.timing.min_age {
            return None;
        }
        g.reserved += 1;
        g.opened += 1;
        Some(Seat { conn: self.clone(), armed: true })
    }

    /// 用占好的名额发出 `HEADERS` 帧，返回该流的读写两端。
    pub fn open(
        &self,
        mut seat: Seat,
        card: &Card,
        hello: &Hello,
    ) -> Result<(H2Send, H2Recv), LineError> {
        let conn = seat.disarm();
        let mut enc = self.enc.lock().unwrap_or_else(PoisonError::into_inner);
        let (stream, max_frame) = self.register_stream()?;
        let mut block = Vec::with_capacity(256);
        card.encode_request(hello, &mut enc, &mut block)?;
        self.enqueue_headers(stream.id, &block, max_frame);
        Ok((H2Send { conn: conn.clone(), stream: stream.clone() }, H2Recv { conn, stream }))
    }

    fn register_stream(&self) -> Result<(Arc<StreamState>, usize), LineError> {
        let mut g = self.lock();
        g.reserved = g.reserved.saturating_sub(1);
        if let Some(e) = g.err.clone() {
            return Err(e);
        }
        let id = g.next_id;
        g.next_id = g.next_id.saturating_add(2);
        if g.next_id > (1 << 30) {
            g.draining = true;
        }
        let stream = StreamState::new(id, g.peer_init_win, i64::from(STREAM_WINDOW));
        g.streams.insert(id, stream.clone());
        wake_opt(&mut g.driver_waker);
        Ok((stream, g.max_frame.min(MAX_HEADER_FRAME)))
    }

    fn enqueue_headers(&self, stream_id: u32, block: &[u8], max_frame: usize) {
        let (mut pos, mut first) = (0usize, true);
        while first || pos < block.len() {
            let end = (pos + max_frame).min(block.len());
            let chunk = block.get(pos..end).unwrap_or_default();
            let kind = if first { F_HEADERS } else { F_CONTINUATION };
            let flags = if end == block.len() { FLAG_END_HEADERS } else { 0 };
            let mut frame = Vec::with_capacity(9 + chunk.len());
            write_frame_head(&mut frame, chunk.len(), kind, flags, stream_id);
            frame.extend_from_slice(chunk);
            self.shaper.frame(0, frame);
            pos = end;
            first = false;
        }
    }

    /// 强行关掉连接，叫醒所有还在等的流。
    pub fn fail(&self, err: LineError) {
        self.closed.store(true, Ordering::Release);
        let mut g = self.lock();
        if g.err.is_none() {
            g.err = Some(err.clone());
        }
        for (_, s) in g.streams.drain() {
            let mut si = s.lock();
            if si.err.is_none() && !(si.eof && si.sent) {
                si.err = Some(err.clone());
            }
            si.wake_all();
        }
        wake_opt(&mut g.driver_waker);
        drop(g);
        self.shaper.close();
    }

    pub(super) fn reset_stream(&self, id: u32, code: u32) {
        let mut frame = Vec::with_capacity(13);
        write_frame_head(&mut frame, 4, F_RST_STREAM, 0, id);
        frame.extend_from_slice(&code.to_be_bytes());
        self.shaper.frame(id, frame);
    }

    pub(super) fn drop_handle(&self, stream: &Arc<StreamState>, is_recv: bool) {
        let (mut cancel, mut release_extra) = (false, 0u32);
        let remove = {
            let mut si = stream.lock();
            si.handles = si.handles.saturating_sub(1);
            if is_recv && !si.eof {
                si.bufs.clear();
                si.err.get_or_insert(LineError::Closed);
                si.wake_all();
                cancel = true;
            }
            if si.handles == 0 {
                cancel |= !(si.eof && si.sent);
                release_extra = std::mem::take(&mut si.extra);
                si.bufs.clear();
            }
            si.handles == 0 || cancel
        };
        if remove {
            let mut g = self.lock();
            let removed = g.streams.remove(&stream.id).is_some();
            g.extra = g.extra.saturating_sub(release_extra);
            wake_opt(&mut g.driver_waker);
            drop(g);
            if removed && cancel {
                self.reset_stream(stream.id, ERR_CANCEL);
            }
        }
    }
}

pub(super) fn wake_opt(w: &mut Option<Waker>) {
    if let Some(waker) = w.take() {
        waker.wake();
    }
}
