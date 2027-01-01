//! 上行整形器：小数据按节奏表一拍一拍地发，大流量上传自动切到直发模式。
//!
//! 管：控制帧插队、按流保序的高低优先级队列、节奏拍选择与 `0xfa`/`0xfb` 帧拼接。
//! 不管：HTTP/2 流控和帧解码（在 `h2_conn`）、节奏表解析（在 `rhythm`）。
//!
//! 算法与常量照 2Simple 原版（Apache-2.0，`cmd/2simple/shape.go`）。

use std::collections::{HashMap, VecDeque};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::task::Waker;
use std::time::Duration;

use bytes::{Buf, Bytes};
use tokio::time::Instant;

use super::rhythm::{Rhythm, append_ask, append_pad, rhythms};
use crate::LineError;

/// 小于这么多的数据排在高优先级队列。
const SMALL_ITEM: usize = 400;
/// 单个流累计写出超过这么多，或者总积压超过这么多，就切到全速直发。
pub const RUSH_QUEUE: usize = 24 << 10;
/// 队列总积压上限，超过就背压阻塞写端。
const MAX_QUEUE: usize = 64 << 10;
const BEAT_GAP: Duration = Duration::from_millis(5);
const BEAT_WAIT: Duration = Duration::from_millis(50);
const BEAT_LOOK: usize = 8;
/// TLS 1.3 每条记录多出的 1 字节类型 + 16 字节校验标签（RFC 8446 第 5.2 节）。
const RECORD_COST: usize = 17;
const CROWDED: usize = 3 << 10;
/// 直发模式单条 TLS 记录上限（RFC 8446 第 5.1 节）。
const FULL_RECORD: usize = 16 << 10;

struct Item {
    stream_id: u32,
    whole: Option<Vec<u8>>,
    data: Bytes,
    end: bool,
}

/// 节奏整形器，由连接驱动任务和各个流共享。
pub struct Shaper {
    inner: Mutex<Inner>,
}

struct Inner {
    /// 开场的序言 + 设置 + 连接窗口更新，跟着第一批数据一起发；备用连接未用前不出声。
    hello: Option<Vec<u8>>,
    now: VecDeque<Vec<u8>>,
    hi: VecDeque<Item>,
    lo: VecDeque<Item>,
    /// 每个流在低优先级队列里还有几项，保证同一个流绝不乱序。
    low: HashMap<u32, usize>,
    queued: usize,
    rush: bool,
    closed: bool,
    driver_waker: Option<Waker>,
    space_wakers: Vec<Waker>,

    rng: u64,
    rhythm_id: u8,
    next_beat: usize,
    beats_sent: usize,
    gate: Option<Instant>,
    last: Instant,
    tail: Vec<usize>,
}

impl Shaper {
    pub fn new(hello: Vec<u8>) -> Self {
        let mut seed = [0u8; 8];
        let _ = hello::random(&mut seed);
        let mut rng = u64::from_le_bytes(seed) | 1;
        let list = rhythms();
        let rhythm_id = if list.is_empty() {
            0
        } else {
            u8::try_from(next_rand(&mut rng, list.len())).unwrap_or(0)
        };
        Self {
            inner: Mutex::new(Inner {
                hello: Some(hello),
                now: VecDeque::new(),
                hi: VecDeque::new(),
                lo: VecDeque::new(),
                low: HashMap::new(),
                queued: 0,
                rush: false,
                closed: false,
                driver_waker: None,
                space_wakers: Vec::new(),
                rng,
                rhythm_id,
                next_beat: 0,
                beats_sent: 0,
                gate: None,
                last: Instant::now(),
                tail: Vec::new(),
            }),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn close(&self) {
        let mut g = self.lock();
        g.closed = true;
        wake_all(&mut g.space_wakers);
        if let Some(w) = g.driver_waker.take() {
            w.wake();
        }
    }

    /// 马上发一个控制帧（如 `SETTINGS ACK`、`PING`、`WINDOW_UPDATE`）。
    pub fn control(&self, frame: Vec<u8>) {
        let mut g = self.lock();
        if g.closed {
            return;
        }
        g.now.push_back(frame);
        if let Some(w) = g.driver_waker.take() {
            w.wake();
        }
    }

    /// 排队发完整的非数据帧（如 `HEADERS`、`RST_STREAM`）。`stream_id != 0` 时排在该流已有数据之后。
    pub fn frame(&self, stream_id: u32, frame: Vec<u8>) {
        let mut g = self.lock();
        if g.closed {
            return;
        }
        let low = stream_id != 0 && g.low.get(&stream_id).copied().unwrap_or(0) > 0;
        g.push(Item { stream_id, whole: Some(frame), data: Bytes::new(), end: false }, low);
        if let Some(w) = g.driver_waker.take() {
            w.wake();
        }
    }

    /// 队列是否满到需要背压；满了则登记唤醒器。
    pub fn has_space(&self, waker: &Waker) -> Result<bool, LineError> {
        let mut g = self.lock();
        if g.closed {
            return Err(LineError::Closed);
        }
        if g.queued <= MAX_QUEUE {
            return Ok(true);
        }
        g.space_wakers.push(waker.clone());
        Ok(false)
    }

    /// 放入一段流的正文数据。
    pub fn data(
        &self,
        stream_id: u32,
        data: Bytes,
        end: bool,
        bulk: bool,
    ) -> Result<(), LineError> {
        let mut g = self.lock();
        if g.closed {
            return Err(LineError::Closed);
        }
        let low = data.len() >= SMALL_ITEM || g.low.get(&stream_id).copied().unwrap_or(0) > 0;
        g.push(Item { stream_id, whole: None, data, end }, low);
        if bulk || g.queued > RUSH_QUEUE {
            g.rush = true;
        }
        if let Some(w) = g.driver_waker.take() {
            w.wake();
        }
        Ok(())
    }

    /// 收到下行数据帧或填充帧：放开等待节拍的门，并补发夹在中间的上行小填充。
    pub fn got(&self) {
        let mut g = self.lock();
        if g.closed {
            return;
        }
        let wake =
            !g.tail.is_empty() || ((!g.hi.is_empty() || !g.lo.is_empty()) && g.gate.is_some());
        g.gate = None;
        let tail = std::mem::take(&mut g.tail);
        for z in tail {
            let mut pad = Vec::new();
            append_pad(&mut pad, z.saturating_sub(RECORD_COST).max(9));
            g.now.push_back(pad);
        }
        if wake && let Some(w) = g.driver_waker.take() {
            w.wake();
        }
    }

    pub fn backlog(&self) -> usize {
        self.lock().queued
    }

    /// 取出现在该写到 TLS 的记录；若暂时不能发，登记驱动唤醒器并返回下次到期时刻。
    pub fn take(&self, now: Instant, waker: &Waker) -> (Vec<Vec<u8>>, Option<Instant>) {
        let mut g = self.lock();
        let (mut recs, due) = g.take_locked(now);
        if recs.is_empty() {
            g.driver_waker = Some(waker.clone());
        } else if let Some(hello) = g.hello.take() {
            let mut with_hello = Vec::with_capacity(recs.len() + 1);
            with_hello.push(hello);
            with_hello.extend(recs);
            recs = with_hello;
        }
        if g.queued <= MAX_QUEUE {
            wake_all(&mut g.space_wakers);
        }
        (recs, due)
    }
}

impl Inner {
    fn push(&mut self, item: Item, low: bool) {
        self.queued += item.whole.as_ref().map_or(item.data.len(), Vec::len);
        if low {
            *self.low.entry(item.stream_id).or_insert(0) += 1;
            self.lo.push_back(item);
        } else {
            self.hi.push_back(item);
        }
    }

    fn take_locked(&mut self, now: Instant) -> (Vec<Vec<u8>>, Option<Instant>) {
        if !self.now.is_empty() {
            return (self.now.drain(..).collect(), None);
        }
        if self.hi.is_empty() && self.lo.is_empty() {
            self.rush = false;
            return (Vec::new(), None);
        }
        if self.rush || rhythms().is_empty() {
            return (self.drain_rush(), None);
        }
        if self.beats_sent > 0 {
            let mut due = self.last + BEAT_GAP;
            if let Some(gate) = self.gate
                && gate > due
            {
                due = gate;
            }
            if now < due {
                return (Vec::new(), Some(due));
            }
        }
        (self.beat(now), None)
    }

    fn drain_rush(&mut self) -> Vec<Vec<u8>> {
        let mut recs = Vec::new();
        let mut total = 0usize;
        while total < (128 << 10) && (!self.hi.is_empty() || !self.lo.is_empty()) {
            let mut rec = Vec::new();
            while self.fill(&mut rec, FULL_RECORD) {}
            if rec.is_empty() {
                break;
            }
            total += rec.len();
            recs.push(rec);
        }
        recs
    }

    fn pick(&mut self) -> (u8, usize) {
        let list = rhythms();
        if self.beats_sent == 0 {
            return (self.rhythm_id, 0);
        }
        let cur = list.get(usize::from(self.rhythm_id));
        let (mut best_id, mut best_idx, mut best_score, mut best_room) = match cur {
            Some(r) => {
                let (idx, score, room) = self.look(r, self.next_beat);
                (self.rhythm_id, idx, score, room)
            }
            None => (0, 0, f64::NEG_INFINITY, -1),
        };
        let cur_large = cur.is_some_and(|r| r.large);
        let slow = self.queued > CROWDED && best_room < (self.queued as isize) / 4;
        if best_room >= 0 && !slow {
            return (best_id, best_idx);
        }
        let mut tries = 0usize;
        while tries < 6 || (best_room < 0 && tries < 64) {
            tries += 1;
            let id = next_rand(&mut self.rng, list.len());
            let Some(r) = list.get(id) else { continue };
            if r.large != cur_large && tries < 50 {
                continue;
            }
            if r.beats.len() <= 1 {
                continue;
            }
            let from = 1 + next_rand(&mut self.rng, r.beats.len() - 1);
            let (idx, score, room) = self.look(r, from);
            if best_room < 0 || score > best_score {
                best_id = u8::try_from(id).unwrap_or(0);
                best_idx = idx;
                best_score = score;
                best_room = room;
            }
        }
        self.rhythm_id = best_id;
        (best_id, best_idx)
    }

    fn look(&self, rhythm: &Rhythm, from: usize) -> (usize, f64, isize) {
        let (mut best, mut score, mut room) = (0usize, f64::NEG_INFINITY, -1isize);
        let end = (from + BEAT_LOOK + 1).min(rhythm.beats.len());
        for i in from..end {
            let Some(b) = rhythm.beats.get(i) else { break };
            let cap: usize =
                b.up.iter().filter(|&&z| z > 40).map(|&z| z.saturating_sub(RECORD_COST + 9)).sum();
            let used = cap.min(self.queued) as f64;
            let waste = cap.saturating_sub(self.queued) as f64;
            let v = used - 0.15 * waste - 0.005 * (b.size as f64);
            if room < 0 || v > score {
                best = i;
                score = v;
                room = cap as isize;
            }
        }
        (best, score, room)
    }

    fn beat(&mut self, now: Instant) -> Vec<Vec<u8>> {
        let (id, idx) = self.pick();
        let Some(beat) = rhythms().get(usize::from(id)).and_then(|r| r.beats.get(idx)) else {
            return self.drain_rush();
        };
        self.next_beat = idx + 1;
        self.last = now;
        let base_ms = u64::try_from(BEAT_WAIT.as_millis()).unwrap_or(50) * 4 / 5;
        let span_ms = u64::try_from(BEAT_WAIT.as_millis()).unwrap_or(50) * 2 / 5;
        let jitter = next_rand(&mut self.rng, usize::try_from(span_ms).unwrap_or(1).max(1)) as u64;
        self.gate = Some(now + Duration::from_millis(base_ms + jitter));
        self.beats_sent += 1;
        let mut recs = Vec::with_capacity(beat.up.len());
        let mut asked = false;
        let beat_u8 = u8::try_from(idx).unwrap_or(0);
        for &z in &beat.up {
            if z <= 40 {
                let mut pad = Vec::new();
                append_pad(&mut pad, z.saturating_sub(RECORD_COST).max(9));
                recs.push(pad);
                continue;
            }
            let jitter = next_rand(&mut self.rng, 9);
            let size = (z + jitter).saturating_sub(4 + RECORD_COST).max(12);
            let mut rec = Vec::with_capacity(size);
            if !asked && size >= 11 {
                append_ask(&mut rec, id, beat_u8);
                asked = true;
            }
            while self.fill(&mut rec, size) {}
            let extra = size.saturating_sub(rec.len());
            if extra >= 9 {
                append_pad(&mut rec, extra);
            }
            if !rec.is_empty() {
                recs.push(rec);
            }
            if self.hi.is_empty() && self.lo.is_empty() && next_rand(&mut self.rng, 10) < 6 {
                break;
            }
        }
        self.tail.clear();
        self.tail.extend_from_slice(&beat.tail);
        if recs.is_empty() {
            return self.drain_rush();
        }
        recs
    }

    fn fill(&mut self, rec: &mut Vec<u8>, size: usize) -> bool {
        let low = self.hi.is_empty();
        let queue = if low { &mut self.lo } else { &mut self.hi };
        let Some(front) = queue.front_mut() else {
            return false;
        };
        if let Some(whole) = front.whole.as_ref() {
            // 完整帧放不下且记录里已经装了别的帧，留到下一条记录；允许单独放一个超长帧。
            if rec.len() + whole.len() > size && rec.len() > 11 {
                return false;
            }
            let len = whole.len();
            let stream_id = front.stream_id;
            rec.extend_from_slice(whole);
            queue.pop_front();
            self.queued = self.queued.saturating_sub(len);
            if low {
                dec_low(&mut self.low, stream_id);
            }
            return rec.len() < size;
        }
        let Some(room) = size.checked_sub(rec.len() + 9) else {
            return false;
        };
        let take = front.data.len().min(room);
        if take < front.data.len().min(8) {
            return false;
        }
        let end = front.end && take == front.data.len();
        let flags = u8::from(end);
        let id = front.stream_id;
        rec.extend_from_slice(&[
            ((take >> 16) & 0xff) as u8,
            ((take >> 8) & 0xff) as u8,
            (take & 0xff) as u8,
            0,
            flags,
        ]);
        rec.extend_from_slice(&id.to_be_bytes());
        rec.extend_from_slice(front.data.get(..take).unwrap_or_default());
        front.data.advance(take);
        self.queued = self.queued.saturating_sub(take);
        if front.data.is_empty() {
            queue.pop_front();
            if low {
                dec_low(&mut self.low, id);
            }
        }
        rec.len() < size
    }
}

fn dec_low(map: &mut HashMap<u32, usize>, id: u32) {
    if let Some(n) = map.get_mut(&id) {
        *n = n.saturating_sub(1);
        if *n == 0 {
            map.remove(&id);
        }
    }
}

fn wake_all(wakers: &mut Vec<Waker>) {
    for w in wakers.drain(..) {
        w.wake();
    }
}

/// 节奏抽样用的轻量伪随机（xorshift64*），不用于安全目的。
fn next_rand(state: &mut u64, bound: usize) -> usize {
    if bound <= 1 {
        return 0;
    }
    let mut x = *state;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    *state = x;
    let out = x.wrapping_mul(0x2545_f491_4f6c_dd1d);
    usize::try_from(out % (bound as u64)).unwrap_or(0)
}
