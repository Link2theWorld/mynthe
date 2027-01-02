//! 收的那一半：把到得乱七八糟的数据排好，告诉对方收到了哪些、还能再发多少。
//!
//! 管：排队和去重、选择确认（RFC 2018、RFC 2883）、窗口多大、什么时候回确认。
//! 不管：报文拆装（在 `tcp_wire`），数据交给谁（在 `tcp`）。
//!
//! 位置一律用从零数起的 64 位数：对方的开头包占 0，数据从 1 开始，不用管序号转回去。

use std::collections::BTreeMap;
use std::time::Duration;

use bytes::{Buf, Bytes};
use tokio::time::Instant;

/// 我们的窗口以多少字节为单位（2 的几次方）。
pub const SHIFT: u8 = 7;
/// 一开始最多攒多少没被读走的，和最多放大到多少。
const FIRST_LIMIT: usize = 128 * 1024;
const LAST_LIMIT: usize = 6 << 20;
/// 内存紧时。来回 50 毫秒也能跑到每秒 20 兆字节。
const LAST_SPARING: usize = 1 << 20;
/// 不够两包时，确认最多攒多久。
const HOLD: Duration = Duration::from_millis(10);
/// 开头这么多字节，每次都马上确认，好让对方快点加速。
const EAGER: u64 = 64 * 1024;
/// 量对方发得多快，至少隔这么久看一次。
const LOOK: Duration = Duration::from_millis(2);
/// 一次最多报几段。带时间戳时只放得下三段。
pub const MAX_RUNS: usize = 3;

type Run = (u64, u64);

pub struct Receiver {
    first: u32,
    /// 排好的到哪里为止。
    pub nxt: u64,
    /// 告诉过对方可以发到哪里。
    edge: u64,
    pub shift: u8,
    limit: usize,
    last_limit: usize,
    /// 先到的，和它们连成的一段段。
    late: BTreeMap<u64, Bytes>,
    runs: Vec<Run>,
    /// 最近到的几个在哪里，最新的在前。
    recent: [u64; MAX_RUNS],
    repeat: Option<Run>,
    pub ready: Vec<Bytes>,
    fin: Option<u64>,
    pub ended: bool,
    owed: usize,
    pub urgent: bool,
    pub due: Option<Instant>,
    /// 上次看的时候读走了多少、什么时候看的。
    looked: (u64, Option<Instant>),
}

impl Receiver {
    pub fn new(sparing: bool) -> Self {
        Self {
            first: 0,
            nxt: 0,
            edge: 0,
            shift: 0,
            limit: FIRST_LIMIT,
            last_limit: if sparing { LAST_SPARING } else { LAST_LIMIT },
            late: BTreeMap::new(),
            runs: Vec::new(),
            recent: [0; MAX_RUNS],
            repeat: None,
            ready: Vec::new(),
            fin: None,
            ended: false,
            owed: 0,
            urgent: false,
            due: None,
            looked: (0, None),
        }
    }

    /// 收到了对方的开头包。
    pub fn start(&mut self, seq: u32, shift: u8) {
        (self.first, self.nxt, self.shift) = (seq, 1, shift);
        // 开头包里的窗口没有放大。
        self.edge = 1 + (FIRST_LIMIT as u64).min(u64::from(u16::MAX));
        self.urgent = true;
    }

    pub fn place(&self, seq: u32) -> Option<u64> {
        let now = self.first.wrapping_add(self.nxt as u32);
        self.nxt.checked_add_signed(i64::from(seq.wrapping_sub(now) as i32))
    }

    pub fn seq(&self, at: u64) -> u32 {
        self.first.wrapping_add(at as u32)
    }

    /// 对方最多能发到哪里。
    pub fn edge(&self) -> u64 {
        self.edge.max(self.nxt)
    }

    /// 程序一共读走多少时要叫我们一声。对方还有得发就不用。
    pub fn tell_when(&self, taken: u64) -> u64 {
        let left = self.edge.saturating_sub(self.nxt) as usize;
        if left < self.limit / 2 { taken + (self.limit / 4) as u64 } else { u64::MAX }
    }

    pub fn take(&mut self, mut at: u64, mut data: Bytes, fin: bool) {
        let end = at + data.len() as u64;
        if self.ended {
            self.urgent = true;
            return;
        }
        if fin && end <= self.edge {
            self.fin.get_or_insert(end);
        }
        if end <= self.nxt {
            if !data.is_empty() {
                self.repeat = Some((at, end));
            }
            self.urgent = true;
            self.finish();
            return;
        }
        if at < self.nxt {
            data.advance((self.nxt - at) as usize);
            at = self.nxt;
        }
        let room = self.edge.saturating_sub(at);
        if data.len() as u64 > room {
            data.truncate(room as usize);
            self.urgent = true;
        }
        if data.is_empty() {
            self.urgent = true;
        } else if at == self.nxt {
            self.urgent |= !self.late.is_empty() || self.nxt < EAGER;
            self.push(data);
            self.join();
        } else {
            self.urgent = true;
            self.keep(at, data);
        }
        self.finish();
    }

    fn push(&mut self, data: Bytes) {
        self.nxt += data.len() as u64;
        self.owed += data.len();
        self.ready.push(data);
    }

    /// 洞补上了，把后面接得上的都接上。
    fn join(&mut self) {
        while let Some(next) = self.late.first_entry() {
            let at = *next.key();
            if at > self.nxt {
                break;
            }
            let mut data = next.remove();
            let old = (self.nxt - at) as usize;
            if old < data.len() {
                data.advance(old);
                self.push(data);
            }
        }
        self.runs.retain(|run| run.1 > self.nxt);
    }

    fn finish(&mut self) {
        if self.fin == Some(self.nxt) && !self.ended {
            self.nxt += 1;
            (self.ended, self.urgent) = (true, true);
            self.late.clear();
            self.runs.clear();
        }
    }

    /// 先到的留着。重复的部分不留两份。
    fn keep(&mut self, mut at: u64, mut data: Bytes) {
        let whole = (at, at + data.len() as u64);
        // 一个字节一个字节地乱着来，存着比数据本身还占地方，这种不收，等它重发。
        if self.late.len() > self.limit / 512 {
            return;
        }
        if let Some((from, held)) = self.late.range(..=at).next_back() {
            let held_end = from + held.len() as u64;
            if held_end >= whole.1 {
                self.repeat = Some(whole);
                return;
            }
            if held_end > at {
                data.advance((held_end - at) as usize);
                at = held_end;
            }
        }
        while let Some((&next, held)) = self.late.range(at..whole.1).next() {
            if next + held.len() as u64 > whole.1 {
                data.truncate((next - at) as usize);
                break;
            }
            self.late.remove(&next);
        }
        if !data.is_empty() {
            self.late.insert(at, data);
        }
        self.merge(whole);
        self.recent.rotate_right(1);
        self.recent[0] = whole.0;
    }

    fn merge(&mut self, new: Run) {
        let from = self.runs.partition_point(|run| run.1 < new.0);
        let to = self.runs.partition_point(|run| run.0 <= new.1);
        let mut whole = new;
        for run in self.runs.drain(from..to) {
            whole = (whole.0.min(run.0), whole.1.max(run.1));
        }
        self.runs.insert(from, whole);
    }

    /// 该报哪几段：重复收到的先报，再报最近到的。
    pub fn sack(&mut self) -> Vec<(u32, u32)> {
        let mut told: Vec<Run> = self.repeat.take().into_iter().collect();
        for at in self.recent {
            let run = self.runs.partition_point(|run| run.1 <= at);
            if let Some(run) = self.runs.get(run).filter(|run| run.0 <= at && !told.contains(run)) {
                told.push(*run);
            }
        }
        told.truncate(MAX_RUNS);
        told.into_iter().map(|(a, b)| (self.seq(a), self.seq(b))).collect()
    }

    /// 定下窗口开到哪里。`unread` 是程序还没读走的，`taken` 是它一共读走的。
    /// 返回值是要不要专门为窗口变大发一个确认。
    pub fn open(
        &mut self,
        unread: usize,
        taken: u64,
        rtt: Duration,
        mss: usize,
        now: Instant,
    ) -> bool {
        self.widen(taken, rtt, mss, now);
        let edge = self.nxt + self.limit.saturating_sub(unread) as u64;
        // 只多出一点点就先不说，免得对方发一堆小包（RFC 9293 第 3.8.6.2.2 节）。
        let more = edge.saturating_sub(self.edge);
        if more < mss.min(self.limit / 4) as u64 {
            return false;
        }
        let left = self.edge.saturating_sub(self.nxt);
        self.edge = edge;
        // 平时跟着确认一起说。对方快没得发了，才专门说。
        self.nxt > 1 && left < (self.limit / 2) as u64 && more >= (self.limit / 4) as u64
    }

    /// 程序读得有多快，窗口就跟着放多大：一个来回里读走的，留三倍的地方。
    fn widen(&mut self, taken: u64, rtt: Duration, mss: usize, now: Instant) {
        let Some(at) = self.looked.1 else {
            self.looked = (taken, Some(now));
            return;
        };
        if now < at + rtt.max(LOOK) {
            return;
        }
        let read = (taken - self.looked.0) as usize;
        let want = read * 3 + 16 * mss;
        self.limit = self.limit.max(want.min(self.last_limit));
        self.looked = (taken, Some(now));
    }

    /// 写进报文里的窗口。
    pub fn window(&mut self) -> u16 {
        let size = self.edge.saturating_sub(self.nxt);
        let unit = 1u64 << self.shift;
        let told = size.div_ceil(unit).min(u64::from(u16::MAX));
        self.edge = self.edge.max(self.nxt + told * unit);
        told as u16
    }

    /// 攒了几包的、急着说的，马上确认；别的先等一下，也许正好有数据要发。
    pub fn owes(&mut self, mss: usize, now: Instant) -> bool {
        if self.urgent || self.owed >= 2 * mss || self.due.is_some_and(|at| now >= at) {
            return true;
        }
        if self.owed > 0 && self.due.is_none() {
            self.due = Some(now + HOLD);
        }
        false
    }

    /// 确认已经发出去了。
    pub fn told(&mut self) {
        (self.owed, self.urgent, self.due) = (0, false, None);
    }

    pub fn is_ahead(&self) -> bool {
        !self.runs.is_empty() || self.repeat.is_some()
    }
}
