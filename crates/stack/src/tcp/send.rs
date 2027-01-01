//! 发的那一半：发出去的都留一份，直到对方说收到了；丢了的尽快补上。
//!
//! 管：哪些到了、哪些丢了（RFC 2018 选择确认，RFC 8985 按发出的先后判断）、什么时候重发、
//!     结尾丢了怎么马上知道、对方停着不收时怎么问。
//! 不管：一次能有多少在路上（在 `window`），报文拆装（在 `tcp_wire`）。
//!
//! 位置的算法和 `recv` 一样：我们的开头包占 0，数据从 1 开始。

use std::collections::VecDeque;
use std::time::Duration;

use bytes::{Buf, Bytes, BytesMut};
use tokio::time::Instant;

use super::rtt::Rtt;
use super::window::{Gain, Window};

/// 结尾的包丢了没有后来的包可以对照：等两个来回就主动再发一个。最少等多久；
/// 只有一个包在路上时，对方可能攒着确认，多等这么久（RFC 8985 第 7.2 节）。
const TAIL_LEAST: Duration = Duration::from_millis(10);
const TAIL_ALONE: Duration = Duration::from_millis(50);
/// 闹钟最多晚多久，晚了的一起补上。
const LAG: Duration = Duration::from_millis(2);
/// 一次最多发几个包，别的连接也要发。
pub const ONE_TURN: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mark {
    Flying,
    Arrived,
    Lost,
}

/// 发出去的一个包。
pub struct Piece {
    pub at: u64,
    pub data: Bytes,
    pub syn: bool,
    pub fin: bool,
    sent: Instant,
    again: bool,
    mark: Mark,
}

impl Piece {
    fn new(at: u64, data: Bytes, [syn, fin]: [bool; 2], sent: Instant) -> Self {
        Self { at, data, syn, fin, sent, again: false, mark: Mark::Flying }
    }

    fn size(&self) -> usize {
        self.data.len() + usize::from(self.syn) + usize::from(self.fin)
    }

    pub fn end(&self) -> u64 {
        self.at + self.size() as u64
    }
}

/// 对方来的一个确认。
pub struct Answer<'a> {
    /// 这个包在对方那边的位置，用来认出晚到的。
    pub at: u64,
    pub una: u64,
    pub runs: &'a [(u64, u64)],
    /// 对方现在的窗口。
    pub window: u64,
    /// 里面带着数据。带数据的不算“重复的确认”。
    pub loaded: bool,
    /// 它回应的是我们什么时候发的包（我们的毫秒钟）。
    pub echo: Option<u32>,
}

/// 一次确认里新知道的。
#[derive(Default)]
struct News {
    bytes: usize,
    took: Option<Duration>,
    /// 有重发的那份才到的：跟着一起确认的是在等它，走了多久不算数。
    filled: bool,
}

pub struct Sender {
    first: u32,
    pub una: u64,
    pub nxt: u64,
    pieces: VecDeque<Piece>,
    /// 对方让发到哪里、是它哪个包说的，和它给过的最大的窗口。
    edge: u64,
    told: (u64, u64),
    widest: u64,
    /// 对方停着不收。
    pub shut: bool,
    pub room: Window,
    pub rtt: Rtt,
    flying: usize,
    arrived: usize,
    lost: usize,
    /// 送到的包里，最晚发出去的那个：什么时候发的、到哪里为止、走了多久。
    newest: Option<(Instant, u64, Duration)>,
    /// 送到的里面最靠后的，用来看有没有先发后到。
    furthest: u64,
    shuffled: bool,
    runs_ok: bool,
    /// 不会报选择确认的对方，连着说了几次“还在等这个”。
    repeats: u32,
    recover: u64,
    mss: usize,
    /// 刚断定丢了，第一个马上补，不等路上空出来。
    hurry: bool,
    again: u32,
    last_runs: [(u64, u64); 4],
    last_sent: Option<Instant>,
    /// 匀着发的话，下一个该什么时候发。
    pace_at: Option<Instant>,
    shuffle_at: Option<Instant>,
    tail_at: Option<Instant>,
    /// 结尾已经多发过一次了。
    tailed: bool,
    pub retry_at: Option<Instant>,
    /// 超时以后头一次重发是什么时候（毫秒钟）。
    timeout_stamp: Option<u32>,
    /// 还有没发的，但对方的窗口不够。
    pub blocked: bool,
}

impl Sender {
    pub fn new(first: u32, mss: usize, now: Instant) -> Self {
        Self {
            first,
            una: 0,
            nxt: 0,
            pieces: VecDeque::new(),
            edge: 1,
            told: (0, 0),
            widest: 0,
            shut: false,
            mss,
            recover: 0,
            tailed: false,
            room: Window::new(mss, now),
            rtt: Rtt::new(),
            flying: 0,
            arrived: 0,
            lost: 0,
            newest: None,
            furthest: 0,
            shuffled: false,
            runs_ok: false,
            repeats: 0,
            hurry: false,
            again: 0,
            last_runs: [(0, 0); 4],
            last_sent: None,
            pace_at: None,
            shuffle_at: None,
            tail_at: None,
            retry_at: None,
            timeout_stamp: None,
            blocked: false,
        }
    }

    pub fn place(&self, seq: u32) -> Option<u64> {
        let now = self.first.wrapping_add(self.una as u32);
        self.una.checked_add_signed(i64::from(seq.wrapping_sub(now) as i32))
    }

    pub fn seq(&self, at: u64) -> u32 {
        self.first.wrapping_add(at as u32)
    }

    /// 握手里知道了对方的情况。
    pub fn meet(&mut self, runs_ok: bool, mss: usize, now: Instant) {
        (self.runs_ok, self.mss) = (runs_ok, mss);
        self.room = Window::new(mss, now);
    }

    pub fn is_empty(&self) -> bool {
        self.pieces.is_empty()
    }

    /// 对方来了一个确认，返回有没有新的东西送到。
    pub fn answer(&mut self, answer: &Answer<'_>, now: Instant) -> bool {
        let wider = self.set_edge(answer);
        let mut news = News::default();
        let forward = answer.una > self.una;
        self.pass(answer.una, now, &mut news);
        self.shuffled |= self.repeated(answer);
        for run in answer.runs {
            self.mark_run(*run, now, &mut news);
        }
        if forward {
            self.repeats = 0;
            let late = self.timeout_stamp.take().zip(answer.echo);
            let wrongly = late.is_some_and(|(sent, echo)| (echo.wrapping_sub(sent) as i32) < 0);
            self.room.answered(wrongly);
            if wrongly {
                self.take_back();
            }
        } else if answer.runs.is_empty() && !answer.loaded && !wider && !self.pieces.is_empty() {
            self.repeats += 1;
        }
        let moved = forward || news.bytes > 0;
        if moved || wider {
            (self.again, self.tailed, self.retry_at) = (0, false, None);
        }
        let took = news.took.filter(|_| !news.filled);
        if let Some(took) = took {
            self.rtt.sample(took, now);
        }
        let gain = Gain { bytes: news.bytes, took, sent: self.newest.map(|n| n.0) };
        self.room.gained(&gain, &self.rtt, now);
        if self.runs_ok {
            self.find_lost(now);
        } else {
            self.find_lost_blindly(forward);
        }
        moved
    }

    /// 对方的窗口。晚到的包里说的不算。返回是不是变宽了。
    fn set_edge(&mut self, answer: &Answer<'_>) -> bool {
        if (answer.at, answer.una) < self.told {
            return false;
        }
        let old = self.edge;
        (self.edge, self.told) = (answer.una + answer.window, (answer.at, answer.una));
        (self.shut, self.widest) = (answer.window == 0, self.widest.max(answer.window));
        self.edge > old
    }

    /// 其实没丢，只是回音来得晚：还没重发的不用重发了。
    fn take_back(&mut self) {
        for piece in self.pieces.iter_mut().filter(|p| p.mark == Mark::Lost) {
            piece.mark = Mark::Flying;
        }
        self.flying += self.lost;
        self.lost = 0;
    }

    /// 对方说有一段收到了两遍：我们重发得太早了。
    fn repeated(&self, answer: &Answer<'_>) -> bool {
        answer.runs.first().is_some_and(|first| {
            first.1 <= self.una
                || answer.runs.get(1).is_some_and(|next| next.0 <= first.0 && first.1 <= next.1)
        })
    }

    /// 这之前的都收到了。
    fn pass(&mut self, una: u64, now: Instant, news: &mut News) {
        while self.pieces.front().is_some_and(|p| p.end() <= una) {
            if let Some(piece) = self.pieces.pop_front() {
                let (mark, size) = (piece.mark, piece.size());
                *self.count(mark) -= size;
                if mark != Mark::Arrived {
                    self.learn(&piece, now, news);
                }
            }
        }
        if let Some(front) = self.pieces.front_mut()
            && front.at < una
        {
            let gone = (una - front.at) as usize;
            front.data.advance(gone.min(front.data.len()));
            front.at = una;
            let mark = front.mark;
            *self.count(mark) -= gone;
            news.bytes += if mark == Mark::Arrived { 0 } else { gone };
        }
        self.una = self.una.max(una);
    }

    fn count(&mut self, mark: Mark) -> &mut usize {
        match mark {
            Mark::Flying => &mut self.flying,
            Mark::Arrived => &mut self.arrived,
            Mark::Lost => &mut self.lost,
        }
    }

    /// 对方单独说收到了的一段。和上次说的一样的部分跳过，不然每次都要从头数一遍。
    fn mark_run(&mut self, run: (u64, u64), now: Instant, news: &mut News) {
        if run.1 <= self.una || run.1 > self.nxt || run.0 >= run.1 {
            return;
        }
        let old = self.last_runs.iter().position(|old| old.0 == run.0 && old.1 <= run.1);
        let from = old.and_then(|i| self.last_runs.get(i)).map_or(run.0, |old| old.1);
        let spot = old.unwrap_or(self.last_runs.len() - 1);
        if let Some(head) = self.last_runs.get_mut(..=spot) {
            head.rotate_right(1);
        }
        self.last_runs[0] = run;
        let start = self.pieces.partition_point(|p| p.end() <= from);
        let (mut flying, mut lost, mut found) = (0, 0, vec![]);
        for piece in self.pieces.range_mut(start..).take_while(|p| p.end() <= run.1) {
            if piece.mark == Mark::Arrived || piece.at < run.0 {
                continue;
            }
            let pile = if piece.mark == Mark::Lost { &mut lost } else { &mut flying };
            *pile += piece.size();
            piece.mark = Mark::Arrived;
            found.push((piece.end(), piece.sent, piece.again, piece.size()));
        }
        self.flying -= flying;
        self.lost -= lost;
        self.arrived += flying + lost;
        for (end, sent, again, size) in found {
            self.note((end, sent, again), size, now, news);
        }
    }

    fn learn(&mut self, piece: &Piece, now: Instant, news: &mut News) {
        self.note((piece.end(), piece.sent, piece.again), piece.size(), now, news);
    }

    /// 一个包送到了：记下它走了多久，是不是比后发的还晚到。
    fn note(
        &mut self,
        (end, sent, again): (u64, Instant, bool),
        size: usize,
        now: Instant,
        news: &mut News,
    ) {
        news.bytes += size;
        let took = now - sent;
        news.filled |= again;
        if again {
            // 比最短的来回还快：到的是先前那一份，不是重发的这份。
            if took < self.rtt.low() {
                return;
            }
        } else {
            news.took = Some(news.took.map_or(took, |t| t.min(took)));
            self.shuffled |= end < self.furthest;
        }
        self.furthest = self.furthest.max(end);
        if self.newest.is_none_or(|(at, to, _)| (sent, end) > (at, to)) {
            self.newest = Some((sent, end, took));
        }
    }

    /// 比它晚发的都到了，它还没到：丢了。路上会乱序的，再多等一点。
    fn find_lost(&mut self, now: Instant) {
        self.shuffle_at = None;
        let Some((newest, end, took)) = self.newest else { return };
        let sure = !self.shuffled && self.arrived >= 3 * self.mss;
        let slack = if sure { Duration::ZERO } else { self.rtt.low() / 4 };
        let (mut wait, mut lost) = (None::<Instant>, (0, 0));
        for piece in &mut self.pieces {
            if !piece.again && piece.sent > newest {
                break; // 后面的更晚
            }
            if piece.mark != Mark::Flying || (piece.sent, piece.end()) >= (newest, end) {
                continue;
            }
            let due = piece.sent + took + slack;
            if due > now {
                wait = Some(wait.map_or(due, |at| at.min(due)));
            } else {
                piece.mark = Mark::Lost;
                lost = (lost.0 + piece.size(), piece.at);
            }
        }
        self.shuffle_at = wait;
        self.lose(lost.0, lost.1);
    }

    /// 对方不会报选择确认：连说三次还在等，就当第一个丢了；补上又停在下一个，接着补。
    fn find_lost_blindly(&mut self, forward: bool) {
        let begins = self.repeats == 3 && self.una >= self.recover;
        if begins {
            self.recover = self.nxt;
        }
        if (begins || forward && self.una < self.recover)
            && let Some(front) = self.pieces.front_mut().filter(|p| p.mark == Mark::Flying)
        {
            front.mark = Mark::Lost;
            let (size, at) = (front.size(), front.at);
            self.lose(size, at);
        }
    }

    fn lose(&mut self, bytes: usize, last: u64) {
        if bytes > 0 {
            self.flying -= bytes;
            self.lost += bytes;
            self.hurry = true;
            self.room.lost(bytes, last, self.nxt, &self.rtt);
        }
    }

    /// 下一个要重发的。
    pub fn resend(&mut self, now: Instant) -> Option<Piece> {
        if self.lost == 0 {
            return None;
        }
        let piece = self.pieces.iter_mut().find(|p| p.mark == Mark::Lost)?;
        let size = piece.size();
        let full = self.flying > 0 && self.flying + size > self.room.size();
        if !self.hurry && (full || self.pace_at.is_some_and(|at| at > now)) {
            return None;
        }
        self.hurry = false;
        (piece.mark, piece.sent, piece.again) = (Mark::Flying, now, true);
        let copy = Piece { data: piece.data.clone(), ..*piece };
        self.lost -= size;
        self.fly(size, now);
        Some(copy)
    }

    fn fly(&mut self, size: usize, now: Instant) {
        self.flying += size;
        self.room.note_used(self.flying);
        self.last_sent = Some(now);
        // 闹钟不准，晚了的可以补上一点。
        let from = self.pace_at.map_or(now, |at| at.max(now - LAG));
        self.pace_at = self.room.pace(size, &self.rtt).map(|took| from + took);
    }

    /// 歇了一阵，路上什么情形不知道了，别一下子全发出去。
    pub fn wake(&mut self, now: Instant) {
        if self.pieces.is_empty()
            && let Some(at) = self.last_sent
            && now > at + self.rtt.lost_after(0)
        {
            self.room.rest(0.5);
            self.last_sent = Some(now);
        }
    }

    /// 从排着队的里面切出一个包。`last` 是说后面没有了，跟着收尾。
    pub fn cut(
        &mut self,
        queue: &mut VecDeque<Bytes>,
        queued: usize,
        mss: usize,
        last: bool,
        now: Instant,
    ) -> Option<Piece> {
        let size = queued.min(mss);
        let window = self.edge.saturating_sub(self.nxt) as usize;
        self.blocked = size > 0 && window < size;
        let size = if self.blocked {
            // 窗口不够一包：路上还有就等等看，没有了才发一小段（RFC 9293 第 3.8.6.2.1 节）。
            let worth = window > 0 && self.pieces.is_empty();
            if !worth || (window as u64) < self.widest / 2 && self.again == 0 {
                return None;
            }
            window
        } else {
            size
        };
        if self.pace_at.is_some_and(|at| at > now) {
            return None;
        }
        if self.lost > 0 || self.flying > 0 && self.flying + size > self.room.size() {
            return None;
        }
        let fin = last && size == queued;
        let piece = Piece::new(self.nxt, gather(queue, size), [false, fin], now);
        Some(self.launch(piece, now))
    }

    /// 我们的开头包。
    pub fn open(&mut self, now: Instant) -> Piece {
        self.launch(Piece::new(0, Bytes::new(), [true, false], now), now)
    }

    /// 对方没收到我们的开头包，再来一遍。
    pub fn open_again(&mut self, now: Instant) -> Piece {
        if let Some(front) = self.pieces.front_mut() {
            (front.sent, front.again) = (now, true);
        }
        Piece::new(0, Bytes::new(), [true, false], now)
    }

    fn launch(&mut self, piece: Piece, now: Instant) -> Piece {
        let copy = Piece { data: piece.data.clone(), ..piece };
        self.nxt = piece.end();
        self.fly(piece.size(), now);
        self.pieces.push_back(piece);
        copy
    }

    /// 发完以后定好闹钟。
    pub fn set_timers(&mut self, now: Instant) {
        if self.pieces.is_empty() && !self.blocked {
            (self.retry_at, self.tail_at, self.shuffle_at) = (None, None, None);
            return;
        }
        let retry = *self.retry_at.get_or_insert_with(|| now + self.rtt.lost_after(self.again));
        let calm =
            self.runs_ok && self.lost == 0 && self.arrived == 0 && !self.tailed && self.again == 0;
        self.tail_at = None;
        if calm && let Some((smooth, sent)) = self.rtt.smooth().zip(self.last_sent) {
            let alone = if self.pieces.len() == 1 { TAIL_ALONE } else { Duration::ZERO };
            let at = sent + (smooth * 2).max(TAIL_LEAST) + alone;
            self.tail_at = Some(at).filter(|at| !self.pieces.is_empty() && *at < retry);
        }
    }

    /// 下一个闹钟。`pending` 是还有没发的。
    pub fn next_timer(&self, pending: bool, now: Instant) -> Option<Instant> {
        let more = self.lost > 0 || pending && !self.blocked && self.flying < self.room.size();
        let pace = self.pace_at.filter(|at| more && *at > now);
        [self.shuffle_at, self.tail_at, self.retry_at, pace].into_iter().flatten().min()
    }

    /// 到点了。返回要不要问一下对方还在不在、窗口开了没有。`stamp` 是现在的毫秒钟。
    pub fn on_time(&mut self, now: Instant, stamp: u32) -> bool {
        if self.shuffle_at.is_some_and(|at| now >= at) {
            self.find_lost(now);
        }
        if self.retry_at.is_some_and(|at| now >= at) {
            self.retry_at = None;
            self.again += 1;
            if self.pieces.is_empty() {
                return true;
            }
            self.room.timed_out(self.nxt, &self.rtt);
            self.timeout_stamp.get_or_insert(stamp);
            self.lose_all();
        } else if self.tail_at.is_some_and(|at| now >= at) {
            (self.tailed, self.retry_at) = (true, None);
            // 最后那个再发一遍。对方报上来，前面丢了哪些就知道了。
            if let Some(last) = self.pieces.iter_mut().rfind(|p| p.mark == Mark::Flying) {
                last.mark = Mark::Lost;
                let size = last.size();
                self.flying -= size;
                self.lost += size;
                self.hurry = true;
            }
        }
        false
    }

    fn lose_all(&mut self) {
        // 说收到了又反悔的：第一个明明报过收到，却一直不往前走。
        if self.pieces.front().is_some_and(|p| p.mark == Mark::Arrived) {
            self.pieces.iter_mut().for_each(|p| p.mark = Mark::Flying);
            self.flying += std::mem::take(&mut self.arrived) + std::mem::take(&mut self.lost);
            self.last_runs = [(0, 0); 4];
        }
        for piece in self.pieces.iter_mut().filter(|p| p.mark == Mark::Flying) {
            piece.mark = Mark::Lost;
        }
        self.lost += self.flying;
        self.flying = 0;
        self.hurry = true;
    }

    /// 断了一阵的路又通了：还没得到确认的马上重发。返回要不要问一下对方。
    pub fn restart(&mut self, now: Instant) -> bool {
        (self.again, self.retry_at) = (0, None);
        self.room.rest(0.0);
        self.last_sent = Some(now);
        self.lose_all();
        self.pieces.is_empty() && self.blocked
    }
}

/// 从队伍前面取这么多。正好在一块里的不抄。
fn gather(queue: &mut VecDeque<Bytes>, size: usize) -> Bytes {
    if let Some(front) = queue.front_mut()
        && front.len() > size
    {
        return front.split_to(size);
    }
    if queue.front().is_some_and(|front| front.len() == size) {
        return queue.pop_front().unwrap_or_default();
    }
    let mut whole = BytesMut::with_capacity(size);
    while whole.len() < size
        && let Some(front) = queue.front_mut()
    {
        let n = front.len().min(size - whole.len());
        whole.extend_from_slice(&front.split_to(n));
        if front.is_empty() {
            queue.pop_front();
        }
    }
    whole.freeze()
}
