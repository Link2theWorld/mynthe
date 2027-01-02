//! 一条 TCP 连接（RFC 9293）。
//!
//! 管：握手、收尾、拒绝，把收发两半和程序那边的队伍接起来，决定这一轮发哪些包。
//! 不管：丢包重发（在 `send`）、排序和窗口（在 `recv`）、等多久算断（在 `patience`）。
//!
//! 一批报文进来先都 `take`，最后 `settle` 一次：一批只回一个确认，只叫醒程序一次。

pub mod recv;
pub mod rtt;
pub mod send;
pub mod window;

use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use tokio::time::Instant;

use crate::stream::{FIRST_QUEUE, StreamState};
use crate::tcp_wire::{
    Head, Options, STAMP_LEN, TCP_ACK, TCP_FIN, TCP_MIN_HDR, TCP_PSH, TCP_RST, TCP_SYN, TcpMeta,
    build_tcp, build_tcp_control,
};
use recv::{Receiver, SHIFT};
use send::{Answer, ONE_TURN, Piece, Sender};

/// 对方没说一个包最多多大时（RFC 9293 第 3.7.1 节）。
const UNTOLD_MSS: u16 = 536;
/// 离谱的包最多隔多久回一个“我在等的是这个”（RFC 5961 第 7 节）。
const ODD_GAP: Duration = Duration::from_millis(100);
/// 比我们在等的早这么多的包，不会是晚到的，是以前的或者乱造的。
const TOO_OLD: u64 = 8 << 20;
/// 替程序最多排多少没发的。
const LAST_QUEUE: usize = 1 << 20;
/// 内存紧时。
const LAST_QUEUE_SPARING: usize = 256 << 10;

/// 连接的四元组（本端视角）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Tuple {
    pub local: SocketAddr,
    pub remote: SocketAddr,
}

/// 这一轮：现在几点、我们的毫秒钟走到哪里、要发的包放哪里。
pub struct Turn<'a> {
    pub now: Instant,
    pub stamp: u32,
    pub mtu: usize,
    pub sparing: bool,
    pub out: &'a mut Vec<BytesMut>,
}

/// 处理完以后，这条连接怎么样了。
pub enum ConnStatus {
    Alive,
    EnterTimeWait { snd_nxt: u32, rcv_nxt: u32, stamp: Option<u32> },
    Closed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Phase {
    Calling,
    Answering,
    Open,
}

pub struct TcpConn {
    pub tuple: Tuple,
    pub state: Arc<Mutex<StreamState>>,
    pub(crate) send: Sender,
    pub(crate) recv: Receiver,
    pub(crate) phase: Phase,
    /// 一个包最多装多少数据。
    mss: usize,
    /// 对方的窗口要放大几倍。
    shift: u8,
    runs_ok: bool,
    /// 双方都带时间戳时，对方最近的一个。
    stamp: Option<u32>,
    /// 我们的收尾在哪里，和是不是我们先收尾的。
    our_fin: Option<u64>,
    closed_first: bool,
    /// 上次收到对方的包、有东西送到、主动问对方，和从什么时候起有东西没得到确认。
    pub(crate) heard_at: Instant,
    pub(crate) moved_at: Instant,
    pub(crate) asked_at: Instant,
    pub(crate) waiting_since: Option<Instant>,
    /// 程序已经不要这条连接了。
    pub(crate) left_at: Option<Instant>,
    odd_at: Option<Instant>,
    pub(crate) ask: bool,
    /// 一轮没发完，和还有没切的。
    more: bool,
    pending: bool,
    /// 断了：什么原因，要不要告诉对方。
    over: Option<(io::ErrorKind, bool)>,
    pub timer_epoch: u64,
    pub next_timer: Option<Instant>,
}

impl TcpConn {
    /// 主动去连。
    pub fn call(
        tuple: Tuple,
        first: u32,
        state: Arc<Mutex<StreamState>>,
        turn: &mut Turn<'_>,
    ) -> Self {
        let mut conn = Self::new(tuple, first, state, Phase::Calling, turn);
        conn.stamp = Some(0);
        let piece = conn.send.open(turn.now);
        conn.write(&piece, turn);
        conn
    }

    /// 答应一个来连的。
    pub fn answer(
        tuple: Tuple,
        first: u32,
        meta: &TcpMeta,
        state: Arc<Mutex<StreamState>>,
        turn: &mut Turn<'_>,
    ) -> Self {
        let mut conn = Self::new(tuple, first, state, Phase::Answering, turn);
        conn.stamp = Some(0);
        conn.meet(meta, turn);
        let piece = conn.send.open(turn.now);
        conn.write(&piece, turn);
        conn.recv.told();
        conn
    }

    fn new(
        tuple: Tuple,
        first: u32,
        state: Arc<Mutex<StreamState>>,
        phase: Phase,
        turn: &Turn<'_>,
    ) -> Self {
        let now = turn.now;
        Self {
            tuple,
            state,
            send: Sender::new(first, usize::from(UNTOLD_MSS), now),
            recv: Receiver::new(turn.sparing),
            phase,
            mss: usize::from(UNTOLD_MSS),
            shift: 0,
            runs_ok: false,
            stamp: None,
            our_fin: None,
            closed_first: false,
            heard_at: now,
            moved_at: now,
            asked_at: now,
            waiting_since: None,
            left_at: None,
            odd_at: None,
            ask: false,
            more: false,
            pending: false,
            over: None,
            timer_epoch: 0,
            next_timer: None,
        }
    }

    fn largest(&self, mtu: usize) -> u16 {
        let ip = if self.tuple.remote.is_ipv4() { 20 } else { 40 };
        u16::try_from(mtu.saturating_sub(ip + TCP_MIN_HDR)).unwrap_or(u16::MAX)
    }

    /// 看对方的开头包：它会什么，一个包最多收多大。
    fn meet(&mut self, meta: &TcpMeta, turn: &Turn<'_>) {
        let said = meta.options;
        self.stamp = self.stamp.and(said.stamps).map(|(theirs, _)| theirs);
        self.runs_ok = said.sack_permitted;
        self.shift = said.win_scale.unwrap_or(0);
        let most = said.mss.filter(|mss| *mss >= 64).unwrap_or(UNTOLD_MSS);
        let most = usize::from(most.min(self.largest(turn.mtu)));
        self.mss = most - if self.stamp.is_some() { STAMP_LEN } else { 0 };
        self.recv.start(meta.seq, if said.win_scale.is_some() { SHIFT } else { 0 });
        self.send.meet(self.runs_ok, self.mss, turn.now);
    }

    /// 收下一个报文。先不回，等这一批都收完。
    pub fn take(&mut self, meta: &TcpMeta, data: Bytes, turn: &mut Turn<'_>) {
        if self.over.is_some() {
            return;
        }
        if self.phase == Phase::Calling {
            return self.answered(meta, turn);
        }
        let Some(at) = self.recv.place(meta.seq) else { return };
        let (end, pure) = (at + u64::from(meta.span()), meta.span() == 0);
        if meta.has(TCP_SYN) {
            if self.phase == Phase::Answering && at == 0 {
                // 它没收到我们的答应，又来问了。
                let piece = self.send.open_again(turn.now);
                self.write(&piece, turn);
            } else {
                self.object(turn.now);
            }
            return;
        }
        if at > self.recv.edge() || at + TOO_OLD < self.recv.nxt {
            if !meta.has(TCP_RST) {
                self.object(turn.now);
            }
            return;
        }
        if meta.has(TCP_RST) {
            if at == self.recv.nxt {
                self.end(io::ErrorKind::ConnectionReset, false);
            } else if at > self.recv.nxt {
                self.object(turn.now);
            }
            return;
        }
        // 时间戳比见过的还早：是很久以前的包（RFC 7323 第 5 节）。
        let stamp = self.stamp.zip(meta.options.stamps);
        if stamp.is_some_and(|(last, (new, _))| (new.wrapping_sub(last) as i32) < 0) {
            if !pure {
                self.object(turn.now);
            }
            return;
        }
        let (true, Some(una)) = (meta.has(TCP_ACK), self.send.place(meta.ack)) else { return };
        if una > self.send.nxt || self.phase == Phase::Answering && una == 0 {
            self.object(turn.now);
            return;
        }
        self.heard_at = turn.now;
        self.phase = Phase::Open;
        if at <= self.recv.nxt
            && let Some((_, (new, _))) = stamp
        {
            self.stamp = Some(new);
        }
        self.confirm(meta, at, una, turn.now);
        if pure {
            // 位置往回退一个：对方在问我们还在不在。
            self.recv.urgent |= at + 1 == self.recv.nxt;
        } else if self.left_at.is_some() && end > self.recv.nxt && meta.payload_len > 0 {
            self.end(io::ErrorKind::ConnectionReset, true);
        } else {
            self.recv.take(at, data, meta.has(TCP_FIN));
        }
    }

    fn confirm(&mut self, meta: &TcpMeta, at: u64, una: u64, now: Instant) {
        let mut runs = [(0, 0); 4];
        let mut count = 0;
        if self.runs_ok {
            for (slot, (from, to)) in runs.iter_mut().zip(meta.options.sack()) {
                if let (Some(from), Some(to)) = (self.send.place(*from), self.send.place(*to)) {
                    *slot = (from, to);
                    count += 1;
                }
            }
        }
        let answer = Answer {
            at,
            una,
            runs: runs.get(..count).unwrap_or_default(),
            window: u64::from(meta.window) << self.shift,
            loaded: meta.span() > 0,
            echo: self.stamp.and(meta.options.stamps).map(|(_, echo)| echo),
        };
        if self.send.answer(&answer, now) {
            self.moved_at = now;
        }
    }

    /// 我们去连，对方回话了。
    fn answered(&mut self, meta: &TcpMeta, turn: &mut Turn<'_>) {
        let ours = self.send.place(meta.ack) == Some(1);
        if meta.has(TCP_ACK) && !ours {
            // 它说的是以前的另一条连接，叫它清掉。
            if !meta.has(TCP_RST) {
                let Tuple { local, remote } = self.tuple;
                turn.out.extend(build_tcp_control(local, remote, meta.ack, None, TCP_RST, 0, None));
            }
            return;
        }
        if meta.has(TCP_RST) && ours {
            self.end(io::ErrorKind::ConnectionRefused, false);
        }
        if !meta.has(TCP_SYN) || !ours || meta.has(TCP_RST) {
            return;
        }
        self.meet(meta, turn);
        self.phase = Phase::Open;
        (self.heard_at, self.moved_at) = (turn.now, turn.now);
        // 开头包里的窗口没有放大。
        let echo = self.stamp.and(meta.options.stamps).map(|(_, echo)| echo);
        let window = u64::from(meta.window);
        let first = Answer { at: 0, una: 1, runs: &[], window, loaded: false, echo };
        self.send.answer(&first, turn.now);
    }

    /// 离谱的包：不理它说的，只告诉对方我们在等的是哪里（RFC 5961）。
    fn object(&mut self, now: Instant) {
        if self.odd_at.is_none_or(|at| now >= at + ODD_GAP) {
            self.odd_at = Some(now);
            self.recv.urgent = true;
        }
    }

    fn end(&mut self, kind: io::ErrorKind, tell: bool) {
        let kind = match kind {
            io::ErrorKind::ConnectionReset if self.phase != Phase::Open => {
                io::ErrorKind::ConnectionRefused
            }
            kind => kind,
        };
        self.over.get_or_insert((kind, tell));
    }

    pub fn force_close(&mut self, kind: io::ErrorKind) {
        StreamState::lock(&self.state).fail(kind);
    }

    /// 到点了。
    pub fn on_time(&mut self, turn: &Turn<'_>) {
        if turn.now >= self.dead_at() {
            self.end(io::ErrorKind::TimedOut, self.phase == Phase::Open);
            return;
        }
        self.ask |= self.send.on_time(turn.now, turn.stamp);
        if self.ask_at().is_some_and(|at| turn.now >= at) {
            self.ask = true;
        }
    }

    /// 一批都收完了，或者程序有动静，或者到点了：该交的交，该发的发。
    pub fn settle(&mut self, turn: &mut Turn<'_>) -> ConnStatus {
        let before = turn.out.len();
        self.more = false;
        if self.over.is_none() {
            while turn.out.len() < before + ONE_TURN
                && let Some(piece) = self.send.resend(turn.now)
            {
                self.write(&piece, turn);
            }
            for piece in self.trade(turn) {
                self.write(&piece, turn);
            }
            self.more = turn.out.len() >= before + ONE_TURN;
        }
        if let Some((kind, tell)) = self.over {
            return self.leave(kind, tell, turn);
        }
        if self.phase == Phase::Open {
            self.speak(turn.out.len() > before, turn);
        }
        self.send.set_timers(turn.now);
        self.note_waiting(turn.now);
        let ours = self.our_fin.is_some_and(|at| self.send.una > at);
        if !(ours && self.recv.ended) {
            return ConnStatus::Alive;
        }
        StreamState::lock(&self.state).wake_all();
        if !self.closed_first {
            return ConnStatus::Closed;
        }
        ConnStatus::EnterTimeWait {
            snd_nxt: self.send.seq(self.send.nxt),
            rcv_nxt: self.recv.seq(self.recv.nxt),
            stamp: self.stamp,
        }
    }

    /// 和程序那边交接：到了的给它，它写的切成包。
    fn trade(&mut self, turn: &Turn<'_>) -> Vec<Piece> {
        let state = Arc::clone(&self.state);
        let mut s = StreamState::lock(&state);
        s.queued = false;
        if s.dropped && self.left_at.is_none() {
            self.left_at = Some(turn.now);
            if self.phase != Phase::Open || s.had_unread_rx || !self.recv.ready.is_empty() {
                self.end(io::ErrorKind::ConnectionReset, self.phase != Phase::Calling);
                return vec![];
            }
        }
        if self.phase != Phase::Open {
            return vec![];
        }
        if !s.connected {
            s.connected = true;
            s.connect_waker.take().inspect(|w| w.wake_by_ref());
        }
        for data in self.recv.ready.drain(..) {
            s.rx_bytes += data.len();
            s.rx.push_back(data);
        }
        let fresh_end = self.recv.ended && !s.rx_eof;
        s.rx_eof |= self.recv.ended;
        if s.rx_bytes > 0 || fresh_end {
            s.read_waker.take().inspect(|w| w.wake_by_ref());
        }
        let low = self.send.rtt.low();
        self.recv.urgent |= self.recv.open(s.rx_bytes, s.rx_taken, low, self.mss, turn.now);
        s.rx_wake_at = self.recv.tell_when(s.rx_taken);
        let pieces = self.load(&mut s, turn);
        let last = if turn.sparing { LAST_QUEUE_SPARING } else { LAST_QUEUE };
        s.tx_limit = (self.send.room.size() / 2).clamp(FIRST_QUEUE, last);
        if !pieces.is_empty() && s.tx_bytes <= s.tx_limit / 2 {
            s.write_waker.take().inspect(|w| w.wake_by_ref());
        }
        s.shrink_queues_if_empty();
        pieces
    }

    fn load(&mut self, s: &mut StreamState, turn: &Turn<'_>) -> Vec<Piece> {
        let mut pieces = Vec::new();
        self.send.wake(turn.now);
        let last = s.tx_shutdown || s.dropped;
        while self.our_fin.is_none() && (s.tx_bytes > 0 || last) && pieces.len() < ONE_TURN {
            let queued = s.tx_bytes;
            let Some(piece) = self.send.cut(&mut s.tx, queued, self.mss, last, turn.now) else {
                break;
            };
            s.tx_bytes -= piece.data.len();
            if piece.fin {
                (self.our_fin, s.fin_queued) = (Some(piece.end() - 1), true);
                self.closed_first = !self.recv.ended;
            }
            pieces.push(piece);
        }
        self.pending = s.tx_bytes > 0;
        pieces
    }

    /// 该回确认的回确认。发了数据的已经顺便说了，除非有洞要报。
    fn speak(&mut self, loaded: bool, turn: &mut Turn<'_>) {
        let owes = self.recv.owes(self.mss, turn.now);
        if owes && (!loaded || self.recv.is_ahead()) || self.ask && !loaded {
            // 问对方的时候，位置往回退一个，它一定会回。
            let at = if self.ask { self.send.una.saturating_sub(1) } else { self.send.nxt };
            let runs = if self.runs_ok { self.recv.sack() } else { vec![] };
            let options = self.stamped(turn).sack(&runs);
            self.put(self.send.seq(at), 0, &options, &[], turn);
            self.recv.told();
        } else if loaded {
            self.recv.told();
        }
        if self.ask {
            (self.ask, self.asked_at) = (false, turn.now);
        }
    }

    fn stamped(&self, turn: &Turn<'_>) -> Options {
        Options::default().stamps(self.stamp.map(|theirs| (turn.stamp, theirs)))
    }

    fn write(&mut self, piece: &Piece, turn: &mut Turn<'_>) {
        let seq = self.send.seq(piece.at);
        if piece.syn {
            let calling = self.phase == Phase::Calling;
            let shift = (calling || self.recv.shift > 0).then_some(SHIFT);
            let options = Options::opening(self.largest(turn.mtu), shift, calling || self.runs_ok)
                .stamps(self.stamp.map(|theirs| (turn.stamp, theirs)));
            return self.put(seq, TCP_SYN, &options, &[], turn);
        }
        let flags = if piece.fin { TCP_FIN | TCP_PSH } else { TCP_PSH };
        let options = self.stamped(turn);
        self.put(seq, flags, &options, &piece.data, turn);
    }

    fn put(&mut self, seq: u32, flags: u8, options: &Options, data: &[u8], turn: &mut Turn<'_>) {
        let window = if flags & TCP_SYN != 0 { u16::MAX } else { self.recv.window() };
        let ack = (self.phase != Phase::Calling).then(|| self.recv.seq(self.recv.nxt));
        let head = Head { from: self.tuple.local, to: self.tuple.remote, seq, ack, flags, window };
        turn.out.extend(build_tcp(&head, options, data));
    }

    /// 断了，告诉程序，要的话也告诉对方。
    fn leave(&mut self, kind: io::ErrorKind, tell: bool, turn: &mut Turn<'_>) -> ConnStatus {
        if tell {
            self.put(self.send.seq(self.send.nxt), TCP_RST, &Options::default(), &[], turn);
        }
        let mut s = StreamState::lock(&self.state);
        for data in self.recv.ready.drain(..) {
            s.rx_bytes += data.len();
            s.rx.push_back(data);
        }
        if s.rx_eof && s.fin_queued {
            s.wake_all();
        } else {
            s.fail(kind);
        }
        ConnStatus::Closed
    }

    pub fn compute_next_timer(&self, now: Instant) -> Option<Instant> {
        if self.more {
            return Some(now);
        }
        [
            Some(self.dead_at()),
            self.ask_at(),
            self.send.next_timer(self.pending, now),
            self.recv.due,
        ]
        .into_iter()
        .flatten()
        .min()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn idle_connection_memory_under_2kib() {
        let size = size_of::<TcpConn>() + size_of::<StreamState>() + 2 * size_of::<Tuple>();
        println!("一条空闲连接 {size} 字节");
        assert!(size <= 2048, "一条空闲连接 {size} 字节");
    }
}
