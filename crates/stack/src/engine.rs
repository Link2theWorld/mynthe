//! 纯同步的网络栈核心引擎：四元组 O(1) 分发、单最小堆定时、挂起 SYN、轻量 TIME-WAIT。
//!
//! 管：收到 IP 报文后的协议路由、TCP 建连/接管/清理、UDP/ICMP 分发和全部定时器调度。
//! 不管：异步收发循环（在 `driver`）、一条 TCP 连接怎么收发（在 `tcp`）。

use std::cmp::Reverse;
use std::collections::hash_map::RandomState;
use std::collections::{BinaryHeap, HashMap};
use std::hash::{BuildHasher, Hasher};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use tokio::sync::mpsc;
use tokio::time::Instant;

use crate::packet::{
    IpHead, PROTO_ICMPV4, PROTO_ICMPV6, PROTO_TCP, PROTO_UDP, ParsedIp, build_ip_packet,
    is_unicast, parse_ip, parse_udp,
};
use crate::reassemble::Reassembler;
use crate::stream::{ConnId, StreamState};
use crate::tcp::{ConnStatus, TcpConn, Tuple, Turn};
use crate::tcp_wire::{
    TCP_ACK, TCP_FIN, TCP_RST, TCP_SYN, TcpMeta, build_rst_for, build_tcp_control, parse_tcp,
};
use crate::udp::{EPHEMERAL_SPAN, EPHEMERAL_START, UdpShared};
use crate::{Arrival, Knock, Shape, StackInner, ping};

/// 没人理的 SYN 最多留 30 秒。
const PENDING_SYN_TTL: Duration = Duration::from_secs(30);
/// 收尾以后这个四元组还占着多久，免得晚到的包跑进新连接。
const TIME_WAIT_TTL: Duration = Duration::from_secs(10);
/// `Arrivals` 通道容量；满时拒绝新 SYN、丢弃多余 UDP，绝不阻塞事件循环。
const ARRIVALS_CAP: usize = 1024;
/// 每批收发的最大报文数。
pub const BATCH_LIMIT: usize = 64;

/// 发往后台引擎的控制命令。
pub enum Command {
    Connect { conn_id: ConnId, to: SocketAddr, state: Arc<Mutex<StreamState>> },
    AcceptSyn { syn_id: u64, conn_id: ConnId, state: Arc<Mutex<StreamState>> },
    RejectSyn(u64),
    Hurry(Box<dyn Fn(IpAddr) -> bool + Send>),
}

struct PendingSyn {
    id: u64,
    meta: TcpMeta,
    expires_at: Instant,
}

struct TimeWaitEntry {
    snd_nxt: u32,
    rcv_nxt: u32,
    stamp: Option<u32>,
    expires_at: Instant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum TimerKind {
    Tcp { id: ConnId, epoch: u64 },
    PendingSyn(u64),
    TimeWait(u64),
    Reassemble,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct TimerItem {
    at: Instant,
    kind: TimerKind,
}

pub struct Engine {
    shape: Shape,
    mtu: usize,
    start: Instant,
    /// 我们的毫秒钟从几开始，和每条连接的头一个序号怎么挑。
    stamp: u32,
    secret: RandomState,
    next_syn_id: u64,
    next_tw_id: u64,
    tcp_port_cursor: u16,

    conns: HashMap<ConnId, TcpConn>,
    /// 这一批报文到了哪些连接。
    touched: Vec<ConnId>,
    by_tuple: HashMap<Tuple, ConnId>,
    pending_syns: HashMap<Tuple, PendingSyn>,
    syn_by_id: HashMap<u64, Tuple>,
    time_waits: HashMap<Tuple, TimeWaitEntry>,
    tw_by_id: HashMap<u64, Tuple>,
    reassembler: Reassembler,
    timers: BinaryHeap<Reverse<TimerItem>>,
    reassemble_timer: Option<Instant>,

    pub udp: Arc<UdpShared>,
    arrivals_tx: Option<mpsc::Sender<Arrival>>,
    knock_owner: Weak<StackInner>,
    pub tx_buf: Vec<BytesMut>,
}

impl Engine {
    pub fn new(
        shape: Shape,
        udp: Arc<UdpShared>,
        arrivals_tx: mpsc::Sender<Arrival>,
        knock_owner: Weak<StackInner>,
        now: Instant,
    ) -> Self {
        let mtu = usize::from(shape.mtu.max(1280));
        Self {
            shape,
            mtu,
            start: now,
            stamp: random_seed() as u32,
            secret: RandomState::new(),
            next_syn_id: 1,
            next_tw_id: 1,
            // 每次都从头数的话，重启以后会撞上对方手里还没清掉的老连接。
            tcp_port_cursor: random_seed() as u16,
            conns: HashMap::new(),
            touched: Vec::new(),
            by_tuple: HashMap::new(),
            pending_syns: HashMap::new(),
            syn_by_id: HashMap::new(),
            time_waits: HashMap::new(),
            tw_by_id: HashMap::new(),
            reassembler: Reassembler::default(),
            timers: BinaryHeap::new(),
            reassemble_timer: None,
            udp,
            arrivals_tx: Some(arrivals_tx),
            knock_owner,
            tx_buf: Vec::with_capacity(BATCH_LIMIT),
        }
    }

    fn millis(&self, now: Instant) -> u32 {
        let passed = now.saturating_duration_since(self.start).as_millis() as u32;
        self.stamp.wrapping_add(passed)
    }

    /// 一条连接的头一个序号（RFC 6528）：别人猜不到，同样的四元组又总在往前走。
    fn first_seq(&self, tuple: Tuple, now: Instant) -> u32 {
        let passed = now.saturating_duration_since(self.start).as_micros() / 4;
        (self.secret.hash_one(tuple) as u32).wrapping_add(passed as u32)
    }

    /// 收下一批报文，收完一起回。
    pub fn on_batch(&mut self, batch: Vec<BytesMut>, now: Instant) {
        batch.into_iter().for_each(|packet| self.on_ip_packet(packet, now));
        for id in std::mem::take(&mut self.touched) {
            self.wake_conn(id, now);
        }
    }

    fn on_ip_packet(&mut self, mut pkt: BytesMut, now: Instant) {
        let Some(parsed) = parse_ip(&pkt) else { return };
        let (head, owned_pkt) = match parsed {
            ParsedIp::Complete(head) => {
                pkt.truncate(head.total_len);
                (head, pkt)
            }
            ParsedIp::Fragment(frag) => {
                let Some(slice) = pkt.get(frag.header_len..frag.total_len) else { return };
                let assembled = self.reassembler.insert(frag, slice, now);
                self.schedule_reassembly_timer();
                let Some(payload) = assembled else { return };
                let (src, dst, proto, hops) = (frag.src, frag.dst, frag.proto, frag.hops);
                let Some(rebuilt) = build_ip_packet(src, dst, proto, &payload) else { return };
                let (total_len, header_len) = (rebuilt.len(), rebuilt.len() - payload.len());
                let head = IpHead { src, dst, proto, hops, header_len, total_len };
                (head, rebuilt)
            }
        };
        if !is_unicast(head.src) || !is_unicast(head.dst) {
            return;
        }
        match head.proto {
            PROTO_TCP => self.on_tcp_packet(head, owned_pkt, now),
            PROTO_UDP => self.on_udp_packet(head, &owned_pkt),
            PROTO_ICMPV4 | PROTO_ICMPV6 => self.on_icmp_packet(head, &owned_pkt),
            _ => {}
        }
    }

    fn on_icmp_packet(&mut self, head: IpHead, pkt: &[u8]) {
        let Some(body) = pkt.get(head.header_len..head.total_len) else { return };
        // ping 得再多，也给新来的连接留一半位子。
        if let Some(ping) = ping::take(&self.udp, &head, body, &self.knock_owner)
            && self.shape.accept
            && let Some(tx) = self.arrivals_tx.as_ref().filter(|t| t.capacity() > ARRIVALS_CAP / 2)
        {
            let _ = tx.try_send(Arrival::Ping(ping));
        }
    }

    fn on_udp_packet(&mut self, head: IpHead, pkt: &[u8]) {
        let Some(body) = pkt.get(head.header_len..head.total_len) else { return };
        let Some((src_port, dst_port, payload)) = parse_udp(head.src, head.dst, body) else {
            return;
        };
        let from = SocketAddr::new(head.src, src_port);
        let to = SocketAddr::new(head.dst, dst_port);
        let data = Bytes::copy_from_slice(payload);
        if self.udp.deliver(to, from, data.clone()) {
            return;
        }
        if self.shape.accept
            && let Some(tx) = &self.arrivals_tx
        {
            let _ = tx.try_send(Arrival::Udp { from, to, data });
        }
    }

    fn on_tcp_packet(&mut self, head: IpHead, pkt: BytesMut, now: Instant) {
        let Some(seg) = pkt.get(head.header_len..head.total_len) else { return };
        let Some(meta) = parse_tcp(head.src, head.dst, seg) else { return };
        let tuple = Tuple {
            local: SocketAddr::new(head.dst, meta.dst_port),
            remote: SocketAddr::new(head.src, meta.src_port),
        };
        if let Some(&id) = self.by_tuple.get(&tuple) {
            let data = payload(pkt, head.header_len + meta.header_len, meta.payload_len);
            self.with_conn(id, now, |conn, turn| conn.take(&meta, data, turn));
            if self.touched.last() != Some(&id) {
                self.touched.push(id);
            }
            return;
        }
        let pure_syn = meta.has(TCP_SYN) && !meta.has(TCP_ACK | TCP_RST | TCP_FIN);
        if self.handle_time_wait(tuple, &meta, pure_syn, now)
            || self.handle_existing_pending_syn(tuple, &meta, pure_syn)
        {
            return;
        }
        if pure_syn && self.shape.accept {
            self.queue_pending_syn(tuple, meta, now);
            return;
        }
        if let Some(rst) = build_rst_for(head.src, head.dst, &meta) {
            self.tx_buf.push(rst);
        }
    }

    fn handle_time_wait(
        &mut self,
        tuple: Tuple,
        meta: &TcpMeta,
        pure_syn: bool,
        now: Instant,
    ) -> bool {
        let Some(tw) = self.time_waits.get(&tuple) else { return false };
        // 真是新来的，序号或者时间戳要比以前的新（RFC 9293 第 3.6.1 节），不然是晚到的。
        let newer = (meta.seq.wrapping_sub(tw.rcv_nxt) as i32) > 0
            || tw
                .stamp
                .zip(meta.options.stamps)
                .is_some_and(|(old, (new, _))| (new.wrapping_sub(old) as i32) > 0);
        if pure_syn && self.shape.accept && newer {
            self.time_waits.remove(&tuple);
            return false;
        }
        // 纯确认不回：两边都在等的话，会互相回个没完。
        if meta.span() > 0 && !meta.has(TCP_RST) {
            let ts = tw.stamp.map(|theirs| (self.millis(now), theirs));
            if let Some(ack) =
                build_tcp_control(tuple.local, tuple.remote, tw.snd_nxt, Some(tw.rcv_nxt), 0, 0, ts)
            {
                self.tx_buf.push(ack);
            }
        }
        true
    }

    fn handle_existing_pending_syn(
        &mut self,
        tuple: Tuple,
        meta: &TcpMeta,
        pure_syn: bool,
    ) -> bool {
        if !self.pending_syns.contains_key(&tuple) {
            return false;
        }
        if pure_syn {
            if let Some(p) = self.pending_syns.get_mut(&tuple) {
                p.meta = *meta;
            }
        } else if meta.flags & TCP_RST != 0
            && let Some(p) = self.pending_syns.remove(&tuple)
        {
            self.syn_by_id.remove(&p.id);
        }
        true
    }

    fn queue_pending_syn(&mut self, tuple: Tuple, meta: TcpMeta, now: Instant) {
        let full = self.conns.len() + self.pending_syns.len() >= self.shape.connections;
        let Some(tx) = (!full).then_some(self.arrivals_tx.as_ref()).flatten() else {
            if let Some(rst) = build_rst_for(tuple.remote.ip(), tuple.local.ip(), &meta) {
                self.tx_buf.push(rst);
            }
            return;
        };
        let syn_id = self.next_syn_id;
        self.next_syn_id = self.next_syn_id.wrapping_add(1);
        let knock = Knock::new(tuple.remote, tuple.local, syn_id, self.knock_owner.clone());
        if tx.try_send(Arrival::Tcp(knock)).is_err() {
            if let Some(rst) = build_rst_for(tuple.remote.ip(), tuple.local.ip(), &meta) {
                self.tx_buf.push(rst);
            }
            return;
        }
        let expires_at = now + PENDING_SYN_TTL;
        self.pending_syns.insert(tuple, PendingSyn { id: syn_id, meta, expires_at });
        self.syn_by_id.insert(syn_id, tuple);
        self.timers
            .push(Reverse(TimerItem { at: expires_at, kind: TimerKind::PendingSyn(syn_id) }));
    }

    pub fn handle_command(&mut self, cmd: Command, now: Instant) {
        match cmd {
            Command::Connect { conn_id, to, state } => self.cmd_connect(conn_id, to, state, now),
            Command::AcceptSyn { syn_id, conn_id, state } => {
                self.cmd_accept(syn_id, conn_id, state, now)
            }
            Command::RejectSyn(syn_id) => self.cmd_reject(syn_id),
            Command::Hurry(whose) => self.hurry(whose, now),
        }
    }

    fn hurry(&mut self, whose: impl Fn(IpAddr) -> bool, now: Instant) {
        let theirs = self.conns.iter_mut().filter(|(_, conn)| whose(conn.tuple.remote.ip()));
        let ids: Vec<_> = theirs
            .map(|(id, conn)| {
                conn.hurry(now);
                *id
            })
            .collect();
        ids.into_iter().for_each(|id| self.wake_conn(id, now));
    }

    fn cmd_connect(
        &mut self,
        id: ConnId,
        to: SocketAddr,
        state: Arc<Mutex<StreamState>>,
        now: Instant,
    ) {
        if to.port() == 0 || !is_unicast(to.ip()) {
            StreamState::lock(&state).fail(io::ErrorKind::InvalidInput);
            return;
        }
        if self.conns.len() + self.pending_syns.len() >= self.shape.connections {
            StreamState::lock(&state).fail(io::ErrorKind::ConnectionRefused);
            return;
        }
        let Some(local_ip) = self.udp.own_ip(to.is_ipv6()) else {
            StreamState::lock(&state).fail(io::ErrorKind::AddrNotAvailable);
            return;
        };
        let Some(tuple) = self.alloc_tcp_tuple(local_ip, to) else {
            StreamState::lock(&state).fail(io::ErrorKind::AddrInUse);
            return;
        };
        let first = self.first_seq(tuple, now);
        let conn = TcpConn::call(tuple, first, state, &mut self.turn(now));
        self.adopt(id, conn, now);
    }

    fn turn(&mut self, now: Instant) -> Turn<'_> {
        let (stamp, mtu, sparing) = (self.millis(now), self.mtu, self.shape.sparing);
        Turn { now, stamp, mtu, sparing, out: &mut self.tx_buf }
    }

    fn adopt(&mut self, id: ConnId, conn: TcpConn, now: Instant) {
        self.by_tuple.insert(conn.tuple, id);
        self.conns.insert(id, conn);
        self.wake_conn(id, now);
    }

    fn cmd_accept(
        &mut self,
        syn_id: u64,
        conn_id: ConnId,
        state: Arc<Mutex<StreamState>>,
        now: Instant,
    ) {
        let Some(tuple) = self.syn_by_id.remove(&syn_id) else {
            StreamState::lock(&state).fail(io::ErrorKind::ConnectionAborted);
            return;
        };
        let Some(pending) = self.pending_syns.remove(&tuple) else {
            StreamState::lock(&state).fail(io::ErrorKind::ConnectionAborted);
            return;
        };
        let first = self.first_seq(tuple, now);
        let conn = TcpConn::answer(tuple, first, &pending.meta, state, &mut self.turn(now));
        self.adopt(conn_id, conn, now);
    }

    fn cmd_reject(&mut self, syn_id: u64) {
        let Some(tuple) = self.syn_by_id.remove(&syn_id) else { return };
        let Some(pending) = self.pending_syns.remove(&tuple) else { return };
        if let Some(rst) = build_rst_for(tuple.remote.ip(), tuple.local.ip(), &pending.meta) {
            self.tx_buf.push(rst);
        }
    }

    fn alloc_tcp_tuple(&mut self, local_ip: IpAddr, remote: SocketAddr) -> Option<Tuple> {
        for _ in 0..EPHEMERAL_SPAN {
            let port = EPHEMERAL_START + (self.tcp_port_cursor % EPHEMERAL_SPAN);
            self.tcp_port_cursor = self.tcp_port_cursor.wrapping_add(1);
            let tuple = Tuple { local: SocketAddr::new(local_ip, port), remote };
            if !self.by_tuple.contains_key(&tuple) && !self.time_waits.contains_key(&tuple) {
                return Some(tuple);
            }
        }
        None
    }

    /// 这条连接有动静：该交的交，该发的发。
    pub fn wake_conn(&mut self, id: ConnId, now: Instant) {
        if let Some((tuple, status)) =
            self.with_conn(id, now, |conn, turn| (conn.tuple, conn.settle(turn)))
        {
            self.apply_status(id, tuple, status, now);
        }
    }

    fn with_conn<T>(
        &mut self,
        id: ConnId,
        now: Instant,
        act: impl FnOnce(&mut TcpConn, &mut Turn<'_>) -> T,
    ) -> Option<T> {
        let (stamp, mtu, sparing) = (self.millis(now), self.mtu, self.shape.sparing);
        let conn = self.conns.get_mut(&id)?;
        Some(act(conn, &mut Turn { now, stamp, mtu, sparing, out: &mut self.tx_buf }))
    }

    fn apply_status(&mut self, id: ConnId, tuple: Tuple, status: ConnStatus, now: Instant) {
        match status {
            ConnStatus::Alive => self.schedule_conn_timer(id, now),
            ConnStatus::EnterTimeWait { snd_nxt, rcv_nxt, stamp } => {
                self.conns.remove(&id);
                self.by_tuple.remove(&tuple);
                let expires_at = now + TIME_WAIT_TTL;
                let tw_id = self.next_tw_id;
                self.next_tw_id = self.next_tw_id.wrapping_add(1);
                self.time_waits
                    .insert(tuple, TimeWaitEntry { snd_nxt, rcv_nxt, stamp, expires_at });
                self.tw_by_id.insert(tw_id, tuple);
                self.timers
                    .push(Reverse(TimerItem { at: expires_at, kind: TimerKind::TimeWait(tw_id) }));
            }
            ConnStatus::Closed => {
                self.conns.remove(&id);
                self.by_tuple.remove(&tuple);
            }
        }
    }

    /// 已经定好的闹钟不比要的晚就不动：到点看一眼没事，再定下一个。
    fn schedule_conn_timer(&mut self, id: ConnId, now: Instant) {
        let Some(conn) = self.conns.get_mut(&id) else { return };
        let Some(at) = conn.compute_next_timer(now) else { return };
        if conn.next_timer.is_some_and(|old| old <= at) {
            return;
        }
        conn.next_timer = Some(at);
        conn.timer_epoch = conn.timer_epoch.wrapping_add(1);
        let kind = TimerKind::Tcp { id, epoch: conn.timer_epoch };
        self.timers.push(Reverse(TimerItem { at, kind }));
    }

    fn schedule_reassembly_timer(&mut self) {
        let next = self.reassembler.next_expiry();
        if next != self.reassemble_timer {
            self.reassemble_timer = next;
            if let Some(at) = next {
                self.timers.push(Reverse(TimerItem { at, kind: TimerKind::Reassemble }));
            }
        }
    }

    pub fn next_deadline(&mut self) -> Option<Instant> {
        while let Some(&Reverse(item)) = self.timers.peek() {
            if self.is_timer_live(item) {
                return Some(item.at);
            }
            self.timers.pop();
        }
        None
    }

    fn is_timer_live(&self, item: TimerItem) -> bool {
        match item.kind {
            TimerKind::Tcp { id, epoch } => {
                self.conns.get(&id).is_some_and(|c| c.timer_epoch == epoch)
            }
            TimerKind::PendingSyn(id) => self.syn_by_id.contains_key(&id),
            TimerKind::TimeWait(id) => self.tw_by_id.contains_key(&id),
            TimerKind::Reassemble => self.reassemble_timer == Some(item.at),
        }
    }

    pub fn fire_timers(&mut self, now: Instant) {
        // 先一次取出本轮到点的条目再执行，避免执行中新推入的立即可执行条目把循环卡死。
        let mut due = Vec::new();
        while let Some(&Reverse(item)) = self.timers.peek() {
            if item.at > now {
                break;
            }
            self.timers.pop();
            if self.is_timer_live(item) {
                due.push(item);
            }
        }
        for item in due {
            if !self.is_timer_live(item) {
                continue;
            }
            match item.kind {
                TimerKind::Tcp { id, .. } => {
                    self.with_conn(id, now, |conn, turn| {
                        conn.next_timer = None;
                        conn.on_time(turn);
                    });
                    self.wake_conn(id, now);
                }
                TimerKind::PendingSyn(syn_id) => {
                    if let Some(tuple) = self.syn_by_id.get(&syn_id).copied()
                        && self.pending_syns.get(&tuple).is_some_and(|p| now >= p.expires_at)
                    {
                        self.cmd_reject(syn_id);
                    }
                }
                TimerKind::TimeWait(tw_id) => {
                    if let Some(tuple) = self.tw_by_id.remove(&tw_id)
                        && self.time_waits.get(&tuple).is_some_and(|t| now >= t.expires_at)
                    {
                        self.time_waits.remove(&tuple);
                    }
                }
                TimerKind::Reassemble => {
                    self.reassemble_timer = None;
                    self.reassembler.purge_expired(now);
                    self.schedule_reassembly_timer();
                }
            }
        }
    }

    pub fn shutdown(&mut self) {
        self.udp.shutdown();
        self.arrivals_tx = None;
        for (_, mut conn) in self.conns.drain() {
            conn.force_close(io::ErrorKind::BrokenPipe);
        }
        self.by_tuple.clear();
        self.pending_syns.clear();
        self.syn_by_id.clear();
        self.time_waits.clear();
        self.tw_by_id.clear();
    }
}

/// 报文里的数据。大的直接用原来那块内存，小的抄出来，免得为几个字节占着一大块。
fn payload(packet: BytesMut, at: usize, len: usize) -> Bytes {
    match packet.get(at..at + len) {
        Some(data) if len < packet.capacity() / 2 => Bytes::copy_from_slice(data),
        Some(_) => packet.freeze().slice(at..at + len),
        None => Bytes::new(),
    }
}

/// 系统给的随机数。
pub fn random_seed() -> u64 {
    RandomState::new().build_hasher().finish()
}

pub fn arrivals_channel() -> (mpsc::Sender<Arrival>, mpsc::Receiver<Arrival>) {
    mpsc::channel(ARRIVALS_CAP)
}
