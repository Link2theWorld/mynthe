//! 会合点零分配中转与设备间公平调度（`0x40`）。
//!
//! 管：记录每台已认证对端最近的外层地址、校验 `0x40` 来源与目标编号、原地改写 3 字节编号并转发、
//!     以及在多台设备并发中转时用固定内存池做亏空轮询（DRR）防止单台跑满饿死其它设备。
//! 不管：端到端 WireGuard 解密（中转全程不解密）与会合名单广播（在 `meet`）。

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use tokio::time::Instant;

use crate::config::MeshConfig;
use crate::socket::BoundUdp;

/// 请会合点中转的报文首字节标识。
pub const TAG_RELAY: u8 = 0x40;
/// 中转头长度：1 字节标识 + 3 字节对端编号。
pub const RELAY_HDR: usize = 4;
/// 合法中转报文长度范围：至少含 32 字节 WireGuard 传输包，上限 1600 字节防畸形大包。
pub const MIN_RELAY_PKT: usize = RELAY_HDR + 32;
pub const MAX_RELAY_PKT: usize = 1600;

/// 会合点认定设备在线的超时时间（客户端每 25 秒保活，留 3 倍余量）。
pub const ONLINE_TTL: Duration = Duration::from_secs(90);

/// 固定转发内存池总槽位数（约 400 KiB，只在 `host == true` 时分配）。
const SLAB_SLOTS: usize = 256;
/// 单台对端最多占用多少转发槽位，防单台刷爆公共缓冲。
const PER_PEER_MAX_SLOTS: u16 = 64;
/// 公平统计时间窗：每 10ms 重算一次各对端的直发快车道配额。
const FAIR_WINDOW: Duration = Duration::from_millis(10);
/// 多设备并发时，每台设备在每个时间窗内享有的低延迟直发配额。
const EXPRESS_QUOTA: u64 = 64 * 1024;
/// 亏空轮询每轮给单台对端的发送配额（字节）。
const DRR_QUANTUM: u64 = 8 * 1024;
/// 链表空下标哨兵。
const NONE_SLOT: u16 = u16::MAX;

/// 解析并校验 `0x40` 中转头，返回 `(3 字节编号, 内层 WireGuard 报文)`。
pub fn parse_relay(pkt: &[u8]) -> Option<(u32, &[u8])> {
    if pkt.len() < MIN_RELAY_PKT || pkt.len() > MAX_RELAY_PKT {
        return None;
    }
    if pkt.first().copied() != Some(TAG_RELAY) {
        return None;
    }
    let id = read_u24(pkt.get(1..RELAY_HDR)?)?;
    if id == 0 {
        return None;
    }
    let inner = pkt.get(RELAY_HDR..)?;
    let wg_type = inner.first().copied()?;
    if !(1..=4).contains(&wg_type) {
        return None;
    }
    Some((id, inner))
}

/// 原地改写 `0x40` 报文的 3 字节编号，全程零分配。
pub fn rewrite_relay_id(pkt: &mut [u8], new_id: u32) -> bool {
    if new_id == 0 || new_id > 0x00ff_ffff {
        return false;
    }
    let bytes = new_id.to_be_bytes();
    let Some(dst) = pkt.get_mut(1..RELAY_HDR) else {
        return false;
    };
    let Some(src) = bytes.get(1..4) else {
        return false;
    };
    dst.copy_from_slice(src);
    true
}

/// 构造带 `0x40` + 3 字节编号的中转帧，供客户端发往会合点或回复中转包使用。
pub fn frame_relay(relay_id: u32, wg_pkt: &[u8]) -> Option<Vec<u8>> {
    if relay_id == 0 || relay_id > 0x00ff_ffff {
        return None;
    }
    let bytes = relay_id.to_be_bytes();
    let id_slice = bytes.get(1..4)?;
    let mut out = Vec::with_capacity(RELAY_HDR + wg_pkt.len());
    out.push(TAG_RELAY);
    out.extend_from_slice(id_slice);
    out.extend_from_slice(wg_pkt);
    Some(out)
}

fn read_u24(b: &[u8]) -> Option<u32> {
    let [a, m, c] = *b.first_chunk::<3>()?;
    Some((u32::from(a) << 16) | (u32::from(m) << 8) | u32::from(c))
}

struct SlabSlot {
    buf: [u8; MAX_RELAY_PKT],
    len: u16,
    dst: SocketAddr,
    next: u16,
}

impl SlabSlot {
    fn empty(next: u16) -> Self {
        Self {
            buf: [0u8; MAX_RELAY_PKT],
            len: 0,
            dst: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            next,
        }
    }
}

struct PeerSlot {
    addr: Option<(SocketAddr, Instant)>,
    head: u16,
    tail: u16,
    queued: u16,
    window_bytes: u64,
    deficit: u64,
    in_ring: bool,
    last_window: u64,
}

impl PeerSlot {
    fn new() -> Self {
        Self {
            addr: None,
            head: NONE_SLOT,
            tail: NONE_SLOT,
            queued: 0,
            window_bytes: 0,
            deficit: 0,
            in_ring: false,
            last_window: 0,
        }
    }
}

/// 会合点上的中转状态机：仅在 `MeshSpec::host == true` 时创建。
pub struct RelayHost {
    peers: Vec<PeerSlot>,
    addr_to_peer: HashMap<SocketAddr, usize>,
    slab: Box<[SlabSlot]>,
    free_head: u16,
    ring: VecDeque<usize>,
    started: Instant,
    window_id: u64,
    window_senders: usize,
}

impl RelayHost {
    pub fn new(peer_count: usize, now: Instant) -> Self {
        let mut slab = Vec::with_capacity(SLAB_SLOTS);
        for i in 0..SLAB_SLOTS {
            let next = if i + 1 < SLAB_SLOTS { (i + 1) as u16 } else { NONE_SLOT };
            slab.push(SlabSlot::empty(next));
        }
        Self {
            peers: (0..peer_count).map(|_| PeerSlot::new()).collect(),
            addr_to_peer: HashMap::with_capacity(peer_count),
            slab: slab.into_boxed_slice(),
            free_head: 0,
            ring: VecDeque::with_capacity(peer_count),
            started: now,
            window_id: 1,
            window_senders: 0,
        }
    }

    /// 记下某台设备最新一次通过加密认证的直连来源地址；若地址或在线状态变化返回真。
    pub fn record_authenticated(
        &mut self,
        peer_idx: usize,
        from: SocketAddr,
        now: Instant,
    ) -> bool {
        let Some(slot) = self.peers.get_mut(peer_idx) else {
            return false;
        };
        let was_online =
            slot.addr.is_some_and(|(_, t)| now.saturating_duration_since(t) <= ONLINE_TTL);
        let prev_addr = slot.addr.map(|(a, _)| a);
        slot.addr = Some((from, now));

        if let Some(old) = prev_addr
            && old != from
            && self.addr_to_peer.get(&old).copied() == Some(peer_idx)
        {
            self.addr_to_peer.remove(&old);
        }
        if let Some(other_idx) = self.addr_to_peer.insert(from, peer_idx)
            && other_idx != peer_idx
            && let Some(other) = self.peers.get_mut(other_idx)
            && other.addr.is_some_and(|(a, _)| a == from)
        {
            other.addr = None;
        }
        !was_online || prev_addr != Some(from)
    }

    /// 查某台设备当前在线的外层地址。
    pub fn online_addr(&self, peer_idx: usize, now: Instant) -> Option<SocketAddr> {
        let (addr, heard) = self.peers.get(peer_idx)?.addr?;
        (now.saturating_duration_since(heard) <= ONLINE_TTL).then_some(addr)
    }

    /// 清理超时的在线记录；若有设备离线返回真（用于立即广播新名单）。
    pub fn expire_offline(&mut self, now: Instant) -> bool {
        let mut changed = false;
        for (idx, slot) in self.peers.iter_mut().enumerate() {
            if let Some((addr, heard)) = slot.addr
                && now.saturating_duration_since(heard) > ONLINE_TTL
            {
                slot.addr = None;
                if self.addr_to_peer.get(&addr).copied() == Some(idx) {
                    self.addr_to_peer.remove(&addr);
                }
                changed = true;
            }
        }
        changed
    }

    /// 处理一条收到的 `0x40` 中转请求：校验来源 -> 找目标 -> 原地改编号 -> 零分配或公平转发。
    pub fn handle_incoming(
        &mut self,
        from: SocketAddr,
        pkt: &mut [u8],
        config: &MeshConfig,
        udp: &BoundUdp,
        now: Instant,
    ) {
        let Some(sender_idx) = self.authenticated_sender(from, now) else {
            return;
        };
        let Some((dst_id, _)) = parse_relay(pkt) else {
            return;
        };
        let Some(dst_idx) = config.peer_by_relay_id(dst_id) else {
            return;
        };
        if dst_idx == sender_idx {
            return;
        }
        let Some(dst_addr) = self.online_addr(dst_idx, now) else {
            return;
        };
        let Some(sender_cfg) = config.peers.get(sender_idx) else {
            return;
        };
        if !rewrite_relay_id(pkt, sender_cfg.relay_id) {
            return;
        }
        self.schedule_or_send(sender_idx, dst_addr, pkt, udp, now);
    }

    fn authenticated_sender(&self, from: SocketAddr, now: Instant) -> Option<usize> {
        let idx = *self.addr_to_peer.get(&from)?;
        let (addr, heard) = self.peers.get(idx)?.addr?;
        (addr == from && now.saturating_duration_since(heard) <= ONLINE_TTL).then_some(idx)
    }

    fn advance_window(&mut self, now: Instant) {
        let elapsed = now.saturating_duration_since(self.started);
        let id = (elapsed.as_millis() as u64 / FAIR_WINDOW.as_millis() as u64).saturating_add(1);
        if id != self.window_id {
            self.window_id = id;
            self.window_senders = 0;
        }
    }

    fn schedule_or_send(
        &mut self,
        sender_idx: usize,
        dst_addr: SocketAddr,
        pkt: &[u8],
        udp: &BoundUdp,
        now: Instant,
    ) {
        self.advance_window(now);
        let cur_win = self.window_id;
        let (queued, window_bytes) = match self.peers.get_mut(sender_idx) {
            Some(p) => {
                if p.last_window != cur_win {
                    p.last_window = cur_win;
                    p.window_bytes = 0;
                    self.window_senders += 1;
                }
                (p.queued, p.window_bytes)
            }
            None => return,
        };

        let solo = self.window_senders <= 1 && self.ring.is_empty();
        let express = queued == 0 && (solo || window_bytes < EXPRESS_QUOTA);
        if express && udp.try_send_to(pkt, dst_addr).is_ok() {
            if let Some(p) = self.peers.get_mut(sender_idx) {
                p.window_bytes = p.window_bytes.saturating_add(pkt.len() as u64);
            }
            return;
        }
        self.enqueue_slot(sender_idx, dst_addr, pkt);
    }

    fn enqueue_slot(&mut self, sender_idx: usize, dst_addr: SocketAddr, pkt: &[u8]) {
        let Ok(len) = u16::try_from(pkt.len()) else { return };
        if pkt.len() > MAX_RELAY_PKT {
            return;
        }
        let Some(peer) = self.peers.get(sender_idx) else { return };
        if peer.queued >= PER_PEER_MAX_SLOTS {
            return;
        }
        let slot_idx = self.free_head;
        if slot_idx == NONE_SLOT {
            return;
        }
        let Some(slot) = self.slab.get_mut(usize::from(slot_idx)) else { return };
        self.free_head = slot.next;
        slot.next = NONE_SLOT;
        slot.len = len;
        slot.dst = dst_addr;
        if let Some(dst) = slot.buf.get_mut(..pkt.len()) {
            dst.copy_from_slice(pkt);
        }

        let Some(peer) = self.peers.get_mut(sender_idx) else { return };
        if peer.tail == NONE_SLOT {
            peer.head = slot_idx;
            peer.tail = slot_idx;
        } else {
            let old_tail = peer.tail;
            peer.tail = slot_idx;
            if let Some(prev) = self.slab.get_mut(usize::from(old_tail)) {
                prev.next = slot_idx;
            }
        }
        peer.queued = peer.queued.saturating_add(1);
        if !peer.in_ring {
            peer.in_ring = true;
            peer.deficit = 0;
            self.ring.push_back(sender_idx);
        }
    }

    pub fn has_queued(&self) -> bool {
        !self.ring.is_empty()
    }

    /// 按亏空轮询（DRR）把排队中的中转包公平发出去：
    /// 只要底层 UDP 发送缓冲没满就持续轮询排空（work-conserving），遇 `WouldBlock` 立刻让出。
    pub fn drain_fair(&mut self, udp: &BoundUdp) {
        while !self.ring.is_empty() {
            let rounds = self.ring.len();
            let mut any_sent = false;
            for _ in 0..rounds {
                let Some(peer_idx) = self.ring.pop_front() else { break };
                let (still_has, sent_any) = self.drain_one_peer(peer_idx, udp);
                any_sent |= sent_any;
                if let Some(peer) = self.peers.get_mut(peer_idx) {
                    if still_has {
                        self.ring.push_back(peer_idx);
                    } else {
                        peer.in_ring = false;
                        peer.deficit = 0;
                    }
                }
            }
            if !any_sent {
                break;
            }
        }
    }

    fn drain_one_peer(&mut self, peer_idx: usize, udp: &BoundUdp) -> (bool, bool) {
        let Some(peer) = self.peers.get_mut(peer_idx) else { return (false, false) };
        peer.deficit = peer.deficit.saturating_add(DRR_QUANTUM);
        let mut sent_any = false;
        loop {
            let head = match self.peers.get(peer_idx) {
                Some(p) if p.head != NONE_SLOT => p.head,
                _ => return (false, sent_any),
            };
            let (len, dst, next) = match self.slab.get(usize::from(head)) {
                Some(s) => (usize::from(s.len), s.dst, s.next),
                None => return (false, sent_any),
            };
            let deficit = self.peers.get(peer_idx).map_or(0, |p| p.deficit);
            if deficit < len as u64 {
                return (true, sent_any);
            }
            let sent = self.slab.get(usize::from(head)).and_then(|s| s.buf.get(..len)).is_some_and(
                |data| match udp.try_send_to(data, dst) {
                    Ok(_) => true,
                    Err(e)
                        if e.kind() == std::io::ErrorKind::WouldBlock
                            || line::burst::is_full(&e) =>
                    {
                        false
                    }
                    // 非瞬时发包失败当作丢包消耗，免得坏地址堵住整条队列。
                    Err(_) => true,
                },
            );
            if !sent {
                return (true, sent_any);
            }
            sent_any = true;
            if let Some(p) = self.peers.get_mut(peer_idx) {
                p.head = next;
                if next == NONE_SLOT {
                    p.tail = NONE_SLOT;
                }
                p.queued = p.queued.saturating_sub(1);
                p.deficit = p.deficit.saturating_sub(len as u64);
                p.window_bytes = p.window_bytes.saturating_add(len as u64);
            }
            if let Some(s) = self.slab.get_mut(usize::from(head)) {
                s.next = self.free_head;
                self.free_head = head;
            }
        }
    }
}

/// 乱数据入口：把任意字节交给 `0x40` 中转头解析与原地改写。
pub fn fuzz_relay(data: &[u8]) {
    let _ = parse_relay(data);
    let mut copy = data.to_vec();
    let _ = rewrite_relay_id(&mut copy, 7);
}
