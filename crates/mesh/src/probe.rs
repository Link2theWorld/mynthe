//! 直连探路状态机：候选地址维护、双向打洞、重放防护与 20% 滞回选路。
//!
//! 管：每台对端的候选地址表（写死、局域网、反射、反探来源）、在途随机号校验、
//!     局域网优先与 20% 滞回直连选路、5s/25s 保洞探针、连丢两次或 3s 无回音退回中转。
//! 不管：AEAD 加解密细节（在 `probe_wire`）与外层 UDP 收发（在 `engine`/`loops`）。

use std::collections::VecDeque;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use tokio::time::Instant;

use crate::peer::{VerifiedDirect, wall_ms};
use crate::probe_wire::{ProbeKey, ProbeMsg};
use crate::socket::Reach;

/// 每台对端候选地址上限、在途探针上限。
const MAX_CANDIDATES: usize = 16;
const MAX_PENDING: usize = 32;
/// 对方的“问”可以比它最新的那个晚到多久（毫秒）。再早的当作有人录下来重放。
const LATE: u64 = 5_000;
/// 这段时间里收过的“问”最多记多少个。记满了就把最早的那个时间以前的都当作重放。
const MAX_RECENT: usize = 128;
/// 每台对端每秒最多处理多少入站探路包，防探路洪水。
const INBOUND_LIMIT_PER_SEC: u16 = 20;

/// 直连时定时探路间隔：有流量 5 秒，空闲 25 秒保住路由器上的洞。
pub const ACTIVE_PROBE_INTERVAL: Duration = Duration::from_secs(5);
pub const IDLE_PROBE_INTERVAL: Duration = Duration::from_secs(25);
pub const TRAFFIC_ACTIVE_WINDOW: Duration = Duration::from_secs(10);
/// 探针超时、快速复探与 3 秒强制退回中转阈值。
pub const PROBE_TIMEOUT: Duration = Duration::from_secs(2);
pub const QUICK_PROBE_WAIT: Duration = Duration::from_millis(1500);
pub const DIRECT_SILENCE_FALLBACK: Duration = Duration::from_secs(3);
/// 收到对方探路后反探同一来源的最短冷却时间，防两边乒乓风暴。
const RECIPROCAL_COOLDOWN: Duration = Duration::from_millis(200);
/// 连续两次探路没答即判定直连断开。
const MAX_MISSED: u8 = 2;
/// 未直连时后台重试探路的退避间隔范围。
const DISCOVERY_BASE: Duration = Duration::from_secs(2);
const DISCOVERY_MAX: Duration = Duration::from_secs(30);
/// 已测通候选的有效期。
const CANDIDATE_FRESH: Duration = Duration::from_secs(60);

const SRC_STATIC: u8 = 1;
const SRC_LAN: u8 = 2;
const SRC_REFLEXIVE: u8 = 4;
const SRC_OBSERVED: u8 = 8;

#[derive(Debug, Clone)]
struct Candidate {
    addr: SocketAddr,
    is_lan: bool,
    sources: u8,
    rtt: Option<Duration>,
    last_pong: Option<Instant>,
    last_ping: Option<Instant>,
    missed: u8,
}

struct PendingProbe {
    token: [u8; 8],
    addr: SocketAddr,
    sent_at: Instant,
}

/// 解密完成、准备送进探路状态机的入站包。
pub struct ProbePacket {
    pub from: SocketAddr,
    pub nonce: [u8; 12],
    pub msg: ProbeMsg,
}

/// 单个对端的探路状态机与候选地址表。
pub struct ProbePeer {
    candidates: Vec<Candidate>,
    pending: VecDeque<PendingProbe>,
    /// 收过的“问”：对方发出的时间和随机数。
    recent: VecDeque<(u64, [u8; 12])>,
    /// 不晚于这个时间发出的“问”一律不收。
    floor: Option<u64>,
    rl_sec: Option<Instant>,
    rl_count: u16,
    last_discovery: Option<Instant>,
    discovery_backoff: u8,
}

impl ProbePeer {
    pub fn new() -> Self {
        Self {
            candidates: Vec::new(),
            pending: VecDeque::new(),
            recent: VecDeque::new(),
            floor: None,
            rl_sec: None,
            rl_count: 0,
            last_discovery: None,
            discovery_backoff: 0,
        }
    }

    pub fn add_static(&mut self, addr: SocketAddr) {
        self.upsert_candidate(addr, SRC_STATIC, is_lan_ip(addr.ip()));
    }

    pub fn add_observed(&mut self, addr: SocketAddr) {
        self.upsert_candidate(addr, SRC_OBSERVED, is_lan_ip(addr.ip()));
    }

    /// 用会合点发来的名单更新此对端的候选地址（局域网地址 + 外网观测地址）。
    /// 若对方的外网观测地址发生变化且当前直连正指着旧的外网地址，立即清掉旧直连并重探新地址。
    pub fn apply_roster(
        &mut self,
        observed: Option<SocketAddr>,
        local_port: u16,
        locals: &[IpAddr],
        current: &mut Option<VerifiedDirect>,
    ) {
        let prev_reflexive =
            self.candidates.iter().find(|c| (c.sources & SRC_REFLEXIVE) != 0).map(|c| c.addr);
        let moved_reflexive =
            prev_reflexive.is_some() && observed.is_some() && prev_reflexive != observed;
        for c in &mut self.candidates {
            c.sources &= !(SRC_LAN | SRC_REFLEXIVE);
            if moved_reflexive && Some(c.addr) == prev_reflexive {
                c.sources &= !SRC_OBSERVED;
                c.rtt = None;
                c.last_pong = None;
            }
        }
        if moved_reflexive && current.is_some_and(|v| Some(v.addr) == prev_reflexive) {
            *current = None;
        }
        if let Some(addr) = observed {
            self.upsert_candidate(addr, SRC_REFLEXIVE, is_lan_ip(addr.ip()));
        }
        if local_port != 0 {
            for &ip in locals {
                self.upsert_candidate(SocketAddr::new(ip, local_port), SRC_LAN, is_lan_ip(ip));
            }
        }
        self.candidates.retain(|c| c.sources != 0);
        self.last_discovery = None;
        self.discovery_backoff = 0;
    }

    /// 换网后清空历史测通记录并强制立即重探。
    pub fn on_moved(&mut self) {
        for c in &mut self.candidates {
            c.rtt = None;
            c.last_pong = None;
            c.missed = 0;
        }
        self.pending.clear();
        self.last_discovery = None;
        self.discovery_backoff = 0;
    }

    /// 收到已解密的入站探路包：防重放与限速后生成回包（Pong）与反探（Ping），并更新选路。
    pub fn on_incoming(
        &mut self,
        pkt: ProbePacket,
        key: &mut ProbeKey,
        current: &mut Option<VerifiedDirect>,
        now: Instant,
    ) -> ProbeRxOutcome {
        let ProbePacket { from, nonce, msg } = pkt;
        let mut out = ProbeRxOutcome::default();
        match msg {
            ProbeMsg::Ping { token, at } => {
                if !self.accept_ping(nonce, at, now) {
                    return out;
                }
                out.fresh = true;
                if let Some(pong) = key.seal_pong(token, from) {
                    out.sends.push((from, pong));
                }
                self.upsert_candidate(from, SRC_OBSERVED, is_lan_ip(from.ip()));
                // 还是那个地址，端口变了：它重启过，原来的端口没人收了，别再往那里发。
                // 晚到的“问”不算，那可能是它重启之前发的。
                let newest = self.recent.iter().all(|(t, _)| *t <= at);
                let old = current.filter(|c| c.addr != from && c.addr.ip() == from.ip());
                if let Some(old) = old.filter(|_| newest) {
                    self.candidates.retain(|c| c.addr != old.addr || c.sources & SRC_STATIC != 0);
                    *current = None;
                }
                // 两边同时探：仅在当前尚未确认到 `from` 的直连时才立刻反探一次，
                // 已直连时的 5s/25s 保洞 Ping 只回 Pong，彻底避免双向乒乓风暴。
                let already_direct = current.is_some_and(|c| c.addr == from);
                let can_recip = !already_direct
                    && self.candidates.iter().find(|c| c.addr == from).is_none_or(|c| {
                        c.last_ping
                            .is_none_or(|t| now.saturating_duration_since(t) >= RECIPROCAL_COOLDOWN)
                    });
                if can_recip && let Some(ping) = self.make_ping(from, key, now) {
                    out.sends.push((from, ping));
                }
                if !already_direct {
                    out.peer_wants_talk = true;
                }
            }
            ProbeMsg::Pong { token, .. } => {
                let Some(sent_at) = self.take_matching_pending(token, from, now) else {
                    return out;
                };
                out.fresh = true;
                let rtt = now.saturating_duration_since(sent_at);
                self.upsert_candidate(from, SRC_OBSERVED, is_lan_ip(from.ip()));
                if let Some(c) = self.candidates.iter_mut().find(|c| c.addr == from) {
                    c.rtt = Some(rtt);
                    c.last_pong = Some(now);
                    c.missed = 0;
                }
                self.discovery_backoff = 0;
                *current = self.pick_best(*current, now);
                out.verified_alive = current.is_some_and(|v| v.addr == from);
            }
        }
        out
    }

    /// 认不认识这个地址：对方从这里来过，或者我们正往这里探。
    pub fn knows(&self, addr: SocketAddr) -> bool {
        self.candidates.iter().any(|c| c.addr == addr)
    }

    /// 立刻向够得着的全部候选地址发出一轮探路包。
    pub fn probe_all(
        &mut self,
        reach: Reach,
        key: &mut ProbeKey,
        now: Instant,
    ) -> Vec<(SocketAddr, Vec<u8>)> {
        let addrs: Vec<SocketAddr> =
            self.candidates.iter().map(|c| c.addr).filter(|a| reach.covers(*a)).collect();
        let mut out = Vec::with_capacity(addrs.len());
        for addr in addrs {
            if let Some(pkt) = self.make_ping(addr, key, now) {
                out.push((addr, pkt));
            }
        }
        if !out.is_empty() {
            self.last_discovery = Some(now);
        }
        out
    }

    /// 若尚未探测过（或冷却已过），立即发一轮发现探针，供发流量或收到中转包时触发。
    pub fn trigger_discovery(
        &mut self,
        reach: Reach,
        key: &mut ProbeKey,
        now: Instant,
    ) -> Vec<(SocketAddr, Vec<u8>)> {
        let recent = self
            .last_discovery
            .is_some_and(|t| now.saturating_duration_since(t) < RECIPROCAL_COOLDOWN);
        if recent || self.candidates.is_empty() {
            return Vec::new();
        }
        self.probe_all(reach, key, now)
    }

    /// 定时器驱动：检查超时失联、3 秒无回音退回中转、5s/25s 保洞探针及后台重探。
    pub fn tick(
        &mut self,
        ctx: ProbeTickCtx,
        key: &mut ProbeKey,
        current: &mut Option<VerifiedDirect>,
        now: Instant,
    ) -> ProbeTickOutcome {
        let mut out = ProbeTickOutcome::default();
        self.expire_pending(now);

        if let Some(cur) = *current {
            let missed = self
                .candidates
                .iter()
                .find(|c| c.addr == cur.addr)
                .map_or(MAX_MISSED, |c| c.missed);
            if missed >= MAX_MISSED || ctx.waiting >= DIRECT_SILENCE_FALLBACK {
                if let Some(c) = self.candidates.iter_mut().find(|c| c.addr == cur.addr) {
                    c.rtt = None;
                    c.last_pong = None;
                }
                *current = self.pick_best(None, now);
                out.fell_back = current.is_none();
                self.discovery_backoff = 0;
                out.sends = self.probe_all(ctx.reach, key, now);
                return out;
            }
            self.tick_direct_keepalive(cur, ctx, key, now, &mut out.sends);
            return out;
        }

        if !self.candidates.is_empty() {
            let wait = (DISCOVERY_BASE * (1u32 << u32::from(self.discovery_backoff.min(4))))
                .min(DISCOVERY_MAX);
            let due = self.last_discovery.is_none_or(|t| now.saturating_duration_since(t) >= wait);
            if due {
                out.sends = self.probe_all(ctx.reach, key, now);
                self.discovery_backoff = self.discovery_backoff.saturating_add(1).min(4);
            }
        }
        out
    }

    fn tick_direct_keepalive(
        &mut self,
        cur: VerifiedDirect,
        ctx: ProbeTickCtx,
        key: &mut ProbeKey,
        now: Instant,
        sends: &mut Vec<(SocketAddr, Vec<u8>)>,
    ) {
        let interval =
            if ctx.sending_recently { ACTIVE_PROBE_INTERVAL } else { IDLE_PROBE_INTERVAL };
        let has_in_flight = self.pending.iter().any(|p| p.addr == cur.addr);
        let (last_ping, missed) = self
            .candidates
            .iter()
            .find(|c| c.addr == cur.addr)
            .map_or((None, 0), |c| (c.last_ping, c.missed));
        let quick = (ctx.waiting >= QUICK_PROBE_WAIT || missed == 1) && !has_in_flight;
        let periodic = last_ping.is_none_or(|t| now.saturating_duration_since(t) >= interval);
        if (quick || periodic)
            && let Some(pkt) = self.make_ping(cur.addr, key, now)
        {
            sends.push((cur.addr, pkt));
        }
        if !cur.is_lan {
            let lan_addrs: Vec<SocketAddr> = self
                .candidates
                .iter()
                .filter(|c| {
                    c.is_lan
                        && ctx.reach.covers(c.addr)
                        && c.last_ping.is_none_or(|t| now.saturating_duration_since(t) >= interval)
                })
                .map(|c| c.addr)
                .collect();
            for addr in lan_addrs {
                if let Some(pkt) = self.make_ping(addr, key, now) {
                    sends.push((addr, pkt));
                }
            }
        }
    }

    fn pick_best(&self, current: Option<VerifiedDirect>, now: Instant) -> Option<VerifiedDirect> {
        let mut best: Option<VerifiedDirect> = None;
        for c in &self.candidates {
            let (Some(rtt), Some(pong_at)) = (c.rtt, c.last_pong) else { continue };
            if c.missed >= MAX_MISSED || now.saturating_duration_since(pong_at) > CANDIDATE_FRESH {
                continue;
            }
            let cand = VerifiedDirect { addr: c.addr, rtt, is_lan: c.is_lan };
            let better = match best {
                None => true,
                Some(b) => {
                    (cand.is_lan && !b.is_lan) || (cand.is_lan == b.is_lan && cand.rtt < b.rtt)
                }
            };
            if better {
                best = Some(cand);
            }
        }
        let best = best?;
        let Some(cur) = current else { return Some(best) };
        let Some(cur_cand) = self.candidates.iter().find(|c| c.addr == cur.addr) else {
            return Some(best);
        };
        if cur_cand.missed >= MAX_MISSED || cur_cand.rtt.is_none() {
            return Some(best);
        }
        let cur_live = VerifiedDirect {
            addr: cur.addr,
            rtt: cur_cand.rtt.unwrap_or(cur.rtt),
            is_lan: cur_cand.is_lan,
        };
        if best.addr == cur_live.addr || (best.is_lan && !cur_live.is_lan) {
            return Some(best);
        }
        if !best.is_lan && cur_live.is_lan {
            return Some(cur_live);
        }
        // 同层级下只有新路径延迟比当前缩短超过 20% 才切换，防来回抖动。
        if best.rtt.as_micros() * 5 < cur_live.rtt.as_micros() * 4 {
            Some(best)
        } else {
            Some(cur_live)
        }
    }

    fn make_ping(&mut self, addr: SocketAddr, key: &mut ProbeKey, now: Instant) -> Option<Vec<u8>> {
        let mut token = [0u8; 8];
        boring::rand::rand_bytes(&mut token).ok()?;
        let pkt = key.seal_ping(token, wall_ms())?;
        if self.pending.len() >= MAX_PENDING {
            self.pending.pop_front();
        }
        self.pending.push_back(PendingProbe { token, addr, sent_at: now });
        if let Some(c) = self.candidates.iter_mut().find(|c| c.addr == addr) {
            c.last_ping = Some(now);
        }
        Some(pkt)
    }

    fn take_matching_pending(
        &mut self,
        token: [u8; 8],
        from: SocketAddr,
        now: Instant,
    ) -> Option<Instant> {
        let pos = self.pending.iter().position(|p| {
            p.token == token
                && p.addr == from
                && now.saturating_duration_since(p.sent_at) <= PROBE_TIMEOUT
        })?;
        self.pending.remove(pos).map(|p| p.sent_at)
    }

    fn expire_pending(&mut self, now: Instant) {
        while let Some(front) = self.pending.front() {
            if now.saturating_duration_since(front.sent_at) < PROBE_TIMEOUT {
                break;
            }
            if let Some(expired) = self.pending.pop_front()
                && let Some(c) = self.candidates.iter_mut().find(|c| c.addr == expired.addr)
            {
                c.missed = c.missed.saturating_add(1);
            }
        }
    }

    /// 这个“问”是不是对方刚发的。
    ///
    /// 有人录下旧的“问”从别处重放，不拦住的话，能把真的候选地址挤掉，还让我们往他那里发包。
    fn accept_ping(&mut self, nonce: [u8; 12], at: u64, now: Instant) -> bool {
        if self.floor.is_some_and(|f| at <= f) || self.recent.contains(&(at, nonce)) {
            return false;
        }
        let second = self.rl_sec.filter(|t| now.saturating_duration_since(*t).as_secs() < 1);
        if second.is_none() {
            self.rl_sec = Some(now);
            self.rl_count = 0;
        }
        if self.rl_count >= INBOUND_LIMIT_PER_SEC {
            return false;
        }
        self.rl_count += 1;
        self.recent.push_back((at, nonce));
        let mut floor = self.floor.max(at.checked_sub(LATE));
        if self.recent.len() > MAX_RECENT {
            floor = floor.max(self.recent.iter().map(|(t, _)| *t).min());
        }
        self.recent.retain(|(t, _)| floor.is_none_or(|f| *t > f));
        self.floor = floor;
        true
    }

    fn upsert_candidate(&mut self, addr: SocketAddr, source_bit: u8, is_lan: bool) {
        if let Some(c) = self.candidates.iter_mut().find(|c| c.addr == addr) {
            c.sources |= source_bit;
            if is_lan {
                c.is_lan = true;
            }
            return;
        }
        if self.candidates.len() >= MAX_CANDIDATES {
            let drop_at = self
                .candidates
                .iter()
                .position(|c| (c.sources & SRC_STATIC) == 0 && c.rtt.is_none())
                .or_else(|| self.candidates.iter().position(|c| (c.sources & SRC_STATIC) == 0));
            if let Some(pos) = drop_at {
                self.candidates.remove(pos);
            } else {
                return;
            }
        }
        self.candidates.push(Candidate {
            addr,
            is_lan,
            sources: source_bit,
            rtt: None,
            last_pong: None,
            last_ping: None,
            missed: 0,
        });
    }
}

#[derive(Default)]
pub struct ProbeRxOutcome {
    pub sends: Vec<(SocketAddr, Vec<u8>)>,
    /// 真是对方刚发的，不是重放，也不是没头没脑的“答”。
    pub fresh: bool,
    pub verified_alive: bool,
    pub peer_wants_talk: bool,
}

#[derive(Clone, Copy)]
pub struct ProbeTickCtx {
    pub reach: Reach,
    pub sending_recently: bool,
    pub waiting: Duration,
}

#[derive(Default)]
pub struct ProbeTickOutcome {
    pub sends: Vec<(SocketAddr, Vec<u8>)>,
    pub fell_back: bool,
}

fn is_lan_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private(),
        IpAddr::V6(v6) => (v6.segments().first().copied().unwrap_or(0) & 0xfe00) == 0xfc00,
    }
}
