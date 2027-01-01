//! 会合协议状态机：会合点名单推送与客户端 25 秒保活报到。
//!
//! 管：会合点维护设备报到的局域网地址、变更即推与丢包退避重发；
//!     客户端 25 秒报到、分片名单拼装与严格按本地配置公钥过滤。
//! 不管：二进制报文格式与内层 IP+UDP 拆装（在 `meet_wire`）。

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use tokio::time::Instant;

use crate::config::MeshConfig;
use crate::meet_wire::{Ack, MeetMsg, Report, Roster, RosterEntry, encode_msg};
use crate::relay::RelayHost;

/// 正常空闲时的报到与保活间隔。
pub const REPORT_INTERVAL: Duration = Duration::from_secs(25);
/// 丢包后的初始重发退避时间。
const RETRY_BASE: Duration = Duration::from_secs(1);
/// 单次变更最多主动重发几次；若仍丢包，下次 25 秒报到会兜底同步。
const MAX_RETRIES: u8 = 4;
/// 单片名单负载上限，确保加上 IPv6(40)+UDP(8) 后仍小于隧道 MTU 1380。
const MAX_ROSTER_CHUNK: usize = 1200;

struct HostPeerMeet {
    mesh_capable: bool,
    local_port: u16,
    locals: Vec<IpAddr>,
    acked_seq: u32,
    last_sent_seq: u32,
    last_sent_at: Option<Instant>,
    retries: u8,
}

impl HostPeerMeet {
    fn new() -> Self {
        Self {
            mesh_capable: false,
            local_port: 0,
            locals: Vec::new(),
            acked_seq: 0,
            last_sent_seq: 0,
            last_sent_at: None,
            retries: 0,
        }
    }
}

/// 会合点上的名单状态与分片推送器。
pub struct MeetHost {
    pub epoch: u32,
    pub roster_seq: u32,
    peers: Vec<HostPeerMeet>,
}

impl MeetHost {
    pub fn new(peer_count: usize) -> Self {
        Self {
            epoch: random_epoch(),
            roster_seq: 1,
            peers: (0..peer_count).map(|_| HostPeerMeet::new()).collect(),
        }
    }

    pub fn note_roster_changed(&mut self) {
        self.roster_seq = self.roster_seq.wrapping_add(1).max(1);
    }

    /// 收到设备的 `Report`；返回 `(是否回短 Ack, 是否名单有变或该设备缺名单)`。
    pub fn on_report(&mut self, peer_idx: usize, report: Report) -> (bool, bool) {
        let Some(p) = self.peers.get_mut(peer_idx) else {
            return (false, false);
        };
        let was_mesh = p.mesh_capable;
        p.mesh_capable = true;
        let locals_changed = p.local_port != report.local_port || p.locals != report.locals;
        p.local_port = report.local_port;
        p.locals = report.locals;
        if locals_changed {
            self.roster_seq = self.roster_seq.wrapping_add(1).max(1);
        }
        let need_roster = if report.acked_host_epoch == self.epoch {
            p.acked_seq = p.acked_seq.max(report.acked_roster_seq);
            p.acked_seq < self.roster_seq
        } else {
            p.acked_seq = 0;
            p.last_sent_seq = 0;
            p.retries = 0;
            true
        };
        // 若无需重发整份名单，回一个短 Ack 让客户端清零无回音计时并确认会合点存活。
        (!need_roster && was_mesh, locals_changed || need_roster)
    }

    pub fn on_ack(&mut self, peer_idx: usize, ack: Ack) {
        if ack.epoch != self.epoch {
            return;
        }
        if let Some(p) = self.peers.get_mut(peer_idx)
            && ack.seq >= p.acked_seq
        {
            p.acked_seq = ack.seq;
            p.retries = 0;
        }
    }

    #[cfg(test)]
    pub fn all_acked(&self) -> bool {
        self.peers.iter().all(|p| p.mesh_capable && p.acked_seq >= self.roster_seq)
    }

    /// 收集当前需要发出的名单消息：名单变化立即发，未收到确认的按退避重发。
    pub fn collect_due(
        &mut self,
        config: &MeshConfig,
        relay: &RelayHost,
        now: Instant,
    ) -> Vec<(usize, Vec<u8>)> {
        let mut out = Vec::new();
        for idx in 0..self.peers.len() {
            let Some(observed_self) = relay.online_addr(idx, now) else { continue };
            let Some(p) = self.peers.get(idx) else { continue };
            if !p.mesh_capable || p.acked_seq >= self.roster_seq {
                continue;
            }
            let due = if p.last_sent_seq != self.roster_seq {
                true
            } else if p.retries >= MAX_RETRIES {
                false
            } else {
                let wait = RETRY_BASE * (1u32 << u32::from(p.retries));
                p.last_sent_at.is_none_or(|t| now.saturating_duration_since(t) >= wait)
            };
            if !due {
                continue;
            }
            let chunks = self.build_roster_for(idx, observed_self, config, relay, now);
            if let Some(p) = self.peers.get_mut(idx) {
                if p.last_sent_seq != self.roster_seq {
                    p.last_sent_seq = self.roster_seq;
                    p.retries = 0;
                } else {
                    p.retries = p.retries.saturating_add(1);
                }
                p.last_sent_at = Some(now);
            }
            for msg in chunks {
                out.push((idx, encode_msg(&MeetMsg::Roster(msg))));
            }
        }
        out
    }

    fn build_roster_for(
        &self,
        target_idx: usize,
        your_observed: SocketAddr,
        config: &MeshConfig,
        relay: &RelayHost,
        now: Instant,
    ) -> Vec<Roster> {
        let mut entries = Vec::new();
        for (idx, cfg) in config.peers.iter().enumerate() {
            if idx == target_idx {
                continue;
            }
            let Some(observed) = relay.online_addr(idx, now) else { continue };
            let (local_port, locals) =
                self.peers.get(idx).map(|p| (p.local_port, p.locals.clone())).unwrap_or_default();
            entries.push(RosterEntry {
                public: cfg.public,
                relay_id: cfg.relay_id,
                observed: Some(observed),
                local_port,
                locals,
            });
        }
        let your_relay_id = config.peers.get(target_idx).map_or(0, |p| p.relay_id);
        paginate_roster(self.epoch, self.roster_seq, your_relay_id, Some(your_observed), entries)
    }
}

fn paginate_roster(
    host_epoch: u32,
    roster_seq: u32,
    your_relay_id: u32,
    your_observed: Option<SocketAddr>,
    entries: Vec<RosterEntry>,
) -> Vec<Roster> {
    let mut groups: Vec<Vec<RosterEntry>> = Vec::new();
    let mut cur: Vec<RosterEntry> = Vec::new();
    let mut cur_bytes = 64usize;
    for e in entries {
        let est = 32 + 3 + 19 + 2 + 1 + e.locals.len() * 17;
        if !cur.is_empty() && cur_bytes + est > MAX_ROSTER_CHUNK {
            groups.push(cur);
            cur = Vec::new();
            cur_bytes = 64;
        }
        cur_bytes += est;
        cur.push(e);
    }
    if cur.is_empty() && groups.is_empty() {
        groups.push(Vec::new());
    } else if !cur.is_empty() {
        groups.push(cur);
    }
    let total = groups.len().min(32) as u8;
    groups
        .into_iter()
        .take(usize::from(total))
        .enumerate()
        .map(|(i, chunk)| Roster {
            host_epoch,
            roster_seq,
            chunk_idx: i as u8,
            chunk_total: total,
            your_relay_id,
            your_observed,
            entries: chunk,
        })
        .collect()
}

/// 客户端收到的单台已知在线对端视图。
#[derive(Debug, Clone)]
pub struct KnownOnline {
    pub peer_idx: usize,
    pub relay_id: u32,
    pub observed: Option<SocketAddr>,
    pub local_port: u16,
    pub locals: Vec<IpAddr>,
}

struct PendingChunks {
    epoch: u32,
    seq: u32,
    total: u8,
    got: Vec<Option<Vec<RosterEntry>>>,
}

struct HostLink {
    host_idx: usize,
    report_seq: u32,
    last_report_at: Option<Instant>,
    acked_report_seq: u32,
    retries: u8,
    host_epoch: u32,
    host_roster_seq: u32,
    pending: Option<PendingChunks>,
    online: HashMap<usize, KnownOnline>,
}

impl HostLink {
    fn new(host_idx: usize) -> Self {
        Self {
            host_idx,
            report_seq: 0,
            last_report_at: None,
            acked_report_seq: 0,
            retries: 0,
            host_epoch: 0,
            host_roster_seq: 0,
            pending: None,
            online: HashMap::new(),
        }
    }
}

/// 客户端侧会合状态（最多跟踪 2 台会合点）。
pub struct MeetClient {
    epoch: u32,
    hosts: Vec<HostLink>,
    last_locals: Vec<IpAddr>,
    last_port: u16,
}

impl MeetClient {
    pub fn new(host_indices: &[usize]) -> Self {
        Self {
            epoch: random_epoch(),
            hosts: host_indices.iter().copied().map(HostLink::new).collect(),
            last_locals: Vec::new(),
            last_port: 0,
        }
    }

    /// 换网或会合点重建后强制所有会合点立即重新报到。
    pub fn force_report(&mut self) {
        for h in &mut self.hosts {
            h.last_report_at = None;
            h.retries = 0;
        }
    }

    /// 收集此刻应当发给各会合点的 `Report` 报文。
    pub fn collect_reports(
        &mut self,
        local_port: u16,
        locals: Vec<IpAddr>,
        now: Instant,
    ) -> Vec<(usize, Vec<u8>)> {
        let changed = local_port != self.last_port || locals != self.last_locals;
        if changed {
            self.last_port = local_port;
            self.last_locals = locals;
            for h in &mut self.hosts {
                h.last_report_at = None;
                h.retries = 0;
            }
        }
        let mut out = Vec::new();
        for h in &mut self.hosts {
            let need = match h.last_report_at {
                None => true,
                Some(at) => {
                    let elapsed = now.saturating_duration_since(at);
                    if h.acked_report_seq < h.report_seq && h.retries < MAX_RETRIES {
                        elapsed >= RETRY_BASE * (1u32 << u32::from(h.retries))
                    } else {
                        elapsed >= REPORT_INTERVAL
                    }
                }
            };
            if !need {
                continue;
            }
            if h.last_report_at.is_none() || h.acked_report_seq >= h.report_seq {
                h.report_seq = h.report_seq.wrapping_add(1).max(1);
                h.retries = 0;
            } else {
                h.retries = h.retries.saturating_add(1);
            }
            h.last_report_at = Some(now);
            let msg = MeetMsg::Report(Report {
                client_epoch: self.epoch,
                report_seq: h.report_seq,
                acked_host_epoch: h.host_epoch,
                acked_roster_seq: h.host_roster_seq,
                local_port: self.last_port,
                locals: self.last_locals.clone(),
            });
            out.push((h.host_idx, encode_msg(&msg)));
        }
        out
    }

    /// 收到会合点的 `Ack`，记下报到已被收到并返回测得的单次往返时间。
    pub fn on_ack(&mut self, host_idx: usize, ack: Ack, now: Instant) -> Option<Duration> {
        let h = self.hosts.iter_mut().find(|h| h.host_idx == host_idx)?;
        if ack.epoch == self.epoch && ack.seq >= h.acked_report_seq {
            h.acked_report_seq = ack.seq;
            h.retries = 0;
            return h.last_report_at.map(|t| now.saturating_duration_since(t));
        }
        None
    }

    /// 收到会合点的 `Roster`：过滤只留本地配置里的公钥，拼齐分片后返回 `(回复 Ack, 完整在线名单)`。
    pub fn on_roster(
        &mut self,
        host_idx: usize,
        roster: Roster,
        config: &MeshConfig,
    ) -> (Vec<u8>, Option<Vec<KnownOnline>>) {
        let ack = encode_msg(&MeetMsg::Ack(Ack {
            epoch: roster.host_epoch,
            seq: roster.roster_seq,
            chunk_idx: roster.chunk_idx,
        }));
        let Some(h) = self.hosts.iter_mut().find(|h| h.host_idx == host_idx) else {
            return (ack, None);
        };
        h.acked_report_seq = h.report_seq;
        h.retries = 0;

        if roster.host_epoch == h.host_epoch && roster.roster_seq < h.host_roster_seq {
            return (ack, None);
        }
        let complete = if roster.chunk_total == 1 {
            h.pending = None;
            Some(roster.entries)
        } else {
            insert_chunk(&mut h.pending, roster.host_epoch, roster.roster_seq, &roster)
        };
        let Some(all_entries) = complete else {
            return (ack, None);
        };
        h.host_epoch = roster.host_epoch;
        h.host_roster_seq = roster.roster_seq;
        h.online.clear();
        let mut parsed = Vec::new();
        for e in all_entries {
            // 只认自己设置里写了的公钥，会合点多塞进来的设备一律忽略。
            let Some(peer_idx) = config.peer_by_public(&e.public) else { continue };
            let info = KnownOnline {
                peer_idx,
                relay_id: e.relay_id,
                observed: e.observed,
                local_port: e.local_port,
                locals: e.locals,
            };
            h.online.insert(peer_idx, info.clone());
            parsed.push(info);
        }
        (ack, Some(parsed))
    }
}

fn insert_chunk(
    slot: &mut Option<PendingChunks>,
    epoch: u32,
    seq: u32,
    roster: &Roster,
) -> Option<Vec<RosterEntry>> {
    let reset = slot
        .as_ref()
        .is_none_or(|p| p.epoch != epoch || p.seq != seq || p.total != roster.chunk_total);
    if reset {
        *slot = Some(PendingChunks {
            epoch,
            seq,
            total: roster.chunk_total,
            got: vec![None; usize::from(roster.chunk_total)],
        });
    }
    let pending = slot.as_mut()?;
    if let Some(cell) = pending.got.get_mut(usize::from(roster.chunk_idx)) {
        *cell = Some(roster.entries.clone());
    }
    if pending.got.iter().all(Option::is_some) {
        let done = slot.take()?;
        let mut merged = Vec::new();
        for part in done.got.into_iter().flatten() {
            merged.extend(part);
        }
        Some(merged)
    } else {
        None
    }
}

fn random_epoch() -> u32 {
    let mut b = [0u8; 4];
    let _ = boring::rand::rand_bytes(&mut b);
    u32::from_be_bytes(b).max(1)
}
