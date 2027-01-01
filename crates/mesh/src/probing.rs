//! 探路在主循环里的那一半：认出是谁发来的、什么时候该探。
//!
//! 管：收到 `0x41` 先按来源地址猜是谁、猜不中再逐个试着解（次数有限制）、发数据和定时时顺便探路。
//! 不管：候选地址和选哪条路（在 `probe`）、报文格式和加密（在 `probe_wire`）。

use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::time::Duration;

use tokio::time::Instant;

use crate::engine::{Core, RxScratch, lock};
use crate::peer::{PeerRuntime, PeerState};
use crate::probe::{ProbePacket, ProbeTickCtx, TRAFFIC_ACTIVE_WINDOW};
use crate::probe_wire::looks_like_probe;
use crate::socket::Reach;

/// 从没见过的地址发来的探路包，每秒最多逐个试解多少个。
///
/// 一个包最多要试 256 台设备，每台不到一微秒。超过的丢掉：顶多晚一点直连，数据照样走中转。
const STRANGERS_PER_SEC: u16 = 100;

/// 这一秒里已经试解了多少个陌生地址来的包。
#[derive(Default)]
pub struct Strangers {
    since: Option<Instant>,
    count: u16,
}

impl Strangers {
    fn allow(&mut self, now: Instant) -> bool {
        if self.since.is_none_or(|t| now.saturating_duration_since(t) >= Duration::from_secs(1)) {
            *self = Self { since: Some(now), count: 0 };
        }
        self.count = self.count.saturating_add(1);
        self.count <= STRANGERS_PER_SEC
    }
}

impl Core {
    pub(crate) fn handle_probe_packet(
        &self,
        from: SocketAddr,
        pkt: &[u8],
        rx: &mut RxScratch,
        now: Instant,
    ) {
        // 没有人会来探会合点：它的地址是写明的。
        if self.config.host || !looks_like_probe(pkt) {
            return;
        }
        let (known, others): (Vec<_>, Vec<_>) =
            self.peers.iter().filter(|p| !p.cfg.host).partition(|p| p.lock_state().knows(from));
        if known.iter().any(|p| self.try_probe(p, from, pkt, rx, now)) {
            return;
        }
        if lock(&self.strangers).allow(now) {
            let _ = others.iter().any(|p| self.try_probe(p, from, pkt, rx, now));
        }
    }

    /// 是这台设备发来的就处理掉，回真。
    fn try_probe(
        &self,
        peer: &PeerRuntime,
        from: SocketAddr,
        pkt: &[u8],
        rx: &mut RxScratch,
        now: Instant,
    ) -> bool {
        let mut s = peer.lock_state();
        let PeerState { probe, probe_key, verified_direct, .. } = &mut *s;
        let Some(key) = probe_key.as_mut() else { return false };
        let Some((nonce, msg)) = key.open(pkt) else { return false };
        let before = verified_direct.map(|d| d.addr);
        let out = probe.on_incoming(ProbePacket { from, nonce, msg }, key, verified_direct, now);
        if verified_direct.map(|d| d.addr) != before {
            let nearby = verified_direct.is_some_and(|d| d.is_lan);
            let nearby = if nearby { "（同一个局域网）" } else { "" };
            tracing::debug!("组网：{} 改走直连{nearby}", peer.cfg.name);
            if s.is_unanswered(now) {
                let _ = self.back.send(peer.cfg.idx);
            }
        }
        if !out.fresh {
            return true;
        }
        s.last_heard = Some(now);
        if out.verified_alive {
            s.unanswered_since = None;
            s.last_rekey_ask = None;
            s.delay = s.verified_direct.map(|d| d.rtt).or(s.delay);
            peer.pulse.got();
        }
        if out.peer_wants_talk {
            s.want_talk = true;
            rx.probe_peers.push(peer.cfg.idx);
        }
        drop(s);
        peer.recv_bytes.fetch_add(pkt.len() as u64, Ordering::Relaxed);
        rx.replies.extend(out.sends);
        true
    }

    /// 主动对单台非会合点对端触发一轮直连探路。
    pub async fn trigger_peer_probe(&self, idx: usize, now: Instant) {
        let Some(udp) = self.socket.current() else { return };
        let Some(peer) = self.peers.get(idx) else { return };
        let sends = peer.lock_state().discover(udp.reach(), now);
        udp.send_batch(&sends).await;
    }

    pub(crate) fn maybe_probe_on_tx(
        &self,
        idx: usize,
        reach: Reach,
        out_batch: &mut Vec<(SocketAddr, Vec<u8>)>,
        now: Instant,
    ) {
        if self.config.host {
            return;
        }
        let Some(peer) = self.peers.get(idx) else { return };
        if peer.cfg.host {
            return;
        }
        let mut s = peer.lock_state();
        if s.verified_direct.is_none() {
            out_batch.extend(s.discover(reach, now));
        }
    }
}

pub(crate) fn tick_peer_probe(
    core: &Core,
    peer: &PeerRuntime,
    reach: Reach,
    waiting: Duration,
    now: Instant,
    probe_sends: &mut Vec<(SocketAddr, Vec<u8>)>,
) {
    if core.config.host || peer.cfg.host {
        return;
    }
    let mut s = peer.lock_state();
    let active = s.want_talk
        || s.verified_direct.is_some()
        || peer.handshake_ok.load(Ordering::Acquire)
        || peer.waiters.load(Ordering::Acquire) > 0;
    if !active {
        return;
    }
    let sending_recently =
        s.last_data_tx.is_some_and(|t| now.saturating_duration_since(t) <= TRAFFIC_ACTIVE_WINDOW);
    let ctx = ProbeTickCtx { reach, sending_recently, waiting };
    let PeerState {
        probe,
        probe_key,
        verified_direct,
        unanswered_since,
        last_rekey_ask,
        delay,
        ..
    } = &mut *s;
    let Some(key) = probe_key.as_mut() else { return };
    let out = probe.tick(ctx, key, verified_direct, now);
    if out.fell_back {
        tracing::debug!("组网：{} 直连断了，等了 {waiting:?}", peer.cfg.name);
        *unanswered_since = None;
        *last_rekey_ask = None;
        *delay = None;
        peer.pulse.got();
        let _ = core.back.send(peer.cfg.idx);
    }
    probe_sends.extend(out.sends);
}
