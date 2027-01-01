//! 组网后台循环：统一收包泵、定时心跳循环、换网恢复与 WireGuard 乱数据入口。
//!
//! 管：UDP 批收主循环、250ms 统一定时器（限速清零、离线清理、名单重传、25 秒报到、
//!     WireGuard 定时驱动）、`moved()` 换网重连以及 `mesh-wg` 乱数据测试入口。
//! 不管：单报协议解析与数据结构（在 `engine`、`relay`、`meet`）。

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use boringtun::noise::TunnResult;
use tokio::time::{Instant, MissedTickBehavior, interval, sleep};

use crate::engine::{Core, RxScratch, lock};
use crate::meet::KnownOnline;
use crate::meet_wire::{Ack, MeetMsg, build_udp_ip, decode_msg, encode_msg, filter_locals};
use crate::probing::tick_peer_probe;
use crate::socket::SLOT_LEN;

/// 驱动定时器与限速重置的统一心跳周期。
const TICK: Duration = Duration::from_millis(250);
/// 收包错误时的短暂退避，防止网卡暂时不可用时空转。
const RECV_PAUSE: Duration = Duration::from_millis(50);

impl Core {
    pub(crate) fn handle_meet_payload(
        &self,
        peer_idx: usize,
        payload: &[u8],
        rx: &mut RxScratch,
        now: Instant,
    ) {
        let Some(msg) = decode_msg(payload) else { return };
        let is_host_peer = self.peers.get(peer_idx).is_some_and(|p| p.cfg.host);
        match msg {
            MeetMsg::Report(report) if self.config.host => {
                if let Some(mh) = &self.meet_host {
                    let (epoch, seq) = (report.client_epoch, report.report_seq);
                    let (send_ack, dirty) = lock(mh).on_report(peer_idx, report);
                    if send_ack {
                        let ack = encode_msg(&MeetMsg::Ack(Ack { epoch, seq, chunk_idx: 0 }));
                        // 单向 Ack 不期待回音，避免触发 2 秒无回音重握手。
                        rx.meet_sends.push((peer_idx, ack, false));
                    }
                    if dirty {
                        rx.roster_dirty = true;
                    }
                }
            }
            MeetMsg::Ack(ack) => {
                if self.config.host
                    && let Some(mh) = &self.meet_host
                {
                    lock(mh).on_ack(peer_idx, ack.clone());
                }
                if is_host_peer
                    && let Some(rtt) = lock(&self.meet_client).on_ack(peer_idx, ack, now)
                    && let Some(peer) = self.peers.get(peer_idx)
                {
                    peer.lock_state().delay = Some(rtt);
                }
            }
            MeetMsg::Roster(roster) if is_host_peer => {
                let (ack, online) =
                    lock(&self.meet_client).on_roster(peer_idx, roster, &self.config);
                // 名单确认同样是单向 Ack，不启动无回音计时。
                rx.meet_sends.push((peer_idx, ack, false));
                if let Some(list) = online {
                    self.apply_roster(peer_idx, &list, &mut rx.wake_peers, &mut rx.probe_peers);
                }
            }
            _ => {}
        }
    }

    fn apply_roster(
        &self,
        host_idx: usize,
        online: &[KnownOnline],
        wake_peers: &mut Vec<usize>,
        probe_peers: &mut Vec<usize>,
    ) {
        for (idx, peer) in self.peers.iter().enumerate() {
            if peer.cfg.host {
                continue;
            }
            let entry = online.iter().find(|e| e.peer_idx == idx);
            let mut s = peer.lock_state();
            s.set_relay_route(host_idx, entry.map(|e| e.relay_id));
            if let Some(e) = entry {
                let crate::peer::PeerState { probe, verified_direct, .. } = &mut *s;
                probe.apply_roster(e.observed, e.local_port, &e.locals, verified_direct);
            }
            let active = s.want_talk
                || peer.waiters.load(Ordering::Acquire) > 0
                || peer.handshake_ok.load(Ordering::Acquire);
            if entry.is_some() && active {
                if !peer.handshake_ok.load(Ordering::Acquire) {
                    wake_peers.push(idx);
                }
                probe_peers.push(idx);
            }
        }
    }

    pub async fn flush_meet_and_l3(&self, rx: &mut RxScratch, now: Instant) {
        if rx.roster_dirty {
            self.collect_host_rosters(&mut rx.meet_sends, now);
        }
        let mut ip_jobs: Vec<(usize, Vec<u8>, bool)> =
            rx.forward_l3.drain(..).map(|(idx, pkt)| (idx, pkt, true)).collect();
        for (peer_idx, payload, expect_reply) in rx.meet_sends.drain(..) {
            if let Some((src, dst)) = self.config.meet_pair(peer_idx)
                && let Some(ip_pkt) = build_udp_ip(src, dst, &payload)
            {
                ip_jobs.push((peer_idx, ip_pkt, expect_reply));
            }
        }
        if !ip_jobs.is_empty() {
            self.send_encapsulated_jobs(&ip_jobs, now).await;
        }
        for peer_idx in rx.wake_peers.drain(..) {
            if let Some(peer) = self.peers.get(peer_idx)
                && let Some(pkt) = peer.make_handshake_init(
                    false,
                    self.config.private.bytes(),
                    &self.unthrottled_rl,
                )
            {
                self.send_to_peer(peer_idx, &pkt).await;
            }
        }
        if !rx.probe_peers.is_empty()
            && let Some(udp) = self.socket.current()
        {
            let mut probes = Vec::new();
            for peer_idx in rx.probe_peers.drain(..) {
                if let Some(peer) = self.peers.get(peer_idx) {
                    probes.extend(peer.lock_state().discover(udp.reach(), now));
                }
            }
            if !probes.is_empty() {
                udp.send_batch(&probes).await;
            }
        }
    }

    pub fn collect_host_rosters(&self, out: &mut Vec<(usize, Vec<u8>, bool)>, now: Instant) {
        let (Some(mh), Some(rh)) = (&self.meet_host, &self.relay_host) else { return };
        let relay = lock(rh);
        let due = lock(mh).collect_due(&self.config, &relay, now);
        // 名单推送需要客户端回 Ack，但丢包重发由 `MeetHost` 自身退避驱动，不在这里触发 WG 重握手。
        out.extend(due.into_iter().map(|(idx, payload)| (idx, payload, false)));
    }

    pub async fn send_encapsulated_jobs(&self, jobs: &[(usize, Vec<u8>, bool)], now: Instant) {
        let Some(udp) = self.socket.current() else { return };
        let mut scratch = [0u8; SLOT_LEN];
        let mut out_batch = Vec::with_capacity(jobs.len());
        for (peer_idx, ip_pkt, expect_reply) in jobs {
            self.encapsulate_for_peer(
                *peer_idx,
                ip_pkt,
                *expect_reply,
                &mut scratch,
                &mut out_batch,
                now,
            );
        }
        if !out_batch.is_empty() {
            udp.send_batch(&out_batch).await;
        }
    }

    pub async fn send_client_reports(&self, now: Instant) {
        if self.config.host_indices.is_empty() {
            return;
        }
        let local_port = self.socket.local_addr().map_or(0, |a| a.port());
        let locals = filter_locals((self.locals)(), &self.config);
        let reports = lock(&self.meet_client).collect_reports(local_port, locals, now);
        if reports.is_empty() {
            return;
        }
        let mut jobs = Vec::with_capacity(reports.len());
        for (host_idx, payload) in reports {
            if let Some((src, dst)) = self.config.meet_pair(host_idx)
                && let Some(ip_pkt) = build_udp_ip(src, dst, &payload)
            {
                jobs.push((host_idx, ip_pkt, true));
            }
        }
        if !jobs.is_empty() {
            self.send_encapsulated_jobs(&jobs, now).await;
        }
    }
}

/// 唯一 UDP 套接字的批量收包主循环。
pub async fn rx_loop(core: Arc<Core>) {
    let mut bag = None;
    let mut dec_buf = vec![0u8; SLOT_LEN];
    let mut rx = RxScratch::new();

    loop {
        if core.closed.load(Ordering::Acquire) {
            return;
        }
        let Some(udp) = core.socket.current() else {
            // 先挂上通知再二次检查，避免 `rebind_done` 在检查与等待之间触发造成漏唤醒。
            let done = core.socket.rebind_done.notified();
            tokio::pin!(done);
            done.as_mut().enable();
            if core.socket.current().is_some() || core.closed.load(Ordering::Acquire) {
                continue;
            }
            done.await;
            continue;
        };
        let relay_pending = core.relay_host.as_ref().is_some_and(|r| lock(r).has_queued());
        let bag = bag.get_or_insert_with(|| udp.bag());
        tokio::select! {
            biased;
            _ = core.socket.rebind_start.notified() => {
                drop(udp);
                core.socket.rx_released.notify_one();
                continue;
            }
            _ = udp.writable(), if relay_pending => {
                if let Some(relay) = &core.relay_host {
                    lock(relay).drain_fair(&udp);
                }
                continue;
            }
            res = udp.recv(bag) => if res.is_err() {
                sleep(RECV_PAUSE).await;
                continue;
            }
        }
        let now = Instant::now();
        rx.reset();
        bag.each(|from, pkt| {
            core.dispatch_datagram(from, pkt, &udp, &mut dec_buf, &mut rx, now);
        });
        if rx.need_relay_drain
            && let Some(relay) = &core.relay_host
        {
            lock(relay).drain_fair(&udp);
        }
        if !rx.replies.is_empty() {
            udp.send_batch(&rx.replies).await;
        }
        core.flush_meet_and_l3(&mut rx, now).await;
    }
}

/// 统一定时任务：启动报到、限速重置、会合名单重发、对端定时器以及换网恢复。
pub async fn timer_loop(core: Arc<Core>) {
    core.send_client_reports(Instant::now()).await;
    let mut tick = interval(TICK);
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut scratch = [0u8; 256];
    let mut ticks = 0u8;

    loop {
        tokio::select! {
            _ = tick.tick() => {
                if core.closed.load(Ordering::Acquire) {
                    return;
                }
                let now = Instant::now();
                ticks = ticks.wrapping_add(1);
                if ticks.is_multiple_of(4) {
                    core.rate_limiter.reset_count();
                    expire_host_offline(&core, now);
                    if core.socket.current().is_none() {
                        handle_moved(&core).await;
                    }
                }
                if let (Some(relay), Some(udp)) = (&core.relay_host, core.socket.current()) {
                    lock(relay).drain_fair(&udp);
                }
                tick_meet(&core, now).await;
                tick_peers(&core, &mut scratch, now).await;
            }
            _ = core.moved_notify.notified() => {
                if core.closed.load(Ordering::Acquire) {
                    return;
                }
                handle_moved(&core).await;
            }
        }
    }
}

fn expire_host_offline(core: &Core, now: Instant) {
    if let Some(relay) = &core.relay_host
        && lock(relay).expire_offline(now)
        && let Some(mh) = &core.meet_host
    {
        lock(mh).note_roster_changed();
    }
}

async fn tick_meet(core: &Core, now: Instant) {
    core.send_client_reports(now).await;
    if core.meet_host.is_some() {
        let mut sends = Vec::new();
        core.collect_host_rosters(&mut sends, now);
        if !sends.is_empty() {
            let mut jobs = Vec::with_capacity(sends.len());
            for (idx, payload, expect_reply) in sends {
                if let Some((src, dst)) = core.config.meet_pair(idx)
                    && let Some(ip_pkt) = build_udp_ip(src, dst, &payload)
                {
                    jobs.push((idx, ip_pkt, expect_reply));
                }
            }
            if !jobs.is_empty() {
                core.send_encapsulated_jobs(&jobs, now).await;
            }
        }
    }
}

async fn tick_peers(core: &Arc<Core>, scratch: &mut [u8], now: Instant) {
    let mut poke_hosts = Vec::new();
    let mut probe_sends = Vec::new();
    let reach = core.reach();

    for (idx, peer) in core.peers.iter().enumerate() {
        let waiting = peer.waiting(now);
        tick_peer_probe(core, peer, reach, waiting, now, &mut probe_sends);
        if peer.resolve_due(waiting, now) {
            tokio::spawn(core.clone().resolve(idx));
        }

        if let Some(via) = peer.ask_again(now) {
            tracing::debug!("组网：{} 一直没有回音，再握一次手", peer.cfg.name);
            if let Some(host) = via.filter(|h| !poke_hosts.contains(h)) {
                poke_hosts.push(host);
            }
            let (own, rl) = (core.config.private.bytes(), &core.unthrottled_rl);
            if let Some(pkt) = peer.make_handshake_init(true, own, rl) {
                core.send_to_peer(idx, &pkt).await;
            }
            if peer.cfg.host {
                lock(&core.meet_client).force_report();
            }
            continue;
        }
        let active = peer.handshake_ok.load(Ordering::Acquire)
            || peer.waiters.load(Ordering::Acquire) > 0
            || waiting > Duration::ZERO;
        if !active {
            continue;
        }
        let out = {
            let mut guard = peer.lock_tunn();
            if let Some(tunn) = guard.as_deref_mut() {
                match tunn.update_timers(scratch) {
                    TunnResult::WriteToNetwork(pkt) => Some(pkt.to_vec()),
                    TunnResult::Err(_) => {
                        peer.handshake_ok.store(false, Ordering::Release);
                        None
                    }
                    _ => None,
                }
            } else {
                None
            }
        };
        if let Some(pkt) = out {
            core.send_to_peer(idx, &pkt).await;
        }
    }
    if !probe_sends.is_empty()
        && let Some(udp) = core.socket.current()
    {
        udp.send_batch(&probe_sends).await;
    }
    if !poke_hosts.is_empty() {
        lock(&core.meet_client).force_report();
        core.send_client_reports(now).await;
    }
}

async fn handle_moved(core: &Arc<Core>) {
    tracing::debug!("组网：重新开口子");
    if let Err(e) = core.socket.reopen().await {
        tracing::debug!("组网的端口暂时开不了：{e}");
    }
    for idx in 0..core.peers.len() {
        tokio::spawn(core.clone().resolve(idx));
    }
    lock(&core.meet_client).force_report();
    let now = Instant::now();
    core.send_client_reports(now).await;
    let reach = core.reach();
    let mut probes = Vec::new();
    for (idx, peer) in core.peers.iter().enumerate() {
        let active = {
            let mut s = peer.lock_state();
            let active = peer.handshake_ok.load(Ordering::Acquire)
                || peer.waiters.load(Ordering::Acquire) > 0
                || s.want_talk
                || s.verified_direct.is_some();
            if active && !peer.cfg.host {
                // 换网后先放掉旧直连（若有中转则立刻无缝走中转），同时立即重探全部候选。
                let crate::peer::PeerState { probe, probe_key, verified_direct, .. } = &mut *s;
                *verified_direct = None;
                probe.on_moved();
                if let Some(key) = probe_key.as_mut() {
                    probes.extend(probe.probe_all(reach, key, now));
                }
            }
            active
        };
        if active
            && let Some(pkt) =
                peer.make_handshake_init(true, core.config.private.bytes(), &core.unthrottled_rl)
        {
            core.send_to_peer(idx, &pkt).await;
        }
    }
    if !probes.is_empty()
        && let Some(udp) = core.socket.current()
    {
        udp.send_batch(&probes).await;
    }
}
