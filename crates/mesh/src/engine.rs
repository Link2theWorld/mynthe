//! 组网运行核心：核心状态、握手与数据封装、单口多协议分发以及会合消息处理。
//!
//! 管：`Core` 状态结构、WireGuard 握手识别与限速分派、`0x40` 中转收发衔接、
//!     会合协议报到与名单落地、以及内层包送栈和会合点三层转发。
//! 不管：收包循环与定时器循环（在 `loops`）、具体对外接口定义（在 `lib`）。

use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use boringtun::noise::errors::WireGuardError;
use boringtun::noise::handshake::parse_handshake_anon;
use boringtun::noise::rate_limiter::RateLimiter;
use boringtun::noise::{Packet, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use bytes::BytesMut;
use line::{Dial, LineError};
use tokio::sync::{Notify, mpsc};
use tokio::time::Instant;

use crate::config::{Key32, MeshConfig, PeerConfig};
use crate::meet::{MeetClient, MeetHost};
use crate::meet_wire::parse_meet_udp;
use crate::packets::{decrement_hop, ip_dst, ip_src_dst};
use crate::peer::{PeerRuntime, RelayRoute, SendTarget, WaitGuard};
use crate::probe_wire::TAG_PROBE;
use crate::probing::Strangers;
use crate::relay::{RelayHost, TAG_RELAY, frame_relay, parse_relay};
use crate::socket::{BoundUdp, MeshSocket, Reach, SLOT_LEN};

/// 连接与握手等待总超时：对端离线时必须在此时间内报错。
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// 每秒允许的无 cookie 握手次数上限，超过后按 WireGuard 规范回 cookie 防 CPU 耗尽。
pub const HANDSHAKE_RATE_LIMIT: u64 = 50;
/// WireGuard 加密开销上限（握手初始化 148 字节、数据头+标签 32 字节）。
pub const WG_OVERHEAD: usize = 160;
const WG_TYPE_MIN: u8 = 1;
const WG_INIT: u8 = 1;
const WG_TYPE_MAX: u8 = 4;

/// 单轮收包期间暂存的回复、会合消息与待转发报文。
pub struct RxScratch {
    /// 单轮收包期间暂存的回复、会合消息与待转发报文。
    /// `meet_sends` 第三项表示该会合包是否期待回音（`Report`/`Roster` 为真，单向 `Ack` 为假）。
    pub replies: Vec<(SocketAddr, Vec<u8>)>,
    pub forward_l3: Vec<(usize, Vec<u8>)>,
    pub meet_sends: Vec<(usize, Vec<u8>, bool)>,
    pub wake_peers: Vec<usize>,
    pub probe_peers: Vec<usize>,
    pub roster_dirty: bool,
    pub need_relay_drain: bool,
}

impl RxScratch {
    pub fn new() -> Self {
        Self {
            replies: Vec::new(),
            forward_l3: Vec::new(),
            meet_sends: Vec::new(),
            wake_peers: Vec::new(),
            probe_peers: Vec::new(),
            roster_dirty: false,
            need_relay_drain: false,
        }
    }

    pub fn reset(&mut self) {
        self.replies.clear();
        self.forward_l3.clear();
        self.meet_sends.clear();
        self.wake_peers.clear();
        self.probe_peers.clear();
        self.roster_dirty = false;
        self.need_relay_drain = false;
    }
}

struct WgOrigin {
    from: SocketAddr,
    rl_ip: IpAddr,
    relay: Option<RelayRoute>,
}

/// 组网运行时共享核心，由后台任务与 `Mesh` 共同持有。
pub struct Core {
    pub config: Arc<MeshConfig>,
    pub dial: Arc<dyn Dial>,
    pub locals: Arc<dyn Fn() -> Vec<IpAddr> + Send + Sync>,
    pub socket: MeshSocket,
    pub peers: Vec<Arc<PeerRuntime>>,
    pub strangers: Mutex<Strangers>,
    pub rate_limiter: Arc<RateLimiter>,
    pub unthrottled_rl: Arc<RateLimiter>,
    pub relay_host: Option<Mutex<RelayHost>>,
    pub meet_host: Option<Mutex<MeetHost>>,
    pub meet_client: Mutex<MeetClient>,
    pub to_stack: mpsc::Sender<BytesMut>,
    /// 断了一阵又通了的是哪一台。
    pub back: mpsc::UnboundedSender<usize>,
    pub closed: AtomicBool,
    pub moved_notify: Notify,
}

impl Core {
    pub fn new(
        config: Arc<MeshConfig>,
        dial: Arc<dyn Dial>,
        locals: Arc<dyn Fn() -> Vec<IpAddr> + Send + Sync>,
        socket: MeshSocket,
        to_stack: mpsc::Sender<BytesMut>,
        back: mpsc::UnboundedSender<usize>,
    ) -> Self {
        let now = Instant::now();
        let own_pub = PublicKey::from(config.public);
        let rate_limiter = Arc::new(RateLimiter::new(&own_pub, HANDSHAKE_RATE_LIMIT));
        // 单对端内部使用不限速的 `RateLimiter`，避免外层统一限速后再重复计数或二次拒包。
        let unthrottled = Arc::new(RateLimiter::new(&own_pub, u64::MAX));
        let peers: Vec<Arc<PeerRuntime>> = config
            .peers
            .iter()
            .map(|p| {
                let copy = PeerConfig {
                    idx: p.idx,
                    relay_id: p.relay_id,
                    name: p.name.clone(),
                    public: p.public,
                    preshared: p.preshared.as_ref().map(Key32::clone_key),
                    address: p.address.clone(),
                    primary_v4: p.primary_v4,
                    primary_v6: p.primary_v6,
                    endpoint: p.endpoint.clone(),
                    host: p.host,
                };
                Arc::new(PeerRuntime::new(copy, config.private.bytes(), &config.public))
            })
            .collect();
        let relay_host = config.host.then(|| Mutex::new(RelayHost::new(config.peers.len(), now)));
        let meet_host = config.host.then(|| Mutex::new(MeetHost::new(config.peers.len())));
        let meet_client = Mutex::new(MeetClient::new(&config.host_indices));
        Self {
            config,
            dial,
            locals,
            socket,
            peers,
            strangers: Mutex::default(),
            rate_limiter,
            unthrottled_rl: unthrottled,
            relay_host,
            meet_host,
            meet_client,
            to_stack,
            back,
            closed: AtomicBool::new(false),
            moved_notify: Notify::new(),
        }
    }

    /// 现在的套接字发得到哪种地址。
    pub fn reach(&self) -> Reach {
        self.socket.current().map_or(Reach { v4: true, v6: true }, |u| u.reach())
    }

    /// 查一台设备写明的地址。查到会合点的，马上去报到。
    pub async fn resolve(self: Arc<Self>, idx: usize) {
        let Some(peer) = self.peers.get(idx) else { return };
        let before = peer.lock_state().static_addr;
        self.resolve_one_endpoint(idx).await;
        if peer.cfg.host && peer.lock_state().static_addr != before {
            lock(&self.meet_client).force_report();
            self.send_client_reports(Instant::now()).await;
        }
    }

    /// 等目标对端完成 WireGuard 握手；首次调用会主动发起握手。
    pub async fn ensure_peer_ready(&self, idx: usize) -> Result<(), LineError> {
        let peer = self.peers.get(idx).ok_or(LineError::Target)?;
        if peer.handshake_ok.load(Ordering::Acquire) {
            return Ok(());
        }
        peer.waiters.fetch_add(1, Ordering::AcqRel);
        let _guard = WaitGuard(&peer.waiters);
        peer.lock_state().want_talk = true;
        if peer.send_target().is_none() && peer.cfg.endpoint.is_some() {
            self.resolve_one_endpoint(idx).await;
        }
        if let Some(pkt) =
            peer.make_handshake_init(false, self.config.private.bytes(), &self.unthrottled_rl)
        {
            self.send_to_peer(idx, &pkt).await;
        }
        // 非会合点对端在要说话时立刻并发探路，尽快从会合点中转升到直连。
        if !peer.cfg.host {
            self.trigger_peer_probe(idx, Instant::now()).await;
        }
        loop {
            let notified = peer.handshake_notify.notified();
            if self.closed.load(Ordering::Acquire) {
                return Err(LineError::Closed);
            }
            if peer.handshake_ok.load(Ordering::Acquire) {
                return Ok(());
            }
            notified.await;
        }
    }

    async fn resolve_one_endpoint(&self, idx: usize) {
        let Some(peer) = self.peers.get(idx) else { return };
        let Some(ep) = &peer.cfg.endpoint else { return };
        if let Ok(ip) = self.dial.resolve(&ep.host).await {
            peer.set_static_addr(SocketAddr::new(ip, ep.port));
        }
    }

    /// 成批把来自用户态网络栈的 IP 包按最长前缀加密发出。
    pub async fn send_ip_batch(&self, packets: Vec<BytesMut>) {
        let Some(udp) = self.socket.current() else { return };
        let now = Instant::now();
        let mut scratch = [0u8; SLOT_LEN];
        let mut out_batch: Vec<(SocketAddr, Vec<u8>)> = Vec::with_capacity(packets.len());
        let mut last_probed: Option<usize> = None;

        for pkt in packets {
            let Some(dst) = ip_dst(&pkt) else { continue };
            let Some(peer_idx) = self.config.select_peer(dst) else { continue };
            self.encapsulate_for_peer(peer_idx, &pkt, true, &mut scratch, &mut out_batch, now);
            if last_probed != Some(peer_idx) {
                last_probed = Some(peer_idx);
                self.maybe_probe_on_tx(peer_idx, udp.reach(), &mut out_batch, now);
            }
        }
        if !out_batch.is_empty() {
            udp.send_batch(&out_batch).await;
        }
    }

    /// 收到了这台的已认证报文。断了一阵刚通的，叫网络栈里去它那里的连接马上接着传。
    fn heard(
        &self,
        peer: &PeerRuntime,
        bytes: usize,
        direct_from: Option<SocketAddr>,
        now: Instant,
    ) {
        if peer.note_rx(bytes, direct_from, now) {
            let _ = self.back.send(peer.cfg.idx);
        }
    }

    pub(crate) fn encapsulate_for_peer(
        &self,
        peer_idx: usize,
        ip_pkt: &[u8],
        expect_reply: bool,
        scratch: &mut [u8],
        out_batch: &mut Vec<(SocketAddr, Vec<u8>)>,
        now: Instant,
    ) {
        let Some(peer) = self.peers.get(peer_idx) else { return };
        let Some(target) = peer.send_target() else { return };
        if ip_pkt.len() + WG_OVERHEAD > scratch.len() {
            return;
        }
        let enc = {
            let mut guard = peer.lock_tunn();
            let tunn =
                peer.ensure_tunn(&mut guard, self.config.private.bytes(), &self.unthrottled_rl);
            match tunn.encapsulate(ip_pkt, scratch) {
                TunnResult::WriteToNetwork(out) => Some(out.to_vec()),
                TunnResult::Done => {
                    peer.note_tx(0, expect_reply, now);
                    None
                }
                _ => None,
            }
        };
        if let Some(wg_pkt) = enc {
            peer.note_tx(ip_pkt.len(), expect_reply, now);
            if let Some(framed) = self.frame_for_target(target, wg_pkt) {
                out_batch.push(framed);
            }
        }
    }

    /// 向单个对端发送已经封装好的 WireGuard 包。
    pub async fn send_to_peer(&self, peer_idx: usize, wg_pkt: &[u8]) {
        let Some(peer) = self.peers.get(peer_idx) else { return };
        let Some(target) = peer.send_target() else { return };
        let Some(udp) = self.socket.current() else { return };
        if let Some((to, framed)) = self.frame_for_target(target, wg_pkt.to_vec()) {
            udp.send_to(&framed, to).await;
        }
    }

    fn frame_for_target(
        &self,
        target: SendTarget,
        wg_pkt: Vec<u8>,
    ) -> Option<(SocketAddr, Vec<u8>)> {
        match target {
            SendTarget::Direct(addr) => Some((addr, wg_pkt)),
            SendTarget::Relayed { host_idx, relay_id } => {
                let host = self.peers.get(host_idx)?;
                let host_addr = match host.send_target()? {
                    SendTarget::Direct(a) => a,
                    SendTarget::Relayed { .. } => return None,
                };
                Some((host_addr, frame_relay(relay_id, &wg_pkt)?))
            }
        }
    }

    /// 分发单个外层 UDP 数据报：1..=4 为 WireGuard，`0x40` 为中转，`0x41` 为探路。
    pub fn dispatch_datagram(
        &self,
        from: SocketAddr,
        pkt: &mut [u8],
        udp: &BoundUdp,
        dec_buf: &mut [u8],
        rx: &mut RxScratch,
        now: Instant,
    ) {
        let Some(&first) = pkt.first() else { return };
        if (WG_TYPE_MIN..=WG_TYPE_MAX).contains(&first) {
            let origin = WgOrigin { from, rl_ip: from.ip(), relay: None };
            self.handle_wg_packet(origin, pkt, dec_buf, rx, now);
        } else if first == TAG_RELAY {
            self.handle_relay_packet(from, pkt, udp, dec_buf, rx, now);
        } else if first == TAG_PROBE {
            self.handle_probe_packet(from, pkt, rx, now);
        }
    }

    fn handle_relay_packet(
        &self,
        from: SocketAddr,
        pkt: &mut [u8],
        udp: &BoundUdp,
        dec_buf: &mut [u8],
        rx: &mut RxScratch,
        now: Instant,
    ) {
        if let Some(relay) = &self.relay_host {
            lock(relay).handle_incoming(from, pkt, &self.config, udp, now);
            rx.need_relay_drain = true;
            return;
        }
        let Some(host_idx) = self.find_host_by_addr(from) else { return };
        let Some((src_relay_id, inner_wg)) = parse_relay(pkt) else { return };
        let origin = WgOrigin {
            from,
            rl_ip: relay_rl_ip(host_idx, src_relay_id),
            relay: Some(RelayRoute { host_idx, relay_id: src_relay_id }),
        };
        self.handle_wg_packet(origin, inner_wg, dec_buf, rx, now);
    }

    fn find_host_by_addr(&self, from: SocketAddr) -> Option<usize> {
        for &idx in &self.config.host_indices {
            let peer = self.peers.get(idx)?;
            let s = peer.lock_state();
            if s.authenticated_addr == Some(from) || s.static_addr == Some(from) {
                return Some(idx);
            }
        }
        None
    }

    fn handle_wg_packet(
        &self,
        origin: WgOrigin,
        raw: &[u8],
        dec_buf: &mut [u8],
        rx: &mut RxScratch,
        now: Instant,
    ) {
        let mut cookie_buf = [0u8; 64];
        let parsed = match self.rate_limiter.verify_packet(Some(origin.rl_ip), raw, &mut cookie_buf)
        {
            Ok(pkt) => pkt,
            Err(TunnResult::WriteToNetwork(cookie)) => {
                push_reply(&mut rx.replies, origin.from, origin.relay, cookie);
                return;
            }
            Err(_) => return,
        };
        let Some(peer_idx) = self.locate_wg_peer(&parsed) else { return };
        let Some(peer) = self.peers.get(peer_idx) else { return };
        // 空的数据包（心跳）只有对方发得出来。“请带上凭据再来”的回执不算：
        // 路上的人知道我们的公钥就能造一个，不能因此把对方的地址改成他的。
        let proves = matches!(parsed, Packet::PacketData(_));

        let authenticated = self.decapsulate_peer(peer, &origin, (raw, proves), dec_buf, rx, now);
        if authenticated {
            self.on_authenticated_rx(peer_idx, origin.from, origin.relay, rx, now);
        }
    }

    fn decapsulate_peer(
        &self,
        peer: &PeerRuntime,
        origin: &WgOrigin,
        (raw, proves): (&[u8], bool),
        dec_buf: &mut [u8],
        rx: &mut RxScratch,
        now: Instant,
    ) -> bool {
        let (from, via_relay) = (origin.from, origin.relay);
        let (peer_idx, direct_from) = (peer.cfg.idx, via_relay.is_none().then_some(from));
        let mut authenticated = false;
        let mut guard = peer.lock_tunn();
        let tunn = peer.ensure_tunn(&mut guard, self.config.private.bytes(), &self.unthrottled_rl);
        let mut first = true;
        loop {
            let inp = if first {
                first = false;
                raw
            } else {
                &[]
            };
            match tunn.decapsulate(None, inp, dec_buf) {
                TunnResult::Done => {
                    if !inp.is_empty() && proves {
                        authenticated = true;
                        self.heard(peer, 0, direct_from, now);
                    }
                    break;
                }
                TunnResult::Err(e) => {
                    if matches!(e, WireGuardError::NoCurrentSession) && peer.is_lost(now) {
                        rx.wake_peers.push(peer_idx);
                    }
                    break;
                }
                TunnResult::WriteToNetwork(out) => {
                    authenticated = true;
                    push_reply(&mut rx.replies, from, via_relay, out);
                    if raw.first() == Some(&WG_INIT) {
                        // 它来握手：它开口之前，新钥匙还不能用来发，旧钥匙它可能已经不认了。
                        peer.note_greeting(direct_from, now);
                    } else {
                        self.heard(peer, 0, direct_from, now);
                    }
                    if tunn.time_since_last_handshake().is_some() {
                        peer.mark_handshake_ready(now);
                    }
                }
                TunnResult::WriteToTunnelV4(ip_pkt, _) | TunnResult::WriteToTunnelV6(ip_pkt, _) => {
                    authenticated = true;
                    self.heard(peer, ip_pkt.len(), direct_from, now);
                    if tunn.time_since_last_handshake().is_some() {
                        peer.mark_handshake_ready(now);
                    }
                    self.deliver_decrypted_ip(peer_idx, ip_pkt, rx, now);
                    break;
                }
            }
        }
        authenticated
    }

    fn on_authenticated_rx(
        &self,
        peer_idx: usize,
        from: SocketAddr,
        via_relay: Option<RelayRoute>,
        rx: &mut RxScratch,
        now: Instant,
    ) {
        if let Some(route) = via_relay {
            if let Some(peer) = self.peers.get(peer_idx) {
                let need_probe = {
                    let mut s = peer.lock_state();
                    s.ensure_relay_route(route);
                    s.want_talk = true;
                    !peer.cfg.host && s.verified_direct.is_none()
                };
                if need_probe {
                    rx.probe_peers.push(peer_idx);
                }
            }
        } else {
            // 会合点本身不主动对客户端发 `0x41` 打洞探路（客户端直连会合点公网口，且含官方 WG 客户端）。
            if !self.config.host
                && let Some(peer) = self.peers.get(peer_idx)
                && !peer.cfg.host
            {
                let need_probe = {
                    let mut s = peer.lock_state();
                    s.probe.add_observed(from);
                    s.want_talk = true;
                    s.verified_direct.is_none()
                };
                if need_probe {
                    rx.probe_peers.push(peer_idx);
                }
            }
            if let Some(relay) = &self.relay_host
                && lock(relay).record_authenticated(peer_idx, from, now)
            {
                if let Some(mh) = &self.meet_host {
                    lock(mh).note_roster_changed();
                }
                rx.roster_dirty = true;
            }
        }
    }

    fn locate_wg_peer(&self, parsed: &Packet<'_>) -> Option<usize> {
        match parsed {
            Packet::HandshakeInit(init) => {
                let sec = StaticSecret::from(*self.config.private.bytes());
                let pubk = PublicKey::from(self.config.public);
                let half = parse_handshake_anon(&sec, &pubk, init).ok()?;
                self.config.peer_by_public(&half.peer_static_public)
            }
            Packet::HandshakeResponse(r) => self.config.peer_by_relay_id(r.receiver_idx >> 8),
            Packet::PacketCookieReply(c) => self.config.peer_by_relay_id(c.receiver_idx >> 8),
            Packet::PacketData(d) => self.config.peer_by_relay_id(d.receiver_idx >> 8),
        }
    }

    fn deliver_decrypted_ip(
        &self,
        peer_idx: usize,
        ip_pkt: &mut [u8],
        rx: &mut RxScratch,
        now: Instant,
    ) {
        let Some((src, dst)) = ip_src_dst(ip_pkt) else { return };
        if !self.config.peer_allows(peer_idx, src) {
            return;
        }
        if let Some(payload) = parse_meet_udp(ip_pkt, &self.config.addresses) {
            self.handle_meet_payload(peer_idx, payload, rx, now);
            return;
        }
        if self.config.is_own_or_shared(dst) {
            let _ = self.to_stack.try_send(BytesMut::from(&*ip_pkt));
            return;
        }
        // 官方 WireGuard 程序只认识会合点一个对端，无法与其它设备端到端加密。
        // 会合点在这里把发往其它组网对端的明文 IP 包解开后重新加密转发；
        // 这种模式会合点能看到明文，受限于官方客户端能力，仅转发组网配置内地址。
        if self.config.host
            && let Some(dst_idx) = self.config.select_peer(dst)
            && dst_idx != peer_idx
            && decrement_hop(ip_pkt)
        {
            rx.forward_l3.push((dst_idx, ip_pkt.to_vec()));
        }
    }
}

fn push_reply(
    replies: &mut Vec<(SocketAddr, Vec<u8>)>,
    from: SocketAddr,
    via_relay: Option<RelayRoute>,
    wg_pkt: &[u8],
) {
    match via_relay {
        None => replies.push((from, wg_pkt.to_vec())),
        Some(route) => {
            if let Some(framed) = frame_relay(route.relay_id, wg_pkt) {
                replies.push((from, framed));
            }
        }
    }
}

/// 为每个经会合点中转的发送方构造独立的虚拟来源 IP，用于 WireGuard Cookie 限速隔离。
fn relay_rl_ip(host_idx: usize, relay_id: u32) -> IpAddr {
    IpAddr::V6(Ipv6Addr::new(
        0xfd00,
        0,
        0,
        0,
        0,
        host_idx as u16,
        (relay_id >> 16) as u16,
        relay_id as u16,
    ))
}

pub fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}
