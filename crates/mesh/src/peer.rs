//! 单个对端的加密隧道状态、活跃计时、选路快照与统计计数。
//!
//! 管：每台对端独立的 `boringtun::noise::Tunn`、握手等待唤醒、直连/中转去向管理、
//!     活跃度与无回音计时，以及给界面展示的 `PeerView`。
//! 不管：全局收包分发、会合名单解析与探路报文编解码。

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use boringtun::noise::rate_limiter::RateLimiter;
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use tokio::sync::Notify;
use tokio::time::Instant;

use crate::config::{Key32, PeerConfig};
use crate::probe::ProbePeer;
use crate::probe_wire::ProbeKey;
use crate::socket::Reach;
use crate::{Path, PeerView};

/// 对方的域名还没查到，隔多久再查一次。
const RESOLVE_RETRY: Duration = Duration::from_secs(5);
/// 查到过、但一直没有回音的，隔多久再查一次：可能换了地址。
const RESOLVE_AGAIN: Duration = Duration::from_secs(30);
/// 多久没有回音才算“一直”。
const SILENT: Duration = Duration::from_secs(5);

/// 挂钟心跳：参考 `line::pulse`，用系统时间发现电脑休眠后醒来的时间跳变。
pub struct WallPulse {
    asked: AtomicU64,
}

impl WallPulse {
    pub fn new() -> Self {
        Self { asked: AtomicU64::new(0) }
    }

    pub fn sent(&self) {
        if self.asked.load(Ordering::Relaxed) == 0 {
            self.asked.store(wall_ms(), Ordering::Relaxed);
        }
    }

    pub fn got(&self) {
        self.asked.store(0, Ordering::Relaxed);
    }

    pub fn waiting(&self) -> Duration {
        match self.asked.load(Ordering::Relaxed) {
            0 => Duration::ZERO,
            at => Duration::from_millis(wall_ms().saturating_sub(at)),
        }
    }
}

/// 现在的钟点，毫秒。
pub fn wall_ms() -> u64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    u64::try_from(now.as_millis()).unwrap_or(0)
}

/// 发了数据这么久没有回音先发一次握手试探。
const ASK_REKEY_WAIT: Duration = Duration::from_secs(2);
/// 持续无回音时每隔多久再试一次握手。刚断时问得勤，好尽快接上；断久了就问得稀一点。
const ASK_REKEY_REPEAT: Duration = Duration::from_secs(2);
const ASK_REKEY_RARELY: Duration = Duration::from_secs(5);
const LONG_SILENT: Duration = Duration::from_secs(20);
/// 这么久没有回音，里面的连接就已经在越等越久地重发了，路通了要叫它们马上再发。
const LOST: Duration = Duration::from_secs(1);

/// 单个对端的数据包发送方式。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendTarget {
    /// 直接发往对端外层地址。
    Direct(SocketAddr),
    /// 经由指定会合点转发（`0x40` + 3 字节编号）。
    Relayed { host_idx: usize, relay_id: u32 },
}

/// 经某台会合点到达该对端的中转路由信息。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelayRoute {
    pub host_idx: usize,
    pub relay_id: u32,
}

/// 探路验证通过的直连地址与测得延迟。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedDirect {
    pub addr: SocketAddr,
    pub rtt: Duration,
    pub is_lan: bool,
}

/// 单个对端的运行态（不含大块密钥材料）。
pub struct PeerState {
    /// 由配置 `endpoint` 解析出来的固定地址。
    pub static_addr: Option<SocketAddr>,
    /// 最近一次收到此对端已认证直连 WireGuard 包的外层来源地址。
    pub authenticated_addr: Option<SocketAddr>,
    /// 经探路验证通过的当前直连地址。
    pub verified_direct: Option<VerifiedDirect>,
    /// 会合点告知的在线中转路由（最多两台会合点）。
    pub relays: Vec<RelayRoute>,
    /// 当前是否处于需要通信/保活状态。
    pub want_talk: bool,
    /// 最近一次收到此对端任意已认证包的时间。
    pub last_heard: Option<Instant>,
    /// 最近一次向此对端发业务数据的时间。
    pub last_data_tx: Option<Instant>,
    /// 发了业务数据后等待回音的起点；收到任意已认证包或探路回复后清零。
    pub unanswered_since: Option<Instant>,
    /// 上次因无回音主动重发握手试探的时间。
    pub last_rekey_ask: Option<Instant>,
    /// 从什么时候起，发了数据却没收到过它加密的东西。探路的回音不算：那只说明路是通的，
    /// 它重启过的话，我们手里的会话已经作废了。
    pub session_silent_since: Option<Instant>,
    /// 上次去查它的域名是什么时候。
    pub resolved_at: Option<Instant>,
    /// 最近测得的往返时间。
    pub delay: Option<Duration>,
    /// 会话建立完成时的时间，用于统计与超时判定。
    pub session_at: Option<Instant>,
    /// 直连探路状态与候选地址表。
    pub probe: ProbePeer,
    /// 专用探路 AEAD 上下文（受 `state` 锁保护，无需额外加锁）。
    pub probe_key: Option<ProbeKey>,
}

impl PeerState {
    fn new(probe_key: Option<ProbeKey>) -> Self {
        Self {
            static_addr: None,
            authenticated_addr: None,
            verified_direct: None,
            relays: Vec::new(),
            want_talk: false,
            last_heard: None,
            last_data_tx: None,
            unanswered_since: None,
            last_rekey_ask: None,
            session_silent_since: None,
            resolved_at: None,
            delay: None,
            session_at: None,
            probe: ProbePeer::new(),
            probe_key,
        }
    }

    /// 更新某台会合点报告的该对端中转路由；`relay_id == None` 表示该会合点报告其已离线。
    pub fn set_relay_route(&mut self, host_idx: usize, relay_id: Option<u32>) {
        self.relays.retain(|r| r.host_idx != host_idx);
        if let Some(id) = relay_id {
            self.relays.push(RelayRoute { host_idx, relay_id: id });
        }
    }

    /// 若尚无该会合点的中转路由，记下收到中转包时自带的路由，避免名单还没到就无法回包。
    pub fn ensure_relay_route(&mut self, route: RelayRoute) {
        if let Some(existing) = self.relays.iter_mut().find(|r| r.host_idx == route.host_idx) {
            existing.relay_id = route.relay_id;
        } else {
            self.relays.push(route);
        }
    }

    /// 这个地址是不是它的：从这里来过，或者我们正往这里探。
    pub fn knows(&self, addr: SocketAddr) -> bool {
        self.authenticated_addr == Some(addr) || self.probe.knows(addr)
    }

    /// 现在走的这条路，发了东西好一阵没有回音。
    pub fn is_unanswered(&self, now: Instant) -> bool {
        self.unanswered_since.is_some_and(|t| now.saturating_duration_since(t) >= LOST)
    }

    /// 该探就探一轮。
    pub fn discover(&mut self, reach: Reach, now: Instant) -> Vec<(SocketAddr, Vec<u8>)> {
        let Some(key) = self.probe_key.as_mut() else { return Vec::new() };
        self.probe.trigger_discovery(reach, key, now)
    }

    /// 一直没有回音，该不该再握一次手。该的话，里面是经哪台会合点中转的（直连就没有）。
    fn ask_again(&mut self, every: Duration, now: Instant) -> Option<Option<usize>> {
        if self.last_rekey_ask.is_some_and(|t| now.saturating_duration_since(t) < every) {
            return None;
        }
        self.last_rekey_ask = Some(now);
        let relayed = self.verified_direct.is_none().then(|| self.relays.first());
        Some(relayed.flatten().map(|r| r.host_idx))
    }

    /// 选出当前发送目标：优先已验证直连 -> 会合点中转 -> 已认证直连来源 -> 写死地址。
    pub fn send_target(&self, is_host: bool) -> Option<SendTarget> {
        if let Some(d) = self.verified_direct {
            return Some(SendTarget::Direct(d.addr));
        }
        if !is_host && let Some(r) = self.relays.first().copied() {
            return Some(SendTarget::Relayed { host_idx: r.host_idx, relay_id: r.relay_id });
        }
        if let Some(addr) = self.authenticated_addr {
            return Some(SendTarget::Direct(addr));
        }
        self.static_addr.map(SendTarget::Direct)
    }
}

/// 一台对端的完整运行时：每台对端独立持锁，加解密互不阻塞；`Tunn` 懒创建，空闲对端极省内存。
pub struct PeerRuntime {
    pub cfg: PeerConfig,
    pub tunn: std::sync::Mutex<Option<Box<Tunn>>>,
    pub state: std::sync::Mutex<PeerState>,
    /// 结合系统挂钟发现电脑休眠醒来。
    pub pulse: WallPulse,
    pub handshake_ok: AtomicBool,
    pub waiters: AtomicUsize,
    pub handshake_notify: Notify,
    pub sent_bytes: AtomicU64,
    pub recv_bytes: AtomicU64,
}

impl PeerRuntime {
    pub fn new(cfg: PeerConfig, own_private: &[u8; 32], own_public: &[u8; 32]) -> Self {
        let psk = cfg.preshared.as_ref().map(Key32::bytes);
        let probe_key = ProbeKey::derive(own_private, own_public, &cfg.public, psk);
        let mut state = PeerState::new(probe_key);
        // 写的是地址、不是域名的，不用查，一开始就能用。
        if let Some((ip, port)) = cfg.endpoint.as_ref().and_then(|e| Some((e.host.ip()?, e.port))) {
            let at = SocketAddr::new(ip, port);
            state.static_addr = Some(at);
            state.probe.add_static(at);
        }
        Self {
            cfg,
            tunn: std::sync::Mutex::new(None),
            state: std::sync::Mutex::new(state),
            pulse: WallPulse::new(),
            handshake_ok: AtomicBool::new(false),
            waiters: AtomicUsize::new(0),
            handshake_notify: Notify::new(),
            sent_bytes: AtomicU64::new(0),
            recv_bytes: AtomicU64::new(0),
        }
    }

    pub fn lock_tunn(&self) -> std::sync::MutexGuard<'_, Option<Box<Tunn>>> {
        self.tunn.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// 懒创建并返回该对端的 `boringtun::noise::Tunn`，避免空闲对端预先占用约 11 KiB 会话表。
    pub fn ensure_tunn<'a>(
        &self,
        slot: &'a mut Option<Box<Tunn>>,
        own_private: &[u8; 32],
        unthrottled_rl: &Arc<RateLimiter>,
    ) -> &'a mut Tunn {
        slot.get_or_insert_with(|| {
            let secret = StaticSecret::from(*own_private);
            let public = PublicKey::from(self.cfg.public);
            let psk = self.cfg.preshared.as_ref().map(|k| *k.bytes());
            // 传入 `relay_id`（从 1 开始）作为 boringtun 的 peer index，收到包时用 `receiver_idx >> 8` 精确反查。
            // 不设 persistent_keepalive：普通设备空闲完全静默，会合点由我们自己的 25 秒会合保活驱动。
            Box::new(Tunn::new(
                secret,
                public,
                psk,
                None,
                self.cfg.relay_id,
                Some(unthrottled_rl.clone()),
            ))
        })
    }

    pub fn lock_state(&self) -> std::sync::MutexGuard<'_, PeerState> {
        self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// 标记已发出一份报文；仅在期望对方有回音（业务数据、报到、名单）时启动无回音计时。
    pub fn note_tx(&self, payload_len: usize, expect_reply: bool, now: Instant) {
        self.sent_bytes.fetch_add(payload_len as u64, Ordering::Relaxed);
        if expect_reply {
            self.pulse.sent();
        }
        let mut s = self.lock_state();
        if payload_len > 0 && expect_reply {
            s.want_talk = true;
            s.last_data_tx = Some(now);
        }
        if expect_reply && s.unanswered_since.is_none() {
            s.unanswered_since = Some(now);
        }
        if expect_reply {
            s.session_silent_since.get_or_insert(now);
        }
    }

    /// 标记收到了已通过密码验证的报文；仅当与当前发包路径一致（直连收直连、中转收中转）时
    /// 才清零无回音计时，避免对端已退回中转时冲掉本端对死直连路径的 3 秒回退检测。
    ///
    /// 返回真：断了一阵，刚刚又通了。
    pub fn note_rx(&self, bytes: usize, direct_from: Option<SocketAddr>, now: Instant) -> bool {
        self.recv_bytes.fetch_add(bytes as u64, Ordering::Relaxed);
        self.note_greeting(direct_from, now);
        let silent = self.lock_state().session_silent_since.take();
        silent.is_some_and(|t| now.saturating_duration_since(t) >= LOST)
    }

    /// 它来握手了：路是通的，会话通不通还要等它用新钥匙说话。
    pub fn note_greeting(&self, direct_from: Option<SocketAddr>, now: Instant) {
        let mut s = self.lock_state();
        s.last_heard = Some(now);
        let path_alive = match (s.verified_direct, direct_from) {
            (Some(cur), Some(from)) => cur.addr == from,
            (Some(_), None) => false,
            (None, _) => true,
        };
        if path_alive {
            self.pulse.got();
            s.unanswered_since = None;
            s.last_rekey_ask = None;
        }
        if let Some(addr) = direct_from {
            s.authenticated_addr = Some(addr);
        }
    }

    /// 距离头一次发包未收到回音过去了多久，同时兼顾模拟时钟和挂钟睡眠跳变。
    pub fn waiting(&self, now: Instant) -> Duration {
        let mono = self
            .lock_state()
            .unanswered_since
            .map_or(Duration::ZERO, |t| now.saturating_duration_since(t));
        if mono.is_zero() { Duration::ZERO } else { mono.max(self.pulse.waiting()) }
    }

    /// 一直没有收到它加密的东西，该不该再握一次手。该的话，里面是经哪台会合点中转的。
    pub fn ask_again(&self, now: Instant) -> Option<Option<usize>> {
        let mut s = self.lock_state();
        let since = s.session_silent_since?;
        let silent = now.saturating_duration_since(since);
        if silent < ASK_REKEY_WAIT {
            return None;
        }
        s.ask_again(if silent < LONG_SILENT { ASK_REKEY_REPEAT } else { ASK_REKEY_RARELY }, now)
    }

    /// 收到一个不认得的会话的数据：多半是本机重启过，它还不知道。找得到它的话就主动握一次手。
    pub fn is_lost(&self, now: Instant) -> bool {
        let mut s = self.lock_state();
        s.send_target(self.cfg.host).is_some() && s.ask_again(ASK_REKEY_REPEAT, now).is_some()
    }

    pub fn send_target(&self) -> Option<SendTarget> {
        self.lock_state().send_target(self.cfg.host)
    }

    pub fn set_static_addr(&self, addr: SocketAddr) {
        let mut s = self.lock_state();
        s.static_addr = Some(addr);
        s.probe.add_static(addr);
    }

    /// 该不该（再）去查它的域名：还不知道地址，或者好一阵没有回音，可能换了地址。
    pub fn resolve_due(&self, waiting: Duration, now: Instant) -> bool {
        if self.cfg.endpoint.is_none() {
            return false;
        }
        let mut s = self.lock_state();
        let (need, rest) = match s.static_addr {
            None => (true, RESOLVE_RETRY),
            Some(_) => (waiting >= SILENT, RESOLVE_AGAIN),
        };
        let rested = s.resolved_at.is_none_or(|t| now.saturating_duration_since(t) >= rest);
        let due = need && rested;
        if due {
            s.resolved_at = Some(now);
        }
        due
    }

    /// 构造一次 WireGuard 握手初始化包。
    pub fn make_handshake_init(
        &self,
        force: bool,
        own_private: &[u8; 32],
        unthrottled_rl: &Arc<RateLimiter>,
    ) -> Option<Vec<u8>> {
        let mut dst = [0u8; 256];
        let mut guard = self.lock_tunn();
        let tunn = self.ensure_tunn(&mut guard, own_private, unthrottled_rl);
        match tunn.format_handshake_initiation(&mut dst, force) {
            TunnResult::WriteToNetwork(pkt) => Some(pkt.to_vec()),
            _ => None,
        }
    }

    /// 握手完成时唤醒所有等待该对端的 `open`/`datagrams` 调用者。
    pub fn mark_handshake_ready(&self, now: Instant) {
        if !self.handshake_ok.swap(true, Ordering::AcqRel) {
            tracing::debug!("组网：{} 连上了", self.cfg.name);
        }
        self.lock_state().session_at = Some(now);
        self.handshake_notify.notify_waiters();
    }

    pub fn view(&self, now: Instant) -> PeerView {
        let s = self.lock_state();
        let hs = self.handshake_ok.load(Ordering::Acquire);
        let path = if s.verified_direct.is_some() {
            Path::Direct
        } else if !self.cfg.host && !s.relays.is_empty() && hs {
            Path::Relayed
        } else if hs && (s.authenticated_addr.is_some() || s.static_addr.is_some()) {
            Path::Direct
        } else {
            Path::Down
        };
        PeerView {
            name: self.cfg.name.clone(),
            path,
            heard: s.last_heard.map(|t| now.saturating_duration_since(t)),
            delay: s.delay,
            sent: self.sent_bytes.load(Ordering::Relaxed),
            received: self.recv_bytes.load(Ordering::Relaxed),
        }
    }
}

/// 等待者计数器守卫：中途取消 future 时自动递减计数。
pub struct WaitGuard<'a>(pub &'a AtomicUsize);

impl Drop for WaitGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}
