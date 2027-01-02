//! WireGuard 隧道：用 `boringtun::noise::Tunn` 加解密、批收批发 UDP、250ms 定时与断网自愈。
//!
//! 管：每个对端的 `Tunn` 会话、批量 UDP 收发、`reserved` 三字节填充与校验、`Pulse` 3 秒无回音重连、
//!     250ms 统一定时、以及实现 `stack::Packets` 接到用户态网络栈。
//! 不管：配置读取（在 `config`）、`Line`/`Datagrams` 对外接口（在 `mod` / `udp`）。

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::Duration;

use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use bytes::BytesMut;
use model::Dest;
use stack::{Packets, Shape, Stack};
use three::Tunnel as _;
use tokio::sync::{Mutex as AsyncMutex, Notify, mpsc};
use tokio::task::AbortHandle;
use tokio::time::{Instant, MissedTickBehavior, interval, timeout};

use super::config::{PeerConfig, WgConfig};
use crate::burst::{Bag, Burst};
use crate::pulse::Pulse;
use crate::{BoxFuture, Dial, LineError, Through, UdpWire};

/// 定时驱动 `Tunn::update_timers` 的周期。
const TICK: Duration = Duration::from_millis(250);
/// 首次或重连握手最多等多久。
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// 发了数据这么久没有回音，先在原来的套接字上重新握手，算是问一声：对端可能只是没话说。
const ASK_WAIT: Duration = Duration::from_secs(2);
/// 问了也没有回音，到这么久就重开 UDP 套接字再握手。
const RECOVER_WAIT: Duration = Duration::from_secs(3);
/// 两次重开套接字之间的最短间隔，防服务端真离线时每 250ms 刷一次新端口。
const REBIND_COOLDOWN: Duration = Duration::from_secs(3);
/// 收包出错后歇多久。
const PAUSE: Duration = Duration::from_millis(50);
/// 解密好、等着交给 `stack` 的最多有多少个包。要装得下一条连接的整个窗口（2 MB），
/// 短了的话一跑快就丢包，速度只剩三成。
const RX_QUEUE_CAP: usize = 4096;
/// WireGuard 头部和认证开销（RFC / 白皮书第 5.4.6 节：type 4 + idx 4 + cnt 8 + tag 16 = 32；握手初始化 148 字节）。
const WG_OVERHEAD: usize = 160;
/// 数据包的类型号。
const WG_DATA: u8 = 4;
const WG_INIT: u8 = 1;
/// 合法 WireGuard 数据包最小长度（4 字节类型+保留）。
const WG_MIN_HDR: usize = 4;

/// 去一个对端的 UDP 口子。
enum UdpPath {
    Own(Burst, SocketAddr),
    /// 从另一条线路里穿过去。
    Over(Through),
}

impl UdpPath {
    async fn open(dial: &dyn Dial, endpoint: &Dest) -> io::Result<Self> {
        let server = dial.locate(endpoint).await?;
        Ok(match dial.udp_wire(&server)? {
            UdpWire::Own(socket, to) => Self::Own(Burst::new(socket)?, to),
            UdpWire::Over(through) => Self::Over(through),
        })
    }

    async fn send(&self, packets: &[Vec<u8>]) {
        match self {
            Self::Own(burst, to) => burst.send(*to, packets).await,
            Self::Over(through) => {
                for packet in packets {
                    if through.room().await.is_err() {
                        return;
                    }
                    let _ = through.try_send(packet);
                }
            }
        }
    }

    /// 收一批，一个一个交给 `see`。中途丢下不会丢包。
    async fn recv(&self, bag: &mut Bag, mut see: impl FnMut(&mut [u8])) -> io::Result<()> {
        match self {
            Self::Own(burst, _) => {
                burst.recv(bag).await?;
                bag.each(|_, packet| see(packet));
            }
            Self::Over(through) => see(&mut BytesMut::from(through.recv().await?)),
        }
        Ok(())
    }
}

/// 单个 WireGuard 对端的运行状态。
pub struct PeerRuntime {
    pub cfg: PeerConfig,
    idx: usize,
    path: Mutex<Arc<UdpPath>>,
    tunn: Mutex<Tunn>,
    pub pulse: Pulse,
    started: AtomicBool,
    handshake_ok: AtomicBool,
    waiters: AtomicUsize,
    handshake_notify: Notify,
    sock_notify: Notify,
    rebind_lock: AsyncMutex<()>,
    last_rebind: Mutex<Option<Instant>>,
    /// 这一轮没回音，问过了没有。
    asked: AtomicBool,
    /// 断过，还没听到回音。一听到就叫 `back`。
    lost: AtomicBool,
    back: Arc<Notify>,
}

impl PeerRuntime {
    async fn new(
        idx: usize,
        cfg: PeerConfig,
        private: &[u8; 32],
        dial: &dyn Dial,
        back: Arc<Notify>,
    ) -> Result<Self, LineError> {
        let path = Arc::new(UdpPath::open(dial, &cfg.endpoint).await.map_err(LineError::dial)?);
        let tunn = build_tunn(private, &cfg, (idx as u32).wrapping_add(1));
        Ok(Self {
            cfg,
            idx,
            path: Mutex::new(path),
            tunn: Mutex::new(tunn),
            pulse: Pulse::new(),
            started: AtomicBool::new(false),
            handshake_ok: AtomicBool::new(false),
            waiters: AtomicUsize::new(0),
            handshake_notify: Notify::new(),
            sock_notify: Notify::new(),
            rebind_lock: AsyncMutex::new(()),
            last_rebind: Mutex::new(None),
            asked: AtomicBool::new(false),
            lost: AtomicBool::new(false),
            back,
        })
    }

    /// 收到了它的回音。
    fn heard(&self) {
        self.pulse.got();
        if self.lost.swap(false, Ordering::Relaxed) {
            self.back.notify_one();
        }
    }

    fn current_path(&self) -> Arc<UdpPath> {
        lock(&self.path).clone()
    }

    /// 等这个对端完成握手，最多 10 秒。首次调用才发握手初始化。
    pub async fn ensure_ready(&self, reserved: [u8; 3]) -> Result<(), LineError> {
        if self.handshake_ok.load(Ordering::Acquire) {
            return Ok(());
        }
        self.started.store(true, Ordering::Release);
        struct WaitGuard<'a>(&'a AtomicUsize);
        impl Drop for WaitGuard<'_> {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::AcqRel);
            }
        }
        self.waiters.fetch_add(1, Ordering::AcqRel);
        let _guard = WaitGuard(&self.waiters);

        let init = {
            let mut tunn = lock(&self.tunn);
            let mut dst = vec![0u8; 256];
            match tunn.format_handshake_initiation(&mut dst, false) {
                TunnResult::WriteToNetwork(pkt) => {
                    apply_reserved(pkt, reserved);
                    Some(pkt.to_vec())
                }
                _ => None,
            }
        };
        if let Some(pkt) = init {
            self.pulse.sent();
            self.current_path().send(&[pkt]).await;
        }
        let wait = async {
            loop {
                let notified = self.handshake_notify.notified();
                if self.handshake_ok.load(Ordering::Acquire) {
                    return;
                }
                notified.await;
            }
        };
        timeout(HANDSHAKE_TIMEOUT, wait).await.map_err(|_| LineError::Timeout)
    }

    /// 重新握手。旧会话留着接着用：对端还认它时，这当中发的包一个都不会丢。
    async fn greet(&self, reserved: [u8; 3]) {
        self.lost.store(true, Ordering::Relaxed);
        let mut dst = [0; 256];
        let init = match lock(&self.tunn).format_handshake_initiation(&mut dst, true) {
            TunnResult::WriteToNetwork(pkt) => {
                apply_reserved(pkt, reserved);
                pkt.to_vec()
            }
            _ => return,
        };
        self.current_path().send(&[init]).await;
    }

    /// 3 秒没收到任何已认证回音时：重解析地址、重开本机 UDP 套接字、重新握手。
    async fn rebind(&self, dial: &dyn Dial, reserved: [u8; 3]) {
        let _guard = self.rebind_lock.lock().await;
        if self.pulse.waiting() < RECOVER_WAIT {
            return;
        }
        let now = Instant::now();
        if lock(&self.last_rebind)
            .is_some_and(|t| now.saturating_duration_since(t) < REBIND_COOLDOWN)
        {
            return;
        }
        *lock(&self.last_rebind) = Some(now);
        self.reopen(dial, reserved).await;
    }

    /// 重新查地址、换一个本机套接字、重新握手。隧道里的连接不受影响。
    async fn reopen(&self, dial: &dyn Dial, reserved: [u8; 3]) {
        let Ok(new_path) = UdpPath::open(dial, &self.cfg.endpoint).await else { return };
        *lock(&self.path) = Arc::new(new_path);
        self.sock_notify.notify_one();

        // 清掉等待计时：只有在后续真的继续发数据（或重连中）时才会再次触发重开，闲着不刷端口。
        self.pulse.got();
        self.greet(reserved).await;
    }
}

/// 实现 `stack::Packets`：把网络栈和多个 WireGuard 对端接在一起。
pub struct WgPackets {
    pub config: Arc<WgConfig>,
    pub peers: Vec<Arc<PeerRuntime>>,
    rx_chan: AsyncMutex<mpsc::Receiver<BytesMut>>,
    closed: AtomicBool,
}

impl Packets for WgPackets {
    fn recv<'a>(&'a self, into: &'a mut Vec<BytesMut>) -> BoxFuture<'a, std::io::Result<()>> {
        Box::pin(async move {
            let mut rx = self.rx_chan.lock().await;
            let Some(first) = rx.recv().await else {
                return Err(std::io::ErrorKind::BrokenPipe.into());
            };
            into.push(first);
            while into.len() < 64 {
                let Ok(pkt) = rx.try_recv() else { break };
                into.push(pkt);
            }
            Ok(())
        })
    }

    fn send<'a>(&'a self, from: &'a mut Vec<BytesMut>) -> BoxFuture<'a, std::io::Result<()>> {
        Box::pin(async move {
            if self.closed.load(Ordering::Acquire) {
                from.clear();
                return Err(std::io::ErrorKind::BrokenPipe.into());
            }
            let raw = std::mem::take(from);
            let mut grouped: Vec<Vec<Vec<u8>>> = vec![Vec::new(); self.peers.len()];
            let mut scratch = vec![0u8; usize::from(self.config.mtu) + WG_OVERHEAD];
            for pkt in raw {
                let Some(dst) = ip_dst(&pkt) else { continue };
                let Some(peer_idx) = self.config.select_peer(dst) else { continue };
                let Some(peer) = self.peers.get(peer_idx) else { continue };
                peer.started.store(true, Ordering::Release);
                let needed = pkt.len() + WG_OVERHEAD;
                if scratch.len() < needed {
                    scratch.resize(needed, 0);
                }
                let mut queued = false;
                let out_pkt = {
                    let mut tunn = lock(&peer.tunn);
                    match tunn.encapsulate(&pkt, &mut scratch) {
                        TunnResult::WriteToNetwork(out) => {
                            apply_reserved(out, self.config.reserved);
                            Some(out.to_vec())
                        }
                        TunnResult::Done => {
                            queued = true;
                            None
                        }
                        _ => None,
                    }
                };
                if let Some(out_pkt) = out_pkt
                    && let Some(bucket) = grouped.get_mut(peer_idx)
                {
                    peer.pulse.sent();
                    bucket.push(out_pkt);
                } else if queued {
                    peer.pulse.sent();
                }
            }
            for (peer, pkts) in self.peers.iter().zip(grouped) {
                if !pkts.is_empty() {
                    peer.current_path().send(&pkts).await;
                }
            }
            Ok(())
        })
    }
}

/// 正在运行的完整 WireGuard 隧道：丢弃时停止全部后台任务和网络栈。
pub struct Tunnel {
    pub stack: Stack,
    pub wg: Arc<WgPackets>,
    dial: Arc<dyn Dial>,
    tasks: Vec<AbortHandle>,
}

impl Tunnel {
    pub async fn start(config: Arc<WgConfig>, dial: Arc<dyn Dial>) -> Result<Arc<Self>, LineError> {
        let mut peers = Vec::with_capacity(config.peers.len());
        let back = Arc::new(Notify::new());
        for (idx, p) in config.peers.iter().enumerate() {
            let cfg = PeerConfig {
                public: p.public,
                preshared: p
                    .preshared
                    .as_ref()
                    .map(|k| super::config::WipeKey::from_bytes(*k.bytes())),
                allowed: p.allowed.clone(),
                endpoint: p.endpoint.clone(),
                keepalive: p.keepalive,
            };
            let key = config.private.bytes();
            let peer = PeerRuntime::new(idx, cfg, key, &*dial, back.clone()).await?;
            peers.push(Arc::new(peer));
        }

        let (rx_tx, rx_rx) = mpsc::channel(RX_QUEUE_CAP);
        let wg = Arc::new(WgPackets {
            config: config.clone(),
            peers: peers.clone(),
            rx_chan: AsyncMutex::new(rx_rx),
            closed: AtomicBool::new(false),
        });
        let shape = Shape {
            own: config.addresses.clone(),
            mtu: config.mtu,
            accept: false,
            connections: 4096,
        };
        let (stack, _arrivals) = Stack::start(shape, wg.clone());

        let mut tasks = Vec::with_capacity(peers.len() + 1);
        for peer in &peers {
            let h = tokio::spawn(peer_rx_loop(peer.clone(), config.clone(), rx_tx.clone()));
            tasks.push(h.abort_handle());
        }
        let timer = tokio::spawn(timer_loop(peers, config, dial.clone()));
        tasks.push(timer.abort_handle());
        let hurry = tokio::spawn({
            let stack = stack.clone();
            async move {
                loop {
                    back.notified().await;
                    stack.hurry(|_| true);
                }
            }
        });
        tasks.push(hurry.abort_handle());
        Ok(Arc::new(Self { stack, wg, dial, tasks }))
    }

    pub async fn ensure_peer(&self, idx: usize) -> Result<(), LineError> {
        let peer = self.wg.peers.get(idx).ok_or(LineError::Target)?;
        peer.ensure_ready(self.wg.config.reserved).await
    }

    /// 网络换了：还没用过的对端不用管，用着的都搬到新网络上。
    pub async fn moved(&self) {
        for peer in &self.wg.peers {
            if peer.started.load(Ordering::Acquire) {
                let _guard = peer.rebind_lock.lock().await;
                peer.reopen(&*self.dial, self.wg.config.reserved).await;
            }
        }
    }

    pub fn close(&self) {
        self.wg.closed.store(true, Ordering::Release);
        for h in &self.tasks {
            h.abort();
        }
    }
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        self.close();
    }
}

async fn peer_rx_loop(
    peer: Arc<PeerRuntime>,
    config: Arc<WgConfig>,
    to_stack: mpsc::Sender<BytesMut>,
) {
    let mut bag = Bag::default();
    let mut dec_buf = vec![0u8; usize::from(config.mtu).saturating_add(WG_OVERHEAD).max(2048)];
    let mut replies: Vec<Vec<u8>> = Vec::new();

    loop {
        let path = peer.current_path();
        replies.clear();
        let see = |raw: &mut [u8]| {
            if strip_reserved(raw, config.reserved) {
                process_udp_packet(&peer, &config, raw, &mut dec_buf, &mut replies, &to_stack);
            }
        };
        tokio::select! {
            biased;
            _ = peer.sock_notify.notified() => continue,
            res = path.recv(&mut bag, see) => if res.is_err() {
                // 网卡没了会一直出错，歇一下，别空转。换好套接字时上面那条会叫醒。
                tokio::time::sleep(PAUSE).await;
                continue;
            }
        }
        if !replies.is_empty() {
            path.send(&replies).await;
        }
    }
}

fn process_udp_packet(
    peer: &PeerRuntime,
    config: &WgConfig,
    raw: &[u8],
    dec_buf: &mut [u8],
    replies: &mut Vec<Vec<u8>>,
    to_stack: &mpsc::Sender<BytesMut>,
) {
    let mut tunn = lock(&peer.tunn);
    let mut first = true;
    loop {
        let input = if first {
            first = false;
            raw
        } else {
            &[]
        };
        match tunn.decapsulate(None, input, dec_buf) {
            TunnResult::Done => {
                // 空的数据包（心跳）算有回音。“请带上凭据再来”的回执不算：路上的人也造得出来。
                if input.first() == Some(&WG_DATA) {
                    peer.heard();
                }
                break;
            }
            TunnResult::Err(_) => break,
            TunnResult::WriteToNetwork(out) => {
                apply_reserved(out, config.reserved);
                replies.push(out.to_vec());
                if raw.first() == Some(&WG_INIT) {
                    // 它来握手：它开口之前，新钥匙还不能用来发，别急着重发。
                    peer.pulse.got();
                } else {
                    peer.heard();
                }
                if tunn.time_since_last_handshake().is_some() {
                    peer.handshake_ok.store(true, Ordering::Release);
                    peer.handshake_notify.notify_waiters();
                }
                // `boringtun` 约定：返回 WriteToNetwork 时继续喂空切片排空排队包。
            }
            TunnResult::WriteToTunnelV4(pkt, src) => {
                peer.heard();
                if config.peer_allows(peer.idx, IpAddr::V4(src)) {
                    let _ = to_stack.try_send(BytesMut::from(&*pkt));
                }
                break;
            }
            TunnResult::WriteToTunnelV6(pkt, src) => {
                peer.heard();
                if config.peer_allows(peer.idx, IpAddr::V6(src)) {
                    let _ = to_stack.try_send(BytesMut::from(&*pkt));
                }
                break;
            }
        }
    }
}

async fn timer_loop(peers: Vec<Arc<PeerRuntime>>, config: Arc<WgConfig>, dial: Arc<dyn Dial>) {
    let mut tick = interval(TICK);
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut scratch = vec![0u8; 256];
    loop {
        tick.tick().await;
        for peer in &peers {
            let waiting = peer.pulse.waiting();
            if waiting < ASK_WAIT {
                peer.asked.store(false, Ordering::Relaxed);
            } else if waiting >= RECOVER_WAIT {
                peer.rebind(&*dial, config.reserved).await;
                continue;
            } else if !peer.asked.swap(true, Ordering::Relaxed) {
                peer.greet(config.reserved).await;
                continue;
            }
            // 闲着没用过且没写 keepalive，或握手没成且既无人等待也没有未回音流量时，不主动发包。
            let active = peer.handshake_ok.load(Ordering::Acquire)
                || peer.waiters.load(Ordering::Acquire) > 0
                || peer.cfg.keepalive.is_some()
                || peer.pulse.waiting() > Duration::ZERO;
            if !peer.started.load(Ordering::Acquire) && peer.cfg.keepalive.is_none() || !active {
                continue;
            }
            let out = {
                let mut tunn = lock(&peer.tunn);
                match tunn.update_timers(&mut scratch) {
                    TunnResult::WriteToNetwork(pkt) => {
                        apply_reserved(pkt, config.reserved);
                        Some(pkt.to_vec())
                    }
                    TunnResult::Err(_) => {
                        peer.handshake_ok.store(false, Ordering::Release);
                        None
                    }
                    _ => None,
                }
            };
            if let Some(pkt) = out {
                peer.current_path().send(&[pkt]).await;
            }
        }
    }
}

fn build_tunn(private: &[u8; 32], cfg: &PeerConfig, index: u32) -> Tunn {
    let secret = StaticSecret::from(*private);
    let public = PublicKey::from(cfg.public);
    let psk = cfg.preshared.as_ref().map(|k| *k.bytes());
    Tunn::new(secret, public, psk, cfg.keepalive, index, None)
}

pub fn apply_reserved(pkt: &mut [u8], reserved: [u8; 3]) {
    if let Some(slot) = pkt.get_mut(1..WG_MIN_HDR) {
        slot.copy_from_slice(&reserved);
    }
}

/// 校验并清零 WireGuard 头里的 3 字节 reserved（boringtun 要求 [1..4] 为 0 才认类型）。
pub fn strip_reserved(pkt: &mut [u8], reserved: [u8; 3]) -> bool {
    let Some(slot) = pkt.get_mut(1..WG_MIN_HDR) else {
        return false;
    };
    if slot != reserved && slot != [0, 0, 0] {
        return false;
    }
    slot.copy_from_slice(&[0, 0, 0]);
    true
}

fn ip_dst(pkt: &[u8]) -> Option<IpAddr> {
    match pkt.first()? >> 4 {
        4 => pkt.get(16..20)?.first_chunk::<4>().map(|&b| IpAddr::V4(Ipv4Addr::from(b))),
        6 => pkt.get(24..40)?.first_chunk::<16>().map(|&b| IpAddr::V6(Ipv6Addr::from(b))),
        _ => None,
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// 乱数据入口：把任意字节当成从网络收到的 UDP 包交给 WireGuard 解包。
pub fn fuzz(data: &[u8]) {
    static KEYS: OnceLock<([u8; 32], [u8; 32])> = OnceLock::new();
    let &(priv_b, pub_b) = KEYS.get_or_init(|| {
        let a = StaticSecret::from([7u8; 32]);
        let b = StaticSecret::from([9u8; 32]);
        (a.to_bytes(), PublicKey::from(&b).to_bytes())
    });
    let mut tunn =
        Tunn::new(StaticSecret::from(priv_b), PublicKey::from(pub_b), None, None, 1, None);
    let mut input = data.to_vec();
    let _ = strip_reserved(&mut input, [1, 2, 3]);
    let mut out = vec![0u8; data.len().max(256) + WG_OVERHEAD];
    let _ = tunn.decapsulate(None, &input, &mut out);
}
