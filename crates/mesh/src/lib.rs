//! 组网：自己的几台设备和服务器互相连通。只编进独立版。
//!
//! 管：设备之间的加密隧道、互相找到对方、能直连就直连、不能直连就请会合点转、断开自己连回来。
//! 不管：哪些端口给谁用、送到本机哪里（在 `run`）；要不要走组网（在分流规则里，组网对它来说是一条线路）。
//!
//! 组网只通组网里的地址。别处的地址一律不收、不发，不会变成绕过分流规则的出口。

mod config;
mod engine;
mod fuzz;
mod loops;
mod meet;
mod meet_wire;
mod packets;
mod peer;
mod probe;
mod probe_wire;
mod probing;
mod relay;
mod socket;
#[cfg(test)]
mod tests;

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::Duration;

use line::{BoxFuture, Datagrams, Dial, Families, Line, LineError, Stream};
use model::{Dest, MeshSpec};
use stack::{Ask, Pong, Shape, Stack};
use tokio::sync::mpsc;
use tokio::task::AbortHandle;
use tokio::time::{Instant, sleep, timeout};

pub use hello::Fuzz;
pub use socket::BindUdp;
pub use stack::{Arrival, Arrivals};

use crate::config::{MESH_MTU, MeshConfig};
use crate::engine::{CONNECT_TIMEOUT, Core};
use crate::loops::{rx_loop, timer_loop};
use crate::packets::{MeshDatagrams, MeshPackets, RX_QUEUE_CAP};
use crate::socket::{BoundUdp, MeshSocket};

/// 乱数据测试入口：每一种从网上收来的东西，以及已建立会话后再喂乱数据。
pub const FUZZ: &[Fuzz] = &[
    ("mesh-wg", fuzz::fuzz_wg_dispatch),
    ("mesh-relay", relay::fuzz_relay),
    ("mesh-meet", meet_wire::fuzz_meet),
    ("mesh-probe", probe_wire::fuzz_probe),
    ("mesh-established", fuzz::fuzz_established),
];

pub struct Parts {
    pub spec: MeshSpec,
    /// 用来查别的设备的域名。
    pub dial: Arc<dyn Dial>,
    /// 开那一个收发全部组网数据的口子。
    pub bind: BindUdp,
    /// 本机现在有哪些地址，给同一个局域网里的设备直连用。每次要用时现问。
    pub locals: Arc<dyn Fn() -> Vec<IpAddr> + Send + Sync>,
}

#[derive(Debug, thiserror::Error)]
pub enum MeshError {
    #[error("组网设置“{0}”不对")]
    Field(&'static str),
    #[error("组网的端口开不了：{0}")]
    Socket(#[from] io::Error),
}

/// 现在怎么连着的。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Path {
    /// 还没连上，或者断了。
    Down,
    /// 直连。
    Direct,
    /// 请会合点转。
    Relayed,
}

/// 一台别的设备现在怎么样，给界面看。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerView {
    pub name: Box<str>,
    pub path: Path,
    /// 上次收到它的东西是多久以前。
    pub heard: Option<Duration>,
    /// 最近一次量到的来回时间。
    pub delay: Option<Duration>,
    pub sent: u64,
    pub received: u64,
}

/// 正在跑的组网。丢掉就停，不留后台任务。
///
/// 对 `run` 来说它是一条线路：`open`、`datagrams` 只认组网里的地址，别的回 `LineError::Target`。
pub struct Mesh {
    core: Arc<Core>,
    stack: Stack,
    tasks: Mutex<Vec<AbortHandle>>,
}

impl Mesh {
    /// 开起来。别的设备连不连得上都算开成了。
    ///
    /// `Arrivals` 是别的设备来连本机，或者来连 `share` 里的网段。来源地址已经核对过，
    /// 确实是那台设备的；给不给连由 `run` 定。
    pub async fn start(parts: Parts) -> Result<(Arc<Self>, Arrivals), MeshError> {
        let config = Arc::new(MeshConfig::parse(parts.spec)?);
        let socket = MeshSocket::open(config.port, parts.bind)?;
        let (rx_tx, rx_rx) = mpsc::channel(RX_QUEUE_CAP);
        let (back, mut came_back) = mpsc::unbounded_channel();
        let core = Core::new(config.clone(), parts.dial, parts.locals, socket, rx_tx, back);
        let core = Arc::new(core);

        let packets = Arc::new(MeshPackets::new(core.clone(), rx_rx));
        let shape = Shape {
            own: config.addresses.clone(),
            mtu: MESH_MTU,
            accept: true,
            connections: 4096,
            sparing: false,
        };
        let (stack, arrivals) = Stack::start(shape, packets);

        let rx_task = tokio::spawn(rx_loop(core.clone()));
        let timer_task = tokio::spawn(timer_loop(core.clone()));
        let hurry_task = tokio::spawn({
            let stack = stack.clone();
            async move {
                while let Some(peer) = came_back.recv().await {
                    let config = config.clone();
                    stack.hurry(move |ip| config.select_peer(ip) == Some(peer));
                }
            }
        });
        let tasks = [&rx_task, &timer_task, &hurry_task].map(|t| t.abort_handle());
        let tasks = Mutex::new(tasks.into());
        Ok((Arc::new(Self { core, stack, tasks }), arrivals))
    }

    /// 本机当前实际绑定的外层 UDP 地址。
    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.core.socket.local_addr()
    }

    /// 回答 `Arrivals` 里来的数据报：装成 `from`（它当初发去的那个地址），送给 `to`。
    pub fn send_from(&self, from: SocketAddr, to: SocketAddr, data: &[u8]) -> io::Result<()> {
        self.stack.send_from(from, to, data)
    }

    pub fn peers(&self) -> Vec<PeerView> {
        let now = Instant::now();
        self.core.peers.iter().map(|p| p.view(now)).collect()
    }

    /// 关掉，等端口真的还给系统才返回。之后马上能用同一个端口再开。
    pub async fn stop(&self) {
        let socket = self.shutdown();
        let freed = async {
            while socket.strong_count() > 0 {
                sleep(Duration::from_millis(1)).await;
            }
        };
        let _ = timeout(Duration::from_secs(1), freed).await;
    }

    fn shutdown(&self) -> Weak<BoundUdp> {
        self.core.closed.store(true, Ordering::Release);
        let socket = self.core.socket.close();
        for peer in &self.core.peers {
            peer.handshake_notify.notify_waiters();
        }
        let handles =
            std::mem::take(&mut *self.tasks.lock().unwrap_or_else(PoisonError::into_inner));
        for h in handles {
            h.abort();
        }
        socket
    }
}

impl Drop for Mesh {
    fn drop(&mut self) {
        self.shutdown();
    }
}

impl Line for Mesh {
    fn open<'a>(&'a self, dest: &'a Dest) -> BoxFuture<'a, Result<Stream, LineError>> {
        Box::pin(async move {
            if self.core.closed.load(Ordering::Acquire) {
                return Err(LineError::Closed);
            }
            let ip = dest.host.ip().ok_or(LineError::Target)?;
            if !self.core.config.supports_ip(ip) {
                return Err(LineError::Target);
            }
            let peer_idx = self.core.config.select_peer(ip).ok_or(LineError::Target)?;
            let addr = SocketAddr::new(ip, dest.port);
            timeout(CONNECT_TIMEOUT, async {
                self.core.ensure_peer_ready(peer_idx).await?;
                self.stack.connect(addr).await.map_err(|e| match e.kind() {
                    io::ErrorKind::TimedOut => LineError::Timeout,
                    io::ErrorKind::BrokenPipe => LineError::Closed,
                    _ => LineError::Target,
                })
            })
            .await
            .map_err(|_| LineError::Timeout)?
        })
    }

    fn datagrams(&self) -> BoxFuture<'_, Result<Arc<dyn Datagrams>, LineError>> {
        Box::pin(async move {
            if self.core.closed.load(Ordering::Acquire) {
                return Err(LineError::Closed);
            }
            Ok(Arc::new(MeshDatagrams::open(self.core.clone(), &self.stack)?) as Arc<dyn Datagrams>)
        })
    }

    fn carries_datagrams(&self) -> bool {
        true
    }

    fn carries_pings(&self) -> bool {
        true
    }

    fn ping<'a>(&'a self, to: IpAddr, ask: &'a Ask) -> BoxFuture<'a, Result<Pong, LineError>> {
        Box::pin(async move {
            if self.core.closed.load(Ordering::Acquire) {
                return Err(LineError::Closed);
            }
            if !self.core.config.supports_ip(to) {
                return Err(LineError::Target);
            }
            let peer = self.core.config.select_peer(to).ok_or(LineError::Target)?;
            self.core.ensure_peer_ready(peer).await?;
            self.stack.ping(to, ask).await.map_err(|_| LineError::Closed)
        })
    }

    fn only_addresses(&self) -> Option<Families> {
        Some(Families {
            v4: self.core.config.own_v4.is_some(),
            v6: self.core.config.own_v6.is_some(),
        })
    }

    fn moved(&self) -> bool {
        self.core.moved_notify.notify_one();
        true
    }

    fn close(&self) {
        self.shutdown();
    }
}
