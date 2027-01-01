//! 单个 UDP 套接字的批量收发与换网重开管理。
//!
//! 管：用 `run` 给的办法打开与重开单个 UDP 套接字（IPv4、IPv6 共用）、
//!     按地址种类换算目标以及换网时安全切换套接字。成批收发在 `line::burst`。
//! 不管：具体协议解包与路由选择（在 `engine`、`relay`、`probe`）。

use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::Duration;

use line::burst::{Bag, Burst};
use socket2::SockRef;
use tokio::net::UdpSocket;
use tokio::sync::{Mutex as AsyncMutex, Notify};
use tokio::time::timeout;

/// 单个报文最大多大：容纳 MTU 1380 加上 WireGuard、中转与留白，并拒绝超大畸形包。
pub const SLOT_LEN: usize = 2048;

/// 在指定的本地端口（0 是让系统挑）开一个 UDP 套接字，最好 IPv4、IPv6 都能收发。由 `run` 给。
pub type BindUdp = Arc<dyn Fn(u16) -> io::Result<UdpSocket> + Send + Sync>;

/// 现在的套接字发得到哪种地址。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reach {
    pub v4: bool,
    pub v6: bool,
}

impl Reach {
    pub fn covers(self, to: SocketAddr) -> bool {
        if to.is_ipv4() { self.v4 } else { self.v6 }
    }
}

/// 正开着的 UDP 套接字。
pub struct BoundUdp {
    burst: Burst,
    local: SocketAddr,
    reach: Reach,
}

impl BoundUdp {
    pub fn wrap(socket: UdpSocket) -> io::Result<Self> {
        let local = socket.local_addr()?;
        let reach = if local.is_ipv4() {
            Reach { v4: true, v6: false }
        } else {
            let both = local.ip().is_unspecified() && !SockRef::from(&socket).only_v6()?;
            Reach { v4: both, v6: true }
        };
        Ok(Self { burst: Burst::new(socket)?, local, reach })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local
    }

    pub fn reach(&self) -> Reach {
        self.reach
    }

    /// 交给系统时写成什么地址。发不到的是 `None`。
    fn wire(&self, to: SocketAddr) -> Option<SocketAddr> {
        if !self.reach.covers(to) {
            return None;
        }
        Some(match to {
            SocketAddr::V4(v4) if self.local.is_ipv6() => {
                SocketAddr::new(v4.ip().to_ipv6_mapped().into(), v4.port())
            }
            to => to,
        })
    }

    pub fn bag(&self) -> Bag {
        self.burst.bag()
    }

    pub async fn recv(&self, bag: &mut Bag) -> io::Result<()> {
        self.burst.recv(bag).await
    }

    /// 尝试立即非阻塞发送一个报，供零分配中转热路径使用。
    pub fn try_send_to(&self, pkt: &[u8], to: SocketAddr) -> io::Result<usize> {
        let to = self.wire(to).ok_or(io::ErrorKind::InvalidInput)?;
        self.burst.socket().try_send_to(pkt, to)
    }

    /// 等待底层 UDP 套接字可写，供会合点排空积压的公平中转队列，避免干等 250ms 心跳。
    pub async fn writable(&self) -> io::Result<()> {
        self.burst.socket().writable().await
    }

    pub async fn send_to(&self, pkt: &[u8], to: SocketAddr) {
        if let Some(to) = self.wire(to) {
            self.burst.send(to, &[pkt]).await;
        }
    }

    /// 依次发出。连着的几个去同一个地址的合起来发。发不到的丢掉。
    pub async fn send_batch(&self, pkts: &[(SocketAddr, Vec<u8>)]) {
        for run in pkts.chunk_by(|a, b| a.0 == b.0) {
            let Some(to) = run.first().and_then(|(to, _)| self.wire(*to)) else { continue };
            let run: Vec<&[u8]> = run.iter().map(|(_, p)| &**p).collect();
            self.burst.send(to, &run).await;
        }
    }
}

/// 持有当前唯一 UDP 套接字并协调换网重开。
pub struct MeshSocket {
    port: u16,
    bind: BindUdp,
    current: Mutex<Option<Arc<BoundUdp>>>,
    rebind_lock: AsyncMutex<()>,
    pub rebind_start: Notify,
    pub rx_released: Notify,
    pub rebind_done: Notify,
}

impl MeshSocket {
    /// 开机时还没有网络的，先空着，有了网络再开。别的错（端口被占）照实报。
    pub fn open(port: u16, bind: BindUdp) -> io::Result<Self> {
        let first = match bind(port).and_then(BoundUdp::wrap) {
            Ok(udp) => Some(Arc::new(udp)),
            Err(e) if e.kind() == io::ErrorKind::NetworkUnreachable => None,
            Err(e) => return Err(e),
        };
        Ok(Self {
            port,
            bind,
            current: Mutex::new(first),
            rebind_lock: AsyncMutex::new(()),
            rebind_start: Notify::new(),
            rx_released: Notify::new(),
            rebind_done: Notify::new(),
        })
    }

    pub fn current(&self) -> Option<Arc<BoundUdp>> {
        self.current.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.current().map(|u| u.local_addr())
    }

    /// 不再用当前的口子。返回的那份指不到东西时，端口才真的还给了系统。
    pub fn close(&self) -> Weak<BoundUdp> {
        let old = self.current.lock().unwrap_or_else(PoisonError::into_inner).take();
        self.rebind_start.notify_waiters();
        self.rebind_done.notify_waiters();
        old.as_ref().map(Arc::downgrade).unwrap_or_default()
    }

    /// 换网后重开，还用原来的端口：别的设备正往那里发。先放掉旧的再开，旧的不放，新的开不了。
    /// 端口是系统挑的、又被别人占了，就另挑一个。开不成就先空着，定时器会接着试。
    pub async fn reopen(&self) -> io::Result<()> {
        let _guard = self.rebind_lock.lock().await;
        let old = self.current.lock().unwrap_or_else(PoisonError::into_inner).take();
        let port = old.as_ref().map_or(self.port, |udp| udp.local.port());
        self.rebind_start.notify_waiters();
        // 等收包循环把手里那份放掉，旧端口才真的关上。
        if old.as_ref().is_some_and(|arc| Arc::strong_count(arc) > 1) {
            let _ = timeout(Duration::from_millis(200), self.rx_released.notified()).await;
        }
        drop(old);
        let opened = match (self.bind)(port) {
            Err(_) if port != self.port => (self.bind)(self.port),
            opened => opened,
        };
        let opened = opened.and_then(BoundUdp::wrap);
        if let Ok(udp) = opened {
            *self.current.lock().unwrap_or_else(PoisonError::into_inner) = Some(Arc::new(udp));
            self.rebind_done.notify_waiters();
            return Ok(());
        }
        opened.map(|_| ())
    }
}
