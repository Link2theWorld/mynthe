//! WireGuard 线路：用 `boringtun` 做 Noise 加密隧道，上面接用户态网络栈 `stack`。
//!
//! 管：按需懒启动隧道、按地址家族和 `allowed` 路由校验、
//!     TCP 连接（`Line::open`）、UDP 数据报通道（`Line::datagrams`）、`ping` 与关闭清理。
//! 不管：用户态 TCP/IP 协议栈（在 `stack`）、底层 UDP 拨号（通过 `Dial`）。

pub mod config;
mod path;
#[cfg(test)]
mod tests;
mod tunnel;
mod udp;
#[cfg(test)]
mod units;

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use model::Dest;
use tokio::time::timeout;

use self::config::WgConfig;
use self::tunnel::{HANDSHAKE_TIMEOUT, Tunnel};
use self::udp::WgDatagrams;
use crate::single::Single;
use crate::{
    Ask, BoxFuture, BuildError, Datagrams, Dial, Families, Kind, Line, LineError, Parts, Pong,
    Stream,
};

pub const KIND: Kind = Kind { name: "wireguard", build, fuzz: &[("wireguard-udp", tunnel::fuzz)] };

fn build(parts: Parts) -> Result<Arc<dyn Line>, BuildError> {
    Ok(Arc::new(make(parts)?))
}

fn make(parts: Parts) -> Result<WireGuard, BuildError> {
    let config = Arc::new(WgConfig::parse(&parts)?);
    Ok(WireGuard { config, dial: parts.dial, held: Mutex::default(), single: Single::default() })
}

#[derive(Default)]
struct Held {
    tunnel: Option<Arc<Tunnel>>,
    closed: bool,
}

struct WireGuard {
    config: Arc<WgConfig>,
    dial: Arc<dyn Dial>,
    held: Mutex<Held>,
    single: Single,
}

impl WireGuard {
    fn lock(&self) -> MutexGuard<'_, Held> {
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }

    async fn tunnel(&self) -> Result<Arc<Tunnel>, LineError> {
        if self.lock().closed {
            return Err(LineError::Closed);
        }
        let ready = || {
            let h = self.lock();
            if h.closed { None } else { h.tunnel.clone() }
        };
        let open = async {
            if self.lock().closed {
                return Err(LineError::Closed);
            }
            let t = Tunnel::start(self.config.clone(), self.dial.clone()).await?;
            let mut h = self.lock();
            if h.closed {
                t.close();
                return Err(LineError::Closed);
            }
            h.tunnel = Some(t.clone());
            Ok(t)
        };
        self.single.get(ready, open).await
    }
}

impl Line for WireGuard {
    fn open<'a>(&'a self, dest: &'a Dest) -> BoxFuture<'a, Result<Stream, LineError>> {
        Box::pin(async move {
            if self.lock().closed {
                return Err(LineError::Closed);
            }
            let ip = dest.host.ip().ok_or(LineError::Target)?;
            if !self.config.supports_ip(ip) {
                return Err(LineError::Target);
            }
            let peer_idx = self.config.select_peer(ip).ok_or(LineError::Target)?;
            let tunnel = self.tunnel().await?;
            tunnel.ensure_peer(peer_idx).await?;
            let addr = SocketAddr::new(ip, dest.port);
            let stream = timeout(HANDSHAKE_TIMEOUT, tunnel.stack.connect(addr))
                .await
                .map_err(|_| LineError::Timeout)?
                .map_err(|e| match e.kind() {
                    std::io::ErrorKind::TimedOut => LineError::Timeout,
                    std::io::ErrorKind::BrokenPipe => LineError::Closed,
                    _ => LineError::Target,
                })?;
            Ok(stream)
        })
    }

    fn datagrams(&self) -> BoxFuture<'_, Result<Arc<dyn Datagrams>, LineError>> {
        Box::pin(async move {
            if self.lock().closed {
                return Err(LineError::Closed);
            }
            let tunnel = self.tunnel().await?;
            Ok(Arc::new(WgDatagrams::open(tunnel)?) as Arc<dyn Datagrams>)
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
            if !self.config.supports_ip(to) {
                return Err(LineError::Target);
            }
            let peer = self.config.select_peer(to).ok_or(LineError::Target)?;
            let tunnel = self.tunnel().await?;
            tunnel.ensure_peer(peer).await?;
            tunnel.stack.ping(to, ask).await.map_err(|_| LineError::Closed)
        })
    }

    fn only_addresses(&self) -> Option<Families> {
        Some(Families { v4: self.config.has_v4, v6: self.config.has_v6 })
    }

    fn moved(&self) -> bool {
        let tunnel = self.lock().tunnel.clone();
        if let Some(tunnel) = tunnel {
            tokio::spawn(async move { tunnel.moved().await });
        }
        true
    }

    fn close(&self) {
        let mut h = self.lock();
        h.closed = true;
        if let Some(tunnel) = h.tunnel.take() {
            tunnel.close();
        }
    }
}
