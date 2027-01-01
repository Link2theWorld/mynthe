//! WireGuard 数据报通道：把 `Line::datagrams` 接到用户态网络栈的 `stack::Port`。
//!
//! 管：按隧道本机地址家族绑定 IPv4/IPv6 `Port`、检查地址家族与选对端、
//!     确保对端握手完成后发包，以及同时接收 IPv4/IPv6 回包。
//! 不管：UDP 封装与 IP 拆装（分别在 `tunnel` 和 `stack`）。

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use bytes::Bytes;
use model::Dest;
use stack::Port;

use super::tunnel::Tunnel;
use crate::{BoxFuture, Datagrams, LineError};

pub struct WgDatagrams {
    tunnel: Arc<Tunnel>,
    v4: Option<Port>,
    v6: Option<Port>,
}

impl WgDatagrams {
    pub fn open(tunnel: Arc<Tunnel>) -> Result<Self, LineError> {
        let v4 = if tunnel.wg.config.has_v4 {
            Some(tunnel.stack.bind(false).map_err(|_| LineError::Closed)?)
        } else {
            None
        };
        let v6 = if tunnel.wg.config.has_v6 {
            Some(tunnel.stack.bind(true).map_err(|_| LineError::Closed)?)
        } else {
            None
        };
        if v4.is_none() && v6.is_none() {
            return Err(LineError::Target);
        }
        Ok(Self { tunnel, v4, v6 })
    }
}

impl Datagrams for WgDatagrams {
    fn send<'a>(&'a self, to: &'a Dest, data: Bytes) -> BoxFuture<'a, Result<(), LineError>> {
        Box::pin(async move {
            let ip = to.host.ip().ok_or(LineError::Target)?;
            if !self.tunnel.wg.config.supports_ip(ip) {
                return Err(LineError::Target);
            }
            let peer_idx = self.tunnel.wg.config.select_peer(ip).ok_or(LineError::Target)?;
            self.tunnel.ensure_peer(peer_idx).await?;
            let port = match ip {
                IpAddr::V4(_) => self.v4.as_ref().ok_or(LineError::Target)?,
                IpAddr::V6(_) => self.v6.as_ref().ok_or(LineError::Target)?,
            };
            let addr = SocketAddr::new(ip, to.port);
            match port.send(addr, &data) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::InvalidInput => Ok(()),
                Err(_) => Err(LineError::Closed),
            }
        })
    }

    fn recv(&self) -> BoxFuture<'_, Result<(Dest, Bytes), LineError>> {
        Box::pin(async move {
            let got = match (&self.v4, &self.v6) {
                (Some(p4), Some(p6)) => tokio::select! {
                    r = p4.recv() => r,
                    r = p6.recv() => r,
                },
                (Some(p4), None) => p4.recv().await,
                (None, Some(p6)) => p6.recv().await,
                (None, None) => return Err(LineError::Closed),
            };
            let (from, data) = got.map_err(|_| LineError::Closed)?;
            Ok((Dest::from(from), data))
        })
    }
}
