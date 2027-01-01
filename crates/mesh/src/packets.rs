//! 用户态网络栈接口与数据报通道：接通 `stack::Packets` 和 `line::Datagrams`。
//!
//! 管：把网络栈发出的 IP 包按最长前缀加密发给对应对端、把解密后校验过的 IP 包送进网络栈、
//!     IP 包源目地址解析与 TTL 递减，以及 `Line::datagrams` 通道封装。
//! 不管：UDP 收包分发与探路/会合逻辑（在 `engine`、`probe`、`meet`）。

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use bytes::{Bytes, BytesMut};
use line::{BoxFuture, Datagrams, LineError};
use model::Dest;
use stack::{Packets, Port};
use tokio::sync::{Mutex as AsyncMutex, mpsc};
use tokio::time::timeout;

use crate::engine::{CONNECT_TIMEOUT, Core};

/// 解密好、等着交给网络栈的最多有多少个包。要装得下一条连接的整个窗口（2 MB），
/// 短了的话一跑快就丢包，速度只剩三成。
pub const RX_QUEUE_CAP: usize = 4096;

/// 实现 `stack::Packets`：把用户态网络栈和组网核心连在一起。
pub struct MeshPackets {
    core: Arc<Core>,
    rx_chan: AsyncMutex<mpsc::Receiver<BytesMut>>,
}

impl MeshPackets {
    pub fn new(core: Arc<Core>, rx_rx: mpsc::Receiver<BytesMut>) -> Self {
        Self { core, rx_chan: AsyncMutex::new(rx_rx) }
    }
}

impl Packets for MeshPackets {
    fn recv<'a>(&'a self, into: &'a mut Vec<BytesMut>) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            let mut rx = self.rx_chan.lock().await;
            let Some(first) = rx.recv().await else {
                return Err(io::ErrorKind::BrokenPipe.into());
            };
            into.push(first);
            while into.len() < 64 {
                let Ok(pkt) = rx.try_recv() else { break };
                into.push(pkt);
            }
            Ok(())
        })
    }

    fn send<'a>(&'a self, from: &'a mut Vec<BytesMut>) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            if self.core.closed.load(Ordering::Acquire) {
                from.clear();
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            let raw = std::mem::take(from);
            self.core.send_ip_batch(raw).await;
            Ok(())
        })
    }
}

/// 组网的数据报通道，对应本机程序经组网收发的 UDP 端口。
pub struct MeshDatagrams {
    core: Arc<Core>,
    v4: Option<Port>,
    v6: Option<Port>,
}

impl MeshDatagrams {
    pub fn open(core: Arc<Core>, stack: &stack::Stack) -> Result<Self, LineError> {
        let v4 = if core.config.own_v4.is_some() {
            Some(stack.bind(false).map_err(|_| LineError::Closed)?)
        } else {
            None
        };
        let v6 = if core.config.own_v6.is_some() {
            Some(stack.bind(true).map_err(|_| LineError::Closed)?)
        } else {
            None
        };
        if v4.is_none() && v6.is_none() {
            return Err(LineError::Target);
        }
        Ok(Self { core, v4, v6 })
    }
}

impl Datagrams for MeshDatagrams {
    fn send<'a>(&'a self, to: &'a Dest, data: Bytes) -> BoxFuture<'a, Result<(), LineError>> {
        Box::pin(async move {
            if self.core.closed.load(Ordering::Acquire) {
                return Err(LineError::Closed);
            }
            let ip = to.host.ip().ok_or(LineError::Target)?;
            if !self.core.config.supports_ip(ip) {
                return Err(LineError::Target);
            }
            let peer_idx = self.core.config.select_peer(ip).ok_or(LineError::Target)?;
            timeout(CONNECT_TIMEOUT, self.core.ensure_peer_ready(peer_idx))
                .await
                .map_err(|_| LineError::Timeout)??;
            let port = match ip {
                IpAddr::V4(_) => self.v4.as_ref().ok_or(LineError::Target)?,
                IpAddr::V6(_) => self.v6.as_ref().ok_or(LineError::Target)?,
            };
            let addr = SocketAddr::new(ip, to.port);
            match port.send(addr, &data) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == io::ErrorKind::InvalidInput => Ok(()),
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

/// 从 IPv4/IPv6 原始报文头部取出源地址和目标地址。
pub fn ip_src_dst(pkt: &[u8]) -> Option<(IpAddr, IpAddr)> {
    match pkt.first()? >> 4 {
        4 => {
            let src =
                pkt.get(12..16)?.first_chunk::<4>().map(|&b| IpAddr::V4(Ipv4Addr::from(b)))?;
            let dst =
                pkt.get(16..20)?.first_chunk::<4>().map(|&b| IpAddr::V4(Ipv4Addr::from(b)))?;
            Some((src, dst))
        }
        6 => {
            let src =
                pkt.get(8..24)?.first_chunk::<16>().map(|&b| IpAddr::V6(Ipv6Addr::from(b)))?;
            let dst =
                pkt.get(24..40)?.first_chunk::<16>().map(|&b| IpAddr::V6(Ipv6Addr::from(b)))?;
            Some((src, dst))
        }
        _ => None,
    }
}

/// 从 IPv4/IPv6 原始报文头部取出目标地址。
pub fn ip_dst(pkt: &[u8]) -> Option<IpAddr> {
    ip_src_dst(pkt).map(|(_, dst)| dst)
}

/// 转发前把 IPv4 TTL 或 IPv6 Hop Limit 减一；若原本 <= 1 则返回假并丢弃，防环路。
pub fn decrement_hop(pkt: &mut [u8]) -> bool {
    let Some(ver) = pkt.first().map(|b| b >> 4) else {
        return false;
    };
    match ver {
        4 => {
            let ihl = usize::from(pkt.first().copied().unwrap_or(0) & 0x0f) * 4;
            if ihl < 20 || pkt.len() < ihl {
                return false;
            }
            let Some(ttl) = pkt.get_mut(8) else { return false };
            if *ttl <= 1 {
                return false;
            }
            *ttl -= 1;
            // 重算 IPv4 首部校验和（RFC 791 第 3.1 节）。
            if let Some(csum) = pkt.get_mut(10..12) {
                csum.copy_from_slice(&[0, 0]);
            }
            let Some(hdr) = pkt.get(..ihl) else { return false };
            let csum = ipv4_checksum(hdr);
            if let Some(slot) = pkt.get_mut(10..12) {
                slot.copy_from_slice(&csum.to_be_bytes());
            }
            true
        }
        6 => {
            if pkt.len() < 40 {
                return false;
            }
            let Some(hop) = pkt.get_mut(7) else { return false };
            if *hop <= 1 {
                return false;
            }
            *hop -= 1;
            true
        }
        _ => false,
    }
}

fn ipv4_checksum(hdr: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut i = 0;
    while i + 1 < hdr.len() {
        let hi = u32::from(hdr.get(i).copied().unwrap_or(0));
        let lo = u32::from(hdr.get(i + 1).copied().unwrap_or(0));
        sum += (hi << 8) | lo;
        i += 2;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}
