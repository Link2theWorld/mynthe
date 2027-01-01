//! 同步共享的 UDP 端口表与待发队列。
//!
//! 管：`Stack::bind`、`Port::send`、`Port::drop`、`Stack::send_from` 的同步操作与收包投递。
//! 不管：UDP 报文校验与分片拼装（在 `packet`）、后台统一发包（在 `driver`）。

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use bytes::{Bytes, BytesMut};
use tokio::sync::mpsc;

use crate::engine::random_seed;
use crate::packet::{build_udp_packets, is_unicast, set_hops};
use crate::ping::{Echo, Pings};
use crate::stream::WakeHub;

/// 单个 `Port` 最多缓多少个未取走的 UDP 数据报。
const PORT_CAP: usize = 256;
/// 待发 UDP 队列上限，满时按网卡语义丢包。
const UDP_TX_CAP: usize = 2048;
/// 临时端口区间（RFC 6335）。
pub const EPHEMERAL_START: u16 = 49_152;
pub const EPHEMERAL_SPAN: u16 = 16_384;

pub struct UdpShared {
    own: Vec<IpAddr>,
    mtu: usize,
    next_v4_id: AtomicU16,
    closed: AtomicBool,
    ports: Mutex<UdpPorts>,
    tx_queue: Mutex<VecDeque<BytesMut>>,
    hub: Arc<WakeHub>,
    /// 自己问出去的 `ping`。
    pub pings: Pings,
}

struct UdpPorts {
    cursor: u16,
    map: HashMap<(bool, u16), mpsc::Sender<(SocketAddr, Bytes)>>,
}

impl UdpShared {
    pub fn new(own: Vec<IpAddr>, mtu: usize, hub: Arc<WakeHub>) -> Self {
        Self {
            own,
            mtu,
            next_v4_id: AtomicU16::new(1),
            closed: AtomicBool::new(false),
            ports: Mutex::new(UdpPorts { cursor: random_seed() as u16, map: HashMap::new() }),
            tx_queue: Mutex::new(VecDeque::new()),
            hub,
            pings: Pings::default(),
        }
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    pub fn shutdown(&self) {
        self.closed.store(true, Ordering::Release);
        lock(&self.ports).map.clear();
        lock(&self.tx_queue).clear();
        self.pings.clear();
    }

    pub fn own_ip(&self, v6: bool) -> Option<IpAddr> {
        self.own.iter().copied().find(|ip| ip.is_ipv6() == v6 && is_unicast(*ip))
    }

    pub fn owns(&self, ip: IpAddr) -> bool {
        self.own.contains(&ip)
    }

    pub fn bind(&self, v6: bool) -> io::Result<(SocketAddr, mpsc::Receiver<(SocketAddr, Bytes)>)> {
        if self.is_closed() {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        let ip = self.own_ip(v6).ok_or(io::ErrorKind::AddrNotAvailable)?;
        let mut ports = lock(&self.ports);
        for _ in 0..EPHEMERAL_SPAN {
            let port = EPHEMERAL_START + (ports.cursor % EPHEMERAL_SPAN);
            ports.cursor = ports.cursor.wrapping_add(1);
            if let std::collections::hash_map::Entry::Vacant(slot) = ports.map.entry((v6, port)) {
                let (tx, rx) = mpsc::channel(PORT_CAP);
                slot.insert(tx);
                return Ok((SocketAddr::new(ip, port), rx));
            }
        }
        Err(io::ErrorKind::AddrInUse.into())
    }

    pub fn unbind(&self, v6: bool, port: u16) {
        lock(&self.ports).map.remove(&(v6, port));
    }

    pub fn deliver(&self, dst: SocketAddr, src: SocketAddr, data: Bytes) -> bool {
        if !self.owns(dst.ip()) {
            return false;
        }
        let ports = lock(&self.ports);
        let Some(tx) = ports.map.get(&(dst.is_ipv6(), dst.port())) else {
            return false;
        };
        let _ = tx.try_send((src, data));
        true
    }

    pub fn send_udp(&self, from: SocketAddr, to: SocketAddr, data: &[u8]) -> io::Result<()> {
        if self.is_closed() {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        if from.is_ipv6() != to.is_ipv6() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mut id = self.next_v4_id.fetch_add(1, Ordering::Relaxed);
        let mut pkts = Vec::new();
        if !build_udp_packets(from, to, data, self.mtu, &mut id, &mut pkts) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mut q = lock(&self.tx_queue);
        if q.len() + pkts.len() <= UDP_TX_CAP {
            q.extend(pkts);
        }
        drop(q);
        self.hub.nudge();
        Ok(())
    }

    /// 发一个 `ping` 或者它的回音。队伍过半就不发了，不和数据报抢。
    pub fn send_echo(&self, from: IpAddr, to: IpAddr, hops: u8, echo: &Echo<'_>) -> bool {
        let id = self.next_v4_id.fetch_add(1, Ordering::Relaxed);
        let mut pkts = Vec::new();
        if self.is_closed() || !echo.build(from, to, self.mtu, id, &mut pkts) {
            return false;
        }
        pkts.iter_mut().for_each(|pkt| set_hops(pkt, hops));
        let mut q = lock(&self.tx_queue);
        let fits = q.len() + pkts.len() <= UDP_TX_CAP / 2;
        if fits {
            q.extend(pkts);
        }
        drop(q);
        self.hub.nudge();
        fits
    }

    pub fn drain_tx(&self, out: &mut Vec<BytesMut>, limit: usize) {
        let mut q = lock(&self.tx_queue);
        while out.len() < limit {
            let Some(pkt) = q.pop_front() else {
                break;
            };
            out.push(pkt);
        }
    }

    pub fn has_pending_tx(&self) -> bool {
        !lock(&self.tx_queue).is_empty()
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}
