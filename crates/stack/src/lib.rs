//! 用户态网络栈：把一个个 IP 报文变成 TCP 连接和数据报，也能反过来。
//!
//! 管：TCP 的握手、重传、窗口，UDP 和 ICMP 的拆装，校验和。
//! 不管：报文从哪里来（虚拟网卡在 `intake`，WireGuard 在 `line`），连接往哪里走（在 `run`）。

mod driver;
mod engine;
mod packet;
mod patience;
mod ping;
mod reassemble;
mod stream;
mod tcp;
mod tcp_wire;
#[cfg(test)]
mod tests;
mod udp;

use std::collections::VecDeque;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, Weak};

use bytes::{Bytes, BytesMut};
use pool::{BoxFuture, Stream};
use tokio::sync::{Mutex as AsyncMutex, mpsc};
use tokio::time::Instant;

use crate::driver::Driver;
use crate::engine::{Command, Engine, arrivals_channel};
use crate::packet::DEFAULT_TTL;
use crate::ping::Echo;
pub use crate::ping::{asked, message, reply};
use crate::stream::{ConnId, ConnectFuture, StreamState, WakeHub};
use crate::tcp_wire::{TCP_ACK, TCP_MIN_HDR, TCP_SYN, build_tcp_control, parse_tcp};
use crate::udp::UdpShared;

/// 乱数据测试入口类型：与 `hello::Fuzz` 保持一致。
pub type Fuzz = (&'static str, fn(&[u8]));
/// 乱数据测试入口：直接把任意字节当成 IP 报文喂进网络栈，包括先建好一条连接再喂。
pub const FUZZ: &[Fuzz] = &[("stack-packet", fuzz_packet), ("stack-established", fuzz_established)];

/// 报文的来源和去处。一次收发一批，少切换。
pub trait Packets: Send + Sync {
    /// 等到至少有一个报文，放进 `into`（每个一份完整的 IP 报文）。出错表示断了。
    fn recv<'a>(&'a self, into: &'a mut Vec<BytesMut>) -> BoxFuture<'a, io::Result<()>>;

    /// 发出去，发完清空 `from`。发不出去就丢，和网卡一样。
    fn send<'a>(&'a self, from: &'a mut Vec<BytesMut>) -> BoxFuture<'a, io::Result<()>>;

    /// 不再收发，正在等的 `recv` 马上出错回来。丢掉就行的不用写。
    fn close(&self) {}

    /// 看一眼还在不在，不在了正在等的 `recv` 马上出错回来。自己就会知道的不用写。
    fn check(&self) {}
}

#[derive(Debug, Clone)]
pub struct Shape {
    /// 我们自己的地址，主动往外连时用。
    pub own: Vec<IpAddr>,
    pub mtu: u16,
    /// 收下发给任何地址的新连接（虚拟网卡用），还是只认自己主动开的（WireGuard 用）。
    pub accept: bool,
    /// 最多同时有多少条 TCP 连接，超过的回一个“拒绝”。
    pub connections: usize,
    /// 内存紧：每条连接少攒一点。
    pub sparing: bool,
}

/// 有人来连，或者有数据报来了。
pub enum Arrival {
    /// 头一个报文刚到，还没有答应。`accept` 才完成握手，丢掉就回“拒绝”。
    Tcp(Knock),
    Udp {
        from: SocketAddr,
        to: SocketAddr,
        data: Bytes,
    },
    /// 有人 ping 一个不是我们自己的地址。回不回、什么时候回由收的人定，丢掉就是不回。
    Ping(Ping),
}

/// 一次 ping。
pub struct Ping {
    pub from: IpAddr,
    pub to: IpAddr,
    pub ask: Ask,
    id: u16,
    owner: Weak<StackInner>,
}

/// ping 里写了什么。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ask {
    /// 它还能过几个路由器。查路由的程序会故意写得很小。
    pub hops: u8,
    pub seq: u16,
    pub data: Bytes,
}

/// ping 的回音。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pong {
    /// 到的时候还能过几个路由器，系统不肯说就是空的。
    pub hops: Option<u8>,
    pub data: Bytes,
}

impl Ping {
    /// 装成 `to` 回的。编号和序号和来的一样。
    pub fn answer(&self, pong: &Pong) {
        let Some(owner) = self.owner.upgrade() else { return };
        let echo = Echo { asks: false, id: self.id, seq: self.ask.seq, data: &pong.data };
        owner.udp.send_echo(self.to, self.from, pong.hops.unwrap_or(DEFAULT_TTL), &echo);
    }

    /// 我们自己就是它问的那个，原样回。
    pub fn answer_as_self(&self) {
        self.answer(&Pong { hops: None, data: self.ask.data.clone() });
    }
}

pub struct Knock {
    pub from: SocketAddr,
    pub to: SocketAddr,
    syn_id: u64,
    accepted: bool,
    owner: Weak<StackInner>,
}

impl Knock {
    pub(crate) fn new(
        from: SocketAddr,
        to: SocketAddr,
        syn_id: u64,
        owner: Weak<StackInner>,
    ) -> Self {
        Self { from, to, syn_id, accepted: false, owner }
    }

    /// 答应它。
    pub async fn accept(mut self) -> io::Result<Stream> {
        self.accepted = true;
        let Some(owner) = self.owner.upgrade() else {
            return Err(io::ErrorKind::BrokenPipe.into());
        };
        if owner.shutdown.load(Ordering::Acquire) || owner.udp.is_closed() {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        let conn_id = owner.next_conn_id();
        let state = Arc::new(Mutex::new(StreamState::new()));
        owner.push_cmd(Command::AcceptSyn { syn_id: self.syn_id, conn_id, state: state.clone() });
        ConnectFuture::new(conn_id, state, owner.hub.clone()).await
    }
}

impl Drop for Knock {
    fn drop(&mut self) {
        if self.accepted {
            return;
        }
        if let Some(owner) = self.owner.upgrade() {
            owner.push_cmd(Command::RejectSyn(self.syn_id));
        }
    }
}

pub(crate) struct StackInner {
    hub: Arc<WakeHub>,
    cmds: Arc<Mutex<VecDeque<Command>>>,
    udp: Arc<UdpShared>,
    shutdown: Arc<AtomicBool>,
    next_id: AtomicU64,
}

impl StackInner {
    fn next_conn_id(&self) -> ConnId {
        self.next_id.fetch_add(1, Ordering::Relaxed)
    }

    fn push_cmd(&self, cmd: Command) {
        let mut cmds = self.cmds.lock().unwrap_or_else(PoisonError::into_inner);
        cmds.push_back(cmd);
        drop(cmds);
        self.hub.nudge();
    }
}

impl Drop for StackInner {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        self.udp.shutdown();
        self.hub.nudge();
    }
}

/// 一个正在跑的网络栈。最后一份丢掉就停，所有连接断开。
#[derive(Clone)]
pub struct Stack {
    inner: Arc<StackInner>,
}

/// 收新来的。只有一份。
pub struct Arrivals {
    rx: mpsc::Receiver<Arrival>,
}

impl Stack {
    pub fn start(mut shape: Shape, packets: Arc<dyn Packets>) -> (Self, Arrivals) {
        shape.mtu = shape.mtu.max(1280);
        let hub = Arc::new(WakeHub::default());
        let cmds = Arc::new(Mutex::new(VecDeque::new()));
        let shutdown = Arc::new(AtomicBool::new(false));
        let udp = Arc::new(UdpShared::new(shape.own.clone(), usize::from(shape.mtu), hub.clone()));
        let (arrivals_tx, arrivals_rx) = arrivals_channel();

        let inner = Arc::new(StackInner {
            hub: hub.clone(),
            cmds: cmds.clone(),
            udp: udp.clone(),
            shutdown: shutdown.clone(),
            next_id: AtomicU64::new(1),
        });
        let engine = Engine::new(shape, udp, arrivals_tx, Arc::downgrade(&inner), Instant::now());
        let driver = Driver::new(engine, packets, hub, cmds, shutdown);
        tokio::spawn(driver.run());
        (Self { inner }, Arrivals { rx: arrivals_rx })
    }

    /// 主动开一条 TCP 连接，握手完成才返回。
    pub async fn connect(&self, to: SocketAddr) -> io::Result<Stream> {
        if self.inner.shutdown.load(Ordering::Acquire) || self.inner.udp.is_closed() {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        let conn_id = self.inner.next_conn_id();
        let state = Arc::new(Mutex::new(StreamState::new()));
        self.inner.push_cmd(Command::Connect { conn_id, to, state: state.clone() });
        ConnectFuture::new(conn_id, state, self.inner.hub.clone()).await
    }

    /// 去这些地址的路断了一阵，又通了：还没得到确认的马上重发，不等越拉越长的重发间隔。
    pub fn hurry(&self, whose: impl Fn(IpAddr) -> bool + Send + 'static) {
        self.inner.push_cmd(Command::Hurry(Box::new(whose)));
    }

    /// 真的 ping 一次 `to`，等它的回音。等多久由叫的人定，中途丢掉没关系。
    pub async fn ping(&self, to: IpAddr, ask: &Ask) -> io::Result<Pong> {
        let udp = &self.inner.udp;
        let from = udp.own_ip(to.is_ipv6()).ok_or(io::ErrorKind::AddrNotAvailable)?;
        let waiting = udp.pings.wait(to, ask.seq).ok_or(io::ErrorKind::WouldBlock)?;
        let echo = Echo { asks: true, id: waiting.id, seq: ask.seq, data: &ask.data };
        if !udp.send_echo(from, to, ask.hops, &echo) {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        waiting.answer().await.ok_or_else(|| io::ErrorKind::BrokenPipe.into())
    }

    /// 开一个自己的 UDP 端口。
    pub fn bind(&self, v6: bool) -> io::Result<Port> {
        let (local, rx) = self.inner.udp.bind(v6)?;
        Ok(Port { local, udp: self.inner.udp.clone(), rx: AsyncMutex::new(rx) })
    }

    /// 替 `from` 发一个数据报给 `to`（虚拟网卡用：把外面的回答送还给程序）。
    pub fn send_from(&self, from: SocketAddr, to: SocketAddr, data: &[u8]) -> io::Result<()> {
        self.inner.udp.send_udp(from, to, data)
    }
}

/// 一个 UDP 端口，丢掉就关。
pub struct Port {
    local: SocketAddr,
    udp: Arc<UdpShared>,
    rx: AsyncMutex<mpsc::Receiver<(SocketAddr, Bytes)>>,
}

impl Port {
    pub fn send(&self, to: SocketAddr, data: &[u8]) -> io::Result<()> {
        self.udp.send_udp(self.local, to, data)
    }

    pub async fn recv(&self) -> io::Result<(SocketAddr, Bytes)> {
        let mut rx = self.rx.lock().await;
        rx.recv().await.ok_or_else(|| io::ErrorKind::BrokenPipe.into())
    }
}

impl Drop for Port {
    fn drop(&mut self) {
        self.udp.unbind(self.local.is_ipv6(), self.local.port());
    }
}

impl Arrivals {
    /// 下一个。网络栈停了就是 `None`。
    pub async fn next(&mut self) -> Option<Arrival> {
        self.rx.recv().await
    }
}

/// 乱数据入口 1：任意字节作为原始 IP 报文送入网络栈。
fn fuzz_packet(data: &[u8]) {
    let now = Instant::now();
    let shape = Shape {
        own: vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))],
        mtu: 1500,
        accept: true,
        connections: 16,
        sparing: false,
    };
    let hub = Arc::new(WakeHub::default());
    let udp = Arc::new(UdpShared::new(shape.own.clone(), 1500, hub));
    let (tx, _rx) = arrivals_channel();
    let mut engine = Engine::new(shape, udp, tx, Weak::new(), now);
    engine.on_batch(vec![BytesMut::from(data)], now);
    engine.fire_timers(now);
}

/// 乱数据入口 2：先建好一条 TCP 连接，再把任意字节作为 IP 报文送入网络栈。
fn fuzz_established(data: &[u8]) {
    let now = Instant::now();
    let local = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 80);
    let remote = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 40000);
    let shape =
        Shape { own: vec![local.ip()], mtu: 1500, accept: true, connections: 16, sparing: false };
    let hub = Arc::new(WakeHub::default());
    let udp = Arc::new(UdpShared::new(shape.own.clone(), 1500, hub));
    let (tx, mut rx) = arrivals_channel();
    let mut engine = Engine::new(shape, udp, tx, Weak::new(), now);

    // 用合法三次握手先建立一条连接。
    if let Some(syn) = build_tcp_control(remote, local, 1000, None, TCP_SYN, 65535, None) {
        engine.on_batch(vec![syn], now);
    }
    if let Ok(Arrival::Tcp(mut knock)) = rx.try_recv() {
        knock.accepted = true;
        let state = Arc::new(Mutex::new(StreamState::new()));
        engine.handle_command(Command::AcceptSyn { syn_id: knock.syn_id, conn_id: 1, state }, now);
        if let Some(syn_ack) = engine.tx_buf.pop()
            && let Some(seg) = syn_ack.get(packet::IPV4_MIN_HDR..)
            && let Some(meta) = parse_tcp(local.ip(), remote.ip(), seg)
            && let Some(ack) = build_tcp_control(
                remote,
                local,
                1001,
                Some(meta.seq.wrapping_add(1)),
                TCP_ACK,
                65535,
                None,
            )
        {
            engine.on_batch(vec![ack], now);
        }
    }
    engine.tx_buf.clear();
    engine.on_batch(vec![BytesMut::from(data)], now);
    // 也把前段当作四元组匹配、校验和合法的 TCP 段喂进去，测深层状态机。
    if data.len() >= TCP_MIN_HDR && data.len() <= 1460 {
        let mut seg = data.to_vec();
        if let Some(sp) = seg.get_mut(0..2) {
            sp.copy_from_slice(&remote.port().to_be_bytes());
        }
        if let Some(dp) = seg.get_mut(2..4) {
            dp.copy_from_slice(&local.port().to_be_bytes());
        }
        if let Some(cs) = seg.get_mut(16..18) {
            cs.copy_from_slice(&[0, 0]);
        }
        if let Some(pseudo) =
            packet::pseudo_sum(remote.ip(), local.ip(), packet::PROTO_TCP, seg.len())
        {
            let csum = packet::checksum_finish(packet::checksum_add(pseudo, &seg));
            if let Some(cs) = seg.get_mut(16..18) {
                cs.copy_from_slice(&csum.to_be_bytes());
            }
            if let Some(ip_pkt) =
                packet::build_ip_packet(remote.ip(), local.ip(), packet::PROTO_TCP, &seg)
            {
                engine.on_batch(vec![ip_pkt], now);
            }
        }
    }
    engine.wake_conn(1, now);
    engine.fire_timers(now);
}

#[cfg(test)]
mod fuzz_tests {
    use super::FUZZ;

    #[test]
    fn fuzz_entrypoints_never_panic() {
        let mut seed = 0xdead_beef_cafe_babeu64;
        let mut next_u8 = || {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            (seed >> 56) as u8
        };
        let cases: Vec<Vec<u8>> = vec![
            vec![],
            vec![0x45],
            vec![0x60; 40],
            vec![0xff; 64],
            vec![0x45, 0, 0, 20, 0, 0, 0x20, 0, 64, 6, 0, 0, 10, 0, 0, 2, 10, 0, 0, 1],
        ];
        for (_, f) in FUZZ {
            for c in &cases {
                f(c);
            }
            for len in [0, 1, 19, 20, 40, 60, 128, 1500] {
                for _ in 0..32 {
                    let buf: Vec<u8> = (0..len).map(|_| next_u8()).collect();
                    f(&buf);
                }
            }
        }
    }
}
