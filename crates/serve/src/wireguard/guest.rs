//! 一个 WireGuard 访客：他的会话、他现在在哪里、他自己的网络栈。
//!
//! 管：加解密他的包；把里面的连接、数据报、`ping` 拿出来交给 `run`，把回答送回去。
//! 不管：认出是他（在上一层）；他要去的地方给不给去（在 `run`）。

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};

use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::PublicKey;
use bytes::{Bytes, BytesMut};
use line::{Datagrams, LineError};
use model::Dest;
use pool::{BoxFuture, Stream};
use stack::{Arrival as Inner, Knock, Packets, Shape, Stack};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Mutex as AsyncMutex, mpsc, oneshot};

use super::{Outer, lock};
use crate::{Answer, Arrival, Guests, Inbox, Seat};

/// 装得下一个包和它的外壳。
pub const SCRATCH: usize = 2048;
/// 解开了、等着交给网络栈的最多几个包。要装得下一条连接的整个窗口。
const WAITING: usize = 4096;
/// 一次最多交给网络栈几个包。
const BATCH: usize = 64;
/// 一个数据报通道里等着取走的最多几个，再多的丢掉。
const LETTERS: usize = 256;

pub struct Guest {
    public: PublicKey,
    tunn: Mutex<Tunn>,
    /// 上次的包从哪里来，回的就发到哪里。换了网络也跟得上。
    at: Mutex<Option<SocketAddr>>,
    outer: Arc<Outer>,
    mtu: u16,
    connections: usize,
    seats: (usize, Arc<Guests>),
    inbox: Inbox,
    to_stack: mpsc::Sender<BytesMut>,
    /// 头一次有东西来才开网络栈，开了就空了。
    asleep: Mutex<Option<mpsc::Receiver<BytesMut>>>,
}

impl Guest {
    pub fn new(
        (public, tunn): (PublicKey, Tunn),
        outer: Arc<Outer>,
        (mtu, connections): (u16, usize),
        (at, guests, inbox): (usize, Arc<Guests>, Inbox),
    ) -> Self {
        let (to_stack, packets) = mpsc::channel(WAITING);
        Self {
            public,
            tunn: Mutex::new(tunn),
            at: Mutex::default(),
            outer,
            mtu,
            connections,
            seats: (at, guests),
            inbox,
            to_stack,
            asleep: Mutex::new(Some(packets)),
        }
    }

    pub fn is(&self, public: &[u8; 32]) -> bool {
        self.public.as_bytes() == public
    }

    /// 收下他的一个包。里面有东西要交给网络栈的，返回真。
    /// `proves` 是说这种包只有他自己发得出来。
    pub fn take(
        &self,
        from: SocketAddr,
        (packet, proves): (&[u8], bool),
        scratch: &mut [u8],
        replies: &mut Vec<(SocketAddr, Vec<u8>)>,
    ) -> bool {
        let mut tunn = lock(&self.tunn);
        let mut input = packet;
        loop {
            match tunn.decapsulate(None, input, scratch) {
                TunnResult::WriteToNetwork(out) => replies.push((from, out.to_vec())),
                TunnResult::WriteToTunnelV4(inner, _) | TunnResult::WriteToTunnelV6(inner, _) => {
                    *lock(&self.at) = Some(from);
                    return self.to_stack.try_send(BytesMut::from(&*inner)).is_ok();
                }
                TunnResult::Done => {
                    if proves && !input.is_empty() {
                        *lock(&self.at) = Some(from);
                    }
                    return false;
                }
                TunnResult::Err(_) => return false,
            }
            // 还有攒着没发的，接着要。
            input = &[];
        }
    }

    /// 该发的心跳、该重新握的手。没来过的不用管。
    pub fn on_time(&self, scratch: &mut [u8]) -> Option<(SocketAddr, Vec<u8>)> {
        let to = (*lock(&self.at))?;
        match lock(&self.tunn).update_timers(scratch) {
            TunnResult::WriteToNetwork(packet) => Some((to, packet.to_vec())),
            _ => None,
        }
    }

    /// 网络栈还没开的话，交出要跑的那件事。
    pub fn wake(self: &Arc<Self>) -> Option<impl Future<Output = ()> + Send + 'static> {
        let packets = lock(&self.asleep).take()?;
        Some(self.clone().run(packets))
    }

    async fn run(self: Arc<Self>, packets: mpsc::Receiver<BytesMut>) {
        let pipe = Pipe { guest: self.clone(), packets: AsyncMutex::new(packets) };
        let (mtu, connections) = (self.mtu, self.connections);
        // 没有一个地址是我们自己的：他 ping 谁、连谁，都按规则来。
        let shape = Shape { own: Vec::new(), mtu, accept: true, connections, sparing: false };
        let (stack, mut arrivals) = Stack::start(shape, Arc::new(pipe));
        let mut letters = Letters { stack, open: HashMap::new() };
        while let Some(inner) = arrivals.next().await {
            let Some(from) = *lock(&self.at) else { continue };
            let arrival = match inner {
                Inner::Tcp(knock) => self.knocked(from, knock),
                Inner::Udp { from: source, to, data } => {
                    letters.take((source, to, data), || self.seat()).map(|(seat, channel)| {
                        Arrival::Datagrams { seat, from, channel: Arc::new(channel) }
                    })
                }
                Inner::Ping(ping) if is_somewhere(ping.to) => {
                    self.seat().map(|seat| Arrival::Ping { seat, from, ping })
                }
                Inner::Ping(_) => None,
            };
            if let Some(arrival) = arrival
                && self.inbox.send(arrival).await.is_err()
            {
                return;
            }
        }
    }

    fn seat(&self) -> Option<Seat> {
        self.seats.1.seat(self.seats.0)
    }

    /// 连上目标才完成握手，连不上就回“拒绝”：他看到的成败是真的。
    fn knocked(&self, from: SocketAddr, knock: Knock) -> Option<Arrival> {
        if !is_somewhere(knock.to.ip()) {
            return None;
        }
        let (seat, to) = (self.seat()?, knock.to.into());
        let (tell, told) = oneshot::channel();
        let open = async move {
            if told.await != Ok(true) {
                return Err(io::ErrorKind::ConnectionRefused.into());
            }
            knock.accept().await
        };
        let answer = Answer::new(move |connected| {
            let _ = tell.send(connected);
        });
        let stream = Box::new(Late::Waiting(Box::pin(open)));
        Some(Arrival::Stream { seat, from, to, stream, answer })
    }
}

/// 一个地方都不算的不用管。电脑自己常往这些地址喊话，找局域网里的打印机什么的。
fn is_somewhere(ip: IpAddr) -> bool {
    !ip.is_multicast() && !ip.is_unspecified() && ip != IpAddr::V4(Ipv4Addr::BROADCAST)
}

/// 网络栈那头的“网线”。
struct Pipe {
    guest: Arc<Guest>,
    packets: AsyncMutex<mpsc::Receiver<BytesMut>>,
}

impl Packets for Pipe {
    fn recv<'a>(&'a self, into: &'a mut Vec<BytesMut>) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            match self.packets.lock().await.recv_many(into, BATCH).await {
                0 => Err(io::ErrorKind::BrokenPipe.into()),
                _ => Ok(()),
            }
        })
    }

    fn send<'a>(&'a self, from: &'a mut Vec<BytesMut>) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            let mut out = Vec::with_capacity(from.len());
            let to = *lock(&self.guest.at);
            {
                let mut tunn = lock(&self.guest.tunn);
                let mut scratch = [0; SCRATCH];
                for packet in from.drain(..) {
                    // 会话过期了的，它会留着，先去重新握手。
                    if let TunnResult::WriteToNetwork(sealed) =
                        tunn.encapsulate(&packet, &mut scratch)
                    {
                        out.push(sealed.to_vec());
                    }
                }
            }
            if let Some(to) = to {
                self.guest.outer.send(to, &out).await;
            }
            Ok(())
        })
    }
}

/// 他那边每个 UDP 套接字是一个通道。
struct Letters {
    stack: Stack,
    open: HashMap<SocketAddr, mpsc::Sender<(Dest, Bytes)>>,
}

impl Letters {
    /// 来了一个数据报。是新的套接字就开一个通道，要先有位子。
    fn take(
        &mut self,
        (source, to, data): (SocketAddr, SocketAddr, Bytes),
        seat: impl FnOnce() -> Option<Seat>,
    ) -> Option<(Seat, Letterbox)> {
        if !is_somewhere(to.ip()) || to.port() == 0 {
            return None;
        }
        let letter = (Dest::from(to), data);
        let letter = match self.open.get(&source) {
            None => letter,
            Some(there) => match there.try_send(letter) {
                // 来不及取的丢掉，和网卡忙不过来时一样。
                Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => return None,
                Err(mpsc::error::TrySendError::Closed(letter)) => letter,
            },
        };
        self.open.retain(|_, there| !there.is_closed());
        let seat = seat()?;
        let (there, here) = mpsc::channel(LETTERS);
        let _ = there.try_send(letter);
        self.open.insert(source, there);
        let (stack, arrived) = (self.stack.clone(), AsyncMutex::new(here));
        Some((seat, Letterbox { stack, source, arrived }))
    }
}

struct Letterbox {
    stack: Stack,
    source: SocketAddr,
    arrived: AsyncMutex<mpsc::Receiver<(Dest, Bytes)>>,
}

impl Datagrams for Letterbox {
    fn send<'a>(&'a self, from: &'a Dest, data: Bytes) -> BoxFuture<'a, Result<(), LineError>> {
        Box::pin(async move {
            // 他只会发给地址，回来的也一定是地址。
            let Some(ip) = from.host.ip() else { return Ok(()) };
            match self.stack.send_from((ip, from.port).into(), self.source, &data) {
                Err(e) if e.kind() == io::ErrorKind::BrokenPipe => Err(LineError::Closed),
                _ => Ok(()),
            }
        })
    }

    fn recv(&self) -> BoxFuture<'_, Result<(Dest, Bytes), LineError>> {
        Box::pin(async move { self.arrived.lock().await.recv().await.ok_or(LineError::Closed) })
    }
}

/// 目标连上以后才真的打开的连接。
enum Late {
    Waiting(BoxFuture<'static, io::Result<Stream>>),
    Open(Stream),
    Gone,
}

impl Late {
    fn poll_open(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Pin<&mut Stream>>> {
        if let Self::Waiting(open) = self {
            *self = match ready!(open.as_mut().poll(cx)) {
                Ok(stream) => Self::Open(stream),
                Err(e) => {
                    *self = Self::Gone;
                    return Poll::Ready(Err(e));
                }
            };
        }
        Poll::Ready(match self {
            Self::Open(stream) => Ok(Pin::new(stream)),
            _ => Err(io::ErrorKind::BrokenPipe.into()),
        })
    }
}

impl AsyncRead for Late {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        ready!(self.poll_open(cx))?.poll_read(cx, out)
    }
}

impl AsyncWrite for Late {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        ready!(self.poll_open(cx))?.poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_open(cx))?.poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_open(cx))?.poll_shutdown(cx)
    }
}
