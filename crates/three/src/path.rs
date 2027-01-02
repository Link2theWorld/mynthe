//! QUIC 收发包的口子：自己的套接字，或者从别的线路里穿过去。

use std::io::{self, IoSliceMut};
use std::net::{Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use bytes::Bytes;
use quinn::{AsyncUdpSocket, UdpPoller};
use quinn_udp::{RecvMeta, Transmit, UdpSocketState};
use tokio::io::Interest;
use tokio::net::UdpSocket;

/// 等到有地方放下一个要发的。
pub type Room = Pin<Box<dyn Future<Output = io::Result<()>> + Send + Sync>>;

/// 不是套接字，但能收发数据报的东西。发到哪里它自己知道。
pub trait Tunnel: Send + Sync {
    /// 满了报 `WouldBlock`。
    fn try_send(&self, data: &[u8]) -> io::Result<()>;
    fn poll_recv(&self, cx: &mut Context<'_>) -> Poll<io::Result<Bytes>>;
    fn room(&self) -> Room;
}

pub enum Path {
    /// 真的套接字，和它发去的地方。
    Own(Own),
    /// 从另一条线路里穿过去。
    Over(Box<dyn Tunnel>),
}

pub struct Own {
    socket: UdpSocket,
    state: UdpSocketState,
    to: SocketAddr,
}

impl Path {
    /// 穿过别的线路时不知道服务器的地址，QUIC 又非要一个，就给它这个。不会真的往那里发。
    pub const UNKNOWN: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);

    pub fn own(socket: UdpSocket, to: SocketAddr) -> io::Result<Self> {
        let state = UdpSocketState::new((&socket).into())?;
        Ok(Self::Own(Own { socket, state, to }))
    }

    /// 发去哪里。穿过别的线路时不知道。
    pub fn to(&self) -> Option<SocketAddr> {
        match self {
            Self::Own(own) => Some(own.to),
            Self::Over(_) => None,
        }
    }

    pub fn send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        match self {
            Self::Own(own) => own.send(transmit),
            Self::Over(through) => through.try_send(transmit.contents),
        }
    }

    pub fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let through = match self {
            Self::Own(own) => return own.poll_recv(cx, bufs, meta),
            Self::Over(through) => through,
        };
        let mut count = 0;
        for (buf, meta) in bufs.iter_mut().zip(meta) {
            let data: Bytes = match through.poll_recv(cx) {
                Poll::Ready(Ok(data)) => data,
                _ if count > 0 => break,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            };
            count += 1;
            let len = data.len().min(buf.len());
            if let (Some(room), Some(data)) = (buf.get_mut(..len), data.get(..len)) {
                room.copy_from_slice(data);
            }
            *meta = RecvMeta { len, stride: len, ..RecvMeta::default() };
        }
        Poll::Ready(Ok(count))
    }

    /// `room` 是上次没等完的，接着等。
    pub fn poll_room(&self, room: &mut Option<Room>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self {
            Self::Own(own) => own.socket.poll_send_ready(cx),
            Self::Over(through) => {
                let ready = ready!(room.get_or_insert_with(|| through.room()).as_mut().poll(cx));
                *room = None;
                Poll::Ready(ready)
            }
        }
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        match self {
            Self::Own(own) => own.socket.local_addr(),
            Self::Over(_) => Ok((Ipv4Addr::UNSPECIFIED, 0).into()),
        }
    }

    /// 一次最多把几个包合在一起发。
    pub fn most_sent(&self) -> usize {
        match self {
            Self::Own(own) => own.state.max_gso_segments(),
            Self::Over(_) => 1,
        }
    }

    pub fn most_received(&self) -> usize {
        match self {
            Self::Own(own) => own.state.gro_segments(),
            Self::Over(_) => 1,
        }
    }

    pub fn may_fragment(&self) -> bool {
        // 里面那条能装多大的包问不出来，就一直用最小的，不去试更大的。
        match self {
            Self::Own(own) => own.state.may_fragment(),
            Self::Over(_) => true,
        }
    }
}

impl Own {
    fn send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        // 除了“现在发不了”，别的错都当丢包，由 QUIC 重发。`UdpSocketState::send` 就是这么做的。
        let send = || self.state.send((&self.socket).into(), transmit);
        self.socket.try_io(Interest::WRITABLE, send)
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        loop {
            ready!(self.socket.poll_recv_ready(cx))?;
            let recv = || self.state.recv((&self.socket).into(), bufs, meta);
            match self.socket.try_io(Interest::READABLE, recv) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                done => return Poll::Ready(done),
            }
        }
    }
}

/// 最简单的用法：一个口子用到底。
pub struct Door {
    path: Path,
    /// QUIC 以为服务器在哪里。
    at: SocketAddr,
}

impl Door {
    pub fn new(path: Path, port: u16) -> Arc<Self> {
        let at = path.to().unwrap_or_else(|| (Path::UNKNOWN, port).into());
        Arc::new(Self { path, at })
    }

    pub fn at(&self) -> SocketAddr {
        self.at
    }
}

impl AsyncUdpSocket for Door {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(Poller { door: self, room: None })
    }

    fn try_send(&self, t: &Transmit<'_>) -> io::Result<()> {
        self.path.send(&Transmit { src_ip: None, ..*t })
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let count = ready!(self.path.poll_recv(cx, bufs, meta))?;
        // 真的套接字照实说是谁发来的，QUIC 自己会扔掉别处来的。
        if self.path.to().is_none() {
            meta.iter_mut().take(count).for_each(|meta| meta.addr = self.at);
        }
        Poll::Ready(Ok(count))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.path.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.path.most_sent()
    }

    fn max_receive_segments(&self) -> usize {
        self.path.most_received()
    }

    fn may_fragment(&self) -> bool {
        self.path.may_fragment()
    }
}

struct Poller {
    door: Arc<Door>,
    room: Option<Room>,
}

impl UdpPoller for Poller {
    fn poll_writable(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let me = &mut *self;
        me.door.path.poll_room(&mut me.room, cx)
    }
}

impl std::fmt::Debug for Door {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Door")
    }
}

impl std::fmt::Debug for Poller {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Poller")
    }
}
