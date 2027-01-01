//! 给 HY2 服务端 `quinn` 用的 UDP 套接字包装：收发之间可选加解密 salamander 混淆。
//!
//! 管：把 `Door::udp` 交进来的 `tokio::net::UdpSocket` 接进 `quinn::AsyncUdpSocket`，
//! 并在配置了 `gate` 时用 `line::parts::hy2::cover` 给每个 UDP 包盖上和揭开混淆。
//! 不管：端口绑定、连接状态、QUIC 握手。

use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, ready};

use line::parts::hy2::cover::{SALT, cover, uncover};
use model::Secret;
use quinn::{AsyncUdpSocket, UdpPoller};
use quinn_udp::{RecvMeta, Transmit, UdpSocketState};
use tokio::io::Interest;
use tokio::net::UdpSocket;

/// 一次 GSO 最多合发多少个包，与客户端 `line/src/hy2/gate.rs` 一致。
const TOGETHER: usize = 32;

pub struct ObfsUdp {
    socket: UdpSocket,
    state: UdpSocketState,
    password: Option<Secret>,
    covered: Mutex<Vec<u8>>,
}

impl ObfsUdp {
    pub fn new(socket: UdpSocket, password: Option<Secret>) -> io::Result<Self> {
        let state = UdpSocketState::new((&socket).into())?;
        Ok(Self { socket, state, password, covered: Mutex::default() })
    }

    fn send_raw(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        let send = || self.state.send((&self.socket).into(), transmit);
        self.socket.try_io(Interest::WRITABLE, send)
    }
}

impl AsyncUdpSocket for ObfsUdp {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(Poller(self))
    }

    fn try_send(&self, t: &Transmit<'_>) -> io::Result<()> {
        let Some(password) = &self.password else {
            return self.send_raw(t);
        };
        let mut covered = lock(&self.covered);
        covered.clear();
        let mut salts = [[0; SALT]; TOGETHER];
        hello::random(salts.as_flattened_mut()).map_err(io::Error::other)?;
        let each = t.segment_size.unwrap_or(t.contents.len()).max(1);
        for (packet, salt) in t.contents.chunks(each).zip(salts) {
            cover(password.reveal().as_bytes(), salt, packet, &mut covered);
        }
        let out =
            Transmit { contents: &covered, segment_size: t.segment_size.map(|n| n + SALT), ..*t };
        self.send_raw(&out)
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let count = loop {
            ready!(self.socket.poll_recv_ready(cx))?;
            let recv = || self.state.recv((&self.socket).into(), bufs, meta);
            match self.socket.try_io(Interest::READABLE, recv) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Ok(n) => break n,
                Err(e) => return Poll::Ready(Err(e)),
            }
        };
        if let Some(password) = &self.password {
            for (m, buf) in meta.iter_mut().zip(bufs).take(count) {
                let data = buf.get_mut(..m.len).unwrap_or_default();
                m.len = uncover(password.reveal().as_bytes(), data, m.stride);
                m.stride = m.stride.saturating_sub(SALT);
            }
        }
        Poll::Ready(Ok(count))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.state.max_gso_segments().min(TOGETHER)
    }

    fn max_receive_segments(&self) -> usize {
        self.state.gro_segments()
    }

    fn may_fragment(&self) -> bool {
        self.state.may_fragment()
    }
}

struct Poller(Arc<ObfsUdp>);

impl UdpPoller for Poller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.socket.poll_send_ready(cx)
    }
}

impl fmt::Debug for ObfsUdp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ObfsUdp")
    }
}

impl fmt::Debug for Poller {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Poller")
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}
