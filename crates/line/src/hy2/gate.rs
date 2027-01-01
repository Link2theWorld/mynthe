//! 给 QUIC 用的 UDP 口子：在真的套接字上面加混淆和换端口，QUIC 自己不知道。
//!
//! 换端口：每隔一阵换一个新的本机端口和服务器端口，避开只盯着一对端口限速的网络。
//! 旧的再留一轮，收路上还没到的包。对 QUIC 来说服务器的地址一直没变。

use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::ops::RangeInclusive;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker, ready};
use std::time::Duration;

use model::Secret;
use quinn::{AsyncUdpSocket, UdpPoller};
use quinn_udp::{RecvMeta, Transmit, UdpSocketState};
use tokio::io::Interest;
use tokio::net::UdpSocket;
use tokio::time::{Instant, Sleep, sleep};

use super::cover::{SALT, cover, uncover};
use crate::Dial;
use crate::pulse::Pulse;

/// 一次最多把几个包合在一起发。
const TOGETHER: usize = 32;

/// 服务器开着的端口，几段范围。
#[derive(Clone, Debug, PartialEq)]
pub struct Ports(Vec<RangeInclusive<u16>>);

impl Ports {
    /// 读 `20000-20100,30000` 这样的写法。
    pub fn parse(text: &str) -> Option<Self> {
        let port = |t: &str| t.trim().parse().ok().filter(|p| *p > 0);
        let range = |part: &str| {
            let (from, to) = part.split_once('-').unwrap_or((part, part));
            Some(port(from)?..=port(to)?).filter(|r| !r.is_empty())
        };
        text.split(',').map(range).collect::<Option<_>>().map(Self)
    }

    /// 每个端口被挑中的机会一样。
    pub fn pick(&self, random: u32) -> Option<u16> {
        let total: usize = self.0.iter().map(ExactSizeIterator::len).sum();
        self.0.iter().cloned().flatten().nth(random as usize % total.max(1))
    }
}

#[derive(Clone)]
pub struct Hop {
    pub ports: Ports,
    pub every: Duration,
}

/// 真的套接字，和它发去的地方。
struct Path {
    socket: UdpSocket,
    state: UdpSocketState,
    to: SocketAddr,
}

impl Path {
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

struct Paths {
    now: Arc<Path>,
    old: Option<Arc<Path>>,
    /// 下次换端口的闹钟。
    alarm: Pin<Box<Sleep>>,
    /// 正等着收包的 QUIC。口子换了要叫醒它，不然它还守着旧的。
    waiting: Option<Waker>,
}

pub struct Gate {
    dial: Arc<dyn Dial>,
    server: SocketAddr,
    password: Option<Secret>,
    hop: Option<Hop>,
    paths: Mutex<Paths>,
    /// 混淆以后的包拼在这里，反复用。
    covered: Mutex<Vec<u8>>,
    pub pulse: Pulse,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Gate {
    pub fn new(
        dial: Arc<dyn Dial>,
        server: SocketAddr,
        password: Option<Secret>,
        hop: Option<Hop>,
    ) -> io::Result<Self> {
        let now = Arc::new(path(&*dial, server, hop.as_ref())?);
        let alarm = Box::pin(sleep(hop.as_ref().map_or(Duration::ZERO, |h| h.every)));
        let paths = Mutex::new(Paths { now, old: None, alarm, waiting: None });
        Ok(Self {
            dial,
            server,
            password,
            hop,
            paths,
            covered: Mutex::default(),
            pulse: Pulse::new(),
        })
    }

    fn now(&self) -> Arc<Path> {
        lock(&self.paths).now.clone()
    }

    /// 网络换了：在新网络上开一个新口子，连接接着用。开不了就留着旧的，等下次。
    pub fn moved(&self) {
        self.pulse.doubt();
        let Ok(new) = path(&*self.dial, self.server, self.hop.as_ref()) else { return };
        let mut paths = lock(&self.paths);
        // 旧的也留着收一阵：只是睡了一觉的话，它可能还通。
        paths.old = Some(std::mem::replace(&mut paths.now, Arc::new(new)));
        if let Some(waiting) = paths.waiting.take() {
            waiting.wake();
        }
    }

    /// 到点就换端口。QUIC 一直在等着收包，所以闹钟放在这里就会响，不用另开任务。
    fn paths(&self, cx: &mut Context<'_>) -> (Arc<Path>, Option<Arc<Path>>) {
        let mut paths = lock(&self.paths);
        if let Some(hop) = &self.hop {
            while paths.alarm.as_mut().poll(cx).is_ready() {
                paths.alarm.as_mut().reset(Instant::now() + hop.every);
                // 开不了新的就接着用旧的，下次再换。
                if let Ok(new) = path(&*self.dial, self.server, Some(hop)) {
                    paths.old = Some(std::mem::replace(&mut paths.now, Arc::new(new)));
                }
            }
        }
        paths.waiting = Some(cx.waker().clone());
        (paths.now.clone(), paths.old.clone())
    }
}

fn path(dial: &dyn Dial, server: SocketAddr, hop: Option<&Hop>) -> io::Result<Path> {
    let mut random = [0; 4];
    hello::random(&mut random).map_err(io::Error::other)?;
    let port = hop.and_then(|h| h.ports.pick(u32::from_ne_bytes(random)));
    let to = SocketAddr::new(server.ip(), port.unwrap_or(server.port()));
    let socket = dial.udp(to)?;
    let state = UdpSocketState::new((&socket).into())?;
    Ok(Path { socket, state, to })
}

impl AsyncUdpSocket for Gate {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(Poller(self))
    }

    fn try_send(&self, t: &Transmit<'_>) -> io::Result<()> {
        let path = self.now();
        self.pulse.sent();
        let mut out = Transmit { destination: path.to, src_ip: None, ..*t };
        let Some(password) = &self.password else { return path.send(&out) };
        let mut covered = lock(&self.covered);
        covered.clear();
        let mut salts = [[0; SALT]; TOGETHER];
        hello::random(salts.as_flattened_mut()).map_err(io::Error::other)?;
        let each = t.segment_size.unwrap_or(t.contents.len()).max(1);
        for (packet, salt) in t.contents.chunks(each).zip(salts) {
            cover(password.reveal().as_bytes(), salt, packet, &mut covered);
        }
        out.contents = &covered;
        out.segment_size = t.segment_size.map(|n| n + SALT);
        path.send(&out)
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let (now, old) = self.paths(cx);
        // 旧的出了错不要紧，反正快不用了。
        let late = old.map(|old| old.poll_recv(cx, bufs, meta));
        let count = match late {
            Some(Poll::Ready(Ok(n))) => n,
            _ => ready!(now.poll_recv(cx, bufs, meta))?,
        };
        self.pulse.got();
        for (meta, buf) in meta.iter_mut().zip(bufs).take(count) {
            meta.addr = self.server;
            if let Some(password) = &self.password {
                let data = buf.get_mut(..meta.len).unwrap_or_default();
                meta.len = uncover(password.reveal().as_bytes(), data, meta.stride);
                meta.stride = meta.stride.saturating_sub(SALT);
            }
        }
        Poll::Ready(Ok(count))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.now().socket.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.now().state.max_gso_segments().min(TOGETHER)
    }

    fn max_receive_segments(&self) -> usize {
        self.now().state.gro_segments()
    }

    fn may_fragment(&self) -> bool {
        self.now().state.may_fragment()
    }
}

struct Poller(Arc<Gate>);

impl UdpPoller for Poller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.now().socket.poll_send_ready(cx)
    }
}

impl std::fmt::Debug for Gate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Gate")
    }
}

impl std::fmt::Debug for Poller {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Poller")
    }
}
