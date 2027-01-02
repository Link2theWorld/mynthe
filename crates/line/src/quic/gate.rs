//! 给 QUIC 用的 UDP 口子：在真的口子上面加混淆和换端口，QUIC 自己不知道。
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

use model::{Dest, Secret};
use quinn::{AsyncUdpSocket, UdpPoller};
use quinn_udp::{RecvMeta, Transmit};
use three::{Path, Room};
use tokio::time::{Instant, Sleep, sleep};

use crate::hy2::cover::{SALT, cover, uncover};
use crate::pulse::Pulse;
use crate::{Dial, UdpWire};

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
    server: Dest,
    /// QUIC 以为服务器在哪里。
    pub at: SocketAddr,
    password: Option<Secret>,
    hop: Option<Hop>,
    paths: Mutex<Paths>,
    /// 混淆以后的包拼在这里，反复用。
    covered: Mutex<Vec<u8>>,
    pub pulse: Arc<Pulse>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Gate {
    pub fn new(
        dial: Arc<dyn Dial>,
        server: Dest,
        password: Option<Secret>,
        hop: Option<Hop>,
    ) -> io::Result<Self> {
        let now = Arc::new(path(&*dial, &server, hop.as_ref())?);
        let known = server.host.ip().filter(|_| now.to().is_some());
        let at = SocketAddr::new(known.unwrap_or(Path::UNKNOWN.into()), server.port);
        let alarm = Box::pin(sleep(hop.as_ref().map_or(Duration::ZERO, |h| h.every)));
        let paths = Mutex::new(Paths { now, old: None, alarm, waiting: None });
        Ok(Self {
            dial,
            server,
            at,
            password,
            hop,
            paths,
            covered: Mutex::default(),
            pulse: Arc::new(Pulse::new()),
        })
    }

    fn now(&self) -> Arc<Path> {
        lock(&self.paths).now.clone()
    }

    /// 网络换了：在新网络上开一个新口子，连接接着用。开不了就留着旧的，等下次。
    pub fn moved(&self) {
        self.pulse.doubt();
        let Ok(new) = path(&*self.dial, &self.server, self.hop.as_ref()) else { return };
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
                if let Ok(new) = path(&*self.dial, &self.server, Some(hop)) {
                    paths.old = Some(std::mem::replace(&mut paths.now, Arc::new(new)));
                }
            }
        }
        paths.waiting = Some(cx.waker().clone());
        (paths.now.clone(), paths.old.clone())
    }
}

fn path(dial: &dyn Dial, server: &Dest, hop: Option<&Hop>) -> io::Result<Path> {
    let mut random = [0; 4];
    hello::random(&mut random).map_err(io::Error::other)?;
    let port = hop.and_then(|h| h.ports.pick(u32::from_ne_bytes(random)));
    let to = Dest::new(server.host.clone(), port.unwrap_or(server.port));
    Ok(match dial.udp_wire(&to)? {
        UdpWire::Own(socket, to) => Path::own(socket, to)?,
        UdpWire::Over(through) => Path::Over(Box::new(through)),
    })
}

impl AsyncUdpSocket for Gate {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(Poller { gate: self, room: None })
    }

    fn try_send(&self, t: &Transmit<'_>) -> io::Result<()> {
        let path = self.now();
        self.pulse.sent();
        let to = path.to().unwrap_or(self.at);
        let mut out = Transmit { destination: to, src_ip: None, ..*t };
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
            meta.addr = self.at;
            if let Some(password) = &self.password {
                let data = buf.get_mut(..meta.len).unwrap_or_default();
                meta.len = uncover(password.reveal().as_bytes(), data, meta.stride);
                meta.stride = meta.stride.saturating_sub(SALT);
            }
        }
        Poll::Ready(Ok(count))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.now().local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.now().most_sent().min(TOGETHER)
    }

    fn max_receive_segments(&self) -> usize {
        self.now().most_received()
    }

    fn may_fragment(&self) -> bool {
        self.now().may_fragment()
    }
}

struct Poller {
    gate: Arc<Gate>,
    /// 正等着前一条线路腾地方。
    room: Option<Room>,
}

impl UdpPoller for Poller {
    fn poll_writable(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let me = &mut *self;
        me.gate.now().poll_room(&mut me.room, cx)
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
