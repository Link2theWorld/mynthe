//! 本机程序的数据报。
//!
//! 一个程序的一个口子是一场 `Session`：它发往的每个目标各自定去向（`Leg`），
//! 走同一条路的目标共用一个通道（`Channel`），这样外面看到的是同一个端口，
//! 打洞、语音、游戏都靠它。

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, Weak};
use std::time::Duration;

use bytes::Bytes;
use intake::{Associate, pack, unpack};
use line::{BoxFuture, Datagrams, LineError};
use model::{Dest, Send as Sending, To, Way, Why};
use names::Whose;
use pool::Buf;
use pool::steps;
use tokio::io::AsyncReadExt;
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{OnceCell, mpsc};
use tokio::task::{AbortHandle, JoinSet};
use tokio::time::{Instant, MissedTickBehavior, interval};

use crate::decide::{Said, Seen};
use crate::flows::{Flow, How, Moved, Seat, Stopwatch};
use crate::hub::{Hub, Trouble, within};
use crate::overhear;
use crate::setup::Setup;

/// 一个目标这么久没有来往就忘掉它。
const IDLE: Duration = Duration::from_secs(120);
pub(crate) const TIDY: Duration = Duration::from_secs(15);
/// 一场里最多记多少个目标。下载软件会找几千个，满了先忘最久没用的。
const LEGS: usize = 1024;
/// 去向还没定下来时，每个目标最多先攒几个包，多的丢掉。
const WAITING: usize = 32;
/// 去域名的包，等这么久还没有回音，就不指望了。
const HOPE: Duration = Duration::from_secs(5);

/// 回答送回给程序。
pub(crate) trait Back: Send + Sync + 'static {
    /// 送不进去就当丢包，不等。`from` 是线路那头说的来处；`asked` 是对得上的那个目标，
    /// 照程序当初写的样子，对不上就是空的。
    fn give(&self, from: &Dest, asked: Option<&Dest>, data: &[u8]);
}

/// 一个程序的一个口子。丢掉就全部关掉。
pub(crate) struct Session {
    hub: Arc<Hub>,
    /// 来历，目标留着空，每个目标各填各的。
    seen: Seen,
    back: Arc<dyn Back>,
    legs: HashMap<Dest, Leg>,
    channels: Arc<Channels>,
    tasks: JoinSet<()>,
}

struct Leg {
    line: Arc<LegLine>,
    queue: mpsc::Sender<Bytes>,
    used: Instant,
    /// 上次整理时的流量，变了说明还有来往。
    moved: Moved,
}

/// 一个目标定下了去向。`Seat` 留在 `Opening::run` 栈上，叫停时立刻销账。
struct Joined {
    flow: Arc<Flow>,
    channel: Arc<Channel>,
    /// 直连时是查好的地址，别的时候就是原来的目标。
    to: Dest,
    /// 程序当初写的目标。接管全机时是我们给的假地址，回答要装成从那里来的。
    asked: Dest,
}

/// 走哪条路；直连时 IPv4 和 IPv6 要分开，各用各的套接字。
type Key = (Way, bool);
type Cell = Arc<OnceCell<Arc<Channel>>>;
type LegLine = OnceLock<Joined>;

#[derive(Default)]
struct Channels(Mutex<HashMap<Key, Cell>>);

/// 一个通道，和守着它收包的任务。没有目标用它时就丢掉，任务跟着停。
struct Channel {
    by: Arc<dyn Datagrams>,
    /// 回来的包是哪个目标的。
    legs: Mutex<Legs>,
    receiving: OnceLock<AbortHandle>,
}

#[derive(Default)]
struct Legs {
    all: HashMap<Dest, Weak<LegLine>>,
    /// 去的时候写的是域名，很多线路回来时却写地址。头一个回答对上以后记在这里。
    learned: HashMap<Dest, Weak<LegLine>>,
    /// 去了域名、还没有对上地址的，先去的在前。
    unmet: VecDeque<Unmet>,
    /// 实在对不上号，流量就算在最近的一个头上。
    latest: Weak<LegLine>,
}

struct Unmet {
    port: u16,
    since: Instant,
    leg: Weak<LegLine>,
}

impl Legs {
    fn add(&mut self, to: Dest, leg: &Arc<LegLine>) {
        self.all.retain(|_, l| l.strong_count() > 0);
        self.learned.retain(|_, l| l.strong_count() > 0);
        self.latest = Arc::downgrade(leg);
        if to.host.ip().is_none() {
            let (port, since) = (to.port, Instant::now());
            self.unmet.push_back(Unmet { port, since, leg: self.latest.clone() });
        }
        self.all.insert(to, self.latest.clone());
    }

    /// 这个回答是哪个目标的。
    fn whose(&mut self, from: &Dest) -> Option<Arc<LegLine>> {
        let known = |map: &HashMap<Dest, Weak<LegLine>>| map.get(from).and_then(Weak::upgrade);
        if let Some(leg) = known(&self.all).or_else(|| known(&self.learned)) {
            // 有的线路回来时也写域名，那就不用再等它的地址了。
            if !self.unmet.is_empty() && from.host.ip().is_none() {
                self.unmet.retain(|u| !std::ptr::eq(u.leg.as_ptr(), Arc::as_ptr(&leg)));
            }
            return Some(leg);
        }
        from.host.ip()?;
        // 先问的多半先答；问了很久都没动静的，多半不会答了。
        self.unmet.retain(|u| u.leg.strong_count() > 0);
        let fits = |u: &Unmet| u.port == from.port;
        let lively = |u: &Unmet| fits(u) && u.since.elapsed() < HOPE;
        let at = self.unmet.iter().position(lively);
        let met = self.unmet.remove(at.or_else(|| self.unmet.iter().position(fits))?)?;
        self.learned.insert(from.clone(), met.leg.clone());
        met.leg.upgrade()
    }
}

impl Drop for Channel {
    fn drop(&mut self) {
        if let Some(task) = self.receiving.get() {
            task.abort();
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        // 本机程序关掉会话时，还活着的各目标记为本机先关。
        for leg in self.legs.values() {
            if let Some(joined) = leg.line.get() {
                joined.flow.set_end(How::Local);
            }
        }
    }
}

impl Session {
    pub fn new(hub: Arc<Hub>, seen: Seen, back: Arc<dyn Back>) -> Self {
        Self {
            hub,
            seen,
            back,
            legs: HashMap::new(),
            channels: Arc::default(),
            tasks: JoinSet::new(),
        }
    }

    /// 程序发来一个包。
    pub async fn send(&mut self, dest: &Dest, data: Bytes) {
        while self.tasks.try_join_next().is_some() {}
        let stale = self.legs.get(dest).is_none_or(|leg| leg.queue.is_closed());
        if stale {
            self.open_leg(dest);
        }
        let Some(leg) = self.legs.get_mut(dest) else { return };
        leg.used = Instant::now();
        // 去向定下来、攒着的也发完了，就直接发，少转一手。
        if let Some(joined) = leg.line.get()
            && leg.queue.capacity() == WAITING
        {
            joined.pass(data).await;
        } else {
            let _ = leg.queue.try_send(data);
        }
    }

    fn open_leg(&mut self, dest: &Dest) {
        if self.legs.len() >= LEGS {
            let oldest = self.legs.iter().min_by_key(|(_, leg)| leg.used).map(|(d, _)| d.clone());
            if let Some(old) = oldest.and_then(|d| self.legs.remove(&d))
                && let Some(joined) = old.line.get()
            {
                joined.flow.set_end(How::Closed);
            }
        }
        let (queue, waiting) = mpsc::channel(WAITING);
        let line = Arc::new(OnceLock::new());
        let mut seen = self.seen.clone();
        (seen.host, seen.port) = (dest.host.clone(), dest.port);
        let opening = Opening {
            hub: self.hub.clone(),
            seen,
            dest: dest.clone(),
            back: self.back.clone(),
            channels: self.channels.clone(),
            watch: Stopwatch::new(),
        };
        self.tasks.spawn(opening.run(line.clone(), waiting));
        let leg = Leg { line, queue, used: Instant::now(), moved: Moved::default() };
        self.legs.insert(dest.clone(), leg);
    }

    /// 忘掉很久没用的目标，和没有目标在用的通道。
    pub fn tidy(&mut self) {
        self.legs.retain(|_, leg| {
            let moved = leg.line.get().map(|j| j.flow.meter.read()).unwrap_or_default();
            if std::mem::replace(&mut leg.moved, moved) != moved {
                leg.used = Instant::now();
            }
            let keep = leg.used.elapsed() < IDLE && !leg.queue.is_closed();
            if !keep && let Some(joined) = leg.line.get() {
                joined.flow.set_end(How::Finished);
            }
            keep
        });
        self.channels.tidy();
    }

    /// 一个目标都不剩了。
    pub fn is_quiet(&self) -> bool {
        self.legs.is_empty()
    }
}

/// 给一个新目标定去向、开通道，然后把攒着的包发出去。
struct Opening {
    hub: Arc<Hub>,
    seen: Seen,
    dest: Dest,
    back: Arc<dyn Back>,
    channels: Arc<Channels>,
    watch: Stopwatch,
}

struct FailedJoin {
    rule: Option<u32>,
    to: To,
    way: Way,
    error: Trouble,
}

impl Opening {
    async fn run(mut self, line: Arc<LegLine>, mut waiting: mpsc::Receiver<Bytes>) {
        let Some(setup) = self.hub.now.get() else { return };
        let mut heard = Vec::new();
        if setup.overhears(&self.seen) {
            let name;
            (heard, name) = overhear::datagrams(&mut waiting).await;
            self.seen.overheard(name);
        }
        let (seat, joined) = match self.join(&setup).await {
            Ok(got) => got,
            Err(failed) => {
                self.hub.fail(
                    self.seen,
                    failed.rule,
                    failed.to,
                    failed.way,
                    self.watch.finish(),
                    &failed.error,
                );
                return tracing::debug!("{}", failed.error);
            }
        };
        joined.channel.legs().add(joined.to.clone(), &line);
        let Some(joined) = line.set(joined).ok().and_then(|()| line.get()) else { return };
        self.hub.recheck(&setup, &seat).await;
        drop(setup);
        for data in heard {
            joined.pass(data).await;
        }
        loop {
            tokio::select! {
                biased;
                () = seat.closed() => {
                    seat.finish(How::Closed);
                    return;
                }
                next = waiting.recv() => match next {
                    Some(data) => joined.pass(data).await,
                    None => {
                        seat.finish(How::Finished);
                        return; // 这个目标被忘掉了
                    }
                },
            }
        }
    }

    async fn join(&mut self, setup: &Arc<Setup>) -> Result<(Seat, Joined), FailedJoin> {
        steps::watch(self.watch.steps(), self.find_way(setup)).await
    }

    async fn find_way(&mut self, setup: &Arc<Setup>) -> Result<(Seat, Joined), FailedJoin> {
        let said = match self.hub.consult(setup, &mut self.seen).await {
            Ok(said) => said,
            Err(why) => {
                self.watch.mark_routed();
                return Err(FailedJoin {
                    rule: None,
                    to: To::Refuse,
                    way: Way::Refuse(why),
                    error: Trouble::Refused(why),
                });
            }
        };
        let (way, _) = self.hub.settle(setup, said, &self.seen).await;
        self.watch.mark_routed();
        let way = setup.for_datagrams(way);
        let wrap = |error| FailedJoin { rule: said.rule, to: said.to, way, error };
        match way {
            Way::Refuse(why) => Err(wrap(Trouble::Refused(why))),
            Way::Direct => self.join_direct(setup, said).await.map_err(wrap),
            way @ Way::Line(id) => {
                self.watch.mark_dial_start();
                let entry = setup.lines.get(&id);
                let entry = entry.ok_or_else(|| wrap(Trouble::Refused(Why::PickGone)))?;
                let to = self
                    .hub
                    .as_taken(setup, way, &mut self.seen, Whose::Target)
                    .await
                    .map_err(wrap)?;
                let open = async { Ok(entry.reach(within(entry.line.datagrams())).await?) };
                let channel =
                    self.channels.get((way, false), &self.back, open).await.map_err(wrap)?;
                self.watch.mark_dial_end();
                let timing = self.watch.finish();
                let seat = self.hub.seat(&self.seen, said, way, timing, entry.at.now());
                let flow = seat.flow().clone();
                Ok((seat, Joined { flow, channel, to, asked: self.dest.clone() }))
            }
        }
    }

    async fn join_direct(
        &mut self,
        setup: &Arc<Setup>,
        said: Said,
    ) -> Result<(Seat, Joined), Trouble> {
        self.watch.mark_dial_start();
        if self.seen.addresses.is_none() {
            let found = self.hub.addresses(setup, &self.seen.host, Whose::Direct).await;
            self.seen.addresses = Some(found.map_err(Trouble::Refused)?);
        }
        let found = self.seen.addresses.as_deref().unwrap_or_default();
        let found = self.seen.host.ip().or_else(|| found.first().copied());
        let found = found.ok_or(Trouble::Refused(Why::NoAddress))?;
        if !self.hub.may_reach(&self.seen, found) {
            return Err(Trouble::Refused(Why::Private));
        }
        let to = SocketAddr::new(found, self.dest.port);
        let open = async {
            let socket = self.hub.tools.dial.udp(to).map_err(Trouble::Direct)?;
            Ok(Arc::new(Direct(socket)) as Arc<dyn Datagrams>)
        };
        let channel = self.channels.get((Way::Direct, to.is_ipv6()), &self.back, open).await?;
        self.watch.mark_dial_end();
        let seat = self.hub.seat(&self.seen, said, Way::Direct, self.watch.finish(), Some(found));
        let flow = seat.flow().clone();
        Ok((seat, Joined { flow, channel, to: to.into(), asked: self.dest.clone() }))
    }
}

impl Joined {
    async fn pass(&self, data: Bytes) {
        let len = data.len();
        match self.channel.by.send(&self.to, data).await {
            Ok(()) => self.flow.meter.up(len),
            Err(_) => {
                self.flow.set_end(How::Broken);
                self.flow.close(); // 通道断了，下一个包会重新开
            }
        }
    }
}

impl Channels {
    fn lock(&self) -> MutexGuard<'_, HashMap<Key, Cell>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// 走同一条路的目标同时来要时只开一次。开失败了下一个再试。
    async fn get(
        &self,
        key: Key,
        back: &Arc<dyn Back>,
        open: impl Future<Output = Result<Arc<dyn Datagrams>, Trouble>>,
    ) -> Result<Arc<Channel>, Trouble> {
        let cell = {
            let mut all = self.lock();
            // 断了的通道拿掉，重新开。
            if all.get(&key).and_then(|c| c.get()).is_some_and(|c| c.is_broken()) {
                all.remove(&key);
            }
            all.entry(key).or_default().clone()
        };
        let start = async {
            let by = open.await?;
            let (legs, receiving) = (Mutex::default(), OnceLock::new());
            let channel = Arc::new(Channel { by: by.clone(), legs, receiving });
            let task = tokio::spawn(receive(Arc::downgrade(&channel), by, back.clone()));
            let _ = channel.receiving.set(task.abort_handle());
            Ok::<_, Trouble>(channel)
        };
        cell.get_or_try_init(|| start).await.cloned()
    }

    fn tidy(&self) {
        // 只剩表里这一份，说明没有目标在用。
        self.lock().retain(|_, cell| cell.get().is_none_or(|c| Arc::strong_count(c) > 1));
    }
}

impl Channel {
    fn legs(&self) -> MutexGuard<'_, Legs> {
        self.legs.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn is_broken(&self) -> bool {
        self.receiving.get().is_some_and(AbortHandle::is_finished)
    }

    /// 送回给程序，并且记账。
    fn give(&self, back: &dyn Back, from: &Dest, data: &[u8]) {
        let (leg, latest) = {
            let mut legs = self.legs();
            (legs.whose(from), legs.latest.upgrade())
        };
        let joined = leg.as_ref().and_then(|l| l.get());
        back.give(from, joined.map(|j| &j.asked), data);
        if let Some(joined) = joined.or_else(|| latest.as_ref().and_then(|l| l.get())) {
            joined.flow.meter.down(data.len());
        }
    }
}

async fn receive(channel: Weak<Channel>, by: Arc<dyn Datagrams>, back: Arc<dyn Back>) {
    // 通道断了就停，下一个包会重新开。
    while let Ok((from, data)) = by.recv().await {
        let Some(channel) = channel.upgrade() else { return };
        channel.give(&*back, &from, &data);
    }
}

/// 直连用的套接字。一个口子对所有目标用同一个，外面看到的端口才不会变。
struct Direct(UdpSocket);

impl Datagrams for Direct {
    fn send<'a>(&'a self, to: &'a Dest, data: Bytes) -> BoxFuture<'a, Result<(), LineError>> {
        Box::pin(async move {
            let Some(ip) = to.host.ip() else { return Ok(()) };
            // 发不出去就当丢包，和普通 UDP 一样。
            let _ = self.0.send_to(&data, (ip, to.port)).await;
            Ok(())
        })
    }

    fn recv(&self) -> BoxFuture<'_, Result<(Dest, Bytes), LineError>> {
        Box::pin(async move {
            let (from, data) = next_packet(&self.0).await.map_err(LineError::dial)?;
            Ok((from.into(), data))
        })
    }
}

/// 开一个给外面的人来连的 UDP 口子。
#[cfg(feature = "server")]
pub(crate) fn listen(at: SocketAddr) -> io::Result<UdpSocket> {
    let socket = std::net::UdpSocket::bind(at)?;
    socket.set_nonblocking(true)?;
    let socket = UdpSocket::from_std(socket)?;
    let about = socket2::SockRef::from(&socket);
    // 系统有上限，设不到这么大也没关系。
    let _ = about.set_recv_buffer_size(crate::dial::UDP_BUFFER);
    let _ = about.set_send_buffer_size(crate::dial::UDP_BUFFER);
    Ok(socket)
}

/// 收一个包。有包了才借缓冲，空闲的口子不占内存。
async fn next_packet(socket: &UdpSocket) -> io::Result<(SocketAddr, Bytes)> {
    loop {
        socket.readable().await?;
        let mut buf = Buf::large();
        match socket.try_recv_from(&mut buf) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            // 对方端口关了，Windows 和直连的套接字会从这里报出来，不影响继续收。
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionRefused
                ) => {}
            Err(e) => return Err(e),
            Ok((n, from)) => {
                return Ok((from, Bytes::copy_from_slice(buf.get(..n).unwrap_or(&[]))));
            }
        }
    }
}

/// SOCKS5 的 UDP 口子：回答要带上是从哪里来的。
struct ToApp {
    socket: UdpSocket,
    /// 只认第一个来说话的程序。
    app: OnceLock<SocketAddr>,
}

impl Back for ToApp {
    fn give(&self, from: &Dest, _: Option<&Dest>, data: &[u8]) {
        if let Some(app) = self.app.get() {
            let _ = self.socket.try_send_to(&pack(from, data), *app);
        }
    }
}

/// 伺候一个 SOCKS5 的 UDP 口子，直到控制连接断开。
pub(crate) async fn serve(hub: &Arc<Hub>, mut ask: Associate, seen: Seen) -> Result<(), Trouble> {
    let mut watch = Stopwatch::new();
    if let Err((to, why)) = refuse_early(hub, &seen).await {
        watch.mark_routed();
        let err = Trouble::Refused(why);
        hub.fail(seen, None, to, Way::Refuse(why), watch.finish(), &err);
        let _ = ask.refuse().await;
        return Err(err);
    }
    let from = seen.from.map(|f| f.ip());
    let open = async {
        let socket = UdpSocket::bind((ask.gate()?, 0)).await?;
        ask.accept(socket.local_addr()?).await.map(|()| socket)
    };
    let socket = open.await.map_err(Trouble::Relay)?;
    let back = Arc::new(ToApp { socket, app: OnceLock::new() });
    let mut session = Session::new(hub.clone(), seen, back.clone());
    let mut control = ask.conn;
    let mut tidy = interval(TIDY);
    tidy.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            // 控制连接断开，口子就关掉（RFC 1928 第 7 节）。
            _ = until_closed(&mut control) => return Ok(()),
            _ = tidy.tick() => session.tidy(),
            packet = next_packet(&back.socket) => {
                let (source, packet) = packet.map_err(Trouble::Relay)?;
                // 要和登录的是同一台设备，而且只认第一个来说话的程序，别的一概不理。
                if Some(source.ip()) != from || *back.app.get_or_init(|| source) != source {
                    continue;
                }
                if let Some((dest, at)) = unpack(&packet) {
                    session.send(&dest, packet.slice(at..)).await;
                }
            }
        }
    }
}

/// 不看规则、全部送到一处时，能不能传数据报当场就知道：不能就当场拒绝，程序才会换别的办法。
async fn refuse_early(hub: &Arc<Hub>, seen: &Seen) -> Result<(), (To, Why)> {
    let Some(setup) = hub.now.get() else { return Err((To::Refuse, Why::NoRule)) };
    match setup.send() {
        Sending::Rules if setup.rules.is_empty() => Err((To::Refuse, Why::NoRule)),
        Sending::Rules => Ok(()),
        Sending::All(to) => {
            match setup.for_datagrams(hub.settle(&setup, to.into(), seen).await.0) {
                Way::Refuse(why) => Err((to, why)),
                _ => Ok(()),
            }
        }
    }
}

async fn until_closed(control: &mut TcpStream) -> io::Result<()> {
    let mut nothing = [0; 64];
    while control.read(&mut nothing).await? > 0 {}
    Ok(())
}
