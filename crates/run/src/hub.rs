//! 总控：把每条连接送上它该走的路。

use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use intake::{Associate, BadAsk, No};
use line::{LineError, Stream};
use model::{Dest, Host, To, Transport, Way, Why};
use names::Whose;
use pool::steps::{self, Step};
use tokio::net::TcpStream;
use tokio::sync::{Notify, Semaphore, mpsc, watch};
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};

use crate::caller::{Accepted, Caller};
use crate::decide::{Said, Say, Seen};
use crate::exit::Exit;
use crate::finder::{self, Ends, Finder, Naming, Queue, Waiting};
use crate::flows::{FailedNote, Failure, Flow, Flows, Guest, How, Seat, Stopwatch, Timing};
use crate::moves::{Ways, failure_kind};
use crate::overhear;
use crate::ping::Pings;
use crate::relay::relay;
use crate::room::Room;
use crate::setup::{Now, Setup, Tools};
use crate::udp;

/// 开一条线路连接最多等多久：拨号加握手。
pub(crate) const OPEN: Duration = Duration::from_secs(20);
/// 自动挑的组里一条开不通时，一共试几条。
pub(crate) const TRIES: usize = 3;
/// 一个域名有好几个地址时，前一个这么久没连上就同时试下一个（RFC 8305 第 5 节）。
const NEXT_ADDRESS: Duration = Duration::from_millis(250);
/// 最多试几个地址。
const ADDRESSES: usize = 6;
pub(crate) const MB: usize = 1 << 20;
/// 同时测几条线路。
const PROBES: usize = 16;

/// 一条连接出了什么事。日志里只写这个，不写目标。
#[derive(Debug, thiserror::Error)]
pub enum Trouble {
    #[error(transparent)]
    Ask(#[from] BadAsk),
    #[error("拒绝：{0}")]
    Refused(Why),
    #[error(transparent)]
    Line(#[from] LineError),
    #[error("直连失败：{0}")]
    Direct(io::Error),
    #[error("转发中断：{0}")]
    Relay(io::Error),
}

pub(crate) struct Hub {
    pub now: Arc<Now>,
    pub flows: Arc<Flows>,
    pub tools: Tools,
    pub who: Finder,
    /// 有界面在看连接。没有的时候不用去查每条连接是哪个程序的，那很费处理器。
    pub shown: AtomicBool,
    naming: Queue,
    pub exit: Arc<Exit>,
    pub probes: Semaphore,
    pub pings: Pings,
    /// 换了计划就响一下。
    pub planned: Arc<Notify>,
    /// 出口变了就更新。
    pub ways: watch::Sender<Ways>,
    /// 取回来的名单只许写进这个文件夹。空的是不管。
    pub inside: Mutex<Option<PathBuf>>,
    room: Room,
    /// 装好了但是关着：不自己联网，定时测速、更新名单都不做。
    pub resting: AtomicBool,
    /// 核心停掉或丢掉时变真，让所有挂着的定时任务马上退出。
    pub stop: watch::Sender<bool>,
}

/// 送到了：登记好的位子和通了的连接。
pub(crate) struct Reached<T> {
    pub seat: Seat,
    pub by: T,
}

/// 没送到时记住已经定出的规则、去处和原因，方便报 `Change::Failed`。
struct FailedReach {
    rule: Option<u32>,
    to: To,
    way: Way,
    error: Trouble,
}

impl Hub {
    pub fn new(now: Arc<Now>, tools: Tools, exit: Arc<Exit>) -> (Self, Waiting) {
        let (flows, planned) = (Arc::default(), Arc::default());
        let who = Finder::new(exit.phone.clone());
        let (ways, _) = watch::channel(Ways { epoch: 1, version: 1 });
        let (stop, _) = watch::channel(false);
        let (naming, waiting) = mpsc::unbounded_channel();
        let (probes, shown) = (Semaphore::new(PROBES), AtomicBool::new(false));
        let pings = Pings::new();
        let hub = Self {
            now,
            flows,
            tools,
            who,
            shown,
            naming,
            exit,
            probes,
            pings,
            planned,
            ways,
            inside: Mutex::default(),
            room: Room::default(),
            resting: AtomicBool::new(false),
            stop,
        };
        (hub, waiting)
    }

    pub fn inside(&self) -> Option<PathBuf> {
        self.inside.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// 又来一个。太多了，或者缓冲用得太多，就没有位子：直接不理新来的，不影响已经在用的。
    pub fn enter(&self) -> Option<Guest> {
        let limits = &self.now.get()?.limits;
        let guest = self.flows.enter(limits.connections)?;
        let fits = pool::lent() <= limits.buffers_mb * MB;
        (fits && (self.exit.phone.is_none() || self.room.has_some(self))).then_some(guest)
    }

    /// 手机上内存最多用多少字节，到了就不收新的连接。
    #[cfg(test)]
    pub fn keep_under(&self, most: usize) {
        self.room.keep_under(most);
    }

    /// 本机程序要连一个目标：定去向、开线路、回话、转发到完。
    pub async fn connect(self: &Arc<Self>, ask: impl Caller, seen: Seen) -> Result<(), Trouble> {
        self.connect_at(ask, seen, Stopwatch::new()).await
    }

    pub(crate) async fn connect_at(
        self: &Arc<Self>,
        ask: impl Caller,
        mut seen: Seen,
        watch: Stopwatch,
    ) -> Result<(), Trouble> {
        let Some(setup) = self.now.get() else { return Ok(()) };
        if !setup.overhears(&seen) {
            return self.carry(&setup, ask, seen, watch).await;
        }
        // 不先答应，程序就不会开口。
        let (mut conn, first) = ask.accept().await.map_err(Trouble::Relay)?;
        let (first, name) = overhear::stream(&mut conn, first).await.map_err(Trouble::Relay)?;
        seen.overheard(name);
        self.carry(&setup, Accepted(conn, first), seen, watch).await
    }

    async fn carry(
        self: &Arc<Self>,
        setup: &Arc<Setup>,
        ask: impl Caller,
        mut seen: Seen,
        mut watch: Stopwatch,
    ) -> Result<(), Trouble> {
        let Reached { seat, by: line } = match self.reach(setup, &mut seen, &mut watch).await {
            Ok(reached) => reached,
            Err(failed) => {
                self.fail(seen, failed.rule, failed.to, failed.way, watch.finish(), &failed.error);
                let no = if matches!(failed.error, Trouble::Refused(_)) {
                    No::Refused
                } else {
                    No::Failed
                };
                let _ = ask.refuse(no).await;
                return Err(failed.error);
            }
        };
        let (app, first) = match ask.accept().await {
            Ok(got) => got,
            Err(e) => {
                seat.finish(How::Broken);
                return Err(Trouble::Relay(e));
            }
        };
        let tells_end = match seat.flow().way {
            Way::Line(id) => setup.line(id).is_none_or(|line| line.tells_end()),
            _ => true,
        };
        // 开线路的时候计划可能换过了，登记之后再核对一次，就不会有漏掉的。
        self.recheck(setup, &seat).await;
        let how = tokio::select! {
            biased;
            () = seat.closed() => How::Closed,
            result = relay(app, line, &first, &seat.meter, tells_end) => match result {
                Ok(how) => how,
                Err(e) => {
                    seat.finish(How::Broken);
                    return Err(Trouble::Relay(e));
                }
            },
        };
        seat.finish(how);
        Ok(())
    }

    pub async fn datagrams(self: &Arc<Self>, ask: Associate, seen: Seen) -> Result<(), Trouble> {
        udp::serve(self, ask, seen).await
    }

    /// 定去向并开好连接。挑路、拒绝、重试的次序不变，只在旁边记时间与失败原因。
    async fn reach(
        self: &Arc<Self>,
        setup: &Arc<Setup>,
        seen: &mut Seen,
        watch: &mut Stopwatch,
    ) -> Result<Reached<Stream>, FailedReach> {
        steps::watch(watch.steps(), self.find_way(setup, seen, watch)).await
    }

    async fn find_way(
        self: &Arc<Self>,
        setup: &Arc<Setup>,
        seen: &mut Seen,
        watch: &mut Stopwatch,
    ) -> Result<Reached<Stream>, FailedReach> {
        let said = match self.consult(setup, seen).await {
            Ok(said) => said,
            Err(why) => {
                watch.mark_routed();
                return Err(FailedReach {
                    rule: None,
                    to: To::Refuse,
                    way: Way::Refuse(why),
                    error: Trouble::Refused(why),
                });
            }
        };
        for left in (0..TRIES).rev() {
            let (way, auto) = self.settle(setup, said, seen).await;
            watch.mark_routed();
            if !matches!(way, Way::Refuse(_)) {
                watch.mark_dial_start();
            }
            match self.open(setup, way, seen).await {
                Ok((by, remote)) => {
                    watch.mark_dial_end();
                    if let Some(naming) = seen.naming.as_ref().filter(|_| seen.program.is_none()) {
                        naming.settle().await;
                    }
                    let seat = self.seat(seen, said, way, watch.finish(), remote);
                    return Ok(Reached { seat, by });
                }
                // 只在写明“自动挑”的组里换一条再试，别的情况绝不自己换。
                Err(Trouble::Line(e)) if auto && e.blames_line() => {
                    self.blame(setup, said.to, way);
                    if left == 0 {
                        return Err(FailedReach {
                            rule: said.rule,
                            to: said.to,
                            way,
                            error: e.into(),
                        });
                    }
                }
                Err(error) => {
                    return Err(FailedReach { rule: said.rule, to: said.to, way, error });
                }
            }
        }
        Err(FailedReach {
            rule: said.rule,
            to: said.to,
            way: Way::Refuse(Why::AllDown),
            error: Trouble::Refused(Why::AllDown),
        })
    }

    /// 登记。
    pub fn seat(
        self: &Arc<Self>,
        seen: &Seen,
        said: Said,
        way: Way,
        mut timing: Timing,
        remote: Option<IpAddr>,
    ) -> Seat {
        timing.asked = timing.asked.or_else(|| self.asked_before(seen));
        let seat = self.flows.add(seen.clone(), said.rule, said.to, way, timing, remote);
        let naming = seen.naming.clone().filter(|_| seen.program.is_none());
        match naming.map(|n| (n.now(), n)) {
            None => self.flows.announce(seat.flow(), None),
            Some((Some(found), _)) => self.flows.announce(seat.flow(), found),
            // 还没查到就先走，查到了再告诉界面。
            Some((None, naming)) => {
                let (hub, flow) = (self.clone(), seat.flow().clone());
                tokio::spawn(async move {
                    let found = naming.wait().await;
                    hub.flows.announce(&flow, found);
                });
            }
        }
        seat
    }

    /// 程序来之前刚查过这个域名的那一次查询。
    fn asked_before(&self, seen: &Seen) -> Option<u64> {
        let Host::Name(name) = seen.name() else { return None };
        self.now.get()?.resolver.as_ref()?.recent(name)
    }

    /// 有界面在看的话，现在就去查是哪个程序。
    pub(crate) fn name(&self, how: Transport, ends: Ends) -> Option<Naming> {
        self.shown.load(Relaxed).then(|| finder::ask(&self.naming, how, ends)).flatten()
    }

    /// 报一次没连上：没人订阅时立刻返回，不查程序、不分配内存。
    pub(crate) fn fail(
        self: &Arc<Self>,
        seen: Seen,
        rule: Option<u32>,
        to: To,
        way: Way,
        mut timing: Timing,
        error: &Trouble,
    ) {
        if !self.flows.has_watchers() {
            return;
        }
        timing.asked = timing.asked.or_else(|| self.asked_before(&seen));
        let naming = seen.naming.clone().filter(|_| seen.program.is_none());
        let failure =
            Failure { kind: failure_kind(error), code: error.code(), text: error.to_string() };
        let mut note = FailedNote { seen, rule, to, way, timing, failure, program: None };
        let Some(naming) = naming else { return self.flows.fail(note) };
        let hub = self.clone();
        tokio::spawn(async move {
            note.program = naming.wait().await;
            hub.flows.fail(note);
        });
    }

    async fn open(
        &self,
        setup: &Setup,
        way: Way,
        seen: &mut Seen,
    ) -> Result<(Stream, Option<IpAddr>), Trouble> {
        match way {
            Way::Refuse(why) => Err(Trouble::Refused(why)),
            Way::Line(id) => {
                let to = self.as_taken(setup, way, seen, Whose::Target).await?;
                let stream = self.raw(setup, way, &to).await?;
                Ok((stream, setup.lines.get(&id).and_then(|e| e.at.now())))
            }
            Way::Direct => {
                // 分流时查过地址的接着用，不再查一遍。
                if seen.addresses.is_none() {
                    let found = self.addresses(setup, &seen.host, Whose::Direct).await;
                    seen.addresses = Some(found.map_err(Trouble::Refused)?);
                }
                let mut found = seen.addresses.clone().unwrap_or_default();
                if seen.say == Say::Fenced {
                    found = found.iter().copied().filter(|ip| self.may_reach(seen, *ip)).collect();
                    if found.is_empty() {
                        return Err(Trouble::Refused(Why::Private));
                    }
                }
                let connecting = self.direct(&found, seen.port, seen.say);
                let (stream, ip) = steps::time(Step::Connect, connecting).await?;
                Ok((Box::new(stream), Some(ip)))
            }
        }
    }

    /// 目标写成这条线路认得的样子：线路那头不会查域名的，先替它查好。
    pub async fn as_taken(
        &self,
        setup: &Setup,
        way: Way,
        seen: &mut Seen,
        whose: Whose,
    ) -> Result<Dest, Trouble> {
        let Way::Line(id) = way else { return Ok(Dest::new(seen.host.clone(), seen.port)) };
        let line = setup.line(id).ok_or(Trouble::Refused(Why::PickGone))?;
        let (Some(takes), None) = (line.only_addresses(), seen.host.ip()) else {
            return Ok(Dest::new(seen.host.clone(), seen.port));
        };
        if seen.addresses.is_none() {
            let found = self.addresses(setup, &seen.host, whose).await;
            seen.addresses = Some(found.map_err(Trouble::Refused)?);
        }
        let found = seen.addresses.as_deref().unwrap_or_default();
        let ip = found.iter().find(|ip| takes.has(**ip));
        let ip = *ip.ok_or(Trouble::Refused(Why::NoAddress))?;
        Ok(Dest::new(ip.into(), seen.port))
    }

    /// 在一条路上开一条连接，不看规则。测速、更新规则集、问解析服务器时用。
    pub async fn raw(&self, setup: &Setup, way: Way, to: &Dest) -> Result<Stream, Trouble> {
        match way {
            Way::Refuse(why) => Err(Trouble::Refused(why)),
            Way::Line(id) => {
                let entry = setup.lines.get(&id).ok_or(Trouble::Refused(Why::PickGone))?;
                // 核心自己要去的地方，和线路的服务器用同一批解析服务器：问别的可能绕回自己。
                let mut seen = Seen::ours(Transport::Tcp, to);
                let to = self.as_taken(setup, way, &mut seen, Whose::Line).await?;
                Ok(entry.reach(self.exit.redo(|| within(entry.line.open(&to)))).await?)
            }
            Way::Direct => {
                let found = self.addresses(setup, &to.host, Whose::Direct).await;
                let (stream, _) =
                    self.direct(&found.map_err(Trouble::Refused)?, to.port, Say::Rules).await?;
                Ok(Box::new(stream))
            }
        }
    }

    /// 直连：几个地址错开时间一起试，谁先通用谁的。
    async fn direct(
        &self,
        addresses: &[IpAddr],
        port: u16,
        say: Say,
    ) -> Result<(TcpStream, IpAddr), Trouble> {
        let mut trying = JoinSet::new();
        let mut left = addresses.iter().take(ADDRESSES);
        let mut last = None;
        loop {
            let next = left.next();
            if let Some(ip) = next {
                let ip = *ip;
                let to = Dest::new(ip.into(), port);
                // 组网里的设备可以来用本机的代理口子：进了那个口子就要看规则，绕不成圈。
                if say != Say::Given && self.is_own_door(ip, port) {
                    return Err(Trouble::Refused(Why::Loop));
                }
                let dial = self.tools.dial.clone();
                trying.spawn(async move { dial.tcp(&to).await.map(|s| (s, ip)) });
            }
            tokio::select! {
                biased;
                done = trying.join_next() => match done {
                    Some(Ok(Ok(pair))) => return Ok(pair),
                    Some(Ok(Err(e))) => last = Some(e),
                    Some(Err(_)) => {}
                    None => {
                        let gone = last.unwrap_or_else(|| io::ErrorKind::AddrNotAvailable.into());
                        return Err(Trouble::Direct(gone));
                    }
                },
                () = sleep(NEXT_ADDRESS), if left.len() > 0 => {}
            }
        }
    }

    /// 直连到自己开着的口子会一圈一圈绕下去，直到用光所有连接。
    fn is_own_door(&self, ip: IpAddr, port: u16) -> bool {
        (ip.is_loopback() || ip.is_unspecified()) && self.now.has_door(port)
    }

    /// 计划换过的话，看这条连接按新计划还该不该走这条路，不该就断开。
    pub async fn recheck(self: &Arc<Self>, before: &Arc<Setup>, flow: &Flow) {
        let Some(now) = self.now.get() else { return flow.close() };
        if !Arc::ptr_eq(&now, before) && !self.still_right(&now, flow).await {
            flow.close();
        }
    }

    /// 断开不该再这么走的连接。要查地址的可能慢，各查各的。
    pub async fn sweep(self: &Arc<Self>, setup: &Arc<Setup>) {
        let mut checks = JoinSet::new();
        for flow in self.flows.live() {
            let (hub, setup) = (self.clone(), setup.clone());
            checks.spawn(async move {
                if !hub.still_right(&setup, &flow).await {
                    flow.close();
                }
            });
        }
        while checks.join_next().await.is_some() {}
    }

    async fn still_right(&self, setup: &Setup, flow: &Flow) -> bool {
        let mut seen = flow.seen().clone();
        let Ok(said) = self.consult(setup, &mut seen).await else { return false };
        let exists = |way: Way| !matches!(way, Way::Line(id) if setup.line(id).is_none());
        let sure = !(said.not_direct && flow.way == Way::Direct);
        sure && exists(flow.way) && self.leads_to(setup, said.to, flow)
    }

    /// 去处 `to` 还能不能落到这条连接走着的路上。数据报可能换过一条线路来传，要换算。
    fn leads_to(&self, setup: &Setup, to: To, flow: &Flow) -> bool {
        if flow.seen().transport == Transport::Tcp || flow.way == Way::Direct {
            return setup.groups.allows(to, flow.way);
        }
        let mut lines = setup.lines.keys().map(|id| Way::Line(*id));
        lines.any(|way| setup.for_datagrams(way) == flow.way && setup.groups.allows(to, way))
    }
}

/// 给开线路加上时限。
pub(crate) async fn within<T>(
    work: impl Future<Output = Result<T, LineError>>,
) -> Result<T, LineError> {
    timeout(OPEN, work).await.unwrap_or(Err(LineError::Timeout))
}
