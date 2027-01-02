//! 程序 ping 一个地址。
//!
//! 管：和发往这个地址的数据报一样定去向，再把真的结果还给它。直连的真去 ping；线路带得了 ping 的
//! 真的送过去；带不了的，在这条线路上真的问一个来回，问到了才回。规则没写到、拒绝、线路不通、
//! 那里不会有人的，都不回。
//! 不管：ICMP 报文怎么拆怎么拼（在 `stack`），怎么请系统去 ping（在 `system::echo`）。

use std::collections::HashMap;
use std::hash::{BuildHasher, RandomState};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Duration;

use line::Line;
use model::{Host, LineId, Probe, To, Way, Why};
use names::Whose;
use stack::{Ask, Ping, Pong};
use tokio::sync::{Mutex as Turn, OwnedSemaphorePermit, Semaphore};
use tokio::time::{Instant, sleep_until, timeout};

use crate::decide::Seen;
use crate::fence;
use crate::hub::Hub;
use crate::probe::Meter;
use crate::setup::Setup;

/// 等着回音的一问。从虚拟网卡、防火墙、访客那里来的都有。
pub(crate) trait Asked: Send + Sync + 'static {
    /// 问的是谁。
    fn to(&self) -> IpAddr;
    fn ask(&self) -> &Ask;
    /// 装成被问的那个回它。
    fn answer(&self, pong: &Pong);
}

impl Asked for Ping {
    fn to(&self) -> IpAddr {
        self.to
    }

    fn ask(&self) -> &Ask {
        &self.ask
    }

    fn answer(&self, pong: &Pong) {
        Ping::answer(self, pong);
    }
}

/// 同时最多有几个在等结果，再多的丢掉。
const AT_ONCE: usize = 256;
/// 其中直连的最多几个：每个都占着一个套接字，Windows 上还占着一条线程。
const DIRECT: usize = 64;
/// 等这么久还没有结果就不回了。常见的 ping 程序早就不等了。
const MOST: Duration = Duration::from_secs(10);
/// 刚量过的这么久以内接着用：有的程序一秒 ping 几十次，不能每次都去问。
const FRESH: Duration = Duration::from_millis(500);
/// 这么久没人 ping，就把量用时的连接关掉。
const IDLE: Duration = Duration::from_secs(30);
/// 这么久以内测过的速，头一次 ping 时先用着。
const RECENT: Duration = Duration::from_secs(300);
/// 一般的电脑发出来的包最多能过几个路由器。
const START: u8 = 64;

pub(crate) struct Pings {
    turns: Arc<Semaphore>,
    direct: Semaphore,
    beats: Mutex<HashMap<LineId, Arc<Beat>>>,
    far: RandomState,
}

/// 一条线路现在来回一趟要多久。有人 ping 才量，一次只量一个。
struct Beat {
    /// 量的是哪条线路。线路换了新的就不能再用。
    line: Weak<dyn Line>,
    meter: Turn<Option<Meter>>,
    /// 已经开始量了。
    started: AtomicBool,
    last: Mutex<Option<(Instant, Option<Duration>)>>,
    used: Mutex<Instant>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Pings {
    pub fn new() -> Self {
        Self {
            turns: Arc::new(Semaphore::new(AT_ONCE)),
            direct: Semaphore::new(DIRECT),
            beats: Mutex::default(),
            far: RandomState::new(),
        }
    }

    /// 又来一个。太多了就没有位子。
    pub fn enter(&self) -> Option<OwnedSemaphorePermit> {
        self.turns.clone().try_acquire_owned().ok()
    }

    fn beat(&self, id: LineId, line: &Arc<dyn Line>) -> Arc<Beat> {
        let mut all = lock(&self.beats);
        let same = |b: &&Arc<Beat>| b.line.upgrade().is_some_and(|l| Arc::ptr_eq(&l, line));
        if let Some(beat) = all.get(&id).filter(same) {
            *lock(&beat.used) = Instant::now();
            return beat.clone();
        }
        let beat = Arc::new(Beat {
            line: Arc::downgrade(line),
            meter: Turn::default(),
            started: AtomicBool::new(false),
            last: Mutex::default(),
            used: Mutex::new(Instant::now()),
        });
        all.insert(id, beat.clone());
        beat
    }

    /// 很久没人 ping 的不留着。
    pub fn tidy(&self) {
        lock(&self.beats).retain(|_, beat| lock(&beat.used).elapsed() < IDLE);
    }

    /// 换了网络，留着的连接多半断了，重新来。
    pub fn moved(&self) {
        lock(&self.beats).clear();
    }

    /// 目标离线路那头有几个路由器。线路不说，只能挑一个常见的数；同一个地方每次都一样，
    /// 不同的地方不一样。查路由时要过这么多个才到得了，回音到的时候也正好少这么多。
    fn distance(&self, host: &Host) -> u8 {
        let hash = match host.ip() {
            Some(IpAddr::V4(ip)) => self.far.hash_one(ip.octets().first_chunk::<3>()),
            Some(IpAddr::V6(ip)) => self.far.hash_one(ip.octets().first_chunk::<6>()),
            None => self.far.hash_one(host),
        };
        7 + (hash % 12) as u8
    }
}

impl Beat {
    fn fresh(&self) -> Option<Option<Duration>> {
        let last = *lock(&self.last);
        last.filter(|(at, _)| at.elapsed() < FRESH).map(|(_, took)| took)
    }

    /// 现在量一次。同时要的排着队，等着的时候别人量好了就用别人的。
    async fn measure(&self, hub: &Hub, setup: &Setup, way: Way, probe: &Probe) -> Option<Duration> {
        let mut meter = self.meter.lock().await;
        if let Some(took) = self.fresh() {
            return took;
        }
        let most = Duration::from_millis(probe.timeout_ms.into());
        let work = async {
            // 网站会把闲着的连接关掉，网络断过一下它也会卡住，那就重新连，留够时间。
            if let Some(old) = meter.as_ref().filter(|m| m.alive())
                && let Ok(Ok(took)) = timeout(most / 3, old.once(probe)).await
            {
                return Some(took);
            }
            *meter = None;
            let new = Meter::open(hub, setup, way, probe).await.ok()?;
            let took = new.once(probe).await.ok()?;
            *meter = Some(new);
            Some(took)
        };
        let took = timeout(most, work).await.ok().flatten();
        if took.is_none() {
            *meter = None;
        }
        *lock(&self.last) = Some((Instant::now(), took));
        took
    }
}

impl Hub {
    /// 有程序来 ping。有真的结果才回。
    pub(crate) async fn pinged(self: Arc<Self>, ping: impl Asked, seen: Seen) {
        let since = Instant::now();
        if let Ok(Some(pong)) = timeout(MOST, self.echo(&ping, seen, since)).await {
            ping.answer(&pong);
        }
    }

    async fn echo(
        self: &Arc<Self>,
        ping: &impl Asked,
        mut seen: Seen,
        since: Instant,
    ) -> Option<Pong> {
        let setup = self.now.get()?;
        // 别的机器来问的，早就知道不是本机的程序。
        let known = seen.program.is_some();
        let mut said = self.consult(&setup, &mut seen).await.ok()?;
        // ping 没有端口，查不出是哪个程序问的。规则要看程序，就不敢肯定，绝不因此直连。
        said.not_direct |= !known && seen.program.is_some();
        let (way, _) = self.settle(&setup, said, &seen).await;
        let way = match setup.for_datagrams(way) {
            // 传不了数据报的线路，也量得出通不通、多快。
            Way::Refuse(Why::NoDatagram) => way,
            other => other,
        };
        match way {
            Way::Refuse(_) => None,
            Way::Direct => self.echo_direct(&setup, ping, &mut seen).await,
            Way::Line(id) => {
                let line = setup.line(id)?;
                if line.carries_pings() {
                    let to = self.as_taken(&setup, way, &mut seen, Whose::Target).await.ok()?;
                    let to = to.host.ip().filter(|ip| !fence::is_nowhere(*ip))?;
                    return line.ping(to, ping.ask()).await.ok();
                }
                // 线路那头多半也够不着内网的地址，够得着我们也不知道。
                let empty = |ip| fence::is_private(ip) || fence::is_nowhere(ip);
                let far = self.pings.distance(&seen.host);
                if seen.host.ip().is_some_and(empty) || ping.ask().hops <= far {
                    return None;
                }
                let took = self.beat(&setup, id, line, said.to).await?;
                sleep_until(since + took).await;
                Some(Pong { hops: Some(START - far), data: ping.ask().data.clone() })
            }
        }
    }

    async fn echo_direct(&self, setup: &Setup, ping: &impl Asked, seen: &mut Seen) -> Option<Pong> {
        let _turn = self.pings.direct.try_acquire().ok()?;
        let found = match seen.addresses.take() {
            Some(found) if seen.host.ip().is_none() => found,
            _ => self.addresses(setup, &seen.host, Whose::Direct).await.ok()?,
        };
        // 程序问的是哪种地址，就尽量找同一种的。
        let same = found.iter().find(|ip| ip.is_ipv4() == ping.to().is_ipv4());
        let to = *same.or(found.first())?;
        if fence::is_nowhere(to) || !self.may_reach(seen, to) {
            return None;
        }
        let mut pong = self.tools.dial.ping(to, ping.ask()).await.ok()?;
        // 有的系统不肯说这个。
        pong.hops.get_or_insert_with(|| START - self.pings.distance(&seen.host));
        Some(pong)
    }

    /// 这条线路现在来回一趟多久，不通就是空的。
    async fn beat(
        self: &Arc<Self>,
        setup: &Arc<Setup>,
        id: LineId,
        line: &Arc<dyn Line>,
        to: To,
    ) -> Option<Duration> {
        let (beat, way) = (self.pings.beat(id, line), Way::Line(id));
        if let Some(took) = beat.fresh() {
            return took;
        }
        // 用这一组测速的网址，计划的主人挑过，知道它通。
        let asker = if let To::Group(id) = to { setup.groups.probe(id) } else { None };
        let probe = asker.map(|(probe, _)| probe.clone()).unwrap_or_default();
        let first = !beat.started.swap(true, Relaxed);
        // 头一次要先连上测速的网站，比一个来回久得多。刚测过速的，这一次先用它的。
        if first && let Some(took) = self.tools.health.recent(way, RECENT) {
            let (hub, setup) = (self.clone(), setup.clone());
            tokio::spawn(async move { beat.measure(&hub, &setup, way, &probe).await });
            return Some(took);
        }
        beat.measure(self, setup, way, &probe).await
    }
}
