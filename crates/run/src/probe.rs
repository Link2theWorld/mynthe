//! 测线路通不通、多快。

use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Weak};
use std::time::Duration;

use bytes::Bytes;
use model::{GroupId, Probe, Way};
use tokio::time::{Instant, MissedTickBehavior, interval, timeout};
use web::{Ask, Session, Url, WebError};

use crate::hub::{Hub, Trouble};
use crate::setup::Setup;

/// 隔多久看一次有没有该测的，顺便清一次用不着的缓冲。
const TICK: Duration = Duration::from_secs(10);
/// 测速只关心时间，回应的内容收这么多就够了。
const MOST: usize = 64 << 10;

/// 一组里测哪些。
#[derive(Debug, Clone, Copy)]
pub(crate) enum Which {
    /// 还没有结果的。
    Unknown,
    /// 结果比这更旧的。
    Older(Duration),
    /// 只测这一条，不管测过没有。
    Only(Way),
}

/// 为什么算不通。
#[derive(Debug, thiserror::Error)]
pub(crate) enum Missed {
    #[error(transparent)]
    Trouble(#[from] Trouble),
    #[error(transparent)]
    Web(#[from] WebError),
    #[error("回应的状态码是 {0}")]
    Status(u16),
    #[error("太慢，没等到")]
    Slow,
}

/// 经一条路连着测速的网站，问一次量一次。
pub(crate) struct Meter {
    session: Session,
    url: Url,
}

impl Meter {
    pub async fn open(hub: &Hub, setup: &Setup, way: Way, probe: &Probe) -> Result<Self, Missed> {
        let url = Url::parse(&probe.url)?;
        let stream = hub.raw(setup, way, &url.dest).await?;
        let session = Session::open(stream, &hub.tools.hello, &url).await?;
        Ok(Self { session, url })
    }

    /// 一个来回要多久。
    pub async fn once(&self, probe: &Probe) -> Result<Duration, Missed> {
        let (method, url, headers, body) = ("HEAD", &self.url, &[][..], Bytes::new());
        let ask = Ask { method, url, headers, body, most: MOST, clip: false };
        let start = Instant::now();
        let status = self.session.send(&ask).await?.status;
        let good = probe.expect.is_empty() || probe.expect.iter().any(|e| e.contains(status));
        if good { Ok(start.elapsed()) } else { Err(Missed::Status(status)) }
    }

    pub fn alive(&self) -> bool {
        self.session.alive()
    }
}

impl Hub {
    /// 在后台测一组。已经在测的不重复测。
    pub(crate) fn test(self: &Arc<Self>, setup: &Arc<Setup>, id: GroupId, which: Which) {
        for (way, asker) in setup.groups.targets(id) {
            let Some((probe, url)) = setup.groups.probe(asker) else { continue };
            let age = self.tools.health.age(way, url);
            let wanted = match which {
                Which::Unknown => age.is_none(),
                Which::Older(limit) => age.is_none_or(|a| a >= limit),
                Which::Only(only) => way == only,
            };
            let Some(testing) = wanted.then(|| self.tools.health.begin(way, url)).flatten() else {
                continue;
            };
            let (hub, setup, probe) = (self.clone(), setup.clone(), probe.clone());
            tokio::spawn(async move {
                // 一份订阅可能有几百条线路，不能一下子全测。
                let Ok(_turn) = hub.probes.acquire().await else { return };
                testing.done(hub.measure(&setup, way, &probe).await);
                hub.check_auto(&setup);
            });
        }
    }

    /// 刚开始用，或者换了计划：自动挑的组里没测过的都先测一遍，不等有人来用。
    pub(crate) fn test_fresh(self: &Arc<Self>, setup: &Arc<Setup>) {
        if self.may_call_out() {
            setup.groups.automatic().for_each(|id| self.test(setup, id, Which::Unknown));
        }
    }

    /// 可以自己联网：开着，也有网。
    pub(crate) fn may_call_out(&self) -> bool {
        !self.exit.is_down() && !self.resting.load(Relaxed)
    }

    /// 这一组里有没有正在测的。
    pub(crate) fn testing(&self, setup: &Setup, id: GroupId) -> bool {
        let busy = |(way, asker)| {
            let url = setup.groups.probe(asker).map(|(_, url)| url);
            url.is_some_and(|url| self.tools.health.testing(way, url))
        };
        setup.groups.targets(id).into_iter().any(busy)
    }

    /// 测一条路：同一条连接上问两次，第二次的时间才是来回一趟的时间，不含握手。
    pub(crate) async fn measure(&self, setup: &Setup, way: Way, probe: &Probe) -> Option<Duration> {
        let most = Duration::from_millis(probe.timeout_ms.into());
        let result = timeout(most, self.try_measure(setup, way, probe)).await;
        result.unwrap_or(Err(Missed::Slow)).inspect_err(|e| tracing::debug!("测速没通：{e}")).ok()
    }

    async fn try_measure(
        &self,
        setup: &Setup,
        way: Way,
        probe: &Probe,
    ) -> Result<Duration, Missed> {
        let meter = Meter::open(self, setup, way, probe).await?;
        let first = meter.once(probe).await?;
        // 有的网站答完一次就断开，只好用头一次的时间；第二次没问成也不算不通。
        if !meter.alive() {
            return Ok(first);
        }
        match meter.once(probe).await {
            Err(Missed::Web(_)) => Ok(first),
            second => second,
        }
    }

    /// 自动挑的组里，这条路刚才没开成：先当它不通，同时马上再测一遍。
    pub(crate) fn blame(self: &Arc<Self>, setup: &Arc<Setup>, to: model::To, way: Way) {
        let model::To::Group(id) = to else { return };
        for (_, asker) in setup.groups.targets(id).into_iter().filter(|(w, _)| *w == way) {
            if let Some((_, url)) = setup.groups.probe(asker) {
                self.tools.health.note(way, url, None);
            }
        }
        self.check_auto(setup);
        self.test(setup, id, Which::Only(way));
    }
}

/// 定时测速，和定时清理。核心没了就停。
pub(crate) async fn keep_testing(hub: Weak<Hub>) {
    let mut tick = interval(TICK);
    // 电脑睡醒以后不补走睡着时错过的那些。
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut seen = 0;
    loop {
        tick.tick().await;
        // 刚忙过一阵，现在闲下来了：分配器手里攒着的也还给系统。
        let trimmed = pool::trim();
        if trimmed > 0 {
            tokio::task::spawn_blocking(system::tidy);
            #[cfg(target_os = "linux")]
            crate::pour::trim();
        }
        let Some(hub) = hub.upgrade() else { return };
        hub.pings.tidy();
        let Some(setup) = hub.now.get().filter(|_| hub.may_call_out()) else {
            lull(hub, &mut seen).await;
            continue;
        };
        for (id, every) in setup.groups.timed() {
            if setup.groups.in_use(id, every) {
                hub.test(&setup, id, Which::Older(every));
            }
        }
        drop(setup);
        if trimmed == 0 {
            lull(hub, &mut seen).await;
        }
    }
}

/// 手机上没有流量就一直等到有，别处马上回来。等的时候不拿着 `hub`，不耽误收掉。
pub(crate) async fn lull(hub: Arc<Hub>, seen: &mut u64) {
    let lull = hub.exit.phone.as_ref().filter(|p| p.has_card()).map(|p| p.lull.clone());
    drop(hub);
    if let Some(lull) = lull {
        lull.over(seen).await;
    }
}
