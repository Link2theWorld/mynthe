//! 一条连接往哪里走。整个核心只有这一处做决定。
//!
//! 规矩：规则没写到、线路没了、地址查不到、规则集还没取到，一律拒绝。
//! 直连只可能来自 `To::Direct`，而它只可能来自计划里写明的规则或者线路组的成员。

use std::hash::{DefaultHasher, Hash, Hasher};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use model::{Dest, Host, Program, Send, To, Transport, Way, Why};
use names::Whose;
use route::{Entry, Facts, Next};
use tokio::time::{sleep, timeout};

use crate::fence;
use crate::finder::{Ends, Naming};
use crate::groups::{Keys, Look};
use crate::home;
use crate::hub::{Hub, OPEN};
use crate::probe::Which;
use crate::setup::Setup;

/// 都不通的一组，隔这么久才再测，免得断网时每条连接都去测一遍。
const RETEST: Duration = Duration::from_secs(5);
/// 还没测过的一组，第一条连接最多等测速等这么久。
const FIRST_TEST: Duration = Duration::from_secs(1);

/// 一条连接的来历，和为它查到的东西。查过的留着，换计划后重新判断时不用再查。
#[derive(Clone)]
pub struct Seen {
    pub transport: Transport,
    pub host: Host,
    pub port: u16,
    /// 程序直接写着地址来的，从它说的话里听来的域名。只拿来挑规则。
    pub called: Option<Host>,
    pub from: Option<SocketAddr>,
    /// 程序以为自己连的是哪里：假地址，或者我们的口子。手机上查程序要用。
    pub at: Option<SocketAddr>,
    /// 程序用哪种连接来找的我们。SOCKS5 的数据报也是先用 TCP 来要的，查程序要照这个查。
    pub came_by: Transport,
    pub door: Arc<Door>,
    pub user: Box<str>,
    /// `None` 是没查过，空的是查过但没有。
    pub addresses: Option<Arc<[IpAddr]>>,
    /// 上面的地址是看到第几条规则时查的。
    pub asked_at: Option<u32>,
    pub program: Option<Option<Program>>,
    /// 规则用不着看程序，但有界面在看：正在替它查。
    pub(crate) naming: Option<Naming>,
    pub say: Say,
}

/// 去哪里由谁说了算。
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum Say {
    #[default]
    Rules,
    /// 外面来的访客：照规则走，但不许去本机和内网的地址。
    Fenced,
    /// 计划里在别处写明了送到哪里，直接送去，不看规则。只有组网里放行的用。
    Given,
}

/// 从哪个口子进来的。
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Door {
    pub name: Box<str>,
    pub kind: Box<str>,
    pub port: u16,
    /// 是计划里的哪个本机口子。别的地方进来的是空的。
    pub at: Option<SocketAddr>,
}

/// 规则说去哪里，和是第几条规则说的。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Said {
    pub to: To,
    pub rule: Option<u32>,
    /// 前面有规则集还没取到，不敢肯定：`to` 这个组最后落到直连时也要拒绝。
    pub not_direct: bool,
}

impl From<To> for Said {
    /// 计划里直接写明的去处，不经过规则。
    fn from(to: To) -> Self {
        Self { to, rule: None, not_direct: false }
    }
}

impl Seen {
    /// 核心自己要连的：测速、取规则集、问解析服务器。
    pub(crate) fn ours(transport: Transport, to: &Dest) -> Self {
        Self {
            transport,
            host: to.host.clone(),
            port: to.port,
            called: None,
            from: None,
            at: None,
            came_by: transport,
            door: Arc::default(),
            user: Box::default(),
            addresses: None,
            asked_at: None,
            program: None,
            naming: None,
            say: Say::Rules,
        }
    }

    /// 要去哪里，知道域名就是域名。
    pub fn name(&self) -> &Host {
        self.called.as_ref().unwrap_or(&self.host)
    }

    fn facts(&self) -> Facts<'_> {
        let Door { name, kind, port, .. } = &*self.door;
        Facts {
            transport: self.transport,
            host: self.name(),
            port: self.port,
            from: self.from,
            entry: Entry { name, kind, port: *port, user: &self.user },
            addresses: self.addresses.as_deref(),
            asked_at: self.asked_at,
            program: self.program.as_ref().map(Option::as_ref),
        }
    }

    fn keys(&self) -> Keys {
        let hash = |what: &dyn Fn(&mut DefaultHasher)| {
            let mut h = DefaultHasher::new();
            what(&mut h);
            h.finish()
        };
        // 同一个网站的图片和接口常在不同的下级域名，按最后两段算成一个。
        let site = match self.name() {
            Host::Name(name) => {
                let at = name.rmatch_indices('.').nth(1).map_or(0, |(at, _)| at + 1);
                hash(&|h| name.get(at..).hash(h))
            }
            other => hash(&|h| other.ip().hash(h)),
        };
        Keys { site, source: hash(&|h| self.from.map(|f| f.ip()).hash(h)) }
    }
}

impl Hub {
    /// 照规则看一遍。需要地址、需要知道是哪个程序时就去查，查到的记在 `seen` 里。
    pub(crate) async fn consult(&self, setup: &Setup, seen: &mut Seen) -> Result<Said, Why> {
        // 程序手里拿的是我们给的假地址：先换回域名，换不回来就不知道它要去哪，只能拒绝。
        if let (Some(ip), Some(resolver)) = (seen.host.ip(), &setup.resolver)
            && resolver.is_fake(ip)
        {
            seen.host = Host::Name(resolver.real_name(ip).map_err(|_| Why::NoAddress)?);
        }
        if seen.say == Say::Given {
            return Ok(To::Direct.into());
        }
        // 直接写着内网地址的，不管规则说走哪里都不行。写域名的，直连时查到地址再看。
        if seen.host.ip().is_some_and(|ip| !self.may_reach(seen, ip)) {
            return Err(Why::Private);
        }
        if let Some(inside) = &setup.inside {
            if let Host::Name(name) = &seen.host
                && let Some(ip) = inside.named(name)
                && self.may_reach(seen, ip)
            {
                seen.host = ip.into();
            }
            if seen.host.ip().is_some_and(|ip| inside.has(ip)) {
                return Ok(To::Line(home::ID).into());
            }
        }
        // Windows 会往每张网卡那一段的广播地址喊自己的电脑名。照规则送的话，就喊到外面去了。
        if seen.host.ip().is_some_and(|ip| self.exit.is_hollow(ip)) {
            return Err(Why::Loop);
        }
        // 每次都照现在的计划找：计划换了，这条连接手里的可能是旧的。
        if let Some(to) = seen.door.at.and_then(|at| setup.ways.get(&at)) {
            return Ok((*to).into());
        }
        if let Send::All(to) = setup.send() {
            return Ok(to.into());
        }
        let mut from = 0;
        loop {
            match setup.rules.next(&seen.facts(), from) {
                Next::To { to, at } => {
                    return Ok(Said { to, rule: Some(at), not_direct: false });
                }
                Next::ToButNotDirect { to, at } => {
                    return Ok(Said { to, rule: Some(at), not_direct: true });
                }
                Next::Nothing => return Err(Why::NoRule),
                Next::Unsure { .. } => return Err(Why::SetMissing),
                Next::NeedAddress { at } => {
                    // 正常不会要两次；真要了两次就是规则那边出了错，不能在这里转圈。
                    if seen.addresses.is_some() {
                        return Err(Why::NoAddress);
                    }
                    let found = self.addresses(setup, &seen.host, Whose::Target).await;
                    seen.addresses = Some(found.unwrap_or_default());
                    seen.asked_at = Some(at);
                    from = at;
                }
                Next::NeedProgram { at } => {
                    if seen.program.is_some() {
                        return Err(Why::NoRule);
                    }
                    let found = seen.naming.as_ref().and_then(Naming::now).flatten();
                    seen.program = Some(match found {
                        Some(found) => Some(found),
                        None => {
                            let ends = seen.from.map(|from| Ends { from, to: seen.at });
                            self.who.find(seen.came_by, ends).await
                        }
                    });
                    from = at;
                }
            }
        }
    }

    /// 核心自己要去取的东西照规则走。规则正等着的可能就是它，再等也等不来：
    /// 这时走那条规则要走的线路，绝不直连。
    pub(crate) async fn consult_ours(&self, setup: &Setup, seen: &mut Seen) -> Result<Said, Why> {
        let said = self.consult(setup, seen).await;
        let waits = matches!(said, Err(Why::SetMissing) | Ok(Said { not_direct: true, .. }));
        match setup.rules.doubtful(&seen.facts()).filter(|_| waits) {
            Some(to) => Ok(Said { to, rule: None, not_direct: true }),
            None => said,
        }
    }

    /// 直连到这个地址行不行。
    pub(crate) fn may_reach(&self, seen: &Seen, ip: IpAddr) -> bool {
        seen.say != Say::Fenced || !(fence::is_private(ip) || self.exit.is_own(ip))
    }

    /// 去处落到哪条路上。第二个结果表示路上经过自动挑的组，不通时可以换一条再试。
    /// 自动挑的组没有结果时先测，等一小会儿还没结果就先拿一条顶着；
    /// 上次测下来都不通的，可能只是那时断网，再测一遍才下结论。
    pub(crate) async fn settle(
        self: &Arc<Self>,
        setup: &Arc<Setup>,
        said: Said,
        seen: &Seen,
    ) -> (Way, bool) {
        match self.resolve(setup, said.to, seen).await {
            (Way::Direct, auto) if said.not_direct => (Way::Refuse(Why::SetMissing), auto),
            settled => settled,
        }
    }

    async fn resolve(self: &Arc<Self>, setup: &Arc<Setup>, to: To, seen: &Seen) -> (Way, bool) {
        let keys = seen.keys();
        let mut news = self.tools.health.watch();
        let (mut again, mut hurry) = (false, false);
        let patience = sleep(FIRST_TEST);
        tokio::pin!(patience);
        let down = (Way::Refuse(Why::AllDown), true);
        let work = async {
            loop {
                // 先记住看到第几个结果，再看状态：之后来的新结果一定能叫醒我们。
                news.borrow_and_update();
                let groups = &setup.groups;
                let look = if hurry { groups.look_now(to, keys) } else { groups.look(to, keys) };
                let group = match look {
                    Look::Settled { way: Way::Line(id), auto } if setup.line(id).is_none() => {
                        return (Way::Refuse(Why::PickGone), auto);
                    }
                    Look::Settled { way, auto } => return (way, auto),
                    Look::Test(id) => {
                        self.test(setup, id, Which::Unknown);
                        id
                    }
                    Look::Down(id) => {
                        if !std::mem::replace(&mut again, true) {
                            self.test(setup, id, Which::Older(RETEST));
                        }
                        id
                    }
                };
                if !self.testing(setup, group) {
                    return down;
                }
                tokio::select! {
                    news = news.changed() => if news.is_err() { return down },
                    () = &mut patience, if !hurry => hurry = true,
                }
            }
        };
        timeout(OPEN, work).await.unwrap_or(down)
    }

    /// 查地址。一台解析服务器都没写时交给系统。
    pub(crate) async fn addresses(
        &self,
        setup: &Setup,
        host: &Host,
        whose: Whose,
    ) -> Result<Arc<[IpAddr]>, Why> {
        if let Some(ip) = host.ip() {
            return Ok([ip].into());
        }
        let Host::Name(name) = host else { return Err(Why::NoAddress) };
        match &setup.resolver {
            Some(resolver) => resolver.find(name, whose).await.map_err(|_| Why::NoAddress),
            None => {
                let found = self.tools.dial.resolve(host).await;
                found.map(|ip| [ip].into()).map_err(|_| Why::NoAddress)
            }
        }
    }
}
