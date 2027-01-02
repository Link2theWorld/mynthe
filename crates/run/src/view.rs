//! 给界面和控制接口用的：看现在什么样，选线路，测速，断开连接。

use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::time::{Duration, SystemTime};

use model::{
    Aim, Dest, Host, How, Picked, Probe, Send, SetKind, SetSpec, To, Transport, TunSpec, Way, Why,
};
use names::{Asked, Whose};
use system::tun::TunError;
use tokio::sync::{broadcast, watch};

use crate::decide::Seen;
use crate::engine::Engine;
use crate::flows::{Change, EndHook, Flow, Moved};
use crate::health::Sample;
use crate::home;
use crate::moves::{WATCH_DEDUP, Ways};
use crate::phone::{Net, Phone};
use crate::probe::Which;
use crate::setup::Setup;
use crate::update::{FetchError, Question, Told};

/// 一个线路组现在的样子。
#[derive(Debug, Clone)]
pub struct GroupView {
    pub name: Box<str>,
    pub how: How,
    /// 现在会用哪个成员。没选、都不通时是空的。自动挑的组还没测出来时，是先顶着的那一条。
    pub now: Option<Aim>,
    /// 自动挑的组由人固定在哪一条。
    pub pinned: Option<Aim>,
    pub members: Vec<MemberView>,
}

#[derive(Debug, Clone)]
pub struct MemberView {
    pub name: Aim,
    /// 最近几次测速，旧的在前。
    pub history: Vec<Sample>,
}

/// 一条线路现在的样子。
#[derive(Debug, Clone)]
pub struct LineView {
    pub name: Box<str>,
    /// 协议的名字，和计划里 `kind` 写的一样。
    pub kind: Box<str>,
    pub udp: bool,
    /// 最近几次测速，旧的在前。
    pub history: Vec<Sample>,
}

/// 一个目标会怎么走。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    /// 哪条规则（从 0 数）说了算。
    pub rule: Option<u32>,
    pub to: Aim,
    pub way: Result<Aim, Why>,
}

/// 一份规则集现在的样子。
#[derive(Debug, Clone)]
pub struct SetView {
    pub name: Box<str>,
    pub kind: SetKind,
    pub path: std::path::PathBuf,
    /// 里面有多少条。还没取到就是零。
    pub count: usize,
    /// 上次更新的时间。还没取到就是空的。
    pub updated: Option<SystemTime>,
    pub can_update: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum UpdateError {
    #[error("没有这份规则集")]
    NoSet,
    #[error(transparent)]
    Fetch(#[from] FetchError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PickError {
    #[error("没有这个线路组，或者它不能指定用哪一条")]
    NoGroup,
    #[error("这个组里没有这一条")]
    NoMember,
}

impl Setup {
    pub(crate) fn aim(&self, to: To) -> Aim {
        match to {
            To::Direct => Aim::Direct,
            To::Refuse => Aim::Refuse,
            To::Line(id) => {
                let name = self.lines.get(&id).map(|e| &e.name);
                name.map_or(Aim::Refuse, |n| Aim::Line(n.clone()))
            }
            To::Group(id) => self.groups.name(id).map_or(Aim::Refuse, |n| Aim::Group(n.into())),
        }
    }

    pub(crate) fn chain(&self, to: To, way: Way) -> Vec<Aim> {
        let groups = self.groups.path(to, way).into_iter().map(To::Group);
        let last = match way {
            Way::Direct => To::Direct,
            Way::Refuse(_) => To::Refuse,
            Way::Line(id) => To::Line(id),
        };
        groups.chain([last]).map(|t| self.aim(t)).collect()
    }

    pub(crate) fn find(&self, aim: &Aim) -> Option<To> {
        match aim {
            Aim::Direct => Some(To::Direct),
            Aim::Refuse => Some(To::Refuse),
            Aim::Line(name) => {
                let found = self.lines.iter().find(|(_, e)| *e.name == **name);
                found.map(|(id, _)| To::Line(*id))
            }
            Aim::Group(name) => self.groups.find(name).map(To::Group),
        }
    }
}

impl Engine {
    fn setup(&self) -> Option<Arc<Setup>> {
        self.hub.now.get()
    }

    pub fn groups(&self) -> Vec<GroupView> {
        let Some(setup) = self.setup() else { return Vec::new() };
        let groups = setup.groups.specs().map(|(id, spec, picked)| {
            let now = match picked {
                Picked::One(to) if spec.how == How::Pick => Some(to),
                _ if spec.how == How::Pick => None,
                _ => setup.groups.current(id),
            };
            let pinned = match picked {
                Picked::One(to) if spec.how != How::Pick => Some(setup.aim(to)),
                _ => None,
            };
            let history = |to: To| {
                let url = setup.groups.probe(id).map(|(_, url)| url);
                let way = setup.groups.peek(to);
                way.zip(url).map(|(w, url)| self.hub.tools.health.history(w, url))
            };
            let member = |to: &To| MemberView {
                name: setup.aim(*to),
                history: history(*to).unwrap_or_default(),
            };
            GroupView {
                name: spec.name.clone(),
                how: spec.how,
                now: now.map(|to| setup.aim(to)),
                pinned,
                members: spec.members.iter().map(member).collect(),
            }
        });
        groups.collect()
    }

    /// 所有线路的只读视图：名字、协议、是否支持 UDP 和最近测速记录。
    pub fn lines(&self) -> Vec<LineView> {
        let Some(setup) = self.setup() else { return Vec::new() };
        let mut out = Vec::new();
        for (id, entry) in setup.lines.iter().filter(|(id, _)| **id != home::ID) {
            let way = Way::Line(*id);
            let udp = !matches!(setup.for_datagrams(way), Way::Refuse(_));
            let history = self.hub.tools.health.latest(way);
            out.push(LineView { name: entry.name.clone(), kind: entry.kind.clone(), udp, history });
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        out
    }

    /// 一个去处最近测过的延迟记录。
    pub fn history(&self, aim: &Aim) -> Vec<Sample> {
        let Some(setup) = self.setup() else { return Vec::new() };
        let Some(to) = setup.find(aim) else { return Vec::new() };
        let Some(way) = setup.groups.peek(to) else { return Vec::new() };
        self.hub.tools.health.latest(way)
    }

    /// 按当前计划查一个主机对应的地址。
    pub async fn resolve(&self, host: &Host) -> Result<Arc<[IpAddr]>, Why> {
        let setup = self.setup().ok_or(Why::NoAddress)?;
        self.hub.addresses(&setup, host, Whose::Target).await
    }

    /// 现在是按规则分，还是全部送到一处。
    pub fn send(&self) -> Send<Aim> {
        let Some(setup) = self.setup() else { return Send::Rules };
        match setup.send() {
            Send::Rules => Send::Rules,
            Send::All(to) => Send::All(setup.aim(to)),
        }
    }

    /// 换一种分法。去向变了的连接会断开。
    pub async fn set_send(&self, send: &Send<Aim>) -> Result<(), PickError> {
        let setup = self.setup().ok_or(PickError::NoGroup)?;
        let changed = setup.set_send(match send {
            Send::Rules => Send::Rules,
            Send::All(aim) => Send::All(setup.find(aim).ok_or(PickError::NoGroup)?),
        });
        if changed {
            self.hub.bump_version();
        }
        self.hub.sweep(&setup).await;
        Ok(())
    }

    /// 选一条，或者把自动挑的组固定在一条上。走着这一组别的线路的连接会断开，程序重连就走新的。
    pub async fn pick(&self, group: &str, member: &Aim) -> Result<(), PickError> {
        self.put(group, Some(member)).await
    }

    /// 自动挑的组不固定了，照旧自动挑。
    pub async fn unpin(&self, group: &str) -> Result<(), PickError> {
        self.put(group, None).await
    }

    async fn put(&self, group: &str, member: Option<&Aim>) -> Result<(), PickError> {
        let setup = self.setup().ok_or(PickError::NoGroup)?;
        let id = setup.groups.find(group).ok_or(PickError::NoGroup)?;
        let changed = match member {
            Some(member) => {
                let to = setup.find(member).ok_or(PickError::NoMember)?;
                setup.groups.pick(id, to)?
            }
            None => setup.groups.unpin(id)?,
        };
        if changed {
            let _ = setup.groups.sync_auto();
            self.hub.bump_version();
        }
        self.hub.sweep(&setup).await;
        Ok(())
    }

    /// 把一组全部重测一遍，在后台做。
    pub fn test_group(&self, group: &str) -> Result<(), PickError> {
        let setup = self.setup().ok_or(PickError::NoGroup)?;
        let id = setup.groups.find(group).ok_or(PickError::NoGroup)?;
        self.hub.test(&setup, id, Which::Older(Duration::ZERO));
        Ok(())
    }

    /// 现在就测一个去处，等到结果。不通就是空的。
    pub async fn measure(&self, what: &Aim, probe: &Probe) -> Option<Duration> {
        let setup = self.setup()?;
        let to = setup.find(what)?;
        let url = web::Url::parse(&probe.url).ok()?;
        let seen = Seen::ours(Transport::Tcp, &url.dest);
        let (way, _) = self.hub.settle(&setup, to.into(), &seen).await;
        let took = self.hub.measure(&setup, way, probe).await;
        if !matches!(way, Way::Refuse(_)) {
            self.hub.tools.health.note(way, &Arc::from(&*probe.url), took);
            self.hub.check_auto(&setup);
        }
        took
    }

    /// 现在去一个地方会怎么走。只判断，不连接。
    pub async fn explain(&self, transport: Transport, dest: &Dest) -> Verdict {
        let refused = |why| Verdict { rule: None, to: Aim::Refuse, way: Err(why) };
        let Some(setup) = self.setup() else { return refused(Why::NoRule) };
        let mut seen = Seen::ours(transport, dest);
        let said = match self.hub.consult(&setup, &mut seen).await {
            Ok(said) => said,
            Err(why) => return refused(why),
        };
        let (way, _) = self.hub.settle(&setup, said, &seen).await;
        let way = if transport == Transport::Udp { setup.for_datagrams(way) } else { way };
        let way = match way {
            Way::Refuse(why) => Err(why),
            Way::Direct => Ok(Aim::Direct),
            Way::Line(id) => Ok(setup.aim(To::Line(id))),
        };
        Verdict { rule: said.rule, to: setup.aim(said.to), way }
    }

    pub fn flows(&self) -> Vec<Arc<Flow>> {
        self.hub.flows.live()
    }

    /// 有界面要看连接了，往后每条都查是哪个程序开的。
    pub fn show_programs(&self) {
        self.hub.shown.store(true, Relaxed);
    }

    /// 连接来了、走了、没连上都说一声。收得太慢会漏，漏了会报 `Lagged`。
    pub fn watch_flows(&self) -> broadcast::Receiver<Change> {
        self.show_programs();
        self.hub.flows.changes.subscribe()
    }

    /// 和 `watch_flows` 一样，只是不为它去查是哪个程序：有别处在查就带上，没有就没有。
    pub fn hear_flows(&self) -> broadcast::Receiver<Change> {
        self.hub.flows.changes.subscribe()
    }

    /// 域名查询结果。换计划、解析器换成新的以后，照样接着收。
    pub fn watch_names(&self) -> broadcast::Receiver<Arc<Asked>> {
        self.hub.tools.asked.subscribe()
    }

    /// 每条连接（TCP、UDP）结束时叫一次，不经过会丢消息的广播；没设时零开销，叫的时候不拿锁。
    pub fn on_end(&self, f: Option<EndHook>) {
        self.show_programs();
        self.hub.flows.set_on_end(f);
    }

    /// 出口状态的版本号：换计划、换网络时两个都加一，选线路或自动组换人时只加 `version`。
    pub fn ways(&self) -> watch::Receiver<Ways> {
        self.hub.ways.subscribe()
    }

    /// 外部通知网络变了：清域名缓存、新连接走新底层、能搬的搬，旧连接约 3 秒无回应才断。
    /// 核心自己的网卡监听刚处理过同一次变化时不再重复折腾。
    pub fn network_changed(&self) {
        let real = self.hub.exit.refresh();
        if !real && self.hub.exit.recently_watched(WATCH_DEDUP) {
            return;
        }
        self.hub.exit.mark_external();
        self.whole.request_renew();
        self.hub.network_changed();
    }

    /// 手机上才有。
    pub fn phone(&self) -> Option<&Arc<Phone>> {
        self.hub.exit.phone.as_ref()
    }

    /// 手机上，界面把网卡交来了（先放进 `Phone`）：从它上面收，回来时已经能转发。
    pub async fn take_card(&self, spec: &TunSpec) -> Result<(), TunError> {
        let own: Vec<_> = spec.address.iter().map(|own| own.ip).collect();
        if let Some(resolver) = self.setup().as_ref().and_then(|s| s.resolver.as_ref()) {
            resolver.avoid(&own);
        }
        *self.hub.tools.card() = own;
        let taken = self.whole.open(spec).await?;
        if taken && self.phone().is_some_and(|p| p.take_loose()) {
            self.hub.moved(true);
        }
        Ok(())
    }

    /// 手机上，界面说网络现在是这样。网络没换、只是解析服务器变了的，不断任何连接。
    pub fn network_told(&self, net: Net) {
        let Some(phone) = &self.hub.exit.phone else { return self.network_changed() };
        let down = net.down;
        phone.check_card();
        if !phone.set_net(net) {
            return self.clear_names();
        }
        // 没有网的时候什么都不用试，等它回来。
        if !down {
            self.hub.network_changed();
        }
    }

    /// 测试用：装成收包的那段出了意外。网卡还留着，里面来什么都不理。
    pub fn break_card(&self) {
        self.whole.break_off();
    }

    /// 手机上，网卡放手。回来时描述符已经关了。
    pub async fn drop_card(&self) {
        if let Some(phone) = &self.hub.exit.phone {
            self.whole.close().await;
            phone.drop_card().await;
        }
    }

    /// 用户点击“重置连接”：全部连接断开，所有线路底层重建，清域名缓存。
    pub fn reset_network(&self) {
        let _ = self.hub.exit.refresh();
        self.hub.exit.mark_external();
        self.whole.request_renew();
        self.hub.reset_network();
    }

    /// 一条连接经过了哪些组、最后走的哪条线路，外面的在前。
    pub fn chain(&self, flow: &Flow) -> Vec<Aim> {
        let Some(setup) = self.setup() else { return Vec::new() };
        setup.chain(flow.to, flow.way)
    }

    /// 借出去的缓冲合计多少字节。
    pub fn buffers(&self) -> usize {
        pool::lent()
    }

    /// 清掉域名解析的缓存。
    pub fn clear_names(&self) {
        if let Some(resolver) = self.setup().as_ref().and_then(|s| s.resolver.as_ref()) {
            resolver.clear();
        }
    }

    pub fn sets(&self) -> Vec<SetView> {
        let Some(setup) = self.setup() else { return Vec::new() };
        let view = |set: &SetSpec<To>| SetView {
            name: set.name.clone(),
            kind: set.kind,
            path: set.path.clone(),
            count: setup.book.set_stats(&set.name).map_or(0, |s| s.entries),
            updated: std::fs::metadata(&set.path).and_then(|m| m.modified()).ok(),
            can_update: set.update.is_some(),
        };
        setup.sets.iter().map(view).collect()
    }

    /// 现在就更新一份规则集，做完才返回。
    pub async fn update_set(&self, name: &str) -> Result<(), UpdateError> {
        let setup = self.setup().ok_or(UpdateError::NoSet)?;
        let set = setup.sets.iter().find(|s| *s.name == *name).ok_or(UpdateError::NoSet)?;
        match &set.update {
            Some(from) => self.hub.update(&setup, set, from).await?,
            None => self.hub.reread(&setup, set).await?,
        }
        Ok(())
    }

    /// 换掉一份规则集的内容。读不懂就不换，原来的接着用。
    pub async fn load_set(&self, name: &str, data: &[u8]) -> Result<(), UpdateError> {
        let setup = self.setup().ok_or(UpdateError::NoSet)?;
        let set = setup.sets.iter().find(|s| *s.name == *name).ok_or(UpdateError::NoSet)?;
        Ok(self.hub.put(&setup, set, data).await?)
    }

    /// 走一个去处取一个网址，取订阅用。
    pub async fn fetch(
        &self,
        via: &Aim,
        url: &str,
        headers: &[(&str, &str)],
    ) -> Result<web::Answer, FetchError> {
        let setup = self.setup().ok_or(Why::PickGone)?;
        let to = setup.find(via).ok_or(Why::PickGone)?;
        self.hub.fetch(&setup, Some(to), url, headers).await
    }

    /// `via` 是空的就按规则走。不跟着跳转走，什么状态码都回。回答里带上走了哪条路、从发出到收到头用了多久。
    pub async fn ask(&self, via: Option<&Aim>, ask: Question<'_>) -> Result<Told, FetchError> {
        let setup = self.setup().ok_or(if via.is_some() { Why::PickGone } else { Why::NoRule })?;
        let to = match via {
            Some(aim) => Some(setup.find(aim).ok_or(Why::PickGone)?),
            None => None,
        };
        self.hub.ask(&setup, to, ask).await
    }

    /// 断开一条连接。没有这一条就返回假。
    pub fn close_flow(&self, id: u64) -> bool {
        self.hub.flows.close(id)
    }

    /// 从启动到现在，每条线路（空的是直连）各走了多少。
    pub fn totals(&self) -> Vec<(Aim, Moved)> {
        let Some(setup) = self.setup() else { return Vec::new() };
        let name = |way| match way {
            Way::Line(id) => setup.aim(To::Line(id)),
            Way::Direct => Aim::Direct,
            Way::Refuse(_) => Aim::Refuse,
        };
        self.hub.flows.totals().into_iter().map(|(way, moved)| (name(way), moved)).collect()
    }
}
