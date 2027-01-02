//! 一份生效的计划，和里面建好的东西。换计划就是换掉这整个对象。

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};

use hello::Hello;
use line::{BuildError, Dial, Line, Parts};
use model::{
    Aim, Limits, LineId, LineSpec, MeshSpec, PeekSpec, Plan, Send, SetSpec, To, Way, When, Why,
    wipe,
};
use names::{Asked, Checks, NamesError, Resolver};
use pool::steps;
use route::{Book, RouteError, Rules};
use tokio::sync::broadcast;

use crate::chain::{Chain, TwoHop};
use crate::groups::Groups;
use crate::health::Health;
use crate::home::{self, Gateway, Inside};
use crate::road::Paths;

pub(crate) type Build = fn(Parts) -> Result<Arc<dyn Line>, BuildError>;

#[derive(Debug, thiserror::Error)]
pub enum SetupError {
    #[error("第 {0} 条线路：{1}")]
    Line(usize, #[source] BuildError),
    #[error(transparent)]
    Route(#[from] RouteError),
    #[error(transparent)]
    Names(#[from] NamesError),
    #[error("读不了计划里写的文件：{0}")]
    File(#[from] std::io::Error),
    #[error("建的时候出了意外")]
    Broken,
}

pub(crate) struct Setup {
    send: RwLock<Send<To>>,
    /// 哪些本机口子写明了全都送到哪里。
    pub ways: HashMap<SocketAddr, To>,
    pub limits: Limits,
    pub rules: Rules,
    pub book: Book,
    pub groups: Groups,
    /// 规则集的来历，到时间要更新。
    pub sets: Vec<SetSpec<To>>,
    pub lines: HashMap<LineId, Entry>,
    /// 组网里有哪些地址。没组网就没有。
    pub inside: Option<Inside>,
    /// 写着地址来的连接，要不要听一听它去哪个域名。
    pub peek: Option<PeekSpec>,
    /// 一台解析服务器都没写时是空的，交给系统去查。
    pub resolver: Option<Resolver>,
}

/// 一条建好的线路。
pub(crate) struct Entry {
    pub line: Arc<dyn Line>,
    /// 协议的名字，和计划里的 `kind` 一样。
    pub kind: Box<str>,
    pub name: Box<str>,
    /// 先走哪一条再去它的服务器。
    pub via: Option<Aim>,
    pub udp_via: Option<LineId>,
    pub no_udp: bool,
    pub at: At,
}

/// 这条线路上次真正连的是哪个地址。共用一条底层连接的，后来的也是去那里。
#[derive(Clone, Default)]
pub(crate) struct At(Arc<Mutex<Option<IpAddr>>>);

impl At {
    fn lock(&self) -> MutexGuard<'_, Option<IpAddr>> {
        // 持锁的几行不会崩溃；万一别处崩溃过，里面的数据也仍然完整。
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn now(&self) -> Option<IpAddr> {
        *self.lock()
    }
}

impl Entry {
    /// 做一件会去连服务器的事，记住连的是哪个地址。
    pub async fn reach<T>(&self, work: impl Future<Output = T>) -> T {
        let (done, at) = steps::whither(work).await;
        if at.is_some() {
            *self.at.lock() = at;
        }
        done
    }
}

/// 建一份计划要用的、不随计划变的东西。
pub(crate) struct Tools {
    pub hello: Arc<Hello>,
    pub dial: Arc<dyn Dial>,
    pub road: Arc<Paths>,
    pub health: Arc<Health>,
    /// 通往组网的门。
    pub gateway: Arc<Gateway>,
    /// 跨计划复用的域名查询观察通道。
    pub asked: broadcast::Sender<Arc<Asked>>,
    pub build: Build,
    pub fakes: Arc<crate::fakes::Fakes>,
    /// 手机上交进来的那张网卡自己的地址，计划里没有。
    pub card: Mutex<Vec<IpAddr>>,
}

impl Tools {
    pub fn card(&self) -> MutexGuard<'_, Vec<IpAddr>> {
        self.card.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Setup {
    /// 全部建好、查过才返回。`before` 里没变的线路直接拿来用，正开着的连接不受影响。
    pub fn new(plan: Plan, before: Option<&Self>, tools: &Tools) -> Result<Self, SetupError> {
        let Plan {
            send,
            mut limits,
            geo,
            names,
            rules,
            sets,
            groups,
            lines,
            mesh,
            peek,
            ways,
            tun,
            ..
        } = plan;
        if tools.dial.sparing() {
            crate::room::squeeze(&mut limits);
        }
        let book = Book::open(&geo, &sets, before.map(|b| &b.book))?;
        let rules = Rules::build_slowly(rules, &book, system::tidy)?;
        let inside = mesh.as_ref().map(|m| Inside::new(m, &names));
        let resolver = if names.server.is_empty() {
            None
        } else {
            let own = tun.iter().flat_map(|t| t.address.iter().map(|own| own.ip));
            let own = own.chain(tools.card().iter().copied()).collect();
            let marks: Arc<dyn names::Marks> = tools.fakes.clone();
            let checks = Checks { own, marks: Some(marks), ..checks(&names, &book)? };
            let kept = before.and_then(|b| b.resolver.as_ref()).map(Resolver::keep);
            let (road, hello, asked) =
                (tools.road.clone(), tools.hello.clone(), tools.asked.clone());
            Some(Resolver::build_watching(names, checks, road, hello, kept, asked)?)
        };
        // 规则都编译完才知道缺了什么。用到它们的规则会当作“还不知道”，绝不因此直连。
        for gap in book.gaps() {
            tracing::warn!("规则要用的数据缺了一样：{gap}");
        }
        let mut lines = self::lines(lines, before, tools)?;
        if let Some(MeshSpec { name, .. }) = mesh {
            let (line, kind) = (tools.gateway.clone(), home::KIND.into());
            let at = At::default();
            let entry = Entry { line, kind, name, via: None, udp_via: None, no_udp: false, at };
            lines.insert(home::ID, entry);
        }
        let groups = Groups::new(groups, tools.health.clone());
        let send = RwLock::new(send);
        Ok(Self { send, ways, limits, rules, book, groups, sets, lines, inside, peek, resolver })
    }

    pub fn send(&self) -> Send<To> {
        self.send.read().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// 在“按规则”和“全部送到一处”之间切换，不用换整份计划。返回真表示确实变了。
    pub fn set_send(&self, send: Send<To>) -> bool {
        let mut slot = self.send.write().unwrap_or_else(PoisonError::into_inner);
        let changed = *slot != send;
        *slot = send;
        changed
    }

    pub fn line(&self, id: LineId) -> Option<&Arc<dyn Line>> {
        self.lines.get(&id).map(|e| &e.line)
    }

    /// 数据报走哪条路。线路不能传时换成 `udp_via` 指的那一条；都不行就拒绝，绝不直连。
    pub fn for_datagrams(&self, way: Way) -> Way {
        let Way::Line(id) = way else { return way };
        let can =
            |id: &LineId| self.lines.get(id).filter(|e| e.line.carries_datagrams() && !e.no_udp);
        let Some(entry) = self.lines.get(&id) else { return Way::Refuse(Why::PickGone) };
        if can(&id).is_some() {
            return way;
        }
        let via = entry.udp_via.filter(|via| can(via).is_some());
        via.map_or(Way::Refuse(Why::NoDatagram), Way::Line)
    }

    /// 新计划换上以后：断开新计划里没有的线路。
    pub fn retire(&self, after: Option<&Self>) {
        let gone = self.lines.iter().filter(|(id, _)| after.is_none_or(|a| a.line(**id).is_none()));
        gone.for_each(|(_, e)| e.line.close());
    }
}

fn lines(
    specs: Vec<LineSpec>,
    before: Option<&Setup>,
    tools: &Tools,
) -> Result<HashMap<LineId, Entry>, SetupError> {
    let mut out: HashMap<LineId, Entry> = HashMap::with_capacity(specs.len());
    for (at, spec) in specs.into_iter().enumerate() {
        let LineSpec { id, name, kind, server, via, udp_via, no_udp, mut settings } = spec;
        let (line, at) = if let Some(old) = before.and_then(|b| b.lines.get(&id)) {
            wipe(&mut settings);
            (old.line.clone(), old.at.clone())
        } else {
            let chain = via.clone().map(|via| Chain::new(id, via, tools.road.clone()));
            let dial = chain.clone().map_or(tools.dial.clone(), |c| Arc::new(c) as Arc<dyn Dial>);
            let (to, hello) = (server.clone(), tools.hello.clone());
            let parts = Parts { kind: kind.clone(), server, settings, dial, hello };
            let line = (tools.build)(parts).map_err(|e| SetupError::Line(at + 1, e))?;
            let line = match chain {
                Some(chain) => Arc::new(TwoHop::new(line, chain, to)),
                None => line,
            };
            (line, At::default())
        };
        out.insert(id, Entry { line, kind, name, via, udp_via, no_udp, at });
    }
    Ok(out)
}

/// 把域名解析那一节里的条件编译成判断函数。
fn checks(names: &model::Names<To>, book: &Book) -> Result<Checks, RouteError> {
    let some = |when: &[When]| (!when.is_empty()).then(|| book.names(when)).transpose();
    let addresses = |when: &[When]| (!when.is_empty()).then(|| book.addresses(when)).transpose();
    let one = |o: &model::Only| book.names(std::slice::from_ref(&o.when));
    let doubt = names.doubt.as_ref();
    Ok(Checks {
        fake_except: names.fake.as_ref().map(|f| some(&f.except)).transpose()?.flatten(),
        only: names.only.iter().map(one).collect::<Result<_, _>>()?,
        believe: doubt.map(|d| addresses(&d.believe)).transpose()?.flatten(),
        never: doubt.map(|d| addresses(&d.never)).transpose()?.flatten(),
        doubt_names: doubt.map(|d| some(&d.names)).transpose()?.flatten(),
        ..Checks::default()
    })
}

/// 现在生效的是哪一份。拨号口、解析、每条新连接都从这里取。
#[derive(Default)]
pub(crate) struct Now {
    setup: RwLock<Option<Arc<Setup>>>,
    /// 自己开着的端口。
    doors: RwLock<Vec<u16>>,
}

impl Now {
    pub fn get(&self) -> Option<Arc<Setup>> {
        self.setup.read().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// 换上新的，返回旧的。
    pub fn set(&self, next: Option<Arc<Setup>>) -> Option<Arc<Setup>> {
        std::mem::replace(&mut *self.setup.write().unwrap_or_else(PoisonError::into_inner), next)
    }

    pub fn set_doors(&self, ports: Vec<u16>) {
        *self.doors.write().unwrap_or_else(PoisonError::into_inner) = ports;
    }

    pub fn has_door(&self, port: u16) -> bool {
        self.doors.read().unwrap_or_else(PoisonError::into_inner).contains(&port)
    }
}
