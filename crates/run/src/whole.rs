//! 接管全机：开虚拟网卡，把上面的连接和数据报全部截下来。
//!
//! 网卡设置没变就不重开。网卡被别的程序关掉了，要自己再开起来：断网保护看到网卡没了，
//! 会以为核心已经退出。
//!
//! 手机上网卡是界面交来的，自己开不了：没了就告诉界面，等它再交一张。

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;

use model::{Dest, TunSpec};
use stack::{Arrival, Arrivals, Packets, Shape, Stack};
use system::net::Watch;
use system::tun::{Tun, TunError};
use tokio::sync::{Mutex, Notify};
use tokio::task::AbortHandle;
use tokio::time::sleep;

use crate::catch::Catch;
use crate::hub::Hub;
use crate::lull::Noticed;
use crate::moves::WATCH_DEDUP;
use crate::udp::Back;

/// 网卡没了又开不起来时，隔这么久再试。
const AGAIN: Duration = Duration::from_secs(1);

/// 现在开着的虚拟网卡。
pub(crate) struct Whole {
    hub: Arc<Hub>,
    now: Mutex<State>,
    /// 网卡自己没了就响一下。
    lost: Arc<Notify>,
    /// 外部通知换网络时请后台顺便补一下虚拟网卡路由。
    renew_req: Arc<Notify>,
}

#[derive(Default)]
struct State {
    /// 计划要的样子。
    want: Option<TunSpec>,
    taken: Option<Taken>,
}

struct Taken {
    card: Card,
    task: AbortHandle,
    /// 收包的停了。不能问 `task`：停的那一刻它还不算完，问早了就以为还在收。
    ended: Arc<AtomicBool>,
}

/// 网卡是自己开的，还是界面交来的。
enum Card {
    Opened(Box<Tun>),
    Given(Arc<dyn Packets>),
}

impl Drop for Taken {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Taken {
    fn open(spec: &TunSpec, hub: &Arc<Hub>, lost: &Arc<Notify>) -> Result<Self, TunError> {
        let card = match &hub.exit.phone {
            Some(phone) => Card::Given(phone.card().ok_or(TunError::Missing(NO_CARD))?),
            None => Card::Opened(Box::new(Tun::open(spec)?)),
        };
        let (name, packets) = match &card {
            Card::Opened(tun) => (tun.name(), tun.packets()),
            Card::Given(card) => {
                let lull = hub.exit.phone.as_ref().map(|p| p.lull.clone()).unwrap_or_default();
                let noticed: Arc<dyn Packets> = Arc::new(Noticed { card: card.clone(), lull });
                ("", noticed)
            }
        };
        hub.exit.take_over(name, spec);
        let (stack, arrivals) = stack(packets, spec, hub);
        let (catch, lost) = (Catch::new(hub.clone(), KIND, "", spec.take_names), lost.clone());
        let ended = Arc::<AtomicBool>::default();
        let tell = Tell(lost, ended.clone());
        let task = tokio::spawn(async move {
            let _tell = tell;
            take_in(stack, arrivals, catch).await;
        });
        Ok(Self { card, task: task.abort_handle(), ended })
    }

    fn has_ended(&self) -> bool {
        self.ended.load(Ordering::Acquire)
    }

    /// 还是不是现在该用的那张。
    fn is_current(&self, hub: &Hub) -> bool {
        let given = hub.exit.phone.as_ref().and_then(|p| p.card());
        match &self.card {
            Card::Opened(_) => true,
            Card::Given(ours) => {
                given.is_some_and(|card| Arc::ptr_eq(&card, ours)) && !self.has_ended()
            }
        }
    }
}

const NO_CARD: &str = "界面还没有把网卡交过来";
/// 规则里用它认是从虚拟网卡进来的。
const KIND: &str = "tun";

pub(crate) fn stack(packets: Arc<dyn Packets>, spec: &TunSpec, hub: &Hub) -> (Stack, Arrivals) {
    let connections =
        hub.now.get().map_or(model::Limits::default().connections, |s| s.limits.connections);
    let own = spec.address.iter().map(|a| a.ip).collect();
    Stack::start(
        Shape { own, mtu: spec.mtu, accept: true, connections, sparing: hub.tools.dial.sparing() },
        packets,
    )
}

/// 收包的停了就说一声，是出了意外才停的也一样。
struct Tell(Arc<Notify>, Arc<AtomicBool>);

impl Drop for Tell {
    fn drop(&mut self) {
        self.1.store(true, Ordering::Release);
        self.0.notify_one();
    }
}

/// 一直收，直到网卡没了。
pub(crate) async fn take_in(stack: Stack, mut arrivals: Arrivals, mut catch: Catch) {
    loop {
        tokio::select! {
            arrival = arrivals.next() => match arrival {
                Some(Arrival::Tcp(knock)) => {
                    let (from, to) = (knock.from, knock.to);
                    catch.tcp(knock, from, to);
                }
                Some(Arrival::Udp { from, to, data }) => {
                    let back = Arc::new(ToProgram { stack: stack.clone(), app: from });
                    catch.udp(from, to, data, back);
                }
                Some(Arrival::Ping(ping)) => catch.ping(ping),
                None => return,
            },
            () = catch.tidy() => {}
        }
    }
}

/// 把回答装成目标自己发来的，送还给程序。
struct ToProgram {
    stack: Stack,
    app: SocketAddr,
}

impl Back for ToProgram {
    fn give(&self, from: &Dest, asked: Option<&Dest>, data: &[u8]) {
        let address = |d: &Dest| d.host.ip().map(|ip: IpAddr| SocketAddr::new(ip, d.port));
        if let Some(from) = asked.and_then(address).or_else(|| address(from)) {
            let _ = self.stack.send_from(from, self.app, data);
        }
    }
}

impl Whole {
    pub fn new(hub: Arc<Hub>) -> Self {
        Self { hub, now: Mutex::default(), lost: Arc::default(), renew_req: Arc::default() }
    }

    /// 外部收到换网络通知时请求补路由（没开虚拟网卡时无效果）。
    pub fn request_renew(&self) {
        self.renew_req.notify_one();
    }

    /// 让收包的那段马上停下，网卡不还。
    pub fn break_off(&self) {
        if let Ok(now) = self.now.try_lock()
            && let Some(taken) = &now.taken
        {
            taken.task.abort();
        }
    }

    fn take(&self, spec: &TunSpec) -> Result<Taken, TunError> {
        Taken::open(spec, &self.hub, &self.lost).inspect_err(|_| self.hub.exit.let_go())
    }

    /// 换成新设置的网卡。开不成就把旧的开回来。返回真表示路由变了：以前开的连接和口子
    /// 会被送进虚拟网卡，要叫 `Hub::moved` 让它们全部重来。
    pub async fn open(&self, want: &TunSpec) -> Result<bool, TunError> {
        let mut now = self.now.lock().await;
        let same = now.taken.as_ref().is_some_and(|t| t.is_current(&self.hub));
        if now.want.as_ref() == Some(want) && same {
            return Ok(false);
        }
        // 新旧常常同名，旧的不关，新的开不了。
        now.taken = None;
        match self.take(want) {
            Ok(taken) => *now = State { want: Some(want.clone()), taken: Some(taken) },
            Err(e) => {
                now.taken = now.want.as_ref().and_then(|spec| self.take(spec).ok());
                return Err(e);
            }
        }
        Ok(true)
    }

    pub async fn close(&self) {
        let mut now = self.now.lock().await;
        if std::mem::take(&mut *now).taken.is_some() {
            self.hub.exit.let_go();
        }
    }

    /// 网络变过以后，被系统或者别的程序删掉的路由补回来。
    async fn renew(&self) {
        if let Some(Taken { card: Card::Opened(tun), .. }) = &self.now.lock().await.taken
            && let Err(e) = tun.renew()
        {
            tracing::warn!("虚拟网卡的路由补不回来：{e}");
        }
    }

    /// 网卡没了：再开起来，一直试到开成，或者计划说不要了。
    async fn reopen(&self) {
        if let Some(phone) = &self.hub.exit.phone {
            let now = self.now.lock().await;
            // 换成新网卡时旧的那张也会停，那不算。
            let ours = now.taken.as_ref().filter(|t| t.has_ended()).map(|t| &t.card);
            if let (Some(Card::Given(ours)), Some(card)) = (ours, phone.card())
                && Arc::ptr_eq(ours, &card)
            {
                phone.card_lost();
            }
            return;
        }
        loop {
            {
                let mut now = self.now.lock().await;
                let alive = now.taken.as_ref().is_some_and(|t| !t.has_ended());
                // 这当中换过计划的话，可能已经开好了，也可能不要了。
                let Some(want) = now.want.clone().filter(|_| !alive) else { return };
                now.taken = None;
                match self.take(&want) {
                    Ok(taken) => {
                        now.taken = Some(taken);
                        tracing::warn!("虚拟网卡被关掉了，已经重新打开");
                        return self.hub.moved(true);
                    }
                    Err(e) => tracing::error!("虚拟网卡被关掉了，重新打开也没成：{e}"),
                }
            }
            sleep(AGAIN).await;
        }
    }
    /// 核心自己看到一次网络或休眠事件时的处理：防和界面 `network_changed` 重复折腾。
    pub(crate) async fn handle_watch(&self, slept: bool) {
        let moved = self.hub.exit.refresh();
        self.renew().await;
        if moved {
            self.hub.exit.mark_watched();
            self.hub.moved(true);
        } else if slept && !self.hub.exit.recently_external(WATCH_DEDUP) {
            self.hub.exit.mark_watched();
            self.hub.moved(false);
        }
    }
}

/// 看着网络变化（不论有没有开虚拟网卡）。网卡换了、地址换了、电脑睡醒了，马上让各条线路搬过去。
pub(crate) async fn keep_watching(whole: Weak<Whole>) {
    let Some((lost, renew_req)) = whole.upgrade().map(|w| (w.lost.clone(), w.renew_req.clone()))
    else {
        return;
    };
    // 手机上网络变了界面会说，自己看不了。
    let phone = whole.upgrade().is_none_or(|w| w.hub.exit.phone.is_some());
    let start = || Watch::start().inspect_err(|e| tracing::warn!("看不了网络变化：{e}")).ok();
    let mut watch = if phone { None } else { start() };
    loop {
        let change = async {
            match &mut watch {
                Some(watch) => watch.changed().await,
                None => std::future::pending().await,
            }
        };
        enum Event {
            Net(bool),
            Lost,
            Renew,
        }
        let event = tokio::select! {
            slept = change => Event::Net(slept),
            () = lost.notified() => Event::Lost,
            () = renew_req.notified() => Event::Renew,
        };
        let Some(whole) = whole.upgrade() else { return };
        match event {
            Event::Net(slept) => whole.handle_watch(slept).await,
            Event::Lost => whole.reopen().await,
            Event::Renew => whole.renew().await,
        }
    }
}
