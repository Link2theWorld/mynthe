//! 启动、停止、换计划。

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};
use std::time::Duration;

use hello::Hello;
use intake::Ask;
use line::{BuildError, Dial, Line, Parts};
use model::{Doors, Listen, Plan, Transport};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex as Turn, broadcast, watch};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::{sleep, timeout};

use crate::decide::{Door, Say, Seen};
use crate::dial::{Dialer, tune};
use crate::exit::Exit;
use crate::finder::{Ends, keep_naming};
use crate::flows::Stopwatch;
use crate::health::Health;
use crate::home::{Home, PeerView};
use crate::hub::{Hub, Trouble};
use crate::outside::Outside;
use crate::phone::Phone;
use crate::ports::plain;
use crate::probe::keep_testing;
use crate::road::Paths;
use crate::setup::{Now, Setup, SetupError, Tools};
use crate::swap::{Slot, Swap};
use crate::take::Takers;
use crate::update::keep_updating;
use crate::whole::{Whole, keep_watching};

/// 停下来时，给正在说的话一点时间说完。
const GOODBYE: Duration = Duration::from_millis(500);

#[derive(Debug, thiserror::Error)]
pub enum StartError {
    #[error("第 {0} 个本机口子开不了：{1}")]
    Listen(usize, #[source] io::Error),
    #[error("第 {0} 个透明代理口子开不了：{1}")]
    Take(usize, #[source] io::Error),
    #[cfg(feature = "server")]
    #[error("第 {0} 个对外口子：{1}")]
    Serve(usize, #[source] serve::ServeError),
    #[cfg(feature = "server")]
    #[error("第 {0} 个对外口子开不了：{1}")]
    ServePort(usize, #[source] io::Error),
    #[cfg(feature = "server")]
    #[error(transparent)]
    Mesh(#[from] mesh::MeshError),
    #[cfg(not(feature = "server"))]
    #[error("计划里要当服务器用或者组网，要装独立版才行")]
    NotServer,
    #[error("虚拟网卡开不了：{0}")]
    Tun(#[from] system::tun::TunError),
    #[error(transparent)]
    Setup(#[from] SetupError),
}

/// 正在跑的核心。丢掉就停。
pub struct Engine {
    pub(crate) hub: Arc<Hub>,
    /// 按计划里写的地址记，端口写 0 的也一样。
    gates: Mutex<HashMap<SocketAddr, Gate>>,
    takers: Takers,
    outside: Outside,
    home: Home,
    /// 开着的虚拟网卡。
    pub(crate) whole: Arc<Whole>,
    /// 定时测速、定时更新规则集、看着网络变化。
    chores: [JoinHandle<()>; 4],
    /// 换计划一次只能一个来。
    turn: Turn<()>,
}

/// 一个开着的本机口子。
struct Gate {
    slot: Arc<Slot>,
    listen: Arc<RwLock<Arc<Listen>>>,
    stop: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl Engine {
    pub async fn start(plan: Plan, hello: Arc<Hello>) -> Result<Self, StartError> {
        Self::with(plan, hello, None, |dialer| Arc::new(dialer), line::build).await
    }

    /// 手机上没有流量就一直等到有，别处马上回来。`seen` 每个定时的事自己留一份，从零开始。
    pub async fn lull(&self, seen: &mut u64) {
        crate::probe::lull(self.hub.clone(), seen).await;
    }

    /// 取回来的名单只许写进这个文件夹，里面有链接指着别处的也不写。要在头一份计划以前说。
    pub fn keep_inside(&self, folder: PathBuf) {
        self.hub.tools.fakes.keep_inside(folder.clone());
        *self.hub.inside.lock().unwrap_or_else(PoisonError::into_inner) = Some(folder);
    }

    /// 手机上的：系统那边的事都交给 `phone`。
    pub async fn on_phone(
        plan: Plan,
        hello: Arc<Hello>,
        phone: Arc<Phone>,
    ) -> Result<Self, StartError> {
        Self::with(plan, hello, Some(phone), |dialer| Arc::new(dialer), line::build).await
    }

    pub(crate) async fn with(
        plan: Plan,
        hello: Arc<Hello>,
        phone: Option<Arc<Phone>>,
        dial: impl FnOnce(Dialer) -> Arc<dyn Dial>,
        build: fn(Parts) -> Result<Arc<dyn Line>, BuildError>,
    ) -> Result<Self, StartError> {
        let now = Arc::new(Now::default());
        let paths = Arc::new(Paths::default());
        let exit = Arc::new(Exit::new(phone));
        let dial = dial(Dialer::new(now.clone(), exit.clone()));
        let (road, health) = (paths.clone(), Arc::new(Health::new()));
        let gateway = Arc::default();
        let asked = broadcast::channel(1024).0;
        let card = Mutex::default();
        let fakes = Arc::default();
        let tools = Tools { hello, dial, road, health, gateway, asked, build, fakes, card };
        let (hub, unnamed) = Hub::new(now, tools, exit);
        let finder = hub.who.clone();
        let hub = Arc::new(hub);
        let _ = paths.hub.set(Arc::downgrade(&hub));
        let weak = || Arc::downgrade(&hub);
        let whole = Arc::new(Whole::new(hub.clone()));
        let chores = [
            tokio::spawn(keep_testing(weak())),
            tokio::spawn(keep_naming(finder, unnamed)),
            tokio::spawn(keep_updating(weak())),
            tokio::spawn(keep_watching(Arc::downgrade(&whole))),
        ];
        let (takers, outside) = (Takers::new(hub.clone()), Outside::new(hub.clone()));
        let (gates, turn, home) = (Mutex::default(), Turn::default(), Home::new(hub.clone()));
        let engine = Self { hub, gates, takers, outside, home, whole, chores, turn };
        engine.apply(plan).await?;
        Ok(engine)
    }

    /// 换上新计划。先全部建好再一下子换上；出了任何错，旧的原样接着跑。
    /// 去向没变的连接不断开，变了的断开。
    pub async fn apply(&self, plan: Plan) -> Result<(), StartError> {
        let _turn = self.turn.lock().await;
        let doors = Doors { listen: plan.listen.clone(), tun: plan.tun.clone() };
        self.change(doors, Some(plan), false).await
    }

    /// 装好，但是关着：一个口子都不开，也不自己联网。叫 `open` 就能用。
    pub async fn lay(&self, plan: Plan) -> Result<(), StartError> {
        let _turn = self.turn.lock().await;
        self.change(Doors::default(), Some(plan), true).await
    }

    /// 计划不变，只开、关口子。`resting` 是关着，要和什么口子都没写一起用。
    pub async fn open(&self, doors: Doors, resting: bool) -> Result<(), StartError> {
        let _turn = self.turn.lock().await;
        let own: Vec<_> = doors.tun.iter().flat_map(|t| t.address.iter().map(|a| a.ip)).collect();
        if let Some(resolver) = self.hub.now.get().as_ref().and_then(|n| n.resolver.as_ref()) {
            resolver.avoid(&own);
        }
        self.change(doors, None, resting).await
    }

    /// 计划里写了解析服务器。
    pub fn has_names(&self) -> bool {
        self.hub.now.get().is_some_and(|n| n.resolver.is_some())
    }

    async fn change(
        &self,
        Doors { listen: listens, tun }: Doors,
        plan: Option<Plan>,
        resting: bool,
    ) -> Result<(), StartError> {
        let before = self.hub.now.get();
        let (take, serve, mesh) = match &plan {
            Some(plan) => (plan.take.clone(), plan.serve.clone(), plan.mesh.clone()),
            None => Default::default(),
        };
        // 一个口子都没开的，是关着，只把计划放在这里：什么都不测。
        let doors = [listens.is_empty(), take.is_empty(), serve.is_empty()];
        let in_use = doors.contains(&false) || tun.is_some() || mesh.is_some();
        let next = match (plan, &before) {
            (Some(plan), _) => Arc::new(self.build(plan, before.clone()).await?),
            (None, Some(before)) => before.clone(),
            (None, None) => return Ok(()),
        };
        let take = self.takers.prepare(&take).await?;
        let serve = self.outside.prepare(&serve).await?;
        // 可能要先放开旧口子，所以排在只做准备的后面。再往后哪一步没成，旧口子自己会装回去。
        let fresh = self.open_gates(&listens)?;
        self.home.open(mesh.as_ref()).await?;
        let taken = match &tun {
            Some(tun) => self.whole.open(tun).await?,
            None => false,
        };
        // 从这里开始不会再失败。
        self.hub.resting.store(resting, Relaxed);
        self.hub.now.set(Some(next.clone()));
        // 手机上已经保护好的不用重来，只换掉没有 VPN 的时候开的。
        let phone = self.hub.exit.phone.as_ref();
        if taken && phone.is_none_or(|p| p.take_loose()) {
            // 换上新计划以后才说，新计划里的线路和组网也要听到：它们的口子可能开在接管之前。
            self.hub.moved_without_bump(true);
        }
        self.switch_gates(listens, fresh.done()).await;
        self.takers.switch(take).await;
        self.outside.switch(serve).await;
        if tun.is_none() {
            self.whole.close().await;
        }
        let lines = |way| !matches!(way, model::Way::Line(id) if next.line(id).is_none());
        self.hub.tools.health.keep(lines);
        self.hub.sweep(&next).await;
        self.hub.planned.notify_one();
        if in_use {
            self.hub.test_fresh(&next);
        }
        if let Some(before) = before {
            self.hub.bump_epoch();
            before.retire(Some(&next));
        }
        Ok(())
    }

    /// 全部建一遍，看有没有毛病，不换上。口子和网卡不试：真去开会碰到正在用的。
    pub async fn rehearse(&self, plan: Plan) -> Result<(), StartError> {
        let now = self.hub.now.get();
        let next = self.build(plan, now.clone()).await?;
        next.retire(now.as_deref());
        Ok(())
    }

    async fn build(&self, plan: Plan, before: Option<Arc<Setup>>) -> Result<Setup, SetupError> {
        let hub = self.hub.clone();
        // 大计划要算很久，放到一边去，不耽误正在传的数据。
        let next = tokio::task::spawn_blocking(move || {
            // 规则集和地区数据是用户的文件，用用户自己的权限去读。
            let next = system::as_user(|| Setup::new(plan, before.as_deref(), &hub.tools));
            system::tidy();
            next
        });
        next.await.map_err(|_| SetupError::Broken)?
    }

    fn gates(&self) -> MutexGuard<'_, HashMap<SocketAddr, Gate>> {
        self.gates.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn open_gates(&self, wanted: &[Listen]) -> Result<Swap, StartError> {
        let gates = self.gates();
        // 没能装回去的那种不算开着，要重开。
        let is_open = |at: &_| gates.get(at).is_some_and(|gate| gate.slot.is_open());
        let new = wanted.iter().map(|l| l.address).enumerate().filter(|(_, at)| !is_open(at));
        let stays = |at| wanted.iter().any(|l| l.address == at);
        let old = gates.iter().filter(|(at, _)| !stays(**at));
        let old: Vec<_> = old.map(|(_, gate)| gate.slot.clone()).collect();
        Swap::open(new, &old).map_err(|(at, e)| StartError::Listen(at + 1, e))
    }

    async fn switch_gates(&self, wanted: Vec<Listen>, mut fresh: HashMap<SocketAddr, TcpListener>) {
        let mut closing = Vec::new();
        {
            let mut gates = self.gates();
            let old: Vec<_> = gates.keys().copied().collect();
            for address in old {
                if !wanted.iter().any(|l| l.address == address) {
                    closing.extend(gates.remove(&address));
                }
            }
            for listen in wanted {
                let address = listen.address;
                if let Some(listener) = fresh.remove(&address) {
                    let gate = Gate::open(listener, listen, self.hub.clone());
                    closing.extend(gates.insert(address, gate));
                } else if let Some(gate) = gates.get(&address) {
                    *gate.listen.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(listen);
                }
            }
            self.hub.now.set_doors(gates.values().map(|g| g.slot.address().port()).collect());
        }
        for gate in closing {
            gate.close().await;
        }
    }

    /// 实际监听的地址。计划里端口写 0 时由系统挑。
    pub fn addresses(&self) -> Vec<SocketAddr> {
        self.gates().values().map(|g| g.slot.address()).collect()
    }

    /// 透明代理和对外的口子开在哪里。
    pub async fn outer_addresses(&self) -> Vec<SocketAddr> {
        let mut all = self.takers.addresses().await;
        all.extend(self.outside.addresses().await);
        all
    }

    /// 组网里的别的设备现在怎么样。
    pub async fn peers(&self) -> Vec<PeerView> {
        self.home.peers().await
    }

    /// 停下来：先不收新的，再断开旧的，全部收拾完才返回。
    pub async fn stop(&self) {
        let gates = std::mem::take(&mut *self.gates());
        let mut closing = JoinSet::new();
        gates.into_values().for_each(|g| drop(closing.spawn(g.close())));
        while closing.join_next().await.is_some() {}
        self.takers.close().await;
        self.outside.close().await;
        self.home.close().await;
        self.whole.close().await;
        self.release();
    }

    /// 计划里有线路，线路里有拨号口，拨号口又指着计划：不拿掉就谁也放不掉。
    fn release(&self) {
        if let Some(last) = self.hub.now.set(None) {
            last.retire(None);
        }
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        let _ = self.hub.stop.send(true);
        self.chores.iter().for_each(JoinHandle::abort);
        self.gates().clear();
        self.release();
    }
}

impl Gate {
    fn open(listener: TcpListener, listen: Listen, hub: Arc<Hub>) -> Self {
        let slot = Slot::new(listener, listen.address);
        let listen = Arc::new(RwLock::new(Arc::new(listen)));
        let (stop, stopped) = watch::channel(false);
        let task = tokio::spawn(serve(slot.clone(), listen.clone(), hub, stopped));
        Self { slot, listen, stop, task }
    }

    async fn close(mut self) {
        let _ = self.stop.send(true);
        let _ = (&mut self.task).await;
    }
}

impl Drop for Gate {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// 收一条新连接。收不了多半是文件描述符用完了，歇一下再收，不能空转。
pub(crate) async fn next_conn(listener: &TcpListener) -> (TcpStream, SocketAddr) {
    loop {
        match listener.accept().await {
            Ok((conn, from)) => return (conn, plain(from)),
            Err(e) => tracing::warn!("收不了新连接：{e}"),
        }
        sleep(Duration::from_millis(100)).await;
    }
}

async fn serve(
    slot: Arc<Slot>,
    listen: Arc<RwLock<Arc<Listen>>>,
    hub: Arc<Hub>,
    mut stopped: watch::Receiver<bool>,
) {
    let port = slot.address().port();
    let mut busy = JoinSet::new();
    loop {
        tokio::select! {
            _ = stopped.changed() => break,
            Some(_) = busy.join_next() => {}
            (conn, from) = slot.next() => {
                // 满了就直接关掉新来的，不影响已经在用的。
                let Some(guest) = hub.enter() else { continue };
                let from = plain(from);
                let listen = listen.read().unwrap_or_else(PoisonError::into_inner).clone();
                let hub = hub.clone();
                busy.spawn(async move {
                    let _guest = guest;
                    if let Err(e) = handle(conn, from, port, &listen, &hub).await {
                        tracing::debug!("{e}");
                    }
                });
            }
        }
    }
    slot.free();
    let _ = timeout(GOODBYE, async { while busy.join_next().await.is_some() {} }).await;
    busy.shutdown().await;
}

async fn handle(
    conn: TcpStream,
    from: SocketAddr,
    port: u16,
    listen: &Listen,
    hub: &Arc<Hub>,
) -> Result<(), Trouble> {
    let watch = Stopwatch::new();
    tune(&conn).map_err(intake::BadAsk::Gone)?;
    let at = conn.local_addr().ok().map(plain);
    let (ask, who) = intake::greet(conn, &listen.users).await?;
    let (name, kind) = (listen.name.clone(), who.kind.into());
    let door = Door { name, kind, port, at: Some(listen.address) };
    let (transport, dest) = match &ask {
        Ask::Connect(ask) => (Transport::Tcp, ask.dest.clone()),
        Ask::Datagrams(_) => (Transport::Udp, from.into()),
    };
    let seen = Seen {
        transport,
        host: dest.host,
        port: dest.port,
        called: None,
        from: Some(from),
        at,
        came_by: Transport::Tcp,
        door: Arc::new(door),
        user: who.user,
        addresses: None,
        asked_at: None,
        program: None,
        naming: hub.name(Transport::Tcp, Ends { from, to: at }),
        say: Say::Rules,
    };
    match ask {
        Ask::Connect(ask) => hub.connect_at(ask, seen, watch).await,
        Ask::Datagrams(ask) => hub.datagrams(ask, seen).await,
    }
}
