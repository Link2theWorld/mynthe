//! 现在是什么状态：用着哪份配置、开没开、哪里开不了。
//!
//! 管：换配置、开、关，和这些变化的通知。
//! 不管：一条条请求怎么读（在 `calls`）。
//!
//! 规矩：装不上就保持原样，说清楚哪里不行，绝不改成直连。口子开不了（端口被占、没有权限）
//! 不算整份失败，但要写进状态里，界面看到就当作启动失败，不能装作成功。

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};
use std::time::SystemTime;

use control::{Desk, DeskError, News};
use model::{Doors, How};
use run::StartError;
use serde::Serialize;
use serde_json::{Value, json};
use tokio::sync::broadcast::error::RecvError;
use tokio::sync::{Mutex as Turn, broadcast, watch};

use crate::bulk;
use crate::faces::Faces;
use crate::geo::Wanted;
use crate::ledger::Ledger;
use crate::opening::{What, doors, rest};
use crate::patch::{Look, Patch};
use crate::phone::{Given, Pace};
use crate::prepare::{Packed, Ready, Text, digest, lan_needs_login, prepare};
use crate::quota::{Quota, Quotas};
use crate::rpc::{Bad, Issue};
use crate::tally::Zero;

/// 最多拿掉几个开不了的口子再试。
const MOST_FAULTS: usize = 16;

/// 哪个口子开不了。
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Fault {
    pub service: &'static str,
    pub address: String,
    pub reason: &'static str,
    /// 是哪种事，分得比 `reason` 细。
    pub code: &'static str,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Stage {
    Created,
    Initialized,
    Configured,
    Running,
    /// 手机上网卡没了，或者核心里出了意外。什么都不放行，等界面来收。
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct State {
    pub state: Stage,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub faults: Vec<Fault>,
}

/// 用着的配置。
pub struct Loaded {
    text: Packed,
    pub faces: Faces,
    /// 每个组选中谁，都是配置里原来的名字。
    pub picks: Mutex<BTreeMap<Box<str>, Box<str>>>,
    pub warnings: Vec<Value>,
    pub digest: String,
    pub look: Look,
    /// 还缺哪些地区数据。
    pub wanted: Vec<Wanted>,
    log: Option<Box<str>>,
    /// 要开的口子。关着时先留在这里，开的时候不用把整份配置重读一遍。
    /// 空的是还有别的东西要跟着开，只能重来。
    doors: Option<Doors>,
    /// 读的时候，线路名单那几个文件是什么样。
    lists: Vec<Option<(SystemTime, u64)>>,
}

/// 线路名单那几个文件现在是什么样。
fn lists(faces: &Faces) -> Vec<Option<(SystemTime, u64)>> {
    let look = |at: &Path| -> io::Result<_> {
        let about = std::fs::metadata(at)?;
        Ok((about.modified()?, about.len()))
    };
    faces.sources.iter().map(|s| run::as_user(|| look(&s.path)).ok()).collect()
}

impl Loaded {
    /// 记下这一组选了谁，空的是不记了。回原来记的。
    fn note_pick(&self, group: &str, member: Option<&str>) -> Option<Box<str>> {
        let mut picks = free(&self.picks);
        match member {
            Some(member) => picks.insert(group.into(), member.into()),
            None => picks.remove(group),
        }
    }
}

pub struct Host {
    pub desk: Arc<Desk>,
    pub ledger: Arc<Ledger>,
    home: RwLock<Option<PathBuf>>,
    now: RwLock<Option<Arc<Loaded>>>,
    patch: Mutex<Patch>,
    state: watch::Sender<State>,
    news: broadcast::Sender<Value>,
    seq: AtomicU64,
    zero: Mutex<Zero>,
    /// 机场给的用量。
    quotas: Mutex<Quotas>,
    /// 手机上，界面交来的网卡是什么样。
    pub(crate) card: Mutex<Option<Given>>,
    pub(crate) pace: Mutex<Option<Pace>>,
    /// 换配置、开、关、选线路一次只能一个来。
    pub(crate) turn: Turn<()>,
}

pub(crate) fn free<T>(lock: &Mutex<T>) -> MutexGuard<'_, T> {
    lock.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Host {
    pub fn new(desk: Arc<Desk>) -> Self {
        let state = State { state: Stage::Created, faults: Vec::new() };
        Self {
            desk,
            ledger: Arc::default(),
            home: RwLock::default(),
            now: RwLock::default(),
            patch: Mutex::default(),
            state: watch::channel(state).0,
            news: broadcast::channel(1024).0,
            seq: AtomicU64::new(0),
            zero: Mutex::default(),
            quotas: Mutex::default(),
            card: Mutex::default(),
            pace: Mutex::default(),
            turn: Turn::default(),
        }
    }

    pub fn zero(&self) -> MutexGuard<'_, Zero> {
        free(&self.zero)
    }

    /// 机场给的用量，现在记着的。
    pub fn quotas(&self) -> Quotas {
        free(&self.quotas).clone()
    }

    /// 名单刚下载完，记下机场这次说的用量。没说就是不再给了，旧的也不留。
    pub fn note_quota(&self, name: &str, url: &str, quota: Option<Quota>) {
        let (Some(now), Some(home)) = (self.now(), self.home()) else { return };
        let lists = now.faces.sources.iter().filter_map(|s| Some((&*s.name, s.url.as_deref()?)));
        let mut quotas = free(&self.quotas);
        if quotas.put(name, url, quota, lists) {
            quotas.save(&home);
        }
    }

    pub fn state(&self) -> State {
        self.state.borrow().clone()
    }

    pub fn watch_state(&self) -> watch::Receiver<State> {
        self.state.subscribe()
    }

    pub fn running(&self) -> bool {
        self.state.borrow().state == Stage::Running
    }

    pub fn watch_news(&self) -> broadcast::Receiver<Value> {
        self.news.subscribe()
    }

    /// 说一件事。没人听就算了。
    pub fn tell(&self, what: Value) {
        let _ = self.news.send(what);
    }

    /// 界面让我们改了什么，编上号说一声。
    pub fn changed(&self, change: Value) -> u64 {
        let seq = self.seq.fetch_add(1, Relaxed) + 1;
        self.tell(json!({
            "type": "stateChanged", "seq": seq, "origin": "host", "change": change,
        }));
        seq
    }

    pub fn seq(&self) -> u64 {
        self.seq.load(Relaxed)
    }

    pub fn now(&self) -> Option<Arc<Loaded>> {
        self.now.read().unwrap_or_else(PoisonError::into_inner).clone()
    }

    pub fn home(&self) -> Option<PathBuf> {
        self.home.read().unwrap_or_else(PoisonError::into_inner).clone()
    }

    pub fn init(&self, home: PathBuf) {
        bulk::clear(&home);
        self.desk.engine().keep_inside(home.clone());
        *free(&self.quotas) = Quotas::load(&home);
        *self.home.write().unwrap_or_else(PoisonError::into_inner) = Some(home);
        self.state.send_if_modified(|s| {
            let first = s.state == Stage::Created;
            if first {
                s.state = Stage::Initialized;
            }
            first
        });
    }

    /// 日志记到哪一级。界面的叫法多一个 `silent`。
    pub fn set_level(&self, level: &str) {
        self.desk.logs.set_level(match level {
            "silent" => None,
            "warning" => Some(tracing::Level::WARN),
            other => Some(other.parse().unwrap_or(tracing::Level::INFO)),
        });
    }

    /// 正用着的就是这一份，选的线路也一样：什么都不用重来。
    /// 有东西没开成、缺数据、名单有了新内容的不算，再来一遍可能就好了。
    fn same(&self, text: &Text, picks: &BTreeMap<Box<str>, Box<str>>) -> Option<Arc<Loaded>> {
        let (now, state) = (self.now()?, self.state());
        let well = matches!(state.state, Stage::Running | Stage::Configured);
        let same = well
            && state.faults.is_empty()
            && now.wanted.is_empty()
            && *free(&self.patch) == Patch::default()
            && *free(&now.picks) == *picks
            && now.digest == digest(text)
            && now.lists == lists(&now.faces);
        same.then_some(now)
    }

    /// 换上一份配置。正在跑就接着跑，不断网。
    pub async fn apply(
        &self,
        text: Text,
        picks: BTreeMap<Box<str>, Box<str>>,
    ) -> Result<Arc<Loaded>, Bad> {
        let _turn = self.turn.lock().await;
        if let Some(now) = self.same(&text, &picks) {
            return Ok(now);
        }
        let before = std::mem::take(&mut *free(&self.patch));
        let loaded = match self.put_on(text, picks, self.running()).await {
            Ok(loaded) => loaded,
            Err(e) => {
                // 装不上，原来的接着用，盖在它上面的那几项也留着。
                *free(&self.patch) = before;
                return Err(match e {
                    Bad::Rejected(issues) if self.now().is_none() => {
                        self.nothing_on(&issues);
                        Bad::Nothing(issues)
                    }
                    other => other,
                });
            }
        };
        if let Some(level) = &loaded.log {
            self.set_level(level);
        }
        self.changed(json!({ "type": "applied" }));
        Ok(loaded)
    }

    /// 和换上走一样的路，只是不换。回哪里不对，和换上时会提醒的那些。
    pub async fn check(&self, text: Text) -> Result<(Vec<Issue>, Vec<Value>), Bad> {
        let home = self.home().ok_or(Bad::Conflict("created"))?;
        let fits = self.desk.fits();
        let work = move || prepare(home, text, &BTreeMap::new(), fits);
        let ready = tokio::task::spawn_blocking(work).await;
        let tried = match ready.map_err(|_| Bad::internal("读配置时出了意外"))? {
            Ok(Ready { draft, mut warnings, .. }) => {
                if draft.listen.iter().any(model::Listen::needs_login) {
                    warnings.push(lan_needs_login());
                }
                self.desk.rehearse(draft).await.map(|()| warnings).map_err(|e| refused(&e))
            }
            Err(bad) => Err(bad),
        };
        match tried {
            Ok(warnings) => Ok((Vec::new(), warnings)),
            Err(Bad::Rejected(issues)) => Ok((issues, Vec::new())),
            Err(other) => Ok((vec![Issue::new(&(other.code(), &other))], Vec::new())),
        }
    }

    /// 线路名单有了新内容：同一份配置重新读一遍。
    pub async fn reload(&self) -> Result<Arc<Loaded>, Bad> {
        let _turn = self.turn.lock().await;
        self.again(self.running()).await
    }

    pub async fn patch(&self, patch: Patch) -> Result<(), Bad> {
        let _turn = self.turn.lock().await;
        if self.now().is_none() {
            return Err(Bad::Conflict("initialized"));
        }
        let before = {
            let mut now = free(&self.patch);
            let before = now.clone();
            *now = patch.over(&before);
            before
        };
        if let Err(e) = self.again(self.running()).await {
            *free(&self.patch) = before;
            return Err(e);
        }
        Ok(())
    }

    pub async fn start(&self) -> Result<(), Bad> {
        self.switch(true).await
    }

    pub async fn stop(&self) -> Result<(), Bad> {
        self.switch(false).await
    }

    async fn switch(&self, on: bool) -> Result<(), Bad> {
        let _turn = self.turn.lock().await;
        if self.state().state == Stage::Created {
            return Err(Bad::Conflict("created"));
        }
        if self.running() == on {
            return Ok(());
        }
        if let Some(now) = self.now() {
            match &now.doors {
                Some(_) if !on => {
                    self.desk.open_doors(None).await.map_err(|e| refused(&e))?;
                    self.settle(false, Vec::new(), true);
                }
                Some(doors) => {
                    let mut doors = doors.clone();
                    if self.desk.engine().phone().is_some() {
                        doors.tun = free(&self.card).as_ref().map(|c| c.spec.clone());
                    }
                    let faults = self.open(What::Doors(doors)).await?;
                    self.settle(true, faults, true);
                }
                None => drop(self.again(on).await?),
            }
        } else {
            // 没有配置也能“开”：什么口子都没有，谁来都拒绝。为什么没有配置，接着写在状态里。
            self.settle(on, self.state().faults, false);
        }
        Ok(())
    }

    async fn again(&self, on: bool) -> Result<Arc<Loaded>, Bad> {
        let now = self.now().ok_or(Bad::Conflict("initialized"))?;
        let picks = free(&now.picks).clone();
        let text = now.text.open().map_err(|e| Bad::failed(("read_failed", e)))?;
        self.put_on(text, picks, on).await
    }

    async fn put_on(
        &self,
        text: Text,
        picks: BTreeMap<Box<str>, Box<str>>,
        on: bool,
    ) -> Result<Arc<Loaded>, Bad> {
        let home = self.home().ok_or(Bad::Conflict("created"))?;
        let fits = self.desk.fits();
        let work = move || {
            let ready = prepare(home.clone(), text, &picks, fits).and_then(|mut ready| {
                ready.save(&home)?;
                let lists = lists(&ready.faces);
                Ok((ready, picks, lists))
            });
            run::tidy();
            ready
        };
        // 大配置要算几百毫秒，放到一边去，不耽误正在传的数据。
        let work = tokio::task::spawn_blocking(work).await;
        let (ready, picks, lists) = work.map_err(|_| Bad::internal("读配置时出了意外"))??;
        let Ready { mut draft, faces, mut warnings, digest, text, wanted, log, logins, .. } = ready;
        free(&self.patch).put(&mut draft, &logins);
        let look = Look::new(&draft);
        if look.needs_login {
            warnings.push(lan_needs_login());
        }
        if self.desk.engine().phone().is_some() {
            // 手机上网卡由界面开，配置里写的不算。
            draft.tun = free(&self.card).as_ref().map(|c| c.spec.clone());
        }
        let doors = doors(&draft);
        let faults = if on {
            self.open(What::Draft(draft.into())).await?
        } else {
            rest(&mut draft);
            self.desk.lay(draft).await.map_err(|e| refused(&e))?;
            Vec::new()
        };
        let picks = Mutex::new(picks);
        let loaded =
            Loaded { text, faces, picks, warnings, digest, look, wanted, log, doors, lists };
        let loaded = Arc::new(loaded);
        *self.now.write().unwrap_or_else(PoisonError::into_inner) = Some(loaded.clone());
        self.settle(on, faults, true);
        Ok(loaded)
    }

    pub(crate) fn settle(&self, on: bool, faults: Vec<Fault>, configured: bool) {
        let stage = match (on, configured) {
            (true, _) => Stage::Running,
            (false, true) => Stage::Configured,
            (false, false) => Stage::Initialized,
        };
        self.show(State { state: stage, faults });
    }

    /// 出了自己收拾不了的事。网卡不还。
    pub(crate) fn fail(&self, fault: Fault) {
        self.show(State { state: Stage::Failed, faults: vec![fault] });
    }

    fn show(&self, next: State) {
        self.state.send_if_modified(|s| {
            let changed = *s != next;
            *s = next;
            changed
        });
    }

    async fn put(&self, what: What) -> Result<(), DeskError> {
        match what {
            What::Draft(draft) => self.desk.apply(*draft).await,
            What::Doors(doors) => self.desk.open_doors(Some(doors)).await,
        }
    }

    /// 换上。哪个口子开不了就拿掉它再试，并记下来。
    ///
    /// 正在用的时候不这样：拿掉一个口子，从那里上网的程序就断了。开不全就整份不换，旧的接着用。
    /// 本来就开不了的那个不算，不然它一直占着，别的设置也改不了。
    async fn open(&self, mut what: What) -> Result<Vec<Fault>, Bad> {
        let working = self.now().is_some() && self.running();
        let known = self.state().faults;
        let had_tun = self.now().is_some_and(|n| n.look.tun.is_some()) && self.running();
        let mut faults = Vec::new();
        while faults.len() < MOST_FAULTS {
            let (listen, tun, web) = what.doors();
            // 没有可以拿掉再试的，就不用另留一份：大配置的一份不小。
            let once =
                listen.is_empty() && web.is_none_or(|w| w.is_none()) && (tun.is_none() || had_tun);
            if once {
                return self.put(what).await.map(|()| faults).map_err(|e| refused(&e));
            }
            let Err(e) = self.put(what.clone()).await else { return Ok(faults) };
            let (listen, tun, web) = what.doors();
            let fault = match &e {
                DeskError::Start(StartError::Listen(at, why)) if *at <= listen.len() => {
                    let gone = listen.remove(at.saturating_sub(1));
                    Fault::new("mixed", gone.address.to_string(), why)
                }
                // 原来的虚拟网卡还在接管全机：新的开不了就保持原样，不能变成没人接管。
                DeskError::Start(StartError::Tun(why)) if !had_tun => {
                    let name = tun.take().map(|t| t.name).unwrap_or_default();
                    let mut fault =
                        Fault::new("tun", name.into(), &io::Error::other(why.to_string()));
                    if why.denied() {
                        fault.reason = "permission_denied";
                    }
                    fault.code = run::codes::card(why);
                    fault
                }
                DeskError::Web(why) => {
                    let at = web.and_then(Option::take).map(|w| w.address.to_string());
                    Fault::new("controller", at.unwrap_or_default(), why)
                }
                _ => return Err(refused(&e)),
            };
            if working && !known.iter().any(|k| k.is_same_place(&fault)) {
                return Err(Bad::Rejected(vec![fault.into()]));
            }
            faults.push(fault);
        }
        Err(Bad::rejected(("too_many_faults", "开不了的口子太多")))
    }

    /// 选一条，或者把自动挑的组固定在一条上；`member` 是空的就是不固定了。回“换没换”和编号。
    pub async fn pick(&self, group: &str, member: &str) -> Result<(bool, u64), Bad> {
        let _turn = self.turn.lock().await;
        let now = self.now().ok_or_else(|| Bad::missing("group", group))?;
        let to = now.faces.aim(group).ok_or_else(|| Bad::missing("group", group))?;
        let model::Aim::Group(inner) = to else { return Err(Bad::missing("group", group)) };
        let aim = match member {
            "" => None,
            member => Some(now.faces.aim(member).ok_or_else(|| Bad::missing("proxy", member))?),
        };
        let before = self.desk.engine().groups().into_iter().find(|g| g.name == *inner);
        let before = before.and_then(|g| if g.how == How::Pick { g.now } else { g.pinned });
        if before.as_ref() == aim && aim.is_some() {
            return Ok((false, self.seq()));
        }
        // 先记下：`follow` 听到时就知道是这里选的，不会再说一遍。
        let old = now.note_pick(group, Some(member).filter(|m| !m.is_empty()));
        let done = match aim {
            Some(aim) => self.desk.pick(inner, aim).await,
            None => self.desk.unpin(inner).await,
        };
        if let Err(e) = done {
            now.note_pick(group, old.as_deref());
            return Err(match e {
                run::PickError::NoGroup => {
                    Bad::rejected(("group_not_selectable", "这个组不能这样选"))
                }
                run::PickError::NoMember => Bad::missing("proxy", member),
            });
        }
        if before.as_ref() == aim {
            return Ok((false, self.seq())); // 本来就没固定
        }
        let change = json!({ "type": "selected", "group": group, "proxy": member });
        Ok((true, self.changed(change)))
    }

    /// 从网页控制接口选的线路：也记下来，告诉界面。
    pub async fn follow(self: Arc<Self>) {
        let mut news = self.desk.watch();
        loop {
            let (group, member) = match news.recv().await {
                Ok(News::Picked { group, member }) => (group, member),
                Ok(News::Applied) | Err(RecvError::Lagged(_)) => continue,
                Err(RecvError::Closed) => return,
            };
            let Some(now) = self.now() else { continue };
            let Some(group) = now.faces.group(&group).map(|g| g.name.clone()) else { continue };
            let member = member.as_ref().map(|aim| now.faces.name(aim));
            if now.note_pick(&group, member).as_deref() != member {
                let member = member.unwrap_or_default();
                self.changed(json!({ "type": "selected", "group": group, "proxy": member }));
            }
        }
    }
}

/// 整份不换，原来的接着用。
fn refused(why: &DeskError) -> Bad {
    Bad::Rejected(vec![Issue::new(why)])
}

impl Fault {
    pub(crate) fn new(service: &'static str, address: String, why: &io::Error) -> Self {
        let reason = match why.kind() {
            io::ErrorKind::AddrInUse => "address_in_use",
            io::ErrorKind::PermissionDenied => "permission_denied",
            io::ErrorKind::AddrNotAvailable => "address_not_available",
            _ => "other",
        };
        Self { service, address, reason, code: run::codes::system(why), message: why.to_string() }
    }

    fn is_same_place(&self, other: &Self) -> bool {
        self.service == other.service && self.address == other.address
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 正接管着整台电脑，换配置时新网卡开不了：整份拒绝，也要说得出是哪种事。
    #[test]
    fn a_refused_config_says_which_trouble_it_is() {
        let code = |why: DeskError| match refused(&why) {
            Bad::Rejected(issues) => issues[0].code,
            other => panic!("{other:?}"),
        };
        let off = StartError::Tun(run::TunError::NoFilter);
        assert_eq!(code(off.into()), "filter_service_off");
        assert_eq!(code(DeskError::Broken), "internal");
    }
}
