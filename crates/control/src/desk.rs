//! 柜台：外面能让核心做的事都在这里。
//!
//! 管：换计划（包括开关网页接口和留存规则表）、手选线路、通知通道和停机。
//! 不管：具体的通道协议（`pipe`）和 HTTP 报文处理（`web`）。

use std::collections::BTreeMap;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};
use std::time::{Duration, SystemTime};

use hello::Hello;
use model::{Aim, Doors, Draft, FORMAT, PlanError, WebSpec};
use run::{Engine, Phone, StartError, Swap};
use tokio::sync::{Mutex as Turn, broadcast};

use crate::logs::Tap;
use crate::rules::RuleTable;
use crate::web::Gate;

#[derive(Debug, thiserror::Error)]
pub enum DeskError {
    #[error(transparent)]
    Plan(#[from] PlanError),
    #[error(transparent)]
    Start(#[from] StartError),
    #[error("网页接口开不了：{0}")]
    Web(#[source] io::Error),
    #[error("查计划时出了意外")]
    Broken,
}

impl DeskError {
    /// 给程序认的代码。
    pub fn code(&self) -> &'static str {
        match self {
            Self::Plan(why) => why.code(),
            Self::Start(why) => why.code(),
            Self::Web(why) => run::codes::system(why),
            Self::Broken => "internal",
        }
    }

    /// 话里会变的那个数。
    pub fn number(&self) -> run::codes::Number {
        match self {
            Self::Plan(why) => why.number(),
            Self::Start(why) => why.number(),
            Self::Web(_) | Self::Broken => None,
        }
    }
}

/// 核心这边发生的事，两条通道都要知道。
#[derive(Debug, Clone)]
pub enum News {
    /// 新计划换上了。
    Applied,
    /// 有人选了线路。
    /// 空的是自动挑的组不固定了。
    Picked { group: Box<str>, member: Option<Aim> },
}

/// 计划里给 `/configs` 展示的几项摘要。
#[derive(Debug, Clone)]
pub(crate) struct PlanInfo {
    pub mixed_port: u16,
    pub allow_lan: bool,
    pub bind_address: Box<str>,
    pub ipv6: bool,
    pub tun: bool,
}

impl Default for PlanInfo {
    fn default() -> Self {
        Self {
            mixed_port: 0,
            allow_lan: false,
            bind_address: "127.0.0.1".into(),
            ipv6: false,
            tun: false,
        }
    }
}

/// 刚办完一件很费内存的事：等手里的东西都放下了，把内存还给系统。
pub fn tidy_soon() {
    tokio::spawn(async {
        tokio::time::sleep(Duration::from_secs(1)).await;
        let _ = tokio::task::spawn_blocking(run::tidy).await;
    });
}

impl PlanInfo {
    fn from_draft(draft: &Draft) -> Self {
        let mixed_port = draft.listen.first().map_or(0, |l| l.address.port());
        let allow_lan = draft.listen.iter().any(|l| l.open && !l.needs_login());
        let bind_address = if allow_lan {
            "*".into()
        } else {
            draft
                .listen
                .first()
                .map_or_else(|| "127.0.0.1".into(), |l| l.address.ip().to_string().into())
        };
        Self {
            mixed_port,
            allow_lan,
            bind_address,
            ipv6: draft.names.ipv6,
            tun: draft.tun.is_some(),
        }
    }
}

/// 每个手选的组选了谁。
type Picks = BTreeMap<Box<str>, Aim>;

pub struct Desk {
    engine: Engine,
    /// 查一条线路写得对不对，读订阅时用。
    fits: run::Fits,
    pub logs: Tap,
    pub born: SystemTime,
    picks: Mutex<Picks>,
    /// 选过的线路记在哪个文件里。Myntra 自己会记，不用给；独立运行时才用。
    memory: Option<PathBuf>,
    news: broadcast::Sender<News>,
    /// 换计划一次只能一个来，避免两条通道同时改计划互相盖掉。
    turn: Turn<()>,
    web: Mutex<Option<Gate>>,
    /// 只在开了网页接口时留着的压缩规则表。
    rules: RwLock<Option<Arc<RuleTable>>>,
    info: RwLock<PlanInfo>,
}

impl Desk {
    /// 先空着跑起来：什么都没写的计划，一律拒绝。
    pub async fn open(
        hello: Arc<Hello>,
        logs: Tap,
        memory: Option<PathBuf>,
    ) -> Result<Self, DeskError> {
        Self::with(hello, logs, memory, None).await
    }

    /// 手机上的：系统那边的事都交给 `phone`。
    pub async fn on_phone(
        hello: Arc<Hello>,
        logs: Tap,
        phone: Arc<Phone>,
    ) -> Result<Self, DeskError> {
        Self::with(hello, logs, None, Some(phone)).await
    }

    async fn with(
        hello: Arc<Hello>,
        logs: Tap,
        memory: Option<PathBuf>,
        phone: Option<Arc<Phone>>,
    ) -> Result<Self, DeskError> {
        let empty = Draft { format: FORMAT, ..Draft::default() };
        let fits = run::fits(&hello);
        let empty = empty.check()?;
        let engine = match phone {
            Some(phone) => Engine::on_phone(empty, hello, phone).await?,
            None => Engine::start(empty, hello).await?,
        };
        let read = memory.as_ref().and_then(|path| std::fs::read(path).ok());
        // 读不懂就当没选过：没选就是拒绝，不会走错。
        let picks = read.and_then(|data| serde_json::from_slice(&data).ok()).unwrap_or_default();
        let news = broadcast::channel(64).0;
        let born = SystemTime::now();
        Ok(Self {
            engine,
            fits,
            logs,
            born,
            picks: Mutex::new(picks),
            memory,
            news,
            turn: Turn::default(),
            web: Mutex::default(),
            rules: RwLock::default(),
            info: RwLock::default(),
        })
    }

    pub fn engine(&self) -> &Engine {
        &self.engine
    }

    pub fn fits(&self) -> run::Fits {
        self.fits.clone()
    }

    pub fn watch(&self) -> broadcast::Receiver<News> {
        self.news.subscribe()
    }

    /// 网页接口实际监听的地址，没开就是空的。
    pub fn web_address(&self) -> Option<SocketAddr> {
        self.web().as_ref().map(Gate::bound)
    }

    pub(crate) fn rules(&self) -> Option<Arc<RuleTable>> {
        self.rules.read().unwrap_or_else(PoisonError::into_inner).clone()
    }

    pub(crate) fn info(&self) -> PlanInfo {
        self.info.read().unwrap_or_else(PoisonError::into_inner).clone()
    }

    pub(crate) fn web_spec(&self) -> Option<WebSpec> {
        self.web().as_ref().map(Gate::spec)
    }

    pub(crate) fn sets_folder(&self) -> PathBuf {
        self.memory.as_deref().and_then(Path::parent).map(Path::to_path_buf).unwrap_or_default()
    }

    fn picks(&self) -> MutexGuard<'_, Picks> {
        self.picks.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn web(&self) -> MutexGuard<'_, Option<Gate>> {
        self.web.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// 换上新计划。计划里写明选了谁的听计划的；没写的，用以前亲手选过的。
    /// 网页接口地址变了时先开新口子再切计划，开不了就整份失败、旧的原样。
    pub async fn apply(self: &Arc<Self>, draft: Draft) -> Result<(), DeskError> {
        self.put(draft, false).await
    }

    /// 装好，但是关着：不开口子，也不自己联网。
    pub async fn lay(self: &Arc<Self>, draft: Draft) -> Result<(), DeskError> {
        self.put(draft, true).await
    }

    /// 计划不变，只把口子开起来。一个都没有的是关着，也不再自己联网。
    pub async fn open_doors(&self, doors: Option<Doors>) -> Result<(), DeskError> {
        let _turn = self.turn.lock().await;
        let resting = doors.is_none();
        let mut doors = doors.unwrap_or_default();
        doors.check(self.engine.has_names())?;
        Ok(self.engine.open(doors, resting).await?)
    }

    async fn put(self: &Arc<Self>, mut draft: Draft, resting: bool) -> Result<(), DeskError> {
        let _turn = self.turn.lock().await;
        for group in draft.group.iter_mut().filter(|g| g.how.takes_pick() && g.picked.is_none()) {
            group.picked = self.picks().get(&group.name).cloned();
        }
        // 大计划要查很久，放到一边去，不耽误正在传的数据。
        let work = move || {
            let info = PlanInfo::from_draft(&draft);
            // 规则条数还没查之前先不分配：超过上限的草稿后面会被 `check` 拒掉。
            let rules = draft
                .web
                .as_ref()
                .filter(|_| draft.rule.len() <= (1 << 20))
                .map(|_| Arc::new(RuleTable::build(&draft.rule)));
            let plan = draft.check();
            run::tidy();
            (info, rules, plan)
        };
        let done = tokio::task::spawn_blocking(work).await;
        let (info, rules, plan) = done.map_err(|_| DeskError::Broken)?;
        let plan = plan?;
        let next_web = plan.web.clone();

        // 地址没变就不重开；要开新口子必须先于 `engine.apply`，失败时旧计划原样。
        let fresh = next_web.as_ref().and_then(|spec| {
            let now = self.web();
            let same = now.as_ref().is_some_and(|gate| gate.is_at(spec.address));
            (!same).then(|| Gate::prepare(spec.address, now.as_ref()))
        });
        let fresh = fresh.transpose().map_err(DeskError::Web)?;

        match resting {
            true => self.engine.lay(plan).await?,
            false => self.engine.apply(plan).await?,
        }
        // 从这里开始不会再失败。
        if next_web.is_some() {
            self.engine.show_programs();
        }
        *self.rules.write().unwrap_or_else(PoisonError::into_inner) = rules;
        *self.info.write().unwrap_or_else(PoisonError::into_inner) = info;
        self.switch_web(fresh, next_web).await;
        let _ = self.news.send(News::Applied);
        tidy_soon();
        Ok(())
    }

    /// 照 `apply` 的样子全部建一遍，看有没有毛病，不换上。
    pub async fn rehearse(&self, draft: Draft) -> Result<(), DeskError> {
        let plan = tokio::task::spawn_blocking(move || draft.check()).await;
        let plan = plan.map_err(|_| DeskError::Broken)??;
        Ok(self.engine.rehearse(plan).await?)
    }

    async fn switch_web(self: &Arc<Self>, fresh: Option<Swap>, spec: Option<WebSpec>) {
        let closing = {
            let mut slot = self.web();
            if let Some(spec) = spec {
                let socket = fresh.and_then(|swap| swap.done().remove(&spec.address));
                if let Some(socket) = socket {
                    slot.replace(Gate::open(socket, spec, Arc::downgrade(self)))
                } else {
                    slot.iter().for_each(|gate| gate.update(spec.clone()));
                    None
                }
            } else {
                slot.take()
            }
        };
        if let Some(old) = closing {
            old.close().await;
        }
    }

    pub async fn pick(&self, group: &str, member: &Aim) -> Result<(), run::PickError> {
        self.engine.pick(group, member).await?;
        self.remember(group, Some(member.clone()));
        Ok(())
    }

    /// 自动挑的组不固定了。
    pub async fn unpin(&self, group: &str) -> Result<(), run::PickError> {
        self.engine.unpin(group).await?;
        self.remember(group, None);
        Ok(())
    }

    fn remember(&self, group: &str, member: Option<Aim>) {
        let all = {
            let mut picks = self.picks();
            match &member {
                Some(member) => picks.insert(group.into(), member.clone()),
                None => picks.remove(group),
            };
            serde_json::to_vec(&*picks)
        };
        if let (Some(path), Ok(data)) = (&self.memory, all)
            && let Err(e) = run::save(None, path, &data)
        {
            tracing::warn!("选的线路记不下来，下次启动要重新选：{e}");
        }
        let _ = self.news.send(News::Picked { group: group.into(), member });
    }

    pub async fn stop(&self) {
        let gate = self.web().take();
        if let Some(gate) = gate {
            gate.close().await;
        }
        self.engine.stop().await;
    }
}
