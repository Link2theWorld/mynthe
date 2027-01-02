//! 每一种订阅：一开始给什么样子，后来怎么说。
//!
//! 来源都有上限。日志、域名查询、事件漏了就说漏了几条；连接和线路漏了会和实际对不上，
//! 所以叫界面重新订阅。

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use futures_util::future::{BoxFuture, FutureExt, ready};
use model::Aim;
use run::{Asked, Change, Moved, Who};
use serde::Deserialize;
use serde_json::value::RawValue;
use serde_json::{Value, json};
use tokio::sync::broadcast::{self, error::RecvError, error::TryRecvError};
use tokio::time::{MissedTickBehavior, interval, sleep};

use crate::calls::lines::{DOWN, delay, groups};
use crate::feed::{Feed, Gone};
use crate::flows::{Changes, millis, sentence, show};
use crate::host::Host;
use crate::rpc::{Bad, read, show as value};

/// 攒多久说一次，免得一条一条地说。
const GATHER: Duration = Duration::from_millis(50);
/// 界面来不及收时最多替它攒几条连接的事。
const MOST_KEPT: usize = 16_384;
/// 一次最多拿几条。
const AT_ONCE: usize = 256;

/// 订阅好了：一开始的样子，和后来一直说话的那件事。
pub struct Watch {
    pub snapshot: Option<Value>,
    pub run: Box<dyn FnOnce(Feed) -> BoxFuture<'static, Result<(), Gone>> + Send>,
}

impl Watch {
    fn new<F>(snapshot: Option<Value>, run: impl FnOnce(Feed) -> F + Send + 'static) -> Self
    where
        F: Future<Output = Result<(), Gone>> + Send + 'static,
    {
        Self { snapshot, run: Box::new(|feed| run(feed).boxed()) }
    }
}

/// 是不是订阅。
pub fn is_watch(method: &str) -> bool {
    method.ends_with(".watch") || method == "engine.state"
}

pub fn open(host: &Arc<Host>, method: &str, params: Option<&RawValue>) -> Result<Watch, Bad> {
    let host = host.clone();
    Ok(match method {
        "engine.state" => state(host)?,
        "traffic.watch" => traffic(host, read(params)?),
        "connection.watch" => connections(host, read(params)?),
        "proxy.watch" => proxies(host),
        "route.watch" => routes(host),
        "events.watch" => events(host, read(params)?),
        "log.watch" => logs(host, read(params)?),
        "dns.watch" => names(host),
        _ => return Err(Bad::Unsupported(method.into())),
    })
}

fn state(host: Arc<Host>) -> Result<Watch, Bad> {
    let mut states = host.watch_state();
    let mut now = value(states.borrow_and_update().clone())?;
    // 现在这份配置的指纹，和交配置时回的一样。界面看一眼就知道用不用再交。
    if let (Some(told), Some(loaded)) = (now.as_object_mut(), host.now()) {
        told.insert("digest".into(), json!(loaded.digest));
    }
    Ok(Watch::new(Some(now), |mut feed| async move {
        loop {
            feed.ready().await?;
            states.changed().await.map_err(|_| Gone)?;
            let now = states.borrow_and_update().clone();
            feed.say(&[now], 0).await?;
        }
    }))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", default)]
#[derive(Default)]
struct Traffic {
    only_proxy: bool,
    interval_ms: u64,
}

fn traffic(host: Arc<Host>, Traffic { only_proxy, interval_ms }: Traffic) -> Watch {
    let show = |fast: Moved, all: Moved| json!({ "up": fast.up, "down": fast.down, "totalUp": all.up, "totalDown": all.down });
    let mut last = host.traffic(only_proxy);
    let now = show(Moved::default(), last);
    Watch::new(Some(now), move |mut feed| async move {
        let every = if interval_ms == 0 { 1000 } else { interval_ms.clamp(100, 60_000) };
        let mut tick = interval(Duration::from_millis(every));
        tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        tick.tick().await;
        loop {
            let began = tick.tick().await;
            feed.ready().await?;
            let now = host.traffic(only_proxy);
            // 等额度等久了，这段时间的流量不止一格，要摊到每一秒。
            let took = (began.elapsed() + Duration::from_millis(every)).as_millis().max(1);
            let took = u64::try_from(took).unwrap_or(u64::MAX);
            let fast = |now: u64, last: u64| now.saturating_sub(last).saturating_mul(1000) / took;
            let moved = Moved { up: fast(now.up, last.up), down: fast(now.down, last.down) };
            last = now;
            feed.say(&[show(moved, now)], 0).await?;
        }
    })
}

/// 一次收下现在有的。回的是漏了几条；来源没了就是出错。
fn gather<T: Clone>(
    from: &mut broadcast::Receiver<T>,
    first: Option<Result<T, RecvError>>,
    mut add: impl FnMut(T),
) -> Result<u64, Gone> {
    let mut lost = 0;
    match first {
        Some(Ok(one)) => add(one),
        Some(Err(RecvError::Lagged(n))) => lost = n,
        Some(Err(RecvError::Closed)) => return Err(Gone),
        None => {}
    }
    for _ in 1..AT_ONCE {
        match from.try_recv() {
            Ok(one) => add(one),
            Err(TryRecvError::Lagged(n)) => lost += n,
            Err(TryRecvError::Empty | TryRecvError::Closed) => break,
        }
    }
    Ok(lost)
}

#[derive(Deserialize)]
#[serde(default)]
#[derive(Default)]
struct Connections {
    counters: bool,
}

fn connections(host: Arc<Host>, Connections { counters }: Connections) -> Watch {
    // 先听再看，中间来的两边都有，`Changes` 会认出来。
    let mut from = host.desk.engine().watch_flows();
    let live = host.desk.engine().flows();
    let now = host.now();
    let list: Vec<_> = live.iter().map(|f| show(&host, now.as_deref(), f)).collect();
    let mut changes = Changes::new(&live);
    Watch::new(Some(json!({ "connections": list })), move |mut feed| async move {
        let mut tick = interval(Duration::from_secs(1));
        tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            let mut lost = 0;
            tokio::select! {
                biased;
                _ = tick.tick(), if counters => {
                    let moved = changes.count();
                    if !moved.is_empty() {
                        lost += hear(&mut from, &mut changes, feed.say(&moved, 0)).await?;
                    }
                }
                // 上一次说话的时候又攒下了，不用等新的来。
                () = ready(()), if changes.len() > 0 => {}
                first = from.recv() => lost += gather(&mut from, Some(first), |c| changes.add(c))?,
            }
            if changes.len() > 0 {
                lost += hear(&mut from, &mut changes, feed.ready()).await?;
                let told = changes.take(&host);
                lost += hear(&mut from, &mut changes, feed.say(&told, 0)).await?;
                let rest = async {
                    sleep(GATHER).await;
                    Ok(())
                };
                lost += hear(&mut from, &mut changes, rest).await?;
            }
            if lost > 0 {
                return feed.resync().await;
            }
        }
    })
}

/// 做一件要等的事，等的时候照样听着，来的先攒在 `changes` 里。回漏了几条。
async fn hear(
    from: &mut broadcast::Receiver<Change>,
    changes: &mut Changes,
    until: impl Future<Output = Result<(), Gone>>,
) -> Result<u64, Gone> {
    tokio::pin!(until);
    let mut lost = 0;
    loop {
        tokio::select! {
            biased;
            done = &mut until => {
                let done: Result<(), Gone> = done;
                done?;
                return Ok(lost);
            }
            first = from.recv(), if lost == 0 => {
                lost += gather(from, Some(first), |c| changes.add(c))?;
                // 界面一直不收，不能没完没了地攒。
                lost += u64::from(changes.len() > MOST_KEPT);
            }
        }
    }
}

fn proxies(host: Arc<Host>) -> Watch {
    let mut ways = host.desk.engine().ways();
    let mut last = groups(&host);
    Watch::new(Some(last.clone()), move |mut feed| async move {
        loop {
            feed.ready().await?;
            ways.changed().await.map_err(|_| Gone)?;
            sleep(GATHER).await;
            ways.borrow_and_update();
            let now = groups(&host);
            if let Some(told) = differ(&last, &now) {
                feed.say(&[told], 0).await?;
            }
            last = now;
        }
    })
}

/// 只说变了的。次序和线路变了整份说，组变了说变了的那几个。
fn differ(last: &Value, now: &Value) -> Option<Value> {
    let mut told = serde_json::Map::new();
    for part in ["order", "nodes"] {
        if last.get(part) != now.get(part) {
            told.insert(part.into(), now.get(part)?.clone());
        }
    }
    let old = last.get("groups").and_then(Value::as_array)?;
    let new = now.get("groups").and_then(Value::as_array)?;
    let old: HashMap<_, _> =
        old.iter().filter_map(|g| Some((g.get("name")?.as_str()?, g))).collect();
    let changed = new.iter().filter(|g| {
        let name = g.get("name").and_then(Value::as_str).unwrap_or_default();
        old.get(name) != Some(g)
    });
    let changed: Vec<_> = changed.cloned().collect();
    if !changed.is_empty() {
        told.insert("groups".into(), changed.into());
    }
    (!told.is_empty()).then(|| told.into())
}

fn routes(host: Arc<Host>) -> Watch {
    let mut ways = host.desk.engine().ways();
    let mut state = host.watch_state();
    let now = move |host: &Host, ways: run::Ways| json!({ "epoch": ways.epoch, "version": ways.version, "running": host.running() });
    let first = now(&host, *ways.borrow_and_update());
    Watch::new(Some(first.clone()), move |mut feed| async move {
        let mut last = first;
        loop {
            feed.ready().await?;
            tokio::select! {
                changed = ways.changed() => changed.map_err(|_| Gone)?,
                changed = state.changed() => changed.map_err(|_| Gone)?,
            }
            let told = now(&host, *ways.borrow_and_update());
            state.borrow_and_update();
            if told != last {
                feed.say(&[&told], 0).await?;
                last = told;
            }
        }
    })
}

#[derive(Deserialize)]
#[serde(default)]
#[derive(Default)]
struct Events {
    delays: bool,
    state: bool,
}

fn events(host: Arc<Host>, Events { delays, state }: Events) -> Watch {
    let mut news = host.watch_news();
    Watch::new(None, move |mut feed| async move {
        let mut tests = Tests::new(&host);
        let mut tick = interval(Duration::from_secs(1));
        tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            feed.ready().await?;
            let first = tokio::select! {
                first = news.recv() => Some(first),
                _ = tick.tick(), if delays => None,
            };
            let mut told = Vec::new();
            let mut lost = 0;
            match first {
                Some(first) => lost = gather(&mut news, Some(first), |one| told.push(one))?,
                // 核心自己定时测的。
                None => told = tests.fresh(&host),
            }
            told.retain(|one| match one.get("type").and_then(Value::as_str) {
                Some("delay") => delays,
                Some("stateChanged") => state,
                _ => true,
            });
            feed.say(&told, lost).await?;
        }
    })
}

/// 每条线路最后一次测速是什么时候，靠它认出新测的。
struct Tests(HashMap<(Box<str>, Box<str>), std::time::SystemTime>);

impl Tests {
    fn new(host: &Host) -> Self {
        let mut tests = Self(HashMap::new());
        tests.fresh(host);
        tests
    }

    fn fresh(&mut self, host: &Host) -> Vec<Value> {
        let Some(now) = host.now() else { return Vec::new() };
        let mut told = Vec::new();
        for view in host.desk.engine().groups() {
            let Some(face) = now.faces.group(&view.name) else { continue };
            for member in &view.members {
                let (Aim::Line(_), Some(last)) = (&member.name, member.history.last()) else {
                    continue;
                };
                let name = now.faces.name(&member.name);
                let key = (name.into(), face.test_url.clone());
                if self.0.insert(key, last.when) != Some(last.when) {
                    told.push(json!({ "type": "delay", "name": name, "url": face.test_url,
                        "value": last.delay.map_or(DOWN, delay) }));
                }
            }
        }
        told
    }
}

#[derive(Deserialize)]
#[serde(default)]
#[derive(Default)]
struct Logs {
    level: Box<str>,
}

fn logs(host: Arc<Host>, Logs { level }: Logs) -> Watch {
    if !level.is_empty() {
        host.set_level(&level);
    }
    let mut lines = host.desk.logs.watch();
    let mut level = host.desk.logs.watch_level();
    Watch::new(None, move |mut feed| async move {
        // 每条新连接说一句，写着去了哪里。只在用户开到“信息”这一档时才有，
        // 而且直接交给界面，不经过日志，别处（文件、命令行）都看不到。
        let mut flows = None;
        loop {
            feed.ready().await?;
            let wanted = level.borrow_and_update().is_some_and(|l| l >= tracing::Level::INFO);
            if wanted != flows.is_some() {
                flows = wanted.then(|| host.desk.engine().hear_flows());
            }
            let (mut line, mut flow) = (None, None);
            tokio::select! {
                one = lines.recv() => line = Some(one),
                one = next(&mut flows) => flow = Some(one),
                changed = level.changed() => {
                    changed.map_err(|_| Gone)?;
                    continue;
                }
            }
            sleep(GATHER).await;
            let mut told = Vec::new();
            let mut say = |level: &str, when, text: &str| {
                told.push((when, json!({ "level": level, "time": when, "text": text })));
            };
            let mut lost = gather(&mut lines, line, |line: control::Line| {
                let level = match line.level {
                    tracing::Level::WARN => "warning".into(),
                    level => level.as_str().to_ascii_lowercase(),
                };
                say(&level, millis(line.when), &line.text);
            })?;
            if let Some(flows) = &mut flows {
                let now = host.now();
                lost += gather(flows, flow, |change| {
                    if let Change::Opened(flow) | Change::Failed(flow) = change {
                        say("info", millis(flow.started), &sentence(&host, now.as_deref(), &flow));
                    }
                })?;
            }
            if told.is_empty() && lost == 0 {
                continue;
            }
            told.sort_by_key(|(when, _)| *when);
            let told: Vec<_> = told.into_iter().map(|(_, one)| one).collect();
            feed.say(&told, lost).await?;
        }
    })
}

/// 没开着就一直等。
async fn next<T: Clone>(from: &mut Option<broadcast::Receiver<T>>) -> Result<T, RecvError> {
    match from {
        Some(from) => from.recv().await,
        None => std::future::pending().await,
    }
}

/// 查询类型的名字。
fn kind(number: u16) -> String {
    let name = match number {
        1 => "A",
        2 => "NS",
        5 => "CNAME",
        12 => "PTR",
        15 => "MX",
        16 => "TXT",
        28 => "AAAA",
        33 => "SRV",
        65 => "HTTPS",
        other => return format!("TYPE{other}"),
    };
    name.into()
}

fn code(rcode: u8) -> String {
    let name = match rcode {
        0 => "NOERROR",
        1 => "FORMERR",
        2 => "SERVFAIL",
        3 => "NXDOMAIN",
        4 => "NOTIMP",
        5 => "REFUSED",
        other => return format!("RCODE{other}"),
    };
    name.into()
}

fn names(host: Arc<Host>) -> Watch {
    let mut asked = host.desk.engine().watch_names();
    Watch::new(None, move |mut feed| async move {
        loop {
            feed.ready().await?;
            let first = asked.recv().await;
            sleep(GATHER).await;
            let mut told = Vec::new();
            let lost = gather(&mut asked, Some(first), |one: Arc<Asked>| {
                told.push(name(&one));
            })?;
            feed.say(&told, lost).await?;
        }
    })
}

fn name(one: &Asked) -> Value {
    let by = match one.by {
        Who::Program => "client",
        Who::Target => "rule",
        Who::Line => "proxy",
        Who::Direct => "direct",
    };
    let mut told = json!({
        "id": one.id, "domain": one.name, "type": kind(one.kind), "initiator": by,
        "cached": one.cached, "answers": one.answers, "upstream": one.server,
        "rcode": one.code.map(code).unwrap_or_default(),
        "delay": u64::try_from(one.took.as_millis()).unwrap_or(u64::MAX), "time": millis(one.at),
    });
    if let (Some(error), Some(told)) = (one.error, told.as_object_mut()) {
        told.insert("error".into(), error.to_string().into());
        told.insert("code".into(), run::codes::name(error).into());
    }
    told
}
