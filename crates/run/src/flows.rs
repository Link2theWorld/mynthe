//! 正在用的连接，和流量的账。
//!
//! 一条连接从定下去向起就登记在这里，丢掉 `Seat` 就销账。总数只在有人问时才加，
//! 平时搬数据只动这条连接自己的两个数。没连上的连接不进表、不占位子，只在有人订阅时发一次失败事件。

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{
    AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering, Ordering::Relaxed,
};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, RwLock};
use std::time::{Duration, SystemTime};

use model::{Program, To, Way};
use pool::steps::{Span, Steps};
use tokio::sync::{Notify, broadcast};
use tokio::time::Instant;

use crate::decide::Seen;

/// `end_how` 的写入中哨兵：防并发写入结束时间时出现撕裂。
const END_WRITING: u8 = 255;

/// 搬了多少字节：往外、往里。
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Moved {
    pub up: u64,
    pub down: u64,
}

impl std::ops::AddAssign for Moved {
    fn add_assign(&mut self, more: Self) {
        self.up += more.up;
        self.down += more.down;
    }
}

/// 一边搬一边记。
#[derive(Debug, Default)]
pub struct Meter {
    up: AtomicU64,
    down: AtomicU64,
}

impl Meter {
    pub fn up(&self, n: usize) {
        self.up.fetch_add(n as u64, Relaxed);
    }

    pub fn down(&self, n: usize) {
        self.down.fetch_add(n as u64, Relaxed);
    }

    pub fn read(&self) -> Moved {
        Moved { up: self.up.load(Relaxed), down: self.down.load(Relaxed) }
    }
}

/// 一条连接从接入到通畅各阶段的时间。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timing {
    /// 程序连到我们的那一刻。
    pub accepted: SystemTime,
    /// 从那时起过了多久定下去向。
    pub routed: Option<Duration>,
    /// 开始开线路。
    pub dial_start: Option<Duration>,
    /// 线路通了，可以传数据。
    pub dial_end: Option<Duration>,
    /// 查域名、连上、加密握手各从什么时候到什么时候。没做这一步的是空的：
    /// 去处本来就是地址，或者用的是早就开着的连接。
    pub names: Option<Took>,
    pub connect: Option<Took>,
    pub secure: Option<Took>,
    /// 对应第几次域名查询。
    pub asked: Option<u64>,
}

/// 一步的开头和结尾，都从程序连到我们的那一刻算起。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Took {
    pub from: Duration,
    pub to: Duration,
}

/// 没连上的原因。`text` 不带域名和地址。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    pub kind: &'static str,
    /// 知道具体是什么事时，给程序认的代码。
    pub code: Option<&'static str>,
    pub text: String,
}

/// 连接是怎么结束的。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum How {
    /// 本机程序先关。
    Local,
    /// 对方先关。
    Remote,
    /// 两边都好好说完。
    Finished,
    /// 界面叫断、换线路断、换网络断。
    Closed,
    /// 出错。
    Broken,
}

impl How {
    fn code(self) -> u8 {
        match self {
            Self::Local => 1,
            Self::Remote => 2,
            Self::Finished => 3,
            Self::Closed => 4,
            Self::Broken => 5,
        }
    }

    fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::Local),
            2 => Some(Self::Remote),
            3 => Some(Self::Finished),
            4 => Some(Self::Closed),
            5 => Some(Self::Broken),
            _ => None,
        }
    }
}

/// 连接结束的时刻和方式。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct End {
    pub at: SystemTime,
    pub how: How,
}

/// 在接入、分流、拨号阶段按 `tokio::time::Instant` 计时的秒表，用完再压进 `Flow`。
pub(crate) struct Stopwatch {
    accepted: SystemTime,
    start: Instant,
    routed: Option<Duration>,
    dial_start: Option<Duration>,
    dial_end: Option<Duration>,
    steps: Arc<Steps>,
}

impl Stopwatch {
    pub fn new() -> Self {
        Self {
            accepted: SystemTime::now(),
            start: Instant::now(),
            routed: None,
            dial_start: None,
            dial_end: None,
            steps: Arc::default(),
        }
    }

    /// 查域名、连上、握手时把时间记在这里。
    pub fn steps(&self) -> Arc<Steps> {
        self.steps.clone()
    }

    pub fn mark_routed(&mut self) {
        self.routed.get_or_insert_with(|| self.start.elapsed());
    }

    pub fn mark_dial_start(&mut self) {
        self.dial_start.get_or_insert_with(|| self.start.elapsed());
    }

    pub fn mark_dial_end(&mut self) {
        self.dial_end.get_or_insert_with(|| self.start.elapsed());
    }

    pub fn finish(&self) -> Timing {
        let marks = self.steps.read();
        let took = |span: Option<Span>| {
            let since = |at: Instant| at.saturating_duration_since(self.start);
            span.map(|s| Took { from: since(s.from), to: since(s.to) })
        };
        Timing {
            accepted: self.accepted,
            routed: self.routed,
            dial_start: self.dial_start,
            dial_end: self.dial_end,
            names: took(marks.names),
            connect: took(marks.connect),
            secure: took(marks.secure),
            asked: marks.asked,
        }
    }
}

fn encode_time(t: SystemTime) -> u64 {
    let d = t.duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default();
    u64::try_from(d.as_nanos()).unwrap_or(u64::MAX)
}

fn decode_time(ns: u64) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_nanos(ns)
}

/// 一条正在用、已结束或未连上的连接。
pub struct Flow {
    pub id: u64,
    pub started: SystemTime,
    pub(crate) seen: Seen,
    /// 哪条规则（从 0 数）说了算，不看规则时是空的。
    pub rule: Option<u32>,
    /// 规则写的去处，和最后真正走的路。
    pub to: To,
    pub way: Way,
    pub meter: Meter,
    /// 已经记到账上的有多少。
    billed: Meter,
    /// 分流用不着、后来才查到的程序。
    program: OnceLock<Option<Program>>,
    /// 来了和走了，各告诉过界面没有。
    told: [AtomicBool; 2],
    stop: Notify,
    timing: Timing,
    /// 没连上的原因；正常连接为 `None`，不分配堆内存。
    failure: Option<Box<Failure>>,
    /// 结束时刻与方式：正常连接运行中无锁、零堆分配。
    end_at_ns: AtomicU64,
    end_how: AtomicU8,
    /// 真正连上的地址：直连的目标，或者线路的服务器。
    remote: Option<IpAddr>,
}

impl Flow {
    pub fn close(&self) {
        self.stop.notify_one();
    }

    /// 等别人叫停。
    pub(crate) async fn closed(&self) {
        self.stop.notified().await;
    }

    pub fn seen(&self) -> &Seen {
        &self.seen
    }

    /// 是哪个程序的连接。还没查到、查不到都是空的。
    pub fn program(&self) -> Option<&Program> {
        self.seen.program.as_ref().or(self.program.get())?.as_ref()
    }

    /// 上次记账以后又走了多少，记下来。几处同时来记，合起来也不多不少。
    pub fn bill(&self) -> Moved {
        let now = self.meter.read();
        let up = self.billed.up.fetch_max(now.up, Relaxed);
        let down = self.billed.down.fetch_max(now.down, Relaxed);
        Moved { up: now.up.saturating_sub(up), down: now.down.saturating_sub(down) }
    }

    /// 是哪个程序的，已经有了结论（也可能是查不到）。
    pub fn settled(&self) -> bool {
        self.seen.program.is_some() || self.program.get().is_some()
    }

    pub fn timing(&self) -> Timing {
        self.timing
    }

    pub fn failure(&self) -> Option<&Failure> {
        self.failure.as_deref()
    }

    pub fn end(&self) -> Option<End> {
        let how = How::from_code(self.end_how.load(Ordering::Acquire))?;
        Some(End { at: decode_time(self.end_at_ns.load(Relaxed)), how })
    }

    /// 真正连上的地址：直连的目标，或者线路的服务器。没连上、不知道时是空的。
    pub fn remote(&self) -> Option<IpAddr> {
        self.remote
    }

    /// 只允许第一次写入结束信息，先写时刻再发布方式，保证读者看到完整的一对值。
    pub(crate) fn set_end(&self, how: How) {
        if self
            .end_how
            .compare_exchange(0, END_WRITING, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            self.end_at_ns.store(encode_time(SystemTime::now()), Relaxed);
            self.end_how.store(how.code(), Ordering::Release);
        }
    }
}

/// 连接来了、走了、没连上，给界面看。
#[derive(Clone)]
pub enum Change {
    Opened(Arc<Flow>),
    Closed(Arc<Flow>),
    Failed(Arc<Flow>),
}

/// 界面来不及收时最多攒这么多，再多就丢掉旧的，界面会知道自己漏了，重新要一遍整张表。
const WAITING: usize = 1024;

pub type EndHook = Arc<dyn Fn(&Flow) + Send + Sync>;

/// 报失败连接时的一组归属信息，避免参数过长。
pub(crate) struct FailedNote {
    pub seen: Seen,
    pub rule: Option<u32>,
    pub to: To,
    pub way: Way,
    pub timing: Timing,
    pub failure: Failure,
    pub program: Option<Program>,
}

pub(crate) struct Flows {
    pub changes: broadcast::Sender<Change>,
    table: Mutex<Table>,
    next: AtomicU64,
    /// 占了几个位子，包括还没定下去向的。
    busy: AtomicUsize,
    /// 没设 `on_end` 时只做一次原子读，不拿锁。
    has_on_end: AtomicBool,
    on_end: RwLock<Option<EndHook>>,
}

#[derive(Default)]
struct Table {
    live: HashMap<u64, Arc<Flow>>,
    /// 已经结束的连接，按走的路合计。
    done: HashMap<Way, Moved>,
}

impl Default for Flows {
    fn default() -> Self {
        Self {
            changes: broadcast::channel(WAITING).0,
            table: Mutex::default(),
            next: AtomicU64::new(1),
            busy: AtomicUsize::new(0),
            has_on_end: AtomicBool::new(false),
            on_end: RwLock::default(),
        }
    }
}

impl Flows {
    fn lock(&self) -> MutexGuard<'_, Table> {
        // 持锁的几行不会崩溃；万一别处崩溃过，里面的数据也仍然完整。
        self.table.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn has_watchers(&self) -> bool {
        self.changes.receiver_count() > 0
    }

    pub fn set_on_end(&self, hook: Option<EndHook>) {
        let active = hook.is_some();
        *self.on_end.write().unwrap_or_else(PoisonError::into_inner) = hook;
        self.has_on_end.store(active, Ordering::Release);
    }

    /// 占一个位子。满了就没有。
    pub fn enter(self: &Arc<Self>, most: usize) -> Option<Guest> {
        let guest = Guest(self.clone());
        (self.busy.fetch_add(1, Relaxed) < most).then_some(guest)
    }

    /// 登记一条定下了去向且已经通了的连接。
    pub fn add(
        self: &Arc<Self>,
        seen: Seen,
        rule: Option<u32>,
        to: To,
        way: Way,
        timing: Timing,
        remote: Option<IpAddr>,
    ) -> Seat {
        let flow = Arc::new(Flow {
            id: self.next.fetch_add(1, Relaxed),
            started: SystemTime::now(),
            seen,
            rule,
            to,
            way,
            meter: Meter::default(),
            program: OnceLock::new(),
            told: Default::default(),
            stop: Notify::new(),
            timing,
            billed: Meter::default(),
            failure: None,
            end_at_ns: AtomicU64::new(0),
            end_how: AtomicU8::new(0),
            remote,
        });
        self.lock().live.insert(flow.id, flow.clone());
        Seat { flow, home: self.clone() }
    }

    /// 报一次没连上的连接：不进 `live` 表、不拿表锁；没人看时不分配内存。
    pub fn fail(&self, note: FailedNote) {
        if !self.has_watchers() {
            return;
        }
        let cell = OnceLock::new();
        if note.program.is_some() {
            let _ = cell.set(note.program);
        }
        let flow = Arc::new(Flow {
            id: self.next.fetch_add(1, Relaxed),
            started: SystemTime::now(),
            seen: note.seen,
            rule: note.rule,
            to: note.to,
            way: note.way,
            meter: Meter::default(),
            program: cell,
            told: Default::default(),
            stop: Notify::new(),
            timing: note.timing,
            billed: Meter::default(),
            failure: Some(Box::new(note.failure)),
            end_at_ns: AtomicU64::new(0),
            end_how: AtomicU8::new(0),
            remote: None,
        });
        let _ = self.changes.send(Change::Failed(flow));
    }

    /// 告诉界面来了一条。先查出是哪个程序再说，所以可能说的时候它已经走了，那就两句一起说。
    pub fn announce(&self, flow: &Arc<Flow>, program: Option<Program>) {
        let _ = flow.program.set(program);
        // 拿着锁说，和走的那句才不会颠倒。
        let table = self.lock();
        flow.told[0].store(true, Relaxed);
        self.tell(|| Change::Opened(flow.clone()));
        if flow.told[1].load(Relaxed) {
            self.tell(|| Change::Closed(flow.clone()));
        }
        drop(table);
    }

    /// 没人看的时候什么都不做。
    fn tell(&self, what: impl FnOnce() -> Change) {
        if self.changes.receiver_count() > 0 {
            let _ = self.changes.send(what());
        }
    }

    pub fn live(&self) -> Vec<Arc<Flow>> {
        self.lock().live.values().cloned().collect()
    }

    pub fn close(&self, id: u64) -> bool {
        self.lock().live.get(&id).map(|f| f.close()).is_some()
    }

    /// 从启动到现在，每条路各走了多少。
    pub fn totals(&self) -> HashMap<Way, Moved> {
        let table = self.lock();
        let mut sum = table.done.clone();
        for flow in table.live.values() {
            *sum.entry(flow.way).or_default() += flow.meter.read();
        }
        sum
    }
}

/// 占着一个位子，丢掉就让出来。
pub(crate) struct Guest(Arc<Flows>);

impl Drop for Guest {
    fn drop(&mut self) {
        self.0.busy.fetch_sub(1, Relaxed);
    }
}

/// 登记了的连接，丢掉就销账。
pub(crate) struct Seat {
    flow: Arc<Flow>,
    home: Arc<Flows>,
}

impl Seat {
    pub fn flow(&self) -> &Arc<Flow> {
        &self.flow
    }

    pub fn finish(&self, how: How) {
        self.flow.set_end(how);
    }
}

impl std::ops::Deref for Seat {
    type Target = Flow;
    fn deref(&self) -> &Flow {
        &self.flow
    }
}

impl Drop for Seat {
    fn drop(&mut self) {
        self.flow.set_end(How::Closed);
        {
            let mut table = self.home.lock();
            table.live.remove(&self.flow.id);
            *table.done.entry(self.flow.way).or_default() += self.flow.meter.read();
            self.flow.told[1].store(true, Relaxed);
            if self.flow.told[0].load(Relaxed) {
                self.home.tell(|| Change::Closed(self.flow.clone()));
            }
        }
        // 不拿着表锁和钩子锁叫回调，避免回调里再问引擎时死锁。
        if self.home.has_on_end.load(Ordering::Acquire) {
            let hook = self.home.on_end.read().unwrap_or_else(PoisonError::into_inner).clone();
            if let Some(f) = hook {
                f(&self.flow);
            }
        }
    }
}
