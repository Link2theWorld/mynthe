//! 每条线路最近通不通、多快。换计划时不清，线路没变结果就还能用。

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime};

use model::Way;
use tokio::sync::watch;
use tokio::time::Instant;

/// 每条线路留最近几次的结果，给界面看。
const HISTORY: usize = 10;

/// 一次测速的结果。`None` 是不通。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sample {
    pub when: SystemTime,
    pub delay: Option<Duration>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum State {
    Up(Duration),
    Down,
    Unknown,
}

/// 测的是哪条路、用哪个网址测的。网址不同，结果不能混着比。
type Key = (Way, Arc<str>);

#[derive(Default)]
struct Record {
    history: VecDeque<Sample>,
    at: Option<Instant>,
}

pub(crate) struct Health {
    table: Mutex<HashMap<Key, Record>>,
    /// 正在测的，免得同一条同时测好几遍。
    testing: Mutex<HashSet<Key>>,
    /// 每来一个新结果就加一，等结果的人看它。
    changed: watch::Sender<u64>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Health {
    pub fn new() -> Self {
        let changed = watch::channel(0).0;
        Self { table: Mutex::default(), testing: Mutex::default(), changed }
    }

    pub fn state(&self, way: Way, url: &Arc<str>) -> State {
        let table = lock(&self.table);
        let last = table.get(&(way, url.clone())).and_then(|r| r.history.back());
        last.map_or(State::Unknown, |s| s.delay.map_or(State::Down, State::Up))
    }

    /// 上次测完到现在多久了，没测过就没有。
    pub fn age(&self, way: Way, url: &Arc<str>) -> Option<Duration> {
        lock(&self.table).get(&(way, url.clone()))?.at.map(|at| at.elapsed())
    }

    /// 这条路最近一次的结果，不管用哪个网址测的。太久以前的、没通的都不算。
    pub fn recent(&self, way: Way, within: Duration) -> Option<Duration> {
        let table = lock(&self.table);
        let records = table.iter().filter(|((w, _), _)| *w == way).map(|(_, r)| r);
        let newest = records.max_by_key(|r| r.at)?;
        newest.at.filter(|at| at.elapsed() < within)?;
        newest.history.back()?.delay
    }

    pub fn history(&self, way: Way, url: &Arc<str>) -> Vec<Sample> {
        let table = lock(&self.table);
        table
            .get(&(way, url.clone()))
            .map(|r| r.history.iter().copied().collect())
            .unwrap_or_default()
    }

    /// 这条路最近测过那组网址的历史，给没有固定测速网址的场景用。
    pub fn latest(&self, way: Way) -> Vec<Sample> {
        let table = lock(&self.table);
        table
            .iter()
            .filter(|((w, _), _)| *w == way)
            .max_by_key(|(_, r)| r.at)
            .map(|(_, r)| r.history.iter().copied().collect())
            .unwrap_or_default()
    }

    pub fn version(&self) -> u64 {
        *self.changed.borrow()
    }

    /// 有新结果时会变的数。先订上再看状态，就不会漏掉。
    pub fn watch(&self) -> watch::Receiver<u64> {
        self.changed.subscribe()
    }

    pub fn note(&self, way: Way, url: &Arc<str>, delay: Option<Duration>) {
        let mut table = lock(&self.table);
        let record = table.entry((way, url.clone())).or_default();
        if record.history.len() == HISTORY {
            record.history.pop_front();
        }
        record.history.push_back(Sample { when: SystemTime::now(), delay });
        record.at = Some(Instant::now());
        drop(table);
        self.changed.send_modify(|n| *n += 1);
    }

    /// 开始测。已经有人在测就返回 `None`。
    pub fn begin(self: &Arc<Self>, way: Way, url: &Arc<str>) -> Option<Testing> {
        let key = (way, url.clone());
        lock(&self.testing).insert(key.clone()).then(|| Testing { key, home: self.clone() })
    }

    pub fn testing(&self, way: Way, url: &Arc<str>) -> bool {
        lock(&self.testing).contains(&(way, url.clone()))
    }

    /// 只留还用得着的。
    pub fn keep(&self, wanted: impl Fn(Way) -> bool) {
        lock(&self.table).retain(|(way, _), _| wanted(*way));
        self.changed.send_modify(|n| *n += 1);
    }
}

/// 正在测的记号。没测完就丢掉的，记号也要去掉，并叫醒等结果的人。
pub(crate) struct Testing {
    key: Key,
    home: Arc<Health>,
}

impl Testing {
    pub fn done(self, delay: Option<Duration>) {
        self.home.note(self.key.0, &self.key.1, delay);
    }
}

impl Drop for Testing {
    fn drop(&mut self) {
        lock(&self.home.testing).remove(&self.key);
        self.home.changed.send_modify(|n| *n += 1);
    }
}
