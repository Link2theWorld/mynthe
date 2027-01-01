//! 日志：平时只记出错和提醒，界面要看时才把别的也送过去。
//!
//! 日志里从来不写目标域名、服务器地址和密码，所以这里不用再挑。

use std::fmt::Write;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering::Relaxed};
use std::time::SystemTime;

use tokio::sync::broadcast;
use tracing::field::{Field, Visit};
use tracing::{Event, Level, Metadata, Subscriber};
use tracing_subscriber::Layer;
use tracing_subscriber::filter::FilterFn;
use tracing_subscriber::layer::Context;

/// 界面来不及收时最多攒几条，再多丢掉旧的。
const WAITING: usize = 512;

#[derive(Debug, Clone)]
pub struct Line {
    pub when: SystemTime,
    pub level: Level,
    pub text: Arc<str>,
}

/// 接在日志上的分流口。复制几份都是同一个。
#[derive(Clone)]
pub struct Tap {
    lines: broadcast::Sender<Line>,
    level: Arc<AtomicU8>,
}

/// 从轻到重编号，0 是全关。
fn rank(level: Level) -> u8 {
    match level {
        Level::ERROR => 1,
        Level::WARN => 2,
        Level::INFO => 3,
        Level::DEBUG => 4,
        Level::TRACE => 5,
    }
}

impl Default for Tap {
    fn default() -> Self {
        Self {
            lines: broadcast::channel(WAITING).0,
            level: Arc::new(AtomicU8::new(rank(Level::INFO))),
        }
    }
}

impl Tap {
    /// 空的就是全关。
    pub fn set_level(&self, level: Option<Level>) {
        self.level.store(level.map_or(0, rank), Relaxed);
    }

    /// 现在开着哪一档日志。
    pub fn level(&self) -> Option<Level> {
        match self.level.load(Relaxed) {
            1 => Some(Level::ERROR),
            2 => Some(Level::WARN),
            3 => Some(Level::INFO),
            4 => Some(Level::DEBUG),
            5 => Some(Level::TRACE),
            _ => None,
        }
    }

    pub fn watch(&self) -> broadcast::Receiver<Line> {
        self.lines.subscribe()
    }
}

impl<S: Subscriber> Layer<S> for Tap {
    fn on_event(&self, event: &Event<'_>, _: Context<'_, S>) {
        let level = *event.metadata().level();
        if rank(level) > self.level.load(Relaxed) || self.lines.receiver_count() == 0 {
            return;
        }
        let mut text = Message(String::new());
        event.record(&mut text);
        let _ = self.lines.send(Line { when: SystemTime::now(), level, text: text.0.into() });
    }
}

/// 只收自己的日志，最细到 `most`：零件的日志里可能有域名和地址。
pub fn ours(most: Level) -> FilterFn<impl Fn(&Metadata<'_>) -> bool + Clone> {
    FilterFn::new(move |m: &Metadata<'_>| {
        let ours = ["run", "control", "myntra", "mynthe", "mesh"];
        ours.iter().any(|t| m.target().starts_with(t)) && *m.level() <= most
    })
}

struct Message(String);

impl Visit for Message {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            let _ = write!(self.0, "{value:?}");
        }
    }
}
