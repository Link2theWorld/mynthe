//! 一条大家共用的底层连接有多久没动静了。HY2、Naive 靠它发现断网、换网络和电脑睡醒。

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::sync::Notify;

use crate::traits::Backlog;

/// 时间都是毫秒，看的是钟表：电脑睡着时，程序自己的计时不走，钟表照走。
pub struct Pulse {
    /// 上次收到东西是什么时候。
    heard: AtomicU64,
    /// 从那以后头一次发东西是什么时候。零是还没发过。
    asked: AtomicU64,
    /// 一共收到过几次。看有没有新的动静要用它：两次收到可能在同一毫秒，光看时间分不出来。
    count: AtomicU64,
    /// 交给系统发的一共有多少字节。
    written: AtomicU64,
    /// 连接关了就是空的。
    road: Mutex<Option<Road>>,
    /// 有人在等下一次发东西。
    dozing: AtomicBool,
    news: Notify,
}

/// 发出去的东西，对方的系统确认到哪儿了。程序回不回话是另一回事，网是通的，几十毫秒就有确认。
struct Road {
    backlog: Backlog,
    acked: u64,
    /// 上次有进展，或者全都确认过，是什么时候。
    since: u64,
}

impl Road {
    fn look(&mut self, written: u64) {
        let left = (self.backlog)().map_or(0, |left| left as u64);
        let acked = written.saturating_sub(left);
        if left == 0 || acked > self.acked {
            (self.acked, self.since) = (acked, clock());
        }
    }
}

fn clock() -> u64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    u64::try_from(now.as_millis()).unwrap_or(0)
}

fn since(at: u64) -> Duration {
    Duration::from_millis(clock().saturating_sub(at))
}

impl Pulse {
    pub fn new() -> Self {
        Self {
            heard: clock().into(),
            asked: 0.into(),
            count: 0.into(),
            written: 0.into(),
            road: Mutex::default(),
            dozing: false.into(),
            news: Notify::new(),
        }
    }

    fn road(&self) -> MutexGuard<'_, Option<Road>> {
        self.road.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// 盯着这条连接有没有确认。关连接之前要先换成空的，不然问到的是别人。
    pub fn follow(&self, backlog: Option<Backlog>) {
        *self.road() = backlog.map(|backlog| Road { backlog, acked: 0, since: clock() });
    }

    /// 马上要写了。先看一眼，才知道写之前有没有积压。
    pub fn writing(&self) {
        if let Some(road) = &mut *self.road() {
            road.look(self.written.load(Ordering::Relaxed));
        }
    }

    pub fn wrote(&self, n: usize) {
        self.written.fetch_add(n as u64, Ordering::Relaxed);
        self.sent();
    }

    /// 发出去的东西，对方多久没有确认了。全都确认过，或者系统说不上来，就是零。
    pub fn stuck(&self) -> Duration {
        self.road().as_mut().map_or(Duration::ZERO, |road| {
            road.look(self.written.load(Ordering::Relaxed));
            since(road.since)
        })
    }

    pub fn sent(&self) {
        // 正好同时收到东西时，这一次可能漏记。不要紧，没有回音的话会重发，下次就记上了。
        if self.asked.load(Ordering::Relaxed) == 0 {
            self.asked.store(clock(), Ordering::SeqCst);
        }
        self.wake();
    }

    /// 等到又发了东西，或者有人叫 `wake`。发过的都有了回音，就没有什么要定时来看的，
    /// 一直睡到这里回来就行。
    pub async fn stirred(&self) {
        self.dozing.store(true, Ordering::SeqCst);
        // 刚好这时发了东西的，那边可能没看见我们在等。
        if self.asked.load(Ordering::SeqCst) == 0 {
            self.news.notified().await;
        }
        self.dozing.store(false, Ordering::SeqCst);
    }

    pub fn is_dozing(&self) -> bool {
        self.dozing.load(Ordering::SeqCst)
    }

    pub fn wake(&self) {
        if self.dozing.load(Ordering::SeqCst) && self.dozing.swap(false, Ordering::SeqCst) {
            self.news.notify_one();
        }
    }

    pub fn got(&self) {
        self.heard.store(clock(), Ordering::Relaxed);
        self.asked.store(0, Ordering::Relaxed);
        self.count.fetch_add(1, Ordering::Relaxed);
    }

    pub fn count(&self) -> u64 {
        self.count.load(Ordering::Relaxed)
    }

    /// 多久没收到东西了。
    pub fn silence(&self) -> Duration {
        since(self.heard.load(Ordering::Relaxed))
    }

    /// 发了东西，等回音等了多久。没有在等就是零。
    pub fn waiting(&self) -> Duration {
        match self.asked.load(Ordering::Relaxed) {
            0 => Duration::ZERO,
            at => since(at),
        }
    }

    /// 网络换过了：当作很久没动静，用之前要先问一声。
    pub fn doubt(&self) {
        self.heard.store(0, Ordering::Relaxed);
        self.wake();
    }

    /// 装作已经过了这么久，像电脑睡了一觉。
    #[cfg(test)]
    pub fn rewind(&self, long: Duration) {
        let long = long.as_millis() as u64;
        self.heard.fetch_sub(long, Ordering::Relaxed);
        if self.asked.load(Ordering::Relaxed) != 0 {
            self.asked.fetch_sub(long, Ordering::Relaxed);
        }
        if let Some(road) = &mut *self.road() {
            road.since -= long;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    #[test]
    fn tells_a_broken_road_from_a_quiet_one() {
        let (pulse, hour, minute) =
            (Pulse::new(), Duration::from_secs(3600), Duration::from_secs(60));
        pulse.wrote(100);
        pulse.rewind(hour);
        assert_eq!(pulse.stuck(), Duration::ZERO, "系统说不上来，就当没事");

        let left = Arc::new(AtomicU64::new(0));
        let system = left.clone();
        let backlog = move || Some(system.load(Ordering::Relaxed) as usize);
        pulse.follow(Some(Box::new(backlog)));
        pulse.rewind(hour);
        assert!(pulse.stuck() < minute, "全都确认过，再安静也不算断");

        let write = |n: u64| {
            pulse.writing();
            pulse.wrote(n as usize);
            left.fetch_add(n, Ordering::Relaxed);
        };
        write(50);
        assert!(pulse.stuck() < minute);
        pulse.rewind(hour);
        write(50);
        assert!(pulse.stuck() >= hour, "一直没确认，再写多少也还是断的");
        left.store(60, Ordering::Relaxed);
        assert!(pulse.stuck() < minute, "确认了一部分，就是有进展");
        pulse.rewind(hour);
        assert!(pulse.stuck() >= hour);
        pulse.follow(None);
        assert_eq!(pulse.stuck(), Duration::ZERO, "连接关了");
    }

    #[test]
    fn tells_quiet_from_unanswered() {
        let (pulse, hour, minute) =
            (Pulse::new(), Duration::from_secs(3600), Duration::from_secs(60));
        pulse.rewind(hour);
        assert!(pulse.silence() >= hour);
        assert_eq!(pulse.waiting(), Duration::ZERO, "没发过东西，不算在等");

        pulse.sent();
        pulse.rewind(hour);
        pulse.sent(); // 从头一次没有回音的算起
        assert!(pulse.waiting() >= hour);

        pulse.got();
        assert!(pulse.silence() < minute && pulse.waiting() == Duration::ZERO);
        // 一毫秒里收到好几次，也看得出有新的动静。
        let before = pulse.count();
        pulse.got();
        assert_ne!(pulse.count(), before);
    }
}
