//! 没有流量时，定时要做的事都睡着，有了再醒。只在手机上这样：每醒一次都费电。
//!
//! 别的软件的流量都从虚拟网卡来，所以看网卡有没有来过报文就知道。没交网卡时不睡。

use std::io;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use bytes::BytesMut;
use pool::BoxFuture;
use stack::Packets;
use tokio::sync::Notify;
use tokio::time::{Instant, Interval, MissedTickBehavior, interval_at};

/// 隔多久整理一次 UDP 口子。
const TIDY: Duration = Duration::from_secs(30);

/// 定时整理。所有口子都在同一刻做，一起醒一次就够。
pub(crate) fn tidy_time() -> Interval {
    static START: OnceLock<Instant> = OnceLock::new();
    let now = Instant::now();
    let past = now.saturating_duration_since(*START.get_or_init(|| now)).as_millis();
    let left = TIDY.as_millis() - past % TIDY.as_millis();
    let left = Duration::from_millis(u64::try_from(left).unwrap_or(0));
    let mut tidy = interval_at(now + left, TIDY);
    tidy.set_missed_tick_behavior(MissedTickBehavior::Delay);
    tidy
}

#[derive(Default)]
pub(crate) struct Lull {
    /// 来过几批。
    count: AtomicU64,
    asleep: AtomicUsize,
    bell: Notify,
}

impl Lull {
    fn stir(&self) {
        self.count.fetch_add(1, SeqCst);
        if self.asleep.load(SeqCst) > 0 {
            self.bell.notify_waiters();
        }
    }

    /// 从 `seen` 那时到现在来过流量就马上回来，没有就等到有为止。
    pub async fn over(&self, seen: &mut u64) {
        struct Asleep<'a>(&'a AtomicUsize);
        impl Drop for Asleep<'_> {
            fn drop(&mut self) {
                self.0.fetch_sub(1, SeqCst);
            }
        }
        // 先说自己睡了、挂上号，再看：当中来的也叫得醒。
        self.asleep.fetch_add(1, SeqCst);
        let _asleep = Asleep(&self.asleep);
        loop {
            let bell = self.bell.notified();
            tokio::pin!(bell);
            bell.as_mut().enable();
            let now = self.count.load(SeqCst);
            if now != std::mem::replace(seen, now) {
                return;
            }
            bell.await;
        }
    }
}

/// 套在网卡外面，收到报文就记一笔。
pub(crate) struct Noticed {
    pub card: Arc<dyn Packets>,
    pub lull: Arc<Lull>,
}

impl Packets for Noticed {
    fn recv<'a>(&'a self, into: &'a mut Vec<BytesMut>) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            self.card.recv(into).await?;
            self.lull.stir();
            Ok(())
        })
    }

    fn send<'a>(&'a self, from: &'a mut Vec<BytesMut>) -> BoxFuture<'a, io::Result<()>> {
        self.card.send(from)
    }

    fn close(&self) {
        self.card.close();
    }

    fn check(&self) {
        self.card.check();
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::time::timeout;

    use super::*;

    #[tokio::test(start_paused = true)]
    async fn sleeps_until_something_comes() {
        let (lull, mut seen) = (Arc::new(Lull::default()), 0);
        let hour = Duration::from_secs(3600);
        assert!(timeout(hour, lull.over(&mut seen)).await.is_err());
        lull.stir();
        assert!(timeout(hour, lull.over(&mut seen)).await.is_ok());
        let other = lull.clone();
        let waiting = tokio::spawn(async move { other.over(&mut seen).await });
        tokio::time::sleep(hour).await;
        assert!(!waiting.is_finished());
        lull.stir();
        timeout(hour, waiting).await.unwrap().unwrap();
        assert_eq!(lull.asleep.load(SeqCst), 0);
    }
}
