//! 好几条连接同时要新开一条底层连接时，只让一个去开，别的等结果。
//! 一条底层连接大家共用的协议（Naive、HY2）都用它。

use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::sync::Mutex;
use tokio::time::Instant;

use crate::LineError;

/// 开了这么久才来的，不跟着它一起失败：它多半是断网时开的，现在网可能已经回来了。
const LATE: Duration = Duration::from_secs(1);

#[derive(Default)]
pub struct Single {
    /// 拿着锁的那个在开；里面是上一次什么时候开的、失败的原因，成功了就是空的。
    turn: Mutex<Option<(Instant, LineError)>>,
    /// 开完了几次，不论成败。
    rounds: AtomicU64,
}

impl Single {
    /// `ready` 看有没有现成的，没有就轮流执行 `open`。
    /// 等的时候别人开失败了，直接拿同样的原因返回，不再挨个去试。
    pub async fn get<T>(
        &self,
        ready: impl Fn() -> Option<T>,
        open: impl Future<Output = Result<T, LineError>>,
    ) -> Result<T, LineError> {
        if let Some(found) = ready() {
            return Ok(found);
        }
        let (came, round) = (Instant::now(), self.rounds.load(Ordering::Acquire));
        let mut last = self.turn.lock().await;
        if let Some(found) = ready() {
            return Ok(found);
        }
        if self.rounds.load(Ordering::Acquire) != round
            && let Some((begun, e)) = &*last
            && came <= *begun + LATE
        {
            return Err(e.clone());
        }
        let begun = Instant::now();
        let result = open.await;
        *last = result.as_ref().err().map(|e| (begun, e.clone()));
        self.rounds.fetch_add(1, Ordering::Release);
        result
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicBool;
    use std::time::Duration;

    use tokio::time::{sleep, timeout};

    use super::*;

    #[tokio::test(start_paused = true)]
    async fn one_opens_and_everyone_shares() {
        for fail in [false, true] {
            let (single, done, count) =
                (Single::default(), AtomicBool::new(false), AtomicU64::new(0));
            let one = || async {
                let open = async {
                    count.fetch_add(1, Ordering::SeqCst);
                    sleep(Duration::from_secs(1)).await;
                    done.store(!fail, Ordering::SeqCst);
                    if fail { Err(LineError::Auth) } else { Ok(()) }
                };
                single.get(|| done.load(Ordering::SeqCst).then_some(()), open).await
            };
            // 头一个半路放弃，后面的要能接上。
            assert!(timeout(Duration::from_millis(10), one()).await.is_err());
            let (a, b, c) = tokio::join!(one(), one(), one());
            assert_eq!([a, b, c].iter().filter(|r| r.is_err()).count(), if fail { 3 } else { 0 });
            assert_eq!(count.load(Ordering::SeqCst), 2);
            // 失败以后再来的要重新试。
            assert_eq!(one().await.is_err(), fail);
            assert_eq!(count.load(Ordering::SeqCst), if fail { 3 } else { 2 });
        }
    }

    /// 断网时开始连的要等十秒才失败。中途网回来了，后来的不能跟着失败。
    #[tokio::test(start_paused = true)]
    async fn who_comes_late_does_not_share_the_failure() {
        let (single, begun) = (Single::default(), Instant::now());
        let one = |after| {
            let single = &single;
            async move {
                sleep(Duration::from_secs(after)).await;
                let open = async {
                    let good = begun.elapsed() >= Duration::from_secs(5);
                    sleep(Duration::from_secs(if good { 1 } else { 10 })).await;
                    if good { Ok(()) } else { Err(LineError::Timeout) }
                };
                single.get(|| None, open).await.is_ok()
            }
        };
        assert_eq!(tokio::join!(one(0), one(1), one(6), one(7)), (false, false, true, true));
    }
}
