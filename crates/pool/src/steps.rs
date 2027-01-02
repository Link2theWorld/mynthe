//! 一条连接开起来时，每一步各用了多久。
//!
//! 管：在开连接的那件事外面套一层，里面的查域名、连上、加密握手各自来报时。
//! 不管：谁来看、怎么显示。
//!
//! 几条连接共用一条底层连接时，只有真去开它的那一条有这些时间，别的就是没有。

use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tokio::time::Instant;

tokio::task_local! {
    static HERE: Option<Arc<Steps>>;
}

/// 一步的开头和结尾。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Span {
    pub from: Instant,
    pub to: Instant,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Marks {
    /// 查域名。查了几次的，留最久的一次。
    pub names: Option<Span>,
    /// 那一次查询的编号。交给系统查的没有编号。
    pub asked: Option<u64>,
    /// 连到服务器，或者直连的目标。换过几次的，留最后一次，下面一样。
    pub connect: Option<Span>,
    /// 加密握手。QUIC 的连上和握手是一回事，记在这里。
    pub secure: Option<Span>,
    /// 真正去连的地址。
    pub at: Option<IpAddr>,
}

#[derive(Debug, Default)]
pub struct Steps(Mutex<Marks>);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    Connect,
    Secure,
}

impl Steps {
    fn lock(&self) -> MutexGuard<'_, Marks> {
        // 持锁的几行不会崩溃；万一别处崩溃过，里面的数据也仍然完整。
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn read(&self) -> Marks {
        *self.lock()
    }
}

/// 做 `work` 的时候，每一步记到 `steps` 里。
pub async fn watch<F: Future>(steps: Arc<Steps>, work: F) -> F::Output {
    HERE.scope(Some(steps), work).await
}

/// 做 `work` 的时候什么都不记：测速、查域名自己用的连接不是这条连接的事。
pub async fn quiet<F: Future>(work: F) -> F::Output {
    HERE.scope(None, work).await
}

fn here() -> Option<Arc<Steps>> {
    HERE.try_with(Clone::clone).ok().flatten()
}

/// 做成了才记。
pub async fn time<T, E>(step: Step, work: impl Future<Output = Result<T, E>>) -> Result<T, E> {
    let Some(steps) = here() else { return work.await };
    let from = Instant::now();
    let done = work.await;
    if done.is_ok() {
        let span = Some(Span { from, to: Instant::now() });
        let mut marks = steps.lock();
        match step {
            Step::Connect => marks.connect = span,
            Step::Secure => marks.secure = span,
        }
    }
    done
}

/// 查完了一次域名。
pub fn named(from: Instant, id: Option<u64>) {
    let Some(steps) = here() else { return };
    let span = Span { from, to: Instant::now() };
    let mut marks = steps.lock();
    if marks.names.is_none_or(|n| span.to - span.from > n.to - n.from) {
        (marks.names, marks.asked) = (Some(span), id);
    }
}

/// 真正去连的地址。
pub fn at(ip: IpAddr) {
    if let Some(steps) = here() {
        steps.lock().at = Some(ip);
    }
}

/// 做 `work`，再说它真正去连了哪里。没有去连（用的是早就开着的连接）就是空的。
pub async fn whither<F: Future>(work: F) -> (F::Output, Option<IpAddr>) {
    let steps = here().unwrap_or_default();
    steps.lock().at = None;
    let done = watch(steps.clone(), work).await;
    let at = steps.read().at;
    (done, at)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::time::sleep;

    use super::*;

    const ONE: Duration = Duration::from_secs(1);

    async fn step(how: Step, good: bool) -> Result<(), ()> {
        time(how, async {
            sleep(ONE).await;
            if good { Ok(()) } else { Err(()) }
        })
        .await
    }

    #[tokio::test(start_paused = true)]
    async fn steps_land_on_the_connection_they_belong_to() {
        let steps = Arc::new(Steps::default());
        let work = async {
            let from = Instant::now();
            named(from, Some(1));
            sleep(ONE).await;
            named(from, Some(2)); // 更久的留下
            named(Instant::now(), Some(3));
            assert!(step(Step::Connect, false).await.is_err()); // 没连上的不算
            at([192, 0, 2, 1].into());
            step(Step::Connect, true).await.unwrap();
            step(Step::Secure, true).await.unwrap();
            quiet(async {
                at([192, 0, 2, 9].into());
                step(Step::Secure, true).await.unwrap();
            })
            .await;
            tokio::spawn(step(Step::Connect, true)).await.unwrap().unwrap();
        };
        let began = Instant::now();
        watch(steps.clone(), work).await;
        let marks = steps.read();
        let span = |a: u32, b: u32| Some(Span { from: began + ONE * a, to: began + ONE * b });
        assert_eq!((marks.names, marks.asked), (span(0, 1), Some(2)));
        assert_eq!((marks.connect, marks.secure), (span(2, 3), span(3, 4)));
        assert_eq!(marks.at, Some([192, 0, 2, 1].into()));
        // 没人看的时候照常做事。
        step(Step::Connect, true).await.unwrap();
        assert!(HERE.try_with(|_| ()).is_err());
        let (_, went) = whither(async { at([192, 0, 2, 2].into()) }).await;
        assert_eq!(went, Some([192, 0, 2, 2].into()));
        assert_eq!(whither(async {}).await.1, None);
    }
}
