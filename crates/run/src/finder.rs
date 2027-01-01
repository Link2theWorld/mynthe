//! 查一条连接是本机哪个程序开的。
//!
//! 管：排队（一次只查一个）、给界面看的合起来查。
//! 不管：怎么向系统问（在 `system::who`），规则要不要看程序（在 `decide`）。

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use model::{Program, Transport};
use system::who::Who;
use tokio::sync::{Mutex, mpsc, watch};
use tokio::time::{Instant, sleep_until, timeout};

/// 给界面看的，两次之间至少隔这么久：一阵一阵地来就合起来查一次。
const GAP: Duration = Duration::from_millis(10);
/// 为了看清是哪个程序，最多让一条连接等多久。
const BRIEFLY: Duration = Duration::from_millis(20);
/// 合起来最多一次查几条。
const AT_ONCE: usize = 256;

/// 查一次会卡住几毫秒，所以放到一边去做，一次只查一个。
#[derive(Clone, Default)]
pub(crate) struct Finder {
    who: Arc<Who>,
    turn: Arc<Mutex<()>>,
}

impl Finder {
    /// 规则要用，马上查。查不到就是空的，绝不猜。
    pub async fn find(&self, how: Transport, from: Option<SocketAddr>) -> Option<Program> {
        let from = from.filter(|f| f.port() != 0)?;
        let _turn = self.turn.lock().await;
        let who = self.who.clone();
        tokio::task::spawn_blocking(move || who.find(how, from)).await.ok().flatten()
    }

    /// 一次查好几条，只向系统要一两回清单。
    async fn find_many(&self, asks: Vec<(Transport, SocketAddr)>) -> Vec<Option<Program>> {
        let _turn = self.turn.lock().await;
        let (who, count) = (self.who.clone(), asks.len());
        let found = tokio::task::spawn_blocking(move || who.find_many(&asks)).await;
        found.unwrap_or_else(|_| vec![None; count])
    }
}

/// 正在替界面查的一条。连接一进来就开始查，不耽误它去连线路：很短的连接等连上了再查，可能已经走了。
#[derive(Clone)]
pub(crate) struct Naming(watch::Receiver<Option<Option<Program>>>);

impl Naming {
    /// 查到了没有。
    pub fn now(&self) -> Option<Option<Program>> {
        self.0.borrow().clone()
    }

    /// 连得太快，还没查完就要开始传了：稍微等一下，不然这条很短的话，查的时候它已经走了。
    /// 走线路的本来就要等对面，到这里早就查完了。
    pub async fn settle(&self) {
        let _ = timeout(BRIEFLY, self.clone().wait()).await;
    }

    pub async fn wait(mut self) -> Option<Program> {
        self.0.wait_for(Option::is_some).await.ok().and_then(|found| found.clone()).flatten()
    }
}

/// 排着队等查的。
pub(crate) struct Asking {
    how: Transport,
    from: SocketAddr,
    tell: watch::Sender<Option<Option<Program>>>,
}

pub(crate) type Queue = mpsc::UnboundedSender<Asking>;
pub(crate) type Waiting = mpsc::UnboundedReceiver<Asking>;

/// 排上一条。
pub(crate) fn ask(queue: &Queue, how: Transport, from: SocketAddr) -> Option<Naming> {
    let (tell, told) = watch::channel(None);
    queue.send(Asking { how, from, tell }).ok().map(|()| Naming(told))
}

/// 一批一批地查。核心没了，排队的那头断开，这里就停。
pub(crate) async fn keep_naming(finder: Finder, mut waiting: Waiting) {
    let mut next = Instant::now();
    while let Some(first) = waiting.recv().await {
        if Instant::now() < next {
            sleep_until(next).await;
        }
        next = Instant::now() + GAP;
        let mut some = vec![first];
        while some.len() < AT_ONCE
            && let Ok(more) = waiting.try_recv()
        {
            some.push(more);
        }
        let asks = some.iter().map(|a| (a.how, a.from)).collect();
        for (asking, program) in some.iter().zip(finder.find_many(asks).await) {
            asking.tell.send_replace(Some(program));
        }
    }
}
