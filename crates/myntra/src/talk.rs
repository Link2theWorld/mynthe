//! 连到 Myntra 开好的口子，一直听它的，直到它断开。
//!
//! Myntra 先开好口子再启动核心：这样别的程序没法抢先冒充核心。
//! 通道断了核心就退出，不会留下一个没人管的核心。
//!
//! 手机上核心就在界面的进程里，没有通道：一条消息就是一次调用，也就不用核对口令。

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::panic::AssertUnwindSafe;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use control::Desk;
use futures_util::FutureExt;
use model::Secret;
use serde::Deserialize;
use serde_json::json;
use tokio::io::{AsyncRead, AsyncWrite, ReadHalf};
use tokio::sync::{Semaphore, mpsc};
use tokio::task::{AbortHandle, JoinHandle, JoinSet};
use tokio::time::timeout;
use zeroize::Zeroizing;

use crate::bulk;
use crate::calls;
use crate::feed::{Credit, Feed, Gone};
use crate::host::Host;
use crate::rpc::{Bad, Request, garbled, read, reply};
use crate::watches;
use crate::wire::{self, MOST_IN, WireError};

/// 口令多久没核对完就算了。
const GREETING: Duration = Duration::from_secs(10);
/// 同时办几件事。测速这种会等很久，不能让别的排队；界面自己最多同时测三十二条。
const AT_ONCE: usize = 128;
/// 说给界面的话最多排几条。
const WAITING: usize = 64;
/// 停的时候，最后几句回答等多久。
const LAST: Duration = Duration::from_millis(300);

#[derive(Debug, thiserror::Error)]
pub enum TalkError {
    #[error("连不上 Myntra：{0}")]
    Connect(#[source] io::Error),
    #[error(transparent)]
    Wire(#[from] WireError),
    #[error("Myntra 太久没有说话")]
    Silent,
}

/// 连上去，一直听到通道断开。
pub async fn attach(desk: Arc<Desk>, at: &Path, token: &Secret) -> Result<(), TalkError> {
    #[cfg(unix)]
    let io = tokio::net::UnixStream::connect(at).await.map_err(TalkError::Connect)?;
    #[cfg(windows)]
    let io = open_pipe(at).await.map_err(TalkError::Connect)?;
    talk(desk, io, token).await
}

/// 那头一个口子一次只接一个，正忙就隔一会儿再试。别的错马上报。
#[cfg(windows)]
async fn open_pipe(at: &Path) -> io::Result<tokio::net::windows::named_pipe::NamedPipeClient> {
    /// 系统说口子都忙着（`ERROR_PIPE_BUSY`）。
    const BUSY: i32 = 231;
    const AGAIN: Duration = Duration::from_millis(50);
    let start = tokio::time::Instant::now();
    loop {
        match tokio::net::windows::named_pipe::ClientOptions::new().open(at) {
            Err(e) if e.raw_os_error() == Some(BUSY) && start.elapsed() < GREETING => {
                tokio::time::sleep(AGAIN).await;
            }
            done => return done,
        }
    }
}

pub(crate) async fn talk(
    desk: Arc<Desk>,
    mut io: impl AsyncRead + AsyncWrite + Send + Unpin + 'static,
    token: &Secret,
) -> Result<(), TalkError> {
    timeout(GREETING, wire::prove(&mut io, token)).await.map_err(|_| TalkError::Silent)??;
    let (from, mut to) = tokio::io::split(io);
    let (out, mut said) = mpsc::channel::<Vec<u8>>(WAITING);
    let writer = tokio::spawn(async move {
        while let Some(text) = said.recv().await {
            wire::write(&mut to, &text).await?;
        }
        Ok::<_, io::Error>(())
    });
    serve(desk, from, out, writer).await
}

/// 在同一个进程里说话。`from` 断了就收拾好回来。`writer` 把 `out` 里的送给界面。
pub async fn inside(
    desk: Arc<Desk>,
    from: mpsc::Receiver<Vec<u8>>,
    out: mpsc::Sender<Vec<u8>>,
    writer: JoinHandle<io::Result<()>>,
) -> Result<(), TalkError> {
    serve(desk, from, out, writer).await
}

/// 一条一条听。
trait Hear: Send {
    /// 听不懂的就断开。进程内的没有“断开”这回事，回一句出错，接着听。
    const STRICT: bool;

    fn next(&mut self) -> impl Future<Output = Result<Option<Text>, WireError>> + Send;
}

type Text = Zeroizing<Vec<u8>>;

impl<T: AsyncRead + Send> Hear for ReadHalf<T> {
    const STRICT: bool = true;

    async fn next(&mut self) -> Result<Option<Text>, WireError> {
        wire::read(self, MOST_IN).await
    }
}

impl Hear for mpsc::Receiver<Vec<u8>> {
    const STRICT: bool = false;

    async fn next(&mut self) -> Result<Option<Text>, WireError> {
        Ok(self.recv().await.map(Zeroizing::new))
    }
}

async fn serve(
    desk: Arc<Desk>,
    mut from: impl Hear,
    out: mpsc::Sender<Vec<u8>>,
    mut writer: JoinHandle<io::Result<()>>,
) -> Result<(), TalkError> {
    let mut works = JoinSet::new();
    let host = Arc::new(Host::new(desk));
    works.spawn(calls::lists::keep_fresh(host.clone()));
    works.spawn(host.clone().follow());
    works.spawn(host.clone().mind_card());
    let (orders, order) = mpsc::unbounded_channel();
    works.spawn(in_order(host.clone(), order, out.clone()));
    let mut talk = Talk {
        host,
        out,
        orders,
        works,
        going: Arc::default(),
        room: Arc::new(Semaphore::new(AT_ONCE)),
        greeted: false,
        subs: 0,
    };
    let result = tokio::select! {
        result = talk.listen(&mut from) => result,
        // 写不出去了，说明那头已经不在。
        _ = &mut writer => return Ok(()),
    };
    talk.works.shutdown().await;
    drop(talk);
    let _ = timeout(LAST, writer).await;
    result.map_err(Into::into)
}

/// 一件要排队办的事。整条留着，读参数时再看。
struct Order {
    id: u64,
    greeted: bool,
    text: Zeroizing<Vec<u8>>,
}

/// 换配置、开、关、选线路：按来的先后一件一件办。许不许做，轮到它时再看：
/// 一串请求可以一口气交过来，不用等前一件有了回答。
async fn in_order(
    host: Arc<Host>,
    mut orders: mpsc::UnboundedReceiver<Order>,
    out: mpsc::Sender<Vec<u8>>,
) {
    while let Some(Order { id, greeted, text }) = orders.recv().await {
        let method = serde_json::from_slice::<Request<'_>>(&text).map(|said| said.method);
        let allowed = calls::allowed(host.state().state, greeted, &method.unwrap_or_default());
        let said = match allowed {
            Ok(()) => answer(&host, id, &text).await,
            Err(bad) => reply(id, &Err(bad)),
        };
        if out.send(said).await.is_err() {
            return;
        }
    }
}

/// 办一件事时出了意外，只算这一件没办成，别的照常。
async fn answer(host: &Arc<Host>, id: u64, text: &[u8]) -> Vec<u8> {
    let work = AssertUnwindSafe(try_answer(host, id, text)).catch_unwind();
    work.await.unwrap_or_else(|_| reply(id, &Err(Bad::internal("核心里出了意外"))))
}

async fn try_answer(host: &Arc<Host>, id: u64, text: &[u8]) -> Vec<u8> {
    let Ok(Request { method, params, .. }) = serde_json::from_slice(text) else {
        return reply(id, &Err(Bad::internal("听不懂")));
    };
    let said = match &*method {
        "rule.list" => calls::lists::rules(host, id),
        _ => reply(id, &calls::call(host, &method, params).await),
    };
    if bulk::wanted(params) { bulk::shrink(host, id, said).await } else { said }
}

/// 正在办的事和开着的订阅，按请求的编号找。
struct Going {
    task: AbortHandle,
    sub: Option<(u64, Credit)>,
}

type Table = Arc<Mutex<HashMap<u64, Going>>>;

struct Talk {
    host: Arc<Host>,
    out: mpsc::Sender<Vec<u8>>,
    orders: mpsc::UnboundedSender<Order>,
    works: JoinSet<()>,
    going: Table,
    room: Arc<Semaphore>,
    greeted: bool,
    subs: u64,
}

/// 界面的通知：取消一件事，补额度。
#[derive(Deserialize)]
struct Cancel {
    id: u64,
}

#[derive(Deserialize)]
struct More {
    sub: u64,
    n: usize,
}

impl Talk {
    async fn listen<H: Hear>(&mut self, from: &mut H) -> Result<(), WireError> {
        while let Some(text) = from.next().await? {
            // 办完的顺手收走，不然会越攒越多。
            while self.works.try_join_next().is_some() {}
            let Ok(said) = serde_json::from_slice::<Request<'_>>(&text) else {
                if H::STRICT {
                    return Err(WireError::Garbled);
                }
                self.say(garbled()).await;
                continue;
            };
            let Some(id) = said.id else {
                self.notice(&said);
                continue;
            };
            if calls::in_turn(&said.method) {
                let _ = self.orders.send(Order { id, greeted: self.greeted, text });
            } else if let Err(bad) =
                calls::allowed(self.host.state().state, self.greeted, &said.method)
            {
                self.say(reply(id, &Err(bad))).await;
            } else if watches::is_watch(&said.method) {
                self.watch(id, &said).await;
            } else {
                self.greeted |= said.method == "core.hello";
                self.work(id, text).await;
            }
        }
        Ok(())
    }

    async fn say(&self, text: Vec<u8>) {
        let _ = self.out.send(text).await;
    }

    fn table(&self) -> std::sync::MutexGuard<'_, HashMap<u64, Going>> {
        self.going.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn notice(&self, said: &Request<'_>) {
        match &*said.method {
            "$/cancel" => {
                let Ok(Cancel { id }) = read(said.params) else { return };
                if let Some(going) = self.table().remove(&id) {
                    going.task.abort();
                }
            }
            "$/credit" => {
                let Ok(More { sub, n }) = read(said.params) else { return };
                let table = self.table();
                let mut subs = table.values().filter_map(|g| g.sub.as_ref());
                if let Some((_, credit)) = subs.find(|(at, _)| *at == sub) {
                    credit.add(n);
                }
            }
            _ => {}
        }
    }

    /// 同时办的。办的时候界面可以取消。
    async fn work(&mut self, id: u64, text: Zeroizing<Vec<u8>>) {
        // 太多了就先不收新的，等有空位。
        let Ok(room) = self.room.clone().acquire_owned().await else { return };
        let (host, out, going) = (self.host.clone(), self.out.clone(), self.going.clone());
        let table = self.going.clone();
        // 登记完才让它开始，免得它先办完、后登记，留下一个没人收的。
        let mut table = table.lock().unwrap_or_else(PoisonError::into_inner);
        let task = self.works.spawn(async move {
            let _room = room;
            let answer = answer(&host, id, &text).await;
            going.lock().unwrap_or_else(PoisonError::into_inner).remove(&id);
            let _ = out.send(answer).await;
        });
        table.insert(id, Going { task, sub: None });
    }

    async fn watch(&mut self, id: u64, said: &Request<'_>) {
        #[derive(Deserialize)]
        struct Credit {
            credit: Option<usize>,
        }
        let params = said.params;
        let credit = read::<Credit>(params).map_or(None, |c| c.credit);
        let watch = match watches::open(&self.host, &said.method, said.params) {
            Ok(watch) => watch,
            Err(bad) => return self.say(reply(id, &Err(bad))).await,
        };
        self.subs += 1;
        let sub = self.subs;
        let mut answer = json!({ "sub": sub });
        if let (Some(snapshot), Some(answer)) = (watch.snapshot, answer.as_object_mut()) {
            answer.insert("snapshot".into(), snapshot);
        }
        // 先回答，再说后来的事：界面要先知道编号。
        let mut said = reply(id, &Ok(answer));
        if bulk::wanted(params) {
            said = bulk::shrink(&self.host, id, said).await;
        }
        self.say(said).await;
        let (feed, credit) = Feed::new(sub, credit, self.out.clone());
        let going = self.going.clone();
        let run = (watch.run)(feed);
        let mut table = self.going.lock().unwrap_or_else(PoisonError::into_inner);
        let task = self.works.spawn(async move {
            // 正常只会因为那头不在了、或者叫界面重新订阅而结束。
            let (Ok(()) | Err(Gone)) = run.await;
            going.lock().unwrap_or_else(PoisonError::into_inner).remove(&id);
        });
        table.insert(id, Going { task, sub: Some((sub, credit)) });
    }
}

#[cfg(all(test, windows))]
mod tests {
    use tokio::net::windows::named_pipe::{ClientOptions, ServerOptions};

    use super::*;

    /// 唯一的口子先被别人占着，放开以后接得上；根本没有的马上报错，不傻等。
    #[tokio::test]
    async fn a_busy_pipe_is_tried_again() {
        let at = format!(r"\\.\pipe\mynthe-busy-{}", std::process::id());
        let first = ServerOptions::new().max_instances(2).create(&at).unwrap();
        let other = ClientOptions::new().open(&at).unwrap();
        first.connect().await.unwrap();
        let path = Path::new(&at).to_owned();
        let waiting = tokio::spawn(async move { open_pipe(&path).await.map(drop) });
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!waiting.is_finished());
        let _second = ServerOptions::new().max_instances(2).create(&at).unwrap();
        waiting.await.unwrap().unwrap();
        drop(other);

        let start = std::time::Instant::now();
        assert!(open_pipe(Path::new(r"\\.\pipe\mynthe-nobody")).await.is_err());
        assert!(start.elapsed() < Duration::from_secs(2));
    }
}
