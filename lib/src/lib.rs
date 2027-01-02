//! 手机上用的库：核心就在界面的进程里跑。
//!
//! 管：造一个核心、交消息、送消息、收掉；里面的线程和日志各管各的。
//! 不管：消息是什么意思（在 `myntra`），连接怎么走（在 `run`）。
//!
//! 规矩：同一个进程里可以反复造、反复收，也可以同时有好几个，互不影响，
//! 所以这里没有任何“整个程序只有一份”的东西。收掉以后绝不再叫界面。

#[cfg(unix)]
pub mod ffi;

use std::cell::RefCell;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;

use bytes::BytesMut;
use control::{Desk, DeskError, Tap, ours};
use hello::{Hello, HelloError};
use model::{Program, Transport};
pub use run::Guard;
use run::{Keeper, Phone};
use tokio::runtime::{Builder, Runtime};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tracing::dispatcher::{DefaultGuard, Dispatch, set_default};
use tracing_subscriber::prelude::*;

/// 界面来不及听、核心来不及办的，各最多排几条。
const WAITING: usize = 4096;
/// 送给界面的最多排几条。
const SAYING: usize = 64;
/// 一条消息最长多少。
const MOST: usize = 64 << 20;
/// 收掉时，好好停最多等多久；停不下来的线程再等多久就不管了。
const STOP: Duration = Duration::from_millis(700);
const LEAVE: Duration = Duration::from_millis(200);
/// 干活的线程最多几个。手机上核多也用不着，每多一个都占内存。
const WORKERS: usize = 4;

/// 界面这一头。会被很多线程同时叫。
pub trait App: Send + Sync + 'static {
    /// 核心的一条回答或者一件事。
    fn say(&self, text: &[u8]);

    /// 一个套接字要连出去了，先保护好。
    fn guard(&self, _socket: i32) -> Guard {
        Guard::Done
    }

    /// 这条连接是哪个应用的。
    fn whose(&self, _how: Transport, _from: SocketAddr, _to: SocketAddr) -> Option<Program> {
        None
    }

    /// 要送进网卡的一批报文。只有按包进出的才叫。
    fn send(&self, _packets: &[BytesMut]) {}
}

#[derive(Debug, thiserror::Error)]
pub enum OpenError {
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error(transparent)]
    Hello(#[from] HelloError),
    #[error(transparent)]
    Desk(#[from] DeskError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum TellError {
    #[error("排队的消息太多，等一下再交")]
    Full,
    #[error("这一条太长")]
    Long,
    #[error("核心已经停了")]
    Gone,
}

/// 通往界面的门。收掉核心时关上，关上以后谁也叫不到界面。
struct Door(RwLock<Option<Box<dyn App>>>);

impl Door {
    fn with<T>(&self, call: impl FnOnce(&dyn App) -> T) -> Option<T> {
        let app = self.0.read().unwrap_or_else(PoisonError::into_inner);
        app.as_deref().map(call)
    }

    /// 正在叫的都回来了才关得上。
    fn shut(&self) {
        *self.0.write().unwrap_or_else(PoisonError::into_inner) = None;
    }
}

/// 核心这边拿着的门把手。
struct Knob(Arc<Door>);

impl Keeper for Knob {
    fn guard(&self, socket: i32) -> Guard {
        self.0.with(|app| app.guard(socket)).unwrap_or(Guard::Never)
    }

    fn whose(&self, how: Transport, from: SocketAddr, to: SocketAddr) -> Option<Program> {
        self.0.with(|app| app.whose(how, from, to)).flatten()
    }

    fn send(&self, packets: &[BytesMut]) {
        self.0.with(|app| app.send(packets));
    }
}

/// 一个核心。丢掉就收掉。
pub struct Core {
    door: Arc<Door>,
    phone: Arc<Phone>,
    to: Option<mpsc::Sender<Vec<u8>>>,
    /// 收掉时先等它好好停。
    main: Option<JoinHandle<()>>,
    runtime: Option<Runtime>,
}

thread_local! {
    /// 这条线程的日志送到哪里。线程没了就跟着没。
    static LOGS: RefCell<Option<DefaultGuard>> = const { RefCell::new(None) };
}

impl Core {
    /// 造一个，回来就能交消息。`trust` 是额外信任的根证书，只给测试用。
    pub fn open(app: Box<dyn App>, trust: Option<Vec<u8>>) -> Result<Self, OpenError> {
        run::frugal();
        run::more_files();
        let door = Arc::new(Door(RwLock::new(Some(app))));
        let tap = Tap::default();
        // 只送给界面，系统日志里一个字都不写。
        let logs = tap.clone().with_filter(ours(tracing::Level::DEBUG));
        let logs = Dispatch::new(tracing_subscriber::registry().with(logs));
        let workers = std::thread::available_parallelism().map_or(2, |n| n.get().min(WORKERS));
        let runtime = Builder::new_multi_thread()
            .worker_threads(workers)
            .thread_name("mynthe")
            .on_thread_start(move || {
                LOGS.with_borrow_mut(|slot| *slot = Some(set_default(&logs)));
            })
            .enable_all()
            .build()?;
        let hello = Arc::new(Hello::load(trust)?);
        let phone = Arc::new(Phone::new(Box::new(Knob(door.clone()))));
        let desk = Arc::new(runtime.block_on(Desk::on_phone(hello, tap, phone.clone()))?);
        let (to, from) = mpsc::channel(WAITING);
        let (out, mut said) = mpsc::channel::<Vec<u8>>(SAYING);
        let voice = door.clone();
        let writer = runtime.spawn(async move {
            while let Some(text) = said.recv().await {
                voice.with(|app| app.say(&text));
            }
            Ok(())
        });
        let main = runtime.spawn(async move {
            let _ = myntra::inside(desk.clone(), from, out, writer).await;
            desk.engine().drop_card().await;
            desk.stop().await;
        });
        Ok(Self { door, phone, to: Some(to), main: Some(main), runtime: Some(runtime) })
    }

    /// 交一条消息，马上回来。回答从 `App::say` 来。
    pub fn tell(&self, text: &[u8]) -> Result<(), TellError> {
        if text.len() > MOST {
            return Err(TellError::Long);
        }
        let to = self.to.as_ref().ok_or(TellError::Gone)?;
        to.try_send(text.to_vec()).map_err(|e| match e {
            mpsc::error::TrySendError::Full(_) => TellError::Full,
            mpsc::error::TrySendError::Closed(_) => TellError::Gone,
        })
    }
}

impl Core {
    /// 从网卡读来的一批报文，只有按包进出的才用。回收下了几个，装不下的丢掉；
    /// 空的是还没有交过这种网卡。
    pub fn feed<'a>(&self, packets: impl Iterator<Item = &'a [u8]>) -> Option<usize> {
        self.phone.feed(packets)
    }
}

impl Drop for Core {
    /// 一秒内停掉一切、还掉网卡和套接字，回来以后不再叫界面。不能在 `App` 的函数里丢掉它。
    fn drop(&mut self) {
        self.to = None;
        if let (Some(runtime), Some(main)) = (self.runtime.take(), self.main.take()) {
            runtime.block_on(async { drop(timeout(STOP, main).await) });
            runtime.shutdown_timeout(LEAVE);
        }
        self.door.shut();
    }
}
