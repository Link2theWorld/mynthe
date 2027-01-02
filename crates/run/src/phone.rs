//! 手机上，系统那边的事由界面替我们办。
//!
//! 管：记着界面告诉我们的（现在的网络、交来的网卡），要它办事时去叫它（保护套接字、问是谁）。
//! 不管：界面怎么说话（在 `myntra`），网卡怎么收发（在 `system::card`）。
//!
//! 手机不让应用自己看网卡、路由和别的应用的连接，系统的解析函数也会绕回隧道，
//! 所以有它在的时候，核心一样都不去碰。

use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{Arc, Mutex, PoisonError, RwLock, Weak};
use std::time::Duration;

use bytes::BytesMut;
use model::{Program, Transport};
use socket2::Socket;
use stack::Packets;
use tokio::sync::{Semaphore, watch};
use tokio::time::timeout;

use crate::fed::Fed;
use crate::lull::Lull;

/// 问一次“是谁”最多等多久。问不到就是不知道。
const WHOSE: Duration = Duration::from_secs(1);
/// 同时最多问几个。系统那边偶尔会卡住，不能把线程都占光。
const AT_ONCE: usize = 16;
/// 放手时最多等多久。
const LET_GO: Duration = Duration::from_millis(500);

/// 保护一个套接字的结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Guard {
    /// 不会绕回隧道了。
    Done,
    /// 现在还没有 VPN，不用保护。照样连，VPN 起来以后要换成新的。
    Later,
    /// 保护不了：不能用，用了会绕回自己。
    Never,
}

/// 界面替核心办的事。会被很多线程同时叫。
pub trait Keeper: Send + Sync + 'static {
    /// 连出去以前叫。不许卡住。
    fn guard(&self, socket: i32) -> Guard;
    /// 这条连接是哪个应用的，不知道就是空的。可以慢。
    fn whose(&self, how: Transport, from: SocketAddr, to: SocketAddr) -> Option<Program>;
    /// 要送进网卡的一批报文。只有按包进出的网卡才叫，要马上回来。
    fn send(&self, _packets: &[BytesMut]) {}
}

/// 界面说的，现在是什么网络。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Net {
    /// 没有网。什么都不用试，等下一次通知。
    pub down: bool,
    /// 是哪个网络。一样就是没换，只是解析服务器变了。
    pub name: Box<str>,
    pub resolvers: Vec<SocketAddr>,
}

pub struct Phone {
    keeper: Arc<dyn Keeper>,
    net: RwLock<Net>,
    card: Mutex<Option<Arc<dyn Packets>>>,
    /// 按包进出的那张。归上面那个管，这里只是找得到它。
    fed: RwLock<Weak<Fed>>,
    /// 网卡自己没了就变真，换上新的变回来。
    lost: watch::Sender<bool>,
    /// 有套接字是在没有 VPN 的时候开的。
    loose: AtomicBool,
    pub(crate) lull: Arc<Lull>,
    asking: Arc<Semaphore>,
}

impl Phone {
    pub fn new(keeper: Box<dyn Keeper>) -> Self {
        Self {
            keeper: keeper.into(),
            net: RwLock::default(),
            card: Mutex::default(),
            fed: RwLock::default(),
            lost: watch::Sender::new(false),
            loose: AtomicBool::new(false),
            lull: Arc::default(),
            asking: Arc::new(Semaphore::new(AT_ONCE)),
        }
    }

    fn net<T>(&self, look: impl FnOnce(&Net) -> T) -> T {
        look(&self.net.read().unwrap_or_else(PoisonError::into_inner))
    }

    pub(crate) fn resolvers(&self) -> Vec<SocketAddr> {
        self.net(|n| n.resolvers.clone())
    }

    pub(crate) fn is_down(&self) -> bool {
        self.net(|n| n.down)
    }

    /// 记下新的网络。返回真表示真的换了，不只是解析服务器变了。
    pub(crate) fn set_net(&self, net: Net) -> bool {
        let mut slot = self.net.write().unwrap_or_else(PoisonError::into_inner);
        let same = slot.name == net.name && slot.down == net.down && !net.name.is_empty();
        *slot = net;
        !same
    }

    /// 一个还没连出去的套接字，先请界面保护好。
    pub(crate) fn guard(&self, socket: &Socket) -> io::Result<()> {
        if self.is_down() {
            return Err(io::ErrorKind::NetworkUnreachable.into());
        }
        #[cfg(unix)]
        let fd = std::os::fd::AsRawFd::as_raw_fd(socket);
        #[cfg(not(unix))]
        let fd = {
            let _ = socket;
            -1
        };
        match self.keeper.guard(fd) {
            Guard::Done => Ok(()),
            Guard::Later => {
                self.loose.store(true, Relaxed);
                Ok(())
            }
            Guard::Never => Err(io::ErrorKind::PermissionDenied.into()),
        }
    }

    /// 从上次问到现在，有没有没保护过的。
    pub(crate) fn take_loose(&self) -> bool {
        self.loose.swap(false, Relaxed)
    }

    /// 问这条连接是谁的。卡住的不等，别的连接也不受它影响。
    pub(crate) async fn whose(
        self: &Arc<Self>,
        how: Transport,
        from: SocketAddr,
        to: SocketAddr,
    ) -> Option<Program> {
        let ask = async {
            let turn = self.asking.clone().acquire_owned().await.ok()?;
            let phone = self.clone();
            let work = move || {
                let _turn = turn;
                phone.keeper.whose(how, from, to)
            };
            tokio::task::spawn_blocking(work).await.ok().flatten()
        };
        timeout(WHOSE, ask).await.ok().flatten()
    }

    fn slot(&self) -> std::sync::MutexGuard<'_, Option<Arc<dyn Packets>>> {
        self.card.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// 收下界面交来的网卡，原来那张放手。
    pub fn put_card(&self, card: Arc<dyn Packets>) {
        self.lost.send_replace(false);
        if let Some(old) = self.slot().replace(card) {
            old.close();
        }
    }

    /// 换成按包进出的：报文从 `feed` 来，往 `Keeper::send` 去。
    pub fn put_fed(&self, has_v6: bool) {
        let fed = Arc::new(Fed::new(self.keeper.clone(), has_v6));
        *self.fed.write().unwrap_or_else(PoisonError::into_inner) = Arc::downgrade(&fed);
        self.put_card(fed);
    }

    /// 界面交来一批报文。回收下了几个，空的是现在没有这种网卡。
    pub fn feed<'a>(&self, packets: impl Iterator<Item = &'a [u8]>) -> Option<usize> {
        let fed = self.fed.read().unwrap_or_else(PoisonError::into_inner).upgrade()?;
        Some(fed.feed(packets))
    }

    pub(crate) fn card(&self) -> Option<Arc<dyn Packets>> {
        self.slot().clone()
    }

    pub fn has_card(&self) -> bool {
        self.slot().is_some()
    }

    /// 网卡放手，真的放开了才回来：描述符不关，系统不会把 VPN 的图标收掉。
    pub(crate) async fn drop_card(&self) {
        let Some(card) = self.slot().take() else { return };
        card.close();
        let left = Arc::downgrade(&card);
        drop(card);
        let gone = async {
            while left.strong_count() > 0 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        };
        let _ = timeout(LET_GO, gone).await;
    }

    /// 看一眼网卡还在不在。安卓把它关停时什么都不说，界面来说网络变了、来问流量时顺便看。
    pub fn check_card(&self) {
        if let Some(card) = self.card() {
            card.check();
        }
    }

    /// 系统那边把网卡关了。
    pub(crate) fn card_lost(&self) {
        self.lost.send_replace(true);
    }

    /// 网卡有没有自己没了。
    pub fn watch_lost(&self) -> watch::Receiver<bool> {
        self.lost.subscribe()
    }
}
