//! 换口子：新的全部开好，才关旧的。端口正被自己要关的旧口子占着时（同一个端口只换监听地址，
//! Linux 不许两个并存，macOS 也有一种不许），先放开旧的，马上开新的；最后没换成就装回去。
//!
//! 管：套接字的开、放、装回。不管：已经收进来的连接，它们一条都不受影响。

use std::collections::HashMap;
use std::future::poll_fn;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::Poll;
use std::time::Duration;

use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;
use tokio::time::sleep;

use crate::ports::listen;

/// 一个口子收连接用的套接字。不交给收连接的任务独占，才能当场放开端口，不惊动别的。
pub struct Slot {
    /// 实际监听的地址。计划里端口写 0 的，装回去还要是原来那个。
    at: SocketAddr,
    socket: Mutex<Option<TcpListener>>,
    back: Notify,
}

impl Slot {
    pub fn new(socket: TcpListener, planned: SocketAddr) -> Arc<Self> {
        let at = socket.local_addr().unwrap_or(planned);
        Arc::new(Self { at, socket: Mutex::new(Some(socket)), back: Notify::new() })
    }

    pub fn address(&self) -> SocketAddr {
        self.at
    }

    fn socket(&self) -> MutexGuard<'_, Option<TcpListener>> {
        self.socket.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// 装不回去的口子是聋的，要重开。
    pub fn is_open(&self) -> bool {
        self.socket().is_some()
    }

    /// 收一条新连接。端口放开着的时候一直等，收不了就歇一下再收，不空转。
    pub async fn next(&self) -> (TcpStream, SocketAddr) {
        loop {
            let accept = poll_fn(|cx| match &*self.socket() {
                Some(socket) => socket.poll_accept(cx),
                None => Poll::Pending,
            });
            let got = tokio::select! {
                got = accept => got,
                () = self.back.notified() => continue,
            };
            match got {
                Ok(got) => return got,
                Err(e) => tracing::warn!("口子 {} 收不了新连接：{e}", self.at),
            }
            sleep(Duration::from_millis(100)).await;
        }
    }

    /// 放开端口，不再收新的。
    pub fn free(&self) {
        *self.socket() = None;
    }

    fn take_back(&self) {
        match listen(self.at) {
            Ok(socket) => {
                *self.socket() = Some(socket);
                self.back.notify_one();
            }
            Err(e) => tracing::error!("没换成，原来的口子 {} 也开不回来了：{e}", self.at),
        }
    }
}

/// 开好了、还没换上的新口子。丢掉就当没换过，放开过的旧口子都装回去。
#[derive(Default)]
pub struct Swap {
    fresh: HashMap<SocketAddr, TcpListener>,
    freed: Vec<Arc<Slot>>,
}

impl Swap {
    /// 开好 `wanted`，每个带着它在计划里排第几，出错时好说是哪个。`old` 是换上以后就要关的。
    pub fn open(
        wanted: impl IntoIterator<Item = (usize, SocketAddr)>,
        old: &[Arc<Slot>],
    ) -> Result<Self, (usize, io::Error)> {
        let mut swap = Self::default();
        let mut blocked = Vec::new();
        for (at, address) in wanted {
            match listen(address) {
                Ok(socket) => _ = swap.fresh.insert(address, socket),
                Err(e)
                    if e.kind() == io::ErrorKind::AddrInUse
                        && old.iter().any(|slot| clash(slot.at, address)) =>
                {
                    blocked.push((at, address));
                }
                Err(e) => return Err((at, e)),
            }
        }
        // 别的都开成了才动旧的：注定换不成的，就不让旧的白停一下。
        for (at, address) in blocked {
            for slot in old.iter().filter(|slot| slot.is_open() && clash(slot.at, address)) {
                slot.free();
                swap.freed.push(slot.clone());
            }
            swap.fresh.insert(address, listen(address).map_err(|e| (at, e))?);
        }
        Ok(swap)
    }

    /// 换上了，旧的不用再装回去。
    pub fn done(mut self) -> HashMap<SocketAddr, TcpListener> {
        self.freed.clear();
        std::mem::take(&mut self.fresh)
    }
}

impl Drop for Swap {
    fn drop(&mut self) {
        // 新的占着端口，它们全关了旧的才装得回去。
        self.fresh.clear();
        self.freed.iter().for_each(|slot| slot.take_back());
    }
}

/// 两个地址不能同时听。`::` 连 IPv4 的也收，所以和哪个都撞。
fn clash(a: SocketAddr, b: SocketAddr) -> bool {
    let (x, y) = (a.ip().to_canonical(), b.ip().to_canonical());
    let covers =
        |all: IpAddr, one: IpAddr| all.is_unspecified() && (all.is_ipv6() || one.is_ipv4());
    a.port() == b.port() && (x == y || covers(x, y) || covers(y, x))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 新口子开好以后，后面别的事没成：旧的接着收，正等着的那个也醒得过来。
    #[tokio::test]
    async fn a_dropped_swap_leaves_the_old_one_listening() {
        let any = "127.0.0.1:0".parse().unwrap();
        let old = Slot::new(listen(any).unwrap(), any);
        let waiting = tokio::spawn({
            let old = old.clone();
            async move { old.next().await.1 }
        });
        tokio::task::yield_now().await;
        let swap = Swap::open([(1, old.address())], std::slice::from_ref(&old)).unwrap();
        assert!(!old.is_open());
        drop(swap);
        let conn = TcpStream::connect(old.address()).await.unwrap();
        assert_eq!(waiting.await.unwrap(), conn.local_addr().unwrap());
    }
}
