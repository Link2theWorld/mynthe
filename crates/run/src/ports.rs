//! 一排按地址开着的口子。换计划时没变的原样留着，上面的连接不受影响；变了的关掉重开。

use std::io;
use std::net::SocketAddr;

use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tokio::task::JoinHandle;

/// 写在计划里的一个口子。
pub(crate) trait Spec: Clone + PartialEq {
    /// 两个不能同时开着。
    fn clashes(&self, other: &Self) -> bool;
}

pub(crate) struct Ports<S>(Mutex<Vec<Opened<S>>>);

struct Opened<S> {
    spec: S,
    /// 真正开在哪里。计划里端口写 0 时由系统挑。
    at: SocketAddr,
    task: JoinHandle<()>,
}

/// 计划里的一个口子，和现在开着的比起来。
pub(crate) enum Now {
    /// 一模一样，不用动。
    Same,
    /// 地址一样，别的变了：要等旧的关了才能开。
    Busy,
    Free,
}

/// 查过设置、也占好了端口，只等换上。空着的是原样留着的。
pub(crate) type Ready<S, X> = Vec<(S, Option<X>)>;

/// 开一个收 TCP 连接的口子。
pub(crate) fn listen(at: SocketAddr) -> io::Result<TcpListener> {
    let listener = std::net::TcpListener::bind(at)?;
    listener.set_nonblocking(true)?;
    TcpListener::from_std(listener)
}

/// 两种地址都收的口子，把 IPv4 的写成 `::ffff:1.2.3.4`。换回平常的写法，规则和限数才认得。
pub(crate) fn plain(at: SocketAddr) -> SocketAddr {
    SocketAddr::new(at.ip().to_canonical(), at.port())
}

impl<S: Spec> Ports<S> {
    pub fn new() -> Self {
        Self(Mutex::default())
    }

    pub async fn look(&self, spec: &S) -> Now {
        let open = self.0.lock().await;
        if open.iter().any(|o| o.spec == *spec && !o.task.is_finished()) {
            Now::Same
        } else if open.iter().any(|o| o.spec.clashes(spec)) {
            Now::Busy
        } else {
            Now::Free
        }
    }

    /// 先关掉不要了的和变了的，等它们真的放开端口，再用 `start` 开新的。
    /// `start` 还给出真正开在哪里；开不成的写进日志，别的不受影响。
    pub async fn switch<X>(
        &self,
        ready: Ready<S, X>,
        mut start: impl FnMut(&S, X) -> io::Result<(SocketAddr, JoinHandle<()>)>,
    ) {
        let mut open = self.0.lock().await;
        let mut before = std::mem::take(&mut *open);
        let mut fresh = Vec::new();
        for (spec, new) in ready {
            match new {
                Some(new) => fresh.push((spec, new)),
                None => {
                    let at = before.iter().position(|o| o.spec == spec);
                    open.extend(at.map(|at| before.swap_remove(at)));
                }
            }
        }
        for old in before {
            old.close().await;
        }
        for (spec, new) in fresh {
            match start(&spec, new) {
                Ok((at, task)) => open.push(Opened { spec, at, task }),
                Err(e) => tracing::error!("改了设置的口子重新打开没成：{e}"),
            }
        }
    }

    pub async fn close(&self) {
        for old in std::mem::take(&mut *self.0.lock().await) {
            old.close().await;
        }
    }

    pub async fn addresses(&self) -> Vec<SocketAddr> {
        self.0.lock().await.iter().map(|o| o.at).collect()
    }
}

impl<S> Opened<S> {
    async fn close(mut self) {
        self.task.abort();
        let _ = (&mut self.task).await;
    }
}

impl<S> Drop for Opened<S> {
    fn drop(&mut self) {
        self.task.abort();
    }
}
