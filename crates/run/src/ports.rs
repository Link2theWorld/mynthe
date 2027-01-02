//! 一排按地址开着的口子。换计划时没变的原样留着，上面的连接不受影响；变了的关掉重开。

use std::io;
use std::net::{Ipv6Addr, SocketAddr};

use socket2::{Domain, Socket, Type};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tokio::task::JoinHandle;

/// 还没来得及收的连接最多排多少条，和标准库一样。
const BACKLOG: i32 = 128;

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

/// 照计划里写的地址占一个端口。写 `::` 就是两种地址都收，这一点要自己设明白：
/// 不设的话 Windows 只收 IPv6，Linux 看系统怎么配。写着一个地址的，只收那一个。
pub(crate) fn claim(at: SocketAddr, kind: Type) -> io::Result<Socket> {
    let socket = Socket::new(Domain::for_address(at), kind, None)?;
    if at.ip() == Ipv6Addr::UNSPECIFIED {
        socket.set_only_v6(false)?;
    }
    // 旧连接还没散尽时也能重新开。Windows 本来就能，设了反而让别的程序也能来抢。
    #[cfg(unix)]
    if kind == Type::STREAM {
        socket.set_reuse_address(true)?;
    }
    socket.set_nonblocking(true)?;
    socket.bind(&at.into())?;
    Ok(socket)
}

/// 开一个收 TCP 连接的口子。
pub(crate) fn listen(at: SocketAddr) -> io::Result<TcpListener> {
    let socket = claim(at, Type::STREAM)?;
    socket.listen(BACKLOG)?;
    TcpListener::from_std(socket.into())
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

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::Duration;

    use tokio::net::{TcpStream, UdpSocket};
    use tokio::time::timeout;

    use super::*;

    /// 写 `::` 的两种地址都收，写着一个地址的只收那一个。哪个系统上都一样。
    #[tokio::test]
    async fn a_port_hears_what_is_written() {
        let (v4, v6): (IpAddr, IpAddr) = (Ipv4Addr::LOCALHOST.into(), Ipv6Addr::LOCALHOST.into());
        let all = Ipv6Addr::UNSPECIFIED.into();
        for (ip, heard) in [(all, [true, true]), (v6, [false, true]), (v4, [true, false])] {
            let tcp = listen((ip, 0).into()).unwrap();
            let udp = claim((ip, 0).into(), Type::DGRAM).unwrap();
            let udp = UdpSocket::from_std(udp.into()).unwrap();
            for (from, heard) in [v4, v6].into_iter().zip(heard) {
                let wait = Duration::from_millis(if heard { 5000 } else { 100 });
                // 连得上不算数：那个端口的另一种地址上，可能正好是别人。
                let _conn = TcpStream::connect((from, tcp.local_addr().unwrap().port())).await;
                let got = timeout(wait, tcp.accept()).await;
                assert_eq!(got.is_ok(), heard, "TCP {from} → {ip}");
                let app = UdpSocket::bind((from, 0)).await.unwrap();
                app.send_to(b"hi", (from, udp.local_addr().unwrap().port())).await.unwrap();
                let got = timeout(wait, udp.recv_from(&mut [0; 9])).await;
                assert_eq!(got.is_ok(), heard, "UDP {from} → {ip}");
            }
        }
    }
}
