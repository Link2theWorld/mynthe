//! 去一台服务器的数据报口子：自己的套接字，或者从另一条线路里穿过去。
//!
//! 管：`UdpWire`（两种口子一样的用法）、`Through`（在后台开好前一条线路的通道，来回搬数据报）。
//! 不管：前一条是哪条线路、怎么开（由 `run` 给）。

use std::future::poll_fn;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, ready};

use bytes::Bytes;
use model::Dest;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::task::AbortHandle;

use crate::{BoxFuture, Datagrams};

/// 等着发出去的最多攒几个。满了要等，QUIC 才知道该慢下来。
const OUT: usize = 256;
/// 收到了还没取走的最多攒几个，再多就丢：要装得下一条快的连接的整个窗口。
const BACK: usize = 2048;

pub enum UdpWire {
    /// 自己的套接字，和它发去的地方。
    Own(UdpSocket, SocketAddr),
    Over(Through),
}

/// 开好了的前一条线路的通道，和这条线路的服务器在它那里怎么写。
pub type Front = (Arc<dyn Datagrams>, Dest);

/// 从另一条线路里穿过去的数据报口子。建的时候不用等，第一批数据报会等通道开好再走。
/// 前一条线路断了，读和写就都报错。
pub struct Through {
    out: mpsc::Sender<Bytes>,
    back: Mutex<Back>,
    work: AbortHandle,
}

struct Back {
    queue: mpsc::Receiver<Bytes>,
    /// 看过一眼、还没取走的。
    next: Option<Bytes>,
}

impl Drop for Through {
    fn drop(&mut self) {
        self.work.abort();
    }
}

fn gone() -> io::Error {
    io::ErrorKind::BrokenPipe.into()
}

impl Through {
    pub fn new(open: BoxFuture<'static, io::Result<Front>>) -> Self {
        let (out, sending) = mpsc::channel(OUT);
        let (got, queue) = mpsc::channel(BACK);
        let work = tokio::spawn(carry(open, sending, got)).abort_handle();
        Self { out, back: Mutex::new(Back { queue, next: None }), work }
    }

    fn back(&self) -> MutexGuard<'_, Back> {
        self.back.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// 等到有地方放下一个要发的。
    pub fn room(&self) -> impl Future<Output = io::Result<()>> + Send + Sync + 'static {
        let out = self.out.clone();
        async move { out.reserve().await.map(drop).map_err(|_| gone()) }
    }

    pub fn try_send(&self, data: &[u8]) -> io::Result<()> {
        let slot = self.out.try_reserve().map_err(|e| match e {
            mpsc::error::TrySendError::Full(()) => io::ErrorKind::WouldBlock.into(),
            mpsc::error::TrySendError::Closed(()) => gone(),
        })?;
        slot.send(Bytes::copy_from_slice(data));
        Ok(())
    }

    pub fn poll_recv(&self, cx: &mut Context<'_>) -> Poll<io::Result<Bytes>> {
        let mut back = self.back();
        if let Some(next) = back.next.take() {
            return Poll::Ready(Ok(next));
        }
        back.queue.poll_recv(cx).map(|got| got.ok_or_else(gone))
    }

    pub async fn recv(&self) -> io::Result<Bytes> {
        poll_fn(|cx| self.poll_recv(cx)).await
    }

    fn poll_readable(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let got = ready!(self.poll_recv(cx))?;
        self.back().next = Some(got);
        Poll::Ready(Ok(()))
    }
}

/// 两个方向各搬各的，有一头断了就都停。
async fn carry(
    open: BoxFuture<'static, io::Result<Front>>,
    mut out: mpsc::Receiver<Bytes>,
    back: mpsc::Sender<Bytes>,
) {
    let Ok((channel, to)) = open.await else { return };
    let send = async {
        while let Some(data) = out.recv().await {
            if channel.send(&to, data).await.is_err() {
                return;
            }
        }
    };
    let recv = async {
        while let Ok((from, data)) = channel.recv().await {
            // 有的线路报回来的地址和我们问的写法不一样，只对端口。是不是真的，协议自己会核对。
            if from.port != to.port {
                continue;
            }
            // 来不及取就丢掉，和系统的收包缓冲满了一样。
            if let Err(mpsc::error::TrySendError::Closed(_)) = back.try_send(data) {
                return;
            }
        }
    };
    tokio::select! {
        () = send => {}
        () = recv => {}
    }
}

impl UdpWire {
    /// 等到可以发。发之前才借缓冲，不攥着等。
    pub async fn writable(&self) -> io::Result<()> {
        match self {
            Self::Own(socket, _) => socket.writable().await,
            Self::Over(through) => through.room().await,
        }
    }

    pub fn try_send(&self, data: &[u8]) -> io::Result<()> {
        match self {
            Self::Own(socket, to) => socket.try_send_to(data, *to).map(drop),
            Self::Over(through) => through.try_send(data),
        }
    }

    pub async fn readable(&self) -> io::Result<()> {
        match self {
            Self::Own(socket, _) => socket.readable().await,
            Self::Over(through) => poll_fn(|cx| through.poll_readable(cx)).await,
        }
    }

    /// 收一个服务器发来的。别处发来的扔掉，当作还没有。
    pub fn try_recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Own(socket, to) => {
                let (n, from) = socket.try_recv_from(buf)?;
                same(from, *to).then_some(n).ok_or_else(|| io::ErrorKind::WouldBlock.into())
            }
            Self::Over(through) => {
                let mut cx = Context::from_waker(std::task::Waker::noop());
                let Poll::Ready(got) = through.poll_recv(&mut cx) else {
                    return Err(io::ErrorKind::WouldBlock.into());
                };
                let got = got?;
                let n = got.len().min(buf.len());
                let room = buf.get_mut(..n).unwrap_or_default();
                room.copy_from_slice(got.get(..n).unwrap_or_default());
                Ok(n)
            }
        }
    }
}

fn same(a: SocketAddr, b: SocketAddr) -> bool {
    let plain = |ip: IpAddr| ip.to_canonical();
    a.port() == b.port() && plain(a.ip()) == plain(b.ip())
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use model::Host;
    use tokio::time::timeout;

    use super::*;
    use crate::LineError;

    /// 发什么回什么的通道。写着“断”的一来就断。
    struct Echo(mpsc::Sender<Bytes>, tokio::sync::Mutex<mpsc::Receiver<Bytes>>, Dest);

    impl Datagrams for Echo {
        fn send<'a>(&'a self, to: &'a Dest, data: Bytes) -> BoxFuture<'a, Result<(), LineError>> {
            assert_eq!(*to, self.2);
            Box::pin(async move { self.0.send(data).await.map_err(|_| LineError::Closed) })
        }

        fn recv(&self) -> BoxFuture<'_, Result<(Dest, Bytes), LineError>> {
            Box::pin(async move {
                let data = self.1.lock().await.recv().await.ok_or(LineError::Closed)?;
                if &*data == "断".as_bytes() {
                    return Err(LineError::Closed);
                }
                Ok((self.2.clone(), data))
            })
        }
    }

    fn through(wait: u64, fail: bool) -> UdpWire {
        UdpWire::Over(Through::new(Box::pin(async move {
            tokio::time::sleep(Duration::from_millis(wait)).await;
            if fail {
                return Err(io::ErrorKind::ConnectionRefused.into());
            }
            let (tx, rx) = mpsc::channel(8);
            let to = Dest::new(Host::parse("server.example").unwrap(), 443);
            Ok((Arc::new(Echo(tx, rx.into(), to.clone())) as Arc<dyn Datagrams>, to))
        })))
    }

    /// 通道还没开好就能发，开好了一个不少地过去，次序不变。
    #[tokio::test]
    async fn early_packets_wait_for_the_channel() {
        let wire = through(20, false);
        for n in 0u8..50 {
            wire.writable().await.unwrap();
            wire.try_send(&[n; 9]).unwrap();
        }
        let mut buf = [0; 64];
        for n in 0u8..50 {
            timeout(Duration::from_secs(5), wire.readable()).await.unwrap().unwrap();
            assert_eq!(wire.try_recv(&mut buf).unwrap(), 9);
            assert_eq!(buf[..9], [n; 9]);
        }
        assert_eq!(wire.try_recv(&mut buf).unwrap_err().kind(), io::ErrorKind::WouldBlock);
    }

    /// 前一条线路开不了或者断了，这边马上知道，不会一直等。
    #[tokio::test]
    async fn a_broken_front_is_told_at_once() {
        let wire = through(0, true);
        let told = timeout(Duration::from_secs(5), wire.readable()).await.unwrap();
        assert_eq!(told.unwrap_err().kind(), io::ErrorKind::BrokenPipe);
        assert!(wire.writable().await.is_err());

        let wire = through(0, false);
        wire.try_send("断".as_bytes()).unwrap();
        assert!(timeout(Duration::from_secs(5), wire.readable()).await.unwrap().is_err());
    }

    /// 发得太快时要等，不会越攒越多。
    #[tokio::test]
    async fn a_full_queue_says_wait() {
        let wire = through(60_000, false);
        let sent = (0..OUT + 5).take_while(|_| wire.try_send(b"x").is_ok()).count();
        assert_eq!(sent, OUT);
        assert!(timeout(Duration::from_millis(30), wire.writable()).await.is_err());
    }
}
