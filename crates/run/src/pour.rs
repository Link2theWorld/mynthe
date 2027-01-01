//! 让系统在两个套接字之间直接倒数据，不经过我们的内存。只有 Linux 有这一手（`splice`）。
//!
//! 管：认出两头是不是都只剩原样字节，开一根管子，从一头倒进去、另一头倒出来。
//! 不管：什么时候开始搬、什么时候收尾（在 `relay`）。

use std::any::Any;
use std::io;
use std::os::fd::OwnedFd;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, ready};

use pool::{Bare, Stream};
use rustix::pipe::{PipeFlags, SpliceFlags, fcntl_setpipe_size, pipe_with, splice};
use tokio::io::Interest;
use tokio::net::TcpStream;

/// 管子开多大。不带特权的程序最多能开 1 MB，大家合起来也有上限，开不了大的就用默认的。
const SIZE: usize = 256 << 10;

/// 倒空了的管子留几根接着用：数据一阵一阵地来，每次都开关一遍要多四次系统调用。
const KEEP: usize = 32;

static SHELF: Mutex<Vec<Pipe>> = Mutex::new(Vec::new());

/// 先出口，后入口。
type Pipe = (OwnedFd, OwnedFd);

fn shelf() -> MutexGuard<'static, Vec<Pipe>> {
    SHELF.lock().unwrap_or_else(PoisonError::into_inner)
}

/// 闲下来了，留着的都关掉。由 `run` 定时调用。
pub(crate) fn trim() {
    drop(std::mem::take(&mut *shelf()));
}

/// 这条连接哪个方向只剩套接字里的原样字节。
pub(crate) fn bare(conn: &dyn Any) -> Bare<'_> {
    if let Some(boxed) = conn.downcast_ref::<Stream>() {
        return bare((**boxed).as_any());
    }
    if let Some(tcp) = conn.downcast_ref::<TcpStream>() {
        return Bare { read: Some(tcp), write: Some(tcp) };
    }
    #[cfg(feature = "server")]
    if let Some(bare) = serve::bare(conn) {
        return bare;
    }
    line::bare(conn).unwrap_or_default()
}

/// 一根管子，和里面还有多少没倒出去。
#[derive(Default)]
pub(crate) struct Pour {
    pipe: Option<Pipe>,
    inside: usize,
}

impl Pour {
    /// 一直倒到 `from` 说完了。等不到数据的时候不留着管子。
    pub fn poll(
        &mut self,
        cx: &mut Context<'_>,
        from: &TcpStream,
        to: &TcpStream,
        count: &dyn Fn(usize),
    ) -> Poll<io::Result<()>> {
        let flags = SpliceFlags::MOVE | SpliceFlags::NONBLOCK;
        loop {
            if self.inside > 0 {
                let Some((out, _)) = &self.pipe else { return Poll::Ready(Ok(())) };
                ready!(to.poll_write_ready(cx))?;
                let more = || Ok(splice(out, None, to, None, self.inside, flags)?);
                match to.try_io(Interest::WRITABLE, more) {
                    Ok(0) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                    Ok(n) => {
                        self.inside = self.inside.saturating_sub(n);
                        count(n);
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(e) => return Poll::Ready(Err(e)),
                }
                continue;
            }
            match from.poll_read_ready(cx) {
                Poll::Ready(ready) => ready?,
                Poll::Pending => {
                    self.put_back();
                    return Poll::Pending;
                }
            }
            let (_, into) = match &mut self.pipe {
                Some(pipe) => pipe,
                none => {
                    let used = shelf().pop();
                    none.insert(match used {
                        Some(pipe) => pipe,
                        None => open()?,
                    })
                }
            };
            let more = || Ok(splice(from, None, &*into, None, SIZE, flags)?);
            match from.try_io(Interest::READABLE, more) {
                Ok(0) => {
                    self.put_back();
                    return Poll::Ready(Ok(()));
                }
                Ok(n) => self.inside = n,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
    }
}

impl Pour {
    /// 只还倒空了的：里面还有东西的不能给别的连接用，连接断了就一起关掉。
    fn put_back(&mut self) {
        let Some(pipe) = self.pipe.take() else { return };
        let mut shelf = shelf();
        if self.inside == 0 && shelf.len() < KEEP {
            shelf.push(pipe);
        }
    }
}

fn open() -> io::Result<Pipe> {
    let (out, into) = pipe_with(PipeFlags::CLOEXEC | PipeFlags::NONBLOCK)?;
    let _ = fcntl_setpipe_size(&into, SIZE);
    Ok((out, into))
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::time::sleep;

    use super::*;
    use crate::flows::Meter;
    use crate::relay::relay;

    async fn pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let near = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
        (near, listener.accept().await.unwrap().0)
    }

    fn pattern(from: usize, len: usize) -> Vec<u8> {
        (from..from + len).map(|i| (i ^ i >> 8 ^ i >> 16) as u8).collect()
    }

    /// 两个方向各倒几十兆，一边读得慢，一边先说完：一个字都不能错，数目也要对。
    #[tokio::test]
    async fn pours_both_ways_without_a_slip() {
        const UP: usize = 30 << 20;
        const DOWN: usize = 50 << 20;
        let ((mut app, near), (far, mut site)) = (pair().await, pair().await);
        assert!(bare(&near).read.is_some() && bare(&far).write.is_some());
        let busy = tokio::spawn(async move {
            let meter = Meter::default();
            let how = relay(near, Box::new(far) as Stream, b"first", &meter, true).await;
            (how.unwrap(), meter.read())
        });
        let app_side = async {
            let (mut r, mut w) = app.split();
            let send = async {
                for at in (0..UP).step_by(1 << 20) {
                    w.write_all(&pattern(at, 1 << 20)).await.unwrap();
                }
                w.shutdown().await.unwrap();
            };
            let receive = async {
                let (mut got, mut room) = (0, vec![0; 300_000]);
                loop {
                    let n = r.read(&mut room).await.unwrap();
                    if n == 0 {
                        return got;
                    }
                    assert!(room[..n] == pattern(got, n), "第 {got} 个字附近不对");
                    got += n;
                    if got % 7 == 0 {
                        sleep(Duration::from_millis(1)).await;
                    }
                }
            };
            tokio::join!(send, receive).1
        };
        let site_side = async {
            let mut got = Vec::new();
            let (mut r, mut w) = site.split();
            let send = async {
                for at in (0..DOWN).step_by(1 << 20) {
                    w.write_all(&pattern(at, 1 << 20)).await.unwrap();
                }
            };
            let (_, n) = tokio::join!(send, r.read_to_end(&mut got));
            assert_eq!((n.unwrap(), &got[..5]), (UP + 5, &b"first"[..]));
            assert!(got[5..] == pattern(0, UP), "上行内容不对");
            w.shutdown().await.unwrap();
        };
        let (got, ()) = tokio::join!(app_side, site_side);
        assert_eq!(got, DOWN);
        let (how, moved) = busy.await.unwrap();
        assert_eq!((moved.up, moved.down), (UP as u64 + 5, DOWN as u64));
        assert_eq!(how, crate::flows::How::Finished);
    }

    /// 等不到数据的时候不留着管子。
    #[tokio::test]
    async fn idle_connections_hold_no_pipe() {
        let ((mut app, near), (far, mut site)) = (pair().await, pair().await);
        let mut pour = Pour::default();
        app.write_all(b"hello").await.unwrap();
        near.readable().await.unwrap();
        let once = std::future::poll_fn(|cx| {
            assert!(pour.poll(cx, &near, &far, &|_| {}).is_pending());
            Poll::Ready(())
        });
        once.await;
        assert!(pour.pipe.is_none() && pour.inside == 0);
        let mut got = [0; 5];
        site.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"hello");
    }
}
