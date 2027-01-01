//! 双向原样转发：给后备网站（`cover`）的回落连接用。
//!
//! 管：把已经读出来的开头字节原样送过去，再两边对接搬运，保留半关闭和空闲释放缓冲。
//! 不管：怎么拨号、什么时候触发回落。

use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use pool::Buf;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::time::{Instant, sleep_until};

/// 一边说完之后，另一边这么久再无动静就收尾，免得半开连接一直占着名额。
const LINGER: Duration = Duration::from_secs(120);

/// 先把 `first` 原样写给 `cover`，再在 `client` 和 `cover` 之间双向搬数据。
/// 空闲时立刻把 `pool::Buf` 归还，不攥着大缓冲。
pub async fn splice<A, B>(mut client: A, mut cover: B, first: &[u8])
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    if !first.is_empty() && (cover.write_all(first).await.is_err() || cover.flush().await.is_err())
    {
        return;
    }
    let (mut to_cover, mut to_client) = (Half::default(), Half::default());
    let mut moved: u64 = 0;
    let mut quiet_since = Instant::now();
    loop {
        let before = moved;
        let closing = to_cover.done || to_client.done;
        let step = poll_fn(|cx| {
            let a = to_cover.poll(cx, &mut client, &mut cover, &mut moved)?;
            let b = to_client.poll(cx, &mut cover, &mut client, &mut moved)?;
            let half_done = !closing && (to_cover.done || to_client.done);
            if (a.is_ready() && b.is_ready()) || half_done {
                Poll::Ready(io::Result::Ok(()))
            } else {
                Poll::Pending
            }
        });
        let result = if closing {
            tokio::select! {
                r = step => r,
                () = sleep_until(quiet_since + LINGER) => Ok(()),
            }
        } else {
            step.await
        };
        if result.is_err() || (to_cover.done && to_client.done) {
            return;
        }
        if closing && before == moved {
            return;
        }
        // 刚开始收尾，或者等的时候还有动静：从现在重新数。
        quiet_since = Instant::now();
    }
}

#[derive(Default)]
struct Half {
    buf: Option<Buf>,
    start: usize,
    end: usize,
    eof: bool,
    done: bool,
    unflushed: bool,
}

impl Half {
    fn poll<R, W>(
        &mut self,
        cx: &mut Context<'_>,
        from: &mut R,
        to: &mut W,
        moved: &mut u64,
    ) -> Poll<io::Result<()>>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        while !self.done {
            if self.start < self.end {
                let data = self.buf.as_ref().and_then(|b| b.get(self.start..self.end));
                let n = ready!(Pin::new(&mut *to).poll_write(cx, data.unwrap_or(&[])))?;
                if n == 0 {
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                self.start += n;
                *moved = moved.wrapping_add(n as u64);
                self.unflushed = true;
                continue;
            }
            if self.eof {
                self.buf = None;
                ready!(Pin::new(&mut *to).poll_shutdown(cx))?;
                self.done = true;
                break;
            }
            let buf = self.buf.get_or_insert_with(Buf::large);
            let mut room = ReadBuf::new(buf);
            match Pin::new(&mut *from).poll_read(cx, &mut room) {
                Poll::Ready(res) => {
                    res?;
                    (self.start, self.end) = (0, room.filled().len());
                    self.eof = self.end == 0;
                }
                Poll::Pending => {
                    self.buf = None;
                    if self.unflushed {
                        ready!(Pin::new(&mut *to).poll_flush(cx))?;
                        self.unflushed = false;
                    }
                    return Poll::Pending;
                }
            }
        }
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, duplex};
    use tokio::time::sleep;

    use super::*;

    /// 开了很久才说完的，也从说完的时候数起；对面还在断断续续地说，再久也不许断。
    #[tokio::test(start_paused = true)]
    async fn late_goodbyes_still_get_the_whole_answer() {
        let (mut client, near) = duplex(1024);
        let (far, mut cover) = duplex(1024);
        let busy = tokio::spawn(splice(near, far, b""));
        sleep(3 * LINGER).await;
        client.shutdown().await.unwrap();
        assert_eq!(cover.read(&mut [0; 1]).await.unwrap(), 0);
        for _ in 0..5 {
            sleep(LINGER * 3 / 4).await;
            cover.write_all(b"x").await.unwrap();
            client.read_exact(&mut [0; 1]).await.unwrap();
        }
        // 真没有动静了才断。
        let since = Instant::now();
        busy.await.unwrap();
        assert!(since.elapsed() >= LINGER && since.elapsed() <= 2 * LINGER);
    }
}
