//! 在本机程序和线路之间搬数据。
//!
//! 等不到数据时把缓冲还回去，所以空闲的连接几乎不占内存。

use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use line::Stream;
use pool::Buf;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::time::{Instant, sleep_until, timeout};

use crate::flows::{How, Meter};

/// 等程序说第一句话，好和请求头一起发，省一个包。等不到就先把请求头发出去：
/// 有的服务器要它先开口。
const FIRST_WORD: Duration = Duration::from_millis(50);
/// 一边已经说完，另一边这么久没有动静就断开，免得留下半条连接。
pub const LINGER: Duration = Duration::from_secs(120);
/// 本机程序说完了，但这条线路没法告诉对面：多半是程序已经走了，对面却不知道，不会自己断。
/// 官方程序在这种时候当场就断；留一会儿是给先说完、再等回答的那种程序的。
pub const BRIEF: Duration = Duration::from_secs(10);

/// 先把 `first` 发给目标，再一直搬到两边都说完，或者出错。
/// 返回结束方式，不给热路径加任何额外的原子操作或计时。
pub async fn relay<A: AsyncRead + AsyncWrite + Unpin + 'static>(
    mut app: A,
    mut line: Stream,
    first: &[u8],
    meter: &Meter,
    tells_end: bool,
) -> io::Result<How> {
    if !first.is_empty() {
        line.write_all(first).await?;
        line.flush().await?;
        meter.up(first.len());
    }
    let (mut up, mut down) = (Half::default(), Half::default());
    if first.is_empty() {
        let spoke = poll_fn(|cx| {
            let done = up.poll(cx, &mut app, &mut line, &|n| meter.up(n))?;
            let spoke = done.is_ready() || meter.read().up > 0;
            if spoke { Poll::Ready(io::Result::Ok(())) } else { Poll::Pending }
        });
        match timeout(FIRST_WORD, spoke).await {
            Ok(spoke) => spoke?,
            Err(_) => line.flush().await?,
        }
    }
    let mut quiet_since = Instant::now();
    loop {
        let before = meter.read();
        let closing = up.done || down.done;
        let patience = if up.done && !tells_end { BRIEF } else { LINGER };
        let step = poll_fn(|cx| {
            // 两个方向都要推一把，不能因为一边在等就不管另一边。
            let a = match up.poll(cx, &mut app, &mut line, &|n| meter.up(n)) {
                Poll::Ready(Err(e)) if down.done && is_peer_closed(&e) => {
                    return Poll::Ready(Ok(Some(How::Remote)));
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => Poll::Ready(()),
                Poll::Pending => Poll::Pending,
            };
            let b = match down.poll(cx, &mut line, &mut app, &|n| meter.down(n)) {
                Poll::Ready(Err(e)) if up.done && is_peer_closed(&e) => {
                    return Poll::Ready(Ok(Some(How::Local)));
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => Poll::Ready(()),
                Poll::Pending => Poll::Pending,
            };
            if a.is_ready() && b.is_ready() {
                return Poll::Ready(Ok(Some(How::Finished)));
            }
            if !closing && (up.done || down.done) { Poll::Ready(Ok(None)) } else { Poll::Pending }
        });
        let ended = if closing {
            tokio::select! {
                r = step => r?,
                () = sleep_until(quiet_since + patience) => None,
            }
        } else {
            step.await?
        };
        if let Some(how) = ended {
            return Ok(how);
        }
        if closing && before == meter.read() {
            return Ok(if up.done { How::Local } else { How::Remote }); // 等到头了也没有动静
        }
        // 刚开始收尾，或者等的时候还有动静：从现在重新数。
        quiet_since = Instant::now();
    }
}

/// 一端先关后，另一端继续写或 `shutdown` 报出的常见对端关闭错误。
fn is_peer_closed(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset | io::ErrorKind::NotConnected
    )
}

/// 一个方向。
#[derive(Default)]
struct Half {
    buf: Option<Buf>,
    start: usize,
    end: usize,
    /// 对方说完了。
    eof: bool,
    /// 已经转告另一边说完了。
    done: bool,
    unflushed: bool,
    #[cfg(target_os = "linux")]
    pour: crate::pour::Pour,
}

impl Half {
    fn poll<R, W>(
        &mut self,
        cx: &mut Context<'_>,
        from: &mut R,
        to: &mut W,
        count: &dyn Fn(usize),
    ) -> Poll<io::Result<()>>
    where
        R: AsyncRead + Unpin + 'static,
        W: AsyncWrite + Unpin + 'static,
    {
        while !self.done {
            if self.start < self.end {
                let data = self.buf.as_ref().and_then(|b| b.get(self.start..self.end));
                let n = ready!(Pin::new(&mut *to).poll_write(cx, data.unwrap_or(&[])))?;
                if n == 0 {
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                self.start += n;
                count(n);
                self.unflushed = true;
                continue;
            }
            if self.eof {
                self.buf = None;
                ready!(Pin::new(&mut *to).poll_shutdown(cx))?;
                self.done = true;
                break;
            }
            #[cfg(target_os = "linux")]
            if let Some(source) = crate::pour::bare(from).read
                && let Some(sink) = crate::pour::bare(to).write
            {
                self.buf = None;
                ready!(self.pour.poll(cx, source, sink, count))?;
                self.eof = true;
                continue;
            }
            let buf = self.buf.get_or_insert_with(Buf::large);
            let mut room = ReadBuf::new(buf);
            match Pin::new(&mut *from).poll_read(cx, &mut room) {
                Poll::Ready(result) => {
                    result?;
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
