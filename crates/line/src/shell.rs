//! 加密层上下两端的壳：把读写凑成整块，少叫几次系统；顺便记下连接的脉搏。
//!
//! 管：`Below`（加密层下面，直接碰底下的连接）、`Above`（加密层上面）、`Tracked`（只记脉搏）。
//! 不管：脉搏说明什么、要不要换连接（在 `pulse` 和 `h2pool`）。

use std::io::{self, IoSlice, Write};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use pool::{Buf, Held, Wire};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::Dial;
use crate::pulse::Pulse;

/// 一条 TLS 加密记录最多装这么多内容（RFC 8446 第 5.1 节）。
const RECORD: usize = 16 * 1024;

/// 加密层下面一层：一次多收一些，不然每条 TLS 记录都要向系统要两次（先要五字节的头）。
pub struct Below {
    wire: Wire,
    /// 收到了，加密层还没取走的。空了就不占缓冲。
    held: Held,
    pulse: Option<Arc<Pulse>>,
}

impl Below {
    pub fn new(wire: Wire, pulse: Option<Arc<Pulse>>) -> Self {
        Self { wire, held: Held::default(), pulse }
    }

    /// 加上脉搏，还盯着发出去的有没有确认。
    pub fn watched(wire: Wire, pulse: Arc<Pulse>, dial: &dyn Dial) -> Self {
        watch(&pulse, &wire, dial);
        Self::new(wire, Some(pulse))
    }
}

/// 盯着这条连接发出去的有没有确认。穿过别的线路的问不到，就不盯。
pub fn watch(pulse: &Pulse, wire: &Wire, dial: &dyn Dial) {
    pulse.follow(wire.tcp().and_then(|tcp| dial.backlog(tcp)));
}

impl Drop for Below {
    fn drop(&mut self) {
        // 里面的连接是在这之后才关的，所以不会问到别人头上。
        if let Some(pulse) = &self.pulse {
            pulse.follow(None);
        }
    }
}

impl AsyncRead for Below {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = &mut *self;
        if me.held.is_empty() {
            let mut room = ReadBuf::new(me.held.room());
            let polled = Pin::new(&mut me.wire).poll_read(cx, &mut room);
            let n = room.filled().len();
            me.held.fill(n);
            me.held.release_if_empty();
            ready!(polled)?;
            if let Some(pulse) = &me.pulse {
                pulse.got();
            }
        }
        let n = me.held.len().min(out.remaining());
        out.put_slice(me.held.data().get(..n).unwrap_or_default());
        me.held.eat(n);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Below {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if let Some(pulse) = &self.pulse {
            pulse.writing();
        }
        let n = ready!(Pin::new(&mut self.wire).poll_write(cx, data))?;
        if let Some(pulse) = &self.pulse {
            pulse.wrote(n);
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.wire).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.wire).poll_shutdown(cx)
    }
}

/// 给本身已经有收缓冲的流（如 REALITY `TlsStream`）挂上脉搏统计。
pub struct Tracked<S> {
    inner: S,
    pulse: Arc<Pulse>,
}

impl<S> Tracked<S> {
    pub fn new(inner: S, pulse: Arc<Pulse>) -> Self {
        Self { inner, pulse }
    }
}

impl<S> Drop for Tracked<S> {
    fn drop(&mut self) {
        self.pulse.follow(None);
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Tracked<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = out.filled().len();
        ready!(Pin::new(&mut self.inner).poll_read(cx, out))?;
        if out.filled().len() > before {
            self.pulse.got();
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Tracked<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        // 这里数的是加密以前的字节，比系统看到的少一点：只会晚一点看出有进展，不会看错。
        self.pulse.writing();
        let n = ready!(Pin::new(&mut self.inner).poll_write(cx, data))?;
        self.pulse.wrote(n);
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// 加密层上面一层：把 HTTP/2 的帧头和内容凑进同一条加密记录。
pub struct Above<S> {
    inner: S,
    /// 底层返回 Pending（如 BoringSSL 的 WANT_WRITE）时暂留原缓冲和长度，
    /// 下次重试交回同一块地址和长度，避免触发 `SSL_R_BAD_WRITE_RETRY`；发完立刻还给缓冲池。
    pending: Option<(Buf, usize)>,
}

impl<S> Above<S> {
    pub fn new(inner: S) -> Self {
        Self { inner, pending: None }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Above<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, out)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Above<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, data)
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        pieces: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let me = &mut *self;
        if let Some((record, used)) = &me.pending {
            let slice = record.get(..*used).unwrap_or_default();
            let res = ready!(Pin::new(&mut me.inner).poll_write(cx, slice));
            me.pending = None;
            return Poll::Ready(res);
        }
        let mut record = Buf::record();
        let mut free = record.get_mut(..RECORD).unwrap_or_default();
        let room = free.len();
        for piece in pieces {
            let _ = free.write(piece);
        }
        let used = room - free.len();
        if used == 0 {
            return Poll::Ready(Ok(0));
        }
        let slice = record.get(..used).unwrap_or_default();
        match Pin::new(&mut me.inner).poll_write(cx, slice) {
            Poll::Pending => {
                me.pending = Some((record, used));
                Poll::Pending
            }
            Poll::Ready(res) => Poll::Ready(res),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
