//! 认人时多读出来的那一截，还给后面读内容的。

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// 先给 `first`，再接着读 `io`。写的直接写进 `io`。
pub(crate) struct Ahead<S> {
    first: Vec<u8>,
    at: usize,
    io: S,
}

impl<S> Ahead<S> {
    pub fn new(first: Vec<u8>, io: S) -> Self {
        Self { first, at: 0, io }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Ahead<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = &mut *self;
        let Some(rest) = me.first.get(me.at..).filter(|rest| !rest.is_empty()) else {
            return Pin::new(&mut me.io).poll_read(cx, out);
        };
        let n = rest.len().min(out.remaining());
        out.put_slice(rest.get(..n).unwrap_or(rest));
        me.at += n;
        if me.at == me.first.len() {
            (me.first, me.at) = (Vec::new(), 0);
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Ahead<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}
