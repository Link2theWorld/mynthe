//! Trojan 的 TCP 流：把请求头攒着，和首批内容合在同一个包里发出去，之后零开销透传。
//!
//! 管：首包合并、收到 `poll_flush` 时把还没发的请求头单独送出去。
//! 不管：加解密和传输（都在底层 `Stream` 里）。

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::Stream;

/// 首包上限（16 KB），正好装进一条 TLS 记录。
const FIRST_PACKET: usize = 16 * 1024;

pub struct TrojanStream {
    io: Stream,
    /// 还没发出去的请求头。
    head: Vec<u8>,
    /// 正在发送的首包（请求头 + 首批数据），发完清空释放。
    out: Vec<u8>,
    out_at: usize,
}

impl TrojanStream {
    pub fn new(io: Stream, head: Vec<u8>) -> Self {
        Self { io, head, out: Vec::new(), out_at: 0 }
    }

    fn poll_drain_out(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.out_at < self.out.len() {
            let slice = self.out.get(self.out_at..).unwrap_or(&[]);
            let n = ready!(Pin::new(&mut self.io).poll_write(cx, slice))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.out_at += n;
        }
        if !self.out.is_empty() {
            self.out = Vec::new();
            self.out_at = 0;
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for TrojanStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, out)
    }
}

impl AsyncWrite for TrojanStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let me = &mut *self;
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        ready!(me.poll_drain_out(cx))?;
        if !me.head.is_empty() {
            let room = FIRST_PACKET.saturating_sub(me.head.len()).max(1);
            let take = data.len().min(room);
            let mut packet = std::mem::take(&mut me.head);
            packet.extend_from_slice(data.get(..take).unwrap_or(data));
            me.out = packet;
            me.out_at = 0;
            if let Poll::Ready(Err(e)) = me.poll_drain_out(cx) {
                return Poll::Ready(Err(e));
            }
            return Poll::Ready(Ok(take));
        }
        Pin::new(&mut me.io).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let me = &mut *self;
        if !me.head.is_empty() {
            me.out = std::mem::take(&mut me.head);
            me.out_at = 0;
        }
        ready!(me.poll_drain_out(cx))?;
        Pin::new(&mut me.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.as_mut().poll_flush(cx))?;
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}
