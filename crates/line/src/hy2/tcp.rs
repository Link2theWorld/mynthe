//! 一条连接，占用 QUIC 里的一条流。
//!
//! 请求和第一批数据一起发；服务器的回应到第一次读的时候才看。

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use bytes::{Buf, Bytes};
use quinn::{RecvStream, SendStream};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::wire;
use crate::LineError;
use crate::quic::Conn;

pub struct HyStream {
    send: SendStream,
    recv: RecvStream,
    /// 还没发完的请求。
    request: Bytes,
    /// 服务器的回应还没收全时，收到的都在这里。
    reply: Option<Vec<u8>>,
    /// 和回应一起到的、目标发来的内容。
    early: Bytes,
    /// 还有流在用，底层连接就不能因为“没人用”被关掉。
    _conn: Arc<Conn>,
}

impl HyStream {
    pub fn new((send, recv): (SendStream, RecvStream), request: Vec<u8>, conn: Arc<Conn>) -> Self {
        let (request, reply, early) = (request.into(), Some(Vec::new()), Bytes::new());
        Self { send, recv, request, reply, early, _conn: conn }
    }

    fn poll_request(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.request.is_empty() {
            let sent = ready!(Pin::new(&mut self.send).poll_write(cx, &self.request));
            self.request.advance(sent.map_err(lost)?);
        }
        Poll::Ready(Ok(()))
    }

    fn poll_reply(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while let Some(seen) = &mut self.reply {
            let mut room = [0; 1024];
            let mut room = ReadBuf::new(&mut room);
            ready!(self.recv.poll_read_buf(cx, &mut room)).map_err(lost)?;
            if room.filled().is_empty() {
                return Poll::Ready(Err(LineError::Closed.into()));
            }
            seen.extend_from_slice(room.filled());
            if let Some(reply) = wire::reply(seen)? {
                if !reply.ok {
                    return Poll::Ready(Err(LineError::Target.into()));
                }
                self.early = Bytes::from(std::mem::take(seen)).split_off(reply.size);
                self.reply = None;
            }
        }
        Poll::Ready(Ok(()))
    }
}

fn lost<E>(_: E) -> io::Error {
    LineError::Closed.into()
}

impl AsyncRead for HyStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        ready!(me.poll_reply(cx))?;
        if me.early.is_empty() {
            return me.recv.poll_read_buf(cx, out).map_err(lost);
        }
        let part = me.early.split_to(me.early.len().min(out.remaining()));
        out.put_slice(&part);
        if me.early.is_empty() {
            me.early = Bytes::new(); // 收回应时用的那块可以还了
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for HyStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let me = self.get_mut();
        ready!(me.poll_request(cx))?;
        Pin::new(&mut me.send).poll_write(cx, data).map_err(lost)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().poll_request(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // 官方服务端只要有一边说完就整条关掉，对方还没说完的就收不到了。
        // 所以先不说，等整条丢掉的时候再说：`SendStream` 丢掉时会自己补上。
        self.poll_flush(cx)
    }
}
