//! Naive 服务端的单条 `CONNECT` 代理流：按协商结果加去填充、把背压传到底、空闲时不攥缓冲。
//!
//! 管：复用 `line::parts::naive::padding` 做前八块加去填充、`Answer` 就绪后交接 `h2::SendStream`、
//! 读走多少字节才放开多少 HTTP/2 流控窗口。
//! 不管：TLS 握手、认证、HTTP/2 连接调度。

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use bytes::{Buf, Bytes};
use h2::{Reason, RecvStream, SendStream};
use line::parts::naive::padding::{HEAD, Mode, Pad, Unpad};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::oneshot;

/// 单次写出的最大载荷：加上 HTTP/2 九字节帧头正好落进一条 16 KiB TLS 记录。
const CHUNK: usize = 16 * 1024 - 9;

enum SendHalf {
    /// 正在等 `Answer` 把 200 回应头写完再交接 `SendStream`。
    Pending(oneshot::Receiver<SendStream<Bytes>>),
    Open(SendStream<Bytes>),
    Closed,
}

/// 交给 `inbox` 的 Naive 代理流。
pub struct NaiveServerStream {
    recv: RecvStream,
    held: Bytes,
    unpad: Unpad,
    pad: Pad,
    send: SendHalf,
    ended: bool,
    read_eof: bool,
    failed: bool,
}

impl NaiveServerStream {
    pub fn new(
        recv: RecvStream,
        mode: Mode,
        send_rx: oneshot::Receiver<SendStream<Bytes>>,
    ) -> Self {
        Self {
            recv,
            held: Bytes::new(),
            unpad: Unpad::new(mode),
            pad: Pad::new(mode),
            send: SendHalf::Pending(send_rx),
            ended: false,
            read_eof: false,
            failed: false,
        }
    }

    fn poll_send_half(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<&mut SendStream<Bytes>>> {
        if let SendHalf::Pending(rx) = &mut self.send {
            match ready!(Pin::new(rx).poll(cx)) {
                Ok(stream) => self.send = SendHalf::Open(stream),
                Err(_) => {
                    self.send = SendHalf::Closed;
                    self.failed = true;
                    return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
                }
            }
        }
        match &mut self.send {
            SendHalf::Open(stream) => Poll::Ready(Ok(stream)),
            _ => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
        }
    }

    fn poll_window(
        send: &mut SendStream<Bytes>,
        cx: &mut Context<'_>,
        least: usize,
        most: usize,
    ) -> Poll<io::Result<usize>> {
        send.reserve_capacity(most);
        loop {
            let room = send.capacity();
            if room >= least {
                return Poll::Ready(Ok(room.min(most)));
            }
            match ready!(send.poll_capacity(cx)) {
                Some(Ok(_)) => {}
                Some(Err(_)) | None => return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
            }
        }
    }
}

impl AsyncRead for NaiveServerStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = &mut *self;
        if me.failed {
            return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()));
        }
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let before = out.filled().len();
        while out.remaining() > 0 {
            if !me.held.is_empty() {
                let used = me.unpad.read(&me.held, out);
                // 只有被上层真正取走的字节才归还 HTTP/2 流控窗口，实现端到端背压。
                let _ = me.recv.flow_control().release_capacity(used);
                me.held.advance(used);
                if me.held.is_empty() {
                    me.held = Bytes::new();
                }
                continue;
            }
            if me.read_eof {
                break;
            }
            let got = out.filled().len() > before;
            match me.recv.poll_data(cx) {
                Poll::Ready(Some(Ok(data))) => {
                    me.held = data;
                    continue;
                }
                Poll::Ready(None) if me.unpad.between_blocks() => {
                    me.read_eof = true;
                    break;
                }
                Poll::Pending if got => break,
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(Err(_))) | Poll::Ready(None) => {
                    me.failed = true;
                    return if got {
                        Poll::Ready(Ok(()))
                    } else {
                        Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()))
                    };
                }
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for NaiveServerStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let me = &mut *self;
        if me.failed || me.ended {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let pad_active = me.pad.active();
        if !pad_active {
            let send = ready!(me.poll_send_half(cx))?;
            let room = ready!(Self::poll_window(send, cx, 1, data.len().min(CHUNK)))?;
            let piece = data.get(..room).unwrap_or(data);
            return send
                .send_data(Bytes::copy_from_slice(piece), false)
                .map(|()| piece.len())
                .map_err(|_| io::ErrorKind::BrokenPipe.into())
                .into();
        }
        let mut padding = [0u8; 1];
        if hello::random(&mut padding).is_err() {
            me.failed = true;
            return Poll::Ready(Err(io::ErrorKind::Other.into()));
        }
        let extra = HEAD + usize::from(padding[0]);
        let most = (data.len() + extra).min(CHUNK);
        let mut pad = me.pad;
        let send = ready!(me.poll_send_half(cx))?;
        let room = ready!(Self::poll_window(send, cx, extra + 1, most))?;
        let piece = data.get(..room - extra).unwrap_or(data);
        let Ok(block) = pad.block(piece, padding[0]) else {
            me.failed = true;
            return Poll::Ready(Err(io::ErrorKind::InvalidData.into()));
        };
        let res = send.send_data(block.into(), false);
        me.pad = pad;
        res.map(|()| piece.len()).map_err(|_| io::ErrorKind::BrokenPipe.into()).into()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let _ = ready!(self.poll_send_half(cx))?;
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.ended {
            let send = ready!(self.poll_send_half(cx))?;
            let _ = send.send_data(Bytes::new(), true);
            self.ended = true;
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for NaiveServerStream {
    fn drop(&mut self) {
        if !(self.ended && self.read_eof)
            && let SendHalf::Open(send) = &mut self.send
        {
            send.send_reset(Reason::CANCEL);
        }
    }
}
