//! 走 QUIC 的 Naive：同样的 `CONNECT` 和填充，放在 HTTP/3 里。
//!
//! 管：一条 `CONNECT` 流。自己不留缓冲，只有正在发的那一小块。
//! 不管：底下的连接（在 `crate::quic`）、分帧（在 `three`）。

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker, ready};

use model::Dest;
use quinn::SendStream;
use three::qpack::Field;
use three::{Call, Frames, ThreeError, abandon, data_head};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::head::{Card, padding_mode};
use super::padding::{HEAD, Mode, Pad, Unpad};
use super::stream::{Agreed, random};
use crate::h2pool::CHUNK;
use crate::quic::{Conn, Keeper};
use crate::{BoxFuture, LineError};

type Answered = (Frames, Result<(u16, Vec<Field>), ThreeError>);

enum Incoming {
    /// 服务器还没回应。
    Waiting(BoxFuture<'static, Answered>),
    Open(Frames),
    Finished,
}

pub struct QuicStream {
    send: SendStream,
    incoming: Incoming,
    unpad: Unpad,
    /// 还不知道要不要填充时是空的。
    pad: Option<Pad>,
    agreed: Arc<Agreed>,
    /// 已经收下、还没发完的一块，和发到哪里了。
    out: (Vec<u8>, usize),
    /// 读和写都在等回应时，只会叫醒后来的那个，另一个记在这里。
    waiting: [Option<Waker>; 2],
    error: Option<LineError>,
    ended: bool,
    /// 还有流在用，底层连接就不能因为“没人用”被关掉。
    _conn: Arc<Conn>,
}

const READER: usize = 0;
const WRITER: usize = 1;

/// 开一条去 `dest` 的。
pub async fn open(
    keeper: &Keeper,
    card: &Card,
    dest: &Dest,
    agreed: Arc<Agreed>,
) -> Result<QuicStream, LineError> {
    let request = card.connect(dest)?;
    let authority = dest.to_string();
    let mut head: Vec<(&str, &[u8])> =
        vec![(":method", b"CONNECT"), (":authority", authority.as_bytes())];
    head.extend(request.headers().iter().map(|(name, value)| (name.as_str(), value.as_bytes())));
    let mut conn = keeper.conn().await?;
    // 刚好在这时断掉的话再来一次。请求还没发出去，所以是安全的。
    let call = if let Ok(call) = conn.client.call(&head).await {
        call
    } else {
        conn = keeper.conn().await?;
        conn.client.call(&head).await?
    };
    Ok(QuicStream::new(call, agreed, conn))
}

impl QuicStream {
    fn new((send, mut frames): Call, agreed: Arc<Agreed>, conn: Arc<Conn>) -> Self {
        let answered = Box::pin(async move {
            let head = frames.head().await;
            (frames, head)
        });
        Self {
            send,
            incoming: Incoming::Waiting(answered),
            unpad: Unpad::new(Mode::Off),
            pad: agreed.get().map(Pad::new),
            agreed,
            out: Default::default(),
            waiting: [None, None],
            error: None,
            ended: false,
            _conn: conn,
        }
    }

    fn check(&self) -> io::Result<()> {
        self.error.clone().map_or(Ok(()), |e| Err(e.into()))
    }

    /// 记下错误，以后每次读写都报它。
    fn fail<T>(&mut self, e: impl Into<LineError>) -> Poll<io::Result<T>> {
        let e = e.into();
        self.error = Some(e.clone());
        self.leave();
        self.wake();
        Poll::Ready(Err(e.into()))
    }

    /// 告诉服务器不用再传了。
    fn leave(&mut self) {
        if let Incoming::Open(frames) = &mut self.incoming {
            frames.cancel();
        }
        self.incoming = Incoming::Finished;
        abandon(&mut self.send);
    }

    fn wake(&mut self) {
        self.waiting.iter_mut().filter_map(Option::take).for_each(Waker::wake);
    }

    /// 等服务器的回应。`who` 是谁在等。
    fn poll_response(&mut self, cx: &mut Context<'_>, who: usize) -> Poll<io::Result<()>> {
        let Incoming::Waiting(answered) = &mut self.incoming else {
            return Poll::Ready(Ok(()));
        };
        let Poll::Ready((frames, head)) = answered.as_mut().poll(cx) else {
            if let Some(slot) = self.waiting.get_mut(who) {
                *slot = Some(cx.waker().clone());
            }
            return Poll::Pending;
        };
        self.incoming = Incoming::Open(frames);
        let fields = match head {
            Ok((200, fields)) => fields,
            Ok((407, _)) => return self.fail(LineError::Auth),
            Ok(_) => return self.fail(LineError::Target),
            Err(e) => return self.fail(e),
        };
        let mode = match padding_mode(fields.iter().map(|(name, value)| (&**name, &**value))) {
            Ok(mode) => mode,
            Err(e) => return self.fail(e),
        };
        let guessed = self.agreed.get();
        self.agreed.set(mode);
        // 服务器换过设置：已经按旧的方式发出去了，这条流救不回来，下一条就对了。
        if self.pad.is_some() && guessed != Some(mode) {
            return self.fail(LineError::Protocol("服务器改了填充方式"));
        }
        self.unpad = Unpad::new(mode);
        self.pad.get_or_insert(Pad::new(mode));
        self.wake();
        Poll::Ready(Ok(()))
    }

    /// 把收下的那一块发完。服务器不再收了的话，已经发来的还读得到，所以只有写的报错。
    fn poll_out(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while let Some(rest) = self.out.0.get(self.out.1..).filter(|rest| !rest.is_empty()) {
            match ready!(Pin::new(&mut self.send).poll_write(cx, rest)) {
                Ok(sent) => self.out.1 += sent,
                Err(_) => {
                    // 可能是它不答应才不收的，先看它怎么回。
                    ready!(self.poll_response(cx, WRITER))?;
                    return Poll::Ready(Err(LineError::Closed.into()));
                }
            }
        }
        self.out = Default::default(); // 空的也占着整块缓冲，要还掉
        Poll::Ready(Ok(()))
    }

    /// 装成一帧，回装进去多少。
    fn wrap(&mut self, data: &[u8]) -> Result<usize, LineError> {
        let Some(pad) = self.pad.as_mut().filter(|p| p.active()) else {
            let piece = data.get(..data.len().min(CHUNK)).unwrap_or(data);
            let mut frame = data_head(piece.len());
            frame.extend_from_slice(piece);
            self.out = (frame, 0);
            return Ok(piece.len());
        };
        let [padding] = random()?;
        let most = CHUNK - HEAD - usize::from(padding);
        let piece = data.get(..data.len().min(most)).unwrap_or(data);
        let block = pad.block(piece, padding)?;
        let mut frame = data_head(block.len());
        frame.extend_from_slice(&block);
        self.out = (frame, 0);
        Ok(piece.len())
    }
}

impl AsyncRead for QuicStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = &mut *self;
        me.check()?;
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        ready!(me.poll_response(cx, READER))?;
        let before = out.filled().len();
        while out.filled().len() == before {
            let Incoming::Open(frames) = &mut me.incoming else { break };
            // 填充的那几块先放在这里拆开。拆出来的不会比收到的多，所以一定装得下。
            let mut room = [0; 2048];
            let most = room.len().min(out.remaining());
            let padded = !me.unpad.finished();
            let mut part = ReadBuf::new(room.get_mut(..most).unwrap_or_default());
            let got = if padded {
                ready!(frames.poll_read(cx, &mut part))
            } else {
                ready!(frames.poll_read(cx, out))
            };
            if let Err(e) = got {
                return me.fail(e);
            }
            let some = if padded { !part.filled().is_empty() } else { out.filled().len() > before };
            if some {
                me.unpad.read(part.filled(), out);
            } else if me.unpad.between_blocks() {
                me.incoming = Incoming::Finished;
            } else {
                return me.fail(LineError::Protocol("一块没有收完就结束了"));
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for QuicStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let me = &mut *self;
        me.check()?;
        if me.ended {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if me.pad.is_none() {
            // 不知道该不该填充，发错了整条流就坏了。只有线路上头几条流会等在这里。
            me.pad = me.agreed.get().map(Pad::new);
            if me.pad.is_none() {
                ready!(me.poll_response(cx, WRITER))?;
            }
        }
        ready!(me.poll_out(cx))?;
        let taken = match me.wrap(data) {
            Ok(taken) => taken,
            Err(e) => return me.fail(e),
        };
        // 能发多少先发多少，发不完的下次接着发。
        if let Poll::Ready(Err(e)) = me.poll_out(cx) {
            return Poll::Ready(Err(e));
        }
        Poll::Ready(Ok(taken))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.check()?;
        self.poll_out(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.check()?;
        ready!(self.poll_out(cx))?;
        if !self.ended {
            self.ended = true;
            let _ = self.send.finish();
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for QuicStream {
    fn drop(&mut self) {
        // 两边都说完了才算正常结束。
        if !(self.ended && matches!(self.incoming, Incoming::Finished)) {
            self.leave();
        }
    }
}
