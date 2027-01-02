//! 一条 `CONNECT` 流，对外就是一条普通连接。
//!
//! 只有在缓冲里有地方时才收、窗口里有空位时才发，所以不会越攒越多。

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use std::task::{Context, Poll, Waker, ready};

use bytes::{Buf, Bytes};
use h2::client::ResponseFuture;
use h2::{Reason, RecvStream, SendStream};
use http::StatusCode;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::head::{padding_mode, pairs_of};
use super::padding::{HEAD, Mode, Pad, Unpad};
use crate::LineError;
use crate::h2pool::{CHUNK, Opened, Seat, failure};

/// 这台服务器支不支持填充。整条线路共用：头一条流问出来以后，后面的不用再等。
#[derive(Default)]
pub struct Agreed(AtomicU8);

impl Agreed {
    pub fn get(&self) -> Option<Mode> {
        match self.0.load(Ordering::Relaxed) {
            1 => Some(Mode::Off),
            2 => Some(Mode::On),
            _ => None,
        }
    }

    pub fn set(&self, mode: Mode) {
        self.0.store(if mode == Mode::On { 2 } else { 1 }, Ordering::Relaxed);
    }
}

enum Incoming {
    /// 服务器还没回应。
    Waiting(ResponseFuture),
    Open(RecvStream),
    Finished,
}

pub struct NaiveStream {
    send: SendStream<Bytes>,
    incoming: Incoming,
    /// 收到了，还没被取走。
    held: Bytes,
    unpad: Unpad,
    /// 还不知道要不要填充时是空的。
    pad: Option<Pad>,
    agreed: Arc<Agreed>,
    /// 读和写都在等回应时，h2 只会叫醒后来的那个，另一个记在这里。
    waiting: [Option<Waker>; 2],
    error: Option<LineError>,
    /// 我们说完了。
    ended: bool,
    /// 丢掉时要排在上面几样后面：先收拾流，再让位子。
    _seat: Seat,
}

const READER: usize = 0;
const WRITER: usize = 1;

impl NaiveStream {
    pub fn new(opened: Opened, agreed: Arc<Agreed>) -> Self {
        Self {
            send: opened.send,
            incoming: Incoming::Waiting(opened.response),
            held: Bytes::new(),
            unpad: Unpad::new(Mode::Off),
            pad: agreed.get().map(Pad::new),
            agreed,
            waiting: [None, None],
            error: None,
            ended: false,
            _seat: opened.seat,
        }
    }

    fn check(&self) -> io::Result<()> {
        self.error.clone().map_or(Ok(()), |e| Err(e.into()))
    }

    /// 记下错误，以后每次读写都报它。
    fn fail<T>(&mut self, e: LineError) -> Poll<io::Result<T>> {
        self.error = Some(e.clone());
        self.incoming = Incoming::Finished;
        self.held = Bytes::new();
        self.send.send_reset(Reason::CANCEL);
        self.wake();
        Poll::Ready(Err(e.into()))
    }

    /// 发不出去了。可能是服务器不答应才不收的，它说了为什么就报那个。
    fn fail_sending<T>(&mut self, cx: &mut Context<'_>, e: LineError) -> Poll<io::Result<T>> {
        match self.poll_response(cx, WRITER) {
            Poll::Ready(Err(why)) => Poll::Ready(Err(why)),
            _ => self.fail(e),
        }
    }

    fn wake(&mut self) {
        for waker in &mut self.waiting {
            if let Some(waker) = waker.take() {
                waker.wake();
            }
        }
    }

    /// 等服务器的回应。`who` 是谁在等。
    fn poll_response(&mut self, cx: &mut Context<'_>, who: usize) -> Poll<io::Result<()>> {
        let Incoming::Waiting(response) = &mut self.incoming else {
            return Poll::Ready(Ok(()));
        };
        let response = match Pin::new(response).poll(cx) {
            Poll::Ready(Ok(response)) => response,
            Poll::Ready(Err(e)) => return self.fail(failure(e)),
            Poll::Pending => {
                if let Some(slot) = self.waiting.get_mut(who) {
                    *slot = Some(cx.waker().clone());
                }
                return Poll::Pending;
            }
        };
        match response.status() {
            StatusCode::OK => {}
            StatusCode::PROXY_AUTHENTICATION_REQUIRED => return self.fail(LineError::Auth),
            _ => return self.fail(LineError::Target),
        }
        let mode = match padding_mode(pairs_of(response.headers())) {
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
        self.incoming = Incoming::Open(response.into_body());
        self.wake();
        Poll::Ready(Ok(()))
    }

    /// 等窗口里有至少 `least` 字节的空位，最多要 `most`。
    fn poll_window(
        &mut self,
        cx: &mut Context<'_>,
        least: usize,
        most: usize,
    ) -> Poll<io::Result<usize>> {
        self.send.reserve_capacity(most);
        loop {
            let room = self.send.capacity();
            if room >= least {
                return Poll::Ready(Ok(room.min(most)));
            }
            match ready!(self.send.poll_capacity(cx)) {
                Some(Ok(_)) => {}
                Some(Err(e)) => return self.fail_sending(cx, failure(e)),
                None => return self.fail_sending(cx, LineError::Closed),
            }
        }
    }

    fn poll_send(&mut self, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        let Some(mut pad) = self.pad.filter(|p| p.active()) else {
            let room = ready!(self.poll_window(cx, 1, data.len().min(CHUNK)))?;
            let piece = data.get(..room).unwrap_or(data);
            return self.push(cx, Bytes::copy_from_slice(piece), piece.len());
        };
        let [padding] = match random() {
            Ok(byte) => byte,
            Err(e) => return self.fail(e),
        };
        let extra = HEAD + usize::from(padding);
        let most = (data.len() + extra).min(CHUNK);
        let room = ready!(self.poll_window(cx, extra + 1, most))?;
        let piece = data.get(..room - extra).unwrap_or(data);
        match pad.block(piece, padding) {
            Ok(block) => {
                self.pad = Some(pad);
                self.push(cx, block.into(), piece.len())
            }
            Err(e) => self.fail(e),
        }
    }

    fn push(
        &mut self,
        cx: &mut Context<'_>,
        bytes: Bytes,
        content: usize,
    ) -> Poll<io::Result<usize>> {
        match self.send.send_data(bytes, false) {
            Ok(()) => Poll::Ready(Ok(content)),
            Err(e) => self.fail_sending(cx, failure(e)),
        }
    }
}

pub fn random<const N: usize>() -> Result<[u8; N], LineError> {
    let mut bytes = [0; N];
    hello::random(&mut bytes)?;
    Ok(bytes)
}

impl AsyncRead for NaiveStream {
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
        // 有多少收多少，直到装满：每次多交一些，程序那边就少写几次。
        while out.remaining() > 0 {
            let Incoming::Open(incoming) = &mut me.incoming else {
                break;
            };
            if !me.held.is_empty() {
                let used = me.unpad.read(&me.held, out);
                // 取走多少，才让对方再发多少。
                let _ = incoming.flow_control().release_capacity(used);
                me.held.advance(used);
                if me.held.is_empty() {
                    me.held = Bytes::new(); // 空的也占着整块缓冲，要换掉
                }
                continue;
            }
            let got = out.filled().len() > before;
            let error = match incoming.poll_data(cx) {
                Poll::Ready(Some(Ok(data))) => {
                    me.held = data;
                    continue;
                }
                Poll::Ready(None) if me.unpad.between_blocks() => {
                    me.incoming = Incoming::Finished;
                    break;
                }
                Poll::Pending if got => break,
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(Err(e))) => failure(e),
                Poll::Ready(None) => LineError::Protocol("一块没有收完就结束了"),
            };
            let failed = me.fail(error);
            // 手里已经有内容就先交出去，下次再报错。
            return if got { Poll::Ready(Ok(())) } else { failed };
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for NaiveStream {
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
        me.poll_send(cx, data)
    }

    /// 写的时候已经交给连接的后台任务了，它会马上发。
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(self.check())
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.check()?;
        if !self.ended {
            if let Err(e) = self.send.send_data(Bytes::new(), true) {
                return self.fail_sending(cx, failure(e));
            }
            self.ended = true;
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for NaiveStream {
    fn drop(&mut self) {
        // 两边都说完了才算正常结束，否则要告诉服务器不用再传了。
        if !(self.ended && matches!(self.incoming, Incoming::Finished)) {
            self.send.send_reset(Reason::CANCEL);
        }
    }
}
