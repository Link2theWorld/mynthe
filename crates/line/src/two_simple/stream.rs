//! 客户端打开一条隧道：第一段数据和请求头一起发。
//!
//! 管：等应用最多 10 毫秒，把第一段数据并进请求头那一包。
//! 不管：底层 HTTP/2 帧（在 `h2_conn`）、开好以后的收发（在 `tunnel`）。

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker, ready};
use std::time::Duration;

use model::Dest;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::{Instant, Sleep, sleep_until};

use super::h2_conn::Seat;
use super::h2_stream::{H2Recv, H2Send};
use super::head::Card;
use super::multi::Friends;
use super::pool::{HelperPool, Pool};
use super::stripe::{ROOM, Stripes};
use super::stripe_tx::BulkDetector;
use super::tunnel::Tunnel;
use super::wire::{FrameEncoder, Hello};
use crate::LineError;

/// 等待应用第一段数据与请求头一起发出的时限（2Simple `cmd/2simple/client.go`）。
const EARLY_WAIT: Duration = Duration::from_millis(10);

struct Early {
    seat: Seat,
    dest: Dest,
    friends: Friends,
    deadline: Instant,
    timer: Option<Pin<Box<Sleep>>>,
    waiter: Option<Waker>,
}

enum Mode {
    Early(Box<Early>),
    Open(Tunnel<H2Send, H2Recv>),
    Failed(LineError),
}

/// 一条 2Simple 隧道流。
pub struct TwoSimpleStream(Mode);

impl TwoSimpleStream {
    pub fn new(
        seat: Seat,
        dest: Dest,
        card: Arc<Card>,
        pool: Arc<Pool>,
        helpers: Arc<HelperPool>,
    ) -> Result<Self, LineError> {
        let mut id = [0u8; 8];
        hello::random(&mut id)?;
        let early = Early {
            seat,
            dest,
            friends: Friends { id, card, pool, helpers },
            deadline: Instant::now() + EARLY_WAIT,
            timer: None,
            waiter: None,
        };
        Ok(Self(Mode::Early(Box::new(early))))
    }

    /// 还没开流的现在就开，返回开好的隧道。
    fn tunnel(&mut self) -> io::Result<&mut Tunnel<H2Send, H2Recv>> {
        if let Mode::Early(_) = &self.0 {
            let old = std::mem::replace(&mut self.0, Mode::Failed(LineError::Closed));
            let Mode::Early(early) = old else { return Err(LineError::Closed.into()) };
            self.0 = match early.open() {
                Ok(tunnel) => Mode::Open(tunnel),
                Err(e) => Mode::Failed(e),
            };
        }
        match &mut self.0 {
            Mode::Open(tunnel) => Ok(tunnel),
            Mode::Failed(e) => Err(e.clone().into()),
            Mode::Early(_) => Err(LineError::Closed.into()),
        }
    }
}

impl Early {
    /// 发出 `HEADERS` 请求头。
    fn open(mut self) -> Result<Tunnel<H2Send, H2Recv>, LineError> {
        if let Some(w) = self.waiter.take() {
            w.wake();
        }
        let target = self.dest.to_string();
        let hello = Hello { target, id: self.friends.id, up: false, room: ROOM };
        let conn = self.seat.conn().clone();
        let halves = conn.open(self.seat, &self.friends.card, &hello)?;
        let (enc, bulk) = (FrameEncoder::default(), BulkDetector::default());
        Ok(Tunnel::new(halves, enc, bulk, Stripes::new(ROOM), Arc::new(self.friends)))
    }
}

impl AsyncRead for TwoSimpleStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if let Mode::Early(early) = &mut self.0 {
            early.waiter = Some(cx.waker().clone());
            let deadline = early.deadline;
            let timer = early.timer.get_or_insert_with(|| Box::pin(sleep_until(deadline)));
            ready!(timer.as_mut().poll(cx));
        }
        Pin::new(self.tunnel()?).poll_read(cx, out)
    }
}

impl AsyncWrite for TwoSimpleStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if data.is_empty() && !matches!(self.0, Mode::Failed(_)) {
            return Poll::Ready(Ok(0));
        }
        Pin::new(self.tunnel()?).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.tunnel()?).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.tunnel()?).poll_shutdown(cx)
    }
}
