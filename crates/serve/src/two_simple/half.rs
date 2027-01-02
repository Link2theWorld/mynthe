//! 服务端这头的 HTTP/2 流：写的那半（`Down`）和读的那半（`Up`）。
//!
//! 管：等目标连上再回应、回应头和第一段数据一起走、按对方的窗口收发。

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker, ready};
use std::time::Duration;

use bytes::Bytes;
use h2::server::SendResponse;
use h2::{Reason, RecvStream, SendStream};
use line::LineError;
use line::parts::two_simple::lanes::{In, Out};
use tokio::runtime::Handle;
use tokio::time::{sleep, timeout};

use super::accepted;

/// 回应头最多等第一段数据这么久。对方一直不说话，就先把头发出去。
const HEADER_WAIT: Duration = Duration::from_millis(200);
/// 两头都说完以后，最多等那边收尾这么久。
const TAIL: Duration = Duration::from_secs(5);
/// 一次最多写多少：正好一个 HTTP/2 数据帧。
const CHUNK: usize = 16 << 10;

enum State {
    /// 目标还没连上。
    Waiting(Option<Waker>),
    /// 连上了，头还没发。
    Held(SendResponse<Bytes>),
    Open(SendStream<Bytes>),
    Done,
}

/// 写的那半。
pub struct Down(Shared);
/// 目标连上以后，从这里把回应的口子交过去。
pub struct Reply(Shared);

#[derive(Clone)]
struct Shared(Arc<Mutex<State>>);

impl Down {
    pub fn waiting() -> (Self, Reply) {
        let shared = Shared(Arc::new(Mutex::new(State::Waiting(None))));
        (Self(shared.clone()), Reply(shared))
    }

    pub fn open(send: SendStream<Bytes>) -> Self {
        Self(Shared(Arc::new(Mutex::new(State::Open(send)))))
    }
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Reply {
    /// 目标连上了。等一小会儿，让头和第一段数据一起走。
    pub async fn send(self, respond: SendResponse<Bytes>) {
        {
            let mut state = self.0.lock();
            let State::Waiting(waker) = &mut *state else { return };
            let waker = waker.take();
            *state = State::Held(respond);
            if let Some(waker) = waker {
                waker.wake();
            }
        }
        sleep(HEADER_WAIT).await;
        let _ = self.0.lock().opened();
    }
}

impl State {
    /// 头还没发的现在发。
    fn opened(&mut self) -> Result<&mut SendStream<Bytes>, LineError> {
        if let Self::Held(respond) = self {
            *self = match respond.send_response(accepted(), false) {
                Ok(send) => Self::Open(send),
                Err(_) => Self::Done,
            };
        }
        if let Self::Open(send) = self { Ok(send) } else { Err(LineError::Closed) }
    }
}

impl Out for Down {
    fn poll_write(
        &self,
        cx: &mut Context<'_>,
        data: &[u8],
        end: bool,
    ) -> Poll<Result<usize, LineError>> {
        let mut state = self.0.lock();
        if let State::Waiting(waker) = &mut *state {
            *waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let send = state.opened()?;
        let mut take = 0;
        if !data.is_empty() {
            let most = data.len().min(CHUNK);
            send.reserve_capacity(most);
            while send.capacity() == 0 {
                match ready!(send.poll_capacity(cx)) {
                    Some(Ok(_)) => {}
                    Some(Err(_)) | None => return Poll::Ready(Err(LineError::Closed)),
                }
            }
            take = send.capacity().min(most);
        }
        let last = end && take == data.len();
        let piece = Bytes::copy_from_slice(data.get(..take).unwrap_or_default());
        send.send_data(piece, last).map_err(|_| LineError::Closed)?;
        if last {
            *state = State::Done;
        }
        Poll::Ready(Ok(take))
    }

    fn cancel(&self) {
        match std::mem::replace(&mut *self.0.lock(), State::Done) {
            State::Held(mut respond) => respond.send_reset(Reason::CANCEL),
            State::Open(mut send) => send.send_reset(Reason::CANCEL),
            State::Waiting(_) | State::Done => {}
        }
    }
}

impl Drop for Down {
    fn drop(&mut self) {
        self.cancel();
    }
}

/// 读的那半。
pub struct Up {
    body: RecvStream,
    /// 交出去了、还没让对方接着发的。
    owed: usize,
}

impl Up {
    pub fn new(body: RecvStream) -> Self {
        Self { body, owed: 0 }
    }
}

impl In<Down> for Up {
    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), LineError>> {
        Poll::Ready(Ok(()))
    }

    fn is_ready(&self) -> bool {
        true
    }

    fn poll_data(&mut self, cx: &mut Context<'_>) -> Poll<Option<Result<Bytes, LineError>>> {
        // 再来要的时候，上一段已经用掉了。
        let _ = self.body.flow_control().release_capacity(std::mem::take(&mut self.owed));
        let got = ready!(self.body.poll_data(cx));
        if let Some(Ok(data)) = &got {
            self.owed = data.len();
        }
        Poll::Ready(got.map(|data| data.map_err(|_| LineError::Closed)))
    }

    fn let_finish(mut self, _: Down) {
        if self.body.is_end_stream() {
            return;
        }
        if let Ok(runtime) = Handle::try_current() {
            runtime.spawn(timeout(TAIL, async move {
                while let Some(Ok(data)) = self.body.data().await {
                    let _ = self.body.flow_control().release_capacity(data.len());
                }
            }));
        }
    }
}
