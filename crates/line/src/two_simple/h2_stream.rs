//! 单条 HTTP/2 流的读写句柄（`H2Send`、`H2Recv`）和流内状态。
//!
//! 管：按流控窗口写出上行数据、按需补流级窗口并交出下行数据、等待状态码与丢弃时发送重置。
//! 不管：整条连接的帧循环（在 `h2_drive`）和连接池（在 `pool`）。

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use bytes::Bytes;
use tokio::time::{Instant, timeout};

use super::h2_conn::{Conn, STREAM_STEP, wake_opt};
use super::h2_frame::{ERR_CANCEL, send_window_update};
use super::shape::RUSH_QUEUE;
use crate::LineError;

/// 应用读得快的流每次多给的窗口以及单流/整连接上限（2Simple `cmd/2simple/h2.go`）。
const STREAM_MORE: u32 = 5 << 20;
const STREAM_EXTRA_MAX: u32 = 2 * STREAM_MORE;
const CONN_EXTRA_MAX: u32 = 30 << 20;
/// 正常说完以后，最多等上行的尾巴这么久。
pub(super) const TAIL: Duration = Duration::from_secs(120);

pub(super) struct StreamState {
    pub id: u32,
    inner: Mutex<StreamInner>,
}

pub(super) struct StreamInner {
    pub send_win: i64,
    pub recv_win: i64,
    pub bufs: VecDeque<Bytes>,
    pub status: u16,
    pub recvd: u32,
    pub extra: u32,
    pub given: Instant,
    pub total_sent: usize,
    pub eof: bool,
    pub sent: bool,
    pub err: Option<LineError>,
    pub read_waker: Option<Waker>,
    pub write_waker: Option<Waker>,
    pub status_waker: Option<Waker>,
    pub handles: u8,
}

impl StreamState {
    pub(super) fn new(id: u32, send_win: i64, recv_win: i64) -> Arc<Self> {
        Arc::new(Self {
            id,
            inner: Mutex::new(StreamInner {
                send_win,
                recv_win,
                bufs: VecDeque::new(),
                status: 0,
                recvd: 0,
                extra: 0,
                given: Instant::now(),
                total_sent: 0,
                eof: false,
                sent: false,
                err: None,
                read_waker: None,
                write_waker: None,
                status_waker: None,
                handles: 2,
            }),
        })
    }

    pub(super) fn lock(&self) -> MutexGuard<'_, StreamInner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl StreamInner {
    pub(super) fn wake_all(&mut self) {
        wake_opt(&mut self.read_waker);
        wake_opt(&mut self.write_waker);
        wake_opt(&mut self.status_waker);
    }
}

/// 流的上行写口。
pub struct H2Send {
    pub(super) conn: Arc<Conn>,
    pub(super) stream: Arc<StreamState>,
}

/// 流的下行读口。
pub struct H2Recv {
    pub(super) conn: Arc<Conn>,
    pub(super) stream: Arc<StreamState>,
}

impl H2Send {
    /// 写入一段上行数据；返回这次收进了多少字节。窗口满或整形器满时返回 `Pending`。
    pub fn poll_write(
        &self,
        cx: &mut Context<'_>,
        data: &[u8],
        end: bool,
    ) -> Poll<Result<usize, LineError>> {
        if !self.conn.shaper.has_space(cx.waker())? {
            return Poll::Pending;
        }
        let (take, bulk) = {
            let mut g = self.conn.lock();
            let mut si = self.stream.lock();
            if let Some(e) = si.err.clone() {
                return Poll::Ready(Err(e));
            }
            if si.sent {
                return Poll::Ready(Err(LineError::Closed));
            }
            if data.is_empty() {
                si.sent |= end;
                (0usize, false)
            } else {
                let win = g.conn_send_win.min(si.send_win);
                if win <= 0 {
                    si.write_waker = Some(cx.waker().clone());
                    return Poll::Pending;
                }
                let take = data.len().min(usize::try_from(win).unwrap_or(0)).min(g.max_frame);
                g.conn_send_win -= i64::try_from(take).unwrap_or(0);
                si.send_win -= i64::try_from(take).unwrap_or(0);
                si.total_sent = si.total_sent.saturating_add(take);
                si.sent |= end && take == data.len();
                (take, si.total_sent > RUSH_QUEUE)
            }
        };
        let finish = end && take == data.len();
        if take > 0 || finish {
            let piece = Bytes::copy_from_slice(data.get(..take).unwrap_or_default());
            self.conn.shaper.data(self.stream.id, piece, finish, bulk)?;
            self.conn.note_busy(take);
        }
        Poll::Ready(Ok(take))
    }

    pub async fn write_all(&self, mut data: &[u8], end: bool) -> Result<(), LineError> {
        if data.is_empty() && end {
            std::future::poll_fn(|cx| self.poll_write(cx, &[], true)).await?;
            return Ok(());
        }
        while !data.is_empty() {
            let n = std::future::poll_fn(|cx| self.poll_write(cx, data, end)).await?;
            data = data.get(n..).unwrap_or_default();
        }
        Ok(())
    }

    pub fn cancel(&self) {
        let reset = {
            let mut si = self.stream.lock();
            si.err.get_or_insert(LineError::Closed);
            let r = !(si.eof && si.sent);
            si.wake_all();
            r
        };
        if reset && self.conn.lock().streams.remove(&self.stream.id).is_some() {
            self.conn.reset_stream(self.stream.id, ERR_CANCEL);
        }
    }
}

impl Drop for H2Send {
    fn drop(&mut self) {
        self.conn.drop_handle(&self.stream, false);
    }
}

impl H2Recv {
    /// 等待服务端回送的 HTTP 状态码（跳过 1xx）。
    pub fn poll_status(&self, cx: &mut Context<'_>) -> Poll<Result<u16, LineError>> {
        let mut si = self.stream.lock();
        if si.status >= 200 {
            return Poll::Ready(Ok(si.status));
        }
        if let Some(e) = si.err.clone() {
            return Poll::Ready(Err(e));
        }
        if si.eof {
            return Poll::Ready(Err(LineError::Closed));
        }
        si.status_waker = Some(cx.waker().clone());
        Poll::Pending
    }

    pub async fn wait_status(&self) -> Result<u16, LineError> {
        std::future::poll_fn(|cx| self.poll_status(cx)).await
    }

    pub fn status_now(&self) -> Option<u16> {
        let s = self.stream.lock().status;
        (s >= 200).then_some(s)
    }

    /// 取出下一段下行字节；`None` 表示对方发了 `END_STREAM`。
    pub fn poll_data(&self, cx: &mut Context<'_>) -> Poll<Option<Result<Bytes, LineError>>> {
        let (chunk, give) = {
            let mut g = self.conn.lock();
            let mut si = self.stream.lock();
            let Some(chunk) = si.bufs.pop_front() else {
                if si.eof {
                    return Poll::Ready(None);
                }
                if let Some(e) = si.err.clone() {
                    return Poll::Ready(Some(Err(e)));
                }
                si.read_waker = Some(cx.waker().clone());
                return Poll::Pending;
            };
            si.recvd = si.recvd.saturating_add(u32::try_from(chunk.len()).unwrap_or(0));
            let mut give = 0u32;
            if si.recvd >= STREAM_STEP && !si.eof && si.err.is_none() {
                give = std::mem::take(&mut si.recvd);
                let now = Instant::now();
                if now.saturating_duration_since(si.given) < Duration::from_secs(1)
                    && si.bufs.len() < 64
                    && si.extra < STREAM_EXTRA_MAX
                    && g.extra < CONN_EXTRA_MAX
                {
                    give += STREAM_MORE;
                    si.extra += STREAM_MORE;
                    g.extra += STREAM_MORE;
                }
                si.given = now;
                si.recv_win += i64::from(give);
            }
            (chunk, give)
        };
        if give > 0 {
            send_window_update(&self.conn.shaper, self.stream.id, give);
        }
        Poll::Ready(Some(Ok(chunk)))
    }

    pub async fn next_data(&self) -> Option<Result<Bytes, LineError>> {
        std::future::poll_fn(|cx| self.poll_data(cx)).await
    }
}

impl H2Recv {
    /// 两头都说完了，可上行的尾巴可能还在路上。这时丢掉流，等于叫服务器作废，尾巴就丢了。
    /// 等服务器也收了尾再丢，最多等 `TAIL`。
    pub fn let_finish(self, send: H2Send) {
        if self.stream.lock().eof {
            return;
        }
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(timeout(TAIL, async move {
                while let Some(Ok(_)) = self.next_data().await {}
                drop(send);
            }));
        }
    }
}

impl Drop for H2Recv {
    fn drop(&mut self) {
        self.conn.drop_handle(&self.stream, true);
    }
}
