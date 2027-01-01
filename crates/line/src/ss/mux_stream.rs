//! Mux.Cool 单条子流与接收槽位。
//!
//! 管：单条虚拟子流（`MuxStream`）的 `AsyncRead` / `AsyncWrite` / `Drop` 状态机，
//! 以及无阻塞接收缓冲槽（`StreamSlot`）：读任务永不因单条子流不读而阻塞，超限时只中止本条流。
//! 不管：底层连接池与帧编解码（分别见 `mux.rs`、`mux_wire.rs`）。

use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker, ready};

use bytes::{Buf as _, Bytes};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::mux::MuxConn;
use super::mux_wire::{MAX_WRITE_PAYLOAD, encode_keep, encode_new};

/// 单个子流软背压水位（512 KiB）：当本连接上所有活跃子流都超过此水位时，读循环暂停读底层流，
/// 给活跃高速下载提供真实背压；一旦有空闲子流加入或任意子流读走数据，读循环立刻恢复。
pub(super) const SOFT_STREAM_BUF: usize = 512 * 1024;

/// 单个子流未读接收队列的硬上限（4 MiB）：
/// Mux.Cool 没有逐流流控窗口，有别的子流在跑时读任务绝不能被不读的子流阻塞；
/// 正常慢读可暂存最多 4 MiB 不丢数据，超过则只中止那一条子流以防恶意灌爆内存。
pub(super) const MAX_STREAM_BUF: usize = 4 << 20;

#[derive(Default)]
pub(super) struct StreamSlot {
    inner: Mutex<SlotState>,
}

#[derive(Default)]
struct SlotState {
    queue: VecDeque<Bytes>,
    buffered: usize,
    peer_eof: bool,
    error: Option<io::ErrorKind>,
    waker: Option<Waker>,
}

impl StreamSlot {
    fn lock(&self) -> MutexGuard<'_, SlotState> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// 读循环投递数据/结束标记。返回 `Ok(above_soft)` 表示本流是否达到软水位；
    /// 超过硬上限时清空缓冲并报错，由读循环只中止这一条流。
    pub(super) fn deliver(
        &self,
        data: Option<Bytes>,
        end: bool,
        is_error: bool,
    ) -> Result<bool, ()> {
        let mut s = self.lock();
        if s.error.is_some() {
            return Ok(false);
        }
        if let Some(bytes) = data
            && !bytes.is_empty()
        {
            if s.buffered + bytes.len() > MAX_STREAM_BUF {
                s.queue.clear();
                s.queue.shrink_to_fit();
                s.buffered = 0;
                s.error = Some(io::ErrorKind::ConnectionAborted);
                let waker = s.waker.take();
                drop(s);
                if let Some(w) = waker {
                    w.wake();
                }
                return Err(());
            }
            s.buffered += bytes.len();
            s.queue.push_back(bytes);
        }
        if end {
            if is_error {
                s.error = Some(io::ErrorKind::ConnectionReset);
            } else {
                s.peer_eof = true;
            }
        }
        let above_soft = s.buffered >= SOFT_STREAM_BUF;
        let waker = s.waker.take();
        drop(s);
        if let Some(w) = waker {
            w.wake();
        }
        Ok(above_soft)
    }

    pub(super) fn is_above_soft(&self) -> bool {
        self.lock().buffered >= SOFT_STREAM_BUF
    }

    pub(super) fn fail(&self, kind: io::ErrorKind) {
        let waker = {
            let mut s = self.lock();
            if s.error.is_none() && !s.peer_eof {
                s.error = Some(kind);
            }
            s.waker.take()
        };
        if let Some(w) = waker {
            w.wake();
        }
    }

    pub(super) fn has_error(&self) -> bool {
        self.lock().error.is_some()
    }

    pub(super) fn is_peer_closed(&self) -> bool {
        let s = self.lock();
        s.peer_eof || s.error.is_some()
    }

    fn poll_read(
        &self,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> (Poll<io::Result<()>>, bool) {
        if out.remaining() == 0 {
            return (Poll::Ready(Ok(())), false);
        }
        let mut s = self.lock();
        let was_above = s.buffered >= SOFT_STREAM_BUF;
        let before = out.filled().len();
        while let Some(front) = s.queue.front_mut() {
            let take = front.len().min(out.remaining());
            out.put_slice(front.get(..take).unwrap_or(&[]));
            if take == front.len() {
                s.queue.pop_front();
            } else {
                front.advance(take);
            }
            s.buffered -= take;
            if out.remaining() == 0 {
                break;
            }
        }
        if out.filled().len() > before {
            if s.queue.is_empty() && s.queue.capacity() > 16 {
                s.queue.shrink_to_fit();
            }
            let freed = was_above && s.buffered < SOFT_STREAM_BUF;
            return (Poll::Ready(Ok(())), freed);
        }
        if let Some(kind) = s.error {
            return (Poll::Ready(Err(kind.into())), false);
        }
        if s.peer_eof {
            return (Poll::Ready(Ok(())), false);
        }
        let waker = cx.waker();
        if !s.waker.as_ref().is_some_and(|w| w.will_wake(waker)) {
            s.waker = Some(waker.clone());
        }
        (Poll::Pending, false)
    }
}

/// Mux.Cool 里的一条虚拟 TCP 子流，实现 `AsyncRead + AsyncWrite`，外面套 `SsStream`。
pub struct MuxStream {
    id: u16,
    conn: Arc<MuxConn>,
    slot: Arc<StreamSlot>,
    sent_new: bool,
    /// 我方说完了。这种多路复用没有“只关一半”，先记着，等整条丢掉时再告诉对方，
    /// 不然对方还没说完的就收不到了。
    done: bool,
}

impl MuxStream {
    pub(super) fn new(id: u16, conn: Arc<MuxConn>, slot: Arc<StreamSlot>) -> Self {
        Self { id, conn, slot, sent_new: false, done: false }
    }
}

impl AsyncRead for MuxStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let (poll, freed) = self.slot.poll_read(cx, buf);
        if freed {
            self.conn.notify_space();
        }
        poll
    }
}

impl AsyncWrite for MuxStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.done || self.slot.has_error() {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let take = data.len().min(MAX_WRITE_PAYLOAD);
        let piece = data.get(..take).unwrap_or(data);
        let id = self.id;
        let is_new = !self.sent_new;
        ready!(self.conn.poll_push_out(cx, || {
            if is_new { encode_new(id, piece) } else { encode_keep(id, piece) }
        }))?;
        self.sent_new = true;
        Poll::Ready(Ok(take))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.conn.is_closed() || self.slot.has_error() {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if !self.sent_new {
            let id = self.id;
            ready!(self.conn.poll_push_out(cx, || encode_new(id, &[])))?;
            self.sent_new = true;
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.done = true;
        Poll::Ready(Ok(()))
    }
}

impl Drop for MuxStream {
    fn drop(&mut self) {
        self.conn.remove_session(self.id);
        if !self.sent_new || self.slot.is_peer_closed() {
            return;
        }
        if self.done {
            self.conn.push_end(self.id);
        } else {
            self.conn.push_abort(self.id);
        }
    }
}
