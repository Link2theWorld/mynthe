//! 用户侧拿到的 TCP 连接句柄（实现 `AsyncRead` + `AsyncWrite`）以及和后台任务共用的小状态块。
//!
//! 管：读写背压、半关闭、丢弃时通知发 FIN 或 RST、连接建立的等待与取消保护。
//! 不管：报文拆装和 TCP 本身（在 `tcp` 和 `driver`）。
//!
//! 内存约定：等待数据（`Pending`）时 `rx` 和 `tx` 队列都是空的，不攥着大缓冲。

use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};

use bytes::Bytes;
use pool::Stream;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Notify;

/// 每条 TCP 连接在后台的唯一编号。
pub type ConnId = u64;

/// 一开始最多替程序排多少没发的。空闲时队伍是空的，不占内存。
pub const FIRST_QUEUE: usize = 64 * 1024;
/// 单次 `poll_write` 切分的最大块长，避免超大写入一次拷贝过多。
const WRITE_CHUNK: usize = 64 * 1024;

/// 全部连接共用的轻量唤醒队列：只在有动静的连接上入队，后台绝不扫空闲连接。
#[derive(Default)]
pub struct WakeHub {
    ids: Mutex<Vec<ConnId>>,
    notify: Notify,
}

impl WakeHub {
    pub fn wake(&self, id: ConnId) {
        let mut ids = self.ids.lock().unwrap_or_else(PoisonError::into_inner);
        ids.push(id);
        drop(ids);
        self.notify.notify_one();
    }

    pub fn nudge(&self) {
        self.notify.notify_one();
    }

    pub fn take(&self, out: &mut Vec<ConnId>) {
        let mut ids = self.ids.lock().unwrap_or_else(PoisonError::into_inner);
        out.append(&mut ids);
    }

    pub async fn notified(&self) {
        self.notify.notified().await;
    }
}

/// 连接句柄与后台事件循环共用的一小块状态。空闲时队列为空，不占缓冲内存。
pub struct StreamState {
    pub rx: VecDeque<Bytes>,
    pub rx_bytes: usize,
    /// 一共读走了多少；读到多少时要叫醒后台，好告诉对方窗口又大了。
    pub rx_taken: u64,
    pub rx_wake_at: u64,
    pub rx_eof: bool,

    pub tx: VecDeque<Bytes>,
    pub tx_bytes: usize,
    pub tx_limit: usize,
    pub tx_shutdown: bool,
    pub fin_queued: bool,

    pub connected: bool,
    pub dropped: bool,
    /// 丢弃句柄时队列里还有没读走的字节，后台应当直接发 RST。
    pub had_unread_rx: bool,
    pub error: Option<io::ErrorKind>,

    pub read_waker: Option<Waker>,
    pub write_waker: Option<Waker>,
    pub connect_waker: Option<Waker>,
    /// 已在 `WakeHub` 里排着队，避免连续读写重复入队。
    pub queued: bool,
}

impl StreamState {
    pub fn new() -> Self {
        Self {
            rx: VecDeque::new(),
            rx_bytes: 0,
            rx_taken: 0,
            rx_wake_at: u64::MAX,
            rx_eof: false,
            tx: VecDeque::new(),
            tx_bytes: 0,
            tx_limit: FIRST_QUEUE,
            tx_shutdown: false,
            fin_queued: false,
            connected: false,
            dropped: false,
            had_unread_rx: false,
            error: None,
            read_waker: None,
            write_waker: None,
            connect_waker: None,
            queued: false,
        }
    }

    pub fn lock(state: &Mutex<Self>) -> MutexGuard<'_, Self> {
        state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn wake_all(&mut self) {
        if let Some(w) = self.read_waker.take() {
            w.wake();
        }
        if let Some(w) = self.write_waker.take() {
            w.wake();
        }
        if let Some(w) = self.connect_waker.take() {
            w.wake();
        }
    }

    pub fn fail(&mut self, kind: io::ErrorKind) {
        if self.error.is_none() {
            self.error = Some(kind);
        }
        self.tx.clear();
        self.tx.shrink_to_fit();
        self.tx_bytes = 0;
        self.wake_all();
    }

    /// 队列空了就缩回零容量，避免突传以后留着大数组。
    pub fn shrink_queues_if_empty(&mut self) {
        if self.rx.is_empty() && self.rx.capacity() > 8 {
            self.rx.shrink_to_fit();
        }
        if self.tx.is_empty() && self.tx.capacity() > 8 {
            self.tx.shrink_to_fit();
        }
    }

    fn mark_queued(&mut self) -> bool {
        if self.queued {
            false
        } else {
            self.queued = true;
            true
        }
    }
}

/// 等一条主动或被动 TCP 连接完成三次握手；半路被丢掉会自动中止连接，不留半开状态。
pub struct ConnectFuture {
    id: ConnId,
    state: Arc<Mutex<StreamState>>,
    hub: Arc<WakeHub>,
    done: bool,
}

impl ConnectFuture {
    pub fn new(id: ConnId, state: Arc<Mutex<StreamState>>, hub: Arc<WakeHub>) -> Self {
        Self { id, state, hub, done: false }
    }
}

impl Future for ConnectFuture {
    type Output = io::Result<Stream>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut s = StreamState::lock(&self.state);
        if s.connected {
            drop(s);
            self.done = true;
            let stream = TcpStream {
                id: self.id,
                state: Arc::clone(&self.state),
                hub: Arc::clone(&self.hub),
            };
            return Poll::Ready(Ok(Box::new(stream) as Stream));
        }
        if let Some(kind) = s.error {
            drop(s);
            self.done = true;
            return Poll::Ready(Err(kind.into()));
        }
        s.connect_waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

impl Drop for ConnectFuture {
    fn drop(&mut self) {
        if self.done {
            return;
        }
        let wake = {
            let mut s = StreamState::lock(&self.state);
            s.dropped = true;
            s.connect_waker = None;
            s.mark_queued()
        };
        if wake {
            self.hub.wake(self.id);
        }
    }
}

/// 实现 `pool::Duplex` 的 TCP 连接。
pub struct TcpStream {
    id: ConnId,
    state: Arc<Mutex<StreamState>>,
    hub: Arc<WakeHub>,
}

impl AsyncRead for TcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let mut wake = false;
        let result = {
            let mut s = StreamState::lock(&self.state);
            if s.rx_bytes > 0 {
                let mut copied = 0usize;
                while buf.remaining() > 0 {
                    let Some(front) = s.rx.front_mut() else {
                        break;
                    };
                    let n = front.len().min(buf.remaining());
                    let piece = front.split_to(n);
                    buf.put_slice(&piece);
                    copied += n;
                    if front.is_empty() {
                        s.rx.pop_front();
                    }
                }
                s.rx_bytes = s.rx_bytes.saturating_sub(copied);
                s.shrink_queues_if_empty();
                s.rx_taken += copied as u64;
                if s.rx_taken >= s.rx_wake_at {
                    s.rx_wake_at = u64::MAX;
                    wake = s.mark_queued();
                }
                Poll::Ready(Ok(()))
            } else if s.rx_eof {
                Poll::Ready(Ok(()))
            } else if let Some(kind) = s.error {
                Poll::Ready(Err(kind.into()))
            } else {
                s.read_waker = Some(cx.waker().clone());
                Poll::Pending
            }
        };
        if wake {
            self.hub.wake(self.id);
        }
        result
    }
}

impl AsyncWrite for TcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut wake = false;
        let result = {
            let mut s = StreamState::lock(&self.state);
            if let Some(kind) = s.error {
                Poll::Ready(Err(kind.into()))
            } else if s.tx_shutdown || s.fin_queued {
                Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()))
            } else {
                let room = s.tx_limit.saturating_sub(s.tx_bytes);
                if room == 0 {
                    s.write_waker = Some(cx.waker().clone());
                    Poll::Pending
                } else {
                    let take = buf.len().min(room).min(WRITE_CHUNK);
                    if let Some(slice) = buf.get(..take) {
                        s.tx.push_back(Bytes::copy_from_slice(slice));
                        s.tx_bytes += take;
                        wake = s.mark_queued();
                        Poll::Ready(Ok(take))
                    } else {
                        Poll::Ready(Ok(0))
                    }
                }
            }
        };
        if wake {
            self.hub.wake(self.id);
        }
        result
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut wake = false;
        let result = {
            let mut s = StreamState::lock(&self.state);
            if let Some(kind) = s.error {
                Poll::Ready(Err(kind.into()))
            } else if s.tx_bytes == 0 {
                Poll::Ready(Ok(()))
            } else {
                s.write_waker = Some(cx.waker().clone());
                wake = s.mark_queued();
                Poll::Pending
            }
        };
        if wake {
            self.hub.wake(self.id);
        }
        result
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut wake = false;
        let result = {
            let mut s = StreamState::lock(&self.state);
            if let Some(kind) = s.error {
                Poll::Ready(Err(kind.into()))
            } else {
                s.tx_shutdown = true;
                if s.fin_queued {
                    Poll::Ready(Ok(()))
                } else {
                    s.write_waker = Some(cx.waker().clone());
                    wake = s.mark_queued();
                    Poll::Pending
                }
            }
        };
        if wake {
            self.hub.wake(self.id);
        }
        result
    }
}

impl Drop for TcpStream {
    fn drop(&mut self) {
        let wake = {
            let mut s = StreamState::lock(&self.state);
            s.dropped = true;
            if s.rx_bytes > 0 {
                s.had_unread_rx = true;
                s.rx.clear();
                s.rx.shrink_to_fit();
                s.rx_bytes = 0;
            }
            s.read_waker = None;
            s.write_waker = None;
            s.mark_queued()
        };
        if wake {
            self.hub.wake(self.id);
        }
    }
}
