//! XHTTP `packet-up` 的写缓冲和 HTTP/2 后台拆包上行任务。
//!
//! 管：按公开说明里的默认值（单包最多 1 MB、最小间隔 30 ms、并发最多 30 个 POST）
//! 把上层写入的字节拆成带序号的 `POST` 请求发出；流丢掉时立刻取消所有在途任务。
//! 不管：下行 `GET` 流的读取和 XHTTP 设置解析（在 `xhttp.rs`）。

use std::collections::VecDeque;
use std::io;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, Waker};

use bytes::Bytes;
use http::Method;
use tokio::sync::{Notify, Semaphore};
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep_until};

use super::xhttp::{
    SC_MAX_BUFFERED_POSTS, SC_MAX_EACH_POST_BYTES, SC_MIN_POSTS_INTERVAL, XhttpMeta,
};
use crate::LineError;
use crate::h2pool::{CHUNK, Pool, failure};

/// 写缓冲上限，达到后对调用方施加反压。
const UP_BUFFER_CAP: usize = 2 * SC_MAX_EACH_POST_BYTES;

/// `packet-up` 的写队列：调用方往里塞字节，后台任务按间隔和单包上限攒成 `POST` 发出去。
pub struct UpBuf {
    state: Mutex<UpState>,
    notify: Notify,
}

struct UpState {
    buf: VecDeque<u8>,
    closed: bool,
    aborted: bool,
    done: bool,
    error: Option<LineError>,
    writer: Option<Waker>,
}

impl UpBuf {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(UpState {
                buf: VecDeque::new(),
                closed: false,
                aborted: false,
                done: false,
                error: None,
                writer: None,
            }),
            notify: Notify::new(),
        }
    }

    pub fn poll_push(&self, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        let mut s = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(e) = &s.error {
            return Poll::Ready(Err(e.clone().into()));
        }
        if s.closed || s.aborted {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let room = UP_BUFFER_CAP.saturating_sub(s.buf.len());
        if room == 0 {
            s.writer = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let take = room.min(data.len());
        s.buf.extend(data.get(..take).unwrap_or(data));
        drop(s);
        self.notify.notify_one();
        Poll::Ready(Ok(take))
    }

    pub fn poll_close(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut s = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(e) = &s.error {
            return Poll::Ready(Err(e.clone().into()));
        }
        s.closed = true;
        if s.done {
            return Poll::Ready(Ok(()));
        }
        s.writer = Some(cx.waker().clone());
        drop(s);
        self.notify.notify_one();
        Poll::Pending
    }

    pub fn error(&self) -> Option<LineError> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner).error.clone()
    }

    pub fn abort(&self) {
        let mut s = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        s.aborted = true;
        s.buf.clear();
        s.buf.shrink_to_fit();
        if let Some(w) = s.writer.take() {
            w.wake();
        }
        drop(s);
        self.notify.notify_one();
    }

    pub fn is_aborted(&self) -> bool {
        self.state.lock().unwrap_or_else(PoisonError::into_inner).aborted
    }

    pub fn is_closed(&self) -> bool {
        self.state.lock().unwrap_or_else(PoisonError::into_inner).closed
    }

    pub fn set_error(&self, e: LineError) {
        let mut s = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        s.error = Some(e);
        if let Some(w) = s.writer.take() {
            w.wake();
        }
    }

    pub fn mark_done(&self) {
        let mut s = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        s.done = true;
        if let Some(w) = s.writer.take() {
            w.wake();
        }
    }

    /// 等到有数据、关闭或取消。返回真表示被取消，应该立刻停。
    pub async fn wait_ready(&self) -> bool {
        loop {
            let notified = self.notify.notified();
            {
                let s = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                if s.aborted {
                    return true;
                }
                if !s.buf.is_empty() || s.closed {
                    return false;
                }
            }
            notified.await;
        }
    }

    /// 等到指定时刻，或者中途被取消（返回真）。
    pub async fn sleep_until_or_abort(&self, due: Instant) -> bool {
        loop {
            let notified = self.notify.notified();
            if self.is_aborted() {
                return true;
            }
            tokio::select! {
                biased;
                () = notified => {
                    if self.is_aborted() {
                        return true;
                    }
                }
                () = sleep_until(due) => return self.is_aborted(),
            }
        }
    }

    pub fn take_chunk(&self, max: usize) -> Option<Vec<u8>> {
        let mut s = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if s.buf.is_empty() {
            return None;
        }
        let n = s.buf.len().min(max);
        let out: Vec<u8> = s.buf.drain(..n).collect();
        if s.buf.is_empty() {
            s.buf.shrink_to_fit();
        }
        if let Some(w) = s.writer.take() {
            w.wake();
        }
        Some(out)
    }
}

pub async fn run_h2_uploader(
    meta: Arc<XhttpMeta>,
    pool: Arc<Pool>,
    session_path: String,
    up: Arc<UpBuf>,
) {
    let permits = Arc::new(Semaphore::new(SC_MAX_BUFFERED_POSTS));
    let mut in_flight: JoinSet<Result<(), LineError>> = JoinSet::new();
    let mut seq = 0u64;
    let mut last_sent: Option<Instant> = None;
    loop {
        if up.wait_ready().await {
            break;
        }
        if let Some(prev) = last_sent {
            let due = prev + SC_MIN_POSTS_INTERVAL;
            if Instant::now() < due && up.sleep_until_or_abort(due).await {
                break;
            }
        }
        let Some(chunk) = up.take_chunk(SC_MAX_EACH_POST_BYTES) else {
            if up.is_closed() {
                break;
            }
            continue;
        };
        let Ok(permit) = permits.clone().acquire_owned().await else { break };
        if up.is_aborted() {
            break;
        }
        let path = format!("{session_path}/{seq}");
        seq += 1;
        last_sent = Some(Instant::now());
        let (m, p) = (meta.clone(), pool.clone());
        in_flight.spawn(async move {
            let _permit = permit;
            send_h2_post(&m, &p, &path, chunk).await
        });
        while let Some(res) = in_flight.try_join_next() {
            if let Ok(Err(e)) = res {
                up.set_error(e);
                return;
            }
        }
    }
    if up.is_aborted() {
        in_flight.abort_all();
        return;
    }
    while let Some(res) = in_flight.join_next().await {
        if let Ok(Err(e)) = res {
            up.set_error(e);
            return;
        }
    }
    up.mark_done();
}

async fn send_h2_post(
    meta: &XhttpMeta,
    pool: &Arc<Pool>,
    path: &str,
    body: Vec<u8>,
) -> Result<(), LineError> {
    let mut opened = pool
        .open(body.is_empty(), || {
            meta.build_h2_request(
                Method::POST,
                path,
                Some("application/octet-stream"),
                Some(body.len()),
            )
        })
        .await?;
    let mut rest = Bytes::from(body);
    while !rest.is_empty() {
        let want = rest.len().min(CHUNK);
        opened.send.reserve_capacity(want);
        let room = loop {
            if opened.send.capacity() > 0 {
                break opened.send.capacity().min(want);
            }
            match std::future::poll_fn(|cx| opened.send.poll_capacity(cx)).await {
                Some(Ok(_)) => {}
                Some(Err(e)) => return Err(failure(e)),
                None => return Err(LineError::Closed),
            }
        };
        let piece = rest.split_to(room);
        opened.send.send_data(piece, rest.is_empty()).map_err(failure)?;
    }
    let resp = opened.response.await.map_err(failure)?;
    if !(200..300).contains(&resp.status().as_u16()) {
        return Err(LineError::Protocol("XHTTP 上行包被拒绝"));
    }
    // 等到服务端发出 END_STREAM 再丢掉响应流，免得 h2 发 RST_STREAM(CANCEL) 触发对方快速重置保护。
    let mut body = resp.into_body();
    while let Some(chunk) = body.data().await {
        let bytes = chunk.map_err(failure)?;
        let _ = body.flow_control().release_capacity(bytes.len());
    }
    Ok(())
}
