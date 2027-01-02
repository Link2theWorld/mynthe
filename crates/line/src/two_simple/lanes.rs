//! 一条隧道用到的每一条 HTTP/2 流：写帧、搬块、报告到了多少。客户端和服务端共用。
//!
//! 管：串行写帧器（`WireWriter`）、每一路的发送和回报。
//! 不管：流是怎么开的（客户端在 `multi`，服务端在 `serve`）、分块调度（在 `stripe_tx`）。

use std::collections::VecDeque;
use std::future::poll_fn;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use tokio::sync::{Mutex as AsyncMutex, watch};
use tokio::time::timeout;

use super::stripe::{Receiver, Stripes};
use super::stripe_tx::{SendWork, Sender};
use super::wire::{EXT_ACK, EXT_CHUNK, EXT_END, Event, FrameDecoder, FrameEncoder, MAX_DATA};
use crate::LineError;

/// 帮忙的那一路搬完以后，最多等对方收尾这么久。
const HELPER_TAIL: Duration = Duration::from_secs(5);

/// 一条流写的那一半。丢掉时还没说完的，要告诉对方作废。
pub trait Out: Send + Sync + 'static {
    /// 写一段，返回收进了多少。`end` 是写完这段就结束这个方向，`data` 为空也可以只结束。
    fn poll_write(
        &self,
        cx: &mut Context<'_>,
        data: &[u8],
        end: bool,
    ) -> Poll<Result<usize, LineError>>;

    /// 作废整条流。
    fn cancel(&self);
}

/// 一条流读的那一半。
pub trait In<O>: Send + Sized + 'static {
    /// 对方答应了没有。答应之前没有内容可读。
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), LineError>>;

    /// 现在知不知道对方已经答应了。
    fn is_ready(&self) -> bool;

    /// 下一段内容；没有了就是对方正常说完。
    fn poll_data(&mut self, cx: &mut Context<'_>) -> Poll<Option<Result<Bytes, LineError>>>;

    /// 两头都说完了，尾巴可能还在路上：等它走完再丢。
    fn let_finish(self, out: O);
}

async fn write_all<O: Out>(out: &O, mut data: &[u8], end: bool) -> Result<(), LineError> {
    if data.is_empty() && end {
        poll_fn(|cx| out.poll_write(cx, &[], true)).await?;
        return Ok(());
    }
    while !data.is_empty() {
        let n = poll_fn(|cx| out.poll_write(cx, data, end)).await?;
        data = data.get(n..).unwrap_or_default();
    }
    Ok(())
}

/// 串行化单条 HTTP/2 流上的 2Simple 帧写入，支持分路时数据与 `Ack` 共用主连接。
pub struct WireWriter<O> {
    inner: AsyncMutex<WireWriterInner>,
    send: O,
}

struct WireWriterInner {
    enc: FrameEncoder,
    /// 单路直传时编好了还没发完的，可能只剩半帧。不管谁先来写，都要先把它发完。
    left: Bytes,
    keep: bool,
    closed: bool,
}

impl WireWriterInner {
    async fn settle<O: Out>(&mut self, send: &O) -> Result<(), LineError> {
        let left = std::mem::take(&mut self.left);
        write_all(send, &left, false).await
    }
}

impl<O: Out> WireWriter<O> {
    pub fn new(send: O, enc: FrameEncoder) -> Arc<Self> {
        Self::resume(send, enc, Bytes::new(), false)
    }

    /// 接着单路直传写。`left` 是还没发完的，`closed` 是这个方向已经收了尾。
    pub fn resume(send: O, enc: FrameEncoder, left: Bytes, closed: bool) -> Arc<Self> {
        let inner = AsyncMutex::new(WireWriterInner { enc, left, keep: false, closed });
        Arc::new(Self { inner, send })
    }

    /// 把留下来没发完的发掉。
    pub async fn flush(&self) -> Result<(), LineError> {
        self.inner.lock().await.settle(&self.send).await
    }

    pub async fn keep(&self) -> bool {
        let mut g = self.inner.lock().await;
        if g.closed {
            return false;
        }
        g.keep = true;
        true
    }

    pub async fn write_data(&self, data: &[u8]) -> Result<(), LineError> {
        let mut g = self.inner.lock().await;
        if g.closed {
            return Err(LineError::Closed);
        }
        g.settle(&self.send).await?;
        let mut pos = 0usize;
        let mut buf = Vec::new();
        while pos < data.len() {
            let end = (pos + MAX_DATA).min(data.len());
            buf.clear();
            g.enc.encode_data(data.get(pos..end).unwrap_or_default(), &mut buf)?;
            write_all(&self.send, &buf, false).await?;
            pos = end;
        }
        Ok(())
    }

    pub async fn close_write(&self) -> Result<(), LineError> {
        let mut g = self.inner.lock().await;
        if g.closed {
            return Ok(());
        }
        g.settle(&self.send).await?;
        let mut buf = Vec::new();
        g.enc.encode_data(&[], &mut buf)?;
        let last = !g.keep;
        if last {
            g.closed = true;
        }
        write_all(&self.send, &buf, last).await
    }

    pub async fn send_ext(
        &self,
        kind: u8,
        at: u64,
        data: &[u8],
        last: bool,
    ) -> Result<(), LineError> {
        let mut g = self.inner.lock().await;
        if g.closed {
            return Err(LineError::Closed);
        }
        g.settle(&self.send).await?;
        let mut buf = Vec::new();
        FrameEncoder::encode_ext(kind, at, data, &mut buf)?;
        if last {
            g.closed = true;
        }
        write_all(&self.send, &buf, last).await
    }

    pub async fn finish(&self) -> Result<(), LineError> {
        let mut g = self.inner.lock().await;
        if g.closed {
            return Ok(());
        }
        g.closed = true;
        g.settle(&self.send).await?;
        let mut buf = Vec::new();
        FrameEncoder::encode_ext(EXT_ACK, 0, &[], &mut buf)?;
        write_all(&self.send, &buf, true).await
    }

    pub fn cancel(&self) {
        self.send.cancel();
    }
}

pub async fn run_sender_lane<O: Out>(
    path_id: usize,
    sender: Arc<Sender>,
    writer: Arc<WireWriter<O>>,
    stop: &mut watch::Receiver<bool>,
) {
    loop {
        let work = tokio::select! {
            biased;
            _ = stop.changed() => break,
            w = sender.take(path_id) => w,
        };
        let Some(work) = work else { return };
        let res = match work {
            SendWork::Chunk { at, data } => writer.send_ext(EXT_CHUNK, at, &data, false).await,
            SendWork::End(total) => writer.send_ext(EXT_END, total, &[], false).await,
        };
        if res.is_err() {
            sender.drop_path(path_id);
            return;
        }
    }
    sender.drop_path(path_id);
}

pub async fn run_ack_lane<O: Out>(
    path_id: usize,
    rx: Arc<Receiver>,
    writer: Arc<WireWriter<O>>,
    stop: &mut watch::Receiver<bool>,
) {
    let mut told = 0u64;
    loop {
        let next = tokio::select! {
            biased;
            _ = stop.changed() => return,
            a = rx.next_ack(path_id, told) => a,
        };
        let Some((at, got, is_final)) = next else { return };
        let payload = got.to_be_bytes();
        if writer.send_ext(EXT_ACK, at, &payload, false).await.is_err() || is_final {
            return;
        }
        told = at;
    }
}

/// 用一条额外的流帮忙搬，直到搬完或者这条流断了。`sends` 是搬这边发出去的，还是收进来的。
/// `stop` 变了就是不要了；`done` 变了就不用再等对方收尾。
pub async fn run_helper_lane<O: Out, I: In<O>>(
    all: Arc<Stripes>,
    sends: bool,
    (send, mut recv): (O, I),
    (mut stop, mut done): (watch::Receiver<bool>, watch::Receiver<bool>),
) {
    let path_id = all.alloc_path();
    let writer = WireWriter::new(send, FrameEncoder::default());
    let stripes = all.clone();
    let mut rx_stop = stop.clone();
    let reader = tokio::spawn(async move {
        let mut dec = FrameDecoder::default();
        let mut events = VecDeque::new();
        loop {
            let next = tokio::select! {
                biased;
                _ = rx_stop.changed() => break,
                n = poll_fn(|cx| recv.poll_data(cx)) => n,
            };
            let Some(Ok(bytes)) = next else { break };
            if dec.feed(bytes, &mut events).is_err() {
                break;
            }
            while let Some(ev) = events.pop_front() {
                match ev {
                    Event::Ext { kind, at, data } => {
                        if stripes.on_ext(path_id, kind, at, data).is_err() {
                            return;
                        }
                    }
                    Event::End | Event::Data(_) => return,
                }
            }
        }
    });
    if sends {
        if let Some(sender) = all.sender() {
            sender.register_path(path_id);
            run_sender_lane(path_id, sender, writer.clone(), &mut stop).await;
        }
    } else {
        let rx = all.start_recv();
        run_ack_lane(path_id, rx, writer.clone(), &mut stop).await;
    }
    if writer.close_write().await.is_ok() {
        tokio::select! {
            biased;
            _ = stop.changed() => {}
            _ = done.changed() => {}
            _ = timeout(HELPER_TAIL, reader) => {}
        }
    } else {
        reader.abort();
    }
}
