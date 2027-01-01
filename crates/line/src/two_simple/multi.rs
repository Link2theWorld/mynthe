//! 隧道分路运行时的后台任务：主路帧泵、主路发送/回报、辅助连接拉起与收尾。
//!
//! 管：串行写帧器（`WireWriter`）、分路上下行任务与辅助路（`spawn_helpers`）。
//! 不管：单路直传读写状态机与 `AsyncRead`/`AsyncWrite` 实现（在 `stream`）。

use std::collections::VecDeque;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use tokio::runtime::Handle;
use tokio::sync::{Mutex as AsyncMutex, mpsc, watch};
use tokio::time::timeout;

use super::h2_stream::{H2Recv, H2Send, TAIL};
use super::head::Card;
use super::pool::{HELPER_SLOTS, HelperPool, Pool};
use super::stripe::{MAIN_PATH, Receiver, Stripes};
use super::stripe_tx::{BulkDetector, SendWork, Sender};
use super::wire::{
    EXT_ACK, EXT_CHUNK, EXT_END, EXT_START, Event, FrameDecoder, FrameEncoder, Hello, MAX_DATA,
};
use crate::LineError;

/// 辅助连接开流超时与收尾等待上限。
const HELPER_TIMEOUT: Duration = Duration::from_secs(15);
const HELPER_TAIL: Duration = Duration::from_secs(5);

/// 串行化单条 HTTP/2 流上的 2Simple 帧写入，支持分路时数据与 `Ack` 共用主连接。
pub struct WireWriter {
    inner: AsyncMutex<WireWriterInner>,
    pub send: H2Send,
}

struct WireWriterInner {
    enc: FrameEncoder,
    /// 单路直传时编好了还没发完的，可能只剩半帧。不管谁先来写，都要先把它发完。
    left: Bytes,
    keep: bool,
    closed: bool,
}

impl WireWriterInner {
    async fn settle(&mut self, send: &H2Send) -> Result<(), LineError> {
        let left = std::mem::take(&mut self.left);
        send.write_all(&left, false).await
    }
}

impl WireWriter {
    pub fn new(send: H2Send, enc: FrameEncoder) -> Arc<Self> {
        Self::resume(send, enc, Bytes::new(), false)
    }

    /// 接着单路直传写。`left` 是还没发完的，`closed` 是这个方向已经收了尾。
    pub fn resume(send: H2Send, enc: FrameEncoder, left: Bytes, closed: bool) -> Arc<Self> {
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
            self.send.write_all(&buf, false).await?;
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
        self.send.write_all(&buf, last).await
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
        self.send.write_all(&buf, last).await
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
        self.send.write_all(&buf, true).await
    }

    pub fn cancel(&self) {
        self.send.cancel();
    }
}

pub type PlainTxFuture = Pin<Box<dyn Future<Output = Result<(), LineError>> + Send>>;

/// 分路状态下的流上下文，由 `TwoSimpleStream` 在进入分路后持有。
pub struct MultiState {
    pub stripes: Arc<Stripes>,
    pub writer: Arc<WireWriter>,
    pub plain_rx: Option<mpsc::Receiver<DownMsg>>,
    pub recv_multi: Option<Arc<Receiver>>,
    pub send_multi: Option<Arc<Sender>>,
    pub bulk: BulkDetector,
    pub pending_plain_tx: Option<PlainTxFuture>,
    pub up_ended: bool,
    pub down_ended: bool,
    pub stop: watch::Sender<bool>,
}

impl MultiState {
    /// 两头都说完了，可上行的尾巴可能还在路上。这时停掉后台任务，等于叫服务器作废，尾巴就丢了。
    /// 让它们自己走完，太久没走完才停。
    pub fn let_finish(self) {
        if let Ok(runtime) = Handle::try_current() {
            runtime.spawn(async move { timeout(TAIL, self.stop.closed()).await });
        }
    }

    pub fn abort(&self, err: Option<LineError>) {
        let _ = self.stop.send_replace(true);
        self.stripes.stop(err);
        self.writer.cancel();
    }

    pub fn start_up(
        &mut self,
        id: [u8; 8],
        card: &Arc<Card>,
        pool: &Arc<Pool>,
        helpers: &Arc<HelperPool>,
    ) -> Result<Arc<Sender>, LineError> {
        let sender = self.stripes.start_send()?;
        let ctx = MultiCtx {
            id,
            card: card.clone(),
            pool: pool.clone(),
            helpers: helpers.clone(),
            stripes: self.stripes.clone(),
            writer: self.writer.clone(),
            stop: self.stop.subscribe(),
        };
        spawn_up_multi(ctx, sender.clone());
        self.send_multi = Some(sender.clone());
        Ok(sender)
    }
}

/// 主连接在升格分路后，把仍属普通下行的数据交给 `TwoSimpleStream::poll_read`。
pub enum DownMsg {
    Data(Bytes),
    SwitchMulti,
    End,
    Err(LineError),
}

#[derive(Clone)]
pub struct MultiCtx {
    pub id: [u8; 8],
    pub card: Arc<Card>,
    pub pool: Arc<Pool>,
    pub helpers: Arc<HelperPool>,
    pub stripes: Arc<Stripes>,
    pub writer: Arc<WireWriter>,
    pub stop: watch::Receiver<bool>,
}

pub fn map_status(code: u16) -> Result<(), LineError> {
    match code {
        200 => Ok(()),
        401 | 403 | 404 | 407 => Err(LineError::Auth),
        502..=504 => Err(LineError::Target),
        _ => Err(LineError::Protocol("服务器拒绝了隧道")),
    }
}

#[cfg(test)]
pub static UP_SPLITS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
#[cfg(test)]
pub static DOWN_SPLITS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

pub fn spawn_up_multi(ctx: MultiCtx, sender: Arc<Sender>) {
    #[cfg(test)]
    UP_SPLITS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    sender.register_path(MAIN_PATH);
    let mut stop = ctx.stop.clone();
    tokio::spawn(async move {
        if ctx.writer.send_ext(EXT_START, 0, &[], false).await.is_err() {
            sender.drop_path(MAIN_PATH);
            return;
        }
        spawn_helpers(ctx.clone(), true, sender.subscribe_done());
        run_sender_lane(MAIN_PATH, sender, ctx.writer, &mut stop).await;
    });
}

pub fn spawn_down_multi(ctx: MultiCtx, rx: Arc<Receiver>) {
    #[cfg(test)]
    DOWN_SPLITS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut stop = ctx.stop.clone();
    let done = rx.subscribe_done();
    spawn_helpers(ctx.clone(), false, done);
    tokio::spawn(async move {
        if !ctx.writer.keep().await {
            return;
        }
        run_ack_lane(MAIN_PATH, rx, ctx.writer, &mut stop).await;
    });
}

async fn run_sender_lane(
    path_id: usize,
    sender: Arc<Sender>,
    writer: Arc<WireWriter>,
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

async fn run_ack_lane(
    path_id: usize,
    rx: Arc<Receiver>,
    writer: Arc<WireWriter>,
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

/// 持续泵取主连接下行事件，负责：喂 `Ack` 给发送端、送普通数据给上层、检测下行 `Start`。
pub async fn pump_main_recv(
    ctx: MultiCtx,
    recv: H2Recv,
    mut dec: FrameDecoder,
    mut events: VecDeque<Event>,
    mut status_ok: bool,
    mut down_multi: bool,
    plain_tx: mpsc::Sender<DownMsg>,
) {
    let mut stop = ctx.stop.clone();
    let res: Result<(), LineError> = async {
        if !status_ok {
            let code = tokio::select! {
                biased;
                _ = stop.changed() => return Err(LineError::Closed),
                r = recv.wait_status() => r?,
            };
            map_status(code)?;
            status_ok = true;
        }
        loop {
            if drain_main_events(&ctx, &mut dec, &mut events, &mut down_multi, &plain_tx).await? {
                return Ok(());
            }
            let chunk = tokio::select! {
                biased;
                _ = stop.changed() => return Err(LineError::Closed),
                next = recv.next_data() => next,
            };
            match chunk {
                Some(Ok(bytes)) => dec.feed(bytes, &mut events)?,
                Some(Err(e)) => return Err(e),
                None => {
                    if !down_multi && !dec.is_ended() {
                        return Err(LineError::Closed);
                    }
                    return Ok(());
                }
            }
        }
    }
    .await;
    if let Err(e) = res {
        let _ = plain_tx.send(DownMsg::Err(e.clone())).await;
        ctx.stripes.stop(Some(e));
    } else if let Some(rx) = ctx.stripes.receiver() {
        rx.stop(None);
    }
}

async fn drain_main_events(
    ctx: &MultiCtx,
    dec: &mut FrameDecoder,
    events: &mut VecDeque<Event>,
    down_multi: &mut bool,
    plain_tx: &mpsc::Sender<DownMsg>,
) -> Result<bool, LineError> {
    while let Some(ev) = events.pop_front() {
        match ev {
            Event::Data(b) => {
                if *down_multi {
                    return Err(LineError::Protocol("分路后又收到普通数据"));
                }
                if plain_tx.send(DownMsg::Data(b)).await.is_err() {
                    return Ok(true);
                }
            }
            Event::End => {
                if *down_multi {
                    if let Some(rx) = ctx.stripes.receiver() {
                        rx.stop(None);
                    }
                } else {
                    let _ = plain_tx.send(DownMsg::End).await;
                }
                dec.resume_ext();
            }
            Event::Ext { kind, at, data } => {
                if ctx.stripes.on_ext(MAIN_PATH, kind, at, data)? && !*down_multi {
                    *down_multi = true;
                    let rx = ctx.stripes.start_recv();
                    let _ = plain_tx.send(DownMsg::SwitchMulti).await;
                    spawn_down_multi(ctx.clone(), rx);
                }
            }
        }
    }
    Ok(false)
}

/// 为指定方向拉起若干条辅助连接一起搬运，搬完或隧道关闭即停。
fn spawn_helpers(ctx: MultiCtx, up: bool, done: watch::Receiver<bool>) {
    for slot in 0..HELPER_SLOTS {
        let ctx = ctx.clone();
        let mut done = done.clone();
        let mut stop = ctx.stop.clone();
        tokio::spawn(async move {
            if *done.borrow() || *stop.borrow() {
                return;
            }
            let mut lease = tokio::select! {
                biased;
                _ = stop.changed() => return,
                _ = done.changed() => return,
                r = timeout(HELPER_TIMEOUT, ctx.helpers.acquire(slot, &ctx.pool)) => match r {
                    Ok(Ok(l)) => l,
                    _ => return,
                }
            };
            let Some(seat) = lease.take_seat() else { return };
            let hello = Hello { target: String::new(), id: ctx.id, up, room: 0 };
            let conn = seat.conn().clone();
            let Ok((send, recv)) = conn.open(seat, &ctx.card, &hello) else { return };
            let status = tokio::select! {
                biased;
                _ = stop.changed() => return,
                _ = done.changed() => return,
                r = timeout(HELPER_TIMEOUT, recv.wait_status()) => match r {
                    Ok(Ok(c)) => c,
                    _ => return,
                }
            };
            if status != 200 {
                return;
            }
            run_helper_lane(ctx, up, send, recv, stop, done).await;
            drop(lease);
        });
    }
}

async fn run_helper_lane(
    ctx: MultiCtx,
    up: bool,
    send: H2Send,
    recv: H2Recv,
    mut stop: watch::Receiver<bool>,
    mut done: watch::Receiver<bool>,
) {
    let path_id = ctx.stripes.alloc_path();
    let writer = WireWriter::new(send, FrameEncoder::default());
    let stripes = ctx.stripes.clone();
    let mut rx_stop = stop.clone();
    let reader = tokio::spawn(async move {
        let mut dec = FrameDecoder::default();
        let mut events = VecDeque::new();
        loop {
            let next = tokio::select! {
                biased;
                _ = rx_stop.changed() => break,
                n = recv.next_data() => n,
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
    if up {
        if let Some(sender) = ctx.stripes.sender() {
            sender.register_path(path_id);
            run_sender_lane(path_id, sender, writer.clone(), &mut stop).await;
        }
    } else {
        let rx = ctx.stripes.start_recv();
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
