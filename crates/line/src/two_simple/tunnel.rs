//! 一条 2Simple 隧道，对外是普通的 `AsyncRead + AsyncWrite` 流。客户端和服务端共用。
//!
//! 管：正常结束与意外中断的区分、单路直传与双向分路的无缝切换。
//! 不管：流是怎么开的、从哪里找别的连接来帮忙（`Help`，两头各有各的）。

use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use bytes::{Buf, Bytes};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::runtime::Handle;
use tokio::sync::{mpsc, watch};
use tokio::time::{Instant, timeout};

use super::lanes::{In, Out, WireWriter};
use super::pump::{Ctx, DownMsg, Help, pump_main_recv, spawn_down_multi, spawn_up_multi};
use super::stripe::{Receiver, Stripes};
use super::stripe_tx::{BulkDetector, Sender};
use super::wire::{EXT_ACK, EXT_START, Event, FrameDecoder, FrameEncoder, MAX_DATA};
use crate::LineError;

/// 正常说完以后，最多等尾巴这么久。
pub const TAIL: Duration = Duration::from_secs(120);

struct DirectState<O, I> {
    send: O,
    recv: I,
    enc: FrameEncoder,
    dec: FrameDecoder,
    events: VecDeque<Event>,
    status_ok: bool,
    pending_tx: Bytes,
    pending_end: bool,
    bulk: BulkDetector,
    up_ended: bool,
    down_ended: bool,
}

type PlainTxFuture = Pin<Box<dyn Future<Output = Result<(), LineError>> + Send>>;

/// 分路以后要记的。
struct MultiState<O> {
    writer: Arc<WireWriter<O>>,
    plain_rx: Option<mpsc::Receiver<DownMsg>>,
    recv_multi: Option<Arc<Receiver>>,
    send_multi: Option<Arc<Sender>>,
    bulk: BulkDetector,
    pending_plain_tx: Option<PlainTxFuture>,
    up_ended: bool,
    down_ended: bool,
    stop: watch::Sender<bool>,
}

impl<O: Out> MultiState<O> {
    /// 两头都说完了，可上行的尾巴可能还在路上。这时停掉后台任务，等于叫服务器作废，尾巴就丢了。
    /// 让它们自己走完，太久没走完才停。
    fn let_finish(self) {
        if let Ok(runtime) = Handle::try_current() {
            runtime.spawn(async move { timeout(TAIL, self.stop.closed()).await });
        }
    }

    fn abort(&self, stripes: &Stripes, err: Option<LineError>) {
        let _ = self.stop.send_replace(true);
        stripes.stop(err);
        self.writer.cancel();
    }
}

enum Mode<O, I> {
    Direct(Box<DirectState<O, I>>),
    Multi(Box<MultiState<O>>),
    Failed(LineError),
}

/// 一条已经开好的隧道。
pub struct Tunnel<O: Out, I: In<O>> {
    help: Arc<dyn Help>,
    stripes: Arc<Stripes>,
    mode: Mode<O, I>,
    read_buf: Bytes,
}

impl<O: Out, I: In<O>> Tunnel<O, I> {
    pub fn new(
        (send, recv): (O, I),
        enc: FrameEncoder,
        bulk: BulkDetector,
        stripes: Arc<Stripes>,
        help: Arc<dyn Help>,
    ) -> Self {
        let mode = Mode::Direct(Box::new(DirectState {
            send,
            recv,
            enc,
            dec: FrameDecoder::default(),
            events: VecDeque::new(),
            status_ok: false,
            pending_tx: Bytes::new(),
            pending_end: false,
            bulk,
            up_ended: false,
            down_ended: false,
        }));
        Self { help, stripes, mode, read_buf: Bytes::new() }
    }

    fn fail(&mut self, err: LineError) -> io::Error {
        if let Mode::Multi(m) = &self.mode {
            m.abort(&self.stripes, Some(err.clone()));
        }
        self.read_buf = Bytes::new();
        self.mode = Mode::Failed(err.clone());
        err.into()
    }

    /// 把单路 `Direct` 无缝升格为 `Multi`（可由上行大流量触发，或由下行收到 `Start` 触发）。
    fn promote_to_multi(&mut self, split_up: bool, split_down: bool) -> Result<(), LineError> {
        let old = std::mem::replace(&mut self.mode, Mode::Failed(LineError::Closed));
        let Mode::Direct(d) = old else { return Err(LineError::Closed) };
        let stripes = self.stripes.clone();
        // 上行编好了还没发完的、已经说完了的，都要交代清楚，不然会丢一截。
        let writer =
            WireWriter::resume(d.send, d.enc, d.pending_tx.clone(), d.up_ended && !d.pending_end);
        if !d.pending_tx.is_empty() {
            let writer = writer.clone();
            tokio::spawn(async move { writer.flush().await });
        }
        let (stop, stop_rx) = watch::channel(false);
        let (plain_tx, plain_rx) = mpsc::channel(32);

        let recv_multi = split_down.then(|| stripes.start_recv());
        let send_multi = if split_up { Some(stripes.start_send()?) } else { None };
        let (help, writer2) = (self.help.clone(), writer.clone());
        let ctx = Ctx { help, stripes, writer: writer2, stop: stop_rx };
        if let Some(rx) = recv_multi.clone() {
            spawn_down_multi(ctx.clone(), rx);
        }
        if let Some(tx) = send_multi.clone() {
            spawn_up_multi(ctx.clone(), tx);
        }
        tokio::spawn(pump_main_recv(
            ctx,
            d.recv,
            d.dec,
            d.events,
            d.status_ok,
            split_down,
            plain_tx,
        ));
        self.mode = Mode::Multi(Box::new(MultiState {
            writer,
            plain_rx: (!split_down).then_some(plain_rx),
            recv_multi,
            send_multi,
            bulk: d.bulk,
            pending_plain_tx: None,
            up_ended: d.up_ended,
            down_ended: d.down_ended,
            stop,
        }));
        Ok(())
    }

    fn drain_read_buf(&mut self, out: &mut ReadBuf<'_>) -> bool {
        if self.read_buf.is_empty() {
            return false;
        }
        let n = self.read_buf.len().min(out.remaining());
        out.put_slice(self.read_buf.get(..n).unwrap_or_default());
        self.read_buf.advance(n);
        if self.read_buf.is_empty() {
            self.read_buf = Bytes::new();
        }
        true
    }
}

impl<O: Out, I: In<O>> AsyncRead for Tunnel<O, I> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = &mut *self;
        if out.remaining() == 0 || me.drain_read_buf(out) {
            return Poll::Ready(Ok(()));
        }
        match &me.mode {
            Mode::Failed(e) => Poll::Ready(Err(e.clone().into())),
            Mode::Direct(_) => me.poll_read_direct(cx, out),
            Mode::Multi(_) => me.poll_read_multi(cx, out),
        }
    }
}

impl<O: Out, I: In<O>> Tunnel<O, I> {
    fn fail_unless_got(
        &mut self,
        err: LineError,
        got: bool,
        unexpected: bool,
    ) -> Poll<io::Result<()>> {
        let io_err = self.fail(err);
        if got {
            Poll::Ready(Ok(()))
        } else if unexpected {
            Poll::Ready(Err(io::Error::new(io::ErrorKind::UnexpectedEof, io_err)))
        } else {
            Poll::Ready(Err(io_err))
        }
    }

    fn poll_read_direct(
        &mut self,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let _ = self.drain_direct_tx(cx)?;
        let before = out.filled().len();
        while out.remaining() > 0 {
            let Mode::Direct(d) = &mut self.mode else { break };
            if d.down_ended {
                break;
            }
            if !d.status_ok {
                if let Err(e) = ready!(d.recv.poll_ready(cx)) {
                    return Poll::Ready(Err(self.fail(e)));
                }
                d.status_ok = true;
            }
            let got = out.filled().len() > before;
            if let Some(ev) = d.events.pop_front() {
                match ev {
                    Event::Data(b) => {
                        self.read_buf = b;
                        self.drain_read_buf(out);
                    }
                    Event::End => {
                        d.down_ended = true;
                        break;
                    }
                    Event::Ext { kind: EXT_START, .. } => {
                        if let Err(e) = self.promote_to_multi(false, true) {
                            return Poll::Ready(Err(e.into()));
                        }
                        return if got {
                            Poll::Ready(Ok(()))
                        } else {
                            self.poll_read_multi(cx, out)
                        };
                    }
                    Event::Ext { kind: EXT_ACK, at: 0, data } if data.is_empty() => {}
                    Event::Ext { .. } => {
                        return self.fail_unless_got(LineError::Protocol("分路帧不对"), got, false);
                    }
                }
                continue;
            }
            match d.recv.poll_data(cx) {
                Poll::Ready(Some(Ok(chunk))) => {
                    if let Err(e) = d.dec.feed(chunk, &mut d.events) {
                        return self.fail_unless_got(e, got, false);
                    }
                }
                Poll::Ready(Some(Err(e))) => return self.fail_unless_got(e, got, false),
                Poll::Ready(None) if d.dec.is_ended() => {
                    d.down_ended = true;
                    break;
                }
                Poll::Ready(None) => return self.fail_unless_got(LineError::Closed, got, true),
                Poll::Pending if got => break,
                Poll::Pending => return Poll::Pending,
            }
        }
        Poll::Ready(Ok(()))
    }

    fn poll_read_multi(
        &mut self,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            let Mode::Multi(m) = &mut self.mode else {
                return Poll::Ready(Ok(()));
            };
            if m.down_ended {
                return Poll::Ready(Ok(()));
            }
            if let Some(rx) = m.recv_multi.clone() {
                return match ready!(rx.poll_pop(cx)) {
                    Some(Ok(b)) => {
                        self.read_buf = b;
                        self.drain_read_buf(out);
                        Poll::Ready(Ok(()))
                    }
                    Some(Err(e)) => Poll::Ready(Err(self.fail(e))),
                    None => {
                        if let Mode::Multi(m) = &mut self.mode {
                            m.down_ended = true;
                            if m.up_ended {
                                let w = m.writer.clone();
                                tokio::spawn(async move {
                                    let _ = w.finish().await;
                                });
                            }
                        }
                        Poll::Ready(Ok(()))
                    }
                };
            }
            let Some(plain) = m.plain_rx.as_mut() else {
                m.down_ended = true;
                return Poll::Ready(Ok(()));
            };
            match ready!(plain.poll_recv(cx)) {
                Some(DownMsg::Data(b)) => {
                    self.read_buf = b;
                    self.drain_read_buf(out);
                    return Poll::Ready(Ok(()));
                }
                Some(DownMsg::SwitchMulti) => {
                    m.plain_rx = None;
                    m.recv_multi = Some(self.stripes.start_recv());
                }
                Some(DownMsg::End) => {
                    m.down_ended = true;
                    return Poll::Ready(Ok(()));
                }
                Some(DownMsg::Err(e)) => return Poll::Ready(Err(self.fail(e))),
                None => {
                    let err = self.fail(LineError::Closed);
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::UnexpectedEof, err)));
                }
            }
        }
    }
}

impl<O: Out, I: In<O>> AsyncWrite for Tunnel<O, I> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let me = &mut *self;
        match &me.mode {
            Mode::Failed(e) => Poll::Ready(Err(e.clone().into())),
            _ if data.is_empty() => Poll::Ready(Ok(0)),
            Mode::Direct(_) => me.poll_write_direct(cx, data),
            Mode::Multi(_) => me.poll_write_multi(cx, data),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let me = &mut *self;
        match &me.mode {
            Mode::Failed(e) => Poll::Ready(Err(e.clone().into())),
            Mode::Direct(_) => me.drain_direct_tx(cx),
            Mode::Multi(_) => me.drain_multi_tx(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let me = &mut *self;
        match &me.mode {
            Mode::Failed(e) => Poll::Ready(Err(e.clone().into())),
            Mode::Direct(_) => me.poll_shutdown_direct(cx),
            Mode::Multi(_) => me.poll_shutdown_multi(cx),
        }
    }
}

impl<O: Out, I: In<O>> Tunnel<O, I> {
    fn drain_direct_tx(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            let Mode::Direct(d) = &mut self.mode else { return Poll::Ready(Ok(())) };
            if d.pending_tx.is_empty() {
                if d.pending_end {
                    match ready!(d.send.poll_write(cx, &[], true)) {
                        Ok(_) => d.pending_end = false,
                        Err(e) => return Poll::Ready(Err(self.fail(e))),
                    }
                }
                return Poll::Ready(Ok(()));
            }
            match ready!(d.send.poll_write(cx, &d.pending_tx, d.pending_end)) {
                Ok(n) => {
                    d.pending_tx.advance(n);
                    d.bulk.wrote(Instant::now());
                    if d.pending_tx.is_empty() {
                        d.pending_tx = Bytes::new();
                        d.pending_end = false;
                        return Poll::Ready(Ok(()));
                    }
                }
                Err(e) => return Poll::Ready(Err(self.fail(e))),
            }
        }
    }

    fn poll_write_direct(&mut self, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        ready!(self.drain_direct_tx(cx))?;
        let (should_split, take) = {
            let Mode::Direct(d) = &mut self.mode else {
                return Poll::Ready(Err(LineError::Closed.into()));
            };
            if d.up_ended {
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            }
            let take = data.len().min(MAX_DATA);
            let split = d.bulk.observe(Instant::now(), take) && d.recv.is_ready();
            (split, take)
        };
        if should_split {
            if let Err(e) = self.promote_to_multi(true, false) {
                return Poll::Ready(Err(e.into()));
            }
            return self.poll_write_multi(cx, data);
        }
        let Mode::Direct(d) = &mut self.mode else {
            return Poll::Ready(Err(LineError::Closed.into()));
        };
        let mut frame = Vec::new();
        if let Err(e) = d.enc.encode_data(data.get(..take).unwrap_or_default(), &mut frame) {
            return Poll::Ready(Err(self.fail(e)));
        }
        d.pending_tx = Bytes::from(frame);
        let _ = self.drain_direct_tx(cx)?;
        Poll::Ready(Ok(take))
    }

    fn drain_multi_tx(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Mode::Multi(m) = &mut self.mode else { return Poll::Ready(Ok(())) };
        if let Some(fut) = m.pending_plain_tx.as_mut() {
            match ready!(fut.as_mut().poll(cx)) {
                Ok(()) => m.pending_plain_tx = None,
                Err(e) => return Poll::Ready(Err(self.fail(e))),
            }
        }
        Poll::Ready(Ok(()))
    }

    fn poll_write_multi(&mut self, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        ready!(self.drain_multi_tx(cx))?;
        let Mode::Multi(m) = &mut self.mode else {
            return Poll::Ready(Err(LineError::Closed.into()));
        };
        if m.up_ended {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if let Some(sender) = m.send_multi.clone() {
            return match ready!(sender.poll_push(cx, data)) {
                Ok(n) => Poll::Ready(Ok(n)),
                Err(e) => Poll::Ready(Err(self.fail(e))),
            };
        }
        let take = data.len().min(MAX_DATA);
        if m.bulk.observe(Instant::now(), take) {
            let sender = match self.stripes.start_send() {
                Ok(sender) => sender,
                Err(e) => return Poll::Ready(Err(self.fail(e))),
            };
            m.send_multi = Some(sender.clone());
            let (help, stripes) = (self.help.clone(), self.stripes.clone());
            let ctx = Ctx { help, stripes, writer: m.writer.clone(), stop: m.stop.subscribe() };
            spawn_up_multi(ctx, sender.clone());
            return match ready!(sender.poll_push(cx, data)) {
                Ok(n) => Poll::Ready(Ok(n)),
                Err(e) => Poll::Ready(Err(self.fail(e))),
            };
        }
        let writer = m.writer.clone();
        let owned = data.get(..take).unwrap_or_default().to_vec();
        m.pending_plain_tx = Some(Box::pin(async move { writer.write_data(&owned).await }));
        let _ = self.drain_multi_tx(cx)?;
        Poll::Ready(Ok(take))
    }

    fn poll_shutdown_direct(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.drain_direct_tx(cx))?;
        let Mode::Direct(d) = &mut self.mode else { return Poll::Ready(Ok(())) };
        if !d.up_ended {
            let mut frame = Vec::new();
            if let Err(e) = d.enc.encode_data(&[], &mut frame) {
                return Poll::Ready(Err(self.fail(e)));
            }
            d.pending_tx = Bytes::from(frame);
            d.pending_end = true;
            d.up_ended = true;
        }
        self.drain_direct_tx(cx)
    }

    fn poll_shutdown_multi(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.drain_multi_tx(cx))?;
        let Mode::Multi(m) = &mut self.mode else { return Poll::Ready(Ok(())) };
        if let Some(sender) = m.send_multi.clone()
            && let Err(e) = ready!(sender.poll_finish(cx))
        {
            return Poll::Ready(Err(self.fail(e)));
        }
        let Mode::Multi(m) = &mut self.mode else { return Poll::Ready(Ok(())) };
        if !m.up_ended {
            m.up_ended = true;
            let writer = m.writer.clone();
            let finish_all = m.down_ended;
            m.pending_plain_tx = Some(Box::pin(async move {
                writer.close_write().await?;
                if finish_all {
                    writer.finish().await?;
                }
                Ok(())
            }));
        }
        self.drain_multi_tx(cx)
    }
}

impl<O: Out, I: In<O>> Drop for Tunnel<O, I> {
    fn drop(&mut self) {
        match std::mem::replace(&mut self.mode, Mode::Failed(LineError::Closed)) {
            Mode::Direct(d) if d.up_ended && d.down_ended => d.recv.let_finish(d.send),
            Mode::Multi(m) if m.up_ended && m.down_ended => m.let_finish(),
            Mode::Multi(m) => m.abort(&self.stripes, Some(LineError::Closed)),
            _ => {}
        }
    }
}
