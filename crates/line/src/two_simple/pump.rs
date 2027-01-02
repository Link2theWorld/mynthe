//! 隧道分路以后的后台任务：主连接的收、发、回报。客户端和服务端共用。

use std::collections::VecDeque;
use std::future::poll_fn;
use std::sync::Arc;

use bytes::Bytes;
use tokio::sync::{mpsc, watch};

use super::lanes::{In, Out, WireWriter, run_ack_lane, run_sender_lane};
use super::stripe::{MAIN_PATH, Receiver, Stripes};
use super::stripe_tx::Sender;
use super::wire::{EXT_START, Event, FrameDecoder};
use crate::LineError;

/// 改成分路时找别的连接来帮忙。服务端不用找，对方会自己连过来。
pub trait Help: Send + Sync {
    /// `sends` 是帮着搬这边发出去的，还是收进来的。`done` 变了就是搬完了，`stop` 变了就是不要了。
    fn call(
        &self,
        stripes: &Arc<Stripes>,
        sends: bool,
        done: watch::Receiver<bool>,
        stop: &watch::Receiver<bool>,
    );
}

/// 后台任务要用的。
pub struct Ctx<O> {
    pub help: Arc<dyn Help>,
    pub stripes: Arc<Stripes>,
    pub writer: Arc<WireWriter<O>>,
    pub stop: watch::Receiver<bool>,
}

impl<O> Clone for Ctx<O> {
    fn clone(&self) -> Self {
        Self {
            help: self.help.clone(),
            stripes: self.stripes.clone(),
            writer: self.writer.clone(),
            stop: self.stop.clone(),
        }
    }
}

/// 主连接在升格分路后，把仍属普通下行的数据交给 `Tunnel::poll_read`。
pub enum DownMsg {
    Data(Bytes),
    SwitchMulti,
    End,
    Err(LineError),
}

#[cfg(test)]
pub static UP_SPLITS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
#[cfg(test)]
pub static DOWN_SPLITS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

pub fn spawn_up_multi<O: Out>(ctx: Ctx<O>, sender: Arc<Sender>) {
    #[cfg(test)]
    UP_SPLITS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    sender.register_path(MAIN_PATH);
    let mut stop = ctx.stop.clone();
    tokio::spawn(async move {
        if ctx.writer.send_ext(EXT_START, 0, &[], false).await.is_err() {
            sender.drop_path(MAIN_PATH);
            return;
        }
        ctx.help.call(&ctx.stripes, true, sender.subscribe_done(), &ctx.stop);
        run_sender_lane(MAIN_PATH, sender, ctx.writer, &mut stop).await;
    });
}

pub fn spawn_down_multi<O: Out>(ctx: Ctx<O>, rx: Arc<Receiver>) {
    #[cfg(test)]
    DOWN_SPLITS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut stop = ctx.stop.clone();
    ctx.help.call(&ctx.stripes, false, rx.subscribe_done(), &ctx.stop);
    tokio::spawn(async move {
        if !ctx.writer.keep().await {
            return;
        }
        run_ack_lane(MAIN_PATH, rx, ctx.writer, &mut stop).await;
    });
}

/// 持续泵取主连接下行事件，负责：喂 `Ack` 给发送端、送普通数据给上层、检测下行 `Start`。
pub async fn pump_main_recv<O: Out, I: In<O>>(
    ctx: Ctx<O>,
    mut recv: I,
    mut dec: FrameDecoder,
    mut events: VecDeque<Event>,
    status_ok: bool,
    mut down_multi: bool,
    plain_tx: mpsc::Sender<DownMsg>,
) {
    let mut stop = ctx.stop.clone();
    let res: Result<(), LineError> = async {
        if !status_ok {
            tokio::select! {
                biased;
                _ = stop.changed() => return Err(LineError::Closed),
                ready = poll_fn(|cx| recv.poll_ready(cx)) => ready?,
            }
        }
        loop {
            if drain_main_events(&ctx, &mut dec, &mut events, &mut down_multi, &plain_tx).await? {
                return Ok(());
            }
            let chunk = tokio::select! {
                biased;
                _ = stop.changed() => return Err(LineError::Closed),
                next = poll_fn(|cx| recv.poll_data(cx)) => next,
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

async fn drain_main_events<O: Out>(
    ctx: &Ctx<O>,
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
