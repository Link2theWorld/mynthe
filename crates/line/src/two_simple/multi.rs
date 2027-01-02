//! 客户端分路时找帮手：另开几条连接一起搬。
//!
//! 管：拉起辅助连接、在上面开流、等服务端答应。
//! 不管：在这些流上怎么搬（在 `lanes`）、隧道本身（在 `tunnel`）。

use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use tokio::sync::watch;
use tokio::time::timeout;

use super::h2_stream::{H2Recv, H2Send};
use super::head::Card;
use super::lanes::{In, Out, run_helper_lane};
use super::pool::{HELPER_SLOTS, HelperPool, Pool};
use super::pump::Help;
use super::stripe::Stripes;
use super::wire::Hello;
use crate::LineError;

/// 辅助连接开流最多等这么久。
const HELPER_TIMEOUT: Duration = Duration::from_secs(15);

impl Out for H2Send {
    fn poll_write(
        &self,
        cx: &mut Context<'_>,
        data: &[u8],
        end: bool,
    ) -> Poll<Result<usize, LineError>> {
        Self::poll_write(self, cx, data, end)
    }

    fn cancel(&self) {
        Self::cancel(self);
    }
}

impl In<H2Send> for H2Recv {
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), LineError>> {
        self.poll_status(cx).map(|code| map_status(code?))
    }

    fn is_ready(&self) -> bool {
        self.status_now() == Some(200)
    }

    fn poll_data(&mut self, cx: &mut Context<'_>) -> Poll<Option<Result<Bytes, LineError>>> {
        Self::poll_data(self, cx)
    }

    fn let_finish(self, out: H2Send) {
        Self::let_finish(self, out);
    }
}

fn map_status(code: u16) -> Result<(), LineError> {
    match code {
        200 => Ok(()),
        401 | 403 | 404 | 407 => Err(LineError::Auth),
        502..=504 => Err(LineError::Target),
        _ => Err(LineError::Protocol("服务器拒绝了隧道")),
    }
}

/// 一条隧道可以从哪里找帮手。
#[derive(Clone)]
pub struct Friends {
    pub id: [u8; 8],
    pub card: Arc<Card>,
    pub pool: Arc<Pool>,
    pub helpers: Arc<HelperPool>,
}

impl Help for Friends {
    /// 拉起几条辅助连接一起搬，搬完或隧道关闭即停。
    fn call(
        &self,
        stripes: &Arc<Stripes>,
        sends: bool,
        done: watch::Receiver<bool>,
        stop: &watch::Receiver<bool>,
    ) {
        for slot in 0..HELPER_SLOTS {
            let (me, stripes) = (self.clone(), stripes.clone());
            tokio::spawn(me.help(stripes, slot, sends, done.clone(), stop.clone()));
        }
    }
}

impl Friends {
    async fn help(
        self,
        stripes: Arc<Stripes>,
        slot: usize,
        sends: bool,
        mut done: watch::Receiver<bool>,
        mut stop: watch::Receiver<bool>,
    ) {
        if *done.borrow() || *stop.borrow() {
            return;
        }
        let mut lease = tokio::select! {
            biased;
            _ = stop.changed() => return,
            _ = done.changed() => return,
            r = timeout(HELPER_TIMEOUT, self.helpers.acquire(slot, &self.pool)) => match r {
                Ok(Ok(l)) => l,
                _ => return,
            }
        };
        let Some(seat) = lease.take_seat() else { return };
        let hello = Hello { target: String::new(), id: self.id, up: sends, room: 0 };
        let conn = seat.conn().clone();
        let Ok((send, recv)) = conn.open(seat, &self.card, &hello) else { return };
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
        run_helper_lane(stripes, sends, (send, recv), (stop, done)).await;
        drop(lease);
    }
}
