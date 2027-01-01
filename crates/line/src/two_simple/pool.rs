//! 连接池与并发拨号竞争：常备两条连接、接十几个请求就换新、提前备好下一条。
//!
//! 管：主连接池、慢拨号二次竞速（先成先用）、分路用的辅助连接池（空闲 30 秒关）。
//! 不管：单条 HTTP/2 连接内部的帧收发（在 `h2_conn`）。

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use model::Dest;
use tokio::sync::{Notify, watch};
use tokio::time::{sleep, timeout};

use super::h2_conn::{Conn, Seat, Timing};
use super::h2_drive::drive;
use crate::h2pool::STUCK;
use crate::pulse::Pulse;
use crate::shell::Below;
use crate::{Dial, LineError};

/// 平时常备的连接条数。
const MAX_CONNS: usize = 2;
/// 靠前的连接积压超过这么多，才考虑分流给第二条或提前备好第二条。
const BUSY_BYTES: f64 = (512 << 10) as f64;
const PICK_BYTES: f64 = (100 << 10) as f64;
/// 第一条开过这么多流就提前备好第二条。
const SECOND_AFTER: usize = 3;
/// 剩余名额不多于这么多时提前备下一条。
const SPARE_LIMIT: usize = 3;
/// 单次拨号加握手的超时。
const DIAL_TIMEOUT: Duration = Duration::from_secs(15);
/// 分路辅助连接个数与空闲关闭时间（2Simple `cmd/2simple/helper.go`）。
pub const HELPER_SLOTS: usize = 4;
const HELPER_IDLE: Duration = Duration::from_secs(30);

/// 共享的拨号参数。
pub struct DialConfig {
    pub server: Dest,
    pub name: Box<str>,
    pub dial: Arc<dyn Dial>,
    pub hello: Arc<hello::Hello>,
    pub timing: Timing,
}

/// 并发拨号竞速：先拨一次，超过 `after` 还没成再拨一次，用先成功的，另一条丢掉取消。
pub async fn race_dial<T, F, Fut>(after: Duration, mut attempt: F) -> Result<T, LineError>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T, LineError>>,
{
    let mut first = Box::pin(attempt());
    let wait = sleep(after);
    tokio::pin!(wait);
    tokio::select! {
        biased;
        res = &mut first => return res,
        () = &mut wait => {}
    }
    let mut second = Box::pin(attempt());
    let mut first_done = false;
    let mut second_done = false;
    loop {
        tokio::select! {
            res = &mut first, if !first_done => match res {
                Ok(v) => return Ok(v),
                Err(e) => {
                    first_done = true;
                    if second_done {
                        return Err(e);
                    }
                }
            },
            res = &mut second, if !second_done => match res {
                Ok(v) => return Ok(v),
                Err(e) => {
                    second_done = true;
                    if first_done {
                        return Err(e);
                    }
                }
            },
        }
    }
}

/// 拨号、浏览器式 TLS 握手（强制核对证书 + ALPN h2），返回就绪的 HTTP/2 连接。
async fn dial_h2(
    cfg: &DialConfig,
    rotate: bool,
    pool: Option<&Arc<Pool>>,
    stop: watch::Receiver<bool>,
) -> Result<Arc<Conn>, LineError> {
    if *stop.borrow() {
        return Err(LineError::Closed);
    }
    let one = || async {
        let wire = cfg.dial.wire(&cfg.server).await.map_err(LineError::dial)?;
        let pulse = Arc::new(Pulse::new());
        let below = Below::watched(wire, pulse.clone(), &*cfg.dial);
        let tls = cfg.hello.browser()?.connect(&cfg.name, below).await?;
        if tls.ssl().selected_alpn_protocol() != Some(b"h2") {
            return Err(LineError::Protocol("服务器不支持 HTTP/2"));
        }
        Ok((tls, pulse))
    };
    let (tls, pulse) = timeout(DIAL_TIMEOUT, race_dial(cfg.timing.race, one))
        .await
        .map_err(|_| LineError::Timeout)??;
    if *stop.borrow() {
        return Err(LineError::Closed);
    }
    let conn = Conn::new(pulse, cfg.timing, rotate);
    let weak = pool.map(Arc::downgrade);
    tokio::spawn(drive(tls, conn.clone(), weak, stop));
    Ok(conn)
}

/// 主连接池。
pub struct Pool {
    pub cfg: DialConfig,
    state: Mutex<PoolState>,
    dial_done: Notify,
    pub stop: watch::Sender<bool>,
    /// 网络换过就响一下：拨到一半的重新拨。
    left: watch::Sender<()>,
}

struct PoolState {
    conns: Vec<Arc<Conn>>,
    dialing: bool,
    round: u64,
    last_err: Option<LineError>,
}

impl Pool {
    pub fn new(cfg: DialConfig) -> Arc<Self> {
        Arc::new(Self {
            cfg,
            state: Mutex::new(PoolState {
                conns: Vec::new(),
                dialing: false,
                round: 0,
                last_err: None,
            }),
            dial_done: Notify::new(),
            stop: watch::Sender::new(false),
            left: watch::Sender::new(()),
        })
    }

    fn lock(&self) -> MutexGuard<'_, PoolState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// 占一条主连接上的流名额；不够时自动拨号并提前预热下一条。
    pub async fn reserve(self: &Arc<Self>) -> Result<Seat, LineError> {
        loop {
            if *self.stop.borrow() {
                return Err(LineError::Closed);
            }
            let (seat, notified, round) = self.pick_or_dial();
            if let Some(seat) = seat {
                if seat.conn().reached_quota() {
                    self.schedule_refill(seat.conn().born());
                }
                return Ok(seat);
            }
            if let Some(fut) = notified {
                fut.await;
                let g = self.lock();
                if g.round != round
                    && let Some(err) = g.last_err.clone()
                {
                    // 路断了的那条说不定过一会儿就通，放到它上面去等。
                    return g.conns.iter().find_map(|c| c.reserve()).ok_or(err);
                }
            }
        }
    }

    fn pick_or_dial(
        self: &Arc<Self>,
    ) -> (Option<Seat>, Option<Pin<Box<tokio::sync::futures::Notified<'_>>>>, u64) {
        let mut g = self.lock();
        g.conns.retain(|c| !c.is_dead() && c.spare().is_some());
        let mut best: Option<(Arc<Conn>, f64)> = None;
        let (mut open, mut total_left) = (0usize, 0usize);
        for c in &g.conns {
            let Some(n) = c.spare() else { continue };
            if n == 0 || c.pulse.stuck() >= STUCK {
                continue;
            }
            open += 1;
            total_left += n;
            let load = c.load();
            match &best {
                None => best = Some((c.clone(), load)),
                Some((_, bl)) if *bl > PICK_BYTES && load < *bl / 2.0 => {
                    best = Some((c.clone(), load));
                }
                _ => {}
            }
        }
        let need_warm = open == 0
            || (open < MAX_CONNS
                && best.as_ref().is_some_and(|(c, load)| {
                    *load > BUSY_BYTES || total_left <= SPARE_LIMIT || c.opened() >= SECOND_AFTER
                }));
        if need_warm && !g.dialing && !*self.stop.borrow() {
            g.dialing = true;
            let me = Arc::downgrade(self);
            let (mut stop, mut left) = (self.stop.subscribe(), self.left.subscribe());
            tokio::spawn(async move {
                let Some(pool) = me.upgrade() else { return };
                let res = loop {
                    tokio::select! {
                        biased;
                        _ = stop.changed() => break Err(LineError::Closed),
                        _ = left.changed() => {}
                        r = dial_h2(&pool.cfg, true, Some(&pool), pool.stop.subscribe()) => break r,
                    }
                };
                pool.finish_dial(res);
            });
        }
        if let Some((conn, _)) = best
            && let Some(seat) = conn.reserve()
        {
            return (Some(seat), None, g.round);
        }
        let round = g.round;
        let notified = g.dialing.then(|| {
            let mut fut = Box::pin(self.dial_done.notified());
            // 持锁时就登记进等待队列，免得放锁和首次 poll 之间漏掉通知。
            fut.as_mut().enable();
            fut
        });
        (None, notified, round)
    }

    fn finish_dial(&self, res: Result<Arc<Conn>, LineError>) {
        let mut g = self.lock();
        g.dialing = false;
        g.round = g.round.wrapping_add(1);
        match res {
            Ok(conn) if !*self.stop.borrow() => {
                g.conns.push(conn);
                g.last_err = None;
            }
            Ok(conn) => {
                conn.fail(LineError::Closed);
                g.last_err = Some(LineError::Closed);
            }
            Err(e) => g.last_err = Some(e),
        }
        self.dial_done.notify_waiters();
    }

    fn schedule_refill(self: &Arc<Self>, born: tokio::time::Instant) {
        let wait = self.cfg.timing.min_age.saturating_sub(born.elapsed());
        let me = Arc::downgrade(self);
        let mut stop = self.stop.subscribe();
        tokio::spawn(async move {
            tokio::select! {
                biased;
                _ = stop.changed() => return,
                () = sleep(wait) => {}
            }
            if let Some(pool) = me.upgrade() {
                let _ = pool.pick_or_dial();
            }
        });
    }

    pub fn retire(&self, conn: &Arc<Conn>) {
        self.lock().conns.retain(|c| !Arc::ptr_eq(c, conn));
    }

    /// 新的流都开在新连接上，旧连接空下来会自己关。
    pub fn leave(&self) {
        self.lock().conns.clear();
        self.left.send_replace(());
    }

    pub fn close(&self) {
        let mut g = self.lock();
        self.stop.send_replace(true);
        let old = std::mem::take(&mut g.conns);
        g.last_err = Some(LineError::Closed);
        drop(g);
        for c in old {
            c.fail(LineError::Closed);
        }
        self.dial_done.notify_waiters();
    }
}

/// 分路辅助连接池：固定槽位，多个大文件共用，没人用后 30 秒关掉。
pub struct HelperPool {
    slots: Vec<Arc<HelperSlot>>,
}

struct HelperSlot {
    inner: tokio::sync::Mutex<SlotInner>,
}

#[derive(Default)]
struct SlotInner {
    conn: Option<Arc<Conn>>,
    users: usize,
    epoch: u64,
}

/// 占用一条辅助连接的令牌，丢掉就归还并触发空闲计时。
pub struct HelperLease {
    slot: Arc<HelperSlot>,
    seat: Option<Seat>,
    stop: watch::Receiver<bool>,
}

impl HelperLease {
    pub fn take_seat(&mut self) -> Option<Seat> {
        self.seat.take()
    }
}

impl Drop for HelperLease {
    fn drop(&mut self) {
        self.seat.take();
        let slot = self.slot.clone();
        let mut stop = self.stop.clone();
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        handle.spawn(async move {
            let epoch = {
                let mut g = slot.inner.lock().await;
                g.users = g.users.saturating_sub(1);
                g.epoch = g.epoch.wrapping_add(1);
                if g.users > 0 {
                    return;
                }
                g.epoch
            };
            tokio::select! {
                biased;
                _ = stop.changed() => {}
                () = sleep(HELPER_IDLE) => {}
            }
            let mut g = slot.inner.lock().await;
            if (g.epoch == epoch || *stop.borrow())
                && let Some(conn) = g.conn.take()
            {
                conn.fail(LineError::Closed);
            }
        });
    }
}

impl HelperPool {
    pub fn new() -> Self {
        let slots = (0..HELPER_SLOTS)
            .map(|_| Arc::new(HelperSlot { inner: tokio::sync::Mutex::new(SlotInner::default()) }))
            .collect();
        Self { slots }
    }

    /// 借用第 `idx` 号辅助槽位上的一条独立 HTTP/2 连接。
    pub async fn acquire(&self, idx: usize, pool: &Arc<Pool>) -> Result<HelperLease, LineError> {
        let Some(slot) = self.slots.get(idx).cloned() else {
            return Err(LineError::Closed);
        };
        let stop = pool.stop.subscribe();
        let mut g = slot.inner.lock().await;
        if *stop.borrow() {
            return Err(LineError::Closed);
        }
        if let Some(conn) = g.conn.as_ref()
            && !conn.is_dead()
            && let Some(seat) = conn.reserve()
        {
            g.users += 1;
            g.epoch = g.epoch.wrapping_add(1);
            return Ok(HelperLease { slot: slot.clone(), seat: Some(seat), stop });
        }
        if let Some(old) = g.conn.take() {
            old.fail(LineError::Closed);
        }
        let conn = dial_h2(&pool.cfg, false, None, stop.clone()).await?;
        let seat = conn.reserve().ok_or(LineError::Protocol("服务器一条流也不让开"))?;
        g.conn = Some(conn);
        g.users += 1;
        g.epoch = g.epoch.wrapping_add(1);
        Ok(HelperLease { slot: slot.clone(), seat: Some(seat), stop })
    }

    /// 丢掉没人在用的。
    pub fn leave(&self) {
        for slot in &self.slots {
            if let Ok(mut g) = slot.inner.try_lock()
                && g.users == 0
                && let Some(conn) = g.conn.take()
            {
                conn.fail(LineError::Closed);
            }
        }
    }

    pub fn close(&self) {
        for slot in &self.slots {
            if let Ok(mut g) = slot.inner.try_lock()
                && let Some(conn) = g.conn.take()
            {
                conn.fail(LineError::Closed);
            }
        }
    }
}
