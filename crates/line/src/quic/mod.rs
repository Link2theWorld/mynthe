//! 走 QUIC 的线路共用的：留着一条连接大家用，断了、换了网络就换一条。
//!
//! 管：什么时候连、旧的还灵不灵、什么时候扔掉；收发包的口子、混淆、换端口。
//! 不管：登录，和每条连接怎么说（各协议自己的）。

mod conn;
pub mod gate;

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Duration;

use tokio::time::{sleep, timeout};

pub use self::conn::{Conn, Setup, connect};
use crate::single::Single;
use crate::{BoxFuture, LineError};

/// 旧连接可疑时先问一声，这么久没有回音就同时去连新的。新网页等不了太久。
const HEAD_START: Duration = Duration::from_millis(500);
/// 新的都连好了，旧的再这么久还没有回音，就是它那条路断了。
const ANSWER: Duration = Duration::from_secs(2);
/// 每隔这么久看一眼连接有没有可疑的地方。
const LOOK: Duration = Duration::from_secs(1);

/// 连上、登录好，给一条能用的。
pub type Connector =
    Box<dyn Fn() -> BoxFuture<'static, Result<Arc<Conn>, LineError>> + Send + Sync>;

pub struct Keeper {
    connect: Connector,
    held: Mutex<Held>,
    single: Single,
    me: Weak<Self>,
}

#[derive(Default)]
struct Held {
    conn: Option<Arc<Conn>>,
    closed: bool,
}

impl Keeper {
    pub fn new(connect: Connector) -> Arc<Self> {
        Arc::new_cyclic(|me| Self {
            connect,
            held: Mutex::default(),
            single: Single::default(),
            me: me.clone(),
        })
    }

    fn lock(&self) -> MutexGuard<'_, Held> {
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub async fn conn(&self) -> Result<Arc<Conn>, LineError> {
        let ready = || self.lock().conn.clone().filter(|c| c.fresh());
        let conn = self.single.get(ready, self.renew()).await?;
        conn.used.store(true, Ordering::Relaxed);
        Ok(conn)
    }

    /// 旧的还应声就接着用，不然连一条新的。旧的先不关，由看着它的 `watch` 决定。
    async fn renew(&self) -> Result<Arc<Conn>, LineError> {
        let old = self.lock().conn.clone().filter(|old| old.open());
        let revived = async {
            match &old {
                Some(old) if old.answers().await => old.clone(),
                _ => std::future::pending().await,
            }
        };
        let fresh = async {
            if old.is_some() {
                sleep(HEAD_START).await;
            }
            if self.lock().closed {
                return Err(LineError::Closed);
            }
            (self.connect)().await
        };
        let new = tokio::select! {
            // 连新的时候也接着问旧的。只断了一小会儿的话，旧的会先应声。
            biased;
            old = revived => return Ok(old),
            new = fresh => new?,
        };
        let mut held = self.lock();
        // 连的时候线路可能已经关了。
        if held.closed {
            return Err(LineError::Closed);
        }
        held.conn = Some(new.clone());
        tokio::spawn(watch(self.me.clone(), Arc::downgrade(&new)));
        Ok(new)
    }

    /// 网络换了。回“正在用的能跟着搬”。
    pub fn moved(&self) -> bool {
        let Some(conn) = self.lock().conn.clone() else { return true };
        conn.moved();
        // 正在用的话马上问一声，服务器好尽快知道新地址；不应声就换一条新的。
        if Arc::strong_count(&conn) > 2
            && let Some(me) = self.me.upgrade()
        {
            tokio::spawn(async move {
                let _ = me.conn().await;
            });
        }
        true
    }

    pub fn close(&self) {
        let mut held = self.lock();
        held.closed = true;
        if let Some(conn) = held.conn.take() {
            conn.close();
        }
    }
}

/// 一条连接用着用着断了网、换了网络，自己要发现，然后换一条。
/// 光靠新来的网页去问不行：已经在等的那几个，要等 QUIC 半分钟后放弃才会报错。
///
/// 它会去换连接，换好的又要有人看着，自己套着自己，所以装进盒子里返回。
fn watch(line: Weak<Keeper>, conn: Weak<Conn>) -> BoxFuture<'static, ()> {
    Box::pin(async move {
        loop {
            sleep(LOOK).await;
            let (Some(line), Some(conn)) = (line.upgrade(), conn.upgrade()) else { return };
            if !conn.alive() {
                return;
            }
            if conn.fresh() {
                let pulse = conn.pulse();
                drop(conn);
                // 发过的都有回音，就没什么可看的，等它再发东西。保活也算，所以总会醒。
                if pulse.waiting().is_zero() {
                    pulse.stirred().await;
                }
                continue;
            }
            // 有流在用就先连好新的再关，它们重试时马上能用；整个断网时新的也连不上，旧的就多等了一会儿。
            // 没有流在用时，只剩线路自己手里和这里两份：断了就断了，下次要用再连。
            if Arc::strong_count(&conn) > 2 {
                let _ = line.conn().await;
            }
            // 服务器说要走了的，上面的流还接着用完，不去关它。
            if conn.open() && !matches!(timeout(ANSWER, conn.answers()).await, Ok(true)) {
                conn.close();
            }
        }
    })
}
