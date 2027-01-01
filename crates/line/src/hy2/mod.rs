//! HY2 线路（Hysteria 2）：所有连接合在一条 QUIC 连接里，能传数据报。
//!
//! 管：QUIC 连接、登录、混淆、换端口、发送速度。
//! 不管：QUIC 本身（用 quinn）、证书怎么核对（在 `hello`）。
//!
//! 照公开的协议说明写，拿不准的地方看了官方程序（MIT），没有照抄。

mod conn;
pub mod cover;
mod gate;
mod login;
pub mod pace;
mod tcp;
#[cfg(test)]
mod tests;
mod tls;
mod udp;
#[cfg(test)]
mod units;
pub mod wire;

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Duration;

use hello::template::hex;
use model::{Dest, Host, Secret};
use serde::Deserialize;
use tokio::time::{sleep, timeout};

use self::conn::{Conn, Setup, connect};
use self::gate::{Hop, Ports};
use self::tcp::HyStream;
use self::udp::Channel;
use crate::single::Single;
use crate::{BoxFuture, BuildError, Datagrams, Kind, Line, LineError, Parts, Stream};

pub const KIND: Kind = Kind {
    name: "hy2",
    build,
    fuzz: &[
        ("hy2-reply", |data| drop(wire::reply(data))),
        ("hy2-udp", udp::fuzz),
        ("hy2-login", login::fuzz),
        ("hy2-cover", cover::fuzz),
    ],
};

/// 旧连接可疑时先问一声，这么久没有回音就同时去连新的。新网页等不了太久。
const HEAD_START: Duration = Duration::from_millis(500);
/// 新的都连好了，旧的再这么久还没有回音，就是它那条路断了。
const ANSWER: Duration = Duration::from_secs(2);
/// 每隔这么久看一眼连接有没有可疑的地方。
const LOOK: Duration = Duration::from_secs(1);
/// 一兆带宽是每秒多少字节。
const MEGABIT: u64 = 1_000_000 / 8;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    password: Secret,
    sni: Box<str>,
    /// 写了就用 salamander 混淆。
    obfs_password: Option<Secret>,
    /// 服务器开着的端口，比如 `20000-20100,30000`。写了就隔一阵换一个。
    ports: Option<Box<str>>,
    #[serde(default = "half_a_minute")]
    hop_seconds: u32,
    /// 上行带宽。写了就一直照这个速度发，不写就自己摸索。
    #[serde(default)]
    up_mbps: u32,
    /// 下行带宽，告诉服务器用的。
    #[serde(default)]
    down_mbps: u32,
    /// 只认这个指纹（SHA-256，十六进制）的证书。
    pin_sha256: Option<Box<str>>,
}

fn half_a_minute() -> u32 {
    30
}

fn build(parts: Parts) -> Result<Arc<dyn Line>, BuildError> {
    Ok(make(parts)?)
}

fn make(parts: Parts) -> Result<Arc<Hy2>, BuildError> {
    let s: Settings = parts.settings.try_into().map_err(|_| BuildError::Settings)?;
    if Host::parse(&s.sni).is_err() {
        return Err(BuildError::Field("sni"));
    }
    let pin = match s.pin_sha256.as_deref().map(|text| hex(text)?.try_into().ok()) {
        Some(None) => return Err(BuildError::Field("pin_sha256")),
        found => found.flatten(),
    };
    let ports = match s.ports.as_deref().map(Ports::parse) {
        Some(None) => return Err(BuildError::Field("ports")),
        found => found.flatten(),
    };
    if s.hop_seconds == 0 {
        return Err(BuildError::Field("hop_seconds"));
    }
    let every = Duration::from_secs(s.hop_seconds.into());
    let setup = Setup {
        server: parts.server,
        dial: parts.dial,
        trust: parts.hello.trust().map_err(|_| BuildError::Crypto)?,
        sni: s.sni,
        password: s.password,
        cover: s.obfs_password,
        hop: ports.map(|ports| Hop { ports, every }),
        up: u64::from(s.up_mbps) * MEGABIT,
        down: u64::from(s.down_mbps) * MEGABIT,
        pin,
    };
    Ok(Arc::new_cyclic(|me| Hy2 {
        setup,
        held: Mutex::default(),
        single: Single::default(),
        me: me.clone(),
    }))
}

struct Hy2 {
    setup: Setup,
    held: Mutex<Held>,
    single: Single,
    me: Weak<Self>,
}

#[derive(Default)]
struct Held {
    conn: Option<Arc<Conn>>,
    closed: bool,
}

impl Hy2 {
    fn lock(&self) -> MutexGuard<'_, Held> {
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }

    async fn conn(&self) -> Result<Arc<Conn>, LineError> {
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
            connect(&self.setup).await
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
}

/// 一条连接用着用着断了网、换了网络，自己要发现，然后换一条。
/// 光靠新来的网页去问不行：已经在等的那几个，要等 QUIC 半分钟后放弃才会报错。
///
/// 它会去换连接，换好的又要有人看着，自己套着自己，所以装进盒子里返回。
fn watch(line: Weak<Hy2>, conn: Weak<Conn>) -> BoxFuture<'static, ()> {
    Box::pin(async move {
        loop {
            sleep(LOOK).await;
            let (Some(line), Some(conn)) = (line.upgrade(), conn.upgrade()) else { return };
            if !conn.open() {
                return;
            }
            if conn.fresh() {
                continue;
            }
            // 有流在用就先连好新的再关，它们重试时马上能用；整个断网时新的也连不上，旧的就多等了一会儿。
            // 没有流在用时，只剩线路自己手里和这里两份：断了就断了，下次要用再连。
            if Arc::strong_count(&conn) > 2 {
                let _ = line.conn().await;
            }
            if !matches!(timeout(ANSWER, conn.answers()).await, Ok(true)) {
                conn.close();
            }
        }
    })
}

impl Line for Hy2 {
    fn open<'a>(&'a self, dest: &'a Dest) -> BoxFuture<'a, Result<Stream, LineError>> {
        Box::pin(async move {
            let request = wire::request(dest)?;
            let mut conn = self.conn().await?;
            // 刚好在这时断掉的话再来一次。请求还没发出去，所以是安全的。
            let pair = if let Ok(pair) = conn.quic.open_bi().await {
                pair
            } else {
                conn = self.conn().await?;
                conn.quic.open_bi().await.map_err(|_| LineError::Closed)?
            };
            Ok(Box::new(HyStream::new(pair, request, conn)) as Stream)
        })
    }

    fn datagrams(&self) -> BoxFuture<'_, Result<Arc<dyn Datagrams>, LineError>> {
        Box::pin(async move {
            let conn = self.conn().await?;
            // 服务器可以关掉这一项，登录以后才知道。
            if !conn.datagrams {
                return Err(LineError::NoDatagram);
            }
            Ok(Arc::new(Channel::new(conn)?) as Arc<dyn Datagrams>)
        })
    }

    /// 官方服务端一听到就整条关掉，所以不说。
    fn tells_end(&self) -> bool {
        false
    }

    fn carries_datagrams(&self) -> bool {
        true
    }

    fn moved(&self) -> bool {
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

    fn close(&self) {
        let mut held = self.lock();
        held.closed = true;
        if let Some(conn) = held.conn.take() {
            conn.close();
        }
    }
}
