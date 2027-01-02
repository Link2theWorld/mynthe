//! HY2 线路（Hysteria 2）：所有连接合在一条 QUIC 连接里，能传数据报。
//!
//! 管：QUIC 连接、登录、混淆、换端口、发送速度。
//! 不管：QUIC 本身（用 quinn）、证书怎么核对（在 `hello`）。
//!
//! 照公开的协议说明写，拿不准的地方看了官方程序（MIT），没有照抄。

pub mod cover;
mod login;
pub mod pace;
mod tcp;
#[cfg(test)]
mod tests;
pub(crate) mod udp;
#[cfg(test)]
mod units;
pub mod wire;

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use hello::template::hex;
use model::{Dest, Host, Secret};
use serde::Deserialize;

use self::login::{Limit, login};
use self::pace::Rate;
use self::tcp::HyStream;
use self::udp::Channel;
use crate::quic::gate::{Hop, Ports};
use crate::quic::{self, Conn, Keeper, Setup};
use crate::{BoxFuture, BuildError, Datagrams, Kind, Line, LineError, Parts, Stream};

pub const KIND: Kind = Kind {
    name: "hy2",
    build,
    fuzz: &[
        ("hy2-reply", |data| drop(wire::reply(data))),
        ("hy2-udp", udp::fuzz),
        ("hy2-cover", cover::fuzz),
    ],
};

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
    let setup = Arc::new(Setup {
        server: parts.server,
        dial: parts.dial,
        trust: parts.hello.trust().map_err(|_| BuildError::Crypto)?,
        sni: s.sni,
        cover: s.obfs_password,
        hop: ports.map(|ports| Hop { ports, every }),
        pin,
    });
    let (up, down) = (u64::from(s.up_mbps) * MEGABIT, u64::from(s.down_mbps) * MEGABIT);
    let password = Arc::new(s.password);
    let connect = move || {
        let (setup, password) = (setup.clone(), password.clone());
        Box::pin(async move { sign_in(&setup, &password, (up, down)).await }) as BoxFuture<'_, _>
    };
    Ok(Arc::new(Hy2 { keeper: Keeper::new(Box::new(connect)) }))
}

/// 上下行带宽是字节每秒，零是没写。
async fn sign_in(
    setup: &Setup,
    password: &Secret,
    (up, down): (u64, u64),
) -> Result<Arc<Conn>, LineError> {
    let rate = Rate::default();
    let speed = rate.0.clone();
    quic::connect(setup, rate, async |client| {
        let answer = login(client, password, down).await?;
        // 写了上行带宽才照着发，但不超过服务器肯收的。
        speed.store(
            match answer.limit {
                Limit::Bytes(0) => up,
                Limit::Bytes(most) => up.min(most),
                Limit::Unknown => 0,
            },
            Ordering::Relaxed,
        );
        Ok(answer.datagrams)
    })
    .await
}

struct Hy2 {
    keeper: Arc<Keeper>,
}

impl Line for Hy2 {
    fn open<'a>(&'a self, dest: &'a Dest) -> BoxFuture<'a, Result<Stream, LineError>> {
        Box::pin(async move {
            let request = wire::request(dest)?;
            let mut conn = self.keeper.conn().await?;
            // 刚好在这时断掉的话再来一次。请求还没发出去，所以是安全的。
            let pair = if let Ok(pair) = conn.client.quic.open_bi().await {
                pair
            } else {
                conn = self.keeper.conn().await?;
                conn.client.quic.open_bi().await.map_err(|_| LineError::Closed)?
            };
            Ok(Box::new(HyStream::new(pair, request, conn)) as Stream)
        })
    }

    fn datagrams(&self) -> BoxFuture<'_, Result<Arc<dyn Datagrams>, LineError>> {
        Box::pin(async move {
            let conn = self.keeper.conn().await?;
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
        self.keeper.moved()
    }

    fn close(&self) {
        self.keeper.close();
    }
}
