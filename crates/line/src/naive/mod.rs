//! Naive 线路：很多条连接合在一条 HTTP/2 或 HTTP/3 连接里，每条是一个 `CONNECT` 请求。
//!
//! 管：握手后的 HTTP/2 连接和走 QUIC 时的流、请求头、开头几块内容的填充。
//! 不管：浏览器握手（在 `hello`）、数据报（这个协议没有）。
//!
//! 照 NaiveProxy 的说明写，拿不准的地方看了它的源码（BSD-3-Clause），没有照抄。

mod head;
pub mod padding;
mod quic;
mod stream;

#[cfg(test)]
mod fake;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod units;

use std::sync::Arc;

use hello::browser::{Alpn, Want};
use hello::template::hex;
use model::{Dest, Host, Secret};
use serde::Deserialize;
use three::Client;

use self::head::Card;
use self::stream::{Agreed, NaiveStream};
use crate::h2pool::{Connector, Pool, Timing};
use crate::hy2::pace::Rate;
use crate::pulse::Pulse;
use crate::quic::{Keeper, Setup, connect};
use crate::shell::Below;
use crate::{BoxFuture, BuildError, Kind, Line, LineError, Parts, Stream};

pub const KIND: Kind = Kind { name: "naive", build, fuzz: &[("naive-padding", padding::fuzz)] };

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    username: Secret,
    password: Secret,
    sni: Box<str>,
    /// 写了就只认指纹是它的那一张证书，自己签的也行。
    pin_sha256: Option<Box<str>>,
    /// 走 QUIC（HTTP/3），不走 TCP。服务器也要开着才行。
    #[serde(default)]
    quic: bool,
}

fn build(parts: Parts) -> Result<Arc<dyn Line>, BuildError> {
    let timing = Timing::on(&*parts.dial);
    Ok(Arc::new(make(parts, timing)?))
}

fn make(parts: Parts, timing: Timing) -> Result<Naive, BuildError> {
    let settings: Settings =
        toml::Value::Table(parts.settings).try_into().map_err(|_| BuildError::Settings)?;
    if Host::parse(&settings.sni).is_err() {
        return Err(BuildError::Field("sni"));
    }
    let card = Card::new(&settings.username, &settings.password, &parts.hello.shape.version)?;
    let pin = match settings.pin_sha256.as_deref().map(|text| hex(text)?.try_into().ok()) {
        Some(None) => return Err(BuildError::Field("pin_sha256")),
        found => found.flatten(),
    };
    let (server, sni, dial, hello) = (parts.server, settings.sni, parts.dial, parts.hello);
    if settings.quic {
        let trust = hello.trust().map_err(|_| BuildError::Crypto)?;
        let (cover, hop) = (None, None);
        let setup = Arc::new(Setup { server, dial, trust, sni, cover, hop, pin });
        let connect = move || {
            let setup = setup.clone();
            let ready = async |_: &Client| Ok(false);
            let work = async move { connect(&setup, Rate::default(), ready).await };
            Box::pin(work) as BoxFuture<'_, _>
        };
        let road = Road::Quic(Keeper::new(Box::new(connect)));
        return Ok(Naive { card, agreed: Arc::default(), road });
    }
    let connector: Connector = Arc::new(move || {
        let (server, sni, dial, hello) = (server.clone(), sni.clone(), dial.clone(), hello.clone());
        Box::pin(async move {
            let wire = dial.wire(&server).await.map_err(LineError::dial)?;
            let pulse = Arc::new(Pulse::new());
            let below = Below::watched(wire, pulse.clone(), &*dial);
            let want = Want { name: &sni, alpn: Alpn::Chrome, pin: pin.as_ref(), ech: None };
            let tls = hello.browser()?.connect_as(&want, below).await?;
            if tls.ssl().selected_alpn_protocol() != Some(b"h2") {
                return Err(LineError::Protocol("服务器不支持 HTTP/2"));
            }
            Ok((Box::new(tls) as Stream, pulse))
        })
    });
    Ok(Naive { card, agreed: Arc::default(), road: Road::Tcp(Pool::new(connector, timing)) })
}

struct Naive {
    card: Card,
    agreed: Arc<Agreed>,
    road: Road,
}

#[cfg(test)]
impl Naive {
    fn pool(&self) -> &Arc<Pool> {
        match &self.road {
            Road::Tcp(pool) => pool,
            Road::Quic(_) => panic!("走 QUIC 的没有这个"),
        }
    }
}

enum Road {
    Tcp(Arc<Pool>),
    Quic(Arc<Keeper>),
}

impl Line for Naive {
    fn open<'a>(&'a self, dest: &'a Dest) -> BoxFuture<'a, Result<Stream, LineError>> {
        Box::pin(async move {
            let agreed = self.agreed.clone();
            Ok(match &self.road {
                Road::Tcp(pool) => {
                    let opened = pool.open(false, || self.card.connect(dest)).await?;
                    Box::new(NaiveStream::new(opened, agreed)) as Stream
                }
                Road::Quic(keeper) => {
                    Box::new(quic::open(keeper, &self.card, dest, agreed).await?) as Stream
                }
            })
        })
    }

    fn moved(&self) -> bool {
        match &self.road {
            Road::Tcp(pool) => {
                pool.leave();
                false
            }
            Road::Quic(keeper) => keeper.moved(),
        }
    }

    fn close(&self) {
        match &self.road {
            Road::Tcp(pool) => pool.close(),
            Road::Quic(keeper) => keeper.close(),
        }
    }
}
