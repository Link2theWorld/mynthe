//! Naive 线路：很多条连接合在一条 HTTP/2 连接里，每条是一个 `CONNECT` 请求。
//!
//! 管：握手后的 HTTP/2 连接、请求头、开头几块内容的填充。
//! 不管：浏览器握手（在 `hello`）、数据报（这个协议没有）。
//!
//! 照 NaiveProxy 的说明写，拿不准的地方看了它的源码（BSD-3-Clause），没有照抄。

mod head;
pub mod padding;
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

use self::head::Card;
use self::stream::{Agreed, NaiveStream};
use crate::h2pool::{Connector, Pool, Timing};
use crate::pulse::Pulse;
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
}

fn build(parts: Parts) -> Result<Arc<dyn Line>, BuildError> {
    Ok(Arc::new(make(parts, Timing::default())?))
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
    Ok(Naive { card, agreed: Arc::default(), pool: Pool::new(connector, timing) })
}

struct Naive {
    card: Card,
    agreed: Arc<Agreed>,
    pool: Arc<Pool>,
}

impl Line for Naive {
    fn open<'a>(&'a self, dest: &'a Dest) -> BoxFuture<'a, Result<Stream, LineError>> {
        Box::pin(async move {
            let opened = self.pool.open(false, || self.card.connect(dest)).await?;
            Ok(Box::new(NaiveStream::new(opened, self.agreed.clone())) as Stream)
        })
    }

    fn moved(&self) -> bool {
        self.pool.leave();
        false
    }

    fn close(&self) {
        self.pool.close();
    }
}
