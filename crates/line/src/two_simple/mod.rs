//! 2Simple 线路：基于浏览器式 TLS 与 HTTP/2 的加密传输协议，支持字典压缩、节奏表和双向分路。
//!
//! 管：配置解析与核对、连接池与分路辅助连接池管理、打开隧道流。
//! 不管：浏览器握手与证书核对（在 `hello`）、数据报与 HTTP/3（暂不做，用默认实现）。
//!
//! 格式与行为照 2Simple 原版（Apache-2.0，https://github.com/Link2theWorld/2simple ），用 Rust 改写过。

mod h2_conn;
mod h2_drive;
mod h2_frame;
mod h2_stream;
pub mod head;
mod hpack;
pub mod lanes;
mod multi;
mod pack;
mod pool;
pub mod pump;
pub mod rhythm;
mod shape;
mod stream;
pub mod stripe;
pub mod stripe_tx;
pub mod tunnel;
pub mod wire;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod units;

use std::sync::Arc;

use model::{Dest, Host, Secret};
use serde::Deserialize;

use self::h2_conn::Timing;
use self::head::Card;
use self::pool::{DialConfig, HelperPool, Pool};
use self::stream::TwoSimpleStream;
use crate::{BoxFuture, BuildError, Kind, Line, LineError, Parts, Stream};

pub const KIND: Kind = Kind {
    name: "2simple",
    build,
    fuzz: &[
        ("2simple-wire", wire::fuzz),
        ("2simple-pack", pack::fuzz),
        ("2simple-stripe", stripe::fuzz),
        ("2simple-hpack", hpack::fuzz),
        ("2simple-h2", h2_frame::fuzz),
    ],
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    password: Secret,
    /// 证书上的域名；不写就用 `server` 里的域名。绝不支持自签或写指纹。
    name: Option<Box<str>>,
}

fn build(parts: Parts) -> Result<Arc<dyn Line>, BuildError> {
    let timing = Timing { sparing: parts.dial.sparing(), ..Timing::default() };
    Ok(Arc::new(make(parts, timing)?))
}

fn make(parts: Parts, timing: Timing) -> Result<TwoSimple, BuildError> {
    let settings: Settings =
        toml::Value::Table(parts.settings).try_into().map_err(|_| BuildError::Settings)?;
    let domain = resolve_domain(settings.name.as_deref(), &parts.server)?;
    let card = Arc::new(Card::new(&domain, &settings.password, &parts.hello.shape.version)?);
    let pool = Pool::new(DialConfig {
        server: parts.server,
        name: domain,
        dial: parts.dial,
        hello: parts.hello,
        timing,
    });
    Ok(TwoSimple { card, pool, helpers: Arc::new(HelperPool::new()) })
}

/// 核对证书域名：必须是带点的域名，不接受 IP 地址。
fn resolve_domain(explicit: Option<&str>, server: &Dest) -> Result<Box<str>, BuildError> {
    let host = match explicit {
        Some(text) => Host::parse(text).map_err(|_| BuildError::Field("name"))?,
        None => server.host.clone(),
    };
    match host {
        Host::Name(name) if name.contains('.') => Ok(name.as_ref().into()),
        _ => Err(BuildError::Field("name")),
    }
}

struct TwoSimple {
    card: Arc<Card>,
    pool: Arc<Pool>,
    helpers: Arc<HelperPool>,
}

impl Line for TwoSimple {
    fn open<'a>(&'a self, dest: &'a Dest) -> BoxFuture<'a, Result<Stream, LineError>> {
        Box::pin(async move {
            let seat = self.pool.reserve().await?;
            let stream = TwoSimpleStream::new(
                seat,
                dest.clone(),
                self.card.clone(),
                self.pool.clone(),
                self.helpers.clone(),
            )?;
            Ok(Box::new(stream) as Stream)
        })
    }

    fn moved(&self) -> bool {
        self.pool.leave();
        self.helpers.leave();
        false
    }

    fn close(&self) {
        self.pool.close();
        self.helpers.close();
    }
}

impl Drop for TwoSimple {
    fn drop(&mut self) {
        self.pool.close();
        self.helpers.close();
    }
}
