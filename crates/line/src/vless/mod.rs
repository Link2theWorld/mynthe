//! VLESS 线路：支持不加密、TLS、REALITY，以及 `carry` 里的全部传输方式；
//! 直连 TLS 或 REALITY 时支持 `xtls-rprx-vision`。
//!
//! 按公开说明（https://xtls.github.io/en/development/protocols/vless.html）和对官方服务端的
//! 实测写的。握手和传输在 `carry`，这里只管协议内容：
//! `header` 是请求头，`vision` 是填充和脱壳的规矩，`stream` 把它们接到连接上，`xudp` 传数据报。

pub mod header;
mod stream;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod units;
pub mod vision;
mod xudp;

use std::sync::Arc;

use boring::ssl::SslVersion;
use hello::template::hex;
use model::{Dest, Secret};
use serde::Deserialize;

use crate::carry::{self, Carry, RawTls};
use crate::{BoxFuture, BuildError, Datagrams, Duplex, Kind, Line, LineError, Parts, Stream};
use header::Command;
pub(crate) use stream::VlessStream;

pub const KIND: Kind = Kind {
    name: "vless",
    build,
    fuzz: &[
        ("vless-vision", vision::fuzz),
        ("vless-xudp", xudp::fuzz),
        ("carry-ws", carry::fuzz_ws),
        ("carry-grpc", carry::fuzz_grpc),
        ("carry-http", carry::fuzz_http),
    ],
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    uuid: Secret,
    /// 只认 `xtls-rprx-vision`，或者不写。
    #[serde(default)]
    flow: Box<str>,
}

struct Vless {
    user: [u8; 16],
    vision: bool,
    carry: Carry,
}

fn build(mut parts: Parts) -> Result<Arc<dyn Line>, BuildError> {
    let carry = Carry::take(&mut parts)?;
    let s: Settings = parts.settings.try_into().map_err(|_| BuildError::Settings)?;
    let user = uuid(s.uuid.reveal()).ok_or(BuildError::Field("uuid"))?;
    let vision = match &*s.flow {
        "" => false,
        header::VISION => {
            if !carry.is_secure() || carry.has_transport() {
                return Err(BuildError::Field("flow"));
            }
            true
        }
        _ => return Err(BuildError::Field("flow")),
    };
    Ok(Arc::new(Vless { user, vision, carry }))
}

impl Vless {
    async fn connect(&self, command: Command<'_>) -> Result<VlessStream, LineError> {
        let head = header::request(&self.user, self.vision, command);
        if self.vision {
            match self.carry.connect_raw_tls().await? {
                RawTls::Reality(tls) => Ok(VlessStream::new_reality(*tls, head, self.user)),
                RawTls::Tls(ssl) => {
                    if ssl.ssl().version2() != Some(SslVersion::TLS1_3) {
                        return Err(LineError::Protocol("xtls-rprx-vision 需要 TLS 1.3"));
                    }
                    Ok(VlessStream::new_tls(ssl, head, self.user))
                }
            }
        } else {
            let io = self.carry.connect().await?;
            Ok(VlessStream::new_plain(io, head))
        }
    }
}

impl Line for Vless {
    fn open<'a>(&'a self, dest: &'a Dest) -> BoxFuture<'a, Result<Stream, LineError>> {
        Box::pin(async move {
            let stream: Box<dyn Duplex> = Box::new(self.connect(Command::Tcp(dest)).await?);
            Ok(stream)
        })
    }

    fn datagrams(&self) -> BoxFuture<'_, Result<Arc<dyn Datagrams>, LineError>> {
        Box::pin(async move {
            let stream = self.connect(Command::Mux).await?;
            let datagrams: Arc<dyn Datagrams> = Arc::new(xudp::Xudp::new(stream)?);
            Ok(datagrams)
        })
    }

    fn tells_end(&self) -> bool {
        self.carry.tells_end()
    }

    fn carries_datagrams(&self) -> bool {
        true
    }

    fn moved(&self) -> bool {
        self.carry.moved();
        false
    }

    fn close(&self) {
        self.carry.close();
    }
}

pub(crate) fn uuid(text: &str) -> Option<[u8; 16]> {
    let groups: Vec<usize> = text.split('-').map(str::len).collect();
    (groups == [8, 4, 4, 4, 12]).then_some(())?;
    hex(&text.replace('-', ""))?.try_into().ok()
}
