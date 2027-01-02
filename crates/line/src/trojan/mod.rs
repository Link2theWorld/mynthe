//! Trojan 线路：TCP 和 UDP over TCP，支持 TLS / REALITY 以及 `carry` 的全部传输方式。
//!
//! 管：读设置（密码和必填的 `secure`）、算密码的 SHA-224 十六进制、建 TCP 流和 UDP 通道。
//! 不管：握手和传输封装（全在 `carry`）。

mod stream;
#[cfg(test)]
mod tests;
mod udp;
#[cfg(test)]
mod units;
pub mod wire;

use std::sync::Arc;

use model::{Dest, Secret};
use serde::Deserialize;

use self::stream::TrojanStream;
use self::udp::TrojanUdp;
use self::wire::{CMD_CONNECT, password_hash, request_head};
use crate::carry::Carry;
use crate::{BoxFuture, BuildError, Datagrams, Duplex, Kind, Line, LineError, Parts, Stream};

pub const KIND: Kind = Kind { name: "trojan", build, fuzz: &[("trojan-udp", udp::fuzz)] };

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    password: Secret,
}

struct Trojan {
    hash: [u8; 56],
    carry: Carry,
}

fn build(mut parts: Parts) -> Result<Arc<dyn Line>, BuildError> {
    let carry = Carry::take(&mut parts)?;
    if !carry.is_secure() {
        return Err(BuildError::Field("secure"));
    }
    let s: Settings = parts.settings.try_into().map_err(|_| BuildError::Settings)?;
    if s.password.reveal().is_empty() {
        return Err(BuildError::Field("password"));
    }
    let hash = password_hash(s.password.reveal());
    Ok(Arc::new(Trojan { hash, carry }))
}

impl Line for Trojan {
    fn open<'a>(&'a self, dest: &'a Dest) -> BoxFuture<'a, Result<Stream, LineError>> {
        Box::pin(async move {
            let io = self.carry.connect().await?;
            let head = request_head(&self.hash, CMD_CONNECT, dest);
            let stream: Box<dyn Duplex> = Box::new(TrojanStream::new(io, head));
            Ok(stream)
        })
    }

    fn datagrams(&self) -> BoxFuture<'_, Result<Arc<dyn Datagrams>, LineError>> {
        Box::pin(async move {
            let io = self.carry.connect().await?;
            let datagrams: Arc<dyn Datagrams> = Arc::new(TrojanUdp::new(io, self.hash));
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
