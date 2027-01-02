//! VMess AEAD 线路（`alterId = 0`）：支持 TCP、UDP 以及 `carry` 的全部传输与加密方式。
//!
//! 管：读设置（UUID、套件、填充、`authenticated_length`）、根据硬件选 `auto` 套件、
//! 禁止在没有 `secure` 时使用 `none`/`zero`、建 TCP 流和按目标复用的 UDP 通道。
//! 不管：底层加密和传输（在 `carry`）、旧版 MD5 请求头（已淘汰）。

pub mod chunk;
pub mod crypto;
pub mod header;
pub mod stream;
#[cfg(test)]
mod tests;
mod udp;
#[cfg(test)]
mod units;

use std::sync::Arc;

use model::{Dest, Secret};
use serde::Deserialize;

use self::crypto::{cmd_key, has_aes_hw};
use self::header::{CipherKind, Command, Side, seal_request};
use self::stream::VmessStream;
use self::udp::VmessUdp;
use crate::carry::Carry;
use crate::vless::uuid;
use crate::{BoxFuture, BuildError, Datagrams, Duplex, Kind, Line, LineError, Parts, Stream};

pub const KIND: Kind = Kind { name: "vmess", build, fuzz: &[("vmess-reply", chunk::fuzz)] };

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    uuid: Secret,
    #[serde(default = "default_auto")]
    cipher: Box<str>,
    #[serde(default)]
    padding: bool,
    #[serde(default)]
    authenticated_length: bool,
}

fn default_auto() -> Box<str> {
    "auto".into()
}

pub(super) struct Vmess {
    pub(super) cmd_key: [u8; 16],
    pub(super) cipher: CipherKind,
    pub(super) padding: bool,
    pub(super) auth_len: bool,
    pub(super) carry: Carry,
}

fn build(mut parts: Parts) -> Result<Arc<dyn Line>, BuildError> {
    let carry = Carry::take(&mut parts)?;
    let s: Settings = parts.settings.try_into().map_err(|_| BuildError::Settings)?;
    let id = uuid(s.uuid.reveal()).ok_or(BuildError::Field("uuid"))?;
    let cipher = match &*s.cipher {
        "auto" => {
            if has_aes_hw() {
                CipherKind::Aes128Gcm
            } else {
                CipherKind::ChaCha20Poly1305
            }
        }
        "aes-128-gcm" => CipherKind::Aes128Gcm,
        "chacha20-poly1305" => CipherKind::ChaCha20Poly1305,
        "none" => {
            if !carry.is_secure() {
                return Err(BuildError::Field("cipher"));
            }
            CipherKind::None
        }
        "zero" => {
            if !carry.is_secure() {
                return Err(BuildError::Field("cipher"));
            }
            CipherKind::Zero
        }
        _ => return Err(BuildError::Field("cipher")),
    };
    let key = cmd_key(&id).map_err(|_| BuildError::Crypto)?;
    let vmess = Arc::new(Vmess {
        cmd_key: key,
        cipher,
        padding: s.padding,
        auth_len: s.authenticated_length,
        carry,
    });
    Ok(Arc::new(LineWrap(vmess)))
}

/// 用 `Arc<Vmess>` 自己包装，方便 `datagrams()` 拿到强引用建按目标的 UDP 通道。
struct LineWrap(Arc<Vmess>);

impl Line for LineWrap {
    fn open<'a>(&'a self, dest: &'a Dest) -> BoxFuture<'a, Result<Stream, LineError>> {
        Box::pin(async move {
            let io = self.0.carry.connect().await?;
            let (head, session) = seal_request(
                &self.0.cmd_key,
                dest,
                Command::Tcp,
                self.0.cipher,
                self.0.padding,
                self.0.auth_len,
            )?;
            let stream: Box<dyn Duplex> =
                Box::new(VmessStream::new(io, head, &session, Side::Client)?);
            Ok(stream)
        })
    }

    fn datagrams(&self) -> BoxFuture<'_, Result<Arc<dyn Datagrams>, LineError>> {
        let vmess = self.0.clone();
        Box::pin(async move { Ok(Arc::new(VmessUdp::new(vmess)) as Arc<dyn Datagrams>) })
    }

    fn tells_end(&self) -> bool {
        self.0.carry.tells_end()
    }

    fn carries_datagrams(&self) -> bool {
        true
    }

    fn moved(&self) -> bool {
        self.0.carry.moved();
        false
    }

    fn close(&self) {
        self.0.carry.close();
    }
}
