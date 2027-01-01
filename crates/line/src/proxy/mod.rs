//! 普通代理当线路用：HTTP 代理（`http`）和 SOCKS5 代理（`socks5`），外面可以再套 TLS。
//!
//! 管：读设置（账号、密码、请求头），共用的一点零件。两种协议各一个文件。
//! 不管：拨号和 TLS 握手（在 `carry`）。
//!
//! 这两种协议本身不加密。没套 TLS 时，路上的人看得到要去哪里，是用户自己选的。

mod http;
mod socks;
#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::{Buf, Bytes};
use model::Secret;
use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::carry::Carry;
use crate::{BuildError, Kind, Parts, Stream};

pub const HTTP: Kind = Kind { name: "http", build: http::build, fuzz: &[] };
pub const SOCKS5: Kind =
    Kind { name: "socks5", build: socks::build, fuzz: &[("socks5-packet", socks::fuzz)] };

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    username: Option<Secret>,
    password: Option<Secret>,
    /// 每个请求多带的头，只有 `http` 用。
    #[serde(default)]
    headers: BTreeMap<Box<str>, Box<str>>,
}

/// 账号和密码，没写就是空的。
type Login = Option<(Secret, Secret)>;

/// 取走加密那一项，剩下的读成设置。
fn read(mut parts: Parts) -> Result<(Carry, Login, Settings), BuildError> {
    let carry = Carry::take(&mut parts)?;
    if carry.has_transport() {
        return Err(BuildError::Field("carry"));
    }
    let mut settings: Settings = parts.settings.try_into().map_err(|_| BuildError::Settings)?;
    let empty = || Secret::new(String::new());
    let login = match (settings.username.take(), settings.password.take()) {
        (None, None) => None,
        (name, word) => Some((name.unwrap_or_else(empty), word.unwrap_or_else(empty))),
    };
    Ok((carry, login, settings))
}

/// 回应后面已经跟着来了一些内容的连接：先交出这些，再接着读。
struct Ahead {
    first: Bytes,
    io: Stream,
}

impl AsyncRead for Ahead {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.first.is_empty() {
            return Pin::new(&mut self.io).poll_read(cx, out);
        }
        let n = self.first.len().min(out.remaining());
        out.put_slice(self.first.get(..n).unwrap_or_default());
        self.first.advance(n);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Ahead {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}
