//! HTTPUpgrade 传输（`carry = { http_upgrade = ... }`）。
//!
//! 管：发 HTTP/1.1 `Upgrade: websocket` 请求（和首批数据合进同一个包）、
//! 核对服务器回的 `101 Switching Protocols`，之后直接透明收发字节。
//! 不管：WebSocket 帧（HTTPUpgrade 握手后没有帧头）、外层加密（见 `secure`）。

use std::collections::BTreeMap;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use pool::Held;
use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::http::{check_headers, parse_response, valid_header_value, valid_path};
use crate::{BuildError, LineError, Stream};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpgradeSpec {
    #[serde(default = "default_path")]
    pub path: Box<str>,
    pub host: Option<Box<str>>,
    #[serde(default)]
    pub headers: BTreeMap<Box<str>, Box<str>>,
}

fn default_path() -> Box<str> {
    "/".into()
}

pub struct UpgradeConfig {
    head: Vec<u8>,
}

impl UpgradeConfig {
    pub fn parse(spec: UpgradeSpec, default_host: &str, ua: &str) -> Result<Self, BuildError> {
        if !valid_path(&spec.path) {
            return Err(BuildError::Field("path"));
        }
        let host = spec.host.as_deref().unwrap_or(default_host);
        if host.is_empty() || !valid_header_value(host) {
            return Err(BuildError::Field("host"));
        }
        check_headers(&spec.headers)?;
        let mut head = Vec::with_capacity(256);
        head.extend_from_slice(b"GET ");
        head.extend_from_slice(spec.path.as_bytes());
        head.extend_from_slice(b" HTTP/1.1\r\nHost: ");
        head.extend_from_slice(host.as_bytes());
        head.extend_from_slice(b"\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n");
        let has_ua = spec.headers.keys().any(|k| k.eq_ignore_ascii_case("User-Agent"));
        if !has_ua {
            head.extend_from_slice(b"User-Agent: ");
            head.extend_from_slice(ua.as_bytes());
            head.extend_from_slice(b"\r\n");
        }
        for (k, v) in &spec.headers {
            if k.eq_ignore_ascii_case("Host")
                || k.eq_ignore_ascii_case("Connection")
                || k.eq_ignore_ascii_case("Upgrade")
            {
                continue;
            }
            head.extend_from_slice(k.as_bytes());
            head.extend_from_slice(b": ");
            head.extend_from_slice(v.as_bytes());
            head.extend_from_slice(b"\r\n");
        }
        head.extend_from_slice(b"\r\n");
        Ok(Self { head })
    }

    pub fn wrap(&self, io: Stream) -> UpgradeStream {
        UpgradeStream {
            io,
            head: self.head.clone(),
            out: Vec::new(),
            out_at: 0,
            upgraded: false,
            down: Held::default(),
        }
    }
}

pub struct UpgradeStream {
    io: Stream,
    head: Vec<u8>,
    out: Vec<u8>,
    out_at: usize,
    upgraded: bool,
    down: Held,
}

impl UpgradeStream {
    fn poll_drain_out(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.out_at < self.out.len() {
            let slice = self.out.get(self.out_at..).unwrap_or(&[]);
            let n = ready!(Pin::new(&mut self.io).poll_write(cx, slice))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.out_at += n;
        }
        if !self.out.is_empty() {
            self.out = Vec::new();
            self.out_at = 0;
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for UpgradeStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = &mut *self;
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if me.upgraded {
                if !me.down.is_empty() {
                    let n = me.down.len().min(out.remaining());
                    out.put_slice(me.down.data().get(..n).unwrap_or(&[]));
                    me.down.eat(n);
                    return Poll::Ready(Ok(()));
                }
                return Pin::new(&mut me.io).poll_read(cx, out);
            }
            if let Some(resp) = parse_response(me.down.data())
                .map_err(|e| io::Error::other(LineError::Protocol(e)))?
            {
                let ok = resp.code == 101
                    && resp.header("Upgrade").is_some_and(|v| v.eq_ignore_ascii_case("websocket"))
                    && resp.has_token("Connection", "upgrade");
                if !ok {
                    return Poll::Ready(Err(LineError::Protocol("HTTPUpgrade 升级被拒绝").into()));
                }
                me.down.eat(resp.head_len);
                me.upgraded = true;
                continue;
            }
            me.down.compact();
            let mut room = ReadBuf::new(me.down.room());
            let polled = Pin::new(&mut me.io).poll_read(cx, &mut room);
            let n = room.filled().len();
            me.down.fill(n);
            me.down.release_if_empty();
            ready!(polled)?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
        }
    }
}

impl AsyncWrite for UpgradeStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let me = &mut *self;
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        ready!(me.poll_drain_out(cx))?;
        if !me.head.is_empty() {
            // HTTPUpgrade 升级头和首批数据合在一个包里发出，省一次往返。
            let take = data.len().min(16 * 1024 - me.head.len().min(16 * 1024 - 1));
            let mut packet = std::mem::take(&mut me.head);
            packet.extend_from_slice(data.get(..take).unwrap_or(data));
            me.out = packet;
            me.out_at = 0;
            if let Poll::Ready(Err(e)) = me.poll_drain_out(cx) {
                return Poll::Ready(Err(e));
            }
            return Poll::Ready(Ok(take));
        }
        Pin::new(&mut me.io).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let me = &mut *self;
        if !me.head.is_empty() {
            me.out = std::mem::take(&mut me.head);
            me.out_at = 0;
        }
        ready!(me.poll_drain_out(cx))?;
        Pin::new(&mut me.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.as_mut().poll_flush(cx))?;
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}
