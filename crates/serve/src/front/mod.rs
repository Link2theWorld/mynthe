//! 加密的外层，VLESS、VMess、Trojan 共用：TLS（自己的证书）、REALITY，或者什么都不套。
//!
//! 管：握手、没登录的名额和时限；认不出来的送去后备网站，什么都不套的就一声不吭。
//! 不管：怎么认人（各协议给一个只看字节的判断），和登录以后的内容。

pub(crate) mod ahead;
pub(crate) mod transport;

use std::future::poll_fn;
use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;

use line::Dial;
use model::{Dest, Host};
use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;

use self::transport::{RecordGate, Transport};
use crate::ServeError;
use crate::cert::TlsCerts;
use crate::gate::{Gate, MAX_BYTES, Permit, drain};
use crate::reality::{Outcome, RealityServer, RealitySpec};
use crate::splice::splice;

/// 没写 `cover` 时按普通网页服务回的。
const NOT_FOUND: (&str, &str) = ("404 Not Found", "Not Found\n");
/// 说的根本不是 HTTP，网页服务都这么回。
const BAD_REQUEST: (&str, &str) = ("400 Bad Request", "Bad Request\n");

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "lowercase")]
pub(crate) enum SecureSpec {
    Tls(TlsSpec),
    Reality(RealitySpec),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TlsSpec {
    name: Box<str>,
    cert: PathBuf,
    key: PathBuf,
    #[serde(default)]
    cover: Option<Box<str>>,
}

enum Secure {
    Tls {
        certs: TlsCerts,
        cover: Option<Dest>,
    },
    Reality(RealityServer),
    /// 协议自己就是加密的，看上去全是乱数据。
    Bare,
}

pub(crate) struct Front {
    gate: Gate,
    secure: Secure,
    dial: Arc<dyn Dial>,
}

/// 看了开头这些字节以后怎么说。
pub(crate) enum Step<T> {
    /// 还看不出来。
    More,
    /// 是访客。后面的数是开头占了多少字节，再后面就是内容。
    Friend(T, usize),
    /// 不是。
    Stranger,
}

/// 登录成功的一条连接。
pub(crate) struct Friend<T> {
    pub transport: Transport,
    pub said: T,
    /// 跟在开头后面、已经读出来的内容。
    pub rest: Vec<u8>,
}

impl Front {
    pub fn build(spec: Option<SecureSpec>, dial: Arc<dyn Dial>) -> Result<Self, ServeError> {
        let secure = match spec {
            Some(SecureSpec::Tls(tls)) => {
                if Host::parse(&tls.name).is_err() {
                    return Err(ServeError::Field("name"));
                }
                let cover = match tls.cover {
                    Some(raw) => Some(parse_http_cover(&raw).ok_or(ServeError::Field("cover"))?),
                    None => None,
                };
                // 本机网页回落和内置 404 都是 HTTP/1.1，ALPN 跟着声明 http/1.1。
                let certs = TlsCerts::tls(tls.cert, tls.key, tls.name, &[b"http/1.1"])?;
                Secure::Tls { certs, cover }
            }
            Some(SecureSpec::Reality(spec)) => Secure::Reality(RealityServer::build(spec)?),
            None => Secure::Bare,
        };
        Ok(Self { gate: Gate::new(), secure, dial })
    }

    /// 握手，再等它说清楚是谁。不是访客的在这里应付完才返回，返回的是空的。
    ///
    /// `stepwise`：一次只解一条外层记录，后面要脱壳的才用。
    pub async fn admit<T>(
        &self,
        conn: TcpStream,
        from: SocketAddr,
        stepwise: bool,
        know: impl Fn(&[u8]) -> Step<T>,
    ) -> Option<Friend<T>> {
        let _ = conn.set_nodelay(true);
        let permit = self.gate.admit(from.ip())?;
        match &self.secure {
            Secure::Tls { certs, cover } => {
                self.over_tls(conn, stepwise, (certs, cover.as_ref()), permit, know).await
            }
            Secure::Reality(reality) => {
                self.over_reality(conn, stepwise, reality, permit, know).await
            }
            Secure::Bare => {
                let mut conn = conn;
                let talk = async {
                    match listen(&mut conn, know).await {
                        Heard::Friend(said, rest) => Some((said, rest)),
                        Heard::Stranger(seen) => {
                            drain(&mut conn, seen.len()).await;
                            None
                        }
                        Heard::Gone => None,
                    }
                };
                let (said, rest) = permit.listen(talk).await?.0?;
                Some(Friend { transport: Transport::from_tcp(conn), said, rest })
            }
        }
    }

    async fn over_tls<T>(
        &self,
        conn: TcpStream,
        stepwise: bool,
        (certs, cover): (&TlsCerts, Option<&Dest>),
        permit: Permit,
        know: impl Fn(&[u8]) -> Step<T>,
    ) -> Option<Friend<T>> {
        let acceptor = certs.current();
        let gated = RecordGate::new(conn, self.gate.max_bytes(), stepwise);
        let (ssl, permit) = permit.listen(tokio_boring::accept(&acceptor, gated)).await?;
        let mut transport = Transport::from_tls(ssl.ok()?);
        let (heard, permit) = permit.listen(listen(&mut transport, know)).await?;
        match heard {
            Heard::Friend(said, rest) => {
                transport.unlimit();
                return Some(Friend { transport, said, rest });
            }
            Heard::Stranger(seen) => {
                transport.stepwise(false);
                let Some(dest) = cover else {
                    let _ = self.gate.within(turn_away(&mut transport, seen)).await;
                    return None;
                };
                // 名额拿到外人走了为止，防止没登录的连接无限占满后备网站。
                let _permit = permit.stay()?;
                let back = self.gate.within(self.dial.tcp(dest)).await?.ok()?;
                transport.unlimit();
                splice(transport, back, &seen).await;
            }
            Heard::Gone => {}
        }
        None
    }

    async fn over_reality<T>(
        &self,
        conn: TcpStream,
        stepwise: bool,
        reality: &RealityServer,
        permit: Permit,
        know: impl Fn(&[u8]) -> Step<T>,
    ) -> Option<Friend<T>> {
        match reality.accept(conn, &*self.dial, &self.gate).await {
            Outcome::Ours(mut tls) => {
                // Vision 访客可能在紧跟请求头后的记录边界脱壳，读请求头之前就按单条记录解。
                tls.stepwise(stepwise);
                let mut transport = Transport::from_reality(tls);
                let heard = self.gate.within(listen(&mut transport, know)).await?;
                let Heard::Friend(said, rest) = heard else { return None };
                return Some(Friend { transport, said, rest });
            }
            Outcome::Fallback { client, cover, first } => {
                let _permit = permit.stay()?;
                splice(client, cover, &first).await;
            }
            Outcome::Closed => {}
        }
        None
    }
}

enum Heard<T> {
    Friend(T, Vec<u8>),
    /// 已经读出来的原样带回，好转给后备网站。
    Stranger(Vec<u8>),
    /// 一句话没说就走了，或者说个没完。
    Gone,
}

/// 一边收一边问，直到看得出是不是访客。
async fn listen<T, R: AsyncRead + Unpin>(io: &mut R, know: impl Fn(&[u8]) -> Step<T>) -> Heard<T> {
    let mut seen = Vec::new();
    loop {
        match know(&seen) {
            Step::Friend(said, used) => {
                return Heard::Friend(said, seen.split_off(used.min(seen.len())));
            }
            Step::Stranger => return Heard::Stranger(seen),
            Step::More => {}
        }
        if seen.len() >= MAX_BYTES {
            return Heard::Gone;
        }
        match read_some(io, &mut seen).await {
            Ok(0) if seen.is_empty() => return Heard::Gone,
            Ok(0) => return Heard::Stranger(seen),
            Ok(_) => {}
            Err(_) => return Heard::Gone,
        }
    }
}

/// 等的时候不占缓冲。一次读得下一整条最大的 TLS 记录，不留尾巴在下面占地方。
async fn read_some<R: AsyncRead + Unpin>(io: &mut R, seen: &mut Vec<u8>) -> io::Result<usize> {
    poll_fn(|cx| {
        let mut room = pool::Buf::record();
        let allow = room.len().min(MAX_BYTES - seen.len().min(MAX_BYTES));
        let mut part = ReadBuf::new(room.get_mut(..allow).unwrap_or_default());
        Pin::new(&mut *io).poll_read(cx, &mut part).map_ok(|()| {
            seen.extend_from_slice(part.filled());
            part.filled().len()
        })
    })
    .await
}

/// 没配 `cover` 时，按普通 HTTP/1.1 网页服务读完请求头后回 404。说的不是 HTTP 的马上回 400。
async fn turn_away(transport: &mut Transport, mut seen: Vec<u8>) {
    let mut chunk = [0u8; 512];
    while !seen.windows(4).any(|w| w == b"\r\n\r\n") && is_http(&seen) && seen.len() < MAX_BYTES {
        let allow = chunk.len().min(MAX_BYTES - seen.len());
        match transport.read(chunk.get_mut(..allow).unwrap_or(&mut [])).await {
            Ok(0) | Err(_) => break,
            Ok(n) => seen.extend_from_slice(chunk.get(..n).unwrap_or(&[])),
        }
    }
    let (status, body) = if is_http(&seen) { NOT_FOUND } else { BAD_REQUEST };
    let length = body.len();
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain; charset=utf-8\r\n\
         Content-Length: {length}\r\nConnection: close\r\n\r\n"
    );
    let body = if seen.starts_with(b"HEAD ") { "" } else { body };
    let _ = transport.write_all(format!("{head}{body}").as_bytes()).await;
    let _ = transport.flush().await;
    let _ = transport.shutdown().await;
}

/// 到现在为止还像一个 HTTP/1.1 请求。
fn is_http(seen: &[u8]) -> bool {
    let end = seen.iter().position(|&b| b == b'\n');
    let line = end.and_then(|end| seen.get(..end)).unwrap_or(seen);
    let method = line.iter().take_while(|b| b.is_ascii_uppercase()).count();
    let spaced = line.get(method).is_none_or(|&b| b == b' ');
    let whole = line.strip_suffix(b"\r").unwrap_or(line);
    let done = end.is_none() || whole.ends_with(b" HTTP/1.1") || whole.ends_with(b" HTTP/1.0");
    (method > 0 || line.is_empty()) && spaced && method <= 20 && done
}

pub(crate) fn parse_http_cover(text: &str) -> Option<Dest> {
    let rest = text.strip_prefix("http://")?;
    let host_port = rest.strip_suffix('/').unwrap_or(rest);
    if host_port.is_empty() || host_port.contains('/') || host_port.contains('@') {
        return None;
    }
    let dest = if let Ok(dest) = Dest::parse(host_port) {
        dest
    } else {
        Dest::new(Host::parse(host_port).ok()?, 80)
    };
    (dest.port != 0).then_some(dest)
}

#[test]
fn only_http_looks_like_http() {
    for yes in ["", "GE", "GET /", "GET / HTTP/1.1\r\n", "HEAD /a HTTP/1.0\r\nHost: a\r\n\r\n"] {
        assert!(is_http(yes.as_bytes()), "{yes:?}");
    }
    for no in
        ["\0abc", "0123456789abcdef", "GET / \r\n", "get / HTTP/1.1\r\n", "GET\r\n", "\x16\x03"]
    {
        assert!(!is_http(no.as_bytes()), "{no:?}");
    }
}
