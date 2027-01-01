//! VLESS 服务端：支持 TLS（boring）和 REALITY，带 `xtls-rprx-vision`、XUDP 和普通 UDP。
//!
//! 管：读设置、接连接、走门卫限流超时、核对访客、回落到后备网站或 404、把请求交进 `inbox`。
//! 不管：目标能不能连、怎么往外连（那些在 `run`）。

mod header;
mod stream;
#[cfg(test)]
mod tests;
mod transport;
mod udp;
#[cfg(test)]
mod units;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use hello::template::hex;
use hello::tls13::handshake::same;
use line::Dial;
use model::{Dest, Host, User};
use pool::{BoxFuture, Duplex, Stream};
use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

use self::header::{Command, Request, flow_matches, parse_request};
pub(crate) use self::stream::ServerStream;
use self::transport::{RecordGate, Transport};
use self::udp::{PlainUdp, Xudp};
use crate::cert::TlsCerts;
use crate::gate::{Gate, MAX_BYTES, Permit};
use crate::reality::{self, Outcome, RealityServer, RealitySpec};
use crate::splice::splice;
use crate::{Answer, Arrival, Door, Guests, Inbox, Kind, Needs, Parts, ServeError};

pub const KIND: Kind = Kind {
    name: "vless",
    build,
    fuzz: &[
        ("vless-serve-head", header::fuzz),
        ("vless-serve-vision", stream::fuzz),
        ("vless-serve-xudp", udp::fuzz),
        ("reality-hello", reality::fuzz),
    ],
};

/// 没写 `cover` 时按普通网页服务回的 404。
const NOT_FOUND_HEAD: &[u8] = b"HTTP/1.1 404 Not Found\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 10\r\nConnection: close\r\n\r\n";
const NOT_FOUND_BODY: &[u8] = b"Not Found\n";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    #[serde(default)]
    flow: bool,
    secure: SecureSpec,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "lowercase")]
enum SecureSpec {
    Tls(TlsSpec),
    Reality(RealitySpec),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TlsSpec {
    name: Box<str>,
    cert: PathBuf,
    key: PathBuf,
    #[serde(default)]
    cover: Option<Box<str>>,
}

enum Secure {
    Tls { certs: TlsCerts, cover: Option<Dest> },
    Reality(RealityServer),
}

struct VlessDoor {
    users: Vec<[u8; 16]>,
    guests: Guests,
    gate: Gate,
    flow: bool,
    secure: Secure,
    dial: Arc<dyn Dial>,
}

fn build(parts: Parts) -> Result<Arc<dyn Door>, ServeError> {
    let users = parse_users(&parts.spec.users)?;
    let settings: Settings = toml::Value::Table(parts.spec.settings)
        .try_into()
        .map_err(|_| ServeError::Field("settings"))?;
    let secure = match settings.secure {
        SecureSpec::Tls(tls) => {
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
        SecureSpec::Reality(spec) => Secure::Reality(RealityServer::build(spec)?),
    };
    let guests = Guests::new(&parts.spec.users, parts.spec.connections);
    Ok(Arc::new(VlessDoor {
        users,
        guests,
        gate: Gate::new(),
        flow: settings.flow,
        secure,
        dial: parts.dial,
    }))
}

impl Door for VlessDoor {
    fn tcp<'a>(&'a self, conn: TcpStream, from: SocketAddr, inbox: Inbox) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let _ = conn.set_nodelay(true);
            let Some(permit) = self.gate.admit(from.ip()) else {
                return;
            };
            match &self.secure {
                Secure::Tls { certs, cover } => {
                    self.serve_tls(conn, from, inbox, certs, cover.as_ref(), permit).await;
                }
                Secure::Reality(reality) => {
                    self.serve_reality(conn, from, inbox, reality, permit).await;
                }
            }
        })
    }

    fn udp<'a>(&'a self, _socket: UdpSocket, _inbox: Inbox) -> BoxFuture<'a, ()> {
        Box::pin(async {})
    }

    fn needs(&self) -> Needs {
        Needs { tcp: true, udp: false }
    }
}

impl VlessDoor {
    async fn serve_tls(
        &self,
        conn: TcpStream,
        from: SocketAddr,
        inbox: Inbox,
        certs: &TlsCerts,
        cover: Option<&Dest>,
        permit: Permit,
    ) {
        let acceptor = certs.current();
        let gated = RecordGate::new(conn, self.gate.max_bytes(), self.flow);
        let shaking = permit.listen(tokio_boring::accept(&acceptor, gated)).await;
        let Some((Ok(ssl), permit)) = shaking else { return };
        let mut transport = Transport::from_tls(ssl);
        let login = permit.listen(read_login(&mut transport, &self.users, self.flow)).await;
        let Some((login, permit)) = login else { return };
        match login {
            Login::Ok { user_idx, req, leftover } => {
                let Some(seat) = self.guests.seat(user_idx) else {
                    return;
                };
                transport.unlimit();
                drop(permit);
                dispatch(transport, req, &leftover, seat, from, inbox, self.flow).await;
            }
            Login::Fallback(seen) => {
                transport.stepwise(false);
                match cover {
                    Some(dest) => {
                        let Some(_permit) = permit.stay() else { return };
                        let Some(Ok(back)) = self.gate.within(self.dial.tcp(dest)).await else {
                            return;
                        };
                        transport.unlimit();
                        splice(transport, back, &seen).await;
                    }
                    None => {
                        let _ = self.gate.within(reply_not_found(&mut transport, seen)).await;
                    }
                }
            }
            Login::Closed => {}
        }
    }

    async fn serve_reality(
        &self,
        conn: TcpStream,
        from: SocketAddr,
        inbox: Inbox,
        reality: &RealityServer,
        permit: Permit,
    ) {
        match reality.accept(conn, &*self.dial, &self.gate).await {
            Outcome::Ours(mut tls) => {
                // Vision 访客可能在紧跟请求头后的记录边界脱壳，读请求头之前就按单条记录解。
                tls.stepwise(self.flow);
                let mut transport = Transport::from_reality(tls);
                let outcome =
                    self.gate.within(read_login(&mut transport, &self.users, self.flow)).await;
                if let Some(Login::Ok { user_idx, req, leftover }) = outcome
                    && let Some(seat) = self.guests.seat(user_idx)
                {
                    drop(permit);
                    dispatch(transport, req, &leftover, seat, from, inbox, self.flow).await;
                }
            }
            Outcome::Fallback { client, cover, first } => {
                // 名额拿到外人走了为止，防止没登录的连接无限占满后备网站。
                let Some(_permit) = permit.stay() else { return };
                splice(client, cover, &first).await;
            }
            Outcome::Closed => {}
        }
    }
}

enum Login {
    Ok { user_idx: usize, req: Request, leftover: Vec<u8> },
    Fallback(Vec<u8>),
    Closed,
}

/// 读开头一段字节，核对 VLESS 请求头和访客编号。任何不对都把已收字节原样退回以便回落。
async fn read_login(transport: &mut Transport, users: &[[u8; 16]], want_vision: bool) -> Login {
    let mut buf = Vec::with_capacity(256);
    // 借一块能装下整条最大 TLS 记录的缓冲来读，确保一次读空外层记录，不把尾巴留在 `TlsStream.raw` 里占 64 KB 缓冲。
    let mut chunk = pool::Buf::record();
    loop {
        match parse_request(&buf) {
            Ok(Some(req)) => {
                let user_idx = match_user(users, &req.user);
                if let Some(idx) = user_idx
                    && flow_matches(want_vision, &req.flow)
                {
                    let leftover = buf.get(req.len..).unwrap_or(&[]).to_vec();
                    return Login::Ok { user_idx: idx, req, leftover };
                }
                return Login::Fallback(buf);
            }
            Ok(None) => {
                // 已经读够 17 字节却对不上任何访客，直接回落，不白等。
                if let Some(head) = buf.get(1..17)
                    && let Ok(id) = <[u8; 16]>::try_from(head)
                    && match_user(users, &id).is_none()
                {
                    return Login::Fallback(buf);
                }
            }
            Err(_) => return Login::Fallback(buf),
        }
        if buf.len() >= MAX_BYTES {
            return Login::Closed;
        }
        let allow = chunk.len().min(MAX_BYTES - buf.len());
        match transport.read(chunk.get_mut(..allow).unwrap_or(&mut [])).await {
            Ok(0) => return if buf.is_empty() { Login::Closed } else { Login::Fallback(buf) },
            Ok(n) => buf.extend_from_slice(chunk.get(..n).unwrap_or(&[])),
            Err(_) => return Login::Closed,
        }
    }
}

async fn dispatch(
    transport: Transport,
    req: Request,
    leftover: &[u8],
    seat: crate::Seat,
    from: SocketAddr,
    inbox: Inbox,
    vision: bool,
) {
    let stream = ServerStream::new(transport, leftover, vision.then_some(req.user));
    let arrival = match req.command {
        Command::Tcp(to) => {
            let boxed: Stream = Box::new(stream) as Box<dyn Duplex>;
            Arrival::Stream { seat, from, to, stream: boxed, answer: Answer::none() }
        }
        Command::Udp(dest) => {
            let channel = Arc::new(PlainUdp::new(stream, dest));
            Arrival::Datagrams { seat, from, channel }
        }
        Command::Mux => {
            let channel = Arc::new(Xudp::new(stream));
            Arrival::Datagrams { seat, from, channel }
        }
    };
    let _ = inbox.send(arrival).await;
}

/// 没配 `cover` 时，按普通 HTTP/1.1 网页服务读完请求头后回 404。
async fn reply_not_found(transport: &mut Transport, mut seen: Vec<u8>) {
    // 非零开头才可能是 HTTP 请求；若是错密码的二进制 VLESS 直接回 404 不白等。
    if seen.first() != Some(&0) {
        let mut chunk = [0u8; 512];
        while !seen.windows(4).any(|w| w == b"\r\n\r\n") && seen.len() < MAX_BYTES {
            let allow = chunk.len().min(MAX_BYTES - seen.len());
            match transport.read(chunk.get_mut(..allow).unwrap_or(&mut [])).await {
                Ok(0) | Err(_) => break,
                Ok(n) => seen.extend_from_slice(chunk.get(..n).unwrap_or(&[])),
            }
        }
    }
    let _ = transport.write_all(NOT_FOUND_HEAD).await;
    if !seen.starts_with(b"HEAD ") {
        let _ = transport.write_all(NOT_FOUND_BODY).await;
    }
    let _ = transport.flush().await;
    let _ = transport.shutdown().await;
}

/// 遍历全部访客做固定时间比对，不提前退出，防止从耗时看出命中的是第几个。
fn match_user(users: &[[u8; 16]], got: &[u8; 16]) -> Option<usize> {
    let mut found = None;
    for (at, user) in users.iter().enumerate() {
        if same(user, got) && found.is_none() {
            found = Some(at);
        }
    }
    found
}

fn parse_users(users: &[User]) -> Result<Vec<[u8; 16]>, ServeError> {
    users.iter().map(|u| uuid(u.password.reveal()).ok_or(ServeError::Field("users"))).collect()
}

fn uuid(text: &str) -> Option<[u8; 16]> {
    let groups: Vec<usize> = text.split('-').map(str::len).collect();
    (groups == [8, 4, 4, 4, 12]).then_some(())?;
    hex(&text.replace('-', ""))?.try_into().ok()
}

fn parse_http_cover(text: &str) -> Option<Dest> {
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
