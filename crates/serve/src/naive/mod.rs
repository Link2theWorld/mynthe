//! Naive 服务端：BoringSSL 握手 + HTTP/2 `CONNECT` 代理，支持 NaiveProxy 填充与普通 H2 代理客户端。
//!
//! 管：配置解析、定长哈希的恒定时间 Basic 认证、预认证闸门、ALPN 分发（`h2` / `http/1.1`）。
//! 不管：TCP 监听套接字、出站路由（在 `run`）。

mod h2_conn;
mod stream;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use boring::sha::sha256;
use hello::tls13::handshake::same;
use line::Dial;
use line::parts::h2::{Above, base64};
use model::{Host, Secret, User};
use pool::BoxFuture;
use serde::Deserialize;
use tokio::net::{TcpStream, UdpSocket};

use self::h2_conn::ConnCtx;
use crate::cert::TlsCerts;
use crate::cover::Cover;
use crate::gate::Gate;
use crate::guests::Guests;
use crate::site::{serve_h2, serve_http1};
use crate::{Door, Inbox, Kind, Needs, Parts, ServeError};

pub const KIND: Kind = Kind {
    name: "naive",
    build,
    fuzz: &[
        ("serve-naive-padding-header", h2_conn::fuzz_padding_header),
        ("serve-naive-padding", line::parts::naive::padding::fuzz),
    ],
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    name: Box<str>,
    cert: PathBuf,
    key: PathBuf,
    cover: Option<Box<str>>,
}

/// 访客 Basic 认证凭据表：只存 `Basic <base64(name:password)>` 的 SHA-256 摘要，
/// 校验时遍历全部访客并用固定时间比较，不泄漏任何时序信息。
pub(crate) struct AuthTable(Box<[[u8; 32]]>);

impl AuthTable {
    fn new(users: &[User]) -> Result<Self, ServeError> {
        let mut out = Vec::with_capacity(users.len());
        for u in users {
            // RFC 7617 第 2 节：Basic 认证用户名不能为空且不能含冒号。
            if u.name.is_empty() || u.name.contains(':') {
                return Err(ServeError::Field("users"));
            }
            let pair = Secret::new(format!("{}:{}", u.name, u.password.reveal()));
            let header = Secret::new(format!("Basic {}", base64(pair.reveal().as_bytes())));
            out.push(sha256(header.reveal().as_bytes()));
        }
        Ok(Self(out.into_boxed_slice()))
    }

    pub(crate) fn verify(&self, offered: &[u8]) -> Option<usize> {
        let digest = sha256(offered);
        let mut matched = None;
        for (idx, want) in self.0.iter().enumerate() {
            if same(&digest, want) && matched.is_none() {
                matched = Some(idx);
            }
        }
        matched
    }
}

struct NaiveDoor {
    certs: TlsCerts,
    auth: Arc<AuthTable>,
    guests: Arc<Guests>,
    gate: Gate,
    cover: Cover,
    dial: Arc<dyn Dial>,
}

fn build(parts: Parts) -> Result<Arc<dyn Door>, ServeError> {
    let s: Settings = parts.spec.settings.try_into().map_err(|_| ServeError::Field("settings"))?;
    if !matches!(Host::parse(&s.name), Ok(Host::Name(_))) {
        return Err(ServeError::Field("name"));
    }
    let auth = Arc::new(AuthTable::new(&parts.spec.users)?);
    let certs = TlsCerts::tls(s.cert, s.key, s.name, &[b"h2", b"http/1.1"])?;
    let cover = Cover::parse(s.cover.as_deref())?;
    Ok(Arc::new(NaiveDoor {
        certs,
        auth,
        guests: Arc::new(Guests::new(&parts.spec.users, parts.spec.connections)),
        gate: Gate::new(),
        cover,
        dial: parts.dial,
    }))
}

impl Door for NaiveDoor {
    fn tcp<'a>(&'a self, conn: TcpStream, from: SocketAddr, inbox: Inbox) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let Some(permit) = self.gate.admit(from.ip()) else { return };
            let _ = conn.set_nodelay(true);
            let acceptor = self.certs.current();
            let talk = tokio_boring::accept(&acceptor, conn);
            let Some((Ok(tls), permit)) = permit.listen(talk).await else { return };
            if tls.ssl().selected_alpn_protocol() == Some(b"h2") {
                let ctx = Arc::new(ConnCtx {
                    from,
                    auth: self.auth.clone(),
                    guests: self.guests.clone(),
                    cover: self.cover.clone(),
                    dial: self.dial.clone(),
                    inbox,
                });
                serve_h2(Above::new(tls), permit, self.gate.timeout(), ctx).await;
            } else {
                serve_http1(tls, permit, &self.cover, &self.dial).await;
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
