//! 2Simple 服务端：看上去是一个普通的 HTTPS 网站，带着密码来的 `POST` 才是隧道。
//!
//! 管：读设置、核对证书、认人、按编号找到要帮忙的那条隧道。
//! 不管：连接的循环和网站（在 `site`）、隧道的收发（在 `line` 的 `two_simple::tunnel`）。
//!
//! 格式与行为照 2Simple 原版（Apache-2.0，https://github.com/Link2theWorld/2simple ），用 Rust 改写过。

mod half;
mod paced;
#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

use boring::sha::sha256;
use bytes::Bytes;
use h2::server::{Connection, SendResponse};
use h2::{Reason, RecvStream};
use hello::Hello as Shape;
use hello::tls13::handshake::same;
use http::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, COOKIE, HeaderValue};
use http::{Method, Request, Response, StatusCode};
use line::Dial;
use line::parts::h2::Above;
use line::parts::two_simple::head::{TUNNEL_PATH, compute_token};
use line::parts::two_simple::lanes::run_helper_lane;
use line::parts::two_simple::pump::Help;
use line::parts::two_simple::stripe::{ROOM, Stripes};
use line::parts::two_simple::stripe_tx::BulkDetector;
use line::parts::two_simple::tunnel::Tunnel;
use line::parts::two_simple::wire::{FrameEncoder, Hello};
use model::{Dest, Host as Name, User};
use pool::BoxFuture;
use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{oneshot, watch};

use self::half::{Down, Up};
use self::paced::{Known, Paced};
use crate::cert::TlsCerts;
use crate::cover::Cover;
use crate::gate::Gate;
use crate::site::{Host, send_empty_status, serve_h2, serve_http1};
use crate::{Answer, Arrival, Door, Guests, Inbox, Kind, Needs, Parts, ServeError};

pub const KIND: Kind = Kind { name: "2simple", build, fuzz: &[("2simple-serve", paced::fuzz)] };

/// 密码最短多少字节，和客户端一样。
const SHORTEST: usize = 16;
/// 登录以后给的窗口，照原版。没登录的只给 `site` 里那么多。
const STREAM_WINDOW: u32 = 8 << 20;
const CONNECTION_WINDOW: u32 = 16 << 20;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    name: Box<str>,
    cert: PathBuf,
    key: PathBuf,
    cover: Option<Box<str>>,
}

fn build(parts: Parts) -> Result<Arc<dyn Door>, ServeError> {
    let shape = Shape::load(None).map_err(|_| ServeError::Cert("读不了信任名单"))?;
    Ok(Arc::new(build_with(parts, shape)?))
}

/// 证书只有一种：受信任的机构给这个域名签发的。别的不启动，续期时换上来的也一样核对。
fn build_with(parts: Parts, shape: Shape) -> Result<TwoSimpleDoor, ServeError> {
    let s: Settings = parts.spec.settings.try_into().map_err(|_| ServeError::Field("settings"))?;
    if !matches!(Name::parse(&s.name), Ok(Name::Name(name)) if name.contains('.')) {
        return Err(ServeError::Field("name"));
    }
    let tokens = parse_users(&parts.spec.users)?;
    let name = s.name.clone();
    let trust = shape.trust().map_err(|_| ServeError::Cert("读不了信任名单"))?;
    let certs = TlsCerts::load(s.cert, s.key, s.name, move |loaded| {
        trust
            .verify(&loaded.chain_der()?, &name)
            .map_err(|_| ServeError::Cert("要用受信任的机构给这个域名签发的证书"))?;
        loaded.acceptor(&[b"h2", b"http/1.1"])
    })?;
    let guests = Guests::new(&parts.spec.users, parts.spec.connections);
    let inner = Inner {
        tokens,
        guests,
        cover: Cover::parse(s.cover.as_deref())?,
        dial: parts.dial,
        tunnels: Mutex::default(),
    };
    Ok(TwoSimpleDoor { certs, gate: Gate::new(), inner: Arc::new(inner) })
}

fn parse_users(users: &[User]) -> Result<Vec<[u8; 32]>, ServeError> {
    let mut tokens = Vec::with_capacity(users.len());
    for user in users {
        if user.password.reveal().len() < SHORTEST {
            return Err(ServeError::Field("users"));
        }
        let token = compute_token(&user.password).map_err(|_| ServeError::Field("users"))?;
        let token = sha256(token.reveal().as_bytes());
        if tokens.contains(&token) {
            return Err(ServeError::Field("users"));
        }
        tokens.push(token);
    }
    Ok(tokens)
}

struct TwoSimpleDoor {
    certs: TlsCerts,
    gate: Gate,
    inner: Arc<Inner>,
}

struct Inner {
    /// 每个访客的凭证，只留摘要。
    tokens: Vec<[u8; 32]>,
    guests: Guests,
    cover: Cover,
    dial: Arc<dyn Dial>,
    tunnels: Mutex<Tunnels>,
}

/// 哪个访客的哪一条隧道。编号是访客自己定的，不同的人不能碰到彼此的。
type Which = (usize, [u8; 8]);
type Tunnels = HashMap<Which, Weak<Stripes>>;

impl Inner {
    fn lock(&self) -> MutexGuard<'_, Tunnels> {
        self.tunnels.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// 凭证对不对。每个人都比一遍，不提前停。
    fn who(&self, request: &Request<RecvStream>) -> Option<usize> {
        if !asks_for_a_tunnel(request) {
            return None;
        }
        let offered = request.headers().get(AUTHORIZATION)?.as_bytes().strip_prefix(b"Bearer ")?;
        let digest = sha256(offered);
        let mut found = None;
        for (at, token) in self.tokens.iter().enumerate() {
            if same(&digest, token) && found.is_none() {
                found = Some(at);
            }
        }
        found
    }
}

fn asks_for_a_tunnel(request: &Request<RecvStream>) -> bool {
    request.method() == Method::POST && request.uri().path() == TUNNEL_PATH
}

/// 开着的隧道在表里占一行，结束了自己划掉。
struct Listed {
    inner: Arc<Inner>,
    which: Which,
    stripes: Arc<Stripes>,
}

impl Help for Listed {
    /// 不用去找：那边知道要分路以后会自己多开几条连接过来。
    fn call(&self, _: &Arc<Stripes>, _: bool, _: watch::Receiver<bool>, _: &watch::Receiver<bool>) {
    }
}

impl Drop for Listed {
    fn drop(&mut self) {
        let mut tunnels = self.inner.lock();
        if tunnels.get(&self.which).is_some_and(|one| one.as_ptr() == Arc::as_ptr(&self.stripes)) {
            tunnels.remove(&self.which);
        }
    }
}

impl Door for TwoSimpleDoor {
    fn tcp<'a>(&'a self, conn: TcpStream, from: SocketAddr, inbox: Inbox) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let Some(permit) = self.gate.admit(from.ip()) else { return };
            let _ = conn.set_nodelay(true);
            let acceptor = self.certs.current();
            let talk = tokio_boring::accept(&acceptor, conn);
            let Some((Ok(tls), permit)) = permit.listen(talk).await else { return };
            if tls.ssl().selected_alpn_protocol() != Some(b"h2") {
                serve_http1(tls, permit, &self.inner.cover, &self.inner.dial).await;
                return;
            }
            let known = Known::default();
            let io = Paced::new(Above::new(tls), known.clone());
            let guest = Conn { inner: self.inner.clone(), from, inbox, known };
            serve_h2(io, permit, self.gate.timeout(), Arc::new(guest)).await;
        })
    }

    fn udp<'a>(&'a self, _socket: UdpSocket, _inbox: Inbox) -> BoxFuture<'a, ()> {
        Box::pin(async {})
    }

    fn needs(&self) -> Needs {
        Needs { tcp: true, udp: false }
    }
}

/// 一条连接上的。
struct Conn {
    inner: Arc<Inner>,
    from: SocketAddr,
    inbox: Inbox,
    known: Known,
}

impl Host for Conn {
    type Guest = usize;

    fn know(&self, request: &Request<RecvStream>) -> Option<usize> {
        self.inner.who(request)
    }

    async fn serve(
        self: Arc<Self>,
        user: usize,
        request: Request<RecvStream>,
        mut respond: SendResponse<Bytes>,
    ) {
        let Some(hello) = read_hello(&request) else {
            send_empty_status(&mut respond, StatusCode::BAD_REQUEST);
            return;
        };
        if hello.target.is_empty() {
            self.help(user, &hello, request.into_body(), respond).await;
            return;
        }
        let Ok(to) = Dest::parse(&hello.target) else {
            send_empty_status(&mut respond, StatusCode::BAD_REQUEST);
            return;
        };
        self.open(user, to, &hello, request.into_body(), respond).await;
    }

    fn endless(&self, request: &Request<RecvStream>) -> bool {
        asks_for_a_tunnel(request)
    }

    fn site(&self) -> (&Cover, &Arc<dyn Dial>) {
        (&self.inner.cover, &self.inner.dial)
    }

    fn welcome<S: AsyncRead + AsyncWrite + Unpin>(&self, conn: &mut Connection<S, Bytes>) -> bool {
        self.known.set();
        conn.set_target_window_size(CONNECTION_WINDOW);
        // 那边还没确认头一份设置的时候放不开。
        conn.set_initial_window_size(STREAM_WINDOW).is_ok()
    }
}

fn read_hello(request: &Request<RecvStream>) -> Option<Hello> {
    let cookies = request.headers().get_all(COOKIE).iter();
    let mut pairs = cookies.filter_map(|one| one.to_str().ok()).flat_map(|one| one.split(';'));
    Hello::parse(pairs.find_map(|pair| pair.trim().strip_prefix("s="))?).ok()
}

/// 答应下来的回应头。
fn accepted() -> Response<()> {
    let mut response = Response::new(());
    let headers = response.headers_mut();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/octet-stream"));
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

impl Conn {
    /// 一条新隧道：交给 `run` 去连，连上了才回 200。
    async fn open(
        &self,
        user: usize,
        to: Dest,
        hello: &Hello,
        body: RecvStream,
        mut respond: SendResponse<Bytes>,
    ) {
        let Some(seat) = self.inner.guests.seat(user) else {
            respond.send_reset(Reason::REFUSED_STREAM);
            return;
        };
        // 那边没说能留多少的，就是不会分路。
        let can_split = hello.room > 0;
        let stripes = Stripes::new(hello.room.min(ROOM));
        let which = (user, hello.id);
        if can_split {
            self.inner.lock().insert(which, Arc::downgrade(&stripes));
        }
        let listed = Listed { inner: self.inner.clone(), which, stripes: stripes.clone() };
        let (down, reply) = Down::waiting();
        let bulk = if can_split { BulkDetector::down() } else { BulkDetector::never() };
        let halves = (down, Up::new(body));
        let tunnel = Tunnel::new(halves, FrameEncoder::down(), bulk, stripes, Arc::new(listed));
        let (tell, told) = oneshot::channel();
        let arrival = Arrival::Stream {
            seat,
            from: self.from,
            to,
            stream: Box::new(tunnel),
            answer: Answer::new(move |connected| {
                let _ = tell.send(connected);
            }),
        };
        if self.inbox.send(arrival).await.is_err() {
            respond.send_reset(Reason::INTERNAL_ERROR);
            return;
        }
        if told.await.unwrap_or(false) {
            reply.send(respond).await;
        } else {
            send_empty_status(&mut respond, StatusCode::BAD_GATEWAY);
        }
    }

    /// 给已经开着的隧道多加一路。
    async fn help(
        &self,
        user: usize,
        hello: &Hello,
        body: RecvStream,
        mut respond: SendResponse<Bytes>,
    ) {
        let stripes = self.inner.lock().get(&(user, hello.id)).and_then(Weak::upgrade);
        // 帮着收的可能比主连接上那句“从这里开始分路”先到，所以收的那一头谁先用谁建。
        let ready = |stripes: &Arc<Stripes>| {
            if hello.up {
                let _ = stripes.start_recv();
            }
            hello.up || stripes.sender().is_some()
        };
        let Some(stripes) = stripes.filter(ready) else {
            send_empty_status(&mut respond, StatusCode::BAD_REQUEST);
            return;
        };
        let Ok(send) = respond.send_response(accepted(), false) else { return };
        // 隧道结束时 `stripes` 会叫停，不用另外说；搬完以后要等那边也收尾，免得它收到一个重置。
        let (_running, never) = watch::channel(false);
        let halves = (Down::open(send), Up::new(body));
        run_helper_lane(stripes, !hello.up, halves, (never.clone(), never)).await;
    }
}
