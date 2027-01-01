//! 网页控制接口入口：监听、安全拦截、限流和连接生命周期。
//!
//! 管：开闭监听端口（`Gate`）、连接数与慢请求封顶、防域名重绑定（`Host`）、
//! 防跨站控制（`Origin` 与 `OPTIONS` 预检）、固定时间口令校验与连续失败退避。
//! 不管：具体接口路由与 JSON 拼装（在 `paths.rs` 和 `shape.rs`）。

pub(crate) mod files;
pub(crate) mod paths;
mod shape;
mod stream;
#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError, RwLock, Weak};
use std::time::Duration;

use hello::tls13::handshake::same;
use http::header::{
    ACCESS_CONTROL_ALLOW_HEADERS, ACCESS_CONTROL_ALLOW_METHODS, ACCESS_CONTROL_ALLOW_ORIGIN,
    ACCESS_CONTROL_MAX_AGE, AUTHORIZATION, HOST, HeaderName, HeaderValue, ORIGIN, VARY,
};
use http::{Method, Request, Response, StatusCode};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::upgrade::OnUpgrade;
use hyper_util::rt::{TokioIo, TokioTimer};
use model::WebSpec;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::{Instant, sleep};

use crate::desk::Desk;

use paths::{Context, Outcome};
use shape::{empty_response, error_response};
use stream::{RespBody, StreamKind};

/// 最多同时接受 64 条连接，包括 WebSocket 与长流。
const MAX_CONNS: usize = 64;
/// 请求头最大 32 KB。
const MAX_HEAD: usize = 32 * 1024;
/// 慢速发请求头 10 秒断开。
const SLOW_LIMIT: Duration = Duration::from_secs(10);
/// 同一个来源连续错超过 10 次以后开始每次加等 1 秒，封顶 30 秒。
const FREE_FAILS: u32 = 10;
const MAX_BACKOFF_SECS: u64 = 30;
/// 记失败次数的来源地址最多留 1024 个，防止恶意伪造把表撑大。
const MAX_FAIL_IPS: usize = 1024;
/// 超过这么久没再出错的记录在表满时清掉。
const FAIL_STALE: Duration = Duration::from_secs(600);

const ALLOW_PRIVATE_NET: HeaderName =
    HeaderName::from_static("access-control-allow-private-network");

/// 开着的网页控制口子。丢掉就关，不会留下孤儿任务。
pub struct Gate {
    configured: SocketAddr,
    bound: SocketAddr,
    spec: Arc<RwLock<WebSpec>>,
    state: State,
}

enum State {
    Ready(Option<TcpListener>),
    Running { stop: watch::Sender<bool>, task: JoinHandle<()> },
}

impl Gate {
    /// 先绑好端口，但不开始收请求：方便 `Desk::apply` 失败时无副作用回退。
    pub fn open(spec: WebSpec) -> io::Result<Self> {
        let std_listener = std::net::TcpListener::bind(spec.address)?;
        std_listener.set_nonblocking(true)?;
        let bound = std_listener.local_addr()?;
        let listener = TcpListener::from_std(std_listener)?;
        let configured = spec.address;
        Ok(Self {
            configured,
            bound,
            spec: Arc::new(RwLock::new(spec)),
            state: State::Ready(Some(listener)),
        })
    }

    /// 真正开始接连接。拿 `Weak<Desk>`，绝不反向拽住核心。
    pub fn start(&mut self, desk: Weak<Desk>) {
        let State::Ready(slot) = &mut self.state else { return };
        let Some(listener) = slot.take() else { return };
        let (stop, stopped) = watch::channel(false);
        let shared = Arc::new(Shared {
            desk,
            spec: self.spec.clone(),
            local_port: self.bound.port(),
            failures: Mutex::default(),
            permits: Arc::new(Semaphore::new(MAX_CONNS)),
        });
        let task = tokio::spawn(accept_loop(listener, shared, stopped));
        self.state = State::Running { stop, task };
    }

    /// 地址没变时热替换口令、允许来源和 `/ui/` 目录。
    pub fn update(&self, spec: WebSpec) {
        *self.spec.write().unwrap_or_else(PoisonError::into_inner) = spec;
    }

    pub fn configured(&self) -> SocketAddr {
        self.configured
    }

    pub fn bound(&self) -> SocketAddr {
        self.bound
    }

    pub fn spec(&self) -> WebSpec {
        self.spec.read().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// 停掉监听并等所有连接任务收拾干净。
    pub async fn close(mut self) {
        if let State::Running { stop, mut task } =
            std::mem::replace(&mut self.state, State::Ready(None))
        {
            let _ = stop.send(true);
            let _ = (&mut task).await;
        }
    }
}

impl Drop for Gate {
    fn drop(&mut self) {
        if let State::Running { stop, task } = &self.state {
            let _ = stop.send(true);
            task.abort();
        }
    }
}

struct Shared {
    desk: Weak<Desk>,
    spec: Arc<RwLock<WebSpec>>,
    local_port: u16,
    failures: Mutex<HashMap<IpAddr, (u32, Instant)>>,
    permits: Arc<Semaphore>,
}

impl Shared {
    fn spec(&self) -> WebSpec {
        self.spec.read().unwrap_or_else(PoisonError::into_inner).clone()
    }

    fn record_failure(&self, ip: IpAddr) -> Duration {
        let now = Instant::now();
        let mut map = self.failures.lock().unwrap_or_else(PoisonError::into_inner);
        if map.len() >= MAX_FAIL_IPS && !map.contains_key(&ip) {
            map.retain(|_, (_, at)| now.saturating_duration_since(*at) < FAIL_STALE);
            if map.len() >= MAX_FAIL_IPS {
                map.clear();
            }
        }
        let entry = map.entry(ip).or_insert((0, now));
        entry.0 = entry.0.saturating_add(1);
        entry.1 = now;
        let over = entry.0.saturating_sub(FREE_FAILS);
        Duration::from_secs(u64::from(over).min(MAX_BACKOFF_SECS))
    }

    fn clear_failure(&self, ip: IpAddr) {
        self.failures.lock().unwrap_or_else(PoisonError::into_inner).remove(&ip);
    }
}

async fn accept_loop(listener: TcpListener, shared: Arc<Shared>, mut stop: watch::Receiver<bool>) {
    let mut busy = JoinSet::new();
    loop {
        tokio::select! {
            _ = stop.changed() => break,
            Some(_) = busy.join_next() => {}
            accepted = listener.accept() => match accepted {
                Ok((stream, peer)) => {
                    let Ok(permit) = shared.permits.clone().try_acquire_owned() else {
                        drop(stream);
                        continue;
                    };
                    let _ = stream.set_nodelay(true);
                    let (shared, stop) = (shared.clone(), stop.clone());
                    busy.spawn(async move {
                        let _permit = permit;
                        serve_conn(stream, peer, shared, stop).await;
                    });
                }
                Err(e) => {
                    tracing::warn!("网页控制口收不了新连接：{e}");
                    sleep(Duration::from_millis(100)).await;
                }
            }
        }
    }
    drop(listener);
    busy.shutdown().await;
}

async fn serve_conn(
    stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    peer: SocketAddr,
    shared: Arc<Shared>,
    mut stop: watch::Receiver<bool>,
) {
    let pending_ws: Arc<Mutex<Option<(OnUpgrade, StreamKind)>>> = Arc::default();
    let svc_shared = shared.clone();
    let svc_ws = pending_ws.clone();
    let svc_stop = stop.clone();
    let service = service_fn(move |req: Request<Incoming>| {
        let (shared, ws_slot, stop) = (svc_shared.clone(), svc_ws.clone(), svc_stop.clone());
        async move {
            let outcome = handle_request(req, peer, &shared, stop).await;
            let resp = match outcome {
                Outcome::Response(resp) => resp,
                Outcome::Upgrade { response, upgrade, kind } => {
                    *ws_slot.lock().unwrap_or_else(PoisonError::into_inner) = Some((upgrade, kind));
                    response
                }
            };
            Ok::<_, std::convert::Infallible>(resp)
        }
    });
    let mut builder = http1::Builder::new();
    builder
        .max_buf_size(MAX_HEAD)
        .max_headers(100)
        .header_read_timeout(SLOW_LIMIT)
        .timer(TokioTimer::new());
    let conn = builder.serve_connection(TokioIo::new(stream), service).with_upgrades();
    tokio::select! {
        _ = stop.changed() => return,
        res = conn => {
            if res.is_err() {
                return;
            }
        }
    }
    let taken = pending_ws.lock().unwrap_or_else(PoisonError::into_inner).take();
    if let Some((upgrade, kind)) = taken
        && let Ok(upgraded) = upgrade.await
    {
        stream::run_ws(shared.desk.clone(), upgraded, kind, stop).await;
    }
}

async fn handle_request(
    req: Request<Incoming>,
    peer: SocketAddr,
    shared: &Shared,
    mut stop: watch::Receiver<bool>,
) -> Outcome {
    if header_bytes(&req) > MAX_HEAD {
        let mut resp = error_response(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE, "请求头太大");
        resp.headers_mut().insert(http::header::CONNECTION, HeaderValue::from_static("close"));
        return Outcome::Response(resp);
    }
    let spec = shared.spec();
    let Some(host_parsed) = validate_host(&req, &spec) else {
        return Outcome::Response(error_response(StatusCode::FORBIDDEN, "禁止的 Host"));
    };
    let origin = match check_origin(req.headers(), &host_parsed, shared.local_port, &spec) {
        Ok(origin) => origin,
        Err(()) => {
            return Outcome::Response(error_response(StatusCode::FORBIDDEN, "禁止的 Origin"));
        }
    };
    if req.method() == Method::OPTIONS
        && let Some(origin_val) = origin
    {
        return Outcome::Response(preflight_response(&origin_val));
    }

    let path = req.uri().path();
    if !paths::is_ui_path(path) && !check_token(&req, &spec) {
        let wait = shared.record_failure(peer.ip());
        if !wait.is_zero() {
            tokio::select! {
                _ = stop.changed() => {}
                () = sleep(wait) => {}
            }
        }
        let mut resp = error_response(StatusCode::UNAUTHORIZED, "Unauthorized");
        attach_cors(&mut resp, origin.as_ref());
        return Outcome::Response(resp);
    }
    if !paths::is_ui_path(path) {
        shared.clear_failure(peer.ip());
    }

    let ctx = Context { desk: shared.desk.clone(), folder: spec.folder, stop };
    let mut outcome = paths::route(ctx, req).await;
    match &mut outcome {
        Outcome::Response(resp) | Outcome::Upgrade { response: resp, .. } => {
            attach_cors(resp, origin.as_ref());
        }
    }
    outcome
}

fn header_bytes(req: &Request<Incoming>) -> usize {
    let line = req.method().as_str().len() + req.uri().to_string().len() + 12;
    let headers: usize =
        req.headers().iter().map(|(k, v)| k.as_str().len() + v.as_bytes().len() + 4).sum();
    line + headers
}

fn check_token(req: &Request<Incoming>, spec: &WebSpec) -> bool {
    let expected = spec.token.reveal().as_bytes();
    let mut auths = req.headers().get_all(AUTHORIZATION).iter();
    if let Some(first) = auths.next() {
        if auths.next().is_some() {
            return false;
        }
        // 用原始字节比较，口令里带中文或其他 UTF-8 字符也能通过。
        let bytes = first.as_bytes();
        return bytes.len() > 7
            && bytes.get(..7).is_some_and(|p| p.eq_ignore_ascii_case(b"bearer "))
            && bytes.get(7..).is_some_and(|given| same(given, expected));
    }
    if paths::allows_query_token(req.uri().path(), req.headers())
        && let Some(given) = paths::query_param(req.uri().query(), "token")
    {
        return same(given.as_bytes(), expected);
    }
    false
}

struct ParsedHost {
    host: String,
    port: u16,
}

/// 校验 `Host` 头：只放行 IP、`localhost` 或 `spec.pages` 里的主机，防 DNS 重绑定。
fn validate_host(req: &Request<Incoming>, spec: &WebSpec) -> Option<ParsedHost> {
    let mut hosts = req.headers().get_all(HOST).iter();
    let raw = hosts.next()?.to_str().ok()?.trim();
    if hosts.next().is_some() || raw.is_empty() {
        return None;
    }
    let parsed = parse_host_port(raw, 80)?;
    if let Some(auth) = req.uri().authority() {
        let uri_host = parse_host_port(auth.as_str(), 80)?;
        if !uri_host.host.eq_ignore_ascii_case(&parsed.host) || uri_host.port != parsed.port {
            return None;
        }
    }
    let allowed = is_ip_host(&parsed.host)
        || parsed.host.eq_ignore_ascii_case("localhost")
        || spec
            .pages
            .iter()
            .filter_map(|p| parse_origin(p))
            .any(|o| o.host.eq_ignore_ascii_case(&parsed.host));
    allowed.then_some(parsed)
}

fn is_ip_host(host: &str) -> bool {
    if let Some(inner) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        inner.parse::<Ipv6Addr>().is_ok()
    } else {
        host.parse::<Ipv4Addr>().is_ok()
    }
}

fn parse_host_port(raw: &str, default_port: u16) -> Option<ParsedHost> {
    if raw.is_empty()
        || raw.bytes().any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'/' | b'@' | b'\\'))
    {
        return None;
    }
    if let Some(rest) = raw.strip_prefix('[') {
        let (inside, after) = rest.split_once(']')?;
        let addr: Ipv6Addr = inside.parse().ok()?;
        let port = match after {
            "" => default_port,
            tail => tail.strip_prefix(':')?.parse::<u16>().ok().filter(|&p| p > 0)?,
        };
        return Some(ParsedHost { host: format!("[{addr}]"), port });
    }
    let (host, port) = match raw.split_once(':') {
        Some((h, p)) => (h, p.parse::<u16>().ok().filter(|&p| p > 0)?),
        None => (raw, default_port),
    };
    if host.is_empty() || host.contains(['[', ']', ':']) {
        return None;
    }
    Some(ParsedHost { host: host.to_ascii_lowercase(), port })
}

struct ParsedOrigin {
    scheme: String,
    host: String,
    port: u16,
}

fn parse_origin(raw: &str) -> Option<ParsedOrigin> {
    let trimmed = raw.trim().strip_suffix('/').unwrap_or(raw.trim());
    let (scheme, rest) = trimmed.split_once("://")?;
    let default_port = if scheme.eq_ignore_ascii_case("http") {
        80
    } else if scheme.eq_ignore_ascii_case("https") {
        443
    } else {
        return None;
    };
    let hp = parse_host_port(rest, default_port)?;
    Some(ParsedOrigin { scheme: scheme.to_ascii_lowercase(), host: hp.host, port: hp.port })
}

/// 核对 `Origin`：只认本机 http、和我们同源、以及 `spec.pages` 写明的。
fn check_origin(
    headers: &http::HeaderMap,
    req_host: &ParsedHost,
    local_port: u16,
    spec: &WebSpec,
) -> Result<Option<HeaderValue>, ()> {
    let mut iter = headers.get_all(ORIGIN).iter();
    let Some(val) = iter.next() else {
        return Ok(None);
    };
    if iter.next().is_some() {
        return Err(());
    }
    let raw = val.to_str().map_err(|_| ())?.trim();
    if raw.ends_with('/') {
        return Err(());
    }
    let origin = parse_origin(raw).ok_or(())?;
    let is_local_http = origin.scheme == "http"
        && matches!(origin.host.as_str(), "127.0.0.1" | "localhost" | "[::1]");
    let is_same = origin.scheme == "http"
        && origin.host == req_host.host
        && origin.port == req_host.port
        && origin.port == local_port;
    let is_listed = spec.pages.iter().filter_map(|p| parse_origin(p)).any(|allowed| {
        allowed.scheme == origin.scheme
            && allowed.host == origin.host
            && allowed.port == origin.port
    });
    if is_local_http || is_same || is_listed { Ok(Some(val.clone())) } else { Err(()) }
}

fn attach_cors(resp: &mut Response<RespBody>, origin: Option<&HeaderValue>) {
    if let Some(origin) = origin {
        let h = resp.headers_mut();
        h.insert(ACCESS_CONTROL_ALLOW_ORIGIN, origin.clone());
        h.insert(VARY, HeaderValue::from_static("Origin"));
    }
}

fn preflight_response(origin: &HeaderValue) -> Response<RespBody> {
    let mut resp = empty_response(StatusCode::NO_CONTENT);
    let h = resp.headers_mut();
    h.insert(ACCESS_CONTROL_ALLOW_ORIGIN, origin.clone());
    h.insert(
        ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET, POST, PUT, PATCH, DELETE, OPTIONS"),
    );
    h.insert(ACCESS_CONTROL_ALLOW_HEADERS, HeaderValue::from_static("Authorization, Content-Type"));
    h.insert(ALLOW_PRIVATE_NET, HeaderValue::from_static("true"));
    h.insert(ACCESS_CONTROL_MAX_AGE, HeaderValue::from_static("600"));
    h.insert(VARY, HeaderValue::from_static("Origin"));
    resp
}

#[cfg(test)]
fn test_shared(desk: Weak<Desk>, spec: WebSpec) -> Arc<Shared> {
    let local_port = spec.address.port();
    Arc::new(Shared {
        desk,
        spec: Arc::new(RwLock::new(spec)),
        local_port,
        failures: Mutex::default(),
        permits: Arc::new(Semaphore::new(MAX_CONNS)),
    })
}

#[cfg(test)]
async fn serve_test_io(
    io: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    peer: SocketAddr,
    shared: Arc<Shared>,
    stop: watch::Receiver<bool>,
) {
    serve_conn(io, peer, shared, stop).await;
}
