//! 网页接口的路径分派与请求处理。
//!
//! 管：按原始路径切段后做 UTF-8 百分号解码、查询参数解析、各 REST 与流式端点逻辑，
//! 以及乱数据测试入口。
//! 不管：端口监听、Host/Origin 校验和口令核对（这些都先在 `web/mod.rs` 做完）。

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Weak};
use std::time::Duration;

use http::header::{CONNECTION, CONTENT_LENGTH, HeaderValue};
use http::{HeaderMap, Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, LengthLimitError, Limited};
use hyper::body::Incoming;
use hyper::upgrade::OnUpgrade;
use model::{Aim, Host, Probe, Send};
use run::UpdateError;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::json;
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;
use tokio::time::{Instant, timeout};

use crate::desk::Desk;
use crate::rules::aim_name;
use crate::shape as core_shape;

use super::files;
use super::shape::{self, empty_response, error_response, json_response};
use super::stream::{self, RespBody, StreamKind};

/// 请求正文最大 1 MB。
const MAX_BODY: usize = 1 << 20;
/// 读请求正文最多等 10 秒，防止慢速发包占住连接。
const BODY_TIMEOUT: Duration = Duration::from_secs(10);
/// 整组测速同时最多测几条。
const GROUP_PROBE_CONCURRENCY: usize = 16;

/// 单次请求交给 `paths::route` 后的结果：普通回应或升级成 WebSocket。
pub(crate) enum Outcome {
    Response(Response<RespBody>),
    Upgrade { response: Response<RespBody>, upgrade: OnUpgrade, kind: StreamKind },
}

pub(crate) struct Context {
    pub desk: Weak<Desk>,
    pub folder: Option<PathBuf>,
    pub stop: watch::Receiver<bool>,
}

#[derive(Deserialize)]
struct PickBody {
    name: String,
}

#[derive(Deserialize)]
struct PatchConfig {
    #[serde(default)]
    mode: Option<String>,
    #[serde(default, rename = "log-level")]
    log_level: Option<String>,
}

#[derive(Deserialize)]
struct PutConfig {
    #[serde(default)]
    payload: Option<String>,
}

pub(crate) fn is_ui_path(path: &str) -> bool {
    path == "/ui" || path.starts_with("/ui/")
}

/// 只有 WebSocket 升级和非 `/ui/` 的流式接口接受 `?token=`。
pub(crate) fn allows_query_token(path: &str, headers: &HeaderMap) -> bool {
    let clean = path.strip_suffix('/').unwrap_or(path);
    matches!(clean, "/traffic" | "/memory" | "/logs")
        || (clean == "/connections" && stream::is_ws_upgrade(headers))
}

/// 严格按 RFC 3986 做 UTF-8 百分号解码，不合法的转义或非 UTF-8 字节返回 `None`。
pub(crate) fn percent_decode(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        if b == b'%' {
            let (hi, lo) = (hex(*bytes.get(i + 1)?)?, hex(*bytes.get(i + 2)?)?);
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(b);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// 从查询串里取第一个同名的键并解码。
pub(crate) fn query_param(query: Option<&str>, key: &str) -> Option<String> {
    for pair in query?.split('&') {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        if percent_decode(k).as_deref() == Some(key) {
            return percent_decode(v);
        }
    }
    None
}

/// 先按原始 `/` 切段，再逐段解码：名字里的 `/`（写成 `%2F`）不会被误切开。
fn raw_segments(path: &str) -> Vec<&str> {
    let trimmed = path.strip_prefix('/').unwrap_or(path);
    let trimmed = trimmed.strip_suffix('/').unwrap_or(trimmed);
    if trimmed.is_empty() { Vec::new() } else { trimmed.split('/').collect() }
}

fn decode_name(raw: &str) -> Result<String, Response<RespBody>> {
    percent_decode(raw).ok_or_else(|| error_response(StatusCode::BAD_REQUEST, "路径编码不对"))
}

pub(crate) async fn route(ctx: Context, req: Request<Incoming>) -> Outcome {
    let path = req.uri().path().to_owned();
    if is_ui_path(&path) {
        return Outcome::Response(handle_ui(&ctx, req.method(), &path).await);
    }
    let Some(desk) = ctx.desk.upgrade() else {
        return Outcome::Response(error_response(StatusCode::SERVICE_UNAVAILABLE, "核心已停止"));
    };
    let segs = raw_segments(&path);
    let method = req.method().clone();
    match (method, segs.as_slice()) {
        (Method::GET, ["connections"]) => handle_connections(&desk, &ctx, req),
        (Method::GET, ["traffic"]) => handle_stream(&ctx, req, StreamKind::Traffic),
        (Method::GET, ["memory"]) => handle_stream(&ctx, req, StreamKind::Memory),
        (Method::GET, ["logs"]) => handle_logs(&desk, &ctx, req),
        (m, segs) => Outcome::Response(dispatch_rest(&desk, m, segs, req).await),
    }
}

async fn dispatch_rest(
    desk: &Arc<Desk>,
    method: Method,
    segs: &[&str],
    req: Request<Incoming>,
) -> Response<RespBody> {
    let query = req.uri().query().map(str::to_owned);
    match (method, segs) {
        (Method::GET, []) => json_response(StatusCode::OK, &json!({ "hello": "clash" })),
        (Method::GET, ["version"]) => json_response(
            StatusCode::OK,
            &json!({ "meta": true, "version": env!("CARGO_PKG_VERSION") }),
        ),
        (Method::GET, ["configs"]) => json_response(StatusCode::OK, &shape::configs(desk)),
        (Method::PATCH, ["configs"]) => patch_configs(desk, req).await,
        (Method::PUT, ["configs"]) => put_configs(desk, req).await,
        (Method::GET, ["proxies"]) => {
            json_response(StatusCode::OK, &json!({ "proxies": shape::proxies(desk.engine()) }))
        }
        (Method::GET, ["proxies", raw]) => {
            by_name(raw, |n| match shape::proxies(desk.engine()).get(n) {
                Some(item) => json_response(StatusCode::OK, item),
                None => error_response(StatusCode::NOT_FOUND, "resource not found"),
            })
        }
        (Method::PUT, ["proxies", raw]) => put_proxy(desk, raw, req).await,
        (Method::DELETE, ["proxies", raw]) => match decode_name(raw) {
            Ok(name) => match desk.unpin(&name).await {
                Ok(()) => empty_response(StatusCode::NO_CONTENT),
                Err(e) => error_response(StatusCode::BAD_REQUEST, &e.to_string()),
            },
            Err(resp) => resp,
        },
        (Method::GET, ["proxies", raw, "delay"]) => proxy_delay(desk, raw, query.as_deref()).await,
        (Method::GET, ["group"]) => {
            json_response(StatusCode::OK, &json!({ "proxies": shape::groups(desk.engine()) }))
        }
        (Method::GET, ["group", raw]) => {
            by_name(raw, |n| match shape::groups(desk.engine()).into_iter().find(|g| g.name == n) {
                Some(item) => json_response(StatusCode::OK, &item),
                None => error_response(StatusCode::NOT_FOUND, "resource not found"),
            })
        }
        (Method::GET, ["group", raw, "delay"]) => group_delay(desk, raw, query.as_deref()).await,
        (Method::GET, ["providers", "proxies"]) => {
            json_response(StatusCode::OK, &json!({ "providers": {} }))
        }
        (Method::GET, ["providers", "rules"]) => {
            json_response(StatusCode::OK, &shape::rule_providers(desk.engine()))
        }
        (Method::PUT, ["providers", "rules", raw]) => update_rule_provider(desk, raw).await,
        (Method::GET, ["rules"]) => json_response(StatusCode::OK, &shape::rules(desk)),
        (Method::DELETE, ["connections"]) => {
            desk.engine().flows().iter().for_each(|f| f.close());
            empty_response(StatusCode::NO_CONTENT)
        }
        (Method::DELETE, ["connections", id]) => {
            if id.parse::<u64>().is_ok_and(|num| desk.engine().close_flow(num)) {
                empty_response(StatusCode::NO_CONTENT)
            } else {
                error_response(StatusCode::NOT_FOUND, "connection not found")
            }
        }
        (Method::GET, ["mesh"]) => {
            let peers = desk.engine().peers().await;
            json_response(StatusCode::OK, &json!({ "peers": shape::peers(&peers) }))
        }
        (Method::GET, ["dns", "query"]) => dns_query(desk, query.as_deref()).await,
        (Method::POST, ["cache", "dns", "flush"] | ["cache", "fakeip", "flush"]) => {
            desk.engine().clear_names();
            empty_response(StatusCode::NO_CONTENT)
        }
        (_, ["restart"] | ["upgrade", ..]) => {
            error_response(StatusCode::NOT_IMPLEMENTED, "核心不支持通过网页接口重启或在线更新")
        }
        _ => error_response(StatusCode::NOT_FOUND, "not found"),
    }
}

fn by_name(raw: &str, f: impl FnOnce(&str) -> Response<RespBody>) -> Response<RespBody> {
    match decode_name(raw) {
        Ok(name) => f(&name),
        Err(resp) => resp,
    }
}

async fn handle_ui(ctx: &Context, method: &Method, path: &str) -> Response<RespBody> {
    match *method {
        Method::GET => files::serve(ctx.folder.as_deref(), path, false).await,
        Method::HEAD => files::serve(ctx.folder.as_deref(), path, true).await,
        _ => error_response(StatusCode::METHOD_NOT_ALLOWED, "只允许读取面板文件"),
    }
}

async fn read_json<T: DeserializeOwned>(req: Request<Incoming>) -> Result<T, Response<RespBody>> {
    if let Some(len) = req.headers().get(CONTENT_LENGTH) {
        let parsed = len.to_str().ok().and_then(|s| s.trim().parse::<usize>().ok());
        match parsed {
            Some(n) if n > MAX_BODY => {
                return Err(close_error(StatusCode::PAYLOAD_TOO_LARGE, "请求正文太大"));
            }
            None => return Err(close_error(StatusCode::BAD_REQUEST, "Content-Length 不合法")),
            Some(_) => {}
        }
    }
    let collected = timeout(BODY_TIMEOUT, Limited::new(req.into_body(), MAX_BODY).collect()).await;
    let body = match collected {
        Ok(Ok(b)) => b.to_bytes(),
        Ok(Err(e)) if e.is::<LengthLimitError>() => {
            return Err(close_error(StatusCode::PAYLOAD_TOO_LARGE, "请求正文太大"));
        }
        Ok(Err(_)) => return Err(close_error(StatusCode::BAD_REQUEST, "读取请求正文失败")),
        Err(_) => return Err(close_error(StatusCode::REQUEST_TIMEOUT, "发送正文超时")),
    };
    serde_json::from_slice(&body)
        .map_err(|_| error_response(StatusCode::BAD_REQUEST, "JSON 格式不对"))
}

fn close_error(status: StatusCode, msg: &str) -> Response<RespBody> {
    let mut resp = error_response(status, msg);
    resp.headers_mut().insert(CONNECTION, HeaderValue::from_static("close"));
    resp
}

async fn patch_configs(desk: &Desk, req: Request<Incoming>) -> Response<RespBody> {
    let patch: PatchConfig = match read_json(req).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let next_send = match patch.mode.as_deref() {
        None => None,
        Some(m) => match m.to_ascii_lowercase().as_str() {
            "rule" => Some(Send::Rules),
            "direct" => Some(Send::All(Aim::Direct)),
            "global" => Some(Send::All(Aim::Group("GLOBAL".into()))),
            _ => {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    "模式只能是 rule、direct 或 global",
                );
            }
        },
    };
    let next_log = match patch.log_level.as_deref() {
        None => None,
        Some(l) => match shape::parse_log_level(l) {
            Ok(level) => Some(level),
            Err(()) => return error_response(StatusCode::BAD_REQUEST, "日志级别不对"),
        },
    };
    if let Some(send) = next_send
        && desk.engine().set_send(&send).await.is_err()
    {
        return error_response(StatusCode::BAD_REQUEST, "计划里没有叫 GLOBAL 的线路组");
    }
    if let Some(level) = next_log {
        desk.logs.set_level(level);
    }
    empty_response(StatusCode::NO_CONTENT)
}

async fn put_configs(desk: &Arc<Desk>, req: Request<Incoming>) -> Response<RespBody> {
    let put: PutConfig = match read_json(req).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let Some(payload) = put.payload.filter(|p| !p.trim().is_empty()) else {
        return error_response(StatusCode::BAD_REQUEST, "请通过 payload 提供订阅内容");
    };
    let (folder, fits) = (desk.sets_folder(), Some(desk.fits()));
    let options = import::Options { folder, parts: HashMap::new(), fits };
    let parsed =
        tokio::task::spawn_blocking(move || import::subscription(payload.as_bytes(), &options))
            .await;
    let mut imported = match parsed {
        Ok(Ok(done)) => done,
        Ok(Err(e)) => return error_response(StatusCode::BAD_REQUEST, &e.to_string()),
        Err(_) => return error_response(StatusCode::INTERNAL_SERVER_ERROR, "解析订阅失败"),
    };
    // 保留当前网页接口设置：不让订阅覆盖口令、允许来源或把控制口关掉。
    imported.draft.web = desk.web_spec();
    match desk.apply(imported.draft).await {
        Ok(()) => empty_response(StatusCode::NO_CONTENT),
        Err(e) => error_response(StatusCode::BAD_REQUEST, &e.to_string()),
    }
}

async fn put_proxy(desk: &Desk, raw: &str, req: Request<Incoming>) -> Response<RespBody> {
    let name = match decode_name(raw) {
        Ok(n) => n,
        Err(resp) => return resp,
    };
    let pick: PickBody = match read_json(req).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let groups = desk.engine().groups();
    let Some(group) = groups.iter().find(|g| *g.name == *name) else {
        let code = if shape::proxies(desk.engine()).contains_key(&name) {
            StatusCode::BAD_REQUEST
        } else {
            StatusCode::NOT_FOUND
        };
        return error_response(code, "该项不支持手动选路或不存在");
    };
    if !group.how.takes_pick() {
        return error_response(StatusCode::BAD_REQUEST, "分摊的线路组不能指定用哪一条");
    }
    let Some(target) = resolve_member(&group.members, &pick.name) else {
        return error_response(StatusCode::BAD_REQUEST, "这个组里没有这一条");
    };
    match desk.pick(&name, &target).await {
        Ok(()) => empty_response(StatusCode::NO_CONTENT),
        Err(e) => error_response(StatusCode::BAD_REQUEST, &e.to_string()),
    }
}

fn resolve_member(members: &[run::MemberView], wanted: &str) -> Option<Aim> {
    let has = |aim: &Aim| members.iter().any(|m| &m.name == aim);
    if wanted == "DIRECT" {
        return has(&Aim::Direct).then_some(Aim::Direct);
    }
    if wanted == "REJECT" {
        return has(&Aim::Refuse).then_some(Aim::Refuse);
    }
    let as_group = Aim::Group(wanted.into());
    if has(&as_group) {
        return Some(as_group);
    }
    let as_line = Aim::Line(wanted.into());
    has(&as_line).then_some(as_line)
}

fn resolve_aim(desk: &Desk, name: &str) -> Option<Aim> {
    if name == "DIRECT" {
        return Some(Aim::Direct);
    }
    if name == "REJECT" {
        return Some(Aim::Refuse);
    }
    // 重名时组优先。
    if desk.engine().groups().iter().any(|g| *g.name == *name) {
        return Some(Aim::Group(name.into()));
    }
    desk.engine().lines().iter().any(|l| *l.name == *name).then(|| Aim::Line(name.into()))
}

async fn proxy_delay(desk: &Desk, raw: &str, query: Option<&str>) -> Response<RespBody> {
    let name = match decode_name(raw) {
        Ok(n) => n,
        Err(resp) => return resp,
    };
    let probe = match shape::parse_probe(query) {
        Ok(p) => p,
        Err(msg) => return error_response(StatusCode::BAD_REQUEST, msg),
    };
    let Some(aim) = resolve_aim(desk, &name) else {
        return error_response(StatusCode::NOT_FOUND, "resource not found");
    };
    let limit = Duration::from_millis(probe.timeout_ms.into());
    let start = Instant::now();
    match desk.engine().measure(&aim, &probe).await {
        Some(took) => json_response(
            StatusCode::OK,
            &json!({ "delay": core_shape::delay(Some(took)).unwrap_or(1) }),
        ),
        None if start.elapsed() + Duration::from_millis(50) >= limit => {
            error_response(StatusCode::GATEWAY_TIMEOUT, "Timeout")
        }
        None => {
            error_response(StatusCode::SERVICE_UNAVAILABLE, "An error occurred in the delay test")
        }
    }
}

async fn group_delay(desk: &Arc<Desk>, raw: &str, query: Option<&str>) -> Response<RespBody> {
    let name = match decode_name(raw) {
        Ok(n) => n,
        Err(resp) => return resp,
    };
    let probe = match shape::parse_probe(query) {
        Ok(p) => p,
        Err(msg) => return error_response(StatusCode::BAD_REQUEST, msg),
    };
    let Some(targets) = group_targets(desk, &name) else {
        return error_response(StatusCode::NOT_FOUND, "resource not found");
    };
    if targets.is_empty() {
        return json_response(StatusCode::OK, &json!({}));
    }
    let (delays, timed_out) = measure_many(desk, targets, probe).await;
    if !delays.is_empty() {
        return json_response(StatusCode::OK, &delays);
    }
    if timed_out {
        error_response(StatusCode::GATEWAY_TIMEOUT, "Timeout")
    } else {
        error_response(StatusCode::SERVICE_UNAVAILABLE, "An error occurred in the delay test")
    }
}

fn group_targets(desk: &Desk, name: &str) -> Option<Vec<(String, Aim)>> {
    let groups = desk.engine().groups();
    if let Some(group) = groups.iter().find(|g| *g.name == *name) {
        return Some(
            group.members.iter().map(|m| (aim_name(&m.name).to_owned(), m.name.clone())).collect(),
        );
    }
    if name != "GLOBAL" {
        return None;
    }
    let (mut out, mut seen) = (Vec::new(), HashSet::new());
    for g in &groups {
        if seen.insert(g.name.clone()) {
            out.push((g.name.to_string(), Aim::Group(g.name.clone())));
        }
    }
    for l in desk.engine().lines() {
        if seen.insert(l.name.clone()) {
            out.push((l.name.to_string(), Aim::Line(l.name)));
        }
    }
    Some(out)
}

async fn measure_many(
    desk: &Arc<Desk>,
    targets: Vec<(String, Aim)>,
    probe: Probe,
) -> (BTreeMap<String, u32>, bool) {
    let limit = Duration::from_millis(probe.timeout_ms.into());
    let sem = Arc::new(Semaphore::new(GROUP_PROBE_CONCURRENCY));
    let mut set = JoinSet::new();
    for (label, aim) in targets {
        let (desk, probe, sem) = (desk.clone(), probe.clone(), sem.clone());
        set.spawn(async move {
            let Ok(_permit) = sem.acquire_owned().await else { return (label, None, false) };
            let start = Instant::now();
            let took = desk.engine().measure(&aim, &probe).await;
            let hit = took.is_none() && start.elapsed() + Duration::from_millis(50) >= limit;
            (label, core_shape::delay(took), hit)
        });
    }
    let (mut delays, mut any_timeout) = (BTreeMap::new(), false);
    while let Some(Ok((label, ms, hit))) = set.join_next().await {
        any_timeout |= hit;
        if let Some(ms) = ms {
            delays.insert(label, ms);
        }
    }
    (delays, any_timeout)
}

async fn update_rule_provider(desk: &Desk, raw: &str) -> Response<RespBody> {
    let name = match decode_name(raw) {
        Ok(n) => n,
        Err(resp) => return resp,
    };
    match desk.engine().update_set(&name).await {
        Ok(()) => empty_response(StatusCode::NO_CONTENT),
        Err(UpdateError::NoSet) => error_response(StatusCode::NOT_FOUND, "resource not found"),
        Err(UpdateError::Fetch(e)) => {
            error_response(StatusCode::SERVICE_UNAVAILABLE, &e.to_string())
        }
    }
}

fn handle_connections(desk: &Desk, ctx: &Context, req: Request<Incoming>) -> Outcome {
    if !stream::is_ws_upgrade(req.headers()) {
        return Outcome::Response(json_response(StatusCode::OK, &shape::connections(desk)));
    }
    let step_ms = query_param(req.uri().query(), "interval")
        .and_then(|s| s.parse::<u64>().ok())
        .map_or(1000, |ms| ms.clamp(200, 60_000));
    handle_stream(ctx, req, StreamKind::Connections { interval: Duration::from_millis(step_ms) })
}

fn handle_logs(desk: &Desk, ctx: &Context, req: Request<Incoming>) -> Outcome {
    let query = req.uri().query();
    let max_level = match query_param(query, "level") {
        None => 4,
        Some(text) => match shape::parse_log_level(&text) {
            Ok(Some(level)) => shape::log_rank(level),
            Ok(None) => 0,
            Err(()) => {
                return Outcome::Response(error_response(StatusCode::BAD_REQUEST, "日志级别不对"));
            }
        },
    };
    let structured = query_param(query, "format").as_deref() == Some("structured");
    handle_stream(ctx, req, StreamKind::Logs { rx: desk.logs.watch(), max_level, structured })
}

fn handle_stream(ctx: &Context, req: Request<Incoming>, kind: StreamKind) -> Outcome {
    if stream::is_ws_upgrade(req.headers()) {
        match stream::ws_response(req.headers()) {
            Ok(response) => Outcome::Upgrade { response, upgrade: hyper::upgrade::on(req), kind },
            Err(status) => Outcome::Response(error_response(status, "WebSocket 握手头不合法")),
        }
    } else {
        Outcome::Response(stream::http_stream(ctx.desk.clone(), kind, ctx.stop.clone()))
    }
}

async fn dns_query(desk: &Desk, query: Option<&str>) -> Response<RespBody> {
    let Some(name) = query_param(query, "name") else {
        return error_response(StatusCode::BAD_REQUEST, "缺少 name 参数");
    };
    let Ok(host) = Host::parse(&name) else {
        return error_response(StatusCode::BAD_REQUEST, "域名格式不对");
    };
    let qtype = match query_param(query, "type") {
        None => 1,
        Some(t) => match shape::parse_dns_type(&t) {
            Some(code) => code,
            None => return error_response(StatusCode::BAD_REQUEST, "DNS 记录类型不对"),
        },
    };
    let ips = desk.engine().resolve(&host).await.ok();
    json_response(StatusCode::OK, &shape::dns_answer(&name, qtype, ips.as_deref()))
}

/// 乱数据测试入口：检查路径切段、百分号解码、查询参数解析对任意字节都不崩溃。
pub fn fuzz(data: &[u8]) {
    if let Ok(text) = std::str::from_utf8(data) {
        let (path, query) = text.split_once('?').map_or((text, None), |(p, q)| (p, Some(q)));
        for seg in raw_segments(path) {
            let _ = percent_decode(seg);
        }
        let _ = query_param(query, "token");
        let _ = shape::parse_probe(query);
        let _ = shape::parse_expected(text);
        let _ = shape::parse_log_level(text);
        let _ = shape::parse_dns_type(text);
    }
}
