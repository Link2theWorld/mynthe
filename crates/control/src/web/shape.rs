//! 网页接口的 JSON 造型：按 Clash / MetaCubeX 公开文档把核心状态翻译给面板看。
//!
//! 管：`/configs`、`/proxies`、`/group`、`/rules`、`/providers/rules`、`/connections`、
//! `/dns/query` 以及流量、内存、日志流每条消息的 JSON 格式，还有 RFC 3339 时间格式。
//! 不管：路由分派、口令、流控制（那些在 `paths.rs`、`mod.rs`、`stream.rs`）。

use std::collections::{BTreeMap, HashSet};
use std::net::IpAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::header::{CONTENT_TYPE, HeaderValue};
use http::{Response, StatusCode};
use model::{Aim, Host, How, Ports, Probe, Send, SetKind, Transport};
use run::{Engine, Flow, GroupView, LineView, Moved, PeerView, Sample};
use serde::Serialize;
use serde_json::{Value, json};
use tracing::Level;

use crate::desk::Desk;
use crate::logs::Line;
use crate::rules::{RuleTable, aim_name};
use crate::shape;

use super::stream::RespBody;

const JSON_TYPE: HeaderValue = HeaderValue::from_static("application/json; charset=utf-8");

#[derive(Serialize)]
pub(crate) struct ProxyItem {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub udp: bool,
    pub alive: bool,
    pub history: Vec<DelayPoint>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub all: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub now: Option<String>,
    /// 自动挑的组固定在哪一条，没固定就是空的。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fixed: Option<String>,
}

#[derive(Serialize)]
pub(crate) struct DelayPoint {
    pub time: String,
    pub delay: u32,
}

#[derive(Serialize)]
struct RuleItem<'a> {
    #[serde(rename = "type")]
    kind: &'a str,
    payload: &'a str,
    proxy: &'a str,
}

#[derive(Serialize)]
struct ConnectionItem {
    id: String,
    metadata: Metadata,
    upload: u64,
    download: u64,
    start: String,
    chains: Vec<String>,
    rule: String,
    #[serde(rename = "rulePayload")]
    rule_payload: String,
}

#[derive(Serialize)]
struct Metadata {
    network: &'static str,
    #[serde(rename = "type")]
    kind: String,
    #[serde(rename = "sourceIP")]
    source_ip: String,
    #[serde(rename = "destinationIP")]
    destination_ip: String,
    #[serde(rename = "sourcePort")]
    source_port: String,
    #[serde(rename = "destinationPort")]
    destination_port: String,
    host: String,
    #[serde(rename = "dnsMode")]
    dns_mode: &'static str,
    #[serde(rename = "inboundName")]
    inbound_name: String,
    #[serde(rename = "inboundPort")]
    inbound_port: String,
    #[serde(rename = "inboundUser")]
    inbound_user: String,
    process: String,
    #[serde(rename = "processPath")]
    process_path: String,
}

pub(crate) fn json_response(status: StatusCode, value: &impl Serialize) -> Response<RespBody> {
    let body = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
    let mut resp = Response::new(RespBody::full(Bytes::from(body)));
    *resp.status_mut() = status;
    resp.headers_mut().insert(CONTENT_TYPE, JSON_TYPE);
    resp
}

pub(crate) fn error_response(status: StatusCode, message: &str) -> Response<RespBody> {
    json_response(status, &json!({ "message": message }))
}

pub(crate) fn empty_response(status: StatusCode) -> Response<RespBody> {
    let mut resp = Response::new(RespBody::empty());
    *resp.status_mut() = status;
    resp
}

/// 把 `SystemTime` 写成 UTC 的 RFC 3339 字符串（不额外引入日期零件）。
pub(crate) fn rfc3339(when: SystemTime) -> String {
    let dur = when.duration_since(UNIX_EPOCH).unwrap_or_default();
    let secs = dur.as_secs();
    let millis = dur.subsec_millis();
    let days = i64::try_from(secs / 86_400).unwrap_or(0);
    let rem = secs % 86_400;
    let (hour, min, sec) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    // Howard Hinnant 的公历换算公式，1970 年往后逐日精确。
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}.{millis:03}Z")
}

pub(crate) fn configs(desk: &Desk) -> Value {
    let info = desk.info();
    let mode = match desk.engine().send() {
        Send::Rules => "rule",
        Send::All(Aim::Direct) => "direct",
        Send::All(_) => "global",
    };
    let log_level = match desk.logs.level() {
        None => "silent",
        Some(Level::ERROR) => "error",
        Some(Level::WARN) => "warning",
        Some(Level::INFO) => "info",
        Some(Level::DEBUG | Level::TRACE) => "debug",
    };
    json!({
        "port": 0,
        "socks-port": 0,
        "redir-port": 0,
        "tproxy-port": 0,
        "mixed-port": info.mixed_port,
        "allow-lan": info.allow_lan,
        "bind-address": info.bind_address,
        "mode": mode,
        "mode-list": ["rule", "global", "direct"],
        "log-level": log_level,
        "ipv6": info.ipv6,
        "tun": { "enable": info.tun },
    })
}

/// 全部节点与策略组的映射。线路和组重名时组优先；计划里没有 `GLOBAL` 就补一个只读的。
pub(crate) fn proxies(engine: &Engine) -> BTreeMap<String, ProxyItem> {
    let lines = engine.lines();
    let groups = engine.groups();
    let mut map = BTreeMap::new();
    let direct_hist = engine.history(&Aim::Direct);
    map.insert(
        "DIRECT".to_owned(),
        ProxyItem {
            name: "DIRECT".to_owned(),
            kind: "Direct".to_owned(),
            udp: true,
            alive: is_alive(&direct_hist),
            history: history_points(&direct_hist),
            all: None,
            now: None,
            fixed: None,
        },
    );
    map.insert(
        "REJECT".to_owned(),
        ProxyItem {
            name: "REJECT".to_owned(),
            kind: "Reject".to_owned(),
            udp: true,
            alive: false,
            history: Vec::new(),
            all: None,
            now: None,
            fixed: None,
        },
    );
    for line in &lines {
        map.insert(line.name.to_string(), line_item(line));
    }
    for group in &groups {
        map.insert(group.name.to_string(), group_item(engine, group));
    }
    if !map.contains_key("GLOBAL") {
        map.insert("GLOBAL".to_owned(), synthetic_global(engine, &groups, &lines));
    }
    map
}

/// 全部策略组列表（含补出来的只读 `GLOBAL`），给 `/group` 用。
pub(crate) fn groups(engine: &Engine) -> Vec<ProxyItem> {
    let groups = engine.groups();
    let has_global = groups.iter().any(|g| &*g.name == "GLOBAL");
    let mut out: Vec<_> = groups.iter().map(|g| group_item(engine, g)).collect();
    if !has_global {
        let lines = engine.lines();
        out.push(synthetic_global(engine, &groups, &lines));
    }
    out
}

fn line_item(line: &LineView) -> ProxyItem {
    ProxyItem {
        name: line.name.to_string(),
        kind: line.kind.to_string(),
        udp: line.udp,
        alive: is_alive(&line.history),
        history: history_points(&line.history),
        all: None,
        now: None,
        fixed: None,
    }
}

fn group_item(engine: &Engine, group: &GroupView) -> ProxyItem {
    let hist = engine.history(&Aim::Group(group.name.clone()));
    ProxyItem {
        name: group.name.to_string(),
        kind: how_name(group.how).to_owned(),
        udp: true,
        alive: is_alive(&hist),
        history: history_points(&hist),
        all: Some(group.members.iter().map(|m| aim_name(&m.name).to_owned()).collect()),
        now: Some(group.now.as_ref().map_or_else(String::new, |a| aim_name(a).to_owned())),
        fixed: (group.how != How::Pick)
            .then(|| group.pinned.as_ref().map_or_else(String::new, |a| aim_name(a).to_owned())),
    }
}

fn synthetic_global(engine: &Engine, groups: &[GroupView], lines: &[LineView]) -> ProxyItem {
    let mut seen: HashSet<&str> = HashSet::new();
    let mut all = Vec::with_capacity(groups.len() + lines.len());
    for g in groups {
        if seen.insert(&g.name) {
            all.push(g.name.to_string());
        }
    }
    for l in lines {
        if seen.insert(&l.name) {
            all.push(l.name.to_string());
        }
    }
    let now = match engine.send() {
        Send::All(aim) => aim_name(&aim).to_owned(),
        Send::Rules => String::new(),
    };
    ProxyItem {
        name: "GLOBAL".to_owned(),
        kind: "Selector".to_owned(),
        udp: true,
        alive: true,
        history: Vec::new(),
        all: Some(all),
        now: Some(now),
        fixed: None,
    }
}

fn how_name(how: How) -> &'static str {
    match how {
        How::Pick => "Selector",
        How::Fastest { .. } => "URLTest",
        How::First => "Fallback",
        How::Spread(_) => "LoadBalance",
    }
}

fn is_alive(history: &[Sample]) -> bool {
    history.last().is_none_or(|s| s.delay.is_some())
}

fn history_points(history: &[Sample]) -> Vec<DelayPoint> {
    history
        .iter()
        .map(|s| DelayPoint { time: rfc3339(s.when), delay: shape::delay(s.delay).unwrap_or(0) })
        .collect()
}

pub(crate) fn rules(desk: &Desk) -> Value {
    let Some(table) = desk.rules() else {
        return json!({ "rules": [] });
    };
    let list: Vec<_> = table
        .iter()
        .map(|r| RuleItem { kind: r.kind, payload: r.payload, proxy: r.proxy })
        .collect();
    json!({ "rules": list })
}

pub(crate) fn rule_providers(engine: &Engine) -> Value {
    let mut map = BTreeMap::new();
    for set in engine.sets() {
        let behavior = match set.kind {
            SetKind::Names => "domain",
            SetKind::Addresses => "ipcidr",
            SetKind::Mixed => "classical",
        };
        let vehicle = if set.can_update { "HTTP" } else { "File" };
        let updated = set.updated.map_or_else(|| "0001-01-01T00:00:00Z".to_owned(), rfc3339);
        map.insert(
            set.name.to_string(),
            json!({
                "name": set.name,
                "type": "Rule",
                "vehicleType": vehicle,
                "behavior": behavior,
                "updatedAt": updated,
                "ruleCount": set.count,
            }),
        );
    }
    json!({ "providers": map })
}

pub(crate) fn connections(desk: &Desk) -> Value {
    let engine = desk.engine();
    let total = totals_sum(engine);
    let table = desk.rules();
    let list: Vec<_> =
        engine.flows().iter().map(|flow| connection_item(engine, flow, table.as_deref())).collect();
    json!({
        "downloadTotal": total.down,
        "uploadTotal": total.up,
        "memory": engine.buffers(),
        "connections": list,
    })
}

fn connection_item(engine: &Engine, flow: &Flow, table: Option<&RuleTable>) -> ConnectionItem {
    let seen = flow.seen();
    let Moved { up, down } = flow.meter.read();
    let (host, destination_ip) = match seen.name() {
        Host::Name(name) => {
            let ip = seen
                .addresses
                .as_deref()
                .and_then(|list| list.first())
                .map(ToString::to_string)
                .unwrap_or_default();
            (name.to_string(), ip)
        }
        Host::V4(ip) => (String::new(), ip.to_string()),
        Host::V6(ip) => (String::new(), ip.to_string()),
    };
    let program = flow.program();
    let (rule, rule_payload) = flow.rule.and_then(|idx| table?.get(idx)).map_or_else(
        || (String::new(), String::new()),
        |r| (r.kind.to_owned(), r.payload.to_owned()),
    );
    // Clash 面板习惯把最内层线路放前面、外层策略组放后面，和核心 `chain` 相反。
    let chains = engine.chain(flow).into_iter().rev().map(|a| aim_name(&a).to_owned()).collect();
    ConnectionItem {
        id: flow.id.to_string(),
        metadata: Metadata {
            network: match seen.transport {
                Transport::Tcp => "tcp",
                Transport::Udp => "udp",
            },
            kind: entry_kind_label(&seen.door.kind),
            source_ip: seen.from.map(|a| a.ip().to_string()).unwrap_or_default(),
            destination_ip,
            source_port: seen.from.map_or_else(|| "0".to_owned(), |a| a.port().to_string()),
            destination_port: seen.port.to_string(),
            host,
            dns_mode: "normal",
            inbound_name: seen.door.name.to_string(),
            inbound_port: seen.door.port.to_string(),
            inbound_user: seen.user.to_string(),
            process: program.map(|p| p.name().to_owned()).unwrap_or_default(),
            process_path: program.map(|p| p.path.to_string()).unwrap_or_default(),
        },
        upload: up,
        download: down,
        start: rfc3339(flow.started),
        chains,
        rule,
        rule_payload,
    }
}

fn entry_kind_label(raw: &str) -> String {
    match raw {
        "http" => "HTTP".to_owned(),
        "socks" => "Socks5".to_owned(),
        "tun" => "TUN".to_owned(),
        other => other.to_owned(),
    }
}

/// 组网里的别的设备。别的核心没有这个地址，样子是自己定的。
pub(crate) fn peers(peers: &[PeerView]) -> Vec<Value> {
    let millis = |d: Option<Duration>| d.map(|d| d.as_millis() as u64);
    let show = |p: &PeerView| {
        json!({
            "name": p.name,
            "path": p.path,
            "heard": millis(p.heard),
            "delay": millis(p.delay),
            "upload": p.sent,
            "download": p.received,
        })
    };
    peers.iter().map(show).collect()
}

/// DoH JSON（RFC 8427）风格的 `/dns/query` 回应。
pub(crate) fn dns_answer(name: &str, qtype: u16, ips: Option<&[IpAddr]>) -> Value {
    let Some(ips) = ips else {
        return json!({
            "Status": 2,
            "TC": false,
            "RD": true,
            "RA": true,
            "AD": false,
            "CD": false,
            "Question": [{ "name": name, "type": qtype }],
            "Answer": [],
        });
    };
    let answers: Vec<_> = ips
        .iter()
        .filter(|ip| matches!((qtype, ip), (1, IpAddr::V4(_)) | (28, IpAddr::V6(_))))
        .map(|ip| json!({ "name": name, "type": qtype, "TTL": 60, "data": ip.to_string() }))
        .collect();
    json!({
        "Status": 0,
        "TC": false,
        "RD": true,
        "RA": true,
        "AD": false,
        "CD": false,
        "Question": [{ "name": name, "type": qtype }],
        "Answer": answers,
    })
}

pub(crate) fn totals_sum(engine: &Engine) -> Moved {
    let mut sum = Moved::default();
    for (_, moved) in engine.totals() {
        sum += moved;
    }
    sum
}

pub(crate) fn traffic_line(delta: Moved, total: Moved) -> String {
    json!({
        "up": delta.up,
        "down": delta.down,
        "upTotal": total.up,
        "downTotal": total.down,
    })
    .to_string()
}

pub(crate) fn memory_line(inuse: usize) -> String {
    json!({ "inuse": inuse, "oslimit": 0 }).to_string()
}

pub(crate) fn log_line(line: &Line, structured: bool) -> String {
    let level = log_level_str(line.level);
    if structured {
        json!({
            "time": rfc3339(line.when),
            "level": level,
            "message": &*line.text,
            "fields": [],
        })
        .to_string()
    } else {
        json!({ "type": level, "payload": &*line.text }).to_string()
    }
}

pub(crate) fn log_level_str(level: Level) -> &'static str {
    match level {
        Level::ERROR => "error",
        Level::WARN => "warning",
        Level::INFO => "info",
        Level::DEBUG | Level::TRACE => "debug",
    }
}

pub(crate) fn log_rank(level: Level) -> u8 {
    match level {
        Level::ERROR => 1,
        Level::WARN => 2,
        Level::INFO => 3,
        Level::DEBUG => 4,
        Level::TRACE => 5,
    }
}

pub(crate) fn parse_log_level(text: &str) -> Result<Option<Level>, ()> {
    match text.to_ascii_lowercase().as_str() {
        "silent" | "off" => Ok(None),
        "error" => Ok(Some(Level::ERROR)),
        "warning" | "warn" => Ok(Some(Level::WARN)),
        "info" => Ok(Some(Level::INFO)),
        "debug" => Ok(Some(Level::DEBUG)),
        _ => Err(()),
    }
}

/// 测速超时上限 60 秒，防止恶意参数拖垮并发名额。
const MAX_PROBE_MS: u32 = 60_000;

pub(crate) fn parse_probe(query: Option<&str>) -> Result<Probe, &'static str> {
    let mut probe = Probe::default();
    if let Some(url) = super::paths::query_param(query, "url") {
        let valid_scheme = url.starts_with("http://") || url.starts_with("https://");
        let printable = url.bytes().all(|b| (0x21..=0x7e).contains(&b));
        if !valid_scheme || !printable || url.len() > 2048 {
            return Err("url 参数不合法");
        }
        probe.url = url.into_boxed_str();
    }
    if let Some(raw) = super::paths::query_param(query, "timeout") {
        let ms = raw.parse::<u32>().ok().filter(|&v| v > 0).ok_or("timeout 参数不合法")?;
        probe.timeout_ms = ms.min(MAX_PROBE_MS);
    }
    if let Some(raw) = super::paths::query_param(query, "expected") {
        probe.expect = parse_expected(&raw).ok_or("expected 参数不合法")?;
    }
    Ok(probe)
}

pub(crate) fn parse_expected(raw: &str) -> Option<Vec<Ports>> {
    let mut out = Vec::new();
    for piece in raw.split(['/', ',']).map(str::trim).filter(|p| !p.is_empty()) {
        let range = Ports::parse(piece)?;
        if range.from < 100 || range.to > 599 {
            return None;
        }
        out.push(range);
    }
    (!out.is_empty()).then_some(out)
}

pub(crate) fn parse_dns_type(raw: &str) -> Option<u16> {
    match raw.to_ascii_uppercase().as_str() {
        "A" => Some(1),
        "NS" => Some(2),
        "CNAME" => Some(5),
        "SOA" => Some(6),
        "PTR" => Some(12),
        "MX" => Some(15),
        "TXT" => Some(16),
        "AAAA" => Some(28),
        "SRV" => Some(33),
        "HTTPS" => Some(65),
        other => other.parse::<u16>().ok().filter(|&n| n > 0),
    }
}
