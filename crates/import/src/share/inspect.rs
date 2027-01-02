//! 单条校验、筛选校验、整份订阅提取线路与配置概要。
//!
//! 管：`check_line`、`check_filter`、`lines_of`、`outline`，以及 `Val` 与 JSON 值的安全互转和
//! `profile.inspect` 默认设置补全。
//! 不管：单条分享链接编解码（见 `decode.rs` / `encode.rs`）、规则集解包（见 `ruleset.rs`）。

use std::fmt::Write as _;

use regex::RegexBuilder;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::clash::is_clash_document;
use crate::line::parse_proxy_yaml;
use crate::pattern::Matcher;
use crate::share::decode::{decode_link, parse_ss_plugin_raw, put_bool, put_str, strip_controls};
use crate::share::{Outline, Raw};
use crate::text::{decode_base64, normalize_host, strip_bom};
use crate::uri::is_valid_scheme;
use crate::yaml::{Val, parse_json, parse_yaml};
use crate::{ImportError, Level};

/// 整份订阅的最大字节数（32 MB），与 `import::subscription` 一致。
const MAX_BYTES: usize = 32 << 20;
/// JSON 与 `Val` 递归转换和合并的深度上限，防恶意深层嵌套爆栈。
const MAX_DEPTH: usize = 64;
/// 单个筛选正则允许的最大长度与状态机大小上限（与 `pattern.rs` 一致）。
const MAX_FILTER_LEN: usize = 65_536;
const REGEX_SIZE_LIMIT: usize = 1 << 20;

/// 校验一条线路能否被本核心接受；结论与 `subscription` 和 `own` 完全一致。
pub(crate) fn check_line(line: &Raw) -> Option<String> {
    let Some(val) = json_map_to_val(line, 0) else {
        return Some("线路配置嵌套过深".to_string());
    };
    let mut notes = Vec::new();
    if parse_proxy_yaml(&val, &mut notes).is_some() {
        return None;
    }
    let why = notes
        .into_iter()
        .rev()
        .find(|n| n.level == Level::Dropped)
        .map(|n| n.why.to_string())
        .unwrap_or_else(|| "线路配置不对".to_string());
    Some(why)
}

/// 用现有的带环视改写筛选器编译表达式，返回普通话原因。
pub(crate) fn check_filter(text: &str) -> Option<String> {
    if text.len() > MAX_FILTER_LEN {
        return Some("筛选表达式过长".to_string());
    }
    if Matcher::compile(text).is_some() {
        return None;
    }
    match RegexBuilder::new(text).size_limit(REGEX_SIZE_LIMIT).build() {
        Ok(_) => None,
        Err(regex::Error::CompiledTooBig(_)) => Some("筛选表达式太复杂，超过大小上限".to_string()),
        Err(_) => {
            if text.contains("(?<=")
                || text.contains("(?<!")
                || text.contains("(?=")
                || text.contains("(?!")
            {
                Some("筛选表达式包含不支持的环视写法".to_string())
            } else {
                Some("筛选表达式语法不对".to_string())
            }
        }
    }
}

/// 读整份订阅里的线路，保留 Clash 原样写法；支持 Clash YAML/JSON、base64、逐行链接、SIP008。
pub(crate) fn lines_of(text: &[u8]) -> Result<Vec<Raw>, ImportError> {
    if text.len() > MAX_BYTES {
        return Err(ImportError::TooBig);
    }
    let raw = std::str::from_utf8(text).map_err(|_| ImportError::Unknown)?;
    lines_of_str(raw, true)
}

fn lines_of_str(raw: &str, allow_base64: bool) -> Result<Vec<Raw>, ImportError> {
    let trimmed = strip_bom(raw).trim();
    if trimmed.is_empty() {
        return Err(ImportError::Unknown);
    }

    if trimmed.starts_with('{') {
        let val = parse_json(trimmed)?;
        if val.get("servers").and_then(Val::as_seq).is_some() && !is_clash_document(&val) {
            return sip008_to_raw(&val);
        }
        if is_clash_document(&val) {
            return clash_proxies_to_raw(&val);
        }
        return Err(ImportError::Unknown);
    }

    if looks_like_share_link_list(trimmed) {
        let mut out = Vec::new();
        for raw_line in trimmed.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            out.extend(decode_link(line));
        }
        return if out.is_empty() { Err(ImportError::Empty) } else { Ok(out) };
    }

    if allow_base64 && let Some(decoded) = try_decode_base64_doc(trimmed) {
        match lines_of_str(&decoded, false) {
            Ok(lines) => return Ok(lines),
            Err(ImportError::Empty) => return Err(ImportError::Empty),
            Err(_) => {}
        }
    }

    let val = parse_yaml(trimmed)?;
    if is_clash_document(&val) {
        return clash_proxies_to_raw(&val);
    }
    Err(ImportError::Unknown)
}

fn looks_like_share_link_list(text: &str) -> bool {
    let mut saw_uri = false;
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((scheme, _)) = line.split_once("://")
            && (is_valid_scheme(scheme) || scheme.eq_ignore_ascii_case("2simple"))
        {
            saw_uri = true;
            continue;
        }
        if !saw_uri && (line.contains(": ") || line.ends_with(':')) {
            return false;
        }
    }
    saw_uri
}

fn try_decode_base64_doc(text: &str) -> Option<String> {
    let mut body = String::new();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        body.push_str(line);
    }
    if body.is_empty() {
        return None;
    }
    let bytes = decode_base64(&body, MAX_BYTES)?;
    String::from_utf8(bytes).ok()
}

fn clash_proxies_to_raw(root: &Val) -> Result<Vec<Raw>, ImportError> {
    let Some(seq) = root.get_any(&["proxies", "Proxy"]).and_then(Val::as_seq) else {
        return Err(ImportError::Empty);
    };
    let mut out = Vec::with_capacity(seq.len());
    for item in seq {
        if let Val::Map(entries) = item {
            out.push(val_entries_to_map(entries, 0));
        }
    }
    if out.is_empty() { Err(ImportError::Empty) } else { Ok(out) }
}

fn sip008_to_raw(val: &Val) -> Result<Vec<Raw>, ImportError> {
    let Some(servers) = val.get("servers").and_then(Val::as_seq) else {
        return Err(ImportError::Empty);
    };
    let mut out = Vec::with_capacity(servers.len());
    for entry in servers {
        if let Some(raw) = sip008_entry_to_raw(entry) {
            out.push(raw);
        }
    }
    if out.is_empty() { Err(ImportError::Empty) } else { Ok(out) }
}

fn sip008_entry_to_raw(entry: &Val) -> Option<Raw> {
    entry.as_map()?;
    let server = normalize_host(&entry.get("server").and_then(Val::as_non_empty)?)?;
    let port = entry.get_any(&["server_port", "port"]).and_then(Val::as_u16).filter(|p| *p > 0)?;
    let port_str = port.to_string();
    let cipher =
        entry.get_any(&["method", "cipher"]).and_then(Val::as_non_empty)?.trim().to_string();
    let password = entry.get("password").and_then(Val::as_str).unwrap_or_default().into_owned();
    let name = entry
        .get("remarks")
        .and_then(Val::as_non_empty)
        .map(|s| strip_controls(&s))
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            entry
                .get("id")
                .and_then(Val::as_non_empty)
                .map(|s| strip_controls(&s))
                .filter(|s| !s.trim().is_empty())
        })
        .unwrap_or_else(|| format!("{server}:{port_str}"));

    let mut raw = Raw::new();
    put_str(&mut raw, "name", name);
    put_str(&mut raw, "type", "ss");
    put_str(&mut raw, "server", server);
    put_str(&mut raw, "port", port_str);
    put_str(&mut raw, "cipher", cipher);
    put_str(&mut raw, "password", password);
    put_bool(&mut raw, "udp", true);
    if let Some(plugin) = entry.get("plugin").and_then(Val::as_non_empty) {
        let opts = entry.get("plugin_opts").and_then(Val::as_str).unwrap_or_default();
        let combined =
            if opts.trim().is_empty() { plugin.into_owned() } else { format!("{plugin};{opts}") };
        if let Some((pname, popts)) = parse_ss_plugin_raw(&combined) {
            put_str(&mut raw, "plugin", pname);
            if !popts.is_empty() {
                raw.insert("plugin-opts".to_string(), Value::Object(popts));
            }
        }
    }
    Some(raw)
}

/// 读整份配置的概要：线路、组、规则条数、兜底规则、补全默认值的设置，以及原文 SHA-256。
pub(crate) fn outline(text: &[u8]) -> Result<Outline, ImportError> {
    if text.len() > MAX_BYTES {
        return Err(ImportError::TooBig);
    }
    let digest = sha256_hex(text);
    let raw = std::str::from_utf8(text).map_err(|_| ImportError::Unknown)?;
    let trimmed = strip_bom(raw).trim();
    if trimmed.is_empty() {
        return Err(ImportError::Unknown);
    }
    let val = if trimmed.starts_with('{') {
        parse_json(trimmed).or_else(|_| parse_yaml(trimmed))?
    } else {
        parse_yaml(trimmed)?
    };
    let Some(root_entries) = val.as_map() else {
        return Err(ImportError::Unknown);
    };

    let lines = extract_named_pairs(&val, &["proxies", "Proxy"]);
    let groups = extract_named_pairs(&val, &["proxy-groups", "Proxy Group"]);
    let (rules, match_rules) = extract_rules_summary(&val);

    let mut settings = default_settings();
    if let Value::Object(ref mut target) = settings {
        for (key, value) in root_entries {
            if matches!(
                &**key,
                "proxies"
                    | "Proxy"
                    | "proxy-groups"
                    | "Proxy Group"
                    | "rules"
                    | "Rule"
                    | "rule"
                    | "sub-rules"
            ) {
                continue;
            }
            merge_field(target, key, value, 0);
        }
    }
    Ok(Outline { lines, groups, rules, match_rules, settings, digest })
}

fn extract_named_pairs(root: &Val, keys: &[&str]) -> Vec<(String, String)> {
    let Some(seq) = root.get_any(keys).and_then(Val::as_seq) else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(seq.len());
    for item in seq {
        if item.as_map().is_none() {
            continue;
        }
        let name = item.get("name").and_then(Val::as_str).unwrap_or_default().into_owned();
        let kind = item.get("type").and_then(Val::as_str).unwrap_or_default().into_owned();
        out.push((name, kind));
    }
    out
}

fn extract_rules_summary(root: &Val) -> (usize, Vec<String>) {
    let Some(seq) = root.get_any(&["rules", "Rule"]).and_then(Val::as_seq) else {
        return (0, Vec::new());
    };
    let mut match_rules = Vec::new();
    for item in seq {
        let Some(text) = item.as_non_empty() else { continue };
        let trimmed = text.trim();
        let first = trimmed.split(',').next().unwrap_or("").trim();
        if first.eq_ignore_ascii_case("MATCH") || first.eq_ignore_ascii_case("FINAL") {
            match_rules.push(trimmed.to_string());
        }
    }
    (seq.len(), match_rules)
}

fn merge_field(target: &mut Map<String, Value>, key: &str, value: &Val, depth: usize) {
    if depth >= MAX_DEPTH {
        return;
    }
    if let Some(Value::Object(existing)) = target.get_mut(key) {
        match value {
            Val::Map(entries) => {
                for (sub_k, sub_v) in entries {
                    merge_field(existing, sub_k, sub_v, depth + 1);
                }
                return;
            }
            // 配置里把整个段落写成 null 时保留默认值对象，与原核心的 YAML 读法一致。
            Val::Null => return,
            _ => {}
        }
    }
    target.insert(key.to_string(), val_to_json(value, depth));
}

fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut out = String::with_capacity(64);
    for b in digest {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn val_entries_to_map(entries: &[(Box<str>, Val)], depth: usize) -> Raw {
    let mut map = Raw::new();
    if depth >= MAX_DEPTH {
        return map;
    }
    for (k, v) in entries {
        map.insert(k.to_string(), val_to_json(v, depth + 1));
    }
    map
}

fn val_to_json(val: &Val, depth: usize) -> Value {
    if depth >= MAX_DEPTH {
        return Value::Null;
    }
    match val {
        Val::Null => Value::Null,
        Val::Bool(b) => Value::Bool(*b),
        Val::Int(n) => Value::Number((*n).into()),
        Val::UInt(n) => Value::Number((*n).into()),
        Val::Float(f) => serde_json::Number::from_f64(*f).map_or(Value::Null, Value::Number),
        Val::Str(s) => Value::String(s.to_string()),
        Val::Seq(items) => Value::Array(items.iter().map(|x| val_to_json(x, depth + 1)).collect()),
        Val::Map(entries) => Value::Object(val_entries_to_map(entries, depth)),
    }
}

pub(super) fn json_map_to_val(map: &Map<String, Value>, depth: usize) -> Option<Val> {
    if depth >= MAX_DEPTH {
        return None;
    }
    let mut entries = Vec::with_capacity(map.len());
    for (k, v) in map {
        entries.push((k.clone().into_boxed_str(), json_to_val(v, depth + 1)?));
    }
    Some(Val::Map(entries))
}

pub(crate) fn json_to_val(value: &Value, depth: usize) -> Option<Val> {
    if depth >= MAX_DEPTH {
        return None;
    }
    Some(match value {
        Value::Null => Val::Null,
        Value::Bool(b) => Val::Bool(*b),
        Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                Val::UInt(u)
            } else if let Some(i) = n.as_i64() {
                Val::Int(i)
            } else if let Some(f) = n.as_f64() {
                Val::Float(f)
            } else {
                Val::Null
            }
        }
        Value::String(s) => Val::Str(s.clone().into_boxed_str()),
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(json_to_val(item, depth + 1)?);
            }
            Val::Seq(out)
        }
        Value::Object(map) => json_map_to_val(map, depth)?,
    })
}

/// 与 `profile.inspect` 样例完全对齐的默认配置模板（不含线路、组、规则正文）。
fn default_settings() -> Value {
    serde_json::from_str(DEFAULT_SETTINGS_JSON).unwrap_or_else(|_| Value::Object(Map::new()))
}

const DEFAULT_SETTINGS_JSON: &str = r#"{
  "port": 0,
  "socks-port": 0,
  "redir-port": 0,
  "tproxy-port": 0,
  "mixed-port": 0,
  "authentication": [],
  "skip-auth-prefixes": null,
  "allow-lan": false,
  "bind-address": "*",
  "lan-allowed-ips": ["0.0.0.0/0", "::/0"],
  "lan-disallowed-ips": null,
  "mode": "rule",
  "unified-delay": false,
  "log-level": "info",
  "ipv6": true,
  "external-controller": "",
  "secret": "",
  "interface-name": "",
  "routing-mark": 0,
  "geo-auto-update": false,
  "geo-update-interval": 24,
  "tcp-concurrent": false,
  "find-process-mode": "strict",
  "global-ua": "clash.meta/1.10.0",
  "etag-support": true,
  "keep-alive-idle": 0,
  "keep-alive-interval": 0,
  "disable-keep-alive": false,
  "memory-watchdog": false,
  "memory-limit": 0,
  "memory-safety-margin": 0,
  "memory-report-only": false,
  "proxy-providers": null,
  "rule-providers": null,
  "sub-rules": null,
  "proxies": null,
  "proxy-groups": null,
  "rule": null,
  "hosts": {},
  "dns": {
    "enable": false,
    "prefer-h3": false,
    "ipv6": false,
    "ipv6-timeout": 100,
    "use-hosts": true,
    "use-system-hosts": true,
    "respect-rules": false,
    "nameserver": ["https://doh.pub/dns-query", "tls://223.5.5.5:853"],
    "fallback": null,
    "fallback-filter": {
      "geoip": false,
      "geoip-code": "",
      "ipcidr": [],
      "domain": null,
      "geosite": []
    },
    "fallback-lazy-query": false,
    "listen": "",
    "listen-routing-mark": 0,
    "enhanced-mode": "redir-host",
    "fake-ip-range": "198.18.0.1/16",
    "fake-ip-range6": "",
    "fake-ip-filter": [
      "dns.msftncsi.com",
      "www.msftncsi.com",
      "www.msftconnecttest.com"
    ],
    "fake-ip-filter-mode": "blacklist",
    "fake-ip-ttl": 1,
    "default-nameserver": ["114.114.114.114", "223.5.5.5", "8.8.8.8", "1.0.0.1"],
    "cache-algorithm": "",
    "cache-max-size": 0,
    "nameserver-policy": null,
    "proxy-server-nameserver": null,
    "proxy-server-nameserver-policy": null,
    "direct-nameserver": null,
    "direct-nameserver-follow-policy": false
  },
  "tun": {
    "enable": false,
    "device": "",
    "dns-mode": "",
    "dns-hijack": ["0.0.0.0:53"],
    "auto-route": true,
    "auto-detect-interface": true
  },
  "sniffer": {
    "enable": false,
    "override-destination": true,
    "sniffing": null,
    "force-domain": [],
    "skip-src-address": null,
    "skip-dst-address": null,
    "skip-domain": [],
    "port-whitelist": [],
    "force-dns-mapping": true,
    "parse-pure-ip": true,
    "sniff": {}
  },
  "ntp": {
    "enable": false,
    "server": "time.apple.com",
    "port": 123,
    "interval": 30,
    "dialer-proxy": "",
    "write-to-system": false
  },
  "geox-url": {
    "mmdb": "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geoip.metadb",
    "asn": "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/GeoLite2-ASN.mmdb",
    "geosite": "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geosite.dat"
  },
  "profile": {
    "store-selected": true,
    "store-fake-ip": false
  },
  "experimental": {
    "dialer-ip4p-convert": false
  },
  "tls": {
    "certificate": "",
    "private-key": "",
    "client-auth-type": "",
    "client-auth-cert": "",
    "ech-key": "",
    "custom-certifactes": null
  },
  "mitm": {
    "enable": false,
    "hostname": null,
    "skip-server-cert-verify": false,
    "url-rewrite": null,
    "header-rewrite": null,
    "body-rewrite": null,
    "map-local": null,
    "script": null,
    "h2": false,
    "limits": {}
  }
}"#;
