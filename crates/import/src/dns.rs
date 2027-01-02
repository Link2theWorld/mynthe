//! Clash `dns` 段落主入口与解析服务器地址规整。
//!
//! 管：`enable` 开关、双重 `ipv6` 判定、解析服务器地址规整与 `#去处`/`respect-rules`、
//! 剔除不支持的 `quic://`/`dhcp://`/`h3` 并提示空项。
//! 不管：`nameserver-policy`/`fallback`/`fake-ip`/`hosts` 细节（见 `dns_policy.rs`）。

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

use model::{Aim, Host, NameServer, Names};

use crate::book::LineBook;
use crate::dns_policy::{parse_doubt, parse_fake_ip, parse_policy, read_hosts};
use crate::group::{GroupBook, resolve_target_aim};
use crate::text::{is_ip_literal, split_host_port};
use crate::yaml::Val;
use crate::{Level, Note, Place};

/// 保留给文档用的地址。去那里的路写明了拒绝，永远不会真的去问。
const NOWHERE: &str = "tcp://192.0.2.1:53";

/// 读 Clash 的 `dns` 和顶层 `hosts`，生成 `Names<Aim>`。
pub(crate) fn parse_dns_and_hosts(
    root: &Val,
    book: &LineBook,
    groups: &GroupBook,
    known_sets: &HashSet<Box<str>>,
    match_target: Option<&Aim>,
    notes: &mut Vec<Note>,
) -> Names<Aim> {
    let mut names = Names::empty();
    let Some(dns) = root.get("dns").filter(|v| v.as_map().is_some()) else {
        read_hosts(root, &mut names.fixed, notes);
        return names;
    };

    if dns.get("enable").and_then(Val::as_bool) != Some(true) {
        return Names::empty();
    }

    let top_v6 = root.get("ipv6").and_then(Val::as_bool) == Some(true);
    let dns_v6 = dns.get("ipv6").and_then(Val::as_bool) == Some(true);
    names.ipv6 = top_v6 && dns_v6;

    if dns.get("prefer-h3").and_then(Val::as_bool) == Some(true) {
        notes.push(dns_note(
            "prefer-h3",
            Level::Ignored,
            "暂不支持 HTTP/3 域名解析，已忽略 prefer-h3",
        ));
    }

    let respect_rules = dns.get("respect-rules").and_then(Val::as_bool) == Some(true);
    let default_via =
        if respect_rules { match_target.cloned().unwrap_or(Aim::Direct) } else { Aim::Direct };

    let mut reg = ServerBook::new(book, groups);
    names.first = reg.parse_list(
        dns.get("default-nameserver"),
        "default-nameserver",
        &Aim::Direct,
        true,
        notes,
    );
    names.ask = reg.parse_list(dns.get("nameserver"), "nameserver", &default_via, false, notes);
    // 写了，可是一台能用的都没有：拒绝。空着的话会换成系统自带的去查。
    let wrote = dns.get("nameserver").and_then(Val::as_str_list);
    if names.ask.is_empty() && wrote.is_some_and(|all| all.iter().any(|s| !s.trim().is_empty())) {
        names.ask.push(reg.intern(NOWHERE.into(), Aim::Refuse));
    }
    names.for_lines = reg.parse_list(
        dns.get("proxy-server-nameserver"),
        "proxy-server-nameserver",
        &Aim::Direct,
        false,
        notes,
    );
    names.for_direct = reg.parse_list(
        dns.get("direct-nameserver"),
        "direct-nameserver",
        &Aim::Direct,
        false,
        notes,
    );

    names.only =
        parse_policy(dns.get("nameserver-policy"), known_sets, &default_via, &mut reg, notes);
    names.doubt = parse_doubt(dns, &default_via, &mut reg, notes);
    names.fake = parse_fake_ip(dns, known_sets, notes);

    if dns.get("use-hosts").and_then(Val::as_bool) != Some(false) {
        read_hosts(root, &mut names.fixed, notes);
    }
    names.server = reg.servers;
    names
}

pub(crate) struct ServerBook<'a> {
    book: &'a LineBook,
    groups: &'a GroupBook,
    servers: Vec<NameServer<Aim>>,
    index: HashMap<(Box<str>, Aim), Box<str>>,
}

impl<'a> ServerBook<'a> {
    fn new(book: &'a LineBook, groups: &'a GroupBook) -> Self {
        Self { book, groups, servers: Vec::new(), index: HashMap::new() }
    }

    fn intern(&mut self, address: String, via: Aim) -> Box<str> {
        let key = (address.into_boxed_str(), via);
        if let Some(name) = self.index.get(&key) {
            return name.clone();
        }
        let name: Box<str> = format!("s{}", self.servers.len() + 1).into();
        let (addr, via_val) = key.clone();
        self.servers.push(NameServer { name: name.clone(), address: addr, via: via_val });
        self.index.insert(key, name.clone());
        name
    }

    pub(crate) fn parse_list(
        &mut self,
        val: Option<&Val>,
        section: &str,
        default_via: &Aim,
        require_ip: bool,
        notes: &mut Vec<Note>,
    ) -> Vec<Box<str>> {
        let Some(raw_list) = val.and_then(Val::as_str_list) else { return Vec::new() };
        let mut had_any = false;
        let mut dropped_any = false;
        let mut out = Vec::new();
        for item in raw_list {
            let trimmed = item.trim();
            if trimmed.is_empty() {
                continue;
            }
            had_any = true;
            match parse_dns_server(
                trimmed,
                section,
                default_via,
                require_ip,
                self.book,
                self.groups,
                notes,
            ) {
                Some((addr, via)) => {
                    let id = self.intern(addr, via);
                    if !out.contains(&id) {
                        out.push(id);
                    }
                }
                None => dropped_any = true,
            }
        }
        if had_any && dropped_any && out.is_empty() {
            notes.push(dns_note(
                section,
                Level::Dropped,
                "去掉不支持或无效的解析服务器后，该项已经没有可用服务器",
            ));
        }
        out
    }
}

fn parse_dns_server(
    raw: &str,
    section: &str,
    default_via: &Aim,
    require_ip: bool,
    book: &LineBook,
    groups: &GroupBook,
    notes: &mut Vec<Note>,
) -> Option<(String, Aim)> {
    let (addr_part, frag) = raw.split_once('#').map_or((raw, ""), |(a, b)| (a.trim(), b.trim()));

    let mut explicit_via: Option<Aim> = None;
    if !frag.is_empty() {
        for piece in frag.split('&') {
            let p = piece.trim();
            if p.is_empty() {
                continue;
            }
            if let Some((k, v)) = p.split_once('=') {
                let kl = k.trim().to_ascii_lowercase();
                let vl = v.trim().to_ascii_lowercase();
                if kl == "h3" && matches!(vl.as_str(), "true" | "1") {
                    notes.push(dns_note(
                        section,
                        Level::Dropped,
                        "暂不支持 HTTP/3（h3）解析服务器，已跳过",
                    ));
                    return None;
                }
                if kl == "skip-cert-verify" && matches!(vl.as_str(), "true" | "1") {
                    notes.push(dns_note(
                        section,
                        Level::Changed,
                        "解析服务器要求不核对证书，我们照样严格核对",
                    ));
                }
            } else if let Some(aim) = resolve_target_aim(p, book, groups) {
                explicit_via = Some(aim);
            } else {
                // 跳过它的话，一台都不剩时会换成系统自带的去查，用户的网络就看得到查了什么。
                let why = "解析服务器指定的线路或线路组用不了，问它的查询都会拒绝";
                notes.push(dns_note(section, Level::Changed, why));
                explicit_via = Some(Aim::Refuse);
            }
        }
    }
    let via = explicit_via.unwrap_or_else(|| default_via.clone());

    let lower = addr_part.to_ascii_lowercase();
    // 路由器发下来的那几台，就是系统正在用的。
    if matches!(&*lower, "system" | "system://") || lower.starts_with("dhcp://") {
        return Some(("system".into(), via));
    }
    if lower.starts_with("quic://")
        || lower.starts_with("h3://")
        || lower.starts_with("rcode://")
        || lower.contains("h3=true")
    {
        notes.push(dns_note(
            section,
            Level::Dropped,
            "暂不支持 quic/h3/rcode 类型的解析服务器，已跳过",
        ));
        return None;
    }

    let Some(normalized) = normalize_dns_url(addr_part, require_ip) else {
        let why = if require_ip {
            "default-nameserver 只允许填写 IP 地址，已跳过非 IP 或格式不对的服务器"
        } else {
            "解析服务器地址格式不对或协议暂不支持，已跳过"
        };
        notes.push(dns_note(section, Level::Dropped, why));
        return None;
    };
    Some((normalized, via))
}

fn normalize_dns_url(addr: &str, require_ip: bool) -> Option<String> {
    if let Some((scheme_raw, rest)) = addr.split_once("://") {
        let scheme = scheme_raw.to_ascii_lowercase();
        match scheme.as_str() {
            "udp" | "tcp" => {
                let (h, p) = split_host_port(rest)?;
                let host_str = check_dns_host(h, require_ip)?;
                let port = p.unwrap_or(53);
                Some(format!("{scheme}://{host_str}:{port}"))
            }
            "tls" => {
                let (h, p) = split_host_port(rest)?;
                let host_str = check_dns_host(h, require_ip)?;
                match p {
                    Some(port) => Some(format!("tls://{host_str}:{port}")),
                    None => Some(format!("tls://{host_str}")),
                }
            }
            "https" => {
                let (authority, path) = match rest.find('/') {
                    Some(idx) => rest.split_at_checked(idx)?,
                    None => (rest, "/dns-query"),
                };
                let (h, p) = split_host_port(authority)?;
                let host_str = check_dns_host(h, require_ip)?;
                let port_part = p.map_or(String::new(), |n| format!(":{n}"));
                Some(format!("https://{host_str}{port_part}{path}"))
            }
            _ => None,
        }
    } else {
        if let Ok(ip) = addr.parse::<IpAddr>() {
            let formatted = match ip {
                IpAddr::V4(v4) => v4.to_string(),
                IpAddr::V6(v6) => format!("[{v6}]"),
            };
            return Some(format!("udp://{formatted}:53"));
        }
        let (h, p) = split_host_port(addr)?;
        let host_str = check_dns_host(h, require_ip)?;
        let port = p.unwrap_or(53);
        Some(format!("udp://{host_str}:{port}"))
    }
}

fn check_dns_host(raw: &str, require_ip: bool) -> Option<String> {
    if require_ip && !is_ip_literal(raw) {
        return None;
    }
    let host = Host::parse(raw.trim()).ok()?;
    Some(host.to_string())
}

pub(crate) fn dns_note(name: &str, level: Level, why: &str) -> Note {
    Note { place: Place::Names, name: name.into(), level, why: why.into() }
}
