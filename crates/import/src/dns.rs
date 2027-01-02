//! Clash `dns` 段落主入口与解析服务器地址规整。
//!
//! 管：`enable` 开关、双重 `ipv6` 判定、解析服务器地址规整与 `#去处`/`respect-rules`、
//! 剔除不支持的写法并提示空项。
//! 不管：`nameserver-policy`/`fallback`/`fake-ip`/`hosts` 细节（见 `dns_policy.rs`）。

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

use model::{Aim, Host, NameServer, Names};

use crate::book::LineBook;
use crate::code::{RESOLVER_CERTIFICATE, RESOLVER_WAY};
use crate::dns_policy::{parse_doubt, parse_fake_ip, parse_policy, read_hosts};
use crate::group::{GroupBook, resolve_target_aim};
use crate::keys::{DNS, is_written};
use crate::text::{is_ip_literal, safe_tag, split_host_port};
use crate::yaml::{Val, read_switch};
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

    let tidied = DNS.tidy(dns).unwrap_or_else(|key| {
        let why = match safe_tag(&key) {
            Some(key) => format!("dns 里不认识 {key} 这一项，没有照它做"),
            None => "dns 里有一项不认识，没有照它做".into(),
        };
        notes.push(dns_note("dns", Level::Ignored, &why));
        None
    });
    let dns = tidied.as_ref().unwrap_or(dns);

    // 读不懂的当成开着：关掉的话，就全去问系统自带的了。
    if !dns.switch("enable").unwrap_or(true) {
        return Names::empty();
    }

    let top_v6 = root.get("ipv6").and_then(Val::as_bool) == Some(true);
    let dns_v6 = dns.get("ipv6").and_then(Val::as_bool) == Some(true);
    names.ipv6 = top_v6 && dns_v6;

    if dns.get("prefer-h3").and_then(Val::as_bool) == Some(true) {
        notes.push(dns_note(
            "prefer-h3",
            Level::Ignored,
            "prefer-h3 只是优先用 HTTP/3，已忽略，照样用 HTTP/2 去问；一定要用的话写成 h3://",
        ));
    }

    // 读不懂的也当成开着，不然本来要走线路去问的，就直接去问了。
    let respect_rules = dns.switch("respect-rules").unwrap_or(true);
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
    names.ask = reg.parse_some(dns.get("nameserver"), "nameserver", &default_via, notes);
    let (lines, direct) = ("proxy-server-nameserver", "direct-nameserver");
    names.for_lines = reg.parse_some(dns.get(lines), lines, &Aim::Direct, notes);
    names.for_direct = reg.parse_some(dns.get(direct), direct, &Aim::Direct, notes);

    let mut policy =
        |key: &str, via: &Aim| parse_policy(key, dns.get(key), known_sets, via, &mut reg, notes);
    // 只给线路的服务器用的那一份，写了专门的解析服务器才算数。
    if !names.for_lines.is_empty() {
        names.only = policy("proxy-server-nameserver-policy", &Aim::Direct);
    }
    names.only.extend(policy("nameserver-policy", &default_via));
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

    /// 写了，可是一台能用的都没有：拒绝。空着的话会换成别的去问，本来要保密的就漏了。
    pub(crate) fn parse_some(
        &mut self,
        val: Option<&Val>,
        section: &str,
        default_via: &Aim,
        notes: &mut Vec<Note>,
    ) -> Vec<Box<str>> {
        let mut out = self.parse_list(val, section, default_via, false, notes);
        if out.is_empty() && val.is_some_and(is_written) {
            out.push(self.intern(NOWHERE.into(), Aim::Refuse));
        }
        out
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
    let (way, http3) = read_way(frag, section, book, groups, notes);
    let via = match way {
        Ok(way) => way.unwrap_or_else(|| default_via.clone()),
        Err(()) => {
            // 跳过它的话，一台都不剩时会换成系统自带的去查，用户的网络就看得到查了什么。
            notes.push(dns_note(section, Level::Changed, RESOLVER_WAY));
            Aim::Refuse
        }
    };

    let lower = addr_part.to_ascii_lowercase();
    // 路由器发下来的那几台，就是系统正在用的。
    if matches!(&*lower, "system" | "system://") || lower.starts_with("dhcp://") {
        return Some(("system".into(), via));
    }
    if lower.starts_with("rcode://") {
        notes.push(dns_note(section, Level::Dropped, "暂不支持 rcode 类型的解析服务器，已跳过"));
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
    let address = match normalized.strip_prefix("https://").filter(|_| http3) {
        Some(rest) => format!("h3://{rest}"),
        None => normalized,
    };
    Some((address, via))
}

/// `#` 后面那一段：走哪里去问，和是不是要用 HTTP/3。名字里可以有 `=` 和 `&`，所以先整个当名字认，
/// 认不出再拆。拆出来有一样既不是名字、也不是认识的选项，就报错。
fn read_way(
    frag: &str,
    section: &str,
    book: &LineBook,
    groups: &GroupBook,
    notes: &mut Vec<Note>,
) -> (Result<Option<Aim>, ()>, bool) {
    if frag.is_empty() {
        return (Ok(None), false);
    }
    if let Some(way) = resolve_target_aim(frag, book, groups) {
        return (Ok(Some(way)), false);
    }
    let (mut names, mut http3) = (Vec::new(), false);
    for piece in frag.split('&').map(str::trim).filter(|p| !p.is_empty()) {
        let (key, value) = piece.split_once('=').unwrap_or((piece, ""));
        let key = key.trim().to_ascii_lowercase();
        let on = read_switch(value) == Some(true);
        match &*key {
            _ if !piece.contains('=') => names.push(piece),
            "h3" => http3 |= on,
            "skip-cert-verify" if on => {
                notes.push(dns_note(section, Level::Changed, RESOLVER_CERTIFICATE));
            }
            "skip-cert-verify" | "ecs" | "ecs-override" | "disable-ipv4" | "disable-ipv6" => {}
            _ if key.starts_with("disable-qtype-") => {}
            _ => names.push(piece),
        }
    }
    if names.is_empty() {
        return (Ok(None), http3);
    }
    let whole = resolve_target_aim(&names.join("&"), book, groups);
    let last =
        || names.iter().map(|name| resolve_target_aim(name, book, groups)).reduce(|a, b| a.and(b));
    (whole.or_else(|| last().flatten()).map(Some).ok_or(()), http3)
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
            "tls" | "quic" => {
                let (h, p) = split_host_port(rest)?;
                let host_str = check_dns_host(h, require_ip)?;
                match p {
                    Some(port) => Some(format!("{scheme}://{host_str}:{port}")),
                    None => Some(format!("{scheme}://{host_str}")),
                }
            }
            "https" | "h3" => {
                let (authority, path) = match rest.find('/') {
                    Some(idx) => rest.split_at_checked(idx)?,
                    None => (rest, "/dns-query"),
                };
                let (h, p) = split_host_port(authority)?;
                let host_str = check_dns_host(h, require_ip)?;
                let port_part = p.map_or(String::new(), |n| format!(":{n}"));
                Some(format!("{scheme}://{host_str}{port_part}{path}"))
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
