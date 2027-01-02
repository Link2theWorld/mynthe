//! Clash DNS 分流策略（`nameserver-policy`）、`fallback-filter`、`fake-ip` 与 `hosts`。
//!
//! 管：把 Clash 里的域名分流键、可疑答案过滤、假地址段和固定 hosts 转换成 `model::Names` 子结构。
//! 不管：单台解析服务器地址规整和编号（见 `dns.rs`）。

use std::collections::{BTreeMap, HashSet};

use model::{Aim, Doubt, Fake, Only, When};

use crate::dns::{ServerBook, dns_note};
use crate::keys::fold;
use crate::text::{normalize_cidr, normalize_host};
use crate::yaml::Val;
use crate::{Level, Note};

/// `section` 是这一份在配置里叫什么。
pub(crate) fn parse_policy(
    section: &str,
    val: Option<&Val>,
    known_sets: &HashSet<Box<str>>,
    default_via: &Aim,
    reg: &mut ServerBook<'_>,
    notes: &mut Vec<Note>,
) -> Vec<Only> {
    let mut out = Vec::new();
    let Some(entries) = val.and_then(Val::as_map) else { return out };
    for (raw_key, raw_servers) in entries {
        let Some(when) = parse_policy_key(raw_key, known_sets, notes) else {
            continue;
        };
        let ask = reg.parse_some(Some(raw_servers), section, default_via, notes);
        if !ask.is_empty() {
            out.push(Only { when, ask });
        }
    }
    out
}

#[derive(Default)]
struct PolicyClauses {
    sites: Vec<Box<str>>,
    sets: Vec<Box<str>>,
    exact: Vec<Box<str>>,
    suffixes: Vec<Box<str>>,
    keywords: Vec<Box<str>>,
    patterns: Vec<Box<str>>,
}

impl PolicyClauses {
    fn push_piece(
        &mut self,
        piece: &str,
        inherit: &mut Option<&'static str>,
        known_sets: &HashSet<Box<str>>,
        notes: &mut Vec<Note>,
    ) {
        // `rule_set:`、`RuleSet:` 也认。
        let kind = piece.split_once(':').map(|(kind, rest)| (fold(kind), rest));
        let kind = kind.as_ref().map(|(kind, rest)| (&**kind, *rest));
        if let Some(("geosite", rest)) = kind {
            *inherit = Some("geosite:");
            if !rest.is_empty() {
                self.sites.push(rest.into());
            }
            return;
        }
        if let Some(("ruleset", rest)) = kind {
            *inherit = Some("rule-set:");
            self.push_set(rest, known_sets, notes);
            return;
        }
        if let Some(rest) = strip_prefix_ci(piece, "domain:") {
            *inherit = None;
            let clean = rest.trim_start_matches('.').to_ascii_lowercase();
            if !clean.is_empty() {
                self.suffixes.push(clean.into());
            }
            return;
        }
        if let Some(rest) = strip_prefix_ci(piece, "full:") {
            *inherit = None;
            if !rest.is_empty() {
                self.exact.push(rest.to_ascii_lowercase().into());
            }
            return;
        }
        if let Some(rest) = strip_prefix_ci(piece, "keyword:") {
            *inherit = None;
            if !rest.is_empty() {
                self.keywords.push(rest.to_ascii_lowercase().into());
            }
            return;
        }
        if let Some(rest) = strip_prefix_ci(piece, "regexp:") {
            *inherit = None;
            if !rest.is_empty() {
                self.patterns.push(rest.into());
            }
            return;
        }
        if !piece.contains('.') && !piece.contains('*') && !piece.contains('+') {
            match *inherit {
                Some("geosite:") => {
                    self.sites.push(piece.into());
                    return;
                }
                Some("rule-set:") => {
                    self.push_set(piece, known_sets, notes);
                    return;
                }
                _ => {}
            }
        }
        *inherit = None;
        push_domain_pattern(piece, &mut self.exact, &mut self.suffixes, &mut self.patterns);
    }

    fn push_set(&mut self, name: &str, known_sets: &HashSet<Box<str>>, notes: &mut Vec<Note>) {
        if known_sets.contains(name) {
            self.sets.push(name.into());
        } else {
            notes.push(dns_note(
                "nameserver-policy",
                Level::Changed,
                "解析分流引用了不存在的规则集，已跳过该项",
            ));
        }
    }

    fn into_when(self) -> Option<When> {
        let mut clauses = Vec::new();
        if !self.sites.is_empty() {
            clauses.push(When::Site(self.sites));
        }
        if !self.sets.is_empty() {
            clauses.push(When::Set(self.sets));
        }
        if !self.exact.is_empty() {
            clauses.push(When::Name(self.exact));
        }
        if !self.suffixes.is_empty() {
            clauses.push(When::Suffix(self.suffixes));
        }
        if !self.keywords.is_empty() {
            clauses.push(When::Keyword(self.keywords));
        }
        if !self.patterns.is_empty() {
            clauses.push(When::Pattern(self.patterns));
        }
        match clauses.len() {
            0 => None,
            1 => clauses.into_iter().next(),
            _ => Some(When::Either(clauses)),
        }
    }
}

fn parse_policy_key(
    raw_key: &str,
    known_sets: &HashSet<Box<str>>,
    notes: &mut Vec<Note>,
) -> Option<When> {
    let mut clauses = PolicyClauses::default();
    let mut inherit: Option<&'static str> = None;
    for raw_piece in raw_key.split(',') {
        let piece = raw_piece.trim();
        if !piece.is_empty() {
            clauses.push_piece(piece, &mut inherit, known_sets, notes);
        }
    }
    clauses.into_when()
}

/// 一条域名写法归到哪一类。Clash 在这些地方的星号只代表一段，和规则里的 `DOMAIN-WILDCARD` 不一样，
/// 所以带星号的都换成正则。
pub(crate) fn push_domain_pattern(
    piece: &str,
    exact: &mut Vec<Box<str>>,
    suffixes: &mut Vec<Box<str>>,
    patterns: &mut Vec<Box<str>>,
) {
    let lower = piece.trim().to_ascii_lowercase();
    let (before, rest) = match (lower.strip_prefix("+."), lower.strip_prefix('.')) {
        (Some(rest), _) => ("(?:.+[.])?", rest),
        (_, Some(rest)) => (".+[.]", rest),
        _ => ("", &*lower),
    };
    if rest.is_empty() {
        return;
    }
    match before {
        "" if !rest.contains('*') => exact.push(rest.into()),
        "(?:.+[.])?" if !rest.contains('*') => suffixes.push(rest.into()),
        _ => patterns.push(format!("^{before}{}$", with_stars(rest, "[^.]+")).into()),
    }
}

/// 把星号换成 `star`，其余的字照原样对。
fn with_stars(text: &str, star: &str) -> String {
    text.split('*').map(regex::escape).collect::<Vec<_>>().join(star)
}

pub(crate) fn parse_doubt(
    dns: &Val,
    default_via: &Aim,
    reg: &mut ServerBook<'_>,
    notes: &mut Vec<Note>,
) -> Option<Doubt> {
    let ask = reg.parse_list(dns.get("fallback"), "fallback", default_via, false, notes);
    if ask.is_empty() {
        return None;
    }
    let filter = dns.get("fallback-filter");
    let mut believe = Vec::new();
    let mut never = Vec::new();
    let mut doubt_names = Vec::new();

    let geoip_on = filter.and_then(|f| f.get("geoip")).and_then(Val::as_bool).unwrap_or(true);
    if geoip_on {
        let code = filter
            .and_then(|f| f.get("geoip-code"))
            .and_then(Val::as_non_empty)
            .map(|s| s.trim().to_ascii_uppercase())
            .unwrap_or_else(|| "CN".into());
        believe.push(When::Country(vec![code.into()]));
    }
    if let Some(cidrs) = filter.and_then(|f| f.get("ipcidr")).and_then(Val::as_str_list) {
        let valid: Vec<Box<str>> =
            cidrs.iter().filter_map(|c| normalize_cidr(c).map(Into::into)).collect();
        if !valid.is_empty() {
            never.push(When::Address(valid));
        }
    }
    if let Some(sites) = filter.and_then(|f| f.get("geosite")).and_then(Val::as_str_list) {
        let valid: Vec<Box<str>> = sites
            .into_iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(Into::into)
            .collect();
        if !valid.is_empty() {
            doubt_names.push(When::Site(valid));
        }
    }
    if let Some(domains) = filter.and_then(|f| f.get("domain")).and_then(Val::as_str_list) {
        let mut exact = Vec::new();
        let mut suffixes = Vec::new();
        let mut patterns = Vec::new();
        for d in domains {
            push_domain_pattern(&d, &mut exact, &mut suffixes, &mut patterns);
        }
        if !exact.is_empty() {
            doubt_names.push(When::Name(exact));
        }
        if !suffixes.is_empty() {
            doubt_names.push(When::Suffix(suffixes));
        }
        if !patterns.is_empty() {
            doubt_names.push(When::Pattern(patterns));
        }
    }

    Some(Doubt { ask, believe, never, names: doubt_names })
}

pub(crate) fn parse_fake_ip(
    dns: &Val,
    known_sets: &HashSet<Box<str>>,
    notes: &mut Vec<Note>,
) -> Option<Fake> {
    let mode =
        dns.get("enhanced-mode").and_then(Val::as_str).map(|s| s.trim().to_ascii_lowercase())?;
    if fold(&mode) != "fakeip" {
        return None;
    }
    let v4_raw = dns
        .get("fake-ip-range")
        .and_then(Val::as_non_empty)
        .map(|s| s.into_owned())
        .unwrap_or_else(|| "198.18.0.1/16".into());
    let v4 = normalize_cidr(&v4_raw).unwrap_or_else(|| "198.18.0.0/16".into());
    let v6 = dns
        .get("fake-ip-range6")
        .and_then(Val::as_non_empty)
        .and_then(|s| normalize_cidr(&s))
        .map(Into::into);

    let filter_mode = dns
        .get("fake-ip-filter-mode")
        .and_then(Val::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_else(|| "blacklist".into());
    let only_these = match filter_mode.as_str() {
        "" | "blacklist" => false,
        "whitelist" => true,
        "rule" => {
            notes.push(dns_note(
                "fake-ip-filter-mode",
                Level::Changed,
                "暂不完整支持 rule 模式的假地址过滤，已按黑名单模式尽量转换",
            ));
            false
        }
        _ => false,
    };

    let mut except = Vec::new();
    if let Some(items) = dns.get("fake-ip-filter").and_then(Val::as_str_list) {
        let is_rule = filter_mode == "rule";
        collect_fake_ip_filter(items, is_rule, known_sets, &mut except);
    }

    Some(Fake { v4: v4.into(), v6, except, only_these })
}

fn collect_fake_ip_filter(
    items: Vec<String>,
    is_rule_mode: bool,
    known_sets: &HashSet<Box<str>>,
    except: &mut Vec<When>,
) {
    let mut sites = Vec::new();
    let mut sets = Vec::new();
    let mut exact = Vec::new();
    let mut suffixes = Vec::new();
    let (mut wildcards, mut patterns) = (Vec::new(), Vec::new());
    for item in items {
        let t = item.trim();
        if t.is_empty() {
            continue;
        }
        if is_rule_mode && t.contains(',') {
            let mut segs = t.split(',').map(str::trim);
            let kind = segs.next().unwrap_or("").to_ascii_uppercase();
            let payload = segs.next().unwrap_or("");
            let action = segs.next().unwrap_or("");
            // rule 模式按黑名单转换时，只收集写明走 real-ip 的条件。
            if action.eq_ignore_ascii_case("fake-ip") || kind == "MATCH" {
                continue;
            }
            match kind.as_str() {
                "GEOSITE" if !payload.is_empty() => sites.push(payload.into()),
                "RULE-SET" if known_sets.contains(payload) => sets.push(payload.into()),
                "DOMAIN" if !payload.is_empty() => exact.push(payload.to_ascii_lowercase().into()),
                "DOMAIN-SUFFIX" if !payload.is_empty() => {
                    suffixes.push(payload.trim_start_matches('.').to_ascii_lowercase().into());
                }
                "DOMAIN-WILDCARD" if !payload.is_empty() => {
                    wildcards.push(payload.to_ascii_lowercase().into());
                }
                _ => {}
            }
            continue;
        }
        if let Some(rest) = strip_prefix_ci(t, "geosite:") {
            if !rest.is_empty() {
                sites.push(rest.into());
            }
        } else if let Some(rest) = strip_prefix_ci(t, "rule-set:") {
            if known_sets.contains(rest) {
                sets.push(rest.into());
            }
        } else {
            push_domain_pattern(t, &mut exact, &mut suffixes, &mut patterns);
        }
    }
    if !sites.is_empty() {
        except.push(When::Site(sites));
    }
    if !sets.is_empty() {
        except.push(When::Set(sets));
    }
    if !exact.is_empty() {
        except.push(When::Name(exact));
    }
    if !suffixes.is_empty() {
        except.push(When::Suffix(suffixes));
    }
    if !wildcards.is_empty() {
        except.push(When::Wildcard(wildcards));
    }
    if !patterns.is_empty() {
        except.push(When::Pattern(patterns));
    }
}

pub(crate) fn read_hosts(
    root: &Val,
    fixed: &mut BTreeMap<Box<str>, Vec<Box<str>>>,
    notes: &mut Vec<Note>,
) {
    let Some(entries) = root.get("hosts").and_then(Val::as_map) else { return };
    for (raw_host, raw_val) in entries {
        let key = raw_host.trim().to_ascii_lowercase();
        if key.is_empty() {
            continue;
        }
        let Some(vals) = raw_val.as_str_list() else {
            notes.push(dns_note("hosts", Level::Dropped, "hosts 条目值不是有效地址或域名，已跳过"));
            continue;
        };
        let mut cleaned = Vec::new();
        for v in vals {
            if let Some(norm) = normalize_host(&v) {
                cleaned.push(norm.into_boxed_str());
            }
        }
        if cleaned.is_empty() {
            notes.push(dns_note(
                "hosts",
                Level::Dropped,
                "hosts 条目里没有合法的地址或域名，已跳过",
            ));
        } else {
            fixed.insert(key.into(), cleaned);
        }
    }
}

fn strip_prefix_ci<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    let (head, tail) = text.split_at_checked(prefix.len())?;
    head.eq_ignore_ascii_case(prefix).then_some(tail)
}
