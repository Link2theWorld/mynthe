//! 认一条规则的条件：把 Clash 的写法换成 `When`。
//!
//! 管：每一种条件、`AND`/`OR`/`NOT`、`no-resolve` 和 `src`，认不出来的写成 `When::Unsure`。
//! 不管：整条规则怎么拆、去哪里（见 `rule.rs`）。

use std::collections::HashMap;

use model::{Ports, SetKind, Transport, When};

use crate::book::LineBook;
use crate::group::GroupBook;
use crate::keys::fold;
use crate::own::raw::wildcard_to_regex;
use crate::text::{normalize_cidr, normalize_tail};
use crate::yaml::Val;

/// 限制逻辑规则和 `SUB-RULE` 嵌套层数，防递归炸弹。
pub(crate) const MAX_LOGIC_DEPTH: usize = 8;

/// 认条件时要查的东西。
pub(crate) struct RuleCtx<'a> {
    pub book: &'a LineBook,
    pub groups: &'a GroupBook,
    pub set_kinds: &'a HashMap<Box<str>, SetKind>,
    pub sub_rules: HashMap<Box<str>, &'a [Val]>,
}

/// 里面有没有看不懂的条件。
pub(crate) fn is_unsure(when: &When) -> bool {
    match when {
        When::Unsure => true,
        When::All(list) | When::Either(list) => list.iter().any(is_unsure),
        When::Not(inner) | When::Known(inner) => is_unsure(inner),
        _ => false,
    }
}

/// 正则里可以有逗号，不能照逗号拆：种类后面到最后一个逗号都是它。
pub(crate) fn split_pattern(raw: &str) -> Option<[&str; 5]> {
    let (kind, rest) = raw.split_once(',')?;
    if !is_pattern(kind) {
        return None;
    }
    let (pattern, target) = rest.rsplit_once(',')?;
    Some([kind, pattern, target, "", ""])
}

fn is_pattern(kind: &str) -> bool {
    let kind = kind.trim().as_bytes();
    kind.last_chunk::<6>().is_some_and(|end| end.eq_ignore_ascii_case(b"-REGEX"))
}

/// 里面要看目标地址的，写明不为它查。
pub(crate) fn known(when: When, ctx: &RuleCtx<'_>) -> When {
    if looks_at_address(&when, ctx) { When::Known(Box::new(when)) } else { when }
}

fn looks_at_address(when: &When, ctx: &RuleCtx<'_>) -> bool {
    match when {
        When::Address(_) | When::AddressTail(_) | When::Country(_) | When::Asn(_) => true,
        When::Set(names) => {
            names.iter().any(|n| ctx.set_kinds.get(&**n).is_some_and(|k| *k != SetKind::Names))
        }
        When::All(list) | When::Either(list) => list.iter().any(|w| looks_at_address(w, ctx)),
        When::Not(inner) => looks_at_address(inner, ctx),
        _ => false,
    }
}

pub(crate) fn parse_bracket_condition(raw: &str, depth: usize, ctx: &RuleCtx<'_>) -> (When, bool) {
    let parse = || {
        let inner = strip_outer_parens(raw.trim()).filter(|_| depth <= MAX_LOGIC_DEPTH)?;
        if let Some((kind, pattern)) = inner.split_once(',').filter(|(kind, _)| is_pattern(kind)) {
            return Some(parse_condition(&kind.to_ascii_uppercase(), pattern, &[], depth, ctx));
        }
        let parts = split_top_level_commas(inner);
        let kind = parts.first()?.trim().to_ascii_uppercase();
        let payload = parts.get(1)?;
        let flags = parts.get(2..).unwrap_or(&[]);
        Some(parse_condition(&kind, payload, flags, depth, ctx))
    };
    parse().unwrap_or((When::Unsure, false))
}

/// 认不出来的写成 `When::Unsure`，别的部分照样算数。
pub(crate) fn parse_condition(
    kind: &str,
    payload: &str,
    flags: &[&str],
    depth: usize,
    ctx: &RuleCtx<'_>,
) -> (When, bool) {
    let kind = kind.trim();
    parse_known(kind, payload, flags, depth, ctx).unwrap_or_else(|| {
        let when = match kind {
            // 要看网页请求的内容。加密的网页谁也看不到，不会是它。
            "URL-REGEX" | "USER-AGENT" => vec![
                When::Transport(Transport::Tcp),
                When::Not(Box::new(When::Port(vec![Ports { from: 443, to: 443 }]))),
                When::Unsure,
            ],
            // 只管从 tproxy 进来的数据报。
            "DSCP" => vec![
                When::Transport(Transport::Udp),
                When::EntryKind(vec!["tproxy".into()]),
                When::Unsure,
            ],
            _ => return (When::Unsure, false),
        };
        (When::All(when), false)
    })
}

fn parse_known(
    kind: &str,
    payload: &str,
    flags: &[&str],
    depth: usize,
    ctx: &RuleCtx<'_>,
) -> Option<(When, bool)> {
    // 看漏了会去查域名，所以 `no_resolve` 这样写的也认。
    let no_resolve = flags.iter().any(|f| fold(f.trim()) == "noresolve");
    let is_src = flags.iter().any(|f| f.trim().eq_ignore_ascii_case("src"));
    let val = payload.trim();

    if matches!(kind, "AND" | "OR" | "NOT") {
        return parse_logic_condition(kind, val, no_resolve, depth, ctx);
    }
    if val.is_empty() {
        return None;
    }
    if let Some(res) = parse_addr_or_set_condition(kind, val, no_resolve, is_src, ctx) {
        return Some(res);
    }
    parse_misc_condition(kind, val).map(|w| (w, false))
}

fn parse_logic_condition(
    kind: &str,
    val: &str,
    no_resolve: bool,
    depth: usize,
    ctx: &RuleCtx<'_>,
) -> Option<(When, bool)> {
    if depth >= MAX_LOGIC_DEPTH {
        return None;
    }
    let inner = strip_outer_parens(val)?;
    let subs = split_top_level_commas(inner);
    if subs.is_empty() {
        return None;
    }
    let mut parsed = Vec::with_capacity(subs.len());
    let mut needs_lookup = false;
    for sub in subs {
        let (w, lu) = parse_bracket_condition(sub, depth + 1, ctx);
        needs_lookup |= lu;
        parsed.push((w, lu));
    }
    let lu = needs_lookup && !no_resolve;
    // 有的要查地址、有的写着不查：写着不查的要记下来。
    let parsed: Vec<_> =
        parsed.into_iter().map(|(w, own)| if lu && !own { known(w, ctx) } else { w }).collect();
    match kind {
        "AND" => Some((When::All(parsed), lu)),
        "OR" => Some((When::Either(parsed), lu)),
        "NOT" if parsed.len() == 1 => Some((When::Not(Box::new(parsed.into_iter().next()?)), lu)),
        _ => None,
    }
}

fn parse_addr_or_set_condition(
    kind: &str,
    val: &str,
    no_resolve: bool,
    is_src: bool,
    ctx: &RuleCtx<'_>,
) -> Option<(When, bool)> {
    match kind {
        "IP-CIDR" | "IP-CIDR6" => {
            let cidr: Box<str> = normalize_cidr(val)?.into();
            if is_src {
                Some((When::From(vec![cidr]), false))
            } else {
                Some((When::Address(vec![cidr]), !no_resolve))
            }
        }
        "IP-SUFFIX" => {
            let tail: Box<str> = normalize_tail(val)?.into();
            if is_src {
                Some((When::FromTail(vec![tail]), false))
            } else {
                Some((When::AddressTail(vec![tail]), !no_resolve))
            }
        }
        "GEOIP" => {
            let code: Box<str> = val.to_ascii_uppercase().into();
            if is_src {
                Some((When::FromCountry(vec![code]), false))
            } else {
                Some((When::Country(vec![code]), !no_resolve))
            }
        }
        "IP-ASN" => {
            let asn: u32 = val.parse().ok()?;
            if is_src {
                Some((When::FromAsn(vec![asn]), false))
            } else {
                Some((When::Asn(vec![asn]), !no_resolve))
            }
        }
        "RULE-SET" => {
            let set_kind = ctx.set_kinds.get(val)?;
            if is_src {
                Some((When::FromSet(vec![val.into()]), false))
            } else {
                let needs_ip = matches!(set_kind, SetKind::Addresses | SetKind::Mixed);
                Some((When::Set(vec![val.into()]), needs_ip && !no_resolve))
            }
        }
        _ => None,
    }
}

fn parse_misc_condition(kind: &str, val: &str) -> Option<When> {
    match kind {
        "DOMAIN" => Some(When::Name(vec![val.to_ascii_lowercase().into()])),
        "DOMAIN-SUFFIX" => {
            let clean = val.trim_start_matches('.').to_ascii_lowercase();
            (!clean.is_empty()).then(|| When::Suffix(vec![clean.into()]))
        }
        "DOMAIN-KEYWORD" => Some(When::Keyword(vec![val.to_ascii_lowercase().into()])),
        "DOMAIN-WILDCARD" => Some(When::Wildcard(vec![val.to_ascii_lowercase().into()])),
        "DOMAIN-REGEX" => Some(When::Pattern(vec![pattern(val)?])),
        "GEOSITE" => Some(When::Site(vec![val.into()])),
        "SRC-IP-CIDR" | "SRC-IP-CIDR6" => Some(When::From(vec![normalize_cidr(val)?.into()])),
        "SRC-IP-SUFFIX" => Some(When::FromTail(vec![normalize_tail(val)?.into()])),
        "SRC-GEOIP" => Some(When::FromCountry(vec![val.to_ascii_uppercase().into()])),
        "SRC-IP-ASN" => Some(When::FromAsn(vec![val.parse().ok()?])),
        "SRC-PORT" => Some(When::FromPort(parse_port_list(val)?)),
        "DST-PORT" => Some(When::Port(parse_port_list(val)?)),
        "IN-PORT" => Some(When::EntryPort(parse_port_list(val)?)),
        "IN-NAME" => Some(When::Entry(split_slash_box(val))),
        "IN-USER" => Some(When::EntryUser(split_slash_box(val))),
        "IN-TYPE" => {
            let kinds: Vec<Box<str>> =
                val.split('/').map(normalize_entry_kind).filter(|s| !s.is_empty()).collect();
            (!kinds.is_empty()).then_some(When::EntryKind(kinds))
        }
        "PROCESS-NAME" => Some(When::Program(vec![val.into()])),
        "PROCESS-PATH" => Some(When::ProgramPath(vec![val.into()])),
        "PROCESS-NAME-REGEX" => Some(When::ProgramPattern(vec![pattern(val)?])),
        "PROCESS-PATH-REGEX" => Some(When::ProgramPathPattern(vec![pattern(val)?])),
        "PROCESS-NAME-WILDCARD" => Some(When::ProgramPattern(vec![wildcard_to_regex(val).into()])),
        "PROCESS-PATH-WILDCARD" => {
            Some(When::ProgramPathPattern(vec![wildcard_to_regex(val).into()]))
        }
        "UID" => Some(When::UserId(vec![val.parse().ok()?])),
        "NETWORK" => match val.to_ascii_lowercase().as_str() {
            "tcp" => Some(When::Transport(Transport::Tcp)),
            "udp" => Some(When::Transport(Transport::Udp)),
            _ => None,
        },
        _ => None,
    }
}

/// 写错的正则现在就说，不等到换上时才发现。
fn pattern(raw: &str) -> Option<Box<str>> {
    // 和分流那边一样的上限。
    let good = || regex::RegexBuilder::new(raw).size_limit(2 << 20).build().is_ok();
    (raw.len() <= 4096 && good()).then(|| raw.into())
}

fn parse_port_list(raw: &str) -> Option<Vec<Ports>> {
    let mut out = Vec::new();
    for piece in raw.split('/') {
        out.push(Ports::parse(piece.trim())?);
    }
    (!out.is_empty()).then_some(out)
}

fn split_slash_box(raw: &str) -> Vec<Box<str>> {
    raw.split('/').map(str::trim).filter(|s| !s.is_empty()).map(Into::into).collect()
}

fn normalize_entry_kind(raw: &str) -> Box<str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "socks" | "socks5" => "socks".into(),
        "http" | "mixed" => "http".into(),
        "tun" => "tun".into(),
        "redir" | "redirect" => "redirect".into(),
        "tproxy" => "tproxy".into(),
        other => other.into(),
    }
}

fn strip_outer_parens(s: &str) -> Option<&str> {
    s.strip_prefix('(')?.strip_suffix(')')
}

pub(crate) fn split_top_level_commas(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (idx, ch) in s.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                if let Some(piece) = s.get(start..idx) {
                    out.push(piece);
                }
                start = idx + 1;
            }
            _ => {}
        }
    }
    if let Some(tail) = s.get(start..) {
        out.push(tail);
    }
    out
}
