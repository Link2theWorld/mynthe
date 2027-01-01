//! Clash 混合规则集（`SetKind::Mixed`）的单行语法解析。
//!
//! 管：把无去处的 Clash 规则行（含 `no-resolve`、`src` 及 `AND`/`OR`/`NOT` 组合）
//! 解析成可归并的简单项或 `MixedExpr` 条件树；不认识的条件名标记为跳过。
//! 不管：YAML/文本行拆分、地区数据加载、运行时求值。

use model::{Net, Ports, Transport, When};

use crate::address::IpTail;
use crate::domain::{validate_single_regex, wildcard_to_regex};
use crate::geodat::SiteQuery;

/// 混合规则里 `AND`/`OR`/`NOT` 的最大嵌套深度，防止恶意输入栈溢出。
const MAX_COMPOUND_DEPTH: usize = 16;
/// 单个 `AND`/`OR` 最多包含多少个子条件。
const MAX_COMPOUND_ITEMS: usize = 64;

/// 混合规则集里单条规则的解析结果。
pub(crate) enum ClashLine {
    DomainFull(Box<str>),
    DomainSuffix(Box<str>),
    DomainKeyword(Box<str>),
    DomainWildcard(Box<str>),
    DomainRegex(Box<str>),
    TargetNet {
        net: Net,
        no_resolve: bool,
    },
    SourceNet(Net),
    Complex(MixedExpr),
    /// 语法形如 `名字,...` 但名字不在支持的范围里：整行跳过并计数。
    Unknown,
}

/// 混合规则集里尚未编译的条件树，每个叶子独立记住 `no_resolve`。
pub(crate) enum MixedExpr {
    When { when: When, no_resolve: bool },
    All(Vec<MixedExpr>),
    Either(Vec<MixedExpr>),
    Not(Box<MixedExpr>),
}

/// 解析一条不含去处的 Clash 规则；返回 `Err(())` 表示语法或参数写错了。
pub(crate) fn parse_clash_line(raw: &str) -> Result<ClashLine, ()> {
    let line = raw.trim();
    if line.is_empty() {
        return Err(());
    }
    if line.eq_ignore_ascii_case("MATCH") {
        return Ok(ClashLine::Complex(MixedExpr::When { when: When::Always, no_resolve: false }));
    }
    let (kind, rest) = line.split_once(',').ok_or(())?;
    let kind = kind.trim();
    let rest = rest.trim();
    if kind.is_empty() || rest.is_empty() {
        return Err(());
    }
    if !kind.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
        return Err(());
    }
    let upper = kind.to_ascii_uppercase();
    match upper.as_str() {
        "DOMAIN" => parse_simple_domain(rest).map(ClashLine::DomainFull),
        "DOMAIN-SUFFIX" => parse_simple_domain(rest).map(ClashLine::DomainSuffix),
        "DOMAIN-KEYWORD" => parse_no_comma(rest).map(ClashLine::DomainKeyword),
        "DOMAIN-WILDCARD" => parse_no_comma(rest).map(ClashLine::DomainWildcard),
        "DOMAIN-REGEX" => {
            validate_single_regex(rest, true).map_err(|_| ())?;
            Ok(ClashLine::DomainRegex(rest.into()))
        }
        "IP-CIDR" | "IP-CIDR6" => {
            let (payload, no_resolve, is_src) = parse_ip_parts(rest)?;
            let net = Net::parse(payload).map_err(|_| ())?;
            if is_src {
                Ok(ClashLine::SourceNet(net))
            } else {
                Ok(ClashLine::TargetNet { net, no_resolve })
            }
        }
        "SRC-IP-CIDR" => {
            let (payload, _, _) = parse_ip_parts(rest)?;
            let net = Net::parse(payload).map_err(|_| ())?;
            Ok(ClashLine::SourceNet(net))
        }
        _ => match parse_expr_by_kind(&upper, rest, 0)? {
            Some(expr) => Ok(ClashLine::Complex(expr)),
            None => Ok(ClashLine::Unknown),
        },
    }
}

fn parse_nested_expr(raw: &str, depth: usize) -> Result<Option<MixedExpr>, ()> {
    if depth >= MAX_COMPOUND_DEPTH {
        return Err(());
    }
    let line = raw.trim();
    if line.is_empty() {
        return Err(());
    }
    if line.eq_ignore_ascii_case("MATCH") {
        return Ok(Some(MixedExpr::When { when: When::Always, no_resolve: false }));
    }
    let (kind, rest) = line.split_once(',').ok_or(())?;
    let kind = kind.trim();
    let rest = rest.trim();
    if kind.is_empty() || rest.is_empty() {
        return Err(());
    }
    let upper = kind.to_ascii_uppercase();
    match upper.as_str() {
        "DOMAIN" => Ok(Some(leaf(When::Name(vec![parse_simple_domain(rest)?]), false))),
        "DOMAIN-SUFFIX" => Ok(Some(leaf(When::Suffix(vec![parse_simple_domain(rest)?]), false))),
        "DOMAIN-KEYWORD" => Ok(Some(leaf(When::Keyword(vec![parse_no_comma(rest)?]), false))),
        "DOMAIN-WILDCARD" => Ok(Some(leaf(When::Wildcard(vec![parse_no_comma(rest)?]), false))),
        "DOMAIN-REGEX" => {
            validate_single_regex(rest, true).map_err(|_| ())?;
            Ok(Some(leaf(When::Pattern(vec![rest.into()]), false)))
        }
        "IP-CIDR" | "IP-CIDR6" => {
            let (payload, no_resolve, is_src) = parse_ip_parts(rest)?;
            Net::parse(payload).map_err(|_| ())?;
            let when = if is_src {
                When::From(vec![payload.into()])
            } else {
                When::Address(vec![payload.into()])
            };
            Ok(Some(leaf(when, no_resolve && !is_src)))
        }
        "SRC-IP-CIDR" => {
            let (payload, _, _) = parse_ip_parts(rest)?;
            Net::parse(payload).map_err(|_| ())?;
            Ok(Some(leaf(When::From(vec![payload.into()]), false)))
        }
        _ => parse_expr_by_kind(&upper, rest, depth),
    }
}

fn parse_expr_by_kind(upper: &str, rest: &str, depth: usize) -> Result<Option<MixedExpr>, ()> {
    match upper {
        "AND" => parse_compound(rest, depth, false),
        "OR" => parse_compound(rest, depth, true),
        "NOT" => parse_not(rest, depth),
        "GEOSITE" => {
            let val = parse_no_comma(rest)?;
            SiteQuery::parse(&val).ok_or(())?;
            Ok(Some(leaf(When::Site(vec![val]), false)))
        }
        "IP-SUFFIX" | "SRC-IP-SUFFIX" | "GEOIP" | "SRC-GEOIP" | "IP-ASN" | "SRC-IP-ASN" => {
            parse_geo_or_tail_expr(upper, rest)
        }
        _ => parse_misc_expr(upper, rest),
    }
}

fn parse_geo_or_tail_expr(upper: &str, rest: &str) -> Result<Option<MixedExpr>, ()> {
    let (payload, no_resolve, is_src) = parse_ip_parts(rest)?;
    let expr = match upper {
        "IP-SUFFIX" => {
            IpTail::parse(payload).ok_or(())?;
            let when = if is_src {
                When::FromTail(vec![payload.into()])
            } else {
                When::AddressTail(vec![payload.into()])
            };
            leaf(when, no_resolve && !is_src)
        }
        "SRC-IP-SUFFIX" => {
            IpTail::parse(payload).ok_or(())?;
            leaf(When::FromTail(vec![payload.into()]), false)
        }
        "GEOIP" => {
            let when = if is_src {
                When::FromCountry(vec![payload.into()])
            } else {
                When::Country(vec![payload.into()])
            };
            leaf(when, no_resolve && !is_src)
        }
        "SRC-GEOIP" => leaf(When::FromCountry(vec![payload.into()]), false),
        "IP-ASN" => {
            let asn: u32 = payload.parse().map_err(|_| ())?;
            let when = if is_src { When::FromAsn(vec![asn]) } else { When::Asn(vec![asn]) };
            leaf(when, no_resolve && !is_src)
        }
        "SRC-IP-ASN" => {
            let asn: u32 = payload.parse().map_err(|_| ())?;
            leaf(When::FromAsn(vec![asn]), false)
        }
        _ => return Ok(None),
    };
    Ok(Some(expr))
}

fn parse_misc_expr(upper: &str, rest: &str) -> Result<Option<MixedExpr>, ()> {
    match upper {
        "DST-PORT" => Ok(Some(leaf(When::Port(parse_ports_list(rest)?), false))),
        "SRC-PORT" => Ok(Some(leaf(When::FromPort(parse_ports_list(rest)?), false))),
        "IN-PORT" => Ok(Some(leaf(When::EntryPort(parse_ports_list(rest)?), false))),
        "IN-TYPE" => Ok(Some(leaf(When::EntryKind(parse_slash_list(rest)?), false))),
        "IN-USER" => Ok(Some(leaf(When::EntryUser(parse_slash_list(rest)?), false))),
        "IN-NAME" => Ok(Some(leaf(When::Entry(vec![parse_no_comma(rest)?]), false))),
        "PROCESS-NAME" => Ok(Some(leaf(When::Program(vec![rest.into()]), false))),
        "PROCESS-PATH" => Ok(Some(leaf(When::ProgramPath(vec![rest.into()]), false))),
        "PROCESS-NAME-REGEX" => {
            validate_single_regex(rest, cfg!(windows)).map_err(|_| ())?;
            Ok(Some(leaf(When::ProgramPattern(vec![rest.into()]), false)))
        }
        "PROCESS-PATH-REGEX" => {
            validate_single_regex(rest, cfg!(windows)).map_err(|_| ())?;
            Ok(Some(leaf(When::ProgramPathPattern(vec![rest.into()]), false)))
        }
        "PROCESS-NAME-WILDCARD" => {
            let pat = wildcard_to_regex(rest);
            validate_single_regex(&pat, cfg!(windows)).map_err(|_| ())?;
            Ok(Some(leaf(When::ProgramPattern(vec![pat.into()]), false)))
        }
        "PROCESS-PATH-WILDCARD" => {
            let pat = wildcard_to_regex(rest);
            validate_single_regex(&pat, cfg!(windows)).map_err(|_| ())?;
            Ok(Some(leaf(When::ProgramPathPattern(vec![pat.into()]), false)))
        }
        "UID" => {
            let uid: u32 = parse_no_comma(rest)?.parse().map_err(|_| ())?;
            Ok(Some(leaf(When::UserId(vec![uid]), false)))
        }
        "NETWORK" => {
            let val = parse_no_comma(rest)?;
            let transport = if val.eq_ignore_ascii_case("tcp") {
                Transport::Tcp
            } else if val.eq_ignore_ascii_case("udp") {
                Transport::Udp
            } else {
                return Err(());
            };
            Ok(Some(leaf(When::Transport(transport), false)))
        }
        // 不认识的条件（如 DSCP、SUB-RULE、RULE-SET 等）：整行跳过并计数。
        _ => Ok(None),
    }
}

fn leaf(when: When, no_resolve: bool) -> MixedExpr {
    MixedExpr::When { when, no_resolve }
}

fn parse_compound(rest: &str, depth: usize, is_or: bool) -> Result<Option<MixedExpr>, ()> {
    let items = split_paren_items(rest)?;
    if items.is_empty() || items.len() > MAX_COMPOUND_ITEMS {
        return Err(());
    }
    let mut children = Vec::with_capacity(items.len());
    for item in items {
        let Some(expr) = parse_nested_expr(item, depth + 1)? else {
            return Ok(None);
        };
        children.push(expr);
    }
    Ok(Some(if is_or { MixedExpr::Either(children) } else { MixedExpr::All(children) }))
}

fn parse_not(rest: &str, depth: usize) -> Result<Option<MixedExpr>, ()> {
    let items = split_paren_items(rest)?;
    if items.len() != 1 {
        return Err(());
    }
    let item = items.first().ok_or(())?;
    let Some(expr) = parse_nested_expr(item, depth + 1)? else {
        return Ok(None);
    };
    Ok(Some(MixedExpr::Not(Box::new(expr))))
}

/// 拆分 `((子条件1),(子条件2))` 形状的括号列表，按括号嵌套层数匹配，允许正则内自带成对括号。
fn split_paren_items(raw: &str) -> Result<Vec<&str>, ()> {
    let trimmed = raw.trim();
    let inner = trimmed.strip_prefix('(').and_then(|s| s.strip_suffix(')')).ok_or(())?.trim();
    if inner.is_empty() {
        return Err(());
    }
    let mut out = Vec::new();
    let mut rest = inner;
    loop {
        rest = rest.trim_start();
        let after_open = rest.strip_prefix('(').ok_or(())?;
        let mut depth = 1usize;
        let mut close_at = None;
        for (idx, ch) in after_open.char_indices() {
            match ch {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        close_at = Some(idx);
                        break;
                    }
                }
                _ => {}
            }
        }
        let end = close_at.ok_or(())?;
        let item = after_open.get(..end).ok_or(())?;
        out.push(item);
        let tail = after_open.get(end + 1..).ok_or(())?.trim_start();
        if tail.is_empty() {
            break;
        }
        rest = tail.strip_prefix(',').ok_or(())?;
    }
    Ok(out)
}

fn parse_simple_domain(rest: &str) -> Result<Box<str>, ()> {
    let val = parse_no_comma(rest)?;
    if val.bytes().any(|b| b.is_ascii_whitespace()) {
        return Err(());
    }
    Ok(val)
}

fn parse_no_comma(rest: &str) -> Result<Box<str>, ()> {
    let val = rest.trim();
    if val.is_empty() || val.contains(',') {
        return Err(());
    }
    Ok(val.into())
}

/// 拆分 `载荷[,no-resolve][,src]`，拒绝不认识的附加标志。
fn parse_ip_parts(rest: &str) -> Result<(&str, bool, bool), ()> {
    let mut parts = rest.split(',');
    let payload = parts.next().ok_or(())?.trim();
    if payload.is_empty() {
        return Err(());
    }
    let mut no_resolve = false;
    let mut is_src = false;
    for flag in parts {
        let flag = flag.trim();
        if flag.eq_ignore_ascii_case("no-resolve") {
            no_resolve = true;
        } else if flag.eq_ignore_ascii_case("src") {
            is_src = true;
        } else {
            return Err(());
        }
    }
    Ok((payload, no_resolve, is_src))
}

fn parse_ports_list(rest: &str) -> Result<Vec<Ports>, ()> {
    let val = parse_no_comma(rest)?;
    let mut out = Vec::new();
    for part in val.split('/') {
        out.push(Ports::parse(part.trim()).ok_or(())?);
    }
    if out.is_empty() {
        return Err(());
    }
    Ok(out)
}

fn parse_slash_list(rest: &str) -> Result<Vec<Box<str>>, ()> {
    let val = parse_no_comma(rest)?;
    let mut out = Vec::new();
    for part in val.split('/') {
        let item = part.trim();
        if item.is_empty() {
            return Err(());
        }
        out.push(item.into());
    }
    if out.is_empty() {
        return Err(());
    }
    Ok(out)
}
