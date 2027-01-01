//! 给网页接口留着的省内存规则表。
//!
//! 管：把计划里的 `Rule<Aim>` 压成一块连续文字加下标表，给 `/rules` 和 `/connections` 查。
//! 不管：规则匹配（在 `route`），也不负责决定要不要留这份表（由 `Desk` 在开网页接口时留）。

use std::collections::HashMap;
use std::fmt::Write;

use model::{Aim, Rule, Transport, When};

/// 组合规则最多展开几层，防止极端嵌套把栈撑爆。
const MAX_DEPTH: usize = 16;

/// 规则的种类，1 字节存下标表，2 万条规则总占用不到 1 MB。
#[repr(u8)]
#[derive(Clone, Copy)]
enum Kind {
    Match,
    Domain,
    DomainSuffix,
    DomainKeyword,
    DomainWildcard,
    DomainRegex,
    Geosite,
    IpCidr,
    IpCidr6,
    IpSuffix,
    Geoip,
    IpAsn,
    SrcIpCidr,
    SrcIpSuffix,
    SrcGeoip,
    SrcIpAsn,
    SrcPort,
    InName,
    InPort,
    InType,
    InUser,
    ProcessName,
    ProcessPath,
    ProcessNameRegex,
    ProcessPathRegex,
    Uid,
    DstPort,
    Network,
    RuleSet,
    SrcRuleSet,
    And,
    Or,
    Not,
    /// 认不出来的。
    Unknown,
}

impl Kind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Match => "MATCH",
            Self::Domain => "DOMAIN",
            Self::DomainSuffix => "DOMAIN-SUFFIX",
            Self::DomainKeyword => "DOMAIN-KEYWORD",
            Self::DomainWildcard => "DOMAIN-WILDCARD",
            Self::DomainRegex => "DOMAIN-REGEX",
            Self::Geosite => "GEOSITE",
            Self::IpCidr => "IP-CIDR",
            Self::IpCidr6 => "IP-CIDR6",
            Self::IpSuffix => "IP-SUFFIX",
            Self::Geoip => "GEOIP",
            Self::IpAsn => "IP-ASN",
            Self::SrcIpCidr => "SRC-IP-CIDR",
            Self::SrcIpSuffix => "SRC-IP-SUFFIX",
            Self::SrcGeoip => "SRC-GEOIP",
            Self::SrcIpAsn => "SRC-IP-ASN",
            Self::SrcPort => "SRC-PORT",
            Self::InName => "IN-NAME",
            Self::InPort => "IN-PORT",
            Self::InType => "IN-TYPE",
            Self::InUser => "IN-USER",
            Self::ProcessName => "PROCESS-NAME",
            Self::ProcessPath => "PROCESS-PATH",
            Self::ProcessNameRegex => "PROCESS-NAME-REGEX",
            Self::ProcessPathRegex => "PROCESS-PATH-REGEX",
            Self::Uid => "UID",
            Self::DstPort => "DST-PORT",
            Self::Network => "NETWORK",
            Self::RuleSet => "RULE-SET",
            Self::SrcRuleSet => "SRC-RULE-SET",
            Self::And => "AND",
            Self::Or => "OR",
            Self::Not => "NOT",
            Self::Unknown => "UNKNOWN",
        }
    }
}

/// 一条规则在表里的索引，占 16 字节。
#[derive(Clone, Copy)]
struct Entry {
    start: u32,
    len: u32,
    target: u32,
    kind: Kind,
}

/// 对外借出的一条规则，不新分配内存。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuleView<'a> {
    pub kind: &'static str,
    pub payload: &'a str,
    pub proxy: &'a str,
}

/// 压缩后的只读规则表。
pub struct RuleTable {
    text: Box<str>,
    targets: Box<[Box<str>]>,
    entries: Box<[Entry]>,
}

impl RuleTable {
    pub fn build(rules: &[Rule<Aim>]) -> Self {
        let mut text = String::new();
        let mut target_ids: HashMap<Box<str>, u32> = HashMap::new();
        let mut targets: Vec<Box<str>> = Vec::new();
        let mut entries = Vec::with_capacity(rules.len());
        for rule in rules {
            let start = text.len();
            let kind = write_when(&rule.when, &mut text, 0);
            let len = text.len().saturating_sub(start);
            let proxy = aim_name(&rule.to);
            let target = intern_target(proxy, &mut target_ids, &mut targets);
            let (start, len) = (u32::try_from(start).unwrap_or(0), u32::try_from(len).unwrap_or(0));
            entries.push(Entry { start, len, target, kind });
        }
        Self {
            text: text.into_boxed_str(),
            targets: targets.into_boxed_slice(),
            entries: entries.into_boxed_slice(),
        }
    }

    pub fn get(&self, index: u32) -> Option<RuleView<'_>> {
        let entry = self.entries.get(usize::try_from(index).ok()?)?;
        let start = entry.start as usize;
        let end = start.checked_add(entry.len as usize)?;
        let payload = self.text.get(start..end).unwrap_or("");
        let proxy = self.targets.get(entry.target as usize).map_or("", Box::as_ref);
        Some(RuleView { kind: entry.kind.as_str(), payload, proxy })
    }

    pub fn iter(&self) -> impl Iterator<Item = RuleView<'_>> {
        self.entries.iter().map(|entry| {
            let start = entry.start as usize;
            let end = start.saturating_add(entry.len as usize);
            let payload = self.text.get(start..end).unwrap_or("");
            let proxy = self.targets.get(entry.target as usize).map_or("", Box::as_ref);
            RuleView { kind: entry.kind.as_str(), payload, proxy }
        })
    }

    /// 估算整张表在堆上占用的字节数，给内存测试用。
    #[cfg(test)]
    pub fn bytes(&self) -> usize {
        let targets: usize = self.targets.iter().map(|t| t.len()).sum();
        self.text.len()
            + targets
            + self.targets.len() * std::mem::size_of::<Box<str>>()
            + self.entries.len() * std::mem::size_of::<Entry>()
    }
}

pub(crate) fn aim_name(aim: &Aim) -> &str {
    match aim {
        Aim::Direct => "DIRECT",
        Aim::Refuse => "REJECT",
        Aim::Line(name) | Aim::Group(name) => name,
    }
}

fn intern_target(name: &str, ids: &mut HashMap<Box<str>, u32>, list: &mut Vec<Box<str>>) -> u32 {
    if let Some(&id) = ids.get(name) {
        return id;
    }
    let id = u32::try_from(list.len()).unwrap_or(0);
    let owned: Box<str> = name.into();
    ids.insert(owned.clone(), id);
    list.push(owned);
    id
}

fn list<T: std::fmt::Display>(kind: Kind, items: &[T], out: &mut String) -> Kind {
    for (i, item) in items.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let _ = write!(out, "{item}");
    }
    kind
}

fn write_nested(items: &[When], out: &mut String, depth: usize) {
    out.push('(');
    for (i, sub) in items.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push('(');
        let mut inner = String::new();
        let kind = write_when(sub, &mut inner, depth + 1);
        out.push_str(kind.as_str());
        if !inner.is_empty() {
            out.push(',');
            out.push_str(&inner);
        }
        out.push(')');
    }
    out.push(')');
}

fn write_when(when: &When, out: &mut String, depth: usize) -> Kind {
    if depth >= MAX_DEPTH {
        return Kind::Match;
    }
    match when {
        When::Always => Kind::Match,
        When::Unsure => Kind::Unknown,
        When::Name(v) => list(Kind::Domain, v, out),
        When::Suffix(v) => list(Kind::DomainSuffix, v, out),
        When::Keyword(v) => list(Kind::DomainKeyword, v, out),
        When::Wildcard(v) => list(Kind::DomainWildcard, v, out),
        When::Pattern(v) => list(Kind::DomainRegex, v, out),
        When::Site(v) => list(Kind::Geosite, v, out),
        When::Address(v) => {
            let v6 = !v.is_empty() && v.iter().all(|s| s.contains(':'));
            list(if v6 { Kind::IpCidr6 } else { Kind::IpCidr }, v, out)
        }
        When::AddressTail(v) => list(Kind::IpSuffix, v, out),
        When::Country(v) => list(Kind::Geoip, v, out),
        When::Asn(v) => list(Kind::IpAsn, v, out),
        When::From(v) => list(Kind::SrcIpCidr, v, out),
        When::FromTail(v) => list(Kind::SrcIpSuffix, v, out),
        When::FromCountry(v) => list(Kind::SrcGeoip, v, out),
        When::FromAsn(v) => list(Kind::SrcIpAsn, v, out),
        When::FromPort(v) => list(Kind::SrcPort, v, out),
        When::Entry(v) => list(Kind::InName, v, out),
        When::EntryPort(v) => list(Kind::InPort, v, out),
        When::EntryKind(v) => list(Kind::InType, v, out),
        When::EntryUser(v) => list(Kind::InUser, v, out),
        When::Program(v) => list(Kind::ProcessName, v, out),
        When::ProgramPath(v) => list(Kind::ProcessPath, v, out),
        When::ProgramPattern(v) => list(Kind::ProcessNameRegex, v, out),
        When::ProgramPathPattern(v) => list(Kind::ProcessPathRegex, v, out),
        When::UserId(v) => list(Kind::Uid, v, out),
        When::Port(v) => list(Kind::DstPort, v, out),
        When::Transport(t) => {
            out.push_str(match t {
                Transport::Tcp => "tcp",
                Transport::Udp => "udp",
            });
            Kind::Network
        }
        When::Set(v) => list(Kind::RuleSet, v, out),
        When::FromSet(v) => list(Kind::SrcRuleSet, v, out),
        When::All(v) => {
            write_nested(v, out, depth);
            Kind::And
        }
        When::Either(v) => {
            write_nested(v, out, depth);
            Kind::Or
        }
        When::Not(v) => {
            write_nested(std::slice::from_ref(v), out, depth);
            Kind::Not
        }
        When::Known(v) => write_when(v, out, depth + 1),
    }
}
