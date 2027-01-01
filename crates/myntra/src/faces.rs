//! 名字对照：界面说的是配置里原来的名字，核心里用的是整理过的。
//!
//! 管：两边互相找，还有每条规则原来的样子（界面要照原样显示）。
//! 规则可能有几十万条，所以挤在一块连续的文字里放。

use std::collections::HashMap;
use std::net::IpAddr;

use import::own::{GroupFace, LineFace, Own, RuleFace, Source};
use model::Aim;
use serde::Serialize;
use serde_json::{Map, Value};

/// 界面认得的两个固定去处。
pub const DIRECT: &str = "DIRECT";
pub const REFUSE: &str = "REJECT";

pub struct Line {
    pub name: Box<str>,
    pub source: Option<Box<str>>,
    pub raw: Map<String, Value>,
}

pub struct Faces {
    lines: Vec<Line>,
    pub groups: Vec<GroupFace>,
    pub sources: Vec<Source>,
    pub rules: Rules,
    /// 原来的名字对核心里的去处。
    aims: HashMap<Box<str>, Aim>,
    /// 核心里的名字对 `lines`、`groups` 的第几个。
    line_at: HashMap<Box<str>, usize>,
    group_at: HashMap<Box<str>, usize>,
}

impl Faces {
    pub fn new(own: &mut Own) -> Self {
        let mut aims = HashMap::from([
            (DIRECT.into(), Aim::Direct),
            (REFUSE.into(), Aim::Refuse),
            ("REJECT-DROP".into(), Aim::Refuse),
        ]);
        let groups = std::mem::take(&mut own.groups);
        let mut group_at = HashMap::new();
        for (at, face) in groups.iter().enumerate() {
            if let Aim::Group(name) = &face.aim {
                group_at.insert(name.clone(), at);
            }
            aims.entry(face.name.clone()).or_insert_with(|| face.aim.clone());
        }
        let mut line_at = HashMap::new();
        let mut lines = Vec::with_capacity(own.lines.len());
        for LineFace { name, aim, source, raw } in std::mem::take(&mut own.lines) {
            if let Aim::Line(name) = &aim {
                line_at.insert(name.clone(), lines.len());
            }
            aims.entry(name.clone()).or_insert(aim);
            lines.push(Line { name, source, raw });
        }
        let rules = Rules::pack(&std::mem::take(&mut own.rules));
        let sources = std::mem::take(&mut own.sources);
        Self { lines, groups, sources, rules, aims, line_at, group_at }
    }

    /// 界面说的名字指谁。没有就是没有，不猜。
    pub fn aim(&self, name: &str) -> Option<&Aim> {
        self.aims.get(name)
    }

    pub fn lines(&self) -> &[Line] {
        &self.lines
    }

    pub fn line(&self, name: &str) -> Option<&Line> {
        self.lines.get(*self.line_at.get(name)?)
    }

    pub fn group(&self, name: &str) -> Option<&GroupFace> {
        self.groups.get(*self.group_at.get(name)?)
    }

    /// 核心里的去处，界面上叫什么。
    pub fn name<'a>(&'a self, aim: &'a Aim) -> &'a str {
        match aim {
            Aim::Direct => DIRECT,
            Aim::Refuse => REFUSE,
            Aim::Line(name) => self.line(name).map_or(name, |l| &l.name),
            Aim::Group(name) => self.group(name).map_or(name, |g| &g.name),
        }
    }

    /// 这个去处是从哪份线路名单来的，没有就是空的。
    pub fn source(&self, aim: &Aim) -> &str {
        let Aim::Line(name) = aim else { return "" };
        self.line(name).and_then(|l| l.source.as_deref()).unwrap_or_default()
    }
}

/// 一条规则原来的三段：种类、内容、去处。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct RuleView<'a> {
    /// 原来是第几条。
    #[serde(skip)]
    pub at: usize,
    #[serde(rename = "type")]
    pub kind: &'a str,
    pub payload: &'a str,
    pub target: &'a str,
}

/// 挤在一起的规则。种类和去处来来回回就那几个，只存一份。
#[derive(Default)]
pub struct Rules {
    words: Vec<Box<str>>,
    text: Box<str>,
    /// 种类、去处在 `words` 里的第几个，内容到 `text` 的哪里为止。
    rows: Box<[(u16, u16, u32)]>,
    /// 核心里的每一条是从原来的第几条开始的。几条同样的合成一条时，它们挨在一起。
    starts: Box<[u32]>,
}

/// 一条连接拿来对规则的几样东西。
pub struct Clue<'a> {
    pub name: &'a str,
    pub addresses: &'a [IpAddr],
    pub program: &'a str,
}

impl Clue<'_> {
    /// 会合在一起的只有这几种。
    fn fits(&self, rule: RuleView<'_>) -> bool {
        let (name, want) = (self.name, rule.payload);
        match rule.kind {
            "Domain" => name.eq_ignore_ascii_case(want),
            // 写 `a.example`，它自己和 `x.a.example` 都算，`xa.example` 不算。
            "DomainSuffix" => {
                let tail = want.trim_start_matches('.');
                let cut =
                    name.len().checked_sub(tail.len()).and_then(|at| name.split_at_checked(at));
                cut.is_some_and(|(head, end)| {
                    end.eq_ignore_ascii_case(tail) && (head.is_empty() || head.ends_with('.'))
                })
            }
            "DomainKeyword" => name.to_ascii_lowercase().contains(&want.to_ascii_lowercase()),
            "IPCIDR" => {
                let (base, bits) = want.split_once('/').unwrap_or((want, "128"));
                let (Ok(base), Ok(bits)) = (base.parse(), bits.parse()) else { return false };
                self.addresses.iter().any(|ip| within(*ip, base, bits))
            }
            "ProcessName" => self.program.eq_ignore_ascii_case(want),
            _ => false,
        }
    }
}

fn within(ip: IpAddr, base: IpAddr, bits: u32) -> bool {
    match (ip, base) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            (u32::from(a) ^ u32::from(b)).leading_zeros() >= bits.min(32)
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            (u128::from(a) ^ u128::from(b)).leading_zeros() >= bits.min(128)
        }
        _ => false,
    }
}

impl Rules {
    fn pack(rules: &[RuleFace]) -> Self {
        let mut at = HashMap::new();
        let mut words: Vec<Box<str>> = Vec::new();
        let mut word = |text: &str| {
            *at.entry(text.to_owned()).or_insert_with(|| {
                words.push(text.into());
                u16::try_from(words.len() - 1).unwrap_or(u16::MAX)
            })
        };
        let mut text = String::new();
        let mut rows = Vec::with_capacity(rules.len());
        let mut starts = Vec::new();
        for RuleFace { at, kind, payload, target } in rules {
            if usize::try_from(*at).is_ok_and(|at| at >= starts.len()) {
                starts.push(u32::try_from(rows.len()).unwrap_or(u32::MAX));
            }
            text.push_str(payload);
            let end = u32::try_from(text.len()).unwrap_or(u32::MAX);
            rows.push((word(shown(kind)), word(target), end));
        }
        Self { words, text: text.into(), rows: rows.into(), starts: starts.into() }
    }

    pub fn get(&self, at: usize) -> Option<RuleView<'_>> {
        let (kind, target, end) = *self.rows.get(at)?;
        let start = at.checked_sub(1).and_then(|b| self.rows.get(b)).map_or(0, |row| row.2);
        let word = |at: u16| self.words.get(usize::from(at)).map_or("", |w| &**w);
        let payload = self.text.get(start as usize..end as usize).unwrap_or_default();
        Some(RuleView { at, kind: word(kind), payload, target: word(target) })
    }

    /// 核心说是它的第几条对上的，原来是哪一条。认不出就说是合在一起的第一条。
    pub fn hit(&self, rule: u32, clue: &Clue<'_>) -> Option<RuleView<'_>> {
        let rule = usize::try_from(rule).ok()?;
        let from = *self.starts.get(rule)? as usize;
        let to = self.starts.get(rule + 1).map_or(self.rows.len(), |to| *to as usize);
        let fits = |r: &RuleView<'_>| to - from == 1 || clue.fits(*r);
        (from..to).filter_map(|at| self.get(at)).find(fits).or_else(|| self.get(from))
    }

    pub fn iter(&self) -> impl Iterator<Item = RuleView<'_>> {
        (0..self.rows.len()).filter_map(|at| self.get(at))
    }
}

/// 规则种类在界面上的叫法。
fn shown(kind: &str) -> &str {
    match kind {
        "DOMAIN" => "Domain",
        "DOMAIN-SUFFIX" => "DomainSuffix",
        "DOMAIN-KEYWORD" => "DomainKeyword",
        "DOMAIN-REGEX" => "DomainRegex",
        "DOMAIN-WILDCARD" => "DomainWildcard",
        "GEOSITE" => "GeoSite",
        "GEOIP" => "GeoIP",
        "SRC-GEOIP" => "SrcGeoIP",
        "IP-CIDR" | "IP-CIDR6" => "IPCIDR",
        "SRC-IP-CIDR" => "SrcIPCIDR",
        "IP-SUFFIX" => "IPSuffix",
        "SRC-IP-SUFFIX" => "SrcIPSuffix",
        "IP-ASN" => "IPASN",
        "SRC-IP-ASN" => "SrcIPASN",
        "SRC-PORT" => "SrcPort",
        "DST-PORT" => "DstPort",
        "IN-PORT" => "InPort",
        "IN-TYPE" => "InType",
        "IN-USER" => "InUser",
        "IN-NAME" => "InName",
        "PROCESS-NAME" => "ProcessName",
        "PROCESS-PATH" => "ProcessPath",
        "PROCESS-NAME-REGEX" => "ProcessNameRegex",
        "PROCESS-PATH-REGEX" => "ProcessPathRegex",
        "PROCESS-NAME-WILDCARD" => "ProcessNameWildcard",
        "PROCESS-PATH-WILDCARD" => "ProcessPathWildcard",
        "NETWORK" => "Network",
        "RULE-SET" => "RuleSet",
        "SUB-RULE" => "SubRules",
        "MATCH" => "Match",
        other => other,
    }
}

/// 线路协议在界面上的叫法。
pub fn shown_kind(kind: &str) -> &str {
    match kind {
        "ss" => "Shadowsocks",
        "vmess" => "Vmess",
        "vless" => "Vless",
        "trojan" => "Trojan",
        "hysteria2" | "hy2" => "Hysteria2",
        "naive" => "Naive",
        "wireguard" => "WireGuard",
        "http" => "Http",
        "socks5" => "Socks5",
        "2simple" => "2Simple",
        "direct" => "Direct",
        "reject" => "Reject",
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packed_rules_come_back_the_same() {
        let face = |at, kind: &str, payload: &str, target: &str| RuleFace {
            at,
            kind: kind.into(),
            payload: payload.into(),
            target: target.into(),
        };
        let rules = Rules::pack(&[
            face(0, "DOMAIN-SUFFIX", "a.example", "选择"),
            face(0, "DOMAIN-SUFFIX", "b.example", "选择"),
            face(1, "RULE-SET", "名单", "DIRECT"),
            face(2, "IP-CIDR", "192.0.2.0/25", "DIRECT"),
            face(2, "IP-CIDR6", "2001:db8::/32", "DIRECT"),
            face(3, "MATCH", "", "选择"),
        ]);
        let all: Vec<_> = rules.iter().map(|r| (r.kind, r.payload, r.target)).collect();
        let want = [
            ("DomainSuffix", "a.example", "选择"),
            ("DomainSuffix", "b.example", "选择"),
            ("RuleSet", "名单", "DIRECT"),
            ("IPCIDR", "192.0.2.0/25", "DIRECT"),
            ("IPCIDR", "2001:db8::/32", "DIRECT"),
            ("Match", "", "选择"),
        ];
        assert_eq!(all, want);
        assert_eq!(rules.get(6), None);
        let hit = |rule, name, ip: &str| {
            let addresses: Vec<_> = ip.parse().into_iter().collect();
            rules.hit(rule, &Clue { name, addresses: &addresses, program: "" }).map(|r| r.at)
        };
        assert_eq!(hit(0, "x.B.example", ""), Some(1));
        assert_eq!(hit(0, "b.example", ""), Some(1));
        assert_eq!(hit(0, "xb.example", ""), Some(0));
        assert_eq!(hit(1, "", ""), Some(2));
        assert_eq!(hit(2, "", "2001:db8::1"), Some(4));
        assert_eq!(hit(2, "", "192.0.2.127"), Some(3));
        assert_eq!(hit(3, "", ""), Some(5));
        assert_eq!(hit(4, "", ""), None);
    }
}
