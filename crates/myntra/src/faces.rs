//! 名字对照：界面说的是配置里原来的名字，核心里用的是整理过的。
//!
//! 管：两边互相找，还有每条规则原来的样子（界面要照原样显示）。

use std::collections::HashMap;
use std::net::IpAddr;

use import::own::{GroupFace, LineFace, Own, RuleFace, RuleFaces, Source};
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
        let rules = Rules(std::mem::take(&mut own.rules));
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

/// 全部规则原来的样子，种类换成界面上的叫法。
#[derive(Default)]
pub struct Rules(RuleFaces);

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
    pub fn get(&self, at: usize) -> Option<RuleView<'_>> {
        let RuleFace { kind, payload, target, .. } = self.0.get(at)?;
        Some(RuleView { at, kind: shown(kind), payload, target })
    }

    /// 核心说是它的第几条对上的，原来是哪一条。认不出就说是合在一起的第一条。
    pub fn hit(&self, rule: u32, clue: &Clue<'_>) -> Option<RuleView<'_>> {
        let mut rows = self.0.rows_of(usize::try_from(rule).ok()?)?;
        let (first, alone) = (rows.start, rows.len() == 1);
        let fits = |r: &RuleView<'_>| alone || clue.fits(*r);
        rows.find_map(|at| self.get(at).filter(fits)).or_else(|| self.get(first))
    }

    pub fn iter(&self) -> impl Iterator<Item = RuleView<'_>> {
        (0..self.0.len()).filter_map(|at| self.get(at))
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
        let mut faces = RuleFaces::default();
        faces.push(("DOMAIN-SUFFIX", "a.example", "选择"), false);
        faces.push(("DOMAIN-SUFFIX", "b.example", "选择"), true);
        faces.push(("RULE-SET", "名单", "DIRECT"), false);
        faces.push(("IP-CIDR", "192.0.2.0/25", "DIRECT"), false);
        faces.push(("IP-CIDR6", "2001:db8::/32", "DIRECT"), true);
        faces.push(("MATCH", "", "选择"), false);
        let rules = Rules(faces.finish());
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
