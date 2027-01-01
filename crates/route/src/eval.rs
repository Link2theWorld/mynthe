//! 编译后条件树的运行时求值（四值逻辑：`Hit`、`Miss`、缺地址/程序、规则集未取到）。
//!
//! 管：`Cond` 节点定义、`All`/`Either`/`Not` 四值合并、`Rules::next` 单条规则求值，
//! 以及 `Book::names` 与 `Book::addresses` 的零分配求值。
//! 不管：规则编译（在 `compile`）、文件读写。

use std::cell::Cell;
use std::net::IpAddr;
use std::sync::Arc;

use maxminddb::Reader;
use model::{Ports, Program, Transport};
use regex::RegexSet;

use crate::Facts;
use crate::address::{AddressSet, IpTail, lan_addresses};
use crate::domain::DomainSet;
use crate::geo::{lookup_asn, matches_country_mmdb};
use crate::set::{MixedSet, SetPayload, SetSlot};

/// 单个条件的求值结果：对得上、对不上、缺程序、缺地址、规则集未取到。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Verdict {
    Hit,
    Miss,
    NeedProgram,
    NeedAddress,
    SetMissing,
}

pub(crate) struct MmdbCountry {
    pub(crate) reader: Arc<Reader<Vec<u8>>>,
    pub(crate) wanted: Box<[Box<str>]>,
}

/// 国家地区匹配器：优先查 `LAN` 内网表，再查 `geoip.dat` 区间或 mmdb。
pub(crate) struct CountryCheck {
    pub(crate) lan: bool,
    pub(crate) dat_sets: Box<[Arc<AddressSet>]>,
    pub(crate) mmdb: Option<MmdbCountry>,
}

impl CountryCheck {
    fn matches(&self, ip: IpAddr) -> bool {
        if self.lan && lan_addresses().contains(ip) {
            return true;
        }
        if self.dat_sets.iter().any(|set| set.contains(ip)) {
            return true;
        }
        if let Some(mmdb) = &self.mmdb
            && matches_country_mmdb(&mmdb.reader, ip, &mmdb.wanted)
        {
            return true;
        }
        false
    }
}

pub(crate) struct AsnCheck {
    pub(crate) reader: Arc<Reader<Vec<u8>>>,
    pub(crate) asns: Box<[u32]>,
}

impl AsnCheck {
    fn matches(&self, ip: IpAddr) -> bool {
        lookup_asn(&self.reader, ip).is_some_and(|asn| self.asns.binary_search(&asn).is_ok())
    }
}

/// 编译后的条件节点。
pub(crate) enum Cond {
    Always,
    Never,
    Domain(DomainSet),
    Site(Box<[Arc<DomainSet>]>),
    TargetAddress {
        set: AddressSet,
        no_resolve: bool,
    },
    TargetTail {
        tails: Box<[IpTail]>,
        no_resolve: bool,
    },
    TargetCountry {
        check: CountryCheck,
        no_resolve: bool,
    },
    TargetAsn {
        check: AsnCheck,
        no_resolve: bool,
    },
    FromAddress(AddressSet),
    FromTail(Box<[IpTail]>),
    FromCountry(CountryCheck),
    FromAsn(AsnCheck),
    FromPort(Box<[Ports]>),
    Entry(Box<[Box<str>]>),
    EntryPort(Box<[Ports]>),
    EntryKind(Box<[Box<str>]>),
    EntryUser(Box<[Box<str>]>),
    /// 程序名精确匹配（Windows 不分大小写，其余系统区分），区别于下方正则的子串匹配。
    Program(Box<[Box<str>]>),
    /// 程序完整路径精确匹配（Windows 不分大小写，其余系统区分）。
    ProgramPath(Box<[Box<str>]>),
    /// 程序名正则匹配：只要在程序名里找到匹配的一段就算对上（`RegexSet::is_match`），
    /// 而 `Program` 要求整个程序名完全相等。
    ProgramPattern(Box<[RegexSet]>),
    /// 程序完整路径正则匹配：在路径里找到匹配的一段就算对上，
    /// 而 `ProgramPath` 要求整个路径完全相等。
    ProgramPathPattern(Box<[RegexSet]>),
    UserId(Box<[u32]>),
    Port(Box<[Ports]>),
    Transport(Transport),
    Set(Box<[Arc<SetSlot>]>),
    FromSet(Box<[Arc<SetSlot>]>),
    All(Box<[Cond]>),
    Either(Box<[Cond]>),
    Not(Box<Cond>),
    /// 里面的不为它查地址。
    Known(Box<Cond>),
}

/// 要看地址时怎么办。
///
/// 条件从前往后看，真看到要地址的那个才去查。查回来以后这一条从头再看，
/// 排在它前面的那些得装作还不知道地址，不然和“边看边查”的结果不一样。
#[derive(Clone, Copy)]
pub(crate) struct Ask<'a> {
    allowed: bool,
    hidden: &'a Cell<bool>,
}

/// 一条编译完成的顶层规则。去哪里另外放着。
pub(crate) struct CompiledRule {
    pub(crate) cond: Cond,
    pub(crate) look_up: bool,
}

impl CompiledRule {
    /// `at` 是这一条的序号。
    pub(crate) fn eval(&self, facts: &Facts<'_>, at: u32) -> Verdict {
        let hidden = Cell::new(facts.asked_at == Some(at));
        self.cond.eval(facts, Ask { allowed: self.look_up, hidden: &hidden })
    }
}

impl Cond {
    pub(crate) fn eval(&self, facts: &Facts<'_>, ask: Ask<'_>) -> Verdict {
        match self {
            Self::Always => Verdict::Hit,
            Self::Never => Verdict::Miss,
            Self::Domain(set) => match facts.host {
                model::Host::Name(name) if set.matches(name) => Verdict::Hit,
                _ => Verdict::Miss,
            },
            Self::Site(sets) => match facts.host {
                model::Host::Name(name) if sets.iter().any(|s| s.matches(name)) => Verdict::Hit,
                _ => Verdict::Miss,
            },
            Self::TargetAddress { set, no_resolve } => {
                eval_target_ip(facts, ask.unless(*no_resolve), |ip| set.contains(ip))
            }
            Self::TargetTail { tails, no_resolve } => {
                eval_target_ip(facts, ask.unless(*no_resolve), |ip| {
                    tails.iter().any(|t| t.matches(ip))
                })
            }
            Self::TargetCountry { check, no_resolve } => {
                eval_target_ip(facts, ask.unless(*no_resolve), |ip| check.matches(ip))
            }
            Self::TargetAsn { check, no_resolve } => {
                eval_target_ip(facts, ask.unless(*no_resolve), |ip| check.matches(ip))
            }
            Self::FromAddress(set) => from_hit(facts.from.is_some_and(|a| set.contains(a.ip()))),
            Self::FromTail(tails) => {
                from_hit(facts.from.is_some_and(|a| tails.iter().any(|t| t.matches(a.ip()))))
            }
            Self::FromCountry(check) => from_hit(facts.from.is_some_and(|a| check.matches(a.ip()))),
            Self::FromAsn(check) => from_hit(facts.from.is_some_and(|a| check.matches(a.ip()))),
            Self::FromPort(ports) => {
                from_hit(facts.from.is_some_and(|a| ports.iter().any(|p| p.contains(a.port()))))
            }
            Self::Entry(names) => from_hit(names.iter().any(|n| &**n == facts.entry.name)),
            Self::EntryPort(ports) => from_hit(ports.iter().any(|p| p.contains(facts.entry.port))),
            Self::EntryKind(kinds) => {
                from_hit(kinds.iter().any(|k| k.eq_ignore_ascii_case(facts.entry.kind)))
            }
            Self::EntryUser(users) => from_hit(users.iter().any(|u| &**u == facts.entry.user)),
            Self::Program(names) => {
                eval_program(facts.program, |p| match_program_str(names, p.name()))
            }
            Self::ProgramPath(paths) => {
                eval_program(facts.program, |p| match_program_str(paths, &p.path))
            }
            Self::ProgramPattern(sets) => {
                eval_program(facts.program, |p| sets.iter().any(|s| s.is_match(p.name())))
            }
            Self::ProgramPathPattern(sets) => {
                eval_program(facts.program, |p| sets.iter().any(|s| s.is_match(&p.path)))
            }
            Self::UserId(uids) => eval_program(facts.program, |p| {
                p.user.is_some_and(|u| uids.binary_search(&u).is_ok())
            }),
            Self::Port(ports) => from_hit(ports.iter().any(|p| p.contains(facts.port))),
            Self::Transport(t) => from_hit(facts.transport == *t),
            Self::Set(slots) => eval_sets(slots, facts, ask),
            Self::FromSet(slots) => eval_from_sets(slots, facts),
            Self::All(items) => eval_all(items, |c| c.eval(facts, ask)),
            Self::Either(items) => eval_either(items, |c| c.eval(facts, ask)),
            Self::Not(inner) => combine_not(inner.eval(facts, ask)),
            Self::Known(inner) => inner.eval(facts, ask.unless(true)),
        }
    }

    /// 供 `Book::names` 使用的零分配纯域名求值。
    pub(crate) fn eval_name(&self, name: &str) -> Verdict {
        match self {
            Self::Always => Verdict::Hit,
            Self::Never => Verdict::Miss,
            Self::Domain(set) => from_hit(set.matches(name)),
            Self::Site(sets) => from_hit(sets.iter().any(|s| s.matches(name))),
            Self::Set(slots) => eval_either(slots, |slot| match slot.snapshot() {
                None => Verdict::SetMissing,
                Some(data) => match &data.payload {
                    SetPayload::Names(set) => from_hit(set.matches(name)),
                    _ => Verdict::Miss,
                },
            }),
            Self::All(items) => eval_all(items, |c| c.eval_name(name)),
            Self::Either(items) => eval_either(items, |c| c.eval_name(name)),
            Self::Not(inner) => combine_not(inner.eval_name(name)),
            Self::Known(inner) => inner.eval_name(name),
            _ => Verdict::Miss,
        }
    }

    /// 供 `Book::addresses` 与 `FromSet`（混合规则集内嵌地址项）使用的纯地址求值。
    pub(crate) fn eval_addr(&self, ip: IpAddr) -> Verdict {
        match self {
            Self::Always => Verdict::Hit,
            Self::Never => Verdict::Miss,
            Self::TargetAddress { set, .. } => from_hit(set.contains(ip)),
            Self::TargetTail { tails, .. } => from_hit(tails.iter().any(|t| t.matches(ip))),
            Self::TargetCountry { check, .. } => from_hit(check.matches(ip)),
            Self::TargetAsn { check, .. } => from_hit(check.matches(ip)),
            Self::Set(slots) => eval_either(slots, |slot| match slot.snapshot() {
                None => Verdict::SetMissing,
                Some(data) => match &data.payload {
                    SetPayload::Addresses(set) => from_hit(set.contains(ip)),
                    _ => Verdict::Miss,
                },
            }),
            Self::All(items) => eval_all(items, |c| c.eval_addr(ip)),
            Self::Either(items) => eval_either(items, |c| c.eval_addr(ip)),
            Self::Not(inner) => combine_not(inner.eval_addr(ip)),
            Self::Known(inner) => inner.eval_addr(ip),
            _ => Verdict::Miss,
        }
    }

    /// 用没用到规则集：没取到的时候它会答“还不知道”。
    pub(crate) fn uses_sets(&self) -> bool {
        match self {
            Self::Set(_) | Self::FromSet(_) => true,
            Self::All(items) | Self::Either(items) => items.iter().any(Self::uses_sets),
            Self::Not(inner) | Self::Known(inner) => inner.uses_sets(),
            _ => false,
        }
    }
}

fn from_hit(hit: bool) -> Verdict {
    if hit { Verdict::Hit } else { Verdict::Miss }
}

/// 域名查到好几个地址时拿哪些去对规则：有 IPv4 的只看 IPv4，和别的核心一样。
/// 订阅里的地址规则都是照这样写的；两种都看的话，同一份订阅会走到不同的地方去。
pub(crate) fn judged(found: &[IpAddr]) -> impl Iterator<Item = IpAddr> {
    let v4 = found.iter().any(IpAddr::is_ipv4);
    found.iter().copied().filter(move |ip| !v4 || ip.is_ipv4())
}

impl Ask<'_> {
    fn unless(self, no: bool) -> Self {
        Self { allowed: self.allowed && !no, ..self }
    }
}

fn eval_target_ip(facts: &Facts<'_>, ask: Ask<'_>, pred: impl Fn(IpAddr) -> bool) -> Verdict {
    if let Some(ip) = facts.host.ip() {
        return from_hit(pred(ip));
    }
    if ask.allowed {
        ask.hidden.set(false);
    }
    match facts.addresses {
        Some(found) if !ask.hidden.get() => from_hit(judged(found).any(pred)),
        None if ask.allowed => Verdict::NeedAddress,
        _ => Verdict::Miss,
    }
}

fn eval_program(program: Option<Option<&Program>>, pred: impl Fn(&Program) -> bool) -> Verdict {
    match program {
        None => Verdict::NeedProgram,
        Some(None) => Verdict::Miss,
        Some(Some(prog)) => from_hit(pred(prog)),
    }
}

fn match_program_str(patterns: &[Box<str>], actual: &str) -> bool {
    if cfg!(windows) {
        patterns.iter().any(|p| p.eq_ignore_ascii_case(actual))
    } else {
        patterns.iter().any(|p| &**p == actual)
    }
}

fn eval_sets(slots: &[Arc<SetSlot>], facts: &Facts<'_>, ask: Ask<'_>) -> Verdict {
    eval_either(slots, |slot| {
        let Some(data) = slot.snapshot() else {
            return Verdict::SetMissing;
        };
        match &data.payload {
            SetPayload::Names(set) => match facts.host {
                model::Host::Name(name) if set.matches(name) => Verdict::Hit,
                _ => Verdict::Miss,
            },
            SetPayload::Addresses(set) => eval_target_ip(facts, ask, |ip| set.contains(ip)),
            SetPayload::Mixed(mixed) => eval_mixed(mixed, facts, ask),
        }
    })
}

fn eval_from_sets(slots: &[Arc<SetSlot>], facts: &Facts<'_>) -> Verdict {
    let Some(from) = facts.from else {
        return Verdict::Miss;
    };
    let ip = from.ip();
    eval_either(slots, |slot| {
        let Some(data) = slot.snapshot() else {
            return Verdict::SetMissing;
        };
        match &data.payload {
            SetPayload::Addresses(set) => from_hit(set.contains(ip)),
            SetPayload::Mixed(mixed) => from_hit(mixed_matches_ip(mixed, ip)),
            SetPayload::Names(_) => Verdict::Miss,
        }
    })
}

fn eval_mixed(mixed: &MixedSet, facts: &Facts<'_>, ask: Ask<'_>) -> Verdict {
    if let model::Host::Name(name) = facts.host
        && mixed.domains.matches(name)
    {
        return Verdict::Hit;
    }
    if let Some(from) = facts.from
        && mixed.src_ips.contains(from.ip())
    {
        return Verdict::Hit;
    }
    if !mixed.ips_no_resolve.is_empty()
        && eval_target_ip(facts, ask.unless(true), |ip| mixed.ips_no_resolve.contains(ip))
            == Verdict::Hit
    {
        return Verdict::Hit;
    }
    let ip_verdict = if mixed.ips_resolve.is_empty() {
        Verdict::Miss
    } else {
        eval_target_ip(facts, ask, |ip| mixed.ips_resolve.contains(ip))
    };
    if ip_verdict == Verdict::Hit {
        return Verdict::Hit;
    }
    let extra_verdict = eval_either(&mixed.extra, |c| c.eval(facts, ask));
    if extra_verdict == Verdict::Hit {
        return Verdict::Hit;
    }
    merge_uncertain(extra_verdict, ip_verdict)
}

fn mixed_matches_ip(mixed: &MixedSet, ip: IpAddr) -> bool {
    if mixed.ips_resolve.contains(ip) || mixed.ips_no_resolve.contains(ip) {
        return true;
    }
    mixed.extra.iter().any(|c| c.eval_addr(ip) == Verdict::Hit)
}

/// `All` 的四值真值表：任一项 `Miss` 立刻返回 `Miss`；看到缺地址的就停下去查；
/// 否则若存在缺失项则报缺（先报 `NeedProgram`，再报 `SetMissing`），全为 `Hit` 才返回 `Hit`。
fn eval_all<T>(items: &[T], mut f: impl FnMut(&T) -> Verdict) -> Verdict {
    let mut pending = Verdict::Hit;
    for item in items {
        match f(item) {
            Verdict::Miss => return Verdict::Miss,
            Verdict::Hit => {}
            Verdict::NeedAddress => return merge_uncertain(pending, Verdict::NeedAddress),
            other => pending = merge_uncertain(pending, other),
        }
    }
    pending
}

/// `Either` 的四值真值表：任一项 `Hit` 立刻返回 `Hit`；看到缺地址的就停下去查；
/// 否则若存在缺失项则报缺，全为 `Miss` 才返回 `Miss`。
fn eval_either<T>(items: &[T], mut f: impl FnMut(&T) -> Verdict) -> Verdict {
    let mut pending = Verdict::Miss;
    for item in items {
        match f(item) {
            Verdict::Hit => return Verdict::Hit,
            Verdict::Miss => {}
            Verdict::NeedAddress => return merge_uncertain(pending, Verdict::NeedAddress),
            other => pending = merge_uncertain(pending, other),
        }
    }
    pending
}

/// 合并两种不确定的结果：先问本机程序（无需联网），再问域名地址，最后报规则集缺失。
/// 可解决的缺失优先于不可解决的 `SetMissing`，以防在 `All`/`Either` 里误判。
fn merge_uncertain(a: Verdict, b: Verdict) -> Verdict {
    let rank = |v: Verdict| match v {
        Verdict::NeedProgram => 3,
        Verdict::NeedAddress => 2,
        Verdict::SetMissing => 1,
        Verdict::Hit | Verdict::Miss => 0,
    };
    if rank(b) > rank(a) { b } else { a }
}

fn combine_not(v: Verdict) -> Verdict {
    match v {
        Verdict::Hit => Verdict::Miss,
        Verdict::Miss => Verdict::Hit,
        other => other,
    }
}
