//! 分流规则。
//!
//! 管：把计划里的规则编译成好查的样子，看一条连接该往哪里走；地区数据和规则集文件的读取。
//! 不管：查域名、查是哪个程序、选组里的哪条线路、下载规则集（那些在 `run`）。
//!
//! 这里不联网也不等待。需要地址或程序才能往下判断时，把缺什么告诉 `run`，
//! `run` 查到以后接着从那一条往下看，这样一个域名只查一次。

mod address;
mod clash;
mod compile;
mod domain;
mod eval;
mod fuzz;
mod geo;
mod geodat;
mod index;
mod mrs;
mod needs;
mod pack;
#[cfg(test)]
mod same;
mod set;
#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use model::{Geo, Host, Program, Rule, SetSpec, To, Transport, When};

use crate::compile::{compile_addresses, compile_names, compile_rules};
use crate::eval::{CompiledRule, Verdict};
use crate::geo::GeoStore;
use crate::index::Index;
use crate::set::SetSlot;

pub use crate::fuzz::{FUZZ, Fuzz};
pub use crate::geo::GeoKind;
pub use crate::mrs::unpack;
pub use crate::pack::pack;

/// 一条连接已经知道的情况。
#[derive(Debug, Clone, Copy)]
pub struct Facts<'a> {
    pub transport: Transport,
    pub host: &'a Host,
    pub port: u16,
    pub from: Option<SocketAddr>,
    pub entry: Entry<'a>,
    /// 目标是域名时查到的地址。没查过是 `None`，查过但没有结果是空的。
    /// 目标本来就是地址时不用填，看 `host` 就行。
    pub addresses: Option<&'a [IpAddr]>,
    /// 这些地址是看到第几条规则时去查的（`NeedAddress` 里的 `at`）。早就知道的不用填。
    pub asked_at: Option<u32>,
    /// 没查过是 `None`，查过但查不出来是 `Some(None)`。
    pub program: Option<Option<&'a Program>>,
}

/// 从哪个口子进来的。
#[derive(Debug, Clone, Copy, Default)]
pub struct Entry<'a> {
    pub name: &'a str,
    pub kind: &'a str,
    pub port: u16,
    pub user: &'a str,
}

/// 看下来的结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub enum Next {
    /// 第 `at` 条规则说了算。
    To { to: To, at: u32 },
    /// 也是第 `at` 条说了算，但前面有用得着的规则集还没取到，它本来可能说走线路：
    /// 要是 `to` 这个组最后落到直连上，也必须拒绝。
    ToButNotDirect { to: To, at: u32 },
    /// 看到第 `at` 条时要先知道目标的地址。查到后从 `at` 接着看。
    NeedAddress { at: u32 },
    /// 看到第 `at` 条时要先知道是哪个程序。
    NeedProgram { at: u32 },
    /// 后面的规则说直连，但前面第 `at` 条用到的规则集还没取到，它本来可能说走线路。
    /// 不能确定，只能拒绝。
    Unsure { at: u32 },
    /// 一条都对不上。`run` 必须拒绝。
    Nothing,
}

/// 一份已加载规则集的统计数目：读懂的条目数、因不认识而跳过的条件数、读不懂的坏行数。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SetStats {
    pub entries: usize,
    pub skipped: usize,
    pub invalid: usize,
}

pub struct Rules {
    /// 只看域名、只看目标地址的都在这张表里。
    index: Index,
    /// 表里放不下的：第几条、怎么看。按先后排。
    others: Box<[(u32, CompiledRule)]>,
    /// 每一条去哪里，写的是 `ways` 里的第几个。
    to: Box<[u32]>,
    ways: Box<[To]>,
    /// 去处既不是 `Direct` 也不是 `Refuse`、且条件引用了规则集的规则下标，用于 `from > 0` 回查。
    unsure_candidates: Box<[u32]>,
}

/// 地区数据和规则集，编译规则时从这里取。换计划时没变的部分接着用。
pub struct Book {
    geo: GeoStore,
    sets: HashMap<Box<str>, Arc<SetSlot>>,
}

pub type NameCheck = Arc<dyn Fn(&str) -> bool + Send + Sync>;
pub type AddressCheck = Arc<dyn Fn(IpAddr) -> bool + Send + Sync>;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RouteError {
    /// 哪一条（从 1 数）、什么问题。不带内容。
    #[error("第 {at} 条规则：{why}")]
    Rule { at: usize, why: &'static str },
    #[error("第 {at} 份规则集：{why}")]
    Set { at: usize, why: &'static str },
    #[error("条件写得不对：{0}")]
    When(&'static str),
}

impl Book {
    /// `before` 是上一份计划用的，没变的文件不重读。规则集文件还不在、读不懂，
    /// 都不算错，记成“还没取到”；缺了什么看 `gaps`。
    pub fn open(
        geo: &Geo,
        sets: &[SetSpec<To>],
        before: Option<&Book>,
    ) -> Result<Self, RouteError> {
        let geo = GeoStore::open(geo, before.map(|b| &b.geo));
        let mut map = HashMap::with_capacity(sets.len());
        for (idx, spec) in sets.iter().enumerate() {
            let prev = before.and_then(|b| b.sets.get(&spec.name));
            let slot = SetSlot::open(idx, spec, &geo, prev)?;
            map.insert(spec.name.clone(), slot);
        }
        Ok(Self { geo, sets: map })
    }

    /// 换上一份规则集的新内容。读不懂就报错，旧的原样留着。
    /// 用到它的 `Rules` 和各种 `Check` 马上跟着变，不用重新编译。
    pub fn load(&self, set: &str, data: &[u8]) -> Result<(), RouteError> {
        let slot =
            self.sets.get(set).ok_or(RouteError::Set { at: 0, why: "没有这份规则集" })?;
        slot.load(data, &self.geo)
    }

    /// 这份规则集取到了没有。
    pub fn has(&self, set: &str) -> bool {
        self.sets.get(set).is_some_and(|slot| slot.is_loaded())
    }

    /// 查询一份已加载规则集的条目统计（含不认识条件的跳过数）；尚未取到或不存在时返回 `None`。
    pub fn set_stats(&self, set: &str) -> Option<SetStats> {
        self.sets.get(set)?.stats()
    }

    /// 给域名解析用：只看域名的条件，写了别的种类就报错。对上任何一条就算。
    pub fn names(&self, when: &[When]) -> Result<NameCheck, RouteError> {
        compile_names(when, &self.geo, &self.sets)
    }

    /// 只看地址的条件。
    pub fn addresses(&self, when: &[When]) -> Result<AddressCheck, RouteError> {
        compile_addresses(when, &self.geo, &self.sets)
    }

    /// 规则里用到、却找不到或读不懂的数据，给用户看。条件都编译完再问。
    pub fn gaps(&self) -> Vec<Box<str>> {
        let mut gaps = self.geo.gaps();
        for (name, set) in &self.sets {
            let unread = set.stats().map_or(0, |s| s.skipped + s.invalid);
            if unread > 0 {
                gaps.push(format!("规则集 {name} 里有 {unread} 行读不懂，只照别的行分流").into());
            }
        }
        gaps
    }

    /// 两个大写字母的国家代号。
    pub fn country(&self, ip: IpAddr) -> Option<[u8; 2]> {
        self.geo.country_code(ip)
    }
}

impl Rules {
    pub fn build(rules: Vec<Rule<To>>, book: &Book) -> Result<Self, RouteError> {
        Self::build_slowly(rules, book, || ())
    }

    /// 同 `build`。每编一万多条叫一声 `breathe`：规则编一条放掉一条，好把内存早点还给系统。
    pub fn build_slowly(
        rules: Vec<Rule<To>>,
        book: &Book,
        breathe: fn(),
    ) -> Result<Self, RouteError> {
        compile_rules(rules, &book.geo, &book.sets, true, breathe)
    }

    pub fn is_empty(&self) -> bool {
        self.to.is_empty()
    }

    /// 从第 `from` 条开始往下看（头一次填 0）。
    pub fn next(&self, facts: &Facts<'_>, from: u32) -> Next {
        let tabled = self.index.first(facts, from);
        let mut unsure: Option<u32> = None;
        let later = self.others.partition_point(|(at, _)| *at < from);
        for (at, rule) in self.others.iter().skip(later) {
            if tabled.is_some_and(|(first, _)| first < *at) {
                break;
            }
            match rule.eval(facts, *at) {
                Verdict::Miss => {}
                Verdict::SetMissing => {
                    if !matches!(self.to(*at), To::Direct | To::Refuse) {
                        unsure.get_or_insert(*at);
                    }
                }
                said => return self.say(facts, from, (*at, said), unsure),
            }
        }
        tabled.map_or(Next::Nothing, |said| self.say(facts, from, said, unsure))
    }

    /// 头一条拿不准的规则要去哪里。
    pub fn doubtful(&self, facts: &Facts<'_>) -> Option<To> {
        self.earlier_unsure(facts, u32::MAX).map(|at| self.to(at))
    }

    /// 第 `at` 条说了算。`unsure` 是前面拿不准的那一条。
    fn say(
        &self,
        facts: &Facts<'_>,
        from: u32,
        (at, said): (u32, Verdict),
        unsure: Option<u32>,
    ) -> Next {
        match said {
            Verdict::NeedAddress => return Next::NeedAddress { at },
            Verdict::NeedProgram => return Next::NeedProgram { at },
            _ => {}
        }
        let to = self.to(at);
        match self.earlier_unsure(facts, from).or(unsure) {
            Some(at) if to == To::Direct => Next::Unsure { at },
            Some(_) if matches!(to, To::Group(_)) => Next::ToButNotDirect { to, at },
            _ => Next::To { to, at },
        }
    }

    /// 第 `at` 条去哪里。没有这一条就是拒绝。
    fn to(&self, at: u32) -> To {
        let way = self.to.get(at as usize).and_then(|way| self.ways.get(*way as usize));
        way.copied().unwrap_or(To::Refuse)
    }

    /// 从中间接着看时，回查前面是否跳过过未取到的代理规则集，防止漏直连。
    fn earlier_unsure(&self, facts: &Facts<'_>, from: u32) -> Option<u32> {
        if from == 0 {
            return None;
        }
        for &idx in &self.unsure_candidates {
            if idx >= from {
                break;
            }
            let found = self.others.binary_search_by_key(&idx, |(at, _)| *at).ok();
            if let Some((_, rule)) = found.and_then(|i| self.others.get(i))
                && rule.eval(facts, idx) == Verdict::SetMissing
            {
                return Some(idx);
            }
        }
        None
    }
}
