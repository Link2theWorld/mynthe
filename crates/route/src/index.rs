//! 把简单的规则合成一张表：一查就知道头一条对上的是第几条，不用从头一条条看。
//!
//! 管：只看域名（整个、后缀）和只看目标地址的规则。订阅里绝大多数是这两种，常有几十万条。
//! 不管：别的规则（在 `eval`），去哪里、拿不准时怎么办（在 `lib`）。
//!
//! 结果必须和一条条看下来一模一样。`same.rs` 拿随机的规则两边对。

use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::net::IpAddr;

use model::{Host, Net, Rule, To, When};

use crate::Facts;
use crate::domain::{DomainSetBuilder, Shape, each_hash};
use crate::eval::{Verdict, judged};

/// 排好序的“钥匙对第几条”。同一把钥匙可以有好几条。
#[derive(Default)]
struct Table {
    keys: Box<[u64]>,
    at: Box<[u32]>,
}

impl Table {
    fn new(mut pairs: Vec<(u64, u32)>) -> Self {
        pairs.sort_unstable();
        pairs.dedup();
        Self {
            keys: pairs.iter().map(|(key, _)| *key).collect(),
            at: pairs.iter().map(|(_, at)| *at).collect(),
        }
    }

    /// 从第 `from` 条起，头一条有这把钥匙的。
    fn first(&self, key: u64, from: u32) -> Option<u32> {
        let start = self.keys.partition_point(|k| *k < key);
        let same = self.keys.get(start..)?;
        if same.first() != Some(&key) {
            return None;
        }
        let at = self.at.get(start..)?.get(..same.partition_point(|k| *k == key))?;
        at.get(at.partition_point(|at| *at < from)).copied()
    }
}

pub(crate) struct Index {
    hasher: RandomState,
    names: Table,
    v4: Table,
    v6: Table,
    /// 表里出现过哪几种长度的网段。
    v4_bits: Box<[u8]>,
    v6_bits: Box<[u8]>,
    /// 目标是域名时，哪几条会为它去查地址。
    asks: Box<[u32]>,
}

impl Index {
    /// 从第 `from` 条起，表里头一条不是“对不上”的：对上了，或者要先查地址。
    pub(crate) fn first(&self, facts: &Facts<'_>, from: u32) -> Option<(u32, Verdict)> {
        let hit = |at: u32| (at, Verdict::Hit);
        let Host::Name(name) = facts.host else {
            return facts.host.ip().and_then(|ip| self.address(ip, from)).map(hit);
        };
        let named = self.name(name, from).map(hit);
        let asked = match facts.addresses {
            Some(found) => judged(found).filter_map(|ip| self.address(ip, from)).min().map(hit),
            None => {
                let at = self.asks.get(self.asks.partition_point(|at| *at < from));
                at.map(|at| (*at, Verdict::NeedAddress))
            }
        };
        named.into_iter().chain(asked).min_by_key(|(at, _)| *at)
    }

    fn name(&self, name: &str, from: u32) -> Option<u32> {
        let name = name.strip_suffix('.').unwrap_or(name);
        if name.is_empty() || self.names.keys.is_empty() {
            return None;
        }
        let mut best: Option<u32> = None;
        each_hash(&self.hasher, name, |shape, hash| {
            let found = self.names.first(name_key(shape, hash), from);
            best = best.into_iter().chain(found).min();
            false
        });
        best
    }

    fn address(&self, ip: IpAddr, from: u32) -> Option<u32> {
        // 写成 `::ffff:10.0.0.1` 的其实就是 IPv4。
        let ip = ip.to_canonical();
        let (table, bits) = match ip {
            IpAddr::V4(_) => (&self.v4, &self.v4_bits),
            IpAddr::V6(_) => (&self.v6, &self.v6_bits),
        };
        bits.iter().filter_map(|bits| table.first(self.net_key(ip, *bits), from)).min()
    }

    fn net_key(&self, ip: IpAddr, bits: u8) -> u64 {
        net_key(&self.hasher, ip, bits)
    }
}

/// 散列末尾两位换成是哪一种写法，四种就能放在一张表里。
fn name_key(shape: Shape, hash: u64) -> u64 {
    (hash & !3) | shape as u64
}

/// 这个地址所在的、这么长的网段。IPv4 放得下，是准的；IPv6 放不下，用带钥匙的散列。
fn net_key(hasher: &RandomState, ip: IpAddr, bits: u8) -> u64 {
    match ip {
        IpAddr::V4(ip) => {
            let mask = u32::MAX.checked_shl(32 - u32::from(bits.min(32))).unwrap_or(0);
            u64::from(bits) << 32 | u64::from(u32::from(ip) & mask)
        }
        IpAddr::V6(ip) => {
            let mask = u128::MAX.checked_shl(128 - u32::from(bits.min(128))).unwrap_or(0);
            hasher.hash_one((bits, u128::from(ip) & mask))
        }
    }
}

pub(crate) struct Builder {
    /// 借它的读法和检查，这里的域名和别处认的一样。
    domains: DomainSetBuilder,
    names: Vec<(u64, u32)>,
    v4: Vec<(u64, u32)>,
    v6: Vec<(u64, u32)>,
    bits: [Vec<u8>; 2],
    asks: Vec<u32>,
}

impl Builder {
    pub(crate) fn new() -> Self {
        Self {
            domains: DomainSetBuilder::new(),
            names: Vec::new(),
            v4: Vec::new(),
            v6: Vec::new(),
            bits: Default::default(),
            asks: Vec::new(),
        }
    }

    /// 放得进表的就收下。放不进的回假，要另外编。规则要按先后来。
    pub(crate) fn add(&mut self, at: u32, rule: &Rule<To>) -> Result<bool, &'static str> {
        match &rule.when {
            When::Name(items) => self.names(at, items, DomainSetBuilder::add_full)?,
            When::Suffix(items) => self.names(at, items, DomainSetBuilder::add_suffix)?,
            When::Address(items) => self.nets(at, items, rule.look_up)?,
            When::Known(inner) => match &**inner {
                When::Address(items) => self.nets(at, items, false)?,
                _ => return Ok(false),
            },
            _ => return Ok(false),
        }
        Ok(true)
    }

    fn names(
        &mut self,
        at: u32,
        items: &[Box<str>],
        add: fn(&mut DomainSetBuilder, &str) -> bool,
    ) -> Result<(), &'static str> {
        for item in items {
            if !add(&mut self.domains, item) {
                return Err("域名条件写得不对");
            }
        }
        let found = self.domains.take_hashes();
        self.names.extend(found.map(|(shape, hash)| (name_key(shape, hash), at)));
        Ok(())
    }

    fn nets(&mut self, at: u32, items: &[Box<str>], ask: bool) -> Result<(), &'static str> {
        for item in items {
            let net = Net::parse(item.trim()).map_err(|_| "地址段写得不对")?;
            let key = net_key(self.domains.hasher(), net.base, net.bits);
            let [v4, v6] = &mut self.bits;
            let (to, bits) = match net.base {
                IpAddr::V4(_) => (&mut self.v4, v4),
                IpAddr::V6(_) => (&mut self.v6, v6),
            };
            to.push((key, at));
            if !bits.contains(&net.bits) {
                bits.push(net.bits);
            }
        }
        if ask && !items.is_empty() {
            self.asks.push(at);
        }
        Ok(())
    }

    pub(crate) fn build(self) -> Index {
        let [v4_bits, v6_bits] = self.bits.map(Vec::into_boxed_slice);
        Index {
            hasher: self.domains.hasher().clone(),
            names: Table::new(self.names),
            v4: Table::new(self.v4),
            v6: Table::new(self.v6),
            v4_bits,
            v6_bits,
            asks: self.asks.into_boxed_slice(),
        }
    }
}
