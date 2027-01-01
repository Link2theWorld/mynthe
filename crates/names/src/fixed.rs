//! 写死的域名映射表（`fixed`），支持精确域名、`*.suffix` 和 `+.suffix` 与别名跳转。
//!
//! 管：编译、匹配和跟跳（最多 8 次）写死的答案。
//! 不管：缓存和向上游查询。

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::Arc;

use model::Host;

use crate::NameError;
use crate::wire::normalize_name;

/// `fixed` 别名最多跳几次，防止成环。
pub(crate) const MAX_FIXED_HOPS: usize = 8;

pub(crate) struct FixedTable {
    exact: HashMap<Box<str>, FixedVal>,
    star: Vec<(Box<str>, FixedVal)>,
    plus: Vec<(Box<str>, FixedVal)>,
}

#[derive(Clone)]
enum FixedVal {
    Ips(Arc<[IpAddr]>),
    Alias(Box<str>),
    Empty,
}

pub(crate) enum FixedStep {
    Ips(Arc<[IpAddr]>),
    Target(String),
    None,
    Error(NameError),
}

impl FixedTable {
    pub(crate) fn build(raw: &BTreeMap<Box<str>, Vec<Box<str>>>) -> Self {
        let mut exact: HashMap<Box<str>, FixedVal> = HashMap::new();
        let mut star: Vec<(Box<str>, FixedVal)> = Vec::new();
        let mut plus: Vec<(Box<str>, FixedVal)> = Vec::new();
        for (k, vals) in raw {
            let key = normalize_name(k).into_owned();
            let val = parse_fixed_val(vals);
            if let Some(suf) = key.strip_prefix("*.") {
                star.push((suf.into(), val));
            } else if let Some(suf) = key.strip_prefix("+.") {
                plus.push((suf.into(), val));
            } else {
                exact.insert(key.into(), val);
            }
        }
        // 更具体的长后缀排在前面优先命中。
        star.sort_by_key(|a| std::cmp::Reverse(a.0.len()));
        plus.sort_by_key(|a| std::cmp::Reverse(a.0.len()));
        Self { exact, star, plus }
    }

    pub(crate) fn resolve(&self, start: &str, ipv6: bool) -> FixedStep {
        if self.exact.is_empty() && self.star.is_empty() && self.plus.is_empty() {
            return FixedStep::None;
        }
        let mut cur = start;
        let mut owned = String::new();
        for hops in 0..=MAX_FIXED_HOPS {
            let Some(val) = self.lookup(cur) else {
                return if hops == 0 { FixedStep::None } else { FixedStep::Target(owned) };
            };
            match val {
                FixedVal::Ips(ips) => {
                    let filtered: Vec<IpAddr> =
                        ips.iter().copied().filter(|ip| ipv6 || ip.is_ipv4()).collect();
                    return if filtered.is_empty() {
                        FixedStep::Error(NameError::NoAddress)
                    } else {
                        FixedStep::Ips(filtered.into())
                    };
                }
                FixedVal::Empty => return FixedStep::Error(NameError::NoAddress),
                FixedVal::Alias(next) => {
                    if hops == MAX_FIXED_HOPS {
                        return FixedStep::Error(NameError::NoAddress);
                    }
                    owned.clear();
                    owned.push_str(next);
                    cur = owned.as_str();
                }
            }
        }
        FixedStep::Error(NameError::NoAddress)
    }

    fn lookup(&self, lower_name: &str) -> Option<&FixedVal> {
        if let Some(v) = self.exact.get(lower_name) {
            return Some(v);
        }
        for (suf, v) in &self.star {
            if let Some(prefix) = lower_name.strip_suffix(suf.as_ref())
                && let Some(label) = prefix.strip_suffix('.')
                && !label.is_empty()
                && !label.contains('.')
            {
                return Some(v);
            }
        }
        for (suf, v) in &self.plus {
            if lower_name == suf.as_ref()
                || lower_name
                    .strip_suffix(suf.as_ref())
                    .is_some_and(|p| p.ends_with('.') && p.len() > 1)
            {
                return Some(v);
            }
        }
        None
    }
}

fn parse_fixed_val(vals: &[Box<str>]) -> FixedVal {
    let mut ips = Vec::new();
    let mut alias = None;
    for v in vals {
        let s = v.trim();
        if let Ok(ip) = s.parse::<IpAddr>() {
            ips.push(ip);
        } else if alias.is_none()
            && let Ok(Host::Name(name)) = Host::parse(s)
        {
            alias = Some(name.as_ref().into());
        }
    }
    if !ips.is_empty() {
        FixedVal::Ips(ips.into())
    } else if let Some(target) = alias {
        FixedVal::Alias(target)
    } else {
        FixedVal::Empty
    }
}
