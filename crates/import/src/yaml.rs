//! 通用值结构，以及安全读入 YAML / JSON 的入口。
//!
//! 管：把 Clash YAML（经 `serde-saphyr`）和 SIP008 JSON（经 `serde_json`）读成通用树，
//! 打开层数、别名展开、总节点数等上限防别名炸弹，并提供宽松的取值方法（数字、文字、真假互认）。
//! 不管：具体业务字段怎么解释。

use std::borrow::Cow;
use std::fmt;

use serde::de::{
    Deserialize, DeserializeOwned, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor,
};
use serde_saphyr::options::{
    AliasLimits, DuplicateKeyPolicy, MergeKeyPolicy, NonFiniteFloatPolicy,
};
use serde_saphyr::{Budget, Error as YamlError, Options as YamlOptions};

use crate::ImportError;
use crate::lines::Lines;

/// 通用数据节点：映射用有序数组存，省内存、保顺序、小表查找快。
#[derive(Debug, Clone)]
pub(crate) enum Val {
    Null,
    Bool(bool),
    Int(i64),
    UInt(u64),
    Float(f64),
    Str(Box<str>),
    Seq(Vec<Val>),
    Map(Vec<(Box<str>, Val)>),
}

impl Val {
    pub(crate) fn as_map(&self) -> Option<&[(Box<str>, Val)]> {
        match self {
            Self::Map(entries) => Some(entries),
            _ => None,
        }
    }

    pub(crate) fn as_seq(&self) -> Option<&[Val]> {
        match self {
            Self::Seq(items) => Some(items),
            _ => None,
        }
    }

    /// 精确键名查找；若有重复键，取最后一次出现的（符合 YAML 后盖前习惯）。
    pub(crate) fn get(&self, key: &str) -> Option<&Val> {
        let entries = self.as_map()?;
        entries.iter().rev().find(|(k, _)| &**k == key).map(|(_, v)| v)
    }

    /// 和 `get_any` 找到的一样，不过是拿走，原处留个空的。
    pub(crate) fn take_any(&mut self, keys: &[&str]) -> Option<Val> {
        let Self::Map(entries) = self else { return None };
        let at = keys.iter().find_map(|k| entries.iter().rposition(|(key, _)| &**key == *k))?;
        entries.get_mut(at).map(|(_, v)| std::mem::replace(v, Self::Null))
    }

    pub(crate) fn into_seq(self) -> Vec<Val> {
        match self {
            Self::Seq(items) => items,
            _ => Vec::new(),
        }
    }

    /// 按顺序试几个别名键。
    pub(crate) fn get_any(&self, keys: &[&str]) -> Option<&Val> {
        keys.iter().find_map(|k| self.get(k))
    }

    /// 宽松转文字：文字直接借用，数字和真假也转成文字。
    pub(crate) fn as_str(&self) -> Option<Cow<'_, str>> {
        match self {
            Self::Str(s) => Some(Cow::Borrowed(s)),
            Self::Int(n) => Some(Cow::Owned(n.to_string())),
            Self::UInt(n) => Some(Cow::Owned(n.to_string())),
            Self::Float(f) if f.is_finite() => Some(Cow::Owned(f.to_string())),
            Self::Bool(b) => Some(Cow::Borrowed(if *b { "true" } else { "false" })),
            _ => None,
        }
    }

    /// 取非空文字（去掉两端空白后不为空）。
    pub(crate) fn as_non_empty(&self) -> Option<Cow<'_, str>> {
        let s = self.as_str()?;
        (!s.trim().is_empty()).then_some(s)
    }

    /// 取一项文字。没写、空着的是 `None`；写了别的（一串、一张表），报错。
    pub(crate) fn text(&self, key: &str) -> Result<Option<Cow<'_, str>>, ()> {
        match self.get(key) {
            None | Some(Self::Null) => Ok(None),
            Some(val) => val.as_str().map(|s| Some(s).filter(|s| !s.trim().is_empty())).ok_or(()),
        }
    }

    /// 取一个开关。没写是关着；写了又读不懂，报错。
    pub(crate) fn switch(&self, key: &str) -> Result<bool, ()> {
        match self.get(key) {
            None | Some(Self::Null) => Ok(false),
            Some(Self::Str(text)) if text.trim().is_empty() => Ok(false),
            Some(val) => val.as_bool().ok_or(()),
        }
    }

    /// 宽松转真假：`true`/`"true"`/`1`/`1.0`/`"yes"`/`"on"` 认作真，反之认作假。
    pub(crate) fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            Self::Int(0) | Self::UInt(0) => Some(false),
            Self::Int(1) | Self::UInt(1) => Some(true),
            Self::Float(f) if *f == 0.0 => Some(false),
            Self::Float(f) if *f == 1.0 => Some(true),
            Self::Str(s) => read_switch(s),
            _ => None,
        }
    }

    /// 宽松转 `u64`：兼容整数、整数值的浮点、以及写成文字的数字。
    pub(crate) fn as_u64(&self) -> Option<u64> {
        match self {
            Self::UInt(n) => Some(*n),
            Self::Int(n) => u64::try_from(*n).ok(),
            Self::Float(f) if f.is_finite() && *f >= 0.0 && f.fract() == 0.0 => {
                if *f <= u64::MAX as f64 { Some(*f as u64) } else { None }
            }
            Self::Str(s) => s.trim().parse::<u64>().ok(),
            _ => None,
        }
    }

    pub(crate) fn as_u32(&self) -> Option<u32> {
        u32::try_from(self.as_u64()?).ok()
    }

    pub(crate) fn as_u16(&self) -> Option<u16> {
        u16::try_from(self.as_u64()?).ok()
    }

    /// 把单个标量或者列表统一当成文字列表来读。
    pub(crate) fn as_str_list(&self) -> Option<Vec<String>> {
        match self {
            Self::Seq(items) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    if let Some(s) = item.as_str() {
                        out.push(s.into_owned());
                    }
                }
                Some(out)
            }
            _ => self.as_str().map(|s| vec![s.into_owned()]),
        }
    }
}

/// 写成文字的真假。
pub(crate) fn read_switch(text: &str) -> Option<bool> {
    match text.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "1.0" | "yes" | "on" | "y" | "t" => Some(true),
        "false" | "0" | "0.0" | "no" | "off" | "n" | "f" => Some(false),
        _ => None,
    }
}

/// 把 YAML 里任何标量键（文字、数字、真假、空）都转成 `Box<str>`。
struct MapKey(Box<str>);

impl<'de> Deserialize<'de> for MapKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct KeyVisitor;
        impl Visitor<'_> for KeyVisitor {
            type Value = MapKey;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("标量键")
            }

            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(MapKey(v.into()))
            }

            fn visit_string<E: serde::de::Error>(self, v: String) -> Result<Self::Value, E> {
                Ok(MapKey(v.into_boxed_str()))
            }

            fn visit_bool<E: serde::de::Error>(self, v: bool) -> Result<Self::Value, E> {
                Ok(MapKey(if v { "true" } else { "false" }.into()))
            }

            fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Self::Value, E> {
                Ok(MapKey(v.to_string().into_boxed_str()))
            }

            fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Self::Value, E> {
                Ok(MapKey(v.to_string().into_boxed_str()))
            }

            fn visit_i128<E: serde::de::Error>(self, v: i128) -> Result<Self::Value, E> {
                Ok(MapKey(v.to_string().into_boxed_str()))
            }

            fn visit_u128<E: serde::de::Error>(self, v: u128) -> Result<Self::Value, E> {
                Ok(MapKey(v.to_string().into_boxed_str()))
            }

            fn visit_f64<E: serde::de::Error>(self, v: f64) -> Result<Self::Value, E> {
                Ok(MapKey(v.to_string().into_boxed_str()))
            }

            fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(MapKey("".into()))
            }

            fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(MapKey("".into()))
            }
        }
        deserializer.deserialize_any(KeyVisitor)
    }
}

/// 一份配置，规则那一节单放。规则可能有几十万条，一条一个节点太占地方。
pub(crate) struct Page {
    pub root: Val,
    /// 没写、写的不是一串，都是空的。
    pub rules: Lines,
}

impl<'de> Deserialize<'de> for Page {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let mut rules = [None, None];
        let root = deserializer.deserialize_any(ValVisitor::Top(&mut rules))?;
        let [new, old] = rules;
        Ok(Self { root, rules: new.or(old).unwrap_or_default() })
    }
}

/// 规则那一节的两种叫法，前面的优先。
const RULES: [&str; 2] = ["rules", "Rule"];

/// 读进一串里，回的是空的。
struct InLines<'a>(&'a mut Lines);

impl<'de> DeserializeSeed<'de> for InLines<'_> {
    type Value = Val;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Val, D::Error> {
        deserializer.deserialize_any(ValVisitor::Lines(self.0))
    }
}

impl<'de> Deserialize<'de> for Val {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(ValVisitor::Plain)
    }
}

enum ValVisitor<'a> {
    Plain,
    /// 最外面一层，碰到规则就单放。
    Top(&'a mut [Option<Lines>; 2]),
    Lines(&'a mut Lines),
}

impl<'de> Visitor<'de> for ValVisitor<'_> {
    type Value = Val;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("YAML 或 JSON 值")
    }

    fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
        Ok(Val::Null)
    }

    fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
        Ok(Val::Null)
    }

    fn visit_bool<E: serde::de::Error>(self, v: bool) -> Result<Self::Value, E> {
        Ok(Val::Bool(v))
    }

    fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Self::Value, E> {
        Ok(Val::Int(v))
    }

    fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Self::Value, E> {
        Ok(Val::UInt(v))
    }

    fn visit_i128<E: serde::de::Error>(self, v: i128) -> Result<Self::Value, E> {
        Ok(Val::Str(v.to_string().into_boxed_str()))
    }

    fn visit_u128<E: serde::de::Error>(self, v: u128) -> Result<Self::Value, E> {
        Ok(Val::Str(v.to_string().into_boxed_str()))
    }

    fn visit_f64<E: serde::de::Error>(self, v: f64) -> Result<Self::Value, E> {
        Ok(Val::Float(v))
    }

    fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
        Ok(Val::Str(v.into()))
    }

    fn visit_string<E: serde::de::Error>(self, v: String) -> Result<Self::Value, E> {
        Ok(Val::Str(v.into_boxed_str()))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        if let Self::Lines(lines) = self {
            while let Some(item) = seq.next_element::<Val>()? {
                lines.push(&item.as_str().unwrap_or_default());
            }
            return Ok(Val::Null);
        }
        let cap = seq.size_hint().unwrap_or(0).min(1024);
        let mut out = Vec::with_capacity(cap);
        while let Some(item) = seq.next_element()? {
            out.push(item);
        }
        Ok(Val::Seq(out))
    }

    fn visit_map<A: MapAccess<'de>>(mut self, mut map: A) -> Result<Self::Value, A::Error> {
        let cap = map.size_hint().unwrap_or(0).min(128);
        let mut out = Vec::with_capacity(cap);
        while let Some(MapKey(k)) = map.next_key()? {
            let mine = RULES.iter().position(|name| *name == &*k);
            let v = match (&mut self, mine) {
                // 写了两遍的，后面的算。
                (Self::Top(rules), Some(at)) => match rules.get_mut(at) {
                    Some(slot) => map.next_value_seed(InLines(slot.insert(Lines::default())))?,
                    None => map.next_value()?,
                },
                _ => map.next_value()?,
            };
            out.push((k, v));
        }
        Ok(Val::Map(out))
    }
}

/// 用打开了各种防炸弹上限的 `serde-saphyr` 解析 YAML。
fn from_yaml<T: DeserializeOwned>(text: &str) -> Result<T, ImportError> {
    let mut budget = Budget::default();
    // 兼顾十万条规则、一万条线路的大订阅（约五十万节点），同时拦住恶意膨胀。
    budget.max_depth = 64;
    budget.flow_nesting_limit = 64;
    budget.max_documents = 4;
    budget.max_nodes = 2_500_000;
    budget.max_events = 3_500_000;
    budget.max_aliases = 20_000;
    budget.max_anchors = 20_000;
    budget.max_recorded_anchor_events = 200_000;
    budget.max_recorded_anchor_bytes = 32 << 20;
    budget.max_merge_keys = 20_000;
    budget.max_total_scalar_bytes = 64 << 20;
    budget.enforce_alias_anchor_ratio = true;
    budget.alias_anchor_min_aliases = 100;
    budget.alias_anchor_ratio_multiplier = 10;

    let mut alias_limits = AliasLimits::default();
    alias_limits.max_total_replayed_events = 200_000;
    alias_limits.max_replay_stack_depth = 16;
    alias_limits.max_alias_expansions_per_anchor = 1_000;

    let mut opts = YamlOptions::default();
    opts.budget = Some(budget);
    opts.alias_limits = alias_limits;
    // 现实里不少机场订阅会不小心把同一个键写两遍，取后者更稳妥。
    opts.duplicate_keys = DuplicateKeyPolicy::LastWins;
    opts.merge_keys = MergeKeyPolicy::Merge;
    // 避免把国家代号 NO 或节点名 ON 误当成布尔值；布尔字段在取值时再宽松识别 yes/no。
    opts.strict_booleans = true;
    // 保留 01020304 这种前导零数字的原样文字，防止 short-id 或纯数字密码丢掉前导零。
    opts.leading_zero_numbers_as_strings = true;
    opts.non_finite_float_policy = NonFiniteFloatPolicy::AsString;
    opts.with_snippet = false;

    serde_saphyr::from_str_with_options::<T>(text, opts).map_err(map_yaml_err)
}

fn map_yaml_err(err: YamlError) -> ImportError {
    // 预算超限或别名回放超限归到 TooBig，防别名炸弹并避免泄露内容。
    if matches!(
        err.original_error(),
        YamlError::Budget { .. }
            | YamlError::AliasReplayCounterOverflow { .. }
            | YamlError::AliasReplayLimitExceeded { .. }
            | YamlError::AliasExpansionLimitExceeded { .. }
            | YamlError::AliasReplayStackDepthExceeded { .. }
    ) {
        return ImportError::TooBig;
    }
    let line = err.location().map_or(1, |loc| usize::try_from(loc.line()).unwrap_or(1).max(1));
    ImportError::Syntax { line }
}

pub(crate) fn parse_yaml(text: &str) -> Result<Val, ImportError> {
    from_yaml(text)
}

/// 解析 JSON 为通用 `Val`。
pub(crate) fn parse_json(text: &str) -> Result<Val, ImportError> {
    from_json(text)
}

/// 读整份配置。`text` 两头没有空白。
pub(crate) fn parse_page(text: &str) -> Result<Page, ImportError> {
    if text.starts_with('{') { from_json(text) } else { from_yaml(text) }
}

fn from_json<T: DeserializeOwned>(text: &str) -> Result<T, ImportError> {
    serde_json::from_str::<T>(text).map_err(|e| ImportError::Syntax { line: e.line().max(1) })
}
