//! 每条规则原来的样子。
//!
//! 管：一条一条收，照次序取。规则可能有几十万条，所以挤在一块连续的文字里放，
//! 不给每条各分几小块内存。
//! 不管：界面上怎么叫（在 `myntra`）。

use std::collections::HashMap;

/// 一条规则原来的样子，次序和配置里一样。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuleFace<'a> {
    /// 在 `draft.rule` 的第几条里。连着的几条同样的会合成一条，这时它们的 `at` 一样。
    pub at: usize,
    /// 配置里的写法，比如 `DOMAIN-SUFFIX`、`MATCH`。
    pub kind: &'a str,
    pub payload: &'a str,
    /// 去处原来的名字。
    pub target: &'a str,
}

/// 来来回回就那几个的字，只存一遍。
#[derive(Debug, Default)]
struct Words {
    list: Vec<Box<str>>,
    at: HashMap<Box<str>, u16>,
}

impl Words {
    fn put(&mut self, word: &str) -> u16 {
        if let Some(at) = self.at.get(word) {
            return *at;
        }
        let at = u16::try_from(self.list.len()).unwrap_or(u16::MAX);
        self.list.push(word.into());
        self.at.insert(word.into(), at);
        at
    }

    fn get(&self, at: u16) -> &str {
        self.list.get(usize::from(at)).map_or("", |w| w)
    }
}

/// 全部规则原来的样子。
#[derive(Debug, Default)]
pub struct RuleFaces {
    kinds: Words,
    targets: Words,
    text: String,
    /// 种类、去处，和内容在 `text` 里到哪里为止。
    rows: Vec<(u16, u16, u32)>,
    /// `draft.rule` 的每一条是从 `rows` 的第几行开始的。
    starts: Vec<u32>,
}

impl RuleFaces {
    /// `joined`：和前面那条合在一起了。
    pub fn push(&mut self, (kind, payload, target): (&str, &str, &str), joined: bool) {
        if !joined || self.starts.is_empty() {
            self.starts.push(u32::try_from(self.rows.len()).unwrap_or(u32::MAX));
        }
        self.text.push_str(payload);
        let end = u32::try_from(self.text.len()).unwrap_or(u32::MAX);
        self.rows.push((self.kinds.put(kind), self.targets.put(target), end));
    }

    /// 收完了，多占的还回去。
    pub fn finish(mut self) -> Self {
        self.text.shrink_to_fit();
        self.rows.shrink_to_fit();
        self.starts.shrink_to_fit();
        self
    }

    pub fn len(&self) -> usize {
        self.rows.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    pub fn get(&self, row: usize) -> Option<RuleFace<'_>> {
        let (kind, target, end) = *self.rows.get(row)?;
        let start = row.checked_sub(1).and_then(|b| self.rows.get(b)).map_or(0, |row| row.2);
        let payload = self.text.get(start as usize..end as usize).unwrap_or_default();
        let at = self.starts.partition_point(|from| *from as usize <= row).saturating_sub(1);
        Some(RuleFace { at, kind: self.kinds.get(kind), payload, target: self.targets.get(target) })
    }

    /// `draft.rule` 的第几条是由哪几行合成的。
    pub fn rows_of(&self, rule: usize) -> Option<std::ops::Range<usize>> {
        let from = *self.starts.get(rule)? as usize;
        let to = self.starts.get(rule + 1).map_or(self.rows.len(), |to| *to as usize);
        Some(from..to)
    }

    pub fn iter(&self) -> impl Iterator<Item = RuleFace<'_>> {
        (0..self.rows.len()).filter_map(|row| self.get(row))
    }
}
