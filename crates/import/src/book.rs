//! 线路总登记簿：负责去重、重名编号、别名解析与 Naive 借用 HY2 传数据报。
//!
//! 管：自己写的直连线路（`type: direct`）当成直连的别名、先走另一条的（`dialer-proxy`）对上号、
//! 内容完全相同的线路只留一条但保留全部名字映射、重名加 ` 2`/` 3`、
//! 以及同一服务器上有 `hy2` 时给 `naive` 接上 `udp_via`。
//! 不管：单条线路的解析（见 `line.rs`、`line_other.rs`、`uri.rs`）。

use std::collections::{HashMap, HashSet};

use model::{Aim, Host, LineDraft, LineId};
use serde_json::{Map, Value};

use crate::group::{GroupBook, resolve_target_aim};
use crate::text::clean_name;
use crate::{Fits, Level, Note, Place};

/// 直连线路在登记簿里的种类。它不进计划：当成一条线路的话，“拿不准就不许直连”就管不到它了。
pub(crate) const DIRECT: &str = "direct";

/// 登记簿里的条目，保留“原显示名、配置原名、提供者来源与原始定义”，方便筛选器和界面展示。
pub(crate) struct LineEntry {
    pub raw_name: Box<str>,
    pub display_name: Box<str>,
    pub canonical: Box<str>,
    pub kind: Box<str>,
    pub provider: Option<Box<str>>,
    pub raw: Option<Box<Map<String, Value>>>,
}

impl LineEntry {
    /// 在计划里指它怎么写。
    pub(crate) fn aim(&self) -> Aim {
        if &*self.kind == DIRECT { Aim::Direct } else { Aim::Line(self.canonical.clone()) }
    }
}

/// 线路总登记簿。
#[derive(Default)]
pub(crate) struct LineBook {
    pub lines: Vec<LineDraft>,
    pub entries: Vec<LineEntry>,
    /// 仅整份配置模式打开，给 `LineFace` 保留原始定义和未清洗原名，读订阅时零开销。
    pub keep_raw: bool,
    pub line_raws: Vec<Option<Map<String, Value>>>,
    pub line_raw_names: Vec<Box<str>>,
    /// 名字和内容都一样的才算同一条。只是内容一样的各留各的：用户看得到两个名字，就该有两条。
    known: HashMap<(String, LineId, bool), Box<str>>,
    alias_to_canonical: HashMap<Box<str>, Box<str>>,
    used_names: HashSet<Box<str>>,
    /// 哪些是直连的别名。
    directs: HashSet<Box<str>>,
}

impl LineBook {
    /// 创建一个保留原始定义与未清洗原名的登记簿，供整份配置使用。
    pub(crate) fn with_raw() -> Self {
        Self { keep_raw: true, ..Self::default() }
    }

    /// 登记一条已经校验过的线路。`raw_name` 保留未清洗前的名字映射，防止组里按原名引用找不到。
    pub(crate) fn add(
        &mut self,
        raw_name: &str,
        line: LineDraft,
        provider: Option<&str>,
    ) -> Box<str> {
        self.add_with_raw(raw_name, line, provider, None)
    }

    /// 登记一条线路，同时附带它在配置里的原始定义（整份配置模式用）。
    pub(crate) fn add_with_raw(
        &mut self,
        raw_name: &str,
        mut line: LineDraft,
        provider: Option<&str>,
        raw: Option<Map<String, Value>>,
    ) -> Box<str> {
        let cleaned = {
            let c = clean_name(&line.name);
            if c.is_empty() { "未命名".to_string() } else { c }
        };
        let face_raw_name: Box<str> = raw_name.into();
        let entry_raw = if self.keep_raw { raw.clone().map(Box::new) } else { None };
        let key = line.id().map(|id| (cleaned.clone(), id, line.no_udp));
        if let Some(key) = &key
            && let Some(existing) = self.known.get(key).cloned()
        {
            // 写了两遍，只留一条。
            self.alias_to_canonical
                .entry(cleaned.clone().into())
                .or_insert_with(|| existing.clone());
            if !raw_name.is_empty() {
                self.alias_to_canonical.entry(raw_name.into()).or_insert_with(|| existing.clone());
            }
            self.entries.push(LineEntry {
                raw_name: face_raw_name,
                display_name: cleaned.into(),
                canonical: existing.clone(),
                kind: line.kind,
                provider: provider.map(Into::into),
                raw: entry_raw,
            });
            return existing;
        }

        let canonical = self.alloc_name(&cleaned);
        line.name = canonical.clone();
        let kind = line.kind.clone();
        if let Some(key) = key {
            self.known.insert(key, canonical.clone());
        }
        if &*kind == DIRECT {
            self.directs.insert(canonical.clone());
        }
        self.alias_to_canonical.entry(canonical.clone()).or_insert_with(|| canonical.clone());
        if !raw_name.is_empty() {
            self.alias_to_canonical.entry(raw_name.into()).or_insert_with(|| canonical.clone());
        }
        self.entries.push(LineEntry {
            raw_name: face_raw_name.clone(),
            display_name: canonical.clone(),
            canonical: canonical.clone(),
            kind,
            provider: provider.map(Into::into),
            raw: entry_raw,
        });
        if self.keep_raw {
            self.line_raws.push(raw);
            self.line_raw_names.push(face_raw_name);
        }
        self.lines.push(line);
        canonical
    }

    fn alloc_name(&mut self, base: &str) -> Box<str> {
        if self.used_names.insert(base.into()) {
            return base.into();
        }
        let mut n = 2usize;
        loop {
            let candidate: Box<str> = format!("{base} {n}").into();
            if self.used_names.insert(candidate.clone()) {
                return candidate;
            }
            n += 1;
        }
    }

    /// 任意线路名（包括去重前的名字、清洗前的名字）在计划里怎么写。
    pub(crate) fn resolve(&self, name: &str) -> Option<Aim> {
        let found = self.alias_to_canonical.get(name);
        let found = found.or_else(|| self.alias_to_canonical.get(clean_name(name).as_str()))?;
        Some(if self.directs.contains(found) { Aim::Direct } else { Aim::Line(found.clone()) })
    }

    /// 放进计划的线路，直连的别名不算。
    pub(crate) fn into_lines(self) -> Vec<LineDraft> {
        let real = self.lines.into_iter().filter(|l| &*l.kind != DIRECT);
        real.collect()
    }

    /// 线路读进来时，要先走哪条（`via`）写的还是配置里的原名。线路和组都认全了以后对上号。
    /// 对不上的改成拒绝：自己直接去的话，会露出真实地址。
    pub(crate) fn settle_vias(&mut self, groups: &GroupBook, notes: &mut Vec<Note>) {
        let wanted = |line: &LineDraft| match &line.via {
            Some(Aim::Line(raw)) => Some(resolve_target_aim(raw, self, groups)),
            _ => None,
        };
        let found: Vec<_> = self.lines.iter().map(wanted).collect();
        for (line, found) in self.lines.iter_mut().zip(found) {
            let Some(found) = found else { continue };
            let itself = Aim::Line(line.name.clone());
            let via = found.filter(|via| *via != itself).unwrap_or_else(|| {
                notes.push(Note {
                    place: Place::Line,
                    name: line.name.clone(),
                    level: Level::Dropped,
                    why: "要先走的线路（dialer-proxy）不存在，这条用不了".into(),
                });
                Aim::Refuse
            });
            line.via = Some(via).filter(|via| *via != Aim::Direct);
        }
    }

    /// 去掉不能用的线路。要在读组和规则之前做，组里引用到的才会跟着去掉。
    pub(crate) fn sift(&mut self, fits: Option<&Fits>, notes: &mut Vec<Note>) {
        let Some(fits) = fits else { return };
        let mut bad = HashSet::new();
        for line in self.lines.iter().filter(|l| &*l.kind != DIRECT) {
            if let Err(why) = fits(line) {
                let why = format!("写得不对，已跳过：{why}").into();
                let name = line.name.clone();
                notes.push(Note { place: Place::Line, name, level: Level::Dropped, why });
                bad.insert(line.name.clone());
            }
        }
        if bad.is_empty() {
            return;
        }
        let good: Vec<bool> = self.lines.iter().map(|l| !bad.contains(&l.name)).collect();
        keep(&mut self.lines, &good);
        keep(&mut self.line_raws, &good);
        keep(&mut self.line_raw_names, &good);
        self.entries.retain(|e| !bad.contains(&e.canonical));
        self.alias_to_canonical.retain(|_, to| !bad.contains(to));
    }

    /// 给同一台服务器上有 Hysteria2 的 Naive 线路自动接上 `udp_via`。
    pub(crate) fn link_naive_udp(&mut self, notes: &mut Vec<Note>) {
        // 先走的线路也要一样：不然数据报会绕开它，自己直接去。
        let mut hy2_by_host: HashMap<(Host, Option<Aim>), Box<str>> = HashMap::new();
        for line in &self.lines {
            if &*line.kind == "hy2"
                && !line.no_udp
                && let Ok(host) = Host::parse(&line.server)
            {
                hy2_by_host.entry((host, line.via.clone())).or_insert_with(|| line.name.clone());
            }
        }
        if hy2_by_host.is_empty() {
            return;
        }
        for line in &mut self.lines {
            if &*line.kind == "naive"
                && !line.no_udp
                && line.udp_via.is_none()
                && let Ok(host) = Host::parse(&line.server)
                && let Some(hy2_name) = hy2_by_host.get(&(host, line.via.clone()))
            {
                line.udp_via = Some(hy2_name.clone());
                notes.push(Note {
                    place: Place::Line,
                    name: line.name.clone(),
                    level: Level::Changed,
                    why: "Naive 线路不能传数据报，已自动改用同服务器的 Hysteria2 线路传数据报"
                        .into(),
                });
            }
        }
    }
}

/// 只留下 `good` 里写着真的那几个。
fn keep<T>(items: &mut Vec<T>, good: &[bool]) {
    let mut good = good.iter();
    items.retain(|_| good.next().copied().unwrap_or(true));
}
