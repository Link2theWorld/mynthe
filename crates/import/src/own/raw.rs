//! 整份配置用的原始形态转换、`LineFace`/`GroupFace`/`RuleFace` 辅助与组手选解析。
//!
//! 管：`Val` 转 `serde_json`、`LineDraft` 兜底原始定义、通配符转正则、规则快速拆段与面表累积、
//! `GroupFace` 字段提取以及 `given.picks` 安全解析。
//! 不管：端口/嗅探/网页接口（见 `doors.rs`）、虚拟网卡（见 `tun.rs`）和线路名单（见 `source.rs`）。

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};

use model::{Aim, Group, How, LineDraft};
use serde_json::{Map, Number, Value};

use crate::book::LineBook;
use crate::own::{GroupFace, LineFace, RuleFace};
use crate::text::clean_name;
use crate::yaml::Val;
use crate::{Level, Note, Place};

/// 组内成员去重收集器：同步维护 `draft.group.members` 与 `GroupFace.members`。
pub(crate) struct MemberCollector {
    pub members: Vec<Aim>,
    pub faces: Vec<Box<str>>,
    seen: HashSet<Aim>,
    own_mode: bool,
}

impl MemberCollector {
    pub(crate) fn new(own_mode: bool) -> Self {
        Self { members: Vec::new(), faces: Vec::new(), seen: HashSet::new(), own_mode }
    }

    pub(crate) fn push(&mut self, aim: Aim, face_name: &str) {
        if self.seen.insert(aim.clone()) {
            self.members.push(aim);
            if self.own_mode {
                self.faces.push(face_name.into());
            }
        }
    }
}

/// 同步从 `members` 和 `GroupFace.members` 删除指向指定组的成员（破环与裁深共用）。
pub(crate) fn remove_group_member(
    members: &mut Vec<Aim>,
    face: Option<&mut Vec<Box<str>>>,
    target: &str,
) {
    let keep: Vec<bool> =
        members.iter().map(|m| !matches!(m, Aim::Group(n) if &**n == target)).collect();
    let mut ki = keep.iter().copied();
    members.retain(|_| ki.next().unwrap_or(true));
    if let Some(f) = face {
        let mut ki2 = keep.into_iter();
        f.retain(|_| ki2.next().unwrap_or(true));
    }
}

/// 为所有手选组填入 `picked`。自动挑的组只有用户自己固定过，而且那一条还在，才填。
pub(crate) fn assign_group_picks(
    groups: &mut [Group<Aim>],
    raw_names: &[Box<str>],
    face_members: &[Vec<Box<str>>],
    book: &LineBook,
    alias: &HashMap<Box<str>, Box<str>>,
    first_lost: &HashSet<Box<str>>,
    own_picks: Option<&BTreeMap<Box<str>, Box<str>>>,
) {
    for (idx, group) in groups.iter_mut().enumerate() {
        let fname = raw_names.get(idx).map_or(&*group.name, Box::as_ref);
        let by_hand = group.how == How::Pick;
        let pinned = own_picks.is_some_and(|picks| picks.contains_key(fname));
        if !by_hand && !(pinned && group.how.takes_pick()) {
            continue;
        }
        group.picked = match own_picks {
            Some(picks) => {
                let fmembers = face_members.get(idx).map_or(&[][..], Vec::as_slice);
                resolve_own_pick(
                    picks,
                    fname,
                    group,
                    fmembers,
                    book,
                    alias,
                    first_lost.contains(&group.name),
                )
            }
            // 订阅里排第一的线路用不了时，接下来轮到的可能是直连：不替用户选它。
            None => group
                .members
                .first()
                .cloned()
                .filter(|m| *m != Aim::Direct || !first_lost.contains(&group.name)),
        };
        if !by_hand {
            group.picked = group.picked.take().filter(|aim| group.members.contains(aim));
        }
    }
}

/// 这几种合成一条以后，照样认得出一条连接对上的是里面哪一条，所以可以合。
const TELLABLE: [&str; 6] =
    ["DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "IP-CIDR", "IP-CIDR6", "PROCESS-NAME"];

/// 一条一条收规则原来的样子。
#[derive(Default)]
pub(crate) struct RuleFaceList(Vec<RuleFace>);

impl RuleFaceList {
    pub(crate) fn may_join(kind: &str) -> bool {
        TELLABLE.contains(&kind)
    }

    /// `joined`：和前面那条合在一起了。
    pub(crate) fn push(&mut self, (kind, payload, target): (&str, &str, &str), joined: bool) {
        let at = self.0.last().map_or(0, |last| last.at + u32::from(!joined));
        self.0.push(RuleFace {
            at,
            kind: kind.into(),
            payload: payload.into(),
            target: target.into(),
        });
    }

    pub(crate) fn finish(self) -> Vec<RuleFace> {
        self.0
    }
}

/// 不含括号的普通规则用栈上数组拆段，免去二十万次 `Vec` 堆分配。
pub(crate) enum RuleParts<'a> {
    Inline([&'a str; 5], usize),
    Heap(Vec<&'a str>),
}

impl<'a> RuleParts<'a> {
    pub(crate) fn as_slice(&self) -> &[&'a str] {
        match self {
            Self::Inline(buf, len) => buf.get(..*len).unwrap_or(&[]),
            Self::Heap(v) => v.as_slice(),
        }
    }
}

/// 拆分一条规则的顶层逗号段；无括号且不超过 5 段时零堆分配。
pub(crate) fn split_rule_parts<'a>(s: &'a str, slow: fn(&'a str) -> Vec<&'a str>) -> RuleParts<'a> {
    if s.contains('(') {
        return RuleParts::Heap(slow(s));
    }
    let mut buf = [""; 5];
    let mut count = 0usize;
    for piece in s.split(',') {
        if let Some(slot) = buf.get_mut(count) {
            *slot = piece;
            count += 1;
        } else {
            return RuleParts::Heap(s.split(',').collect());
        }
    }
    RuleParts::Inline(buf, count)
}

/// 已经是大写时不新分配 `String`，避免二十万条规则重复拷贝。
pub(crate) fn ascii_upper_cow(s: &str) -> Cow<'_, str> {
    if s.bytes().any(|b| b.is_ascii_lowercase()) {
        Cow::Owned(s.to_ascii_uppercase())
    } else {
        Cow::Borrowed(s)
    }
}

/// 把通用 `Val` 转成 `serde_json::Value`，供 `LineFace.raw` 保留配置里的原样。
pub(crate) fn val_to_json(val: &Val) -> Value {
    match val {
        Val::Null => Value::Null,
        Val::Bool(b) => Value::Bool(*b),
        Val::Int(n) => Value::Number((*n).into()),
        Val::UInt(n) => Value::Number((*n).into()),
        Val::Float(f) => Number::from_f64(*f).map_or(Value::Null, Value::Number),
        Val::Str(s) => Value::String(s.to_string()),
        Val::Seq(items) => Value::Array(items.iter().map(val_to_json).collect()),
        Val::Map(entries) => {
            let mut map = Map::with_capacity(entries.len());
            for (k, v) in entries {
                map.insert(k.to_string(), val_to_json(v));
            }
            Value::Object(map)
        }
    }
}

/// 把映射形态的 `Val` 转成 `serde_json::Map`，非映射返回 `None`。
pub(crate) fn val_as_object(val: &Val) -> Option<Map<String, Value>> {
    let entries = val.as_map()?;
    let mut map = Map::with_capacity(entries.len());
    for (k, v) in entries {
        map.insert(k.to_string(), val_to_json(v));
    }
    Some(map)
}

/// 当线路来自纯分享链接提供者、没有原始 YAML 映射时，用解析好的 `LineDraft` 拼出基础定义。
pub(crate) fn draft_to_raw(line: &LineDraft) -> Map<String, Value> {
    let mut map = Map::new();
    map.insert("name".into(), Value::String(line.name.to_string()));
    map.insert("type".into(), Value::String(line.kind.to_string()));
    map.insert("server".into(), Value::String(line.server.to_string()));
    map.insert("port".into(), Value::Number(line.port.into()));
    map.insert("udp".into(), Value::Bool(!line.no_udp));
    for (k, v) in &line.settings {
        map.insert(k.clone(), toml_to_json(v));
    }
    map
}

fn toml_to_json(val: &toml::Value) -> Value {
    match val {
        toml::Value::String(s) => Value::String(s.clone()),
        toml::Value::Integer(n) => Value::Number((*n).into()),
        toml::Value::Float(f) => Number::from_f64(*f).map_or(Value::Null, Value::Number),
        toml::Value::Boolean(b) => Value::Bool(*b),
        toml::Value::Datetime(dt) => Value::String(dt.to_string()),
        toml::Value::Array(items) => Value::Array(items.iter().map(toml_to_json).collect()),
        toml::Value::Table(table) => {
            let mut map = Map::with_capacity(table.len());
            for (k, v) in table {
                map.insert(k.clone(), toml_to_json(v));
            }
            Value::Object(map)
        }
    }
}

/// 把 `*`/`?` 通配符换成和 `route` 一致的正则，给 `PROCESS-*-WILDCARD` 规则用。
pub(crate) fn wildcard_to_regex(pattern: &str) -> String {
    let mut out = String::with_capacity(pattern.len() + 8);
    out.push_str("(?s)^");
    let mut prev_star = false;
    for ch in pattern.chars() {
        match ch {
            '*' => {
                if !prev_star {
                    out.push_str(".*");
                    prev_star = true;
                }
            }
            '?' => {
                out.push('.');
                prev_star = false;
            }
            other => {
                prev_star = false;
                let mut tmp = [0u8; 4];
                out.push_str(&regex::escape(other.encode_utf8(&mut tmp)));
            }
        }
    }
    out.push('$');
    out
}

/// 从 `LineBook` 里整理出给界面看的 `LineFace` 列表，次序与配置一致。
pub(crate) fn build_line_faces(book: &LineBook) -> Vec<LineFace> {
    let need_fallback = book.entries.iter().any(|e| e.raw.is_none());
    let by_name: HashMap<&str, &LineDraft> = if need_fallback {
        book.lines.iter().map(|l| (&*l.name, l)).collect()
    } else {
        HashMap::new()
    };

    let mut out = Vec::with_capacity(book.entries.len());
    for entry in &book.entries {
        let raw = match &entry.raw {
            Some(map) => (**map).clone(),
            None => by_name.get(&*entry.canonical).map(|l| draft_to_raw(l)).unwrap_or_default(),
        };
        out.push(LineFace {
            name: entry.raw_name.clone(),
            aim: entry.aim(),
            source: entry.provider.clone(),
            raw,
        });
    }
    out
}

/// 从 YAML 节点提取 `GroupFace` 展示字段，并强制把空组兜底规整为 `REJECT`。
pub(crate) fn build_group_face(
    raw_name: Box<str>,
    canonical: &str,
    members: Vec<Box<str>>,
    item: &Val,
    notes: &mut Vec<Note>,
) -> GroupFace {
    let hidden = item.get("hidden").and_then(Val::as_bool).unwrap_or(false);
    let icon: Box<str> =
        item.get("icon").and_then(Val::as_str).map(|s| s.trim().into()).unwrap_or_default();
    let test_url: Box<str> =
        item.get("url").and_then(Val::as_str).map(|s| s.trim().into()).unwrap_or_default();
    let expected_status: Box<str> = match item.get("expected-status") {
        Some(v) => v
            .as_str()
            .map(|s| s.trim().into())
            .or_else(|| {
                v.as_str_list().map(|xs| {
                    xs.iter()
                        .map(|s| s.trim())
                        .filter(|s| !s.is_empty())
                        .collect::<Vec<_>>()
                        .join("/")
                        .into()
                })
            })
            .unwrap_or_default(),
        None => Box::default(),
    };
    if let Some(raw_fb) = item.get("empty-fallback").and_then(Val::as_non_empty)
        && !raw_fb.trim().eq_ignore_ascii_case("REJECT")
    {
        notes.push(Note {
            place: Place::Group,
            name: raw_name.clone(),
            level: Level::Changed,
            why: "组空了时我们一律拒绝，已忽略配置里写的兜底方式，改为 REJECT".into(),
        });
    }
    GroupFace {
        name: raw_name,
        aim: Aim::Group(canonical.into()),
        members,
        hidden,
        icon,
        test_url,
        expected_status,
        empty_fallback: "REJECT".into(),
    }
}

/// 决定手选组（`select`）选中谁。
///
/// `given.picks` 里写了的必须按它来：成员里没有它就填指向该名字的 `Aim`，
/// 交给核心按“选中的线路没了”拒绝，绝不回退到第一条，更绝不回退到直连。
pub(crate) fn resolve_own_pick(
    picks: &BTreeMap<Box<str>, Box<str>>,
    face_name: &str,
    group: &Group<Aim>,
    face_members: &[Box<str>],
    book: &LineBook,
    group_names: &HashMap<Box<str>, Box<str>>,
    first_lost: bool,
) -> Option<Aim> {
    let Some(pick_raw) = picks.get(face_name) else {
        let first = group.members.first().cloned();
        return first.filter(|m| *m != Aim::Direct || !first_lost);
    };
    let trimmed = pick_raw.trim();
    if trimmed == "DIRECT" {
        return Some(Aim::Direct);
    }
    if matches!(trimmed, "REJECT" | "REJECT-DROP") {
        return Some(Aim::Refuse);
    }
    if let Some(idx) =
        face_members.iter().position(|m| m.as_ref() == pick_raw.as_ref() || &**m == trimmed)
        && let Some(aim) = group.members.get(idx)
    {
        return Some(aim.clone());
    }
    if let Some(aim) = book.resolve(pick_raw).filter(|aim| group.members.contains(aim)) {
        return Some(aim);
    }
    let resolved_group =
        group_names.get(pick_raw).or_else(|| group_names.get(clean_name(pick_raw).as_str()));
    if let Some(g) = resolved_group {
        let aim = Aim::Group(g.clone());
        if group.members.contains(&aim) {
            return Some(aim);
        }
    }
    // 选中的不在当前成员里：故意返回指向原名的 Aim::Line，核心校验后会落为 Picked::Gone 并拒绝。
    Some(Aim::Line(pick_raw.clone()))
}
