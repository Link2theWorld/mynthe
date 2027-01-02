//! 线路组（`proxy-groups`）的策略映射、成员展开与防环处理。
//!
//! 管：映射 `select`/`url-test`/`fallback`/`load-balance` 策略与测速参数、
//! 展开 `proxies`/`use`/`include-all*` 成员并筛选、去掉不存在或不支持的成员、
//! 打破组套组引用环并限制嵌套深度。
//! 不管：线路提供者的加载（见 `provider.rs`）。

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};

use model::{Aim, Group, How, Ports, Probe, Spread};

use crate::book::LineBook;
use crate::keys::{GROUP, names_a_card, odd_note};
use crate::own::GroupFace;
use crate::own::raw::{MemberCollector, assign_group_picks, build_group_face, remove_group_member};
use crate::provider::GroupFilters;
use crate::text::clean_name;
use crate::yaml::Val;
use crate::{Level, MEMBER_LOST, Note, Place};

/// `model::plan::check::MAX_DEPTH` 的一致上限，保证生成的计划绝不超深。
const MAX_GROUP_DEPTH: usize = 16;

/// 线路组名称索引，供规则和 DNS 解析目标用。
pub(crate) struct GroupBook {
    pub groups: Vec<Group<Aim>>,
    alias_to_canonical: HashMap<Box<str>, Box<str>>,
}

impl GroupBook {
    pub(crate) fn resolve(&self, name: &str) -> Option<&str> {
        if let Some(c) = self.alias_to_canonical.get(name) {
            return Some(c);
        }
        let cleaned = clean_name(name);
        self.alias_to_canonical.get(cleaned.as_str()).map(Box::as_ref)
    }
}

/// 第一遍定下组名和策略，第二遍解析互相引用，最后去环和给手选组填 `picked`。
pub(crate) fn parse_proxy_groups(
    root: &Val,
    book: &LineBook,
    known_providers: &HashSet<Box<str>>,
    notes: &mut Vec<Note>,
) -> GroupBook {
    parse_proxy_groups_inner(root, book, known_providers, None, notes).0
}

/// 整份配置模式：同时产出 `GroupFace`，并按 `picks`（原来的名字）填手选结果。
pub(crate) fn parse_proxy_groups_own(
    root: &Val,
    book: &LineBook,
    known_providers: &HashSet<Box<str>>,
    picks: &BTreeMap<Box<str>, Box<str>>,
    notes: &mut Vec<Note>,
) -> (GroupBook, Vec<GroupFace>) {
    parse_proxy_groups_inner(root, book, known_providers, Some(picks), notes)
}

struct GroupMeta<'a> {
    raw_name: Box<str>,
    canonical: Box<str>,
    how: How,
    probe: Option<Probe>,
    item: Cow<'a, Val>,
}

fn parse_proxy_groups_inner(
    root: &Val,
    book: &LineBook,
    known_providers: &HashSet<Box<str>>,
    own_picks: Option<&BTreeMap<Box<str>, Box<str>>>,
    notes: &mut Vec<Note>,
) -> (GroupBook, Vec<GroupFace>) {
    let Some(seq) = root.get_any(&["proxy-groups", "Proxy Group"]).and_then(Val::as_seq) else {
        return (GroupBook { groups: Vec::new(), alias_to_canonical: HashMap::new() }, Vec::new());
    };
    let own_mode = own_picks.is_some();
    let (parsed_meta, alias_to_canonical) = collect_group_meta(seq, notes);
    let mut groups = Vec::with_capacity(parsed_meta.len());
    let mut face_members = Vec::with_capacity(if own_mode { parsed_meta.len() } else { 0 });
    let mut first_lost = HashSet::new();
    for meta in &parsed_meta {
        let (members, mut member_faces, lost) = resolve_group_members(
            &meta.canonical,
            &meta.item,
            book,
            &alias_to_canonical,
            known_providers,
            own_mode,
            notes,
        );
        if lost == Lost::First {
            first_lost.insert(meta.canonical.clone());
        }
        let mut group = Group {
            name: meta.canonical.clone(),
            how: meta.how,
            picked: None,
            members,
            probe: meta.probe.clone(),
        };
        if lost != Lost::None {
            no_silent_direct(&mut group, own_mode.then_some(&mut member_faces), notes);
        }
        groups.push(group);
        if own_mode {
            face_members.push(member_faces);
        }
    }
    break_cycles_and_depth(&mut groups, own_mode.then_some(&mut face_members), notes);
    let raw_names: Vec<Box<str>> = parsed_meta.iter().map(|m| m.raw_name.clone()).collect();
    assign_group_picks(
        &mut groups,
        &raw_names,
        &face_members,
        book,
        &alias_to_canonical,
        &first_lost,
        own_picks,
    );
    let faces = if own_mode {
        parsed_meta
            .into_iter()
            .zip(face_members)
            .map(|(m, ms)| build_group_face(m.raw_name, &m.canonical, ms, &m.item, notes))
            .collect()
    } else {
        Vec::new()
    };
    (GroupBook { groups, alias_to_canonical }, faces)
}

fn collect_group_meta<'a>(
    seq: &'a [Val],
    notes: &mut Vec<Note>,
) -> (Vec<GroupMeta<'a>>, HashMap<Box<str>, Box<str>>) {
    let mut parsed_meta = Vec::new();
    let mut used_names: HashSet<Box<str>> = HashSet::new();
    let mut alias_to_canonical: HashMap<Box<str>, Box<str>> = HashMap::new();
    for item in seq {
        if item.as_map().is_none() {
            notes.push(drop_note_group("", "线路组条目不是键值表，已跳过"));
            continue;
        }
        let raw_name = item.get("name").and_then(Val::as_str).unwrap_or_default().into_owned();
        let cleaned = clean_name(&raw_name);
        if cleaned.is_empty() {
            notes.push(drop_note_group("", "线路组缺少名字，已跳过"));
            continue;
        }
        let item = match GROUP.tidy(item) {
            Ok(tidied) => tidied.map_or(Cow::Borrowed(item), Cow::Owned),
            Err(key) => {
                notes.push(odd_note(Place::Group, &cleaned, &key));
                continue;
            }
        };
        if names_a_card(&item) {
            let why = "线路组指定了网卡（interface-name、routing-mark），暂不支持，已跳过";
            notes.push(drop_note_group(&cleaned, why));
            continue;
        }
        let Some((how, probe)) = parse_group_how_probe(&cleaned, &item, notes) else {
            continue;
        };
        let canonical = alloc_group_name(&cleaned, &mut used_names, notes);
        alias_to_canonical.entry(canonical.clone()).or_insert_with(|| canonical.clone());
        if !raw_name.is_empty() {
            alias_to_canonical.entry(raw_name.clone().into()).or_insert_with(|| canonical.clone());
        }
        parsed_meta.push(GroupMeta { raw_name: raw_name.into(), canonical, how, probe, item });
    }
    (parsed_meta, alias_to_canonical)
}

/// 订阅里写着、但我们用不了的成员。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Lost {
    None,
    Some,
    /// 排在第一的那个，也就是手选组默认要用的。
    First,
}

/// 自动组里别的成员都用不了、只剩直连时，不能变成一直直连：改成拒绝。
fn no_silent_direct(
    group: &mut Group<Aim>,
    face_members: Option<&mut Vec<Box<str>>>,
    notes: &mut Vec<Note>,
) {
    if group.how == How::Pick || group.members.iter().any(|m| *m != Aim::Direct) {
        return;
    }
    if let Some(only) = group.members.first_mut() {
        *only = Aim::Refuse;
        if let Some(first_face) = face_members.and_then(|v| v.first_mut()) {
            *first_face = "REJECT".into();
        }
        notes.push(Note {
            place: Place::Group,
            name: group.name.clone(),
            level: Level::Changed,
            why: "里面的线路都用不了，只剩直连；为了不漏出真实地址，改成了拒绝".into(),
        });
    }
}

fn drop_note_group(name: &str, why: &str) -> Note {
    Note { place: Place::Group, name: name.into(), level: Level::Dropped, why: why.into() }
}

fn alloc_group_name(base: &str, used: &mut HashSet<Box<str>>, notes: &mut Vec<Note>) -> Box<str> {
    if used.insert(base.into()) {
        return base.into();
    }
    let mut n = 2usize;
    loop {
        let candidate: Box<str> = format!("{base} {n}").into();
        if used.insert(candidate.clone()) {
            notes.push(Note {
                place: Place::Group,
                name: candidate.clone(),
                level: Level::Changed,
                why: "线路组名字重复，已自动加上序号".into(),
            });
            return candidate;
        }
        n += 1;
    }
}

fn parse_group_how_probe(
    name: &str,
    item: &Val,
    notes: &mut Vec<Note>,
) -> Option<(How, Option<Probe>)> {
    let gtype =
        item.get("type").and_then(Val::as_non_empty).map(|s| s.trim().to_ascii_lowercase())?;
    let how = match gtype.as_str() {
        "select" => How::Pick,
        "url-test" => {
            let margin_ms = item.get("tolerance").and_then(Val::as_u32).unwrap_or(0);
            How::Fastest { margin_ms }
        }
        "fallback" => How::First,
        "load-balance" => {
            let strategy = item
                .get("strategy")
                .and_then(Val::as_str)
                .map(|s| s.trim().to_ascii_lowercase())
                .unwrap_or_else(|| "consistent-hashing".into());
            let spread = match strategy.as_str() {
                "" | "consistent-hashing" => Spread::Site,
                "round-robin" => Spread::Turn,
                "sticky-sessions" => Spread::SourceAndSite,
                _ => {
                    notes.push(Note {
                        place: Place::Group,
                        name: name.into(),
                        level: Level::Changed,
                        why: "不认识的负载均衡策略，已改用按网站固定分配".into(),
                    });
                    Spread::Site
                }
            };
            How::Spread(spread)
        }
        "relay" => {
            notes.push(drop_note_group(name, "暂不支持链式线路组（relay），已跳过"));
            return None;
        }
        _ => {
            notes.push(drop_note_group(name, "不支持该线路组类型，已跳过"));
            return None;
        }
    };
    let probe = if how == How::Pick { None } else { parse_probe(item) };
    Some((how, probe))
}

fn parse_probe(item: &Val) -> Option<Probe> {
    let url = item.get("url").and_then(Val::as_non_empty);
    let interval = item.get("interval").and_then(Val::as_u64);
    let timeout = item.get("timeout").and_then(Val::as_u32);
    let lazy = item.get("lazy").and_then(Val::as_bool);
    let expected = item.get("expected-status");
    if url.is_none()
        && interval.is_none()
        && timeout.is_none()
        && lazy.is_none()
        && expected.is_none()
    {
        return None;
    }
    let mut probe = Probe::default();
    if let Some(u) = url {
        probe.url = u.trim().into();
    }
    if let Some(i) = interval {
        probe.every_s = i;
    }
    if let Some(t) = timeout.filter(|n| *n > 0) {
        probe.timeout_ms = t;
    }
    if let Some(l) = lazy {
        probe.only_when_used = l;
    }
    if let Some(exp) = expected {
        probe.expect = parse_expected_status(exp);
    }
    Some(probe)
}

fn parse_expected_status(val: &Val) -> Vec<Ports> {
    let Some(list) = val.as_str_list() else { return Vec::new() };
    let mut out = Vec::new();
    for item in list {
        let t = item.trim();
        if t == "*" || t.is_empty() {
            return Vec::new();
        }
        for piece in t.split(['/', ',']) {
            if let Some(ports) = Ports::parse(piece.trim()) {
                out.push(ports);
            }
        }
    }
    out
}

fn resolve_group_members(
    group_name: &str,
    item: &Val,
    book: &LineBook,
    group_names: &HashMap<Box<str>, Box<str>>,
    known_providers: &HashSet<Box<str>>,
    own_mode: bool,
    notes: &mut Vec<Note>,
) -> (Vec<Aim>, Vec<Box<str>>, Lost) {
    let mut col = MemberCollector::new(own_mode);
    let mut lost = push_explicit_members(group_name, item, book, group_names, &mut col, notes);

    let filters = GroupFilters::compile(group_name, Place::Group, item, notes);
    if filters.is_shut() && lost == Lost::None {
        lost = Lost::Some;
    }
    if let Some(uses) = item.get("use").and_then(Val::as_str_list) {
        for prov in uses {
            let prov_t = prov.trim();
            if !known_providers.contains(prov_t) {
                notes.push(Note {
                    place: Place::Group,
                    name: group_name.into(),
                    level: Level::Changed,
                    why: "引用了不存在的线路提供者，已忽略".into(),
                });
                continue;
            }
            let mut had_any = false;
            for entry in &book.entries {
                if entry.provider.as_deref() == Some(prov_t) {
                    had_any = true;
                    if filters.allows(&entry.display_name, &entry.kind) {
                        col.push(entry.aim(), &entry.raw_name);
                    }
                }
            }
            if !had_any && lost == Lost::None {
                // 名单内容尚未拿到时记为缺成员，避免自动组只剩直连时悄悄直连。
                lost = Lost::Some;
            }
        }
    }

    let inc_all = item.get("include-all").and_then(Val::as_bool) == Some(true);
    let inc_proxies = item.get("include-all-proxies").and_then(Val::as_bool) == Some(true);
    let inc_providers = item.get("include-all-providers").and_then(Val::as_bool) == Some(true);
    if inc_all || inc_proxies || inc_providers {
        for entry in &book.entries {
            let take = inc_all
                || (inc_proxies && entry.provider.is_none())
                || (inc_providers && entry.provider.is_some());
            if take && filters.allows(&entry.display_name, &entry.kind) {
                col.push(entry.aim(), &entry.raw_name);
            }
        }
    }

    (col.members, col.faces, lost)
}

fn push_explicit_members(
    group_name: &str,
    item: &Val,
    book: &LineBook,
    group_names: &HashMap<Box<str>, Box<str>>,
    col: &mut MemberCollector,
    notes: &mut Vec<Note>,
) -> Lost {
    let mut lost = Lost::None;
    let Some(list) = item.get("proxies").and_then(Val::as_str_list) else { return lost };
    for (at, raw_member) in list.iter().enumerate() {
        match raw_member.trim() {
            "DIRECT" => col.push(Aim::Direct, "DIRECT"),
            "REJECT" | "REJECT-DROP" => col.push(Aim::Refuse, "REJECT"),
            "PASS" | "COMPATIBLE" => notes.push(Note {
                place: Place::Group,
                name: group_name.into(),
                level: Level::Changed,
                why: "去掉了不支持的内置成员（PASS/COMPATIBLE）".into(),
            }),
            other => {
                if let Some(aim) = resolve_named_target(other, book, group_names) {
                    col.push(aim, other);
                } else {
                    if lost != Lost::First {
                        lost = if at == 0 { Lost::First } else { Lost::Some };
                    }
                    notes.push(Note {
                        place: Place::Group,
                        name: group_name.into(),
                        level: Level::Changed,
                        why: MEMBER_LOST.into(),
                    });
                }
            }
        }
    }
    lost
}

fn resolve_named_target(
    raw: &str,
    book: &LineBook,
    group_names: &HashMap<Box<str>, Box<str>>,
) -> Option<Aim> {
    if let Some(line) = book.resolve(raw) {
        return Some(line);
    }
    if let Some(group) = group_names.get(raw) {
        return Some(Aim::Group(group.clone()));
    }
    let cleaned = clean_name(raw);
    group_names.get(cleaned.as_str()).map(|g| Aim::Group(g.clone()))
}

fn break_cycles_and_depth(
    groups: &mut [Group<Aim>],
    mut face_members: Option<&mut [Vec<Box<str>>]>,
    notes: &mut Vec<Note>,
) {
    let idx_by_name: HashMap<Box<str>, usize> =
        groups.iter().enumerate().map(|(i, g)| (g.name.clone(), i)).collect();
    let mut state = vec![0u8; groups.len()];
    let mut bad_edges: Vec<(usize, Box<str>)> = Vec::new();
    for start in 0..groups.len() {
        if state.get(start).copied() == Some(0) {
            dfs_cycles(start, groups, &idx_by_name, &mut state, &mut bad_edges);
        }
    }
    for (u, target_name) in bad_edges {
        if let Some(g) = groups.get_mut(u) {
            let face = face_members.as_deref_mut().and_then(|fs| fs.get_mut(u));
            remove_group_member(&mut g.members, face, &target_name);
            notes.push(Note {
                place: Place::Group,
                name: g.name.clone(),
                level: Level::Changed,
                why: "线路组互相引用形成了环，已去掉造成环的成员".into(),
            });
        }
    }

    let mut depth = vec![0usize; groups.len()];
    for i in 0..groups.len() {
        trim_deep_edges(i, groups, face_members.as_deref_mut(), &idx_by_name, &mut depth, notes);
    }
}

fn dfs_cycles(
    u: usize,
    groups: &[Group<Aim>],
    idx_by_name: &HashMap<Box<str>, usize>,
    state: &mut [u8],
    bad_edges: &mut Vec<(usize, Box<str>)>,
) {
    if let Some(s) = state.get_mut(u) {
        *s = 1;
    }
    let Some(group) = groups.get(u) else { return };
    for member in &group.members {
        let Aim::Group(target) = member else { continue };
        let Some(&v) = idx_by_name.get(target) else { continue };
        match state.get(v).copied() {
            Some(1) => bad_edges.push((u, target.clone())),
            Some(0) => dfs_cycles(v, groups, idx_by_name, state, bad_edges),
            _ => {}
        }
    }
    if let Some(s) = state.get_mut(u) {
        *s = 2;
    }
}

fn trim_deep_edges(
    u: usize,
    groups: &mut [Group<Aim>],
    mut face_members: Option<&mut [Vec<Box<str>>]>,
    idx_by_name: &HashMap<Box<str>, usize>,
    depth: &mut [usize],
    notes: &mut Vec<Note>,
) -> usize {
    if let Some(&d) = depth.get(u)
        && d > 0
    {
        return d;
    }
    let child_groups: Vec<(Box<str>, usize)> = groups
        .get(u)
        .map(|g| {
            g.members
                .iter()
                .filter_map(|m| match m {
                    Aim::Group(n) => idx_by_name.get(n).map(|&idx| (n.clone(), idx)),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default();

    let mut max_child = 0usize;
    let mut too_deep: Vec<Box<str>> = Vec::new();
    for (child_name, v) in child_groups {
        let child_d =
            trim_deep_edges(v, groups, face_members.as_deref_mut(), idx_by_name, depth, notes);
        if child_d >= MAX_GROUP_DEPTH {
            too_deep.push(child_name);
        } else if child_d > max_child {
            max_child = child_d;
        }
    }
    if !too_deep.is_empty()
        && let Some(g) = groups.get_mut(u)
    {
        for target in too_deep {
            let face = face_members.as_deref_mut().and_then(|fs| fs.get_mut(u));
            remove_group_member(&mut g.members, face, &target);
            notes.push(Note {
                place: Place::Group,
                name: g.name.clone(),
                level: Level::Changed,
                why: "线路组嵌套超过上限，已去掉过深的成员".into(),
            });
        }
    }
    let my_depth = max_child + 1;
    if let Some(slot) = depth.get_mut(u) {
        *slot = my_depth;
    }
    my_depth
}

/// 供规则、规则集更新和 DNS 共用的去处查找（规则场景下优先认线路组，其次认线路）。
pub(crate) fn resolve_target_aim(raw: &str, book: &LineBook, groups: &GroupBook) -> Option<Aim> {
    match raw.trim() {
        "DIRECT" => Some(Aim::Direct),
        "REJECT" | "REJECT-DROP" => Some(Aim::Refuse),
        "PASS" | "COMPATIBLE" => None,
        other => {
            if let Some(g) = groups.resolve(other) {
                Some(Aim::Group(g.into()))
            } else {
                book.resolve(other)
            }
        }
    }
}
