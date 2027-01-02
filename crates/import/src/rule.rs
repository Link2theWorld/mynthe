//! 分流规则（`rules`）与子规则（`sub-rules`）解析。
//!
//! 管：全部 Clash 规则类型映射到 `When`、`no-resolve`/`src`/`look_up` 判定、
//! `SUB-RULE` 展开、相邻同类规则合并，以及丢弃规则时的安全提醒。
//! 不管：规则集提供者（见 `set.rs`）、DNS 规则（见 `dns.rs`）。

use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt;

use model::{Aim, Rule, SetKind, When};

use crate::book::LineBook;
use crate::condition::{
    MAX_LOGIC_DEPTH, RuleCtx, is_unsure, known, parse_bracket_condition, parse_condition,
    split_pattern, split_top_level_commas,
};
use crate::group::{GroupBook, resolve_target_aim};
use crate::lines::Lines;
use crate::own::RuleFaces;
use crate::own::raw::{RuleParts, ascii_upper_cow, may_join, split_rule_parts};
use crate::yaml::Val;
use crate::{Level, Note, Place};

/// 规则解析产出：合并好的规则表、可选的原样展示表，以及 `MATCH`/`FINAL` 去处。
pub(crate) struct ParsedRules {
    pub rules: Vec<Rule<Aim>>,
    pub faces: RuleFaces,
    pub match_target: Option<Aim>,
}

/// 理多少条规则叫一声 `Given::breathe`。
const BREATH: usize = 1 << 14;

/// 说的是哪一条规则，写进提醒里。
#[derive(Clone, Copy)]
enum Spot<'a> {
    Line(usize),
    /// 只管一个口子的子规则里的。
    Door(&'a str),
}

impl fmt::Display for Spot<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Line(at) => write!(f, "第 {at} 条规则"),
            Self::Door(name) => write!(f, "入口 {name} 的子规则里有一条"),
        }
    }
}

struct OuterRule {
    when: When,
    look_up: bool,
    text: Box<str>,
}

struct RuleState<'a> {
    ctx: RuleCtx<'a>,
    out: Vec<Rule<Aim>>,
    faces: Option<RuleFaces>,
    match_target: Option<Aim>,
    notes: &'a mut Vec<Note>,
}

/// 解析 Clash `rules`（以及被 `SUB-RULE` 引用的 `sub-rules`）。
pub(crate) fn parse_rules(
    root: &Val,
    book: &LineBook,
    groups: &GroupBook,
    set_kinds: &HashMap<Box<str>, SetKind>,
    notes: &mut Vec<Note>,
) -> ParsedRules {
    let mut rules = Lines::default();
    for item in root.get_any(&["rules", "Rule"]).and_then(Val::as_seq).unwrap_or_default() {
        rules.push(&item.as_str().unwrap_or_default());
    }
    parse_rules_inner((root, rules, None), book, groups, set_kinds, None, notes)
}

/// 整份配置模式：同时产出与 `rules` 一一对应的 `RuleFace`。
/// `own_rules` 里的口子只看自己那一组子规则，都没对上就拒绝，所以排在总规则前面。
pub(crate) fn parse_rules_with_faces(
    from: (&Val, Lines, Option<fn()>),
    book: &LineBook,
    groups: &GroupBook,
    set_kinds: &HashMap<Box<str>, SetKind>,
    own_rules: &[(Box<str>, Box<str>)],
    notes: &mut Vec<Note>,
) -> ParsedRules {
    parse_rules_inner(from, book, groups, set_kinds, Some(own_rules), notes)
}

/// `rules` 是从配置里拿出来的那一节，理完一条放掉一条。
fn parse_rules_inner(
    (root, rules, breathe): (&Val, Lines, Option<fn()>),
    book: &LineBook,
    groups: &GroupBook,
    set_kinds: &HashMap<Box<str>, SetKind>,
    own: Option<&[(Box<str>, Box<str>)]>,
    notes: &mut Vec<Note>,
) -> ParsedRules {
    let mut sub_rules = HashMap::new();
    if let Some(entries) = root.get("sub-rules").and_then(Val::as_map) {
        for (k, v) in entries {
            if let Some(seq) = v.as_seq() {
                sub_rules.insert(k.clone(), seq);
            }
        }
    }
    let mut state = RuleState {
        ctx: RuleCtx { book, groups, set_kinds, sub_rules },
        out: Vec::new(),
        faces: own.is_some().then(RuleFaces::default),
        match_target: None,
        notes,
    };

    for (door, rules) in own.unwrap_or_default() {
        state.parse_door(door, rules);
    }
    state.out.reserve(rules.len().min(1 << 20));
    let mut idx = 0;
    rules.each(|text| {
        idx += 1;
        match text.trim() {
            "" => state.notes.push(rule_drop_note(Spot::Line(idx), false, "不是有效文字")),
            text => state.parse_entry(text, Spot::Line(idx), None, 0),
        }
        if let Some(breathe) = breathe.filter(|_| idx.is_multiple_of(BREATH)) {
            breathe();
        }
    });
    let faces = state.faces.map(RuleFaces::finish).unwrap_or_default();
    ParsedRules { rules: state.out, faces, match_target: state.match_target }
}

impl RuleState<'_> {
    /// 一个口子自己的那一组规则。
    fn parse_door(&mut self, door: &str, rules: &str) {
        let at = Spot::Door(door);
        let mine = || When::Entry(vec![door.into()]);
        let outer =
            OuterRule { when: mine(), look_up: false, text: format!("(IN-NAME,{door})").into() };
        match self.ctx.sub_rules.get(rules).copied() {
            Some(seq) => {
                for text in seq.iter().filter_map(Val::as_non_empty) {
                    self.parse_entry(text.trim(), at, Some(&outer), 1);
                }
            }
            None => self.notes.push(Note {
                place: Place::Other,
                name: door.into(),
                level: Level::Changed,
                why: "入口指定的子规则不存在，从这里进来的都会拒绝".into(),
            }),
        }
        // 都没对上的不能接着看总规则。
        push_merged_rule(
            &mut self.out,
            self.faces.as_mut(),
            Rule { when: mine(), to: Aim::Refuse, look_up: false },
            ("SUB-RULE", &format!("{},MATCH", outer.text), "REJECT"),
        );
    }

    fn parse_entry(&mut self, raw: &str, at: Spot<'_>, outer: Option<&OuterRule>, depth: usize) {
        if depth > MAX_LOGIC_DEPTH {
            self.notes.push(rule_drop_note(at, true, "子规则嵌套过深"));
            return;
        }
        let whole = split_pattern(raw);
        let parts = match &whole {
            Some(whole) => RuleParts::Inline(*whole, 3),
            None => split_rule_parts(raw, split_top_level_commas),
        };
        let slice = parts.as_slice();
        let Some(kind_raw) = slice.first() else {
            self.notes.push(rule_drop_note(at, false, "规则为空"));
            return;
        };
        let kind = ascii_upper_cow(kind_raw.trim());

        if kind == "MATCH" || kind == "FINAL" {
            self.parse_match(&kind, slice, at, outer);
            return;
        }
        if kind == "SUB-RULE" {
            self.parse_sub_rule(slice, at, outer, depth);
            return;
        }

        if slice.len() < 3 {
            self.notes.push(rule_drop_note(at, true, "规则字段不全"));
            return;
        }
        let (Some(payload), Some(target_raw)) = (slice.get(1), slice.get(2)) else { return };
        let flags = slice.get(3..).unwrap_or(&[]);

        let (when, look_up) = parse_condition(&kind, payload, flags, depth, &self.ctx);
        let Some(to) = self.target(target_raw, at) else { return };
        if is_unsure(&when) {
            self.notes.push(unsure_note(at, &to));
        }
        let (final_when, final_lookup) = match outer {
            Some(o) => both(&o.when, o.look_up, (when, look_up), &self.ctx),
            None => (when, look_up),
        };
        let (face_kind, face_payload): (&str, Cow<'_, str>) = match outer {
            Some(o) => ("SUB-RULE", Cow::Owned(format!("{},{kind},{}", o.text, payload.trim()))),
            None => (&kind, Cow::Borrowed(payload.trim())),
        };
        push_merged_rule(
            &mut self.out,
            self.faces.as_mut(),
            Rule { when: final_when, to, look_up: final_lookup },
            (face_kind, &face_payload, target_raw.trim()),
        );
    }

    /// 规则的去处。指着的线路或线路组用不了时改成拒绝：整条丢掉的话，
    /// 本来要走线路的流量可能被后面的直连规则接过去。写着 `PASS` 的才真的跳过。
    fn target(&mut self, raw: &str, at: Spot<'_>) -> Option<Aim> {
        if let Some(to) = resolve_target_aim(raw, self.ctx.book, self.ctx.groups) {
            return Some(to);
        }
        if matches!(raw.trim(), "PASS" | "COMPATIBLE") {
            // 配置自己说的，照做就是，不算丢了一条。
            let why = format!("{at}写着跳过（PASS），接着看后面的").into();
            self.notes.push(Note {
                place: Place::Rule,
                name: "".into(),
                level: Level::Ignored,
                why,
            });
            return None;
        }
        self.notes.push(Note {
            place: Place::Rule,
            name: "".into(),
            level: Level::Changed,
            why: format!("{at}指向的线路或线路组用不了，改成了拒绝").into(),
        });
        Some(Aim::Refuse)
    }

    fn parse_match(&mut self, kind: &str, parts: &[&str], at: Spot<'_>, outer: Option<&OuterRule>) {
        let Some(target_raw) = parts.get(1) else {
            self.notes.push(rule_drop_note(at, true, "缺少去处"));
            return;
        };
        let Some(to) = self.target(target_raw, at) else { return };
        if outer.is_none() && self.match_target.is_none() {
            self.match_target = Some(to.clone());
        }
        let (when, look_up) = match outer {
            Some(o) => (o.when.clone(), o.look_up),
            None => (When::Always, false),
        };
        let (face_kind, face_payload): (&str, Cow<'_, str>) = match outer {
            Some(o) => ("SUB-RULE", Cow::Owned(format!("{},{kind}", o.text))),
            None => (kind, Cow::Borrowed("")),
        };
        push_merged_rule(
            &mut self.out,
            self.faces.as_mut(),
            Rule { when, to, look_up },
            (face_kind, &face_payload, target_raw.trim()),
        );
    }

    fn parse_sub_rule(
        &mut self,
        parts: &[&str],
        at: Spot<'_>,
        outer: Option<&OuterRule>,
        depth: usize,
    ) {
        if depth >= MAX_LOGIC_DEPTH {
            self.notes.push(rule_drop_note(at, true, "子规则嵌套过深"));
            return;
        }
        if parts.len() < 3 {
            self.notes.push(rule_drop_note(at, true, "SUB-RULE 写法不完整"));
            return;
        }
        let (Some(cond_raw), Some(sub_name)) = (parts.get(1), parts.get(2)) else { return };
        let (cond_when, cond_lookup) = parse_bracket_condition(cond_raw, depth + 1, &self.ctx);
        let Some(&sub_seq) = self.ctx.sub_rules.get(sub_name.trim()) else {
            self.notes.push(rule_drop_note(at, true, "SUB-RULE 指向的子规则集不存在"));
            return;
        };
        let (when, look_up, text) = match outer {
            Some(o) => {
                let (w, lu) = both(&o.when, o.look_up, (cond_when, cond_lookup), &self.ctx);
                (w, lu, format!("{},{}", o.text, cond_raw.trim()).into_boxed_str())
            }
            None => (cond_when, cond_lookup, cond_raw.trim().into()),
        };
        let combined = OuterRule { when, look_up, text };
        for inner_item in sub_seq {
            if let Some(inner_text) = inner_item.as_non_empty() {
                self.parse_entry(inner_text.trim(), at, Some(&combined), depth + 1);
            }
        }
    }
}

fn unsure_note(at: Spot<'_>, to: &Aim) -> Note {
    let then = match to {
        Aim::Direct | Aim::Refuse => "当作没有这一条",
        _ => "它可能管到的连接，后面的规则要是说直连，会改成拒绝",
    };
    let why = format!("{at}的类型或内容认不出来：{then}").into();
    Note { place: Place::Rule, name: "".into(), level: Level::Changed, why }
}

fn rule_drop_note(at: Spot<'_>, may_leak: bool, reason: &str) -> Note {
    let why = if may_leak {
        format!("{at}{reason}，已跳过；本来要走线路的流量可能会按后面的规则走")
    } else {
        format!("{at}{reason}，已跳过")
    };
    Note { place: Place::Rule, name: "".into(), level: Level::Dropped, why: why.into() }
}

fn combine_all(a: When, b: When) -> When {
    match (a, b) {
        (When::Always, other) | (other, When::Always) => other,
        (When::All(mut xs), When::All(ys)) => {
            xs.extend(ys);
            When::All(xs)
        }
        (When::All(mut xs), y) => {
            xs.push(y);
            When::All(xs)
        }
        (x, y) => When::All(vec![x, y]),
    }
}

/// 外面的条件和里面的条件都要对上，先看外面的。
fn both(outer_when: &When, outer_lu: bool, inner: (When, bool), ctx: &RuleCtx<'_>) -> (When, bool) {
    let look_up = outer_lu || inner.1;
    let mark = |(when, own): (When, bool)| if look_up && !own { known(when, ctx) } else { when };
    (combine_all(mark((outer_when.clone(), outer_lu)), mark(inner)), look_up)
}

/// 相邻同去处、同 `look_up`、同种条件直接合进上一条，保持严格次序。
pub(crate) fn push_merged_rule(
    out: &mut Vec<Rule<Aim>>,
    faces: Option<&mut RuleFaces>,
    new_rule: Rule<Aim>,
    face: (&str, &str, &str),
) {
    let Rule { when, to, look_up } = new_rule;
    let may = faces.is_none() || may_join(face.0);
    let last = out.last_mut().filter(|last| may && last.to == to && last.look_up == look_up);
    let apart = match last {
        Some(last) => merge_when_pair(&mut last.when, when).err(),
        None => Some(when),
    };
    if let Some(faces) = faces {
        faces.push(face, apart.is_none());
    }
    out.extend(apart.map(|when| Rule { when, to, look_up }));
}

fn merge_when_pair(lhs: &mut When, rhs: When) -> Result<(), When> {
    match (lhs, rhs) {
        (When::Unsure, When::Unsure) => Ok(()),
        (When::Name(a), When::Name(b))
        | (When::Suffix(a), When::Suffix(b))
        | (When::Keyword(a), When::Keyword(b))
        | (When::Wildcard(a), When::Wildcard(b))
        | (When::Pattern(a), When::Pattern(b))
        | (When::Site(a), When::Site(b))
        | (When::Address(a), When::Address(b))
        | (When::AddressTail(a), When::AddressTail(b))
        | (When::Country(a), When::Country(b))
        | (When::From(a), When::From(b))
        | (When::FromTail(a), When::FromTail(b))
        | (When::FromCountry(a), When::FromCountry(b))
        | (When::Entry(a), When::Entry(b))
        | (When::EntryKind(a), When::EntryKind(b))
        | (When::EntryUser(a), When::EntryUser(b))
        | (When::Program(a), When::Program(b))
        | (When::ProgramPath(a), When::ProgramPath(b))
        | (When::ProgramPattern(a), When::ProgramPattern(b))
        | (When::ProgramPathPattern(a), When::ProgramPathPattern(b))
        | (When::Set(a), When::Set(b))
        | (When::FromSet(a), When::FromSet(b)) => {
            // 大多只有两三条，照平常那样一次翻一倍会空出一大截。
            if a.len() < 8 {
                a.reserve_exact(b.len());
            }
            a.extend(b);
            Ok(())
        }
        (When::Asn(a), When::Asn(b))
        | (When::FromAsn(a), When::FromAsn(b))
        | (When::UserId(a), When::UserId(b)) => {
            a.extend(b);
            Ok(())
        }
        (When::FromPort(a), When::FromPort(b))
        | (When::EntryPort(a), When::EntryPort(b))
        | (When::Port(a), When::Port(b)) => {
            a.extend(b);
            Ok(())
        }
        (_, other) => Err(other),
    }
}
