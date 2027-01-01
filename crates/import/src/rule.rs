//! 分流规则（`rules`）与子规则（`sub-rules`）解析。
//!
//! 管：全部 Clash 规则类型映射到 `When`、`no-resolve`/`src`/`look_up` 判定、
//! `SUB-RULE` 展开、相邻同类规则合并，以及丢弃规则时的安全提醒。
//! 不管：规则集提供者（见 `set.rs`）、DNS 规则（见 `dns.rs`）。

use std::borrow::Cow;
use std::collections::HashMap;

use model::{Aim, Ports, Rule, SetKind, Transport, When};

use crate::book::LineBook;
use crate::group::{GroupBook, resolve_target_aim};
use crate::own::RuleFace;
use crate::own::raw::{RuleFaceList, ascii_upper_cow, split_rule_parts, wildcard_to_regex};
use crate::text::{normalize_cidr, normalize_tail};
use crate::yaml::Val;
use crate::{Level, Note, Place};

/// 限制逻辑规则和 `SUB-RULE` 嵌套层数，防递归炸弹。
const MAX_LOGIC_DEPTH: usize = 8;

/// 规则解析产出：合并好的规则表、可选的原样展示表，以及 `MATCH`/`FINAL` 去处。
pub(crate) struct ParsedRules {
    pub rules: Vec<Rule<Aim>>,
    pub faces: Vec<RuleFace>,
    pub match_target: Option<Aim>,
}

struct OuterRule {
    when: When,
    look_up: bool,
    text: Box<str>,
}

struct RuleCtx<'a> {
    book: &'a LineBook,
    groups: &'a GroupBook,
    set_kinds: &'a HashMap<Box<str>, SetKind>,
    sub_rules: HashMap<Box<str>, &'a [Val]>,
}

struct RuleState<'a> {
    ctx: RuleCtx<'a>,
    out: Vec<Rule<Aim>>,
    faces: Option<RuleFaceList>,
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
    parse_rules_inner(root, book, groups, set_kinds, false, notes)
}

/// 整份配置模式：同时产出与 `rules` 一一对应的 `RuleFace`。
pub(crate) fn parse_rules_with_faces(
    root: &Val,
    book: &LineBook,
    groups: &GroupBook,
    set_kinds: &HashMap<Box<str>, SetKind>,
    notes: &mut Vec<Note>,
) -> ParsedRules {
    parse_rules_inner(root, book, groups, set_kinds, true, notes)
}

fn parse_rules_inner(
    root: &Val,
    book: &LineBook,
    groups: &GroupBook,
    set_kinds: &HashMap<Box<str>, SetKind>,
    collect_faces: bool,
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
        faces: collect_faces.then(RuleFaceList::default),
        match_target: None,
        notes,
    };

    if let Some(seq) = root.get_any(&["rules", "Rule"]).and_then(Val::as_seq) {
        for (idx, item) in seq.iter().enumerate() {
            let line_no = idx + 1;
            let Some(text) = item.as_non_empty() else {
                state.notes.push(rule_drop_note(line_no, false, "不是有效文字"));
                continue;
            };
            state.parse_entry(text.trim(), line_no, None, 0);
        }
    }
    let faces = state.faces.map(RuleFaceList::finish).unwrap_or_default();
    ParsedRules { rules: state.out, faces, match_target: state.match_target }
}

impl RuleState<'_> {
    fn parse_entry(&mut self, raw: &str, line_no: usize, outer: Option<&OuterRule>, depth: usize) {
        if depth > MAX_LOGIC_DEPTH {
            self.notes.push(rule_drop_note(line_no, true, "子规则嵌套过深"));
            return;
        }
        let parts = split_rule_parts(raw, split_top_level_commas);
        let slice = parts.as_slice();
        let Some(kind_raw) = slice.first() else {
            self.notes.push(rule_drop_note(line_no, false, "规则为空"));
            return;
        };
        let kind = ascii_upper_cow(kind_raw.trim());

        if kind == "MATCH" || kind == "FINAL" {
            self.parse_match(&kind, slice, line_no, outer);
            return;
        }
        if kind == "SUB-RULE" {
            self.parse_sub_rule(slice, line_no, outer, depth);
            return;
        }

        if slice.len() < 3 {
            self.notes.push(rule_drop_note(line_no, true, "规则字段不全"));
            return;
        }
        let (Some(payload), Some(target_raw)) = (slice.get(1), slice.get(2)) else { return };
        let may_leak = !is_direct_or_refuse(target_raw);
        let flags = slice.get(3..).unwrap_or(&[]);

        let Some((when, look_up)) = parse_condition(&kind, payload, flags, depth, &self.ctx) else {
            self.notes.push(rule_drop_note(line_no, may_leak, "的类型或内容认不出来"));
            return;
        };
        let Some(to) = self.target(target_raw, line_no) else { return };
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
    fn target(&mut self, raw: &str, line_no: usize) -> Option<Aim> {
        if let Some(to) = resolve_target_aim(raw, self.ctx.book, self.ctx.groups) {
            return Some(to);
        }
        if matches!(raw.trim(), "PASS" | "COMPATIBLE") {
            self.notes.push(rule_drop_note(line_no, false, "写着跳过（PASS）"));
            return None;
        }
        self.notes.push(Note {
            place: Place::Rule,
            name: "".into(),
            level: Level::Changed,
            why: format!("第 {line_no} 条规则指向的线路或线路组用不了，改成了拒绝").into(),
        });
        Some(Aim::Refuse)
    }

    fn parse_match(
        &mut self,
        kind: &str,
        parts: &[&str],
        line_no: usize,
        outer: Option<&OuterRule>,
    ) {
        let Some(target_raw) = parts.get(1) else {
            self.notes.push(rule_drop_note(line_no, true, "缺少去处"));
            return;
        };
        let Some(to) = self.target(target_raw, line_no) else { return };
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
        line_no: usize,
        outer: Option<&OuterRule>,
        depth: usize,
    ) {
        if depth >= MAX_LOGIC_DEPTH {
            self.notes.push(rule_drop_note(line_no, true, "子规则嵌套过深"));
            return;
        }
        if parts.len() < 3 {
            self.notes.push(rule_drop_note(line_no, true, "SUB-RULE 写法不完整"));
            return;
        }
        let (Some(cond_raw), Some(sub_name)) = (parts.get(1), parts.get(2)) else { return };
        let Some((cond_when, cond_lookup)) =
            parse_bracket_condition(cond_raw, depth + 1, &self.ctx)
        else {
            self.notes.push(rule_drop_note(line_no, true, "SUB-RULE 的条件无法识别"));
            return;
        };
        let Some(&sub_seq) = self.ctx.sub_rules.get(sub_name.trim()) else {
            self.notes.push(rule_drop_note(line_no, true, "SUB-RULE 指向的子规则集不存在"));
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
                self.parse_entry(inner_text.trim(), line_no, Some(&combined), depth + 1);
            }
        }
    }
}

fn is_direct_or_refuse(target: &str) -> bool {
    matches!(target.trim(), "DIRECT" | "REJECT" | "REJECT-DROP")
}

fn rule_drop_note(line_no: usize, may_leak: bool, reason: &str) -> Note {
    let why = if may_leak {
        format!("第 {line_no} 条规则{reason}，已跳过；本来要走线路的流量可能会按后面的规则走")
    } else {
        format!("第 {line_no} 条规则{reason}，已跳过")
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

/// 里面要看目标地址的，写明不为它查。
fn known(when: When, ctx: &RuleCtx<'_>) -> When {
    if looks_at_address(&when, ctx) { When::Known(Box::new(when)) } else { when }
}

fn looks_at_address(when: &When, ctx: &RuleCtx<'_>) -> bool {
    match when {
        When::Address(_) | When::AddressTail(_) | When::Country(_) | When::Asn(_) => true,
        When::Set(names) => {
            names.iter().any(|n| ctx.set_kinds.get(&**n).is_some_and(|k| *k != SetKind::Names))
        }
        When::All(list) | When::Either(list) => list.iter().any(|w| looks_at_address(w, ctx)),
        When::Not(inner) => looks_at_address(inner, ctx),
        _ => false,
    }
}

/// 外面的条件和里面的条件都要对上，先看外面的。
fn both(outer_when: &When, outer_lu: bool, inner: (When, bool), ctx: &RuleCtx<'_>) -> (When, bool) {
    let look_up = outer_lu || inner.1;
    let mark = |(when, own): (When, bool)| if look_up && !own { known(when, ctx) } else { when };
    (combine_all(mark((outer_when.clone(), outer_lu)), mark(inner)), look_up)
}

fn parse_bracket_condition(raw: &str, depth: usize, ctx: &RuleCtx<'_>) -> Option<(When, bool)> {
    if depth > MAX_LOGIC_DEPTH {
        return None;
    }
    let inner = strip_outer_parens(raw.trim())?;
    let parts = split_top_level_commas(inner);
    let kind = parts.first()?.trim().to_ascii_uppercase();
    let payload = parts.get(1)?;
    let flags = parts.get(2..).unwrap_or(&[]);
    parse_condition(&kind, payload, flags, depth, ctx)
}

fn parse_condition(
    kind: &str,
    payload: &str,
    flags: &[&str],
    depth: usize,
    ctx: &RuleCtx<'_>,
) -> Option<(When, bool)> {
    let no_resolve = flags.iter().any(|f| f.trim().eq_ignore_ascii_case("no-resolve"));
    let is_src = flags.iter().any(|f| f.trim().eq_ignore_ascii_case("src"));
    let val = payload.trim();

    if matches!(kind, "AND" | "OR" | "NOT") {
        return parse_logic_condition(kind, val, no_resolve, depth, ctx);
    }
    if val.is_empty() {
        return None;
    }
    if let Some(res) = parse_addr_or_set_condition(kind, val, no_resolve, is_src, ctx) {
        return Some(res);
    }
    parse_misc_condition(kind, val).map(|w| (w, false))
}

fn parse_logic_condition(
    kind: &str,
    val: &str,
    no_resolve: bool,
    depth: usize,
    ctx: &RuleCtx<'_>,
) -> Option<(When, bool)> {
    if depth >= MAX_LOGIC_DEPTH {
        return None;
    }
    let inner = strip_outer_parens(val)?;
    let subs = split_top_level_commas(inner);
    if subs.is_empty() {
        return None;
    }
    let mut parsed = Vec::with_capacity(subs.len());
    let mut needs_lookup = false;
    for sub in subs {
        let (w, lu) = parse_bracket_condition(sub, depth + 1, ctx)?;
        needs_lookup |= lu;
        parsed.push((w, lu));
    }
    let lu = needs_lookup && !no_resolve;
    // 有的要查地址、有的写着不查：写着不查的要记下来。
    let parsed: Vec<_> =
        parsed.into_iter().map(|(w, own)| if lu && !own { known(w, ctx) } else { w }).collect();
    match kind {
        "AND" => Some((When::All(parsed), lu)),
        "OR" => Some((When::Either(parsed), lu)),
        "NOT" if parsed.len() == 1 => Some((When::Not(Box::new(parsed.into_iter().next()?)), lu)),
        _ => None,
    }
}

fn parse_addr_or_set_condition(
    kind: &str,
    val: &str,
    no_resolve: bool,
    is_src: bool,
    ctx: &RuleCtx<'_>,
) -> Option<(When, bool)> {
    match kind {
        "IP-CIDR" | "IP-CIDR6" => {
            let cidr: Box<str> = normalize_cidr(val)?.into();
            if is_src {
                Some((When::From(vec![cidr]), false))
            } else {
                Some((When::Address(vec![cidr]), !no_resolve))
            }
        }
        "IP-SUFFIX" => {
            let tail: Box<str> = normalize_tail(val)?.into();
            if is_src {
                Some((When::FromTail(vec![tail]), false))
            } else {
                Some((When::AddressTail(vec![tail]), !no_resolve))
            }
        }
        "GEOIP" => {
            let code: Box<str> = val.to_ascii_uppercase().into();
            if is_src {
                Some((When::FromCountry(vec![code]), false))
            } else {
                Some((When::Country(vec![code]), !no_resolve))
            }
        }
        "IP-ASN" => {
            let asn: u32 = val.parse().ok()?;
            if is_src {
                Some((When::FromAsn(vec![asn]), false))
            } else {
                Some((When::Asn(vec![asn]), !no_resolve))
            }
        }
        "RULE-SET" => {
            let set_kind = ctx.set_kinds.get(val)?;
            if is_src {
                Some((When::FromSet(vec![val.into()]), false))
            } else {
                let needs_ip = matches!(set_kind, SetKind::Addresses | SetKind::Mixed);
                Some((When::Set(vec![val.into()]), needs_ip && !no_resolve))
            }
        }
        _ => None,
    }
}

fn parse_misc_condition(kind: &str, val: &str) -> Option<When> {
    match kind {
        "DOMAIN" => Some(When::Name(vec![val.to_ascii_lowercase().into()])),
        "DOMAIN-SUFFIX" => {
            let clean = val.trim_start_matches('.').to_ascii_lowercase();
            (!clean.is_empty()).then(|| When::Suffix(vec![clean.into()]))
        }
        "DOMAIN-KEYWORD" => Some(When::Keyword(vec![val.to_ascii_lowercase().into()])),
        "DOMAIN-WILDCARD" => Some(When::Wildcard(vec![val.to_ascii_lowercase().into()])),
        "DOMAIN-REGEX" => Some(When::Pattern(vec![val.into()])),
        "GEOSITE" => Some(When::Site(vec![val.into()])),
        "SRC-IP-CIDR" | "SRC-IP-CIDR6" => Some(When::From(vec![normalize_cidr(val)?.into()])),
        "SRC-IP-SUFFIX" => Some(When::FromTail(vec![normalize_tail(val)?.into()])),
        "SRC-GEOIP" => Some(When::FromCountry(vec![val.to_ascii_uppercase().into()])),
        "SRC-IP-ASN" => Some(When::FromAsn(vec![val.parse().ok()?])),
        "SRC-PORT" => Some(When::FromPort(parse_port_list(val)?)),
        "DST-PORT" => Some(When::Port(parse_port_list(val)?)),
        "IN-PORT" => Some(When::EntryPort(parse_port_list(val)?)),
        "IN-NAME" => Some(When::Entry(split_slash_box(val))),
        "IN-USER" => Some(When::EntryUser(split_slash_box(val))),
        "IN-TYPE" => {
            let kinds: Vec<Box<str>> =
                val.split('/').map(normalize_entry_kind).filter(|s| !s.is_empty()).collect();
            (!kinds.is_empty()).then_some(When::EntryKind(kinds))
        }
        "PROCESS-NAME" => Some(When::Program(vec![val.into()])),
        "PROCESS-PATH" => Some(When::ProgramPath(vec![val.into()])),
        "PROCESS-NAME-REGEX" => Some(When::ProgramPattern(vec![val.into()])),
        "PROCESS-PATH-REGEX" => Some(When::ProgramPathPattern(vec![val.into()])),
        "PROCESS-NAME-WILDCARD" => Some(When::ProgramPattern(vec![wildcard_to_regex(val).into()])),
        "PROCESS-PATH-WILDCARD" => {
            Some(When::ProgramPathPattern(vec![wildcard_to_regex(val).into()]))
        }
        "UID" => Some(When::UserId(vec![val.parse().ok()?])),
        "NETWORK" => match val.to_ascii_lowercase().as_str() {
            "tcp" => Some(When::Transport(Transport::Tcp)),
            "udp" => Some(When::Transport(Transport::Udp)),
            _ => None,
        },
        _ => None,
    }
}

fn parse_port_list(raw: &str) -> Option<Vec<Ports>> {
    let mut out = Vec::new();
    for piece in raw.split('/') {
        out.push(Ports::parse(piece.trim())?);
    }
    (!out.is_empty()).then_some(out)
}

fn split_slash_box(raw: &str) -> Vec<Box<str>> {
    raw.split('/').map(str::trim).filter(|s| !s.is_empty()).map(Into::into).collect()
}

fn normalize_entry_kind(raw: &str) -> Box<str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "socks" | "socks5" => "socks".into(),
        "http" | "mixed" => "http".into(),
        "tun" => "tun".into(),
        "redir" | "redirect" => "redirect".into(),
        "tproxy" => "tproxy".into(),
        other => other.into(),
    }
}

fn strip_outer_parens(s: &str) -> Option<&str> {
    s.strip_prefix('(')?.strip_suffix(')')
}

fn split_top_level_commas(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (idx, ch) in s.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                if let Some(piece) = s.get(start..idx) {
                    out.push(piece);
                }
                start = idx + 1;
            }
            _ => {}
        }
    }
    if let Some(tail) = s.get(start..) {
        out.push(tail);
    }
    out
}

/// 相邻同去处、同 `look_up`、同种条件直接合进上一条，保持严格次序。
pub(crate) fn push_merged_rule(
    out: &mut Vec<Rule<Aim>>,
    faces: Option<&mut RuleFaceList>,
    new_rule: Rule<Aim>,
    face: (&str, &str, &str),
) {
    let Rule { when, to, look_up } = new_rule;
    let may = faces.is_none() || RuleFaceList::may_join(face.0);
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
