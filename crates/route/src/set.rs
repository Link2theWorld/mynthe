//! 规则集文件的解析、内存表示与原子热更新。
//!
//! 管：手写 YAML（仅 `payload:` 列表）与纯文本按行读取、`Names`/`Addresses`/`Mixed` 三类解析、
//! 64 MB 大小上限检查、以及 `load` 时无锁替换整份数据。
//! 不管：下载规则集文件、规则主循环调度。

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};

use model::{SetFormat, SetKind, SetSpec, To};

use crate::address::{AddressSet, AddressSetBuilder};
use crate::clash::{ClashLine, MixedExpr, parse_clash_line};
use crate::compile::compile_mixed_exprs;
use crate::domain::{DomainSet, DomainSetBuilder};
use crate::eval::Cond;
use crate::geo::{FileStamp, GeoStore, MAX_FILE_BYTES, ReadError, read_bounded_file};
use crate::mrs::{self, Mrs};
use crate::{RouteError, SetStats};

/// 混合规则集编译后的表示：简单域名和网段归并到紧凑集合，其余复杂规则单独保存。
pub(crate) struct MixedSet {
    pub(crate) domains: DomainSet,
    pub(crate) ips_resolve: AddressSet,
    pub(crate) ips_no_resolve: AddressSet,
    pub(crate) src_ips: AddressSet,
    pub(crate) extra: Box<[Cond]>,
}

/// 一份已经读入并编译好的规则集内容。
pub(crate) enum SetPayload {
    Names(DomainSet),
    Addresses(AddressSet),
    Mixed(MixedSet),
}

pub(crate) struct SetData {
    pub(crate) payload: SetPayload,
    pub(crate) stats: SetStats,
}

#[derive(Clone)]
struct SetState {
    data: Option<Arc<SetData>>,
    stamp: Option<FileStamp>,
}

/// 一份规则集的共享槽位：`Rules` 和 `NameCheck`/`AddressCheck` 都持有它的 `Arc`。
///
/// 读时只短拿读锁克隆 `Arc<SetData>`，真正匹配完全不占锁；
/// `load` 在锁外解析好新内容，最后短拿写锁一次性换掉。
pub(crate) struct SetSlot {
    pub(crate) index: usize,
    pub(crate) kind: SetKind,
    pub(crate) format: SetFormat,
    pub(crate) path: PathBuf,
    loaded: AtomicBool,
    state: RwLock<SetState>,
}

impl SetSlot {
    pub(crate) fn open(
        index: usize,
        spec: &SetSpec<To>,
        geo: &GeoStore,
        before: Option<&Arc<SetSlot>>,
    ) -> Result<Arc<Self>, RouteError> {
        let at = index + 1;
        let stamp = match FileStamp::of(&spec.path) {
            Ok(stamp) => stamp,
            Err(_) => return Err(RouteError::Set { at, why: "规则集文件打不开" }),
        };
        let state = match stamp {
            None => SetState { data: None, stamp: None },
            Some(stamp) => {
                // 混合规则集可能依赖地区数据，地区配置变化时不直接复用旧编译结果。
                let can_reuse = spec.kind != SetKind::Mixed;
                if can_reuse
                    && let Some(prev) = before
                    && prev.kind == spec.kind
                    && prev.format == spec.format
                    && prev.path == spec.path
                    && let Some(reused) = prev.reuse_if_same(&stamp)
                {
                    SetState { data: Some(reused), stamp: Some(stamp) }
                } else {
                    match load_set_file(&spec.path, spec.kind, spec.format, geo) {
                        Ok((data, file_stamp)) => {
                            SetState { data: Some(Arc::new(data)), stamp: Some(file_stamp) }
                        }
                        Err(LoadError::NotFound) => SetState { data: None, stamp: None },
                        // 坏文件就当没取到，不该让整份计划启动不了。
                        Err(LoadError::Msg(why)) => {
                            geo.note_gap(format!("规则集 {}：{why}", spec.name));
                            SetState { data: None, stamp: None }
                        }
                    }
                }
            }
        };
        let loaded = AtomicBool::new(state.data.is_some());
        Ok(Arc::new(Self {
            index,
            kind: spec.kind,
            format: spec.format,
            path: spec.path.clone(),
            loaded,
            state: RwLock::new(state),
        }))
    }

    /// 永远没有内容的一份，代替找不到的数据。
    pub(crate) fn never() -> Self {
        Self {
            index: usize::MAX,
            kind: SetKind::Mixed,
            format: SetFormat::Text,
            path: PathBuf::new(),
            loaded: AtomicBool::new(false),
            state: RwLock::new(SetState { data: None, stamp: None }),
        }
    }

    fn reuse_if_same(&self, stamp: &FileStamp) -> Option<Arc<SetData>> {
        let guard = self.state.read().unwrap_or_else(|e| e.into_inner());
        if guard.stamp.as_ref() == Some(stamp) { guard.data.clone() } else { None }
    }

    pub(crate) fn is_loaded(&self) -> bool {
        self.loaded.load(Ordering::Acquire)
    }

    pub(crate) fn snapshot(&self) -> Option<Arc<SetData>> {
        let guard = self.state.read().unwrap_or_else(|e| e.into_inner());
        guard.data.clone()
    }

    pub(crate) fn stats(&self) -> Option<SetStats> {
        self.snapshot().map(|d| d.stats)
    }

    /// 在锁外读懂新内容，成功后再一次换掉；失败时旧内容保持不变。
    pub(crate) fn load(&self, data: &[u8], geo: &GeoStore) -> Result<(), RouteError> {
        let fail = |why| RouteError::Set { at: self.index + 1, why };
        let new = parse_set_bytes(data, self.kind, self.format, geo).map_err(fail)?;
        // 取回来的可能是一张登录网页，碰巧有几行读得通。
        if new.stats.invalid > new.stats.entries {
            return Err(fail("大半内容读不懂"));
        }
        let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
        *guard = SetState { data: Some(Arc::new(new)), stamp: None };
        self.loaded.store(true, Ordering::Release);
        Ok(())
    }
}

enum LoadError {
    NotFound,
    Msg(&'static str),
}

fn load_set_file(
    path: &std::path::Path,
    kind: SetKind,
    format: SetFormat,
    geo: &GeoStore,
) -> Result<(SetData, FileStamp), LoadError> {
    let (bytes, stamp) = read_bounded_file(path, MAX_FILE_BYTES).map_err(|e| match e {
        ReadError::NotFound => LoadError::NotFound,
        ReadError::TooBig => LoadError::Msg("规则集文件超过 64 MB"),
        ReadError::Io => LoadError::Msg("规则集文件读不了"),
    })?;
    let data = parse_set_bytes(&bytes, kind, format, geo).map_err(LoadError::Msg)?;
    Ok((data, stamp))
}

/// 从字节流解析规则集；也供乱数据入口直接调用。
pub(crate) fn parse_set_bytes(
    bytes: &[u8],
    kind: SetKind,
    format: SetFormat,
    geo: &GeoStore,
) -> Result<SetData, &'static str> {
    if (bytes.len() as u64) > MAX_FILE_BYTES {
        return Err("规则集文件超过 64 MB");
    }
    if format == SetFormat::Mrs {
        return read_mrs(bytes, kind);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| "规则集文件不是合法 UTF-8")?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let (items, mut invalid) = match format {
        SetFormat::Yaml => parse_yaml_payload(text)?,
        SetFormat::Text | SetFormat::Mrs => (parse_text_lines(text), 0),
    };
    // 写着 `payload: []` 的是真的空；一条都没有的文字文件多半是没取完。
    if items.is_empty() && format == SetFormat::Text {
        return Err("规则集是空的");
    }
    match kind {
        SetKind::Names => build_names_set(&items, &mut invalid),
        SetKind::Addresses => build_addresses_set(&items, &mut invalid),
        SetKind::Mixed => build_mixed_set(&items, &mut invalid, geo),
    }
}

/// 文件里写明了种类，和计划里写的对不上就不收。
fn read_mrs(bytes: &[u8], kind: SetKind) -> Result<SetData, &'static str> {
    let (payload, entries) = match (mrs::read(bytes)?, kind) {
        (Mrs::Names(set, count), SetKind::Names) => (SetPayload::Names(set.build()?), count),
        (Mrs::Addresses(set, count), SetKind::Addresses) => {
            (SetPayload::Addresses(set.build()), count)
        }
        _ => return Err("规则集的种类和计划里写的不一样"),
    };
    Ok(SetData { payload, stats: SetStats { entries, skipped: 0, invalid: 0 } })
}

fn build_names_set(items: &[String], invalid: &mut usize) -> Result<SetData, &'static str> {
    let mut builder = DomainSetBuilder::new();
    let mut ok = 0usize;
    for item in items {
        if builder.add_names_entry(item) {
            ok += 1;
        } else {
            *invalid += 1;
        }
    }
    if ok == 0 && !items.is_empty() {
        return Err("规则集里没有能读懂的条目");
    }
    let set = builder.build()?;
    Ok(SetData {
        payload: SetPayload::Names(set),
        stats: SetStats { entries: ok, skipped: 0, invalid: *invalid },
    })
}

fn build_addresses_set(items: &[String], invalid: &mut usize) -> Result<SetData, &'static str> {
    let mut builder = AddressSetBuilder::new();
    let mut ok = 0usize;
    for item in items {
        if builder.add_str(item) {
            ok += 1;
        } else {
            *invalid += 1;
        }
    }
    if ok == 0 && !items.is_empty() {
        return Err("规则集里没有能读懂的条目");
    }
    Ok(SetData {
        payload: SetPayload::Addresses(builder.build()),
        stats: SetStats { entries: ok, skipped: 0, invalid: *invalid },
    })
}

fn build_mixed_set(
    items: &[String],
    invalid: &mut usize,
    geo: &GeoStore,
) -> Result<SetData, &'static str> {
    let mut domains = DomainSetBuilder::new();
    let mut ips_resolve = AddressSetBuilder::new();
    let mut ips_no_resolve = AddressSetBuilder::new();
    let mut src_ips = AddressSetBuilder::new();
    let mut complex: Vec<MixedExpr> = Vec::new();
    let mut asks = false;
    let mut ok = 0usize;
    let mut skipped = 0usize;
    for item in items {
        match parse_clash_line(item) {
            Ok(ClashLine::DomainFull(d)) => ok += usize::from(domains.add_full(&d)),
            Ok(ClashLine::DomainSuffix(d)) => ok += usize::from(domains.add_suffix(&d)),
            Ok(ClashLine::DomainKeyword(k)) => ok += usize::from(domains.add_keyword(&k)),
            Ok(ClashLine::DomainWildcard(w)) => ok += usize::from(domains.add_wildcard(&w)),
            Ok(ClashLine::DomainRegex(r)) => ok += usize::from(domains.add_pattern(&r)),
            Ok(ClashLine::TargetNet { net, no_resolve }) => {
                // 前面已经有要查地址的，看到这条时地址总是知道的，写不写“不查”都一样。
                asks |= !no_resolve;
                if asks { &mut ips_resolve } else { &mut ips_no_resolve }.add_net(net);
                ok += 1;
            }
            Ok(ClashLine::SourceNet(net)) => {
                src_ips.add_net(net);
                ok += 1;
            }
            Ok(ClashLine::Complex(expr)) => complex.push(expr),
            Ok(ClashLine::Unknown) => skipped += 1,
            Err(()) => *invalid += 1,
        }
    }
    let (extra, extra_ok, extra_bad) = compile_mixed_exprs(complex, geo);
    ok += extra_ok;
    *invalid += extra_bad;
    if ok == 0 && !items.is_empty() {
        return Err("规则集里没有能读懂的条目");
    }
    let mixed = MixedSet {
        domains: domains.build()?,
        ips_resolve: ips_resolve.build(),
        ips_no_resolve: ips_no_resolve.build(),
        src_ips: src_ips.build(),
        extra,
    };
    Ok(SetData {
        payload: SetPayload::Mixed(mixed),
        stats: SetStats { entries: ok, skipped, invalid: *invalid },
    })
}

fn parse_text_lines(text: &str) -> Vec<String> {
    let mut items = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        items.push(line.to_owned());
    }
    items
}

/// 手写读取 Clash 规则集的 `payload:` 列表：支持单双引号、转义、行内注释与不同缩进。
fn parse_yaml_payload(text: &str) -> Result<(Vec<String>, usize), &'static str> {
    let mut items = Vec::new();
    let mut invalid = 0usize;
    let mut in_payload = false;
    let mut found_payload = false;
    for raw in text.lines() {
        let line = raw.trim_end_matches('\r');
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed == "---" || trimmed == "..." {
            continue;
        }
        if !in_payload {
            if let Some(after) = match_payload_header(trimmed) {
                found_payload = true;
                let after = strip_unquoted_comment(after).trim();
                if let Some(flow) = after.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
                    parse_flow_list(flow, &mut items, &mut invalid);
                    break;
                }
                if !after.is_empty() {
                    return Err("规则集 payload 写法不对");
                }
                in_payload = true;
            }
            continue;
        }
        let indent = line.bytes().take_while(|b| *b == b' ' || *b == b'\t').count();
        if indent == 0 && !trimmed.starts_with('-') {
            break;
        }
        if let Some(rest) = strip_yaml_dash(trimmed) {
            match parse_yaml_scalar(rest) {
                Some(val) if !val.is_empty() => items.push(val),
                _ => invalid += 1,
            }
        } else {
            invalid += 1;
        }
    }
    if !found_payload {
        return Err("规则集缺少 payload 列表");
    }
    Ok((items, invalid))
}

fn match_payload_header(trimmed: &str) -> Option<&str> {
    let rest = trimmed.strip_prefix("payload")?;
    rest.trim_start().strip_prefix(':')
}

fn strip_yaml_dash(trimmed: &str) -> Option<&str> {
    let rest = trimmed.strip_prefix('-')?;
    if rest.is_empty() {
        return Some("");
    }
    let first = rest.as_bytes().first().copied()?;
    if first == b' ' || first == b'\t' { Some(rest.trim_start()) } else { None }
}

fn parse_flow_list(flow: &str, items: &mut Vec<String>, invalid: &mut usize) {
    if flow.trim().is_empty() {
        return;
    }
    for part in split_flow_commas(flow) {
        match parse_yaml_scalar(part.trim()) {
            Some(val) if !val.is_empty() => items.push(val),
            _ => *invalid += 1,
        }
    }
}

fn split_flow_commas(flow: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut start = 0usize;
    for (idx, ch) in flow.char_indices() {
        match quote {
            Some('"') => {
                if escaped {
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                } else if ch == '"' {
                    quote = None;
                }
            }
            Some('\'') => {
                if ch == '\'' {
                    quote = None;
                }
            }
            _ => match ch {
                '"' | '\'' => quote = Some(ch),
                ',' => {
                    if let Some(piece) = flow.get(start..idx) {
                        out.push(piece);
                    }
                    start = idx + 1;
                }
                _ => {}
            },
        }
    }
    if let Some(piece) = flow.get(start..) {
        out.push(piece);
    }
    out
}

fn parse_yaml_scalar(raw: &str) -> Option<String> {
    let s = raw.trim_start();
    if let Some(rest) = s.strip_prefix('\'') {
        return parse_single_quoted(rest);
    }
    if let Some(rest) = s.strip_prefix('"') {
        return parse_double_quoted(rest);
    }
    let clean = strip_unquoted_comment(s).trim();
    if clean.is_empty() { None } else { Some(clean.to_owned()) }
}

fn parse_single_quoted(rest: &str) -> Option<String> {
    let mut out = String::new();
    let mut chars = rest.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\'' {
            if chars.peek() == Some(&'\'') {
                chars.next();
                out.push('\'');
            } else {
                let tail: String = chars.collect();
                let tail = tail.trim();
                return (tail.is_empty() || tail.starts_with('#')).then_some(out);
            }
        } else {
            out.push(ch);
        }
    }
    None
}

fn parse_double_quoted(rest: &str) -> Option<String> {
    let mut out = String::new();
    let mut chars = rest.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '"' => {
                let tail = chars.as_str().trim();
                return (tail.is_empty() || tail.starts_with('#')).then_some(out);
            }
            '\\' => match chars.next()? {
                '\\' => out.push('\\'),
                '"' => out.push('"'),
                '/' => out.push('/'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                '0' => out.push('\0'),
                other => out.push(other),
            },
            other => out.push(other),
        }
    }
    None
}

/// YAML 里未加引号的值遇到“空白后面的 `#`”或开头 `#` 才算行内注释。
fn strip_unquoted_comment(s: &str) -> &str {
    let mut prev_space = true;
    for (idx, ch) in s.char_indices() {
        if ch == '#' && prev_space {
            return s.get(..idx).unwrap_or("");
        }
        prev_space = ch == ' ' || ch == '\t';
    }
    s
}
