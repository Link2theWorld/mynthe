//! Clash `rule-providers` 规则集解析与路径安全检查。
//!
//! 管：`http` 规则集文件名（网址 SHA-256 前 16 位）与更新设置、`file` 规则集安全相对路径校验、
//! `inline` 规则集内容导出到 `files`。
//! 不管：具体分流规则行解析（见 `rule.rs`）。

use std::collections::{HashMap, HashSet};
use std::path::{Component, Path, PathBuf};

use model::{Aim, SetFormat, SetKind, SetSpec, Update};

use crate::book::LineBook;
use crate::code::SET_WAY;
use crate::group::{GroupBook, resolve_target_aim};
use crate::keys::SET;
use crate::text::{clean_name, sha256_hex16};
use crate::yaml::Val;
use crate::{Level, Note, Options, Place};

/// 规则集解析产出。
pub(crate) struct ParsedSets {
    pub sets: Vec<SetSpec<Aim>>,
    pub files: Vec<(PathBuf, Box<[u8]>)>,
    pub kinds: HashMap<Box<str>, SetKind>,
}

type InlineFile = (PathBuf, Box<[u8]>);

/// 读 `rule-providers`，返回规则集定义、需要落盘的内联文件、以及名字到种类的索引。
pub(crate) fn parse_rule_providers(
    root: &Val,
    options: &Options,
    book: &LineBook,
    groups: &GroupBook,
    notes: &mut Vec<Note>,
) -> ParsedSets {
    parse_rule_providers_in(root, &options.folder, book, groups, notes)
}

/// 读 `rule-providers`，只接收目标目录，供订阅与整份配置共用。
pub(crate) fn parse_rule_providers_in(
    root: &Val,
    folder: &Path,
    book: &LineBook,
    groups: &GroupBook,
    notes: &mut Vec<Note>,
) -> ParsedSets {
    let mut out = ParsedSets { sets: Vec::new(), files: Vec::new(), kinds: HashMap::new() };
    let Some(entries) = root.get("rule-providers").and_then(Val::as_map) else {
        return out;
    };

    let mut seen_names: HashSet<Box<str>> = HashSet::new();
    for (raw_name, cfg) in entries {
        let name = clean_name(raw_name);
        if name.is_empty() || !seen_names.insert(name.clone().into()) {
            notes.push(set_note(&name, Level::Dropped, "规则集名字为空或重复，已跳过"));
            continue;
        }
        if cfg.as_map().is_none() {
            notes.push(set_note(&name, Level::Dropped, "规则集条目不是键值表，已跳过"));
            continue;
        }
        if let Some((spec, inline_file)) =
            parse_one_rule_provider(&name, cfg, folder, book, groups, notes)
        {
            out.kinds.insert(spec.name.clone(), spec.kind);
            if let Some(f) = inline_file {
                out.files.push(f);
            }
            out.sets.push(spec);
        }
    }
    out
}

fn parse_one_rule_provider(
    name: &str,
    cfg: &Val,
    folder: &Path,
    book: &LineBook,
    groups: &GroupBook,
    notes: &mut Vec<Note>,
) -> Option<(SetSpec<Aim>, Option<InlineFile>)> {
    // 看着像要从别处下载、又不认识的，当成写了一条不存在的路：不下载，也不直接去。
    let (tidied, odd) = match SET.tidy(cfg) {
        Ok(tidied) => (tidied, false),
        Err(_) => (None, true),
    };
    let cfg = tidied.as_ref().unwrap_or(cfg);
    let kind = match cfg
        .get("behavior")
        .and_then(Val::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .as_deref()
    {
        Some("domain") => SetKind::Names,
        Some("ipcidr") => SetKind::Addresses,
        Some("classical") => SetKind::Mixed,
        _ => {
            notes.push(set_note(name, Level::Dropped, "规则集的 behavior 缺失或不支持，已跳过"));
            return None;
        }
    };
    let format = match cfg
        .get("format")
        .and_then(Val::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .as_deref()
    {
        None | Some("") | Some("yaml") => SetFormat::Yaml,
        Some("text") => SetFormat::Text,
        Some("mrs") => SetFormat::Mrs,
        _ => {
            notes.push(set_note(name, Level::Dropped, "不支持的规则集文件格式，已跳过"));
            return None;
        }
    };
    let ptype = cfg
        .get("type")
        .and_then(Val::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_else(|| {
            if cfg.get("payload").is_some() {
                "inline".into()
            } else if cfg.get("url").is_some() {
                "http".into()
            } else {
                "file".into()
            }
        });

    match ptype.as_str() {
        "http" => {
            let way = if odd { Err(()) } else { cfg.text("proxy") };
            let via = way.unwrap_or(Some("".into())).map(|p| {
                resolve_target_aim(&p, book, groups).unwrap_or_else(|| {
                    notes.push(set_note(name, Level::Changed, SET_WAY));
                    Aim::Refuse
                })
            });
            parse_http_set(name, cfg, (kind, format), folder, via, notes)
        }
        "file" => parse_file_set(name, cfg, kind, format, folder, notes),
        "inline" => parse_inline_set(name, cfg, kind, folder, notes),
        _ => {
            notes.push(set_note(name, Level::Dropped, "不支持的规则集类型，已跳过"));
            None
        }
    }
}

fn parse_http_set(
    name: &str,
    cfg: &Val,
    (kind, format): (SetKind, SetFormat),
    folder: &Path,
    via: Option<Aim>,
    notes: &mut Vec<Note>,
) -> Option<(SetSpec<Aim>, Option<InlineFile>)> {
    let Some(url_raw) = cfg.get("url").and_then(Val::as_non_empty) else {
        notes.push(set_note(name, Level::Dropped, "http 规则集缺少网址，已跳过"));
        return None;
    };
    let url = url_raw.trim();
    if !url.starts_with("http://") && !url.starts_with("https://") {
        notes.push(set_note(name, Level::Dropped, "http 规则集网址协议不对，已跳过"));
        return None;
    }
    let path = folder.join(sha256_hex16(url.as_bytes()));
    let every_s = cfg.get("interval").and_then(Val::as_u64).unwrap_or(0);
    let spec = SetSpec {
        name: name.into(),
        kind,
        format,
        path,
        update: Some(Update { url: url.into(), every_s, via }),
    };
    Some((spec, None))
}

fn parse_file_set(
    name: &str,
    cfg: &Val,
    kind: SetKind,
    format: SetFormat,
    folder: &Path,
    notes: &mut Vec<Note>,
) -> Option<(SetSpec<Aim>, Option<InlineFile>)> {
    let Some(raw_path) = cfg.get("path").and_then(Val::as_non_empty) else {
        notes.push(set_note(name, Level::Dropped, "file 规则集缺少路径，已跳过"));
        return None;
    };
    let Some(path) = place_in(folder, raw_path.trim()) else {
        let why = "本地规则集的路径不在工作文件夹里，或者写了 ..，已跳过";
        notes.push(set_note(name, Level::Dropped, why));
        return None;
    };
    Some((SetSpec { name: name.into(), kind, format, path, update: None }, None))
}

fn parse_inline_set(
    name: &str,
    cfg: &Val,
    kind: SetKind,
    folder: &Path,
    notes: &mut Vec<Note>,
) -> Option<(SetSpec<Aim>, Option<InlineFile>)> {
    let Some(lines) = cfg.get("payload").and_then(Val::as_str_list) else {
        notes.push(set_note(name, Level::Dropped, "inline 规则集缺少 payload，已跳过"));
        return None;
    };
    let mut body = String::new();
    for line in lines {
        body.push_str(line.trim());
        body.push('\n');
    }
    let path = folder.join(format!("inline-{}.txt", sha256_hex16(name.as_bytes())));
    let spec = SetSpec {
        name: name.into(),
        kind,
        format: SetFormat::Text,
        path: path.clone(),
        update: None,
    };
    Some((spec, Some((path, body.into_bytes().into_boxed_slice()))))
}

/// 配置里写的路径实际在哪里。相对路径从 `folder` 算起；完整路径只认 `folder` 里面的。
pub(crate) fn place_in(folder: &Path, raw: &str) -> Option<PathBuf> {
    if let Some(inner) = sanitize_rel_path(raw) {
        return Some(folder.join(inner));
    }
    let full = Path::new(raw);
    if !folder.is_absolute() || !full.is_absolute() || raw.contains('\0') {
        return None;
    }
    let mut rest = full.components();
    for part in folder.components() {
        if !same_part(part, rest.next()?) {
            return None;
        }
    }
    let rest = rest.as_path();
    let plain = rest.components().all(|c| matches!(c, Component::Normal(_)));
    (plain && !rest.as_os_str().is_empty()).then(|| folder.join(rest))
}

/// Windows 上大小写不分，盘符还有带 `\\?\` 的写法。
fn same_part(a: Component<'_>, b: Component<'_>) -> bool {
    use std::path::Prefix::{Disk, VerbatimDisk};
    if let (Component::Prefix(a), Component::Prefix(b)) = (a, b)
        && let (Disk(a) | VerbatimDisk(a), Disk(b) | VerbatimDisk(b)) = (a.kind(), b.kind())
    {
        return a.eq_ignore_ascii_case(&b);
    }
    a == b || cfg!(windows) && a.as_os_str().eq_ignore_ascii_case(b.as_os_str())
}

/// 严格校验相对路径：不许绝对路径、盘符、反斜杠、`..` 或空字符。
pub(crate) fn sanitize_rel_path(raw: &str) -> Option<PathBuf> {
    if raw.is_empty()
        || raw.starts_with('/')
        || raw.starts_with('\\')
        || raw.contains('\\')
        || raw.contains('\0')
    {
        return None;
    }
    let mut out = PathBuf::new();
    for comp in Path::new(raw).components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(part) => out.push(part),
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    (!out.as_os_str().is_empty()).then_some(out)
}

fn set_note(name: &str, level: Level, why: &str) -> Note {
    Note { place: Place::Set, name: name.into(), level, why: why.into() }
}
