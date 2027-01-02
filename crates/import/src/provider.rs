//! 线路提供者（`proxy-providers`）读取以及通用筛选器。
//!
//! 管：从 `options.parts` 或 `inline` 读入提供者线路、记录尚未拿到的 `wanted` 网址、
//! 应用 `override` 和 `filter`/`exclude-filter`/`exclude-type`。
//! 不管：线路组策略与防环（见 `group.rs`）。

use std::borrow::Cow;
use std::collections::HashSet;

use model::{Aim, LineDraft};

use crate::book::{DIRECT, LineBook};
use crate::keys::{LIST, is_written, names_a_card, odd_note};
use crate::line::parse_proxy_yaml_opts;
use crate::own::raw::val_as_object;
use crate::pattern::Matcher;
use crate::text::{clean_name, decode_base64, strip_bom};
use crate::uri_other::{parse_link_list_into, parse_sip008_into};
use crate::yaml::{Val, parse_json, parse_yaml};
use crate::{Level, Note, Options, Place};

/// 单份提供者内容的最大大小，和主订阅保持一致。
const MAX_PART_BYTES: usize = 32 << 20;

/// 读 `proxy-providers`，把已拿到的塞进 `book`，没拿到的放进 `wanted`。
pub(crate) fn load_proxy_providers(
    root: &Val,
    options: &Options,
    book: &mut LineBook,
    wanted: &mut Vec<(Box<str>, Box<str>)>,
    notes: &mut Vec<Note>,
) -> HashSet<Box<str>> {
    let mut known_providers = HashSet::new();
    let Some(entries) = root.get("proxy-providers").and_then(Val::as_map) else {
        return known_providers;
    };
    for (prov_name, cfg) in entries {
        known_providers.insert(prov_name.clone());
        if cfg.as_map().is_none() {
            notes.push(Note {
                place: Place::List,
                name: prov_name.clone(),
                level: Level::Dropped,
                why: "线路提供者配置不是键值表，已跳过".into(),
            });
            continue;
        }
        load_one_provider(prov_name, cfg, options, book, wanted, notes);
    }
    known_providers
}

/// 名单的设置：键名换成标准写法。有做不到的要求时整份不用，里面的线路不能当成没这回事。
pub(crate) fn tidy_list<'a>(
    name: &str,
    cfg: &'a Val,
    notes: &mut Vec<Note>,
) -> Option<Cow<'a, Val>> {
    let tidied = match LIST.tidy(cfg) {
        Ok(tidied) => tidied.map_or(Cow::Borrowed(cfg), Cow::Owned),
        Err(key) => {
            notes.push(odd_note(Place::List, name, &key));
            return None;
        }
    };
    let changes = tidied.get("override").filter(|o| is_written(o));
    let why = if changes.is_some_and(|o| o.as_map().is_none()) {
        "线路名单的 override 不是键值表，已跳过"
    } else if names_a_card(&tidied) || changes.is_some_and(names_a_card) {
        "线路名单指定了网卡（interface-name、routing-mark），暂不支持，已跳过"
    } else if read_list_way(&tidied).is_err() {
        "先走哪条线路（dialer-proxy）写得读不懂，已跳过"
    } else {
        return Some(tidied);
    };
    notes.push(Note {
        place: Place::List,
        name: name.into(),
        level: Level::Dropped,
        why: why.into(),
    });
    None
}

/// 名单写明里面每一条都先走哪条线路。
fn read_list_way(cfg: &Val) -> Result<Option<Cow<'_, str>>, ()> {
    let inner = cfg.get("override").map_or(Ok(None), |o| o.text("dialer-proxy"))?;
    Ok(inner.or(cfg.text("dialer-proxy")?))
}

fn load_one_provider(
    prov_name: &str,
    cfg: &Val,
    options: &Options,
    book: &mut LineBook,
    wanted: &mut Vec<(Box<str>, Box<str>)>,
    notes: &mut Vec<Note>,
) {
    let Some(cfg) = tidy_list(prov_name, cfg, notes) else { return };
    let cfg = &*cfg;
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

    let mut sub_book = LineBook::default();
    match ptype.as_str() {
        "inline" => {
            if let Some(payload) = cfg.get("payload") {
                parse_provider_payload(payload, &mut sub_book, notes);
            }
        }
        "http" => {
            if let Some(bytes) = options.parts.get(prov_name) {
                parse_provider_bytes(prov_name, bytes, &mut sub_book, notes);
            } else if let Some(url) = cfg.get("url").and_then(Val::as_non_empty) {
                let u = url.trim();
                if u.starts_with("http://") || u.starts_with("https://") {
                    wanted.push((prov_name.into(), u.into()));
                } else {
                    notes.push(Note {
                        place: Place::List,
                        name: prov_name.into(),
                        level: Level::Dropped,
                        why: "线路提供者的网址不是 http/https，已跳过".into(),
                    });
                }
                return;
            } else {
                notes.push(Note {
                    place: Place::List,
                    name: prov_name.into(),
                    level: Level::Dropped,
                    why: "http 类型线路提供者缺少网址，已跳过".into(),
                });
                return;
            }
        }
        "file" => {
            if let Some(bytes) = options.parts.get(prov_name) {
                parse_provider_bytes(prov_name, bytes, &mut sub_book, notes);
            } else {
                notes.push(Note {
                    place: Place::List,
                    name: prov_name.into(),
                    level: Level::Ignored,
                    why: "本模块不直接读磁盘上的本地线路文件，该提供者暂为空".into(),
                });
                return;
            }
        }
        _ => {
            notes.push(Note {
                place: Place::List,
                name: prov_name.into(),
                level: Level::Dropped,
                why: "不支持的线路提供者类型，已跳过".into(),
            });
            return;
        }
    }

    merge_provider_lines(prov_name, cfg, sub_book, book, notes);
}

/// 整份配置模式：解析内联线路名单并保留每条线路的原始定义与未清洗原名。
pub(crate) fn load_own_provider_payload(
    prov_name: &str,
    cfg: &Val,
    payload: &Val,
    book: &mut LineBook,
    notes: &mut Vec<Note>,
) {
    let mut sub_book = LineBook::with_raw();
    parse_provider_payload(payload, &mut sub_book, notes);
    merge_provider_lines(prov_name, cfg, sub_book, book, notes);
}

/// 整份配置模式：解析已拿到的外部/本地线路名单字节并保留每条线路的原始定义。
pub(crate) fn load_own_provider_bytes(
    prov_name: &str,
    cfg: &Val,
    bytes: &[u8],
    book: &mut LineBook,
    notes: &mut Vec<Note>,
) {
    let mut sub_book = LineBook::with_raw();
    parse_provider_bytes(prov_name, bytes, &mut sub_book, notes);
    merge_provider_lines(prov_name, cfg, sub_book, book, notes);
}

fn parse_provider_payload(payload: &Val, sub_book: &mut LineBook, notes: &mut Vec<Note>) {
    if let Some(seq) = payload.as_seq() {
        let keep = sub_book.keep_raw;
        for item in seq {
            if let Some((raw, line)) = parse_proxy_yaml_opts(item, keep, notes) {
                let raw_map = if keep { val_as_object(item) } else { None };
                sub_book.add_with_raw(&raw, line, None, raw_map);
            }
        }
    } else if let Some(s) = payload.as_non_empty() {
        parse_provider_text(&s, sub_book, notes);
    }
}

fn parse_provider_bytes(
    prov_name: &str,
    bytes: &[u8],
    sub_book: &mut LineBook,
    notes: &mut Vec<Note>,
) {
    if bytes.len() > MAX_PART_BYTES {
        notes.push(Note {
            place: Place::List,
            name: prov_name.into(),
            level: Level::Dropped,
            why: "线路提供者内容超过 32 MB 上限，已跳过".into(),
        });
        return;
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        notes.push(Note {
            place: Place::List,
            name: prov_name.into(),
            level: Level::Dropped,
            why: "线路提供者内容不是合法 UTF-8，已跳过".into(),
        });
        return;
    };
    parse_provider_text(text, sub_book, notes);
}

fn parse_provider_text(text: &str, sub_book: &mut LineBook, notes: &mut Vec<Note>) {
    let trimmed = strip_bom(text).trim();
    if trimmed.is_empty() {
        return;
    }
    if parse_provider_direct(trimmed, sub_book, notes) {
        return;
    }
    if let Some(decoded) = decode_base64(trimmed, MAX_PART_BYTES)
        && let Ok(inner) = std::str::from_utf8(&decoded)
    {
        let _ = parse_provider_direct(strip_bom(inner).trim(), sub_book, notes);
    }
}

fn parse_provider_direct(trimmed: &str, sub_book: &mut LineBook, notes: &mut Vec<Note>) -> bool {
    if trimmed.starts_with('{')
        && let Ok(val) = parse_json(trimmed)
        && val.get("servers").and_then(Val::as_seq).is_some()
    {
        parse_sip008_into(&val, sub_book, None, notes);
        return true;
    }
    if crate::looks_like_link_list(trimmed) {
        parse_link_list_into(trimmed, sub_book, None, notes);
        return true;
    }
    if let Ok(val) = parse_yaml(trimmed)
        && let Some(proxies) = val.get_any(&["proxies", "Proxy"]).and_then(Val::as_seq)
    {
        let keep = sub_book.keep_raw;
        for item in proxies {
            if let Some((raw, line)) = parse_proxy_yaml_opts(item, keep, notes) {
                let raw_map = if keep { val_as_object(item) } else { None };
                sub_book.add_with_raw(&raw, line, None, raw_map);
            }
        }
        return true;
    }
    false
}

fn merge_provider_lines(
    prov_name: &str,
    cfg: &Val,
    sub_book: LineBook,
    book: &mut LineBook,
    notes: &mut Vec<Note>,
) {
    let ov = cfg.get("override");
    let via = read_list_way(cfg).ok().flatten();
    let prefix = ov
        .and_then(|o| o.get("additional-prefix"))
        .and_then(Val::as_str)
        .map(|s| s.into_owned())
        .unwrap_or_default();
    let suffix = ov
        .and_then(|o| o.get("additional-suffix"))
        .and_then(Val::as_str)
        .map(|s| s.into_owned())
        .unwrap_or_default();
    let override_no_udp = ov.and_then(|o| o.get("udp")).and_then(Val::as_bool) == Some(false);
    let renames = compile_proxy_renames(ov);
    let has_name_ov = !prefix.is_empty() || !suffix.is_empty() || !renames.is_empty();

    let filters = GroupFilters::compile(prov_name, Place::List, cfg, notes);
    if sub_book.keep_raw {
        let iter = sub_book.lines.into_iter().zip(sub_book.line_raws).zip(sub_book.line_raw_names);
        for ((mut line, mut raw_map), orig_raw_name) in iter {
            if !filters.allows(&line.name, &line.kind) {
                continue;
            }
            apply_provider_override(&mut line, &prefix, &suffix, &renames, override_no_udp);
            go_via(&mut line, via.as_deref());
            let raw_name =
                if has_name_ov { line.name.to_string() } else { orig_raw_name.to_string() };
            if let Some(map) = raw_map.as_mut() {
                if has_name_ov {
                    map.insert("name".into(), serde_json::Value::String(raw_name.clone()));
                }
                if override_no_udp {
                    map.insert("udp".into(), serde_json::Value::Bool(false));
                }
                if let Some(via) = &via {
                    map.insert("dialer-proxy".into(), (**via).into());
                }
            }
            book.add_with_raw(&raw_name, line, Some(prov_name), raw_map);
        }
    } else {
        for mut line in sub_book.lines {
            if !filters.allows(&line.name, &line.kind) {
                continue;
            }
            apply_provider_override(&mut line, &prefix, &suffix, &renames, override_no_udp);
            go_via(&mut line, via.as_deref());
            let raw_name = line.name.to_string();
            book.add(&raw_name, line, Some(prov_name));
        }
    }
}

/// 名单写明里面每一条都先走哪条线路。直连的不用。
fn go_via(line: &mut LineDraft, via: Option<&str>) {
    if let Some(via) = via.filter(|_| &*line.kind != DIRECT) {
        line.via = Some(Aim::Line(via.into()));
    }
}

fn compile_proxy_renames(ov: Option<&Val>) -> Vec<(regex::Regex, String)> {
    let mut out = Vec::new();
    let Some(seq) = ov.and_then(|o| o.get("proxy-name")).and_then(Val::as_seq) else { return out };
    for item in seq {
        let Some(pat) = item.get("pattern").and_then(Val::as_non_empty) else { continue };
        let target = item.get("target").and_then(Val::as_str).unwrap_or_default().into_owned();
        if let Ok(re) = regex::RegexBuilder::new(&pat).size_limit(1 << 20).build() {
            out.push((re, target));
        }
    }
    out
}

fn apply_provider_override(
    line: &mut LineDraft,
    prefix: &str,
    suffix: &str,
    renames: &[(regex::Regex, String)],
    override_no_udp: bool,
) {
    let mut name = line.name.to_string();
    for (re, target) in renames {
        name = re.replace_all(&name, target.as_str()).into_owned();
    }
    if !prefix.is_empty() || !suffix.is_empty() {
        name = format!("{prefix}{name}{suffix}");
    }
    let cleaned = clean_name(&name);
    if !cleaned.is_empty() {
        line.name = cleaned.into();
    }
    if override_no_udp {
        line.no_udp = true;
    }
}

/// 线路组和线路提供者共用的三项筛选器。
pub(crate) struct GroupFilters {
    /// 有一项读不懂：一条都不放。当成没写的话，用户不要的线路也会进来。
    shut: bool,
    include: Option<Matcher>,
    exclude: Option<Matcher>,
    exclude_types: Vec<String>,
}

impl GroupFilters {
    pub(crate) fn compile(owner: &str, place: Place, cfg: &Val, notes: &mut Vec<Note>) -> Self {
        let mut shut = false;
        let mut read = |key: &str, why: &'static str| match cfg.text(key) {
            Ok(None) => None,
            Ok(Some(pattern)) if let Some(matcher) = Matcher::compile(&pattern) => Some(matcher),
            _ => {
                shut = true;
                let (name, level) = (owner.into(), Level::Changed);
                notes.push(Note { place, name, level, why: why.into() });
                None
            }
        };
        let include = read("filter", "filter 读不懂，这里一条线路都不放");
        let exclude = read("exclude-filter", "exclude-filter 读不懂，这里一条线路都不放");
        let exclude_types = cfg
            .get("exclude-type")
            .and_then(Val::as_non_empty)
            .map(|s| {
                s.split(['|', ','])
                    .map(|t| normalize_exclude_type(t.trim()))
                    .filter(|t| !t.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        Self { shut, include, exclude, exclude_types }
    }

    /// 有没有哪一项读不懂。
    pub(crate) fn is_shut(&self) -> bool {
        self.shut
    }

    pub(crate) fn allows(&self, name: &str, kind: &str) -> bool {
        if self.shut {
            return false;
        }
        if self.exclude_types.iter().any(|t| t == kind) {
            return false;
        }
        if let Some(inc) = &self.include
            && !inc.is_match(name)
        {
            return false;
        }
        if let Some(exc) = &self.exclude
            && exc.is_match(name)
        {
            return false;
        }
        true
    }
}

fn normalize_exclude_type(raw: &str) -> String {
    match raw.to_ascii_lowercase().as_str() {
        "shadowsocks" | "ss" => "ss".into(),
        "hysteria2" | "hy2" => "hy2".into(),
        "wireguard" | "wg" => "wireguard".into(),
        other => other.to_string(),
    }
}
