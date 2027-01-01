//! 整份配置里的线路名单（`proxy-providers`）读取与 `Source` 构造。
//!
//! 管：抽取 `http`/`file` 名单的网址、安全相对路径、更新周期、请求头与 `via`，
//! 并把 `given.parts` 和 `inline` 里的线路读入登记簿。
//! 不管：名单内的筛选/覆写规则（复用 `provider.rs`）。

use std::collections::HashSet;

use model::Aim;

use crate::book::LineBook;
use crate::group::{GroupBook, resolve_target_aim};
use crate::own::{Given, Source};
use crate::provider::{load_own_provider_bytes, load_own_provider_payload};
use crate::set::sanitize_rel_path;
use crate::text::sha256_hex16;
use crate::yaml::Val;
use crate::{Level, Note, Place};

/// 待组表建成后再解析 `proxy` 去向的线路名单。
pub(crate) struct PendingSource {
    pub source: Source,
    pub raw_proxy: Option<Box<str>>,
}

/// 读整份配置里的 `proxy-providers`：收好 `Source` 元信息，并把 `given.parts` 已有的读进 `book`。
pub(crate) fn load_own_proxy_providers(
    root: &Val,
    given: &Given,
    book: &mut LineBook,
    notes: &mut Vec<Note>,
) -> (HashSet<Box<str>>, Vec<PendingSource>) {
    let mut known_providers = HashSet::new();
    let mut pending = Vec::new();
    let Some(entries) = root.get("proxy-providers").and_then(Val::as_map) else {
        return (known_providers, pending);
    };
    for (prov_name, cfg) in entries {
        known_providers.insert(prov_name.clone());
        if cfg.as_map().is_none() {
            notes.push(provider_note(prov_name, Level::Dropped, "线路名单配置不是键值表，已跳过"));
            continue;
        }
        if let Some(src) = load_one_own_provider(prov_name, cfg, given, book, notes) {
            pending.push(src);
        }
    }
    (known_providers, pending)
}

fn load_one_own_provider(
    prov_name: &str,
    cfg: &Val,
    given: &Given,
    book: &mut LineBook,
    notes: &mut Vec<Note>,
) -> Option<PendingSource> {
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
        "inline" => {
            if let Some(payload) = cfg.get("payload") {
                load_own_provider_payload(prov_name, cfg, payload, book, notes);
            }
            // 内联名单内容就在配置里，既无需下载也不对应磁盘文件，不放进 sources。
            None
        }
        "http" => load_own_http_provider(prov_name, cfg, given, book, notes),
        "file" => load_own_file_provider(prov_name, cfg, given, book, notes),
        _ => {
            notes.push(provider_note(prov_name, Level::Dropped, "不支持的线路名单类型，已跳过"));
            None
        }
    }
}

fn load_own_http_provider(
    prov_name: &str,
    cfg: &Val,
    given: &Given,
    book: &mut LineBook,
    notes: &mut Vec<Note>,
) -> Option<PendingSource> {
    let Some(url_raw) = cfg.get("url").and_then(Val::as_non_empty) else {
        notes.push(provider_note(prov_name, Level::Dropped, "http 类型线路名单缺少网址，已跳过"));
        return None;
    };
    let url = url_raw.trim();
    if !url.starts_with("http://") && !url.starts_with("https://") {
        notes.push(provider_note(
            prov_name,
            Level::Dropped,
            "线路名单的网址不是 http/https，已跳过",
        ));
        return None;
    }
    let path = match cfg.get("path").and_then(Val::as_non_empty) {
        Some(raw_path) => {
            let Some(safe_rel) = sanitize_rel_path(raw_path.trim()) else {
                notes.push(provider_note(
                    prov_name,
                    Level::Dropped,
                    "线路名单路径不安全（只允许不含 .. 的相对路径），已跳过",
                ));
                return None;
            };
            given.folder.join(safe_rel)
        }
        None => given.folder.join(sha256_hex16(url.as_bytes())),
    };
    let every_s = cfg.get("interval").and_then(Val::as_u64).unwrap_or(0);
    let raw_proxy = cfg.get("proxy").and_then(Val::as_non_empty).map(|s| s.trim().into());
    let headers = parse_provider_headers(prov_name, cfg, notes);
    if let Some(bytes) = given.parts.get(prov_name) {
        load_own_provider_bytes(prov_name, cfg, bytes, book, notes);
    }
    let source =
        Source { name: prov_name.into(), url: Some(url.into()), path, every_s, via: None, headers };
    Some(PendingSource { source, raw_proxy })
}

fn load_own_file_provider(
    prov_name: &str,
    cfg: &Val,
    given: &Given,
    book: &mut LineBook,
    notes: &mut Vec<Note>,
) -> Option<PendingSource> {
    let Some(raw_path) = cfg.get("path").and_then(Val::as_non_empty) else {
        notes.push(provider_note(prov_name, Level::Dropped, "file 类型线路名单缺少路径，已跳过"));
        return None;
    };
    let Some(safe_rel) = sanitize_rel_path(raw_path.trim()) else {
        notes.push(provider_note(
            prov_name,
            Level::Dropped,
            "本地线路名单路径不安全（只允许不含 .. 的相对路径），已跳过",
        ));
        return None;
    };
    let path = given.folder.join(safe_rel);
    let every_s = cfg.get("interval").and_then(Val::as_u64).unwrap_or(0);
    if let Some(bytes) = given.parts.get(prov_name) {
        load_own_provider_bytes(prov_name, cfg, bytes, book, notes);
    }
    let source =
        Source { name: prov_name.into(), url: None, path, every_s, via: None, headers: Vec::new() };
    Some(PendingSource { source, raw_proxy: None })
}

fn parse_provider_headers(
    prov_name: &str,
    cfg: &Val,
    notes: &mut Vec<Note>,
) -> Vec<(Box<str>, Box<str>)> {
    let mut out = Vec::new();
    let Some(hdrs) = cfg.get("header") else { return out };
    if matches!(hdrs, Val::Null) {
        return out;
    }
    let Some(entries) = hdrs.as_map() else {
        notes.push(provider_note(
            prov_name,
            Level::Dropped,
            "线路名单的 header 不是键值表，已跳过",
        ));
        return out;
    };
    for (k, v) in entries {
        let name = k.trim();
        let bad_name = name.is_empty() || name.bytes().any(|b| b <= 0x20 || b == b':' || b >= 0x7f);
        if bad_name {
            notes.push(provider_note(
                prov_name,
                Level::Dropped,
                "线路名单请求头名字不合法，已跳过",
            ));
            continue;
        }
        let Some(vals) = v.as_str_list() else {
            notes.push(provider_note(
                prov_name,
                Level::Dropped,
                "线路名单请求头的值格式不对，已跳过",
            ));
            continue;
        };
        for raw_val in vals {
            if raw_val.bytes().any(|b| matches!(b, b'\r' | b'\n' | b'\0')) {
                notes.push(provider_note(
                    prov_name,
                    Level::Dropped,
                    "线路名单请求头包含控制字符，已跳过",
                ));
                continue;
            }
            out.push((name.into(), raw_val.trim().into()));
        }
    }
    out
}

/// 线路组建好后回填每份名单的 `via`；指定了但找不到的改成拒绝，不偷偷直连。
pub(crate) fn resolve_sources(
    pending: Vec<PendingSource>,
    book: &LineBook,
    groups: &GroupBook,
    notes: &mut Vec<Note>,
) -> Vec<Source> {
    let mut out = Vec::with_capacity(pending.len());
    for mut item in pending {
        if let Some(raw_proxy) = item.raw_proxy {
            item.source.via = match resolve_target_aim(&raw_proxy, book, groups) {
                Some(aim) => Some(aim),
                None => {
                    notes.push(provider_note(
                        &item.source.name,
                        Level::Changed,
                        "线路名单指定的下载代理不存在，已改为拒绝以免直连泄露",
                    ));
                    Some(Aim::Refuse)
                }
            };
        }
        out.push(item.source);
    }
    out
}

fn provider_note(name: &str, level: Level, why: &str) -> Note {
    Note { place: Place::Other, name: name.into(), level, why: why.into() }
}
