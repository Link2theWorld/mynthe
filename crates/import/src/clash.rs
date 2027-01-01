//! Clash YAML 顶层编排。
//!
//! 管：识别文档是不是 Clash 订阅，串起线路、提供者、线路组、规则集、规则、DNS、模式，
//! 并对由软件自行管理的字段（端口、tun、sniffer、控制接口等）统一记一条 `Ignored`。
//! 不管：具体某一种线路、规则或 DNS 字段的细节解析。

use std::collections::HashSet;

use model::{Aim, Draft, FORMAT, Send};

use crate::book::LineBook;
use crate::dns::parse_dns_and_hosts;
use crate::group::{GroupBook, parse_proxy_groups};
use crate::line::parse_proxy_yaml;
use crate::provider::load_proxy_providers;
use crate::rule::parse_rules;
use crate::set::parse_rule_providers;
use crate::yaml::Val;
use crate::{ImportError, Imported, Level, Note, Options, Place};

/// 只要顶层映射里出现下面任意一个键，就认为是 Clash 订阅文档。
const CLASH_KEYS: &[&str] = &[
    "proxies",
    "Proxy",
    "proxy-providers",
    "proxy-groups",
    "Proxy Group",
    "rules",
    "Rule",
    "rule-providers",
    "sub-rules",
    "dns",
    "hosts",
    "mode",
    "port",
    "socks-port",
    "mixed-port",
    "redir-port",
    "tproxy-port",
    "tun",
    "sniffer",
    "external-controller",
    "secret",
];

/// 由软件自己管、不从订阅里取的顶层项。出现一个或多个时合记一条 `Ignored`。
const APP_MANAGED_KEYS: &[&str] = &[
    "port",
    "socks-port",
    "mixed-port",
    "redir-port",
    "tproxy-port",
    "allow-lan",
    "bind-address",
    "listeners",
    "tun",
    "sniffer",
    "external-controller",
    "external-controller-tls",
    "external-controller-unix",
    "external-ui",
    "external-ui-url",
    "secret",
    "log-level",
    "profile",
    "interface-name",
    "routing-mark",
];

pub(crate) fn is_clash_document(val: &Val) -> bool {
    let Some(entries) = val.as_map() else { return false };
    entries.iter().any(|(k, _)| CLASH_KEYS.contains(&&**k))
}

/// 把已经读成 `Val` 的 Clash 文档转换成 `Imported`。
pub(crate) fn parse_clash(root: &Val, options: &Options) -> Result<Imported, ImportError> {
    let mut notes = Vec::new();
    let mut wanted = Vec::new();

    note_ignored_general(root, &mut notes);

    // 1. 读线路和线路提供者。
    let mut book = LineBook::default();
    if let Some(seq) = root.get_any(&["proxies", "Proxy"]).and_then(Val::as_seq) {
        for item in seq {
            if let Some((raw_name, line)) = parse_proxy_yaml(item, &mut notes) {
                book.add(&raw_name, line, None);
            }
        }
    }
    let known_providers = load_proxy_providers(root, options, &mut book, &mut wanted, &mut notes);
    book.sift(options.fits.as_ref(), &mut notes);
    book.link_naive_udp(&mut notes);

    if book.lines.is_empty() && wanted.is_empty() {
        return Err(ImportError::Empty);
    }

    // 2. 读线路组（含去环和手选组默认选第一个）。
    let groups = parse_proxy_groups(root, &book, &known_providers, &mut notes);
    book.settle_vias(&groups, &mut notes);

    // 3. 读规则集和规则。
    let parsed_sets = parse_rule_providers(root, options, &book, &groups, &mut notes);
    let parsed_rules = parse_rules(root, &book, &groups, &parsed_sets.kinds, &mut notes);

    // 4. 处理分流模式。
    let send = parse_mode(root, &groups, &mut notes);
    if send == Send::Rules && parsed_rules.match_target.is_none() {
        notes.push(Note {
            place: Place::Rule,
            name: "".into(),
            level: Level::Changed,
            why: "订阅里没有兜底规则（MATCH），没写到的流量会被拒绝".into(),
        });
    }

    // 5. 读 DNS 和 hosts。
    let known_sets: HashSet<Box<str>> = parsed_sets.kinds.keys().cloned().collect();
    let names = parse_dns_and_hosts(
        root,
        &book,
        &groups,
        &known_sets,
        parsed_rules.match_target.as_ref(),
        &mut notes,
    );

    let draft = Draft {
        format: FORMAT,
        send,
        limits: Default::default(),
        geo: Default::default(),
        names,
        listen: Vec::new(),
        take: Vec::new(),
        serve: Vec::new(),
        mesh: None,
        tun: None,
        peek: None,
        web: None,
        rule: parsed_rules.rules,
        set: parsed_sets.sets,
        group: groups.groups,
        line: book.into_lines(),
    };
    // 与 `model::plan::check` 的上限对齐，超过即拒绝，保证返回成功时一定能过校验。
    if draft.line.len() > (1 << 16) || draft.group.len() > (1 << 12) || draft.rule.len() > (1 << 20)
    {
        return Err(ImportError::TooBig);
    }
    Ok(Imported { draft, wanted, files: parsed_sets.files, notes })
}

fn note_ignored_general(root: &Val, notes: &mut Vec<Note>) {
    let Some(entries) = root.as_map() else { return };
    if entries.iter().any(|(k, _)| APP_MANAGED_KEYS.contains(&&**k)) {
        notes.push(Note {
            place: Place::Other,
            name: "".into(),
            level: Level::Ignored,
            why: "本机端口、tun、sniffer、控制接口和密码等设置由软件自行管理，已忽略".into(),
        });
    }
    note_global_client_fp(root, notes);
}

pub(crate) fn note_global_client_fp(root: &Val, notes: &mut Vec<Note>) {
    if let Some(fp) = root.get("global-client-fingerprint").and_then(Val::as_non_empty)
        && !fp.trim().eq_ignore_ascii_case("chrome")
    {
        notes.push(Note {
            place: Place::Other,
            name: "global-client-fingerprint".into(),
            level: Level::Ignored,
            why: "握手固定模拟 Chrome，已忽略订阅里的全局浏览器指纹设置".into(),
        });
    }
}

pub(crate) fn parse_mode(root: &Val, groups: &GroupBook, notes: &mut Vec<Note>) -> Send<Aim> {
    let mode = root
        .get("mode")
        .and_then(Val::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    match mode.as_str() {
        "" | "rule" => Send::Rules,
        "direct" => Send::All(Aim::Direct),
        "global" => {
            if let Some(g) = groups.resolve("GLOBAL") {
                Send::All(Aim::Group(g.into()))
            } else {
                notes.push(Note {
                    place: Place::Other,
                    name: "mode".into(),
                    level: Level::Changed,
                    why: "订阅设为全局模式但没有名叫 GLOBAL 的线路组，已改为按规则走".into(),
                });
                Send::Rules
            }
        }
        _ => {
            notes.push(Note {
                place: Place::Other,
                name: "mode".into(),
                level: Level::Changed,
                why: "不支持这种分流模式，已改为按规则走".into(),
            });
            Send::Rules
        }
    }
}
