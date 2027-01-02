//! Clash 样本 12–23、SIP008、模式切换、深链裁切与提供者二次加载测试。

use std::collections::HashMap;
use std::path::PathBuf;

use model::{Aim, How, Send, SetFormat, SetKind, When};

use super::{assert_no_secrets_in_notes, assert_valid_and_roundtrip, has_note, import_ok};
use crate::{ImportError, Level, Options, Place, subscription};

#[test]
fn sample_12_logic_and_sub_rules() {
    let imp = import_ok(include_bytes!("../samples/12_logic_and_sub_rules.yaml"));
    assert!(matches!(imp.draft.rule[0].when, When::All(_)));
    assert!(!imp.draft.rule[0].look_up);
    assert!(matches!(imp.draft.rule[1].when, When::Either(_)));
    assert!(imp.draft.rule[1].look_up);
    assert!(matches!(imp.draft.rule[2].when, When::Not(_)));
    // SUB-RULE 展开成 3 条：tcp && work.example、tcp && 198.51.100.0/24（look_up=true）、tcp
    assert!(matches!(imp.draft.rule[3].when, When::All(_)));
    assert!(imp.draft.rule[4].look_up);
    assert!(has_note(&imp.notes, Level::Dropped, "子规则集不存在"));
    assert!(has_note(&imp.notes, Level::Dropped, "嵌套过深"));
}

#[test]
fn sample_13_rule_providers_and_sets() {
    let imp = import_ok(include_bytes!("../samples/13_rule_providers_and_sets.yaml"));
    assert_eq!(imp.draft.set.len(), 4);
    let http1 = &imp.draft.set[0];
    assert_eq!(http1.kind, SetKind::Names);
    assert_eq!(http1.format, SetFormat::Yaml);
    assert_eq!(http1.path.file_name().unwrap().len(), 16);
    assert_eq!(http1.update.as_ref().unwrap().via, Some(Aim::Group("代理".into())));
    assert_eq!(imp.draft.set[1].update.as_ref().unwrap().via, None, "没写就照规则走");
    assert_eq!(imp.draft.set[2].path, PathBuf::from("sets/sub/custom.list"));
    assert_eq!(imp.files.len(), 1);
    assert!(std::str::from_utf8(&imp.files[0].1).unwrap().contains("+.ad.example"));

    // 不安全的 ../ 和 /etc/hosts 必须被跳过。
    assert!(has_note(&imp.notes, Level::Dropped, "不在工作文件夹里"));
    assert_eq!(
        imp.notes.iter().filter(|n| n.place == Place::Set && n.level == Level::Dropped).count(),
        2
    );
    // RULE-SET 对 domain 不查地址，对 ipcidr 不写 no-resolve 查地址，写了 no-resolve 或 src 不查地址。
    assert!(!imp.draft.rule[0].look_up);
    assert!(imp.draft.rule[1].look_up);
    assert!(!imp.draft.rule[2].look_up);
    assert!(matches!(imp.draft.rule[3].when, When::FromSet(_)));
}

#[test]
fn sample_14_dns_full_fakeip_doubt() {
    let imp = import_ok(include_bytes!("../samples/14_dns_full_fakeip_doubt.yaml"));
    let names = &imp.draft.names;
    assert!(names.ipv6);
    assert_eq!(names.first.len(), 2);
    assert_eq!(names.ask.len(), 2);
    assert_eq!(names.for_lines.len(), 1);
    assert_eq!(names.for_direct.len(), 1);
    assert_eq!(names.only.len(), 3);
    assert_eq!(names.only[0].when, When::Site(vec!["cn".into(), "private".into()]));
    assert!(matches!(names.only[1].when, When::Either(_)));

    let doubt = names.doubt.as_ref().unwrap();
    assert_eq!(doubt.ask.len(), 1);
    assert_eq!(doubt.believe, vec![When::Country(vec!["CN".into()])]);
    assert_eq!(doubt.never.len(), 1);
    assert!(!doubt.names.is_empty());

    let fake = names.fake.as_ref().unwrap();
    assert!(fake.only_these);
    assert_eq!(&*fake.v4, "198.18.0.0/16");
    assert!(fake.v6.is_some());
    assert_eq!(names.fixed.len(), 3);
    assert!(names.server.iter().any(|s| s.via == Aim::Group("代理".into())));
    assert!(names.server.iter().any(|s| &*s.address == "system"));
}

/// fallback 一台都用不了，清空后 doubt 为 None 且记清空说明。
#[test]
fn a_fallback_with_nothing_usable_is_dropped() {
    let text = "proxies: [{name: a, type: ss, server: 192.0.2.1, port: 1, \
                cipher: aes-128-gcm, password: a}]\n\
                dns: {enable: true, nameserver: [192.0.2.1], \
                fallback: ['rcode://refused', 'ftp://a.example/x']}\n";
    let imp = import_ok(text.as_bytes());
    assert!(imp.draft.names.doubt.is_none());
    assert!(has_note(&imp.notes, Level::Dropped, "rcode"));
    assert!(has_note(&imp.notes, Level::Dropped, "已经没有可用服务器"));
}

fn address<'a>(names: &'a model::Names<Aim>, name: &str) -> &'a str {
    &names.server.iter().find(|s| *s.name == *name).unwrap().address
}

#[test]
fn sample_15_dns_respect_rules_and_drops() {
    let imp = import_ok(include_bytes!("../samples/15_dns_respect_rules_and_drops.yaml"));
    let names = &imp.draft.names;
    // 仅顶层 ipv6 为真、dns.ipv6 为假，必须为假。
    assert!(!names.ipv6);
    assert_eq!(names.first.len(), 1);
    assert_eq!(names.ask.len(), 3);
    let asked: Vec<_> = names.ask.iter().map(|n| address(names, n)).collect();
    let want = [
        "https://ok.dns.example/dns-query",
        "quic://q.dns.example:853",
        "h3://h3.dns.example/dns-query",
    ];
    assert_eq!(asked, want);
    // respect-rules 为真，没写 `#` 的 nameserver 走 MATCH 的“出口组”。
    let ask_srv = names.server.iter().find(|s| s.name == names.ask[0]).unwrap();
    assert_eq!(ask_srv.via, Aim::Group("出口组".into()));
    let doubt = names.doubt.as_ref().unwrap();
    let asked: Vec<_> = doubt.ask.iter().map(|n| address(names, n)).collect();
    assert_eq!(asked, ["quic://only-quic.example", "h3://bad-h3.example/dns-query"]);
    // 路由器发下来的那几台，就是系统正在用的。
    let direct = names.server.iter().find(|s| s.name == names.for_direct[0]).unwrap();
    assert_eq!(&*direct.address, "system");
    assert!(has_note(&imp.notes, Level::Ignored, "prefer-h3"));
    assert!(has_note(&imp.notes, Level::Dropped, "default-nameserver"));
}

#[test]
fn sample_16_dns_disabled_and_ignored_general() {
    let imp = import_ok(include_bytes!("../samples/16_dns_disabled_and_ignored_general.yaml"));
    assert!(imp.draft.names.server.is_empty());
    assert!(imp.draft.names.ask.is_empty());
    assert!(imp.draft.listen.is_empty());
    // 多个软件自管项只记一条 Ignored（加上一条 global-client-fingerprint）。
    let app_notes: Vec<_> =
        imp.notes.iter().filter(|n| n.place == Place::Other && n.name.is_empty()).collect();
    assert_eq!(app_notes.len(), 1);
    assert_eq!(app_notes[0].level, Level::Ignored);
    assert!(has_note(&imp.notes, Level::Ignored, "全局浏览器指纹"));
    assert_no_secrets_in_notes(&imp.notes, &["top-secret-token"]);
}

#[test]
fn sample_17_modes_global_and_direct() {
    let imp = import_ok(include_bytes!("../samples/17_mode_global.yaml"));
    assert_eq!(imp.draft.send, Send::All(Aim::Group("GLOBAL".into())));

    let direct_yaml = b"mode: direct\nproxies:\n  - { name: a, type: ss, server: a.example, port: 8388, cipher: aes-128-gcm, password: p }\n";
    let imp_direct = import_ok(direct_yaml);
    assert_eq!(imp_direct.draft.send, Send::All(Aim::Direct));

    let no_global_yaml = b"mode: global\nproxies:\n  - { name: a, type: ss, server: a.example, port: 8388, cipher: aes-128-gcm, password: p }\n";
    let imp_ng = import_ok(no_global_yaml);
    assert_eq!(imp_ng.draft.send, Send::Rules);
    assert!(has_note(&imp_ng.notes, Level::Changed, "GLOBAL"));
}

#[test]
fn sample_18_no_match_and_dropped_rule_warning() {
    let imp = import_ok(include_bytes!("../samples/18_no_match_and_dropped_rule_warning.yaml"));
    let when: Vec<_> = imp.draft.rule.iter().map(|r| &r.when).collect();
    assert_eq!(when[1..], [&When::Unsure, &When::Unsure, &When::Unsure]);
    assert!(has_note(&imp.notes, Level::Changed, "没写到的流量会被拒绝"));
    assert!(has_note(&imp.notes, Level::Changed, "第 2 条规则"));
    assert!(has_note(&imp.notes, Level::Changed, "后面的规则要是说直连，会改成拒绝"));
    // 第 3 条本来就是直连的，认不出来也不会漏。
    let direct = imp.notes.iter().find(|n| n.why.contains("第 3 条规则")).unwrap();
    assert!(direct.why.contains("当作没有这一条"));
    assert!(!imp.notes.iter().any(|n| n.level == Level::Dropped));
    assert_no_secrets_in_notes(&imp.notes, &["secret.example", "direct.example"]);
}

#[test]
fn sample_19_proxy_providers_two_pass() {
    let raw = include_bytes!("../samples/19_proxy_providers_parts_and_wanted.yaml");
    let first = import_ok(raw);
    assert_eq!(first.wanted, vec![("remote-sub".into(), "https://sub.example/nodes.yaml".into())]);
    assert_eq!(first.draft.line.len(), 2);

    // 传入远端内容再读一次。
    let mut parts = HashMap::new();
    parts.insert(
        "remote-sub".into(),
        "proxies:\n  - { name: \"香港-IPLC-01\", type: ss, server: r1.example, port: 8388, cipher: aes-128-gcm, password: p }\n  - { name: \"美国-普通\", type: ss, server: r2.example, port: 8388, cipher: aes-128-gcm, password: p }\n"
            .as_bytes()
            .to_vec(),
    );
    let second =
        subscription(raw, &Options { folder: PathBuf::from("sets"), parts, fits: None }).unwrap();
    assert_valid_and_roundtrip(&second.draft);
    assert!(second.wanted.is_empty());
    // filter 只放行“香港|日本”，并且 override 加前缀、正则改名、关 UDP。
    let remote_line = second.draft.line.iter().find(|l| &*l.name == "[远端]香港-专线01").unwrap();
    assert!(remote_line.no_udp);
    assert!(!second.draft.line.iter().any(|l| l.name.contains("美国")));
    assert_eq!(second.draft.group[1].members.len(), 2);
    assert_eq!(second.draft.group[2].members.len(), 1);
}

#[test]
fn sample_20_lenient_bom_and_anchors() {
    let mut with_bom = b"\xEF\xBB\xBF".to_vec();
    with_bom.extend_from_slice(include_bytes!("../samples/20_lenient_types_bom_anchors.yaml"));
    let imp = import_ok(&with_bom);
    assert_eq!(imp.draft.line.len(), 2);
    assert_eq!(&*imp.draft.line[0].name, "1001");
    assert_eq!(imp.draft.line[0].port, 443);
    assert!(imp.draft.line[0].no_udp);
    assert_eq!(imp.draft.line[1].port, 8388);
    assert_eq!(imp.draft.line[1].settings["password"].as_str(), Some("99887766"));
    assert_eq!(imp.draft.group[0].how, How::Fastest { margin_ms: 60 });
    assert_eq!(imp.draft.rule[1].when, When::Always);
}

#[test]
fn sample_21_mixed_bad_and_unsupported() {
    let imp = import_ok(include_bytes!("../samples/21_mixed_bad_and_unsupported.yaml"));
    assert_eq!(imp.draft.line.len(), 2);
    assert_eq!(&*imp.draft.line[0].name, "正常节点");
    assert_eq!(imp.draft.line[1].via, Some(Aim::Line("正常节点".into())));
    assert!(has_note(&imp.notes, Level::Dropped, "ssr"));
    assert!(has_note(&imp.notes, Level::Dropped, "tuic"));
    assert!(has_note(&imp.notes, Level::Dropped, "snell"));
    assert!(has_note(&imp.notes, Level::Dropped, "加密方式"));
    assert_no_secrets_in_notes(
        &imp.notes,
        &["super-secret-password", "secret-rc4-password", "badport.example", "rc4.example"],
    );
}

#[test]
fn sample_22_and_23_json_clash_and_sip008() {
    let imp22 = import_ok(include_bytes!("../samples/22_json_clash_and_dns_rule_mode.json"));
    assert_eq!(imp22.draft.line.len(), 1);
    assert!(imp22.draft.line[0].no_udp);
    assert!(imp22.draft.names.fake.is_some());
    assert!(has_note(&imp22.notes, Level::Changed, "rule 模式"));

    let imp23 = import_ok(include_bytes!("../samples/23_sip008.json"));
    assert_eq!(imp23.draft.line.len(), 2);
    let v2 = &imp23.draft.line[1].settings["plugin"]["v2ray"];
    assert_eq!(v2["tls"]["sni"].as_str(), Some("cdn.sip008.example"));
    assert_eq!(v2["path"].as_str(), Some("/v2"));
    assert_eq!(v2["mux"].as_bool(), Some(false));
    assert_eq!(&*imp23.draft.group[0].name, "线路");
    assert_eq!(imp23.draft.rule.len(), 1);
    assert_eq!(imp23.draft.rule[0].when, When::Always);
    assert!(has_note(&imp23.notes, Level::Dropped, "加密方式"));
}

#[test]
fn deep_group_chain_and_provider_only_subscription() {
    // 超过 16 层的嵌套组链必须自动裁切，确保 Draft::check() 通过。
    let mut y = String::from(
        "proxies:\n  - { name: n, type: ss, server: a.example, port: 8388, cipher: aes-128-gcm, password: p }\nproxy-groups:\n  - { name: g0, type: select, proxies: [n] }\n",
    );
    for i in 1..22 {
        y.push_str(&format!("  - {{ name: g{i}, type: select, proxies: [g{}] }}\n", i - 1));
    }
    let imp = import_ok(y.as_bytes());
    assert!(has_note(&imp.notes, Level::Changed, "超过上限"));

    // 只有 proxy-providers 没有内置 proxies 时不应报 Empty，应返回 wanted。
    let only_prov = b"proxy-providers:\n  p1:\n    type: http\n    url: https://p.example/sub\nproxy-groups:\n  - { name: G, type: select, use: [p1] }\n";
    let imp_p = import_ok(only_prov);
    assert!(imp_p.draft.line.is_empty());
    assert_eq!(imp_p.wanted.len(), 1);

    // 没有任何线路也没有 wanted 时应报 Empty。
    let empty_clash = b"proxies: []\n";
    assert_eq!(subscription(empty_clash, &super::opts()).err(), Some(ImportError::Empty));
}

/// 一条里有的写着不查地址、有的没写：写着的要记下来。都没写或者都写了的不用记。
#[test]
fn mixed_no_resolve_is_kept() {
    let text = "proxies: [{name: a, type: ss, server: s.example, port: 1, cipher: aes-128-gcm, password: p}]\n\
                sub-rules: {b: ['DOMAIN,x.example,a', 'IP-CIDR,192.0.2.0/24,a']}\n\
                rules:\n\
                - OR,((IP-CIDR,192.0.2.0/24,no-resolve),(IP-CIDR,198.51.100.0/24)),a\n\
                - AND,((IP-CIDR,192.0.2.0/24),(DOMAIN,y.example)),DIRECT\n\
                - OR,((IP-CIDR,192.0.2.0/24,no-resolve),(DOMAIN,y.example)),a\n\
                - SUB-RULE,(IP-CIDR,192.0.2.0/24,no-resolve),b\n\
                - MATCH,a\n";
    let rules = import_ok(text.as_bytes()).draft.rule;
    let here = || When::Address(vec!["192.0.2.0/24".into()]);
    let known = || When::Known(Box::new(here()));
    let name = |n: &str| When::Name(vec![n.into()]);
    let other = When::Address(vec!["198.51.100.0/24".into()]);
    let want = [
        (When::Either(vec![known(), other]), true),
        (When::All(vec![here(), name("y.example")]), true),
        (When::Either(vec![here(), name("y.example")]), false),
        (When::All(vec![here(), name("x.example")]), false),
        (When::All(vec![known(), here()]), true),
        (When::Always, false),
    ];
    let got: Vec<_> = rules.into_iter().map(|r| (r.when, r.look_up)).collect();
    assert_eq!(got, want);
}
