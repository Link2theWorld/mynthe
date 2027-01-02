//! 原名与面表（LineFace/GroupFace/RuleFace）、given.picks、proxy-providers Source 与全部 23 份样本对齐测试。

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;

use model::{Aim, Picked, When};

use super::{assert_no_secrets, faced, given, has_note, read_checked, read_ok};
use crate::own::{Given, read};
use crate::{ImportError, Level, Options, Place, subscription};

#[test]
fn faces_preserve_original_names_duplicates_and_dropped_line_raw_name() {
    let yaml = "\
proxies:
  - { name: '香港', type: ss, server: hk1.example, port: 8388, cipher: aes-128-gcm, password: 'p1' }
  - { name: '香港', type: ss, server: hk2.example, port: 8388, cipher: aes-128-gcm, password: 'p2' }
  - { name: '同甲', type: trojan, server: same.example, port: 443, password: 'pw' }
  - { name: '同乙', type: trojan, server: same.example, port: 443, password: 'pw' }
  - { name: \"含\\t控制符\", type: ss, server: c.example, port: 8388, cipher: aes-128-gcm, password: 'p3' }
  - { name: \"坏\\t线路\", type: snell, server: bad.example, port: 443, psk: 'secret-bad' }
proxy-groups:
  - name: '选择'
    type: select
    proxies: ['香港', '同乙', \"含\\t控制符\", 'DIRECT', 'REJECT-DROP']
    hidden: true
    icon: 'https://icon.example/a.png'
    url: 'https://probe.example/'
    expected-status: '200/204'
    empty-fallback: REJECT
  - name: '选择'
    type: url-test
    proxies: ['香港']
    empty-fallback: COMPATIBLE
rules:
  - domain-suffix,.a.example,选择
  - PROCESS-NAME-WILDCARD,*curl*,DIRECT
  - UNKNOWN-BAD,drop.example,DIRECT
  - FINAL,选择
";
    let own = read_checked(yaml);

    // 1. LineFace：重复名第二条原名照写、aim 指到改过名的；读不懂的不在 lines，在 notes 且保留原名。
    assert_eq!(own.lines.len(), 5);
    assert_eq!(&*own.lines[0].name, "香港");
    assert_eq!(own.lines[0].aim, Aim::Line("香港".into()));
    assert_eq!(own.lines[0].raw["server"].as_str(), Some("hk1.example"));
    assert_eq!(&*own.lines[1].name, "香港");
    assert_eq!(own.lines[1].aim, Aim::Line("香港 2".into()));
    assert_eq!(own.lines[1].raw["server"].as_str(), Some("hk2.example"));
    assert_eq!(&*own.lines[2].name, "同甲");
    assert_eq!(own.lines[2].aim, Aim::Line("同甲".into()));
    assert_eq!(&*own.lines[3].name, "同乙");
    assert_eq!(own.lines[3].aim, Aim::Line("同乙".into()));
    assert_eq!(&*own.lines[4].name, "含\t控制符");
    assert_eq!(own.lines[4].aim, Aim::Line("含控制符".into()));
    assert!(own.lines.iter().all(|l| l.source.is_none()));

    let bad_note = own
        .notes
        .iter()
        .find(|n| n.place == Place::Line && n.level == Level::Dropped)
        .expect("应有丢弃线路说明");
    assert_eq!(&*bad_note.name, "坏\t线路");
    assert_no_secrets(&own.notes, &["secret-bad", "bad.example"]);

    // 2. GroupFace：重名组第二条原名照写、aim 指到“选择 2”；COMPATIBLE 改 REJECT 并记 Changed。
    assert_eq!(own.groups.len(), 2);
    let g0 = &own.groups[0];
    assert_eq!(&*g0.name, "选择");
    assert_eq!(g0.aim, Aim::Group("选择".into()));
    assert_eq!(
        g0.members,
        vec!["香港".into(), "同乙".into(), "含\t控制符".into(), "DIRECT".into(), "REJECT".into()]
    );
    assert!(g0.hidden);
    assert_eq!(&*g0.icon, "https://icon.example/a.png");
    assert_eq!(&*g0.test_url, "https://probe.example/");
    assert_eq!(&*g0.expected_status, "200/204");
    assert_eq!(&*g0.empty_fallback, "REJECT");

    let g1 = &own.groups[1];
    assert_eq!(&*g1.name, "选择");
    assert_eq!(g1.aim, Aim::Group("选择 2".into()));
    assert_eq!(&*g1.empty_fallback, "REJECT");
    assert!(has_note(&own.notes, Level::Changed, "一律拒绝"));

    // 3. RuleFace：认不出来的规则也照原样显示，kind 大写原文，PROCESS-NAME-WILDCARD 正确转换。
    assert_eq!(own.rules.len(), 4);
    assert_eq!(own.draft.rule.len(), 4);
    assert_eq!(own.rules.get(0).unwrap().kind, "DOMAIN-SUFFIX");
    assert_eq!(own.rules.get(0).unwrap().payload, ".a.example");
    assert_eq!(own.rules.get(0).unwrap().target, "选择");
    assert_eq!(own.rules.get(1).unwrap().kind, "PROCESS-NAME-WILDCARD");
    assert_eq!(own.rules.get(1).unwrap().payload, "*curl*");
    assert_eq!(own.rules.get(1).unwrap().target, "DIRECT");
    assert!(matches!(own.draft.rule[1].when, When::ProgramPattern(_)));
    assert_eq!(own.rules.get(2).unwrap().kind, "UNKNOWN-BAD");
    assert_eq!(own.draft.rule[2].when, When::Unsure);
    assert_eq!(own.rules.get(3).unwrap().kind, "FINAL");
    assert_eq!((own.rules.get(3).unwrap().payload, own.rules.get(3).unwrap().target), ("", "选择"));
}

#[test]
fn given_picks_original_names_and_defaults() {
    let yaml = "\
proxies:
  - { name: '线甲', type: ss, server: a.example, port: 8388, cipher: aes-128-gcm, password: 'p1' }
  - { name: \"线\\t乙\", type: ss, server: b.example, port: 8388, cipher: aes-128-gcm, password: 'p2' }
proxy-groups:
  - name: \"主\\t选\"
    type: select
    proxies: ['线甲', \"线\\t乙\", 'DIRECT']
  - name: '未指定'
    type: select
    proxies: ['线甲', \"线\\t乙\"]
  - name: '自动'
    type: url-test
    proxies: ['线甲', \"线\\t乙\"]
  - name: '固定的没了'
    type: fallback
    proxies: ['线甲', \"线\\t乙\"]
rules:
  - MATCH,\"主\\t选\"
";
    let mut g = given();
    g.picks.insert("主\t选".into(), "线\t乙".into());
    // 自动挑的组：用户固定过的那条还在就照旧固定，不在了就照常自动挑。
    g.picks.insert("自动".into(), "线甲".into());
    g.picks.insert("固定的没了".into(), "以前有的".into());

    let own = read(yaml.as_bytes(), &g).expect("应读取成功");
    assert_eq!(own.draft.group[0].picked, Some(Aim::Line("线乙".into())));
    assert_eq!(own.draft.group[1].picked, Some(Aim::Line("线甲".into())));
    assert_eq!(own.draft.group[2].picked, Some(Aim::Line("线甲".into())));
    assert_eq!(own.draft.group[3].picked, None);
    let plan = own.draft.check().expect("校验应通过");
    assert!(matches!(plan.groups[0].picked, Picked::One(_)));
    assert!(matches!(plan.groups[1].picked, Picked::One(_)));
}

const SOURCES_YAML: &str = "\
proxies:
  - { name: '直选线', type: ss, server: local.example, port: 8388, cipher: aes-128-gcm, password: 'p' }
proxy-providers:
  remote-http:
    type: http
    url: https://sub.example/nodes.yaml
    path: ./prov/remote.yaml
    interval: 1800
    proxy: 代理组
    header:
      User-Agent: ['Myntra/1.0']
      X-Tag: 'alpha'
      Bad-Val: \"line1\\r\\nInject: 1\"
    filter: '香港|东京'
    exclude-filter: '过期'
    override:
      additional-prefix: '[远]'
      additional-suffix: '(新)'
      udp: false
      proxy-name:
        - pattern: 'HK-(\\d+)'
          target: '香港$1'
  remote-default-path:
    type: http
    url: https://sub.example/auto.yaml
    proxy: 不存在的组
  local-file:
    type: file
    path: ./prov/local.yaml
  bad-file-escape:
    type: file
    path: ../secret.yaml
  inline-prov:
    type: inline
    payload:
      - { name: '内联一', type: ss, server: in1.example, port: 8388, cipher: aes-128-gcm, password: 'p' }
proxy-groups:
  - name: 代理组
    type: select
    proxies: ['直选线']
    use: [remote-http, local-file, inline-prov]
rules:
  - MATCH,代理组
";

#[test]
fn sources_http_file_inline_first_pass_metadata() {
    let first = read_checked(SOURCES_YAML);
    assert_eq!(first.sources.len(), 3);
    assert_eq!(&*first.sources[0].name, "remote-http");
    assert_eq!(first.sources[0].url.as_deref(), Some("https://sub.example/nodes.yaml"));
    assert_eq!(first.sources[0].path, PathBuf::from("sets/prov/remote.yaml"));
    assert_eq!(first.sources[0].every_s, 1800);
    assert_eq!(first.sources[0].via, Some(Aim::Group("代理组".into())));
    assert_eq!(
        first.sources[0].headers,
        vec![("User-Agent".into(), "Myntra/1.0".into()), ("X-Tag".into(), "alpha".into())]
    );
    assert!(has_note(&first.notes, Level::Changed, "控制字符"));
    assert!(has_note(&first.notes, Level::Dropped, "不在工作文件夹里"));
    // 不存在的下载代理改为拒绝，不偷偷直连。
    assert_eq!(&*first.sources[1].name, "remote-default-path");
    assert_eq!(first.sources[1].via, Some(Aim::Refuse));
    // file 类型没有网址，路径接在 folder 后。
    assert_eq!(&*first.sources[2].name, "local-file");
    assert!(first.sources[2].url.is_none());
    assert_eq!(first.sources[2].path, PathBuf::from("sets/prov/local.yaml"));
    assert_eq!(first.sources[2].via, None);
    let in_face = first.lines.iter().find(|l| &*l.name == "内联一").unwrap();
    assert_eq!(in_face.source.as_deref(), Some("inline-prov"));
}

#[test]
fn sources_second_pass_parts_override_and_filter() {
    let mut g = given();
    g.parts.insert(
        "remote-http".into(),
        "\
proxies:
  - { name: '香港-HK-01', type: ss, server: r1.example, port: 8388, cipher: aes-128-gcm, password: 'p' }
  - { name: '香港-过期', type: ss, server: r2.example, port: 8388, cipher: aes-128-gcm, password: 'p' }
  - { name: '美国-01', type: ss, server: r3.example, port: 8388, cipher: aes-128-gcm, password: 'p' }
"
        .as_bytes()
        .to_vec(),
    );
    g.parts.insert(
        "local-file".into(),
        b"ss://YWVzLTEyOC1nY206cGFzcw==@f1.example:8388#FileNode\n".to_vec(),
    );
    let second = read(SOURCES_YAML.as_bytes(), &g).expect("二轮读取应成功");
    let remote_face =
        second.lines.iter().find(|l| l.source.as_deref() == Some("remote-http")).unwrap();
    assert_eq!(&*remote_face.name, "[远]香港-香港01(新)");
    assert_eq!(remote_face.raw["udp"].as_bool(), Some(false));
    let remote_draft =
        second.draft.line.iter().find(|l| &*l.name == "[远]香港-香港01(新)").unwrap();
    assert!(remote_draft.no_udp);
    assert!(!second.lines.iter().any(|l| l.name.contains("过期") || l.name.contains("美国")));

    let file_face =
        second.lines.iter().find(|l| l.source.as_deref() == Some("local-file")).unwrap();
    assert_eq!(&*file_face.name, "FileNode");
    assert_eq!(file_face.raw["server"].as_str(), Some("f1.example"));
    second.draft.check().expect("二轮校验应通过");
}

#[test]
fn empty_lines_config_succeeds_and_only_whole_doc_errors_fail() {
    // 没有任何线路（纯直连/拒绝）也必须成功。
    let direct_only =
        read_checked("mode: rule\nrules:\n  - DOMAIN,ok.example,DIRECT\n  - MATCH,REJECT\n");
    assert!(direct_only.draft.line.is_empty());
    assert!(direct_only.lines.is_empty());
    assert_eq!(direct_only.rules.len(), 2);

    // 整份读不懂才回错。
    assert_eq!(read(b"", &given()).err(), Some(ImportError::Unknown));
    assert_eq!(read(&[0xff, 0xfe], &given()).err(), Some(ImportError::Unknown));
    assert_eq!(read(b"foo: bar\n", &given()).err(), Some(ImportError::Unknown));
    assert!(matches!(read(b"proxies:\n  - [[[\n", &given()), Err(ImportError::Syntax { .. })));
}

#[test]
fn all_samples_match_subscription_except_own_only_fields() {
    let clash_samples: &[(&str, &[u8])] = &[
        ("01", include_bytes!("../../samples/01_basic_ss_select.yaml")),
        ("02", include_bytes!("../../samples/02_vless_reality_vision.yaml")),
        ("03", include_bytes!("../../samples/03_vmess_transports.yaml")),
        ("04", include_bytes!("../../samples/04_trojan_and_cert_policy.yaml")),
        ("05", include_bytes!("../../samples/05_hy2_and_naive_udp.yaml")),
        ("06", include_bytes!("../../samples/06_wireguard_multi_peer.yaml")),
        ("07", include_bytes!("../../samples/07_load_balance_and_probes.yaml")),
        ("08", include_bytes!("../../samples/08_filters_and_lookahead.yaml")),
        ("09", include_bytes!("../../samples/09_cycles_and_missing_members.yaml")),
        ("10", include_bytes!("../../samples/10_dedup_and_info_nodes.yaml")),
        ("11", include_bytes!("../../samples/11_rules_all_types_and_merge.yaml")),
        ("12", include_bytes!("../../samples/12_logic_and_sub_rules.yaml")),
        ("13", include_bytes!("../../samples/13_rule_providers_and_sets.yaml")),
        ("14", include_bytes!("../../samples/14_dns_full_fakeip_doubt.yaml")),
        ("15", include_bytes!("../../samples/15_dns_respect_rules_and_drops.yaml")),
        ("16", include_bytes!("../../samples/16_dns_disabled_and_ignored_general.yaml")),
        ("17", include_bytes!("../../samples/17_mode_global.yaml")),
        ("18", include_bytes!("../../samples/18_no_match_and_dropped_rule_warning.yaml")),
        ("19", include_bytes!("../../samples/19_proxy_providers_parts_and_wanted.yaml")),
        ("20", include_bytes!("../../samples/20_lenient_types_bom_anchors.yaml")),
        ("21", include_bytes!("../../samples/21_mixed_bad_and_unsupported.yaml")),
        ("22", include_bytes!("../../samples/22_json_clash_and_dns_rule_mode.json")),
    ];

    let sub_opts = Options { folder: PathBuf::from("sets"), parts: HashMap::new(), fits: None };
    let own_given = given();

    for &(id, bytes) in clash_samples {
        let sub = subscription(bytes, &sub_opts).unwrap_or_else(|e| panic!("sub {id} 失败: {e}"));
        let own = read(bytes, &own_given).unwrap_or_else(|e| panic!("own {id} 失败: {e}"));

        assert_eq!(own.draft.line, sub.draft.line, "样本 {id} 线路不一致");
        assert_eq!(own.draft.group, sub.draft.group, "样本 {id} 线路组不一致");
        assert_eq!(joined(&own.draft.rule), sub.draft.rule, "样本 {id} 规则不一致");
        assert_eq!(own.draft.set, sub.draft.set, "样本 {id} 规则集不一致");
        assert_eq!(own.draft.names, sub.draft.names, "样本 {id} 域名解析不一致");
        assert_eq!(own.draft.send, sub.draft.send, "样本 {id} 分流模式不一致");
        assert_eq!(own.files, sub.files, "样本 {id} 内联文件不一致");
        assert_eq!(faced(&own), own.draft.rule.len(), "样本 {id} RuleFace 对不上");
        assert_eq!(own.groups.len(), own.draft.group.len(), "样本 {id} GroupFace 长度不等");

        if id == "16" {
            // 样本 16 含端口、tun、sniffer、external-controller：subscription 忽略，own 认出。
            assert_eq!(own.draft.listen.len(), 3);
            assert!(own.draft.tun.is_some());
            assert!(own.draft.peek.is_some());
            assert!(own.draft.web.is_some());
            // 样本 16 开了 tun 却关了 dns，Draft::check() 应拒绝以防解析绕圈。
            assert!(own.draft.check().is_err());
        } else {
            assert!(own.draft.listen.is_empty(), "样本 {id} 不应开端口");
            assert!(own.draft.tun.is_none(), "样本 {id} 不应开 tun");
            assert!(own.draft.peek.is_none(), "样本 {id} 不应开 sniffer");
            assert!(own.draft.web.is_none(), "样本 {id} 不应开 web");
            own.draft.check().unwrap_or_else(|e| panic!("样本 {id} check 失败: {e}"));
        }
    }

    // 样本 19 带上 parts 后两边依然完全一致。
    let raw19 = include_bytes!("../../samples/19_proxy_providers_parts_and_wanted.yaml");
    let part = b"proxies:\n  - { name: \"\xE9\xA6\x99\xE6\xB8\xAF-IPLC-01\", type: ss, server: r1.example, port: 8388, cipher: aes-128-gcm, password: p }\n".to_vec();
    let mut sub_parts = HashMap::new();
    sub_parts.insert("remote-sub".into(), part.clone());
    let mut own_parts = BTreeMap::new();
    own_parts.insert("remote-sub".into(), part);
    let sub19 = subscription(
        raw19,
        &Options { folder: PathBuf::from("sets"), parts: sub_parts, fits: None },
    )
    .unwrap();
    let own19 = read(
        raw19,
        &Given {
            folder: PathBuf::from("sets"),
            parts: own_parts,
            picks: BTreeMap::new(),
            fits: None,
            breathe: None,
        },
    )
    .unwrap();
    assert_eq!(own19.draft.line, sub19.draft.line);
    assert_eq!(own19.draft.group, sub19.draft.group);
    assert_eq!(joined(&own19.draft.rule), sub19.draft.rule);

    // 样本 23 是 SIP008（非 Clash 整份配置），own::read 明确返回 Unknown。
    let raw23 = include_bytes!("../../samples/23_sip008.json");
    assert_eq!(read(raw23, &own_given).err(), Some(ImportError::Unknown));
}

/// 整份配置里只合并认得回来的几种，订阅里能合的都合：全合起来以后应当一样。
fn joined(rules: &[model::Rule<model::Aim>]) -> Vec<model::Rule<model::Aim>> {
    let mut out = Vec::new();
    for rule in rules {
        crate::rule::push_merged_rule(&mut out, None, rule.clone(), ("", "", ""));
    }
    out
}

/// 合在一起的每一条都留着原样，也知道合到了哪里。
#[test]
fn joined_rules_keep_their_faces() {
    let own = read_ok(
        "rules:
  - DOMAIN-SUFFIX,a.example,DIRECT
  - DOMAIN-SUFFIX,b.example,DIRECT
  - DOMAIN-SUFFIX,c.example,REJECT
  - RULE-SET,x,DIRECT
  - RULE-SET,y,DIRECT
  - MATCH,REJECT
rule-providers:
  x: {type: inline, behavior: domain, payload: [x.example]}
  y: {type: inline, behavior: domain, payload: [y.example]}
",
    );
    let at: Vec<_> = own.rules.iter().map(|f| (f.at, f.payload)).collect();
    let want = [(0, "a.example"), (0, "b.example"), (1, "c.example"), (2, "x"), (3, "y"), (4, "")];
    assert_eq!(at, want);
    assert_eq!(own.draft.rule.len(), 5);
}
