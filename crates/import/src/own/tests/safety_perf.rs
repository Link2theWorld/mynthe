//! “绝不能变成直连”安全测试组、乱数据变异测试与二十万条规则性能测试。

use std::time::Instant;

use model::{Aim, Picked, Send, To, When};

use super::{given, has_note, read_checked};
use crate::own::read;
use crate::{FUZZ, Level, Place};

/// 安全红线 1 & 2：选中的没了、组空了，绝不换成第一条或直连。
#[test]
fn never_direct_when_picked_gone_or_group_empty() {
    let yaml_gone = "\
proxies:
  - { name: '好线', type: ss, server: ok.example, port: 8388, cipher: aes-128-gcm, password: 'p' }
  - { name: '坏线', type: snell, server: bad.example, port: 443, psk: 'p' }
proxy-groups:
  - name: '主选'
    type: select
    proxies: ['DIRECT', '好线']
  - name: '选到坏线'
    type: select
    proxies: ['坏线', 'DIRECT', '好线']
rules:
  - MATCH,主选
";
    let mut g = given();
    g.picks.insert("主选".into(), "被删掉的节点".into());
    g.picks.insert("选到坏线".into(), "坏线".into());
    let own = read(yaml_gone.as_bytes(), &g).unwrap();
    assert_eq!(own.draft.group[0].picked, Some(Aim::Line("被删掉的节点".into())));
    assert_eq!(own.draft.group[1].picked, Some(Aim::Line("坏线".into())));
    let plan = own.draft.check().unwrap();
    assert_eq!(plan.groups[0].picked, Picked::Gone);
    assert_eq!(plan.groups[1].picked, Picked::Gone);

    let empty_groups = read_checked(
        "\
proxy-groups:
  - name: '空手选'
    type: select
    proxies: []
    empty-fallback: DIRECT
  - name: '空自动'
    type: url-test
    proxies: []
    empty-fallback: COMPATIBLE
rules:
  - MATCH,空手选
",
    );
    assert!(empty_groups.draft.group[0].members.is_empty());
    assert_eq!(empty_groups.draft.group[0].picked, None);
    assert_eq!(&*empty_groups.groups[0].empty_fallback, "REJECT");
    assert_eq!(&*empty_groups.groups[1].empty_fallback, "REJECT");
    let plan2 = empty_groups.draft.check().unwrap();
    assert_eq!(plan2.groups[0].picked, Picked::Nothing);
    assert!(plan2.groups[1].members.is_empty());
}

/// 安全红线 3、4 & 5：名单没拿到、线路读不懂、没有兜底规则，一律拒绝不直连。
#[test]
fn never_direct_when_provider_missing_line_bad_or_no_match() {
    let yaml_missing_prov = "\
proxy-providers:
  sub:
    type: http
    url: https://sub.example/list.yaml
proxy-groups:
  - name: '手选名单'
    type: select
    proxies: ['DIRECT']
    use: [sub]
  - name: '纯名单手选'
    type: select
    use: [sub]
  - name: '自动名单'
    type: fallback
    use: [sub]
    proxies: ['DIRECT']
rules:
  - MATCH,纯名单手选
";
    let mut gp = given();
    gp.picks.insert("手选名单".into(), "远端节点1".into());
    let prov_own = read(yaml_missing_prov.as_bytes(), &gp).unwrap();
    assert_eq!(prov_own.draft.group[0].picked, Some(Aim::Line("远端节点1".into())));
    assert!(prov_own.draft.group[1].members.is_empty());
    assert_eq!(prov_own.draft.group[1].picked, None);
    assert_eq!(prov_own.draft.group[2].members, vec![Aim::Refuse]);
    assert_eq!(prov_own.groups[2].members, vec![Box::<str>::from("REJECT")]);
    let plan3 = prov_own.draft.check().unwrap();
    assert_eq!(plan3.groups[0].picked, Picked::Gone);
    assert_eq!(plan3.groups[1].picked, Picked::Nothing);
    assert_eq!(plan3.groups[2].members, vec![To::Refuse]);

    let unreadable = read_checked(
        "\
proxies:
  - { name: '全坏', type: tuic, server: t.example, port: 443, password: 'p' }
proxy-groups:
  - name: '手选防漏'
    type: select
    proxies: ['全坏', 'DIRECT']
  - name: '自动防漏'
    type: fallback
    proxies: ['全坏', 'DIRECT']
rules:
  - DOMAIN,secret.example,全坏
  - MATCH,DIRECT
",
    );
    assert!(unreadable.draft.line.is_empty());
    assert_eq!(unreadable.draft.group[0].picked, None);
    assert_eq!(unreadable.draft.group[1].members, vec![Aim::Refuse]);
    assert_eq!(unreadable.draft.rule[0].to, Aim::Refuse);
    let plan4 = unreadable.draft.check().unwrap();
    assert_eq!(plan4.groups[0].picked, Picked::Nothing);
    assert_eq!(plan4.groups[1].members, vec![To::Refuse]);
    assert_eq!(plan4.rules[0].to, To::Refuse);

    let no_match = read_checked("rules:\n  - DOMAIN,only.example,DIRECT\n");
    assert_eq!(no_match.draft.send, Send::Rules);
    assert_eq!(no_match.draft.rule.len(), 1);
    assert!(!no_match.draft.rule.iter().any(|r| r.when == When::Always));
    assert!(no_match.notes.iter().any(|n| n.place == Place::Rule && n.level == Level::Changed));
    assert!(has_note(&no_match.notes, Level::Changed, "会被拒绝"));
}

#[test]
fn fuzz_import_own_registered_and_never_panics() {
    let (_, fuzz_fn) =
        FUZZ.iter().copied().find(|(name, _)| *name == "import-own").expect("未登记 import-own");
    for bad in [
        &b""[..],
        &[0xff, 0xfe, 0x00, 0x01, 0x80],
        b"tun:\n  enable: true\n  inet4-address: [[[[",
        b"mixed-port: -99999999999999999999\nexternal-controller: ':::'\n",
    ] {
        fuzz_fn(bad);
    }

    let seeds: &[&[u8]] = &[
        include_bytes!("../../samples/14_dns_full_fakeip_doubt.yaml"),
        include_bytes!("../../samples/16_dns_disabled_and_ignored_general.yaml"),
        include_bytes!("../../samples/19_proxy_providers_parts_and_wanted.yaml"),
        include_bytes!("../../samples/22_json_clash_and_dns_rule_mode.json"),
    ];
    let mut seed: u64 = 0x1234_5678_9abc_def0;
    let mut next_u64 = || {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        seed
    };
    let g = given();
    for sample in seeds {
        for _ in 0..50 {
            let mut buf = sample.to_vec();
            let flips = (next_u64() as usize % 6) + 1;
            for _ in 0..flips {
                if buf.is_empty() {
                    break;
                }
                let pos = next_u64() as usize % buf.len();
                match next_u64() % 4 {
                    0 => buf[pos] ^= (next_u64() as u8) | 1,
                    1 => buf[pos] = b'\n',
                    2 => buf.truncate(pos),
                    _ => buf.insert(pos, (next_u64() % 128) as u8),
                }
            }
            if let Ok(own) = read(&buf, &g) {
                assert_eq!(own.rules.len(), own.draft.rule.len());
                assert_eq!(own.groups.len(), own.draft.group.len());
                if own.draft.tun.is_none() || !own.draft.names.server.is_empty() {
                    own.draft.check().expect("非缺 DNS 的整份配置必须能通过 Draft::check()");
                }
            }
        }
    }
}

#[test]
fn large_own_config_200k_rules_perf() {
    let mut yaml = String::with_capacity(9 * 1024 * 1024);
    yaml.push_str(
        "\
mixed-port: 7890
mode: rule
dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  nameserver: [223.5.5.5]
tun:
  enable: true
  dns-hijack: [any:53]
sniffer:
  enable: true
proxies:
  - { name: '主线', type: ss, server: main.example, port: 8388, cipher: aes-128-gcm, password: 'p' }
proxy-groups:
  - { name: '选择', type: select, proxies: ['主线', 'DIRECT'] }
rules:
",
    );
    // 10 万条同类连续规则 + 10 万条交替去处规则（验证合并与未合并两种情形都快且省内存）。
    for i in 0..100_000usize {
        yaml.push_str(&format!("  - DOMAIN-SUFFIX,d{i}.example,DIRECT\n"));
    }
    for i in 0..49_999usize {
        yaml.push_str(&format!("  - DOMAIN-SUFFIX,p{i}.example,选择\n"));
        yaml.push_str(&format!("  - DOMAIN-SUFFIX,q{i}.example,DIRECT\n"));
    }
    yaml.push_str("  - DOMAIN-SUFFIX,last.example,选择\n  - MATCH,选择\n");

    let start = Instant::now();
    let own = read(yaml.as_bytes(), &given()).expect("20 万条规则整份配置读取失败");
    let elapsed = start.elapsed();

    assert_eq!(own.rules.len(), 200_000);
    assert_eq!(own.draft.rule.len(), 100_001);
    let mem = estimate_own_bytes(&own);
    eprintln!(
        "20 万条规则（10 万合并 + 10 万交替）：用时 {:.1} ms，输入 {:.2} MB，产出约 {:.2} MB",
        elapsed.as_secs_f64() * 1000.0,
        yaml.len() as f64 / (1024.0 * 1024.0),
        mem as f64 / (1024.0 * 1024.0),
    );
    if !cfg!(debug_assertions) {
        assert!(elapsed.as_secs_f64() < 1.0, "正式编译下 20 万条规则耗时超 1 秒: {elapsed:?}");
    }
    own.draft.check().expect("20 万条规则 Draft::check() 失败");
}

fn estimate_own_bytes(own: &crate::own::Own) -> usize {
    use std::mem::size_of;
    let mut total = own.draft.rule.capacity() * size_of::<model::Rule<Aim>>();
    for r in &own.draft.rule {
        if let When::Suffix(xs) = &r.when {
            total += xs.capacity() * size_of::<Box<str>>();
            total += xs.iter().map(|s| s.len()).sum::<usize>();
        }
    }
    total += own.rules.capacity() * size_of::<crate::own::RuleFace>();
    for f in &own.rules {
        total += f.kind.len() + f.payload.len() + f.target.len();
    }
    total
}
