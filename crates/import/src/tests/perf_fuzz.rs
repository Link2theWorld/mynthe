//! 性能测试（1 万线路 + 10 万规则）、别名炸弹、大小上限与乱数据变异测试。

use std::time::Instant;

use super::{assert_valid_and_roundtrip, opts};
use crate::{FUZZ, ImportError, link, subscription};

#[test]
fn large_subscription_10k_lines_100k_rules_perf() {
    let mut yaml = String::with_capacity(8 * 1024 * 1024);
    yaml.push_str("mode: rule\nproxies:\n");
    for i in 0..10_000usize {
        yaml.push_str(&format!(
            "  - {{ name: \"N{i}\", type: ss, server: n{i}.example, port: 8388, cipher: aes-128-gcm, password: \"pw{i}\" }}\n"
        ));
    }
    yaml.push_str(
        "proxy-groups:\n  - name: 全部\n    type: select\n    include-all: true\nrules:\n",
    );
    for i in 0..50_000usize {
        yaml.push_str(&format!("  - DOMAIN-SUFFIX,d{i}.example,DIRECT\n"));
    }
    for i in 0..49_999usize {
        yaml.push_str(&format!("  - DOMAIN-SUFFIX,p{i}.example,全部\n"));
    }
    yaml.push_str("  - MATCH,全部\n");

    let start = Instant::now();
    let imp = subscription(yaml.as_bytes(), &opts()).expect("超大订阅解析失败");
    let elapsed = start.elapsed();

    // 10 万条连续同类规则合并成 3 条（DIRECT 批量、全部 批量、MATCH）。
    assert_eq!(imp.draft.line.len(), 10_000);
    assert_eq!(imp.draft.group.len(), 1);
    assert_eq!(imp.draft.group[0].members.len(), 10_000);
    assert_eq!(imp.draft.rule.len(), 3);

    let draft_bytes = estimate_draft_bytes(&imp.draft);
    eprintln!(
        "10k 线路 + 100k 规则：用时 {:.1} ms，输入 {:.2} MB，产出计划内存 {:.2} MB",
        elapsed.as_secs_f64() * 1000.0,
        yaml.len() as f64 / (1024.0 * 1024.0),
        draft_bytes as f64 / (1024.0 * 1024.0)
    );
    assert!(
        elapsed.as_secs_f64() < 10.0,
        "解析耗时过长：{:.2}s（目标 debug < 10s）",
        elapsed.as_secs_f64()
    );
    imp.draft.check().expect("超大订阅 Draft::check() 失败");
}

fn estimate_draft_bytes(draft: &model::Draft) -> usize {
    use std::mem::size_of;
    let mut total = size_of::<model::Draft>();
    total += draft.line.capacity() * size_of::<model::LineDraft>();
    for l in &draft.line {
        total += l.name.len() + l.kind.len() + l.server.len();
        total += l.settings.len() * (size_of::<String>() + size_of::<toml::Value>() + 24);
    }
    total += draft.group.capacity() * size_of::<model::Group<model::Aim>>();
    for g in &draft.group {
        total += g.name.len() + g.members.capacity() * size_of::<model::Aim>();
    }
    total += draft.rule.capacity() * size_of::<model::Rule<model::Aim>>();
    for r in &draft.rule {
        if let model::When::Suffix(xs) = &r.when {
            total += xs.capacity() * size_of::<Box<str>>();
            total += xs.iter().map(|s| s.len()).sum::<usize>();
        }
    }
    total
}

#[test]
fn alias_bomb_and_size_limit_rejected_quickly() {
    let bomb = "\
a: &a [\"x\",\"x\",\"x\",\"x\",\"x\",\"x\",\"x\",\"x\",\"x\",\"x\"]
b: &b [*a,*a,*a,*a,*a,*a,*a,*a,*a,*a]
c: &c [*b,*b,*b,*b,*b,*b,*b,*b,*b,*b]
d: &d [*c,*c,*c,*c,*c,*c,*c,*c,*c,*c]
e: &e [*d,*d,*d,*d,*d,*d,*d,*d,*d,*d]
f: &f [*e,*e,*e,*e,*e,*e,*e,*e,*e,*e]
g: &g [*f,*f,*f,*f,*f,*f,*f,*f,*f,*f]
proxies: *g
";
    let start = Instant::now();
    let err = subscription(bomb.as_bytes(), &opts()).err();
    let elapsed = start.elapsed();
    assert_eq!(err, Some(ImportError::TooBig));
    assert!(elapsed.as_millis() < 500, "别名炸弹拒绝太慢: {:?}", elapsed);

    // 超过 32 MB 立即拒绝
    let huge = vec![b'a'; (32 << 20) + 1];
    assert_eq!(subscription(&huge, &opts()).err(), Some(ImportError::TooBig));
}

#[test]
fn fuzz_entrypoints_and_random_mutations_never_panic_and_always_check() {
    let samples: &[&[u8]] = &[
        include_bytes!("../samples/01_basic_ss_select.yaml"),
        include_bytes!("../samples/02_vless_reality_vision.yaml"),
        include_bytes!("../samples/03_vmess_transports.yaml"),
        include_bytes!("../samples/04_trojan_and_cert_policy.yaml"),
        include_bytes!("../samples/05_hy2_and_naive_udp.yaml"),
        include_bytes!("../samples/06_wireguard_multi_peer.yaml"),
        include_bytes!("../samples/08_filters_and_lookahead.yaml"),
        include_bytes!("../samples/09_cycles_and_missing_members.yaml"),
        include_bytes!("../samples/11_rules_all_types_and_merge.yaml"),
        include_bytes!("../samples/12_logic_and_sub_rules.yaml"),
        include_bytes!("../samples/13_rule_providers_and_sets.yaml"),
        include_bytes!("../samples/14_dns_full_fakeip_doubt.yaml"),
        include_bytes!("../samples/15_dns_respect_rules_and_drops.yaml"),
        include_bytes!("../samples/20_lenient_types_bom_anchors.yaml"),
        include_bytes!("../samples/22_json_clash_and_dns_rule_mode.json"),
        include_bytes!("../samples/23_sip008.json"),
    ];

    // 固定种子的简单 LCG，保证 20 遍连跑完全可复现。
    let mut seed: u64 = 0x5eed_cafe_1234_5678;
    let mut next_u64 = || {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        seed
    };

    for &(_, fuzz_fn) in FUZZ {
        fuzz_fn(b"");
        fuzz_fn(&[0xff, 0xfe, 0x00, 0x01, 0x80]);
        fuzz_fn(b"ss://\x00\xff@:0");
        fuzz_fn(b"proxies:\n  - [[[[[[");
    }

    let options = opts();
    for sample in samples {
        for _ in 0..40 {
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
            if let Ok(imp) = subscription(&buf, &options) {
                assert_valid_and_roundtrip(&imp.draft);
            }
        }
    }

    // 分享链接字节变异不崩溃
    let seed_links = [
        "ss://YWVzLTEyOC1nY206cGFzcw==@a.example:8388#a",
        "vless://11111111-2222-3333-4444-555555555555@a.example:443?security=reality&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA#b",
        "hy2://pw@a.example:443/?obfs=salamander&obfs-password=o#c",
        "naive+https://u:p@a.example:443#d",
        "wireguard://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=@a.example:51820?publickey=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=&address=10.0.0.2/32#e",
    ];
    for base in seed_links {
        for _ in 0..40 {
            let mut bytes = base.as_bytes().to_vec();
            let pos = next_u64() as usize % bytes.len();
            bytes[pos] = (next_u64() % 128) as u8;
            if let Ok(s) = std::str::from_utf8(&bytes) {
                let _ = link(s);
            }
        }
    }
}
