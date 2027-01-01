//! `check_line`、`check_filter`、`lines_of`、`dump_set` 与 `import-share` 乱数据测试。

use serde_json::{Value, json};

use crate::share::{Raw, check_filter, check_line, decode_link, dump_set, fuzz, lines_of, outline};
use crate::text::encode_base64url_nopad;
use crate::{FUZZ, ImportError, Options, subscription};

fn as_raw(v: Value) -> Raw {
    v.as_object().unwrap().clone()
}

#[test]
fn check_line_matches_subscription_and_leaks_nothing() {
    let ok_cases = [
        json!({"name": "ss", "type": "ss", "server": "a.example", "port": "8388", "cipher": "aes-128-gcm", "password": "pw"}),
        json!({"name": "vl", "type": "vless", "server": "a.example", "port": 443, "uuid": "11111111-2222-3333-4444-555555555555", "tls": true}),
        json!({"name": "vm", "type": "vmess", "server": "a.example", "port": 443, "uuid": "11111111-2222-3333-4444-555555555555", "alterId": 0, "cipher": "auto"}),
        json!({"name": "tr", "type": "trojan", "server": "a.example", "port": 443, "password": "pw", "sni": "a.example"}),
        json!({"name": "hy", "type": "hysteria2", "server": "a.example", "port": "443", "password": "pw", "sni": "a.example"}),
        json!({"name": "nv", "type": "naive", "server": "a.example", "port": 443, "username": "u", "password": "pw"}),
        json!({"name": "wg", "type": "wireguard", "server": "a.example", "port": 51820, "private-key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "public-key": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=", "ip": "10.0.0.2/32"}),
    ];
    for case in ok_cases {
        let raw = as_raw(case);
        assert_eq!(check_line(&raw), None, "有效线路不应报错: {raw:?}");
    }

    // 与 subscription 对照：21 号混合样本里每条线路的成败完全一致。
    let mixed = include_bytes!("../../samples/21_mixed_bad_and_unsupported.yaml");
    let opts = Options { folder: "sets".into(), parts: Default::default(), fits: None };
    let imp = subscription(mixed, &opts).unwrap();
    let raws = lines_of(mixed).unwrap();
    let ok_names: Vec<&str> = imp.draft.line.iter().map(|l| &*l.name).collect();
    for raw in &raws {
        let name = raw["name"].as_str().unwrap();
        let err = check_line(raw);
        assert_eq!(
            err.is_none(),
            ok_names.contains(&name),
            "check_line 与 subscription 结论不一致: {name} -> {err:?}"
        );
        if let Some(msg) = err {
            assert!(!msg.contains("super-secret-password"));
            assert!(!msg.contains("secret-rc4-password"));
            assert!(!msg.contains("rc4.example"));
            assert!(!msg.contains("badport.example"));
        }
    }

    // 额外校验：端口越界、未知协议、缺字段、弱加密、过深嵌套。
    let bad_cases = [
        json!({"name": "坏", "type": "vless"}),
        json!({"name": "怪", "type": "怪"}),
        json!({"name": "超端口", "type": "ss", "server": "secret.example", "port": 70000, "cipher": "aes-128-gcm", "password": "secret-password"}),
        json!({"name": "弱加密", "type": "ss", "server": "secret.example", "port": 8388, "cipher": "rc4-md5", "password": "secret-password"}),
        json!({"name": "裸IP跳检", "type": "trojan", "server": "198.51.100.1", "port": 443, "password": "secret-password", "skip-cert-verify": true}),
    ];
    for case in bad_cases {
        let msg = check_line(&as_raw(case)).expect("坏线路应报错");
        assert!(!msg.is_empty());
        assert!(!msg.contains("secret.example"));
        assert!(!msg.contains("secret-password"));
        assert!(!msg.contains("198.51.100.1"));
    }

    // 极深嵌套不爆栈
    let mut deep = Value::Null;
    for _ in 0..80 {
        let mut m = Raw::new();
        m.insert("a".into(), deep);
        deep = Value::Object(m);
    }
    assert!(check_line(deep.as_object().unwrap()).is_some());
}

#[test]
fn check_filter_accepts_lookahead_and_rejects_bad_patterns() {
    assert_eq!(check_filter(""), None);
    assert_eq!(check_filter("香港|日本"), None);
    assert_eq!(check_filter("^(?!.*(剩余|到期))"), None);
    assert_eq!(check_filter("^((?!测试|倍率).)*$"), None);
    assert_eq!(check_filter("^(?=.*香港)(?!.*3x).*$"), None);

    assert!(check_filter("(").is_some());
    assert!(check_filter("[a-").is_some());
    assert!(check_filter("(?<=香港).*").is_some());
    assert!(check_filter("a{10000000}").is_some());
    assert!(check_filter(&"a".repeat(70_000)).is_some());
}

#[test]
fn lines_of_handles_all_four_subscription_formats() {
    // 1. 一行一条链接（含 BOM、注释、空行、2simple）
    let link_list = "\u{FEFF}# 注释\n\n\
        hy2://pw@a.example:443?mport=10000-10010#HY\n\
        2simple://secret-password-16@b.example:8445?sni=b.example#TS\n";
    let r1 = lines_of(link_list.as_bytes()).unwrap();
    assert_eq!(r1.len(), 2);
    assert_eq!(r1[0]["ports"], "10000-10010");
    assert_eq!(r1[1]["type"], "2simple");

    // 2. 整份 URL-safe 无补位 base64（带换行与注释头）
    let b64 = encode_base64url_nopad(link_list.as_bytes());
    let (h1, h2) = b64.split_at(b64.len() / 2);
    let wrapped = format!("# header\n{h1}\n{h2}\n");
    let r2 = lines_of(wrapped.as_bytes()).unwrap();
    assert_eq!(r2, r1);

    // 3. SIP008 JSON
    let sip008 = include_bytes!("../../samples/23_sip008.json");
    let r3 = lines_of(sip008).unwrap();
    assert_eq!(r3.len(), 3);
    assert_eq!(r3[0]["cipher"], "chacha20-ietf-poly1305");
    assert_eq!(r3[1]["plugin"], "v2ray-plugin");
    assert_eq!(r3[1]["plugin-opts"]["tls"], true);

    // 4. Clash YAML 原样保留
    let clash = include_bytes!("../../samples/02_vless_reality_vision.yaml");
    let r4 = lines_of(clash).unwrap();
    assert_eq!(r4.len(), 7);
    assert_eq!(r4[0]["flow"], "xtls-rprx-vision");
    assert_eq!(r4[0]["reality-opts"]["short-id"], "a1b2c3d4");

    // 5. 错误分支
    assert_eq!(lines_of(b""), Err(ImportError::Unknown));
    assert_eq!(lines_of(b"not a subscription"), Err(ImportError::Unknown));
    assert_eq!(lines_of(b"https://sub.example/only-http\n"), Err(ImportError::Empty));
}

#[test]
fn dump_set_handles_yaml_text_autodetect_and_mrs_unsupported() {
    // 1. YAML 域名规则集（单双引号、行内注释、BOM、自动认 domain）
    let yaml_domain = b"\xEF\xBB\xBF---\n# comment\npayload:\n  - '+.example.com' # tail\n  - \"a.example.org\"\n  - bare.example\n";
    let (k, text) = dump_set(yaml_domain, "").unwrap();
    assert_eq!(k, "domain");
    assert_eq!(text, "+.example.com\na.example.org\nbare.example");

    // 2. YAML 流式列表 + ipcidr 自动识别
    let yaml_flow = b"payload: ['10.0.0.0/8', \"2001:db8::/32\"]\n";
    let (k, text) = dump_set(yaml_flow, "").unwrap();
    assert_eq!(k, "ipcidr");
    assert_eq!(text, "10.0.0.0/8\n2001:db8::/32");

    // 3. 纯文本 classical 自动识别
    let text_cls = b"# header\nDOMAIN-SUFFIX,a.example\nIP-CIDR,192.0.2.0/24,no-resolve\n";
    let (k, text) = dump_set(text_cls, "").unwrap();
    assert_eq!(k, "classical");
    assert_eq!(text, "DOMAIN-SUFFIX,a.example\nIP-CIDR,192.0.2.0/24,no-resolve");

    // 4. 显式指定 kind
    let (k, text) = dump_set(b"1.1.1.1/32\n", "ipcidr").unwrap();
    assert_eq!(k, "ipcidr");
    assert_eq!(text, "1.1.1.1/32");

    // 5. mrs（zstd 压缩和未压缩头）均明确报 Unsupported
    assert!(matches!(
        dump_set(&[0x28, 0xB5, 0x2F, 0xFD, 0x00, 0x01], ""),
        Err(ImportError::Unsupported(_))
    ));
    assert!(matches!(dump_set(b"MRS\x01\x00\x00", "domain"), Err(ImportError::Unsupported(_))));

    // 6. 异常输入
    assert_eq!(dump_set(b"", ""), Err(ImportError::Empty));
    assert_eq!(dump_set(b"payload: []\n", ""), Err(ImportError::Empty));
    assert!(matches!(dump_set(b"a.example\n", "weird"), Err(ImportError::Unsupported(_))));
    assert!(matches!(dump_set(b"payload:\n  - 'unclosed\n", "domain"), Err(ImportError::Empty)));
    assert!(matches!(dump_set(b"payload: not-a-list\n", ""), Err(ImportError::Syntax { line: 1 })));
    assert_eq!(dump_set(&[0xff, 0xfe, 0x00], ""), Err(ImportError::Unknown));
}

#[test]
fn fuzz_entrypoint_registered_and_never_panics() {
    assert!(FUZZ.iter().any(|(name, _)| *name == "import-share"), "FUZZ 缺少 import-share");

    let seeds: &[&[u8]] = &[
        b"",
        &[0xff, 0xfe, 0x00, 0x01, 0x80],
        &[0x28, 0xB5, 0x2F, 0xFD, 0x20, 0x00],
        b"hy2://pw@[::1]:443?mport=1-2#a",
        b"ss://\x00\xff@:0",
        b"vmess://e30=",
        b"vless://id@a.example:443?security=reality&pbk=x&type=ws#n",
        b"2simple://pw@a.example:8445?sni=a.example#n",
        b"payload:\n  - 'a.example'\n",
        include_bytes!("../../samples/01_basic_ss_select.yaml"),
        include_bytes!("../../samples/23_sip008.json"),
    ];

    let mut seed: u64 = 0x1234_5678_9abc_def0;
    let mut next_u64 = || {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        seed
    };

    for s in seeds {
        fuzz(s);
        for _ in 0..30 {
            let mut buf = s.to_vec();
            let flips = (next_u64() as usize % 6) + 1;
            for _ in 0..flips {
                if buf.is_empty() {
                    buf.push((next_u64() % 256) as u8);
                } else {
                    let pos = next_u64() as usize % buf.len();
                    match next_u64() % 4 {
                        0 => buf[pos] ^= (next_u64() as u8) | 1,
                        1 => buf[pos] = b'\n',
                        2 => buf.truncate(pos),
                        _ => buf.insert(pos, (next_u64() % 256) as u8),
                    }
                }
            }
            fuzz(&buf);
        }
    }

    // 确认 outline / decode_link 对超大或坏输入稳定处理
    assert_eq!(outline(b"").err(), Some(ImportError::Unknown));
    assert!(decode_link("not-a-link").is_empty());
}
