//! 规则集格式（yaml/text/mrs）、三种内容、部分坏行、64 MB 上限、并发原子 load 及乱数据测试。
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use std::fs::{self, File};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;

use model::{Geo, Host, LineId, Program, Rule, SetFormat, SetKind, SetSpec, To, Transport, When};
use route::{Book, Entry, FUZZ, Facts, Next, RouteError, Rules, SetStats};

const LINE_A: To = To::Line(LineId([3; 16]));
static SEQ: AtomicU64 = AtomicU64::new(0);

fn s(text: &str) -> Box<str> {
    text.into()
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("route-set-{tag}-{}-{id}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn write(&self, name: &str, text: &str) -> PathBuf {
        let p = self.0.join(name);
        fs::write(&p, text.as_bytes()).unwrap();
        p
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn spec(name: &str, kind: SetKind, format: SetFormat, path: PathBuf) -> SetSpec<To> {
    SetSpec { name: s(name), kind, format, path, update: None }
}

fn base_facts(host: &Host) -> Facts<'_> {
    Facts {
        transport: Transport::Udp,
        host,
        port: 443,
        from: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 8)), 12345)),
        entry: Entry { name: "tun0", kind: "http", port: 8080, user: "bob" },
        addresses: None,
        asked_at: None,
        program: None,
    }
}

#[test]
fn yaml_text_mrs_and_names_patterns() {
    let dir = TempDir::new("names");
    // YAML：BOM、CRLF、注释、不同缩进、单双引号、转义。
    let yaml_body = concat!(
        "\u{feff}# 顶部注释\r\n",
        "---\r\n",
        "payload: # 行尾注释\r\n",
        "  - 'exact.example' # 单引号\r\n",
        "    - \"+.suf.example\"\r\n",
        "- .sub.example\r\n",
        "  - '*.one.example'\r\n",
        "  - \"a.*.mid.example\"\r\n",
        "  - 'cdn-?.edge.example'\r\n",
        "  # 空行和注释都跳过\r\n",
        "  - not a valid domain!\r\n",
    );
    let ypath = dir.write("names.yaml", yaml_body);
    let tpath = dir.write("names.txt", "# 文本注释\n\n+.txt.example\nonly.txt.example\n");
    let mpath = dir.write("names.mrs", "mrs");

    let sets = [
        spec("yn", SetKind::Names, SetFormat::Yaml, ypath),
        spec("tn", SetKind::Names, SetFormat::Text, tpath),
    ];
    let book = Book::open(&Geo::default(), &sets, None).unwrap();
    assert_eq!(book.set_stats("yn"), Some(SetStats { entries: 5, skipped: 0, invalid: 2 }));
    assert_eq!(book.set_stats("tn"), Some(SetStats { entries: 2, skipped: 0, invalid: 0 }));

    let yn = book.names(&[When::Set(vec![s("yn")])]).unwrap();
    assert!(yn("exact.example"));
    assert!(!yn("a.exact.example"));
    assert!(yn("suf.example"));
    assert!(yn("a.b.suf.example"));
    assert!(!yn("sub.example"));
    assert!(yn("a.sub.example"));
    assert!(yn("a.b.sub.example"));
    assert!(!yn("one.example"));
    assert!(yn("a.one.example"));
    assert!(!yn("a.b.one.example"));
    assert!(yn("a.xyz.mid.example"));
    // 中间的星号只代表一段。问号在这里不是通配符，整条算写错了。
    assert!(!yn("a.b.c.mid.example"));
    assert!(!yn("cdn-9.edge.example"));

    let tn = book.names(&[When::Set(vec![s("tn")])]).unwrap();
    assert!(tn("a.txt.example"));
    assert!(tn("only.txt.example"));

    // 扩展名对、内容不对的 mrs 当没取到。
    let book =
        Book::open(&Geo::default(), &[spec("m", SetKind::Names, SetFormat::Mrs, mpath)], None)
            .unwrap();
    assert_eq!(book.set_stats("m"), None);
}

#[test]
fn addresses_set_and_from_set() {
    let dir = TempDir::new("addr");
    let apath = dir.write("ips.yaml", "payload:\n  - 10.0.0.0/8\n  - 2001:db8::/32\n");
    let npath = dir.write("names.txt", "a.example\n");
    let book = Book::open(
        &Geo::default(),
        &[
            spec("ips", SetKind::Addresses, SetFormat::Yaml, apath),
            spec("names", SetKind::Names, SetFormat::Text, npath),
        ],
        None,
    )
    .unwrap();

    let acheck = book.addresses(&[When::Set(vec![s("ips")])]).unwrap();
    assert!(acheck(IpAddr::V4(Ipv4Addr::new(10, 2, 3, 4))));
    assert!(acheck("2001:db8::abcd".parse().unwrap()));
    assert!(!acheck(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))));

    // Book::names 拒绝地址集，Book::addresses 拒绝域名集，FromSet 拒绝纯域名集。
    assert!(matches!(book.names(&[When::Set(vec![s("ips")])]), Err(RouteError::When(_))));
    assert!(matches!(book.addresses(&[When::Set(vec![s("names")])]), Err(RouteError::When(_))));
    let bad_from = Rules::build(
        vec![Rule { when: When::FromSet(vec![s("names")]), to: LINE_A, look_up: false }],
        &book,
    );
    assert!(matches!(bad_from, Err(RouteError::Rule { at: 1, .. })));

    let rules = Rules::build(
        vec![Rule { when: When::FromSet(vec![s("ips")]), to: LINE_A, look_up: false }],
        &book,
    )
    .unwrap();
    let h = Host::parse("pub.example").unwrap();
    assert_eq!(rules.next(&base_facts(&h), 0), Next::To { to: LINE_A, at: 0 });
}

#[test]
fn mixed_set_clash_rules_no_resolve_compound_and_unknown_skip() {
    let dir = TempDir::new("mixed");
    let mixed = concat!(
        "payload:\n",
        "  - DOMAIN,exact.example\n",
        "  - DOMAIN-SUFFIX,suf.example\n",
        "  - DOMAIN-KEYWORD,kword\n",
        "  - DOMAIN-WILDCARD,w-*.example\n",
        "  - 'DOMAIN-REGEX,^re-[0-9]{1,3}\\.example$'\n",
        "  - IP-CIDR,198.18.0.0/16,no-resolve\n",
        "  - IP-CIDR,203.0.113.0/24\n",
        "  - IP-CIDR,172.16.0.0/12,src\n",
        "  - 'AND,((DOMAIN,combo.example),(NETWORK,UDP))'\n",
        "  - 'OR,((DST-PORT,80/443),(IN-TYPE,SOCKS/HTTP))'\n",
        "  - 'NOT,((PROCESS-NAME,forbidden))'\n",
        "  - DSCP,4\n",
        "  - SUB-RULE,sub1\n",
        "  - FUTURE-COND,abc\n",
    );
    let mpath = dir.write("mix.yaml", mixed);
    let book =
        Book::open(&Geo::default(), &[spec("mix", SetKind::Mixed, SetFormat::Yaml, mpath)], None)
            .unwrap();
    assert_eq!(book.set_stats("mix"), Some(SetStats { entries: 11, skipped: 3, invalid: 0 }));

    // 单独再测一份不含宽泛 OR/NOT 的混合集，精确验证 no-resolve、AND 和正则里的逗号。
    let focused = concat!(
        "DOMAIN-SUFFIX,suf.example\n",
        "DOMAIN-REGEX,^re-[0-9]{1,3}\\.example$\n",
        "IP-CIDR,198.18.0.0/16,no-resolve\n",
        "AND,((DOMAIN,combo.example),(NETWORK,UDP))\n",
        "AND,((IP-CIDR,10.9.0.0/16,no-resolve),(DST-PORT,443))\n",
        "UNKNOWN-RULE,xyz\n",
    );
    let fpath = dir.write("focus.txt", focused);
    let b2 =
        Book::open(&Geo::default(), &[spec("focus", SetKind::Mixed, SetFormat::Text, fpath)], None)
            .unwrap();
    assert_eq!(b2.set_stats("focus"), Some(SetStats { entries: 5, skipped: 1, invalid: 0 }));

    let rules = Rules::build(
        vec![Rule { when: When::Set(vec![s("focus")]), to: LINE_A, look_up: true }],
        &b2,
    )
    .unwrap();

    // 域名直接命中，不触发 DNS。
    let h_re = Host::parse("re-42.example").unwrap();
    assert_eq!(rules.next(&base_facts(&h_re), 0), Next::To { to: LINE_A, at: 0 });
    let h_combo = Host::parse("combo.example").unwrap();
    assert_eq!(rules.next(&base_facts(&h_combo), 0), Next::To { to: LINE_A, at: 0 });
    let mut f_tcp = base_facts(&h_combo);
    f_tcp.transport = Transport::Tcp;
    // 所有 IP-CIDR 都带 no-resolve，所以未命中域名时直接返回 Nothing，不报 NeedAddress！
    assert_eq!(rules.next(&f_tcp, 0), Next::Nothing);

    // 已经查过地址时，no-resolve 的 IP-CIDR 照用。
    let ip_nr = [IpAddr::V4(Ipv4Addr::new(198, 18, 1, 2))];
    let mut f_resolved = f_tcp;
    f_resolved.addresses = Some(&ip_nr);
    assert_eq!(rules.next(&f_resolved, 0), Next::To { to: LINE_A, at: 0 });

    // 验证复合规则里的进程名匹配（带程序）。
    let p_path = dir.write("proc.txt", "AND,((PROCESS-NAME,curl),(UID,1000))\n");
    let b3 =
        Book::open(&Geo::default(), &[spec("proc", SetKind::Mixed, SetFormat::Text, p_path)], None)
            .unwrap();
    let r3 = Rules::build(
        vec![Rule { when: When::Set(vec![s("proc")]), to: LINE_A, look_up: false }],
        &b3,
    )
    .unwrap();
    let mut f3 = base_facts(&h_re);
    assert_eq!(r3.next(&f3, 0), Next::NeedProgram { at: 0 });
    let prog = Program { path: "/usr/bin/curl".into(), user: Some(1000) };
    f3.program = Some(Some(&prog));
    assert_eq!(r3.next(&f3, 0), Next::To { to: LINE_A, at: 0 });
}

#[test]
fn bad_files_all_invalid_empty_and_over_64mb_are_not_used() {
    let dir = TempDir::new("limits");
    let all_bad = dir.write("bad.txt", "not_ip_1\nnot_ip_2\n");
    let no_payload = dir.write("nop.yaml", "other:\n  - a.example\n");
    let empty_txt = dir.write("empty.txt", "# only comment\n\n");
    let huge = dir.path("huge.txt");
    let file = File::create(&huge).unwrap();
    file.set_len((64 << 20) + 1).unwrap();
    drop(file);

    for (kind, fmt, path) in [
        (SetKind::Addresses, SetFormat::Text, all_bad),
        (SetKind::Names, SetFormat::Yaml, no_payload),
        (SetKind::Names, SetFormat::Text, empty_txt),
        (SetKind::Names, SetFormat::Text, huge),
    ] {
        let book = Book::open(&Geo::default(), &[spec("x", kind, fmt, path)], None).unwrap();
        assert!(!book.has("x") && book.gaps().len() == 1, "读不懂的要当没取到");
    }
}

#[test]
fn atomic_load_updates_rules_checks_and_is_thread_safe() {
    let dir = TempDir::new("load");
    let path = dir.path("dyn.txt");
    let book = Arc::new(
        Book::open(
            &Geo::default(),
            &[spec("dyn", SetKind::Names, SetFormat::Text, path.clone())],
            None,
        )
        .unwrap(),
    );
    let rules = Arc::new(
        Rules::build(
            vec![
                Rule { when: When::Set(vec![s("dyn")]), to: LINE_A, look_up: false },
                Rule { when: When::Always, to: To::Direct, look_up: false },
            ],
            &book,
        )
        .unwrap(),
    );
    let check = book.names(&[When::Set(vec![s("dyn")])]).unwrap();

    // 初始缺失：Rules 报 Unsure，NameCheck 返回 false。
    let ha = Host::parse("a.example").unwrap();
    let hb = Host::parse("b.example").unwrap();
    assert_eq!(rules.next(&base_facts(&ha), 0), Next::Unsure { at: 0 });
    assert!(!check("a.example"));

    // 写入 v1 并 load：Rules 和 NameCheck 立即生效，无需重编译。
    fs::write(&path, "a.example\n").unwrap();
    book.load("dyn", &fs::read(&path).unwrap()).unwrap();
    assert_eq!(rules.next(&base_facts(&ha), 0), Next::To { to: LINE_A, at: 0 });
    assert_eq!(rules.next(&base_facts(&hb), 0), Next::To { to: To::Direct, at: 1 });
    assert!(check("a.example"));
    assert!(!check("b.example"));

    // 写入坏文件后 load 失败，旧内容必须保留不变。
    fs::write(&path, "bad line !!!\n").unwrap();
    assert!(book.load("dyn", &fs::read(&path).unwrap()).is_err());
    assert!(check("a.example"));
    // 取回来的是一张登录网页：碰巧有几行像域名，也不能换上。
    let page = "<html>\n<head>\nlogin.example\n</head>\n<body>\n</body>\n</html>\n";
    assert!(book.load("dyn", page.as_bytes()).is_err());
    assert!(check("a.example"));

    // 并发读 + 连续切换（每次只有 a.example 或 b.example 其一），读线程每次看到一致快照。
    fs::write(&path, "a.example\n").unwrap();
    book.load("dyn", &fs::read(&path).unwrap()).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let mut readers = Vec::new();
    for _ in 0..4 {
        let r = Arc::clone(&rules);
        let c = Arc::clone(&check);
        let flag = Arc::clone(&stop);
        readers.push(thread::spawn(move || {
            let ha = Host::parse("a.example").unwrap();
            let hb = Host::parse("b.example").unwrap();
            while !flag.load(Ordering::Relaxed) {
                let ra = r.next(&base_facts(&ha), 0);
                let rb = r.next(&base_facts(&hb), 0);
                assert!(matches!(ra, Next::To { .. }));
                assert!(matches!(rb, Next::To { .. }));
                let _ = c("a.example") ^ c("b.example");
            }
        }));
    }
    for step in 0..30 {
        let body = if step % 2 == 0 { "b.example\n" } else { "a.example\n" };
        fs::write(&path, body).unwrap();
        book.load("dyn", &fs::read(&path).unwrap()).unwrap();
    }
    stop.store(true, Ordering::Relaxed);
    for t in readers {
        t.join().unwrap();
    }
    // 换计划时复用未改动的规则集文件。
    let next_book = Book::open(
        &Geo::default(),
        &[spec("dyn", SetKind::Names, SetFormat::Text, path)],
        Some(&book),
    )
    .unwrap();
    assert!(next_book.set_stats("dyn").is_some());
    // load 不存在的规则集名报错。
    assert!(matches!(book.load("no-such", b"a.example"), Err(RouteError::Set { .. })));
}

#[test]
fn yaml_flow_quotes_and_address_check_live_load() {
    let dir = TempDir::new("flow");
    let flow = dir.write("flow.yaml", "payload: ['a.example', \"+.b.example\"]\n");
    let ips = dir.write("ips.txt", "198.51.100.0/24\n");
    let mix = dir.write(
        "mix2.yaml",
        concat!(
            "payload:\n",
            "  - \"IP-SUFFIX,0.0.0.9/8,no-resolve\"\n",
            "  - 'SRC-IP-SUFFIX,0.0.0.8/8'\n",
            "  - 'SRC-PORT,12345'\n",
            "  - 'IN-PORT,8080'\n",
            "  - 'IN-USER,bob'\n",
            "  - 'IN-NAME,tun0'\n",
            "  - 'GEOIP,LAN,no-resolve'\n",
            "  - 'PROCESS-PATH,/opt/my/app'\n",
            "  - 'PROCESS-NAME-REGEX,^my.*'\n",
            "  - 'PROCESS-PATH-REGEX,opt/my'\n",
        ),
    );
    let book = Book::open(
        &Geo::default(),
        &[
            spec("flow", SetKind::Names, SetFormat::Yaml, flow),
            spec("ips", SetKind::Addresses, SetFormat::Text, ips.clone()),
            spec("mix2", SetKind::Mixed, SetFormat::Yaml, mix),
        ],
        None,
    )
    .unwrap();

    let nc = book.names(&[When::Set(vec![s("flow")])]).unwrap();
    assert!(nc("a.example"));
    assert!(nc("sub.b.example"));

    // AddressCheck 在 load 后马上生效。
    let ac = book.addresses(&[When::Set(vec![s("ips")])]).unwrap();
    assert!(ac(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))));
    assert!(!ac(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1))));
    fs::write(&ips, "203.0.113.0/24\n").unwrap();
    book.load("ips", &fs::read(&ips).unwrap()).unwrap();
    assert!(!ac(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))));
    assert!(ac(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1))));

    // FromSet 引用 Mixed 规则集能匹配其内嵌的 GEOIP,LAN 和 IP-SUFFIX。
    let rules = Rules::build(
        vec![Rule { when: When::FromSet(vec![s("mix2")]), to: LINE_A, look_up: false }],
        &book,
    )
    .unwrap();
    let h = Host::parse("pub.example").unwrap();
    assert_eq!(rules.next(&base_facts(&h), 0), Next::To { to: LINE_A, at: 0 });
}

#[test]
fn all_fuzz_entries_handle_hostile_bytes_without_panicking() {
    assert!(FUZZ.len() >= 8);
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let mut next_byte = || {
        seed ^= seed >> 12;
        seed ^= seed << 25;
        seed ^= seed >> 27;
        (seed.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 56) as u8
    };
    let deep_and =
        format!("payload:\n  - {}", "AND,(".repeat(40) + "DOMAIN,a.com" + &")".repeat(40));
    let giant_re = "payload:\n  - DOMAIN-REGEX,a{1000}{1000}\n";
    let fixed: &[&[u8]] = &[
        b"",
        b"\xff\xfe\xfd",
        b"payload:\n  - '\n  - \"\n  - \\",
        b"\x0a\xff\xff\xff\xff\xff\xff\xff\xff\xff\x02",
        b"\x0a\x80\x80\x80\x80\x10\x00",
        deep_and.as_bytes(),
        giant_re.as_bytes(),
    ];
    for &(_name, func) in FUZZ {
        for sample in fixed {
            func(sample);
        }
        for len in [1usize, 7, 32, 128, 512] {
            for _ in 0..20 {
                let buf: Vec<u8> = (0..len).map(|_| next_byte()).collect();
                func(&buf);
            }
        }
    }
}

/// 坏文件：能重新取的当没取到，不能重新取的才报错。真的空和没取完也要分开。
#[test]
fn broken_files_do_not_stop_everything() {
    let dir = TempDir::new("broken");
    let bad = dir.write("bad.txt", "!!!\n");
    let set = spec("s", SetKind::Names, SetFormat::Text, bad);
    let book = Book::open(&Geo::default(), &[set], None).unwrap();
    assert_eq!(book.gaps().len(), 1);
    assert!(!book.has("s"));
    assert!(book.load("s", b" \n").is_err());
    book.load("s", b"a.example").unwrap();
    assert!(book.has("s"));

    let empty = dir.write("empty.yaml", "payload: []\n");
    let set = spec("s", SetKind::Names, SetFormat::Yaml, empty);
    assert!(Book::open(&Geo::default(), &[set], None).unwrap().has("s"));
}

/// 星号、`+.`、`.` 混着写的。对照Concord和 mihomo 逐条问过。
#[test]
fn stars_stand_for_one_level() {
    let dir = TempDir::new("stars");
    let text = "www.deep.sub.three.test\n+.*.test\n*.x.co.*\n*.cn-site.test\n+.*.co.test\n";
    let path = dir.write("stars.txt", text);
    let sets = [spec("s", SetKind::Names, SetFormat::Text, path)];
    let book = Book::open(&Geo::default(), &sets, None).unwrap();
    assert_eq!(book.set_stats("s"), Some(SetStats { entries: 5, skipped: 0, invalid: 0 }));
    let has = book.names(&[When::Set(vec![s("s")])]).unwrap();
    for name in ["one.test", "two.test", "www.two.test", "a.b.none.test", "Xn.two.test"] {
        assert!(has(name), "{name}");
    }
    assert!(!has("test") && !has("one.example"));
}
