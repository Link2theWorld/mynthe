//! 规则条件、四值真值表、`look_up`、程序匹配、`Unsure`、从中间继续以及 `names`/`addresses` 测试。
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;

use model::{
    Geo, GroupId, Host, LineId, Ports, Program, Rule, SetFormat, SetKind, SetSpec, To, Transport,
    When,
};
use route::{Book, Entry, Facts, Next, RouteError, Rules};

const LINE_A: To = To::Line(LineId([1; 16]));
const LINE_B: To = To::Line(LineId([2; 16]));
const GROUP_0: To = To::Group(GroupId(0));

fn s(text: &str) -> Box<str> {
    text.into()
}

fn empty_book() -> Book {
    Book::open(&Geo::default(), &[], None).unwrap()
}

fn missing_set_book(name: &str) -> Book {
    let spec = SetSpec {
        name: s(name),
        kind: SetKind::Names,
        format: SetFormat::Text,
        path: PathBuf::from("/tmp/route-definitely-missing-set-12345.txt"),
        update: None,
    };
    Book::open(&Geo::default(), &[spec], None).unwrap()
}

fn facts_host(host: &Host) -> Facts<'_> {
    Facts {
        transport: Transport::Tcp,
        host,
        port: 443,
        from: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 8)), 54321)),
        entry: Entry { name: "in-main", kind: "socks", port: 7890, user: "alice" },
        addresses: None,
        asked_at: None,
        program: None,
    }
}

fn rule(when: When, to: To) -> Rule<To> {
    Rule { when, to, look_up: false }
}

fn rule_lookup(when: When, to: To) -> Rule<To> {
    Rule { when, to, look_up: true }
}

#[test]
fn book_and_rules_are_send_and_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Book>();
    assert_send_sync::<Rules>();
}

#[test]
fn empty_rules_and_no_match_return_nothing() {
    let book = empty_book();
    let host = Host::parse("example.com").unwrap();
    let f = facts_host(&host);
    let empty = Rules::build(vec![], &book).unwrap();
    assert_eq!(empty.next(&f, 0), Next::Nothing);

    let rules =
        Rules::build(vec![rule(When::Name(vec![s("other.com")]), To::Direct)], &book).unwrap();
    assert_eq!(rules.next(&f, 0), Next::Nothing);
    // `from` 超出规则数也返回 Nothing，不崩溃。
    assert_eq!(rules.next(&f, 99), Next::Nothing);
}

#[test]
fn domain_conditions_and_ip_target_miss() {
    let book = empty_book();
    let rules = Rules::build(
        vec![
            rule(When::Name(vec![s("Exact.Example")]), LINE_A),
            rule(When::Suffix(vec![s("suf.example")]), LINE_B),
            rule(When::Keyword(vec![s("MidKey")]), GROUP_0),
            rule(When::Wildcard(vec![s("cdn-*.a?.example")]), To::Direct),
            rule(When::Pattern(vec![s(r"^api-[0-9]+\.demo\.org$")]), To::Refuse),
        ],
        &book,
    )
    .unwrap();

    let h_exact = Host::parse("exact.example").unwrap();
    assert_eq!(rules.next(&facts_host(&h_exact), 0), Next::To { to: LINE_A, at: 0 });
    let h_sub_exact = Host::parse("a.exact.example").unwrap();
    assert_eq!(rules.next(&facts_host(&h_sub_exact), 0), Next::Nothing);

    let h_suf = Host::parse("a.b.SUF.example").unwrap();
    assert_eq!(rules.next(&facts_host(&h_suf), 0), Next::To { to: LINE_B, at: 1 });
    let h_notsuf = Host::parse("xsuf.example").unwrap();
    assert_eq!(rules.next(&facts_host(&h_notsuf), 0), Next::Nothing);

    let h_kw = Host::parse("foo-midkey-bar.test").unwrap();
    assert_eq!(rules.next(&facts_host(&h_kw), 0), Next::To { to: GROUP_0, at: 2 });

    let h_wc = Host::parse("cdn-us-1.a9.example").unwrap();
    assert_eq!(rules.next(&facts_host(&h_wc), 0), Next::To { to: To::Direct, at: 3 });
    let h_wc_miss = Host::parse("cdn-us.a99.example").unwrap();
    assert_eq!(rules.next(&facts_host(&h_wc_miss), 0), Next::Nothing);

    let h_re = Host::parse("API-42.demo.org").unwrap();
    assert_eq!(rules.next(&facts_host(&h_re), 0), Next::To { to: To::Refuse, at: 4 });

    // 目标是 IP 时所有域名条件一律算对不上。
    let h_ip = Host::V4(Ipv4Addr::new(1, 1, 1, 1));
    assert_eq!(rules.next(&facts_host(&h_ip), 0), Next::Nothing);
}

#[test]
fn address_tail_from_entry_port_and_transport_conditions() {
    let book = empty_book();
    let rules = Rules::build(
        vec![
            rule(When::Address(vec![s("203.0.113.0/24")]), LINE_A),
            rule(When::AddressTail(vec![s("0.0.0.8/8"), s("::beef/16")]), LINE_B),
            rule(When::From(vec![s("192.168.1.0/24")]), GROUP_0),
        ],
        &book,
    )
    .unwrap();

    let ip_hit = Host::V4(Ipv4Addr::new(203, 0, 113, 9));
    assert_eq!(rules.next(&facts_host(&ip_hit), 0), Next::To { to: LINE_A, at: 0 });
    let tail_hit = Host::V4(Ipv4Addr::new(8, 8, 8, 8));
    assert_eq!(rules.next(&facts_host(&tail_hit), 0), Next::To { to: LINE_B, at: 1 });
    let tail_v6 = Host::V6("2606:4700::beef".parse::<Ipv6Addr>().unwrap());
    assert_eq!(rules.next(&facts_host(&tail_v6), 0), Next::To { to: LINE_B, at: 1 });
    let from_hit = Host::V4(Ipv4Addr::new(8, 8, 8, 9));
    assert_eq!(rules.next(&facts_host(&from_hit), 0), Next::To { to: GROUP_0, at: 2 });

    // `from = None` 时所有来源条件对不上。
    let mut no_from = facts_host(&from_hit);
    no_from.from = None;
    assert_eq!(rules.next(&no_from, 0), Next::Nothing);

    let meta_rules = Rules::build(
        vec![
            rule(When::FromTail(vec![s("0.0.0.8/8")]), LINE_A),
            rule(When::FromPort(vec![Ports { from: 50000, to: 60000 }]), LINE_B),
            rule(When::Entry(vec![s("in-main")]), GROUP_0),
            rule(When::EntryPort(vec![Ports { from: 7890, to: 7890 }]), To::Direct),
            rule(When::EntryKind(vec![s("SOCKS")]), To::Refuse),
            rule(When::EntryUser(vec![s("alice")]), LINE_A),
            rule(When::Port(vec![Ports { from: 440, to: 450 }]), LINE_B),
            rule(When::Transport(Transport::Tcp), To::Direct),
        ],
        &book,
    )
    .unwrap();
    let host = Host::parse("a.example").unwrap();
    let f = facts_host(&host);
    // 顺带验证从中间某一条接着看。
    assert_eq!(meta_rules.next(&f, 0), Next::To { to: LINE_A, at: 0 });
    assert_eq!(meta_rules.next(&f, 1), Next::To { to: LINE_B, at: 1 });
    assert_eq!(meta_rules.next(&f, 2), Next::To { to: GROUP_0, at: 2 });
    assert_eq!(meta_rules.next(&f, 3), Next::To { to: To::Direct, at: 3 });
    assert_eq!(meta_rules.next(&f, 4), Next::To { to: To::Refuse, at: 4 });
    assert_eq!(meta_rules.next(&f, 5), Next::To { to: LINE_A, at: 5 });
    assert_eq!(meta_rules.next(&f, 6), Next::To { to: LINE_B, at: 6 });
    assert_eq!(meta_rules.next(&f, 7), Next::To { to: To::Direct, at: 7 });
}

#[test]
fn lookup_flag_and_cached_addresses_behavior() {
    let book = empty_book();
    let rules = Rules::build(
        vec![
            // 第 0 条：look_up = false，没查地址时对不上；查过地址则照用。
            rule(When::Address(vec![s("10.0.0.0/8")]), LINE_A),
            // 第 1 条：look_up = true，没查地址时报 NeedAddress。
            rule_lookup(When::Country(vec![s("LAN")]), To::Direct),
            // 第 2 条：look_up = false，前面查过地址后依然能命中。
            rule(When::Address(vec![s("1.1.1.0/24")]), LINE_B),
        ],
        &book,
    )
    .unwrap();

    let domain = Host::parse("svc.example").unwrap();
    let f0 = facts_host(&domain);
    // 第 0 条 look_up=false 跳过，第 1 条报 NeedAddress { at: 1 }。
    assert_eq!(rules.next(&f0, 0), Next::NeedAddress { at: 1 });

    // 查到公网地址 1.1.1.1 后从第 1 条接着看：第 1 条 LAN 对不上，第 2 条虽然 look_up=false 仍照用！
    let pub_ip = [IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))];
    let mut f1 = f0;
    f1.addresses = Some(&pub_ip);
    assert_eq!(rules.next(&f1, 1), Next::To { to: LINE_B, at: 2 });

    // 若查到内网地址且从头看，第 0 条 look_up=false 也能直接命中。
    let lan_ip = [IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3))];
    let mut f2 = f0;
    f2.addresses = Some(&lan_ip);
    assert_eq!(rules.next(&f2, 0), Next::To { to: LINE_A, at: 0 });

    // 查过但结果为空（Some(&[])）时不重复报 NeedAddress，算对不上。
    let mut f_empty = f0;
    f_empty.addresses = Some(&[]);
    assert_eq!(rules.next(&f_empty, 0), Next::Nothing);

    // 目标本来就是 IP，即使 addresses=None、look_up=true 也不报 NeedAddress。
    let direct_ip = Host::V4(Ipv4Addr::new(192, 168, 0, 1));
    assert_eq!(rules.next(&facts_host(&direct_ip), 0), Next::To { to: To::Direct, at: 1 });
}

#[test]
fn program_conditions_exact_vs_regex_and_unknown_program() {
    let book = empty_book();
    let rules = Rules::build(
        vec![
            rule(When::Program(vec![s("curl")]), LINE_A),
            rule(When::ProgramPattern(vec![s("chrom")]), LINE_B),
            rule(When::ProgramPath(vec![s("/opt/app/bin")]), GROUP_0),
            rule(When::ProgramPathPattern(vec![s(r"apps[/\\].*\.exe$")]), To::Direct),
            rule(When::UserId(vec![1000]), To::Refuse),
        ],
        &book,
    )
    .unwrap();

    let host = Host::parse("example.com").unwrap();
    let mut f = facts_host(&host);
    // program=None -> 报 NeedProgram。
    assert_eq!(rules.next(&f, 0), Next::NeedProgram { at: 0 });
    // program=Some(None) -> 算对不上，不猜。
    f.program = Some(None);
    assert_eq!(rules.next(&f, 0), Next::Nothing);

    // Program 是整词匹配（mycurl 对不上 curl），ProgramPattern 找到一段就算。
    let p_curl = Program { path: "/usr/bin/curl".into(), user: Some(500) };
    f.program = Some(Some(&p_curl));
    assert_eq!(rules.next(&f, 0), Next::To { to: LINE_A, at: 0 });

    let p_mycurl = Program { path: "/usr/bin/mycurl".into(), user: Some(500) };
    f.program = Some(Some(&p_mycurl));
    assert_eq!(rules.next(&f, 0), Next::Nothing);

    // 大小写都不分：名单里多半写的是小写，Mac 上的程序名常常是大写开头。
    let p_upper = Program { path: "/usr/bin/CURL".into(), user: Some(500) };
    f.program = Some(Some(&p_upper));
    assert_eq!(rules.next(&f, 0), Next::To { to: LINE_A, at: 0 });

    let chrome = ["/Applications/Google Chrome/chrome", "/Applications/Google Chrome"];
    let chrome = chrome.map(|path| Program { path: path.into(), user: None });
    for program in &chrome {
        f.program = Some(Some(program));
        assert_eq!(rules.next(&f, 0), Next::To { to: LINE_B, at: 1 });
    }

    let p_path = Program { path: "/opt/app/bin".into(), user: None };
    f.program = Some(Some(&p_path));
    assert_eq!(rules.next(&f, 0), Next::To { to: GROUP_0, at: 2 });

    let p_win = Program { path: "C:\\apps\\tool.exe".into(), user: None };
    f.program = Some(Some(&p_win));
    assert_eq!(rules.next(&f, 0), Next::To { to: To::Direct, at: 3 });

    let p_uid = Program { path: "/usr/bin/other".into(), user: Some(1000) };
    f.program = Some(Some(&p_uid));
    assert_eq!(rules.next(&f, 0), Next::To { to: To::Refuse, at: 4 });
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Cell {
    Hit,
    Miss,
    NeedProg,
    NeedAddr,
    SetMiss,
}

impl Cell {
    fn when(self) -> When {
        match self {
            Self::Hit => When::Always,
            Self::Miss => When::Port(vec![Ports { from: 1, to: 1 }]),
            Self::NeedProg => When::Program(vec![s("curl")]),
            Self::NeedAddr => When::Address(vec![s("10.0.0.0/8")]),
            Self::SetMiss => When::Set(vec![s("missing")]),
        }
    }

    fn expected_next(self) -> Next {
        match self {
            Self::Hit => Next::To { to: LINE_A, at: 0 },
            Self::Miss => Next::To { to: To::Refuse, at: 1 },
            Self::NeedProg => Next::NeedProgram { at: 0 },
            Self::NeedAddr => Next::NeedAddress { at: 0 },
            Self::SetMiss => Next::To { to: To::Refuse, at: 1 },
        }
    }

    fn not(self) -> Self {
        match self {
            Self::Hit => Self::Miss,
            Self::Miss => Self::Hit,
            other => other,
        }
    }

    fn all(self, other: Self) -> Self {
        // 先看到要地址的，先去查，不看后面的。
        if self == Self::NeedAddr {
            return self;
        }
        if self == Self::Miss || other == Self::Miss {
            return Self::Miss;
        }
        if self == Self::Hit && other == Self::Hit {
            return Self::Hit;
        }
        for prio in [Self::NeedProg, Self::NeedAddr, Self::SetMiss] {
            if self == prio || other == prio {
                return prio;
            }
        }
        Self::Hit
    }

    fn either(self, other: Self) -> Self {
        if self == Self::NeedAddr {
            return self;
        }
        if self == Self::Hit || other == Self::Hit {
            return Self::Hit;
        }
        if self == Self::Miss && other == Self::Miss {
            return Self::Miss;
        }
        for prio in [Self::NeedProg, Self::NeedAddr, Self::SetMiss] {
            if self == prio || other == prio {
                return prio;
            }
        }
        Self::Miss
    }
}

#[test]
fn four_valued_truth_tables_for_all_either_not_and_demorgan() {
    let book = missing_set_book("missing");
    let host = Host::parse("demo.example").unwrap();
    let f = facts_host(&host);
    let cells = [Cell::Hit, Cell::Miss, Cell::NeedProg, Cell::NeedAddr, Cell::SetMiss];

    // 用第二条 Direct 规则区分 Miss（仍返回 Direct）与 SetMissing（转成 Unsure）。
    let eval_cell = |when: When| -> Cell {
        let rules =
            Rules::build(vec![rule_lookup(when, LINE_A), rule(When::Always, To::Direct)], &book)
                .unwrap();
        match rules.next(&f, 0) {
            Next::To { to: LINE_A, at: 0 } => Cell::Hit,
            Next::To { to: To::Direct, at: 1 } => Cell::Miss,
            Next::NeedProgram { at: 0 } => Cell::NeedProg,
            Next::NeedAddress { at: 0 } => Cell::NeedAddr,
            Next::Unsure { at: 0 } => Cell::SetMiss,
            other => panic!("意外结果：{other:?}"),
        }
    };

    for a in cells {
        assert_eq!(eval_cell(When::Not(Box::new(a.when()))), a.not(), "Not({a:?})");
        for b in cells {
            let got_all = eval_cell(When::All(vec![a.when(), b.when()]));
            assert_eq!(got_all, a.all(b), "All({a:?}, {b:?})");
            let got_either = eval_cell(When::Either(vec![a.when(), b.when()]));
            assert_eq!(got_either, a.either(b), "Either({a:?}, {b:?})");
            // 校验德摩根律：Not(All(a, b)) == Either(Not(a), Not(b))。
            let lhs = eval_cell(When::Not(Box::new(When::All(vec![a.when(), b.when()]))));
            let rhs = eval_cell(When::Either(vec![
                When::Not(Box::new(a.when())),
                When::Not(Box::new(b.when())),
            ]));
            assert_eq!(lhs, rhs, "德摩根律 ({a:?}, {b:?})");
        }
    }
    // 顺便验证规则去处为 Refuse 时，SetMissing 不会把 Refuse 改成 Unsure。
    let r = Rules::build(
        vec![rule_lookup(Cell::SetMiss.when(), LINE_A), rule(When::Always, To::Refuse)],
        &book,
    )
    .unwrap();
    assert_eq!(r.next(&f, 0), Cell::SetMiss.expected_next());
}

#[test]
fn missing_set_unsure_rules_and_resume_from_middle() {
    let book = missing_set_book("proxy-list");
    let host = Host::parse("site.example").unwrap();
    let f = facts_host(&host);

    // 缺失规则集的去处是 Direct 或 Refuse 时不记为 Unsure。
    let r_direct = Rules::build(
        vec![
            rule(When::Set(vec![s("proxy-list")]), To::Direct),
            rule(When::Set(vec![s("proxy-list")]), To::Refuse),
            rule(When::Always, To::Direct),
        ],
        &book,
    )
    .unwrap();
    assert_eq!(r_direct.next(&f, 0), Next::To { to: To::Direct, at: 2 });

    // 缺失规则集去处是 Line/Group，后面命中 Line/Refuse/Nothing 照常，命中 Direct 改报 Unsure。
    let r_line = Rules::build(
        vec![rule(When::Set(vec![s("proxy-list")]), GROUP_0), rule(When::Always, LINE_B)],
        &book,
    )
    .unwrap();
    assert_eq!(r_line.next(&f, 0), Next::To { to: LINE_B, at: 1 });

    // 后面命中的是线路组：组里可能手选了直连，所以要提醒一声。
    let r_group = Rules::build(
        vec![rule(When::Set(vec![s("proxy-list")]), LINE_A), rule(When::Always, GROUP_0)],
        &book,
    )
    .unwrap();
    assert_eq!(r_group.next(&f, 0), Next::ToButNotDirect { to: GROUP_0, at: 1 });

    let r_nothing =
        Rules::build(vec![rule(When::Set(vec![s("proxy-list")]), LINE_A)], &book).unwrap();
    assert_eq!(r_nothing.next(&f, 0), Next::Nothing);

    // 关键场景：第 0 条缺失代理规则集，第 1 条查地址并命中 Direct；
    // 先返回 NeedAddress { at: 1 }，查到地址后从 from=1 接着看，仍必须报 Unsure { at: 0 }！
    let r_resume = Rules::build(
        vec![
            rule(When::Set(vec![s("proxy-list")]), LINE_A),
            rule_lookup(When::Country(vec![s("LAN")]), To::Direct),
        ],
        &book,
    )
    .unwrap();
    assert_eq!(r_resume.next(&f, 0), Next::NeedAddress { at: 1 });
    let lan = [IpAddr::V4(Ipv4Addr::new(192, 168, 1, 2))];
    let mut f2 = f;
    f2.addresses = Some(&lan);
    assert_eq!(r_resume.next(&f2, 1), Next::Unsure { at: 0 });
}

#[test]
fn names_and_addresses_checks_validate_kinds_and_match() {
    let book = empty_book();
    assert!(!(book.names(&[]).unwrap())("example.com"));
    assert!(!(book.addresses(&[]).unwrap())(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))));

    let ncheck = book
        .names(&[
            When::Name(vec![s("exact.test")]),
            When::All(vec![
                When::Suffix(vec![s("example.com")]),
                When::Not(Box::new(When::Keyword(vec![s("blocked")]))),
            ]),
        ])
        .unwrap();
    assert!(ncheck("EXACT.test."));
    assert!(ncheck("ok.example.com"));
    assert!(!ncheck("blocked.example.com"));

    // names 拒绝地址、端口、程序等非域名条件。
    for bad in [
        When::Address(vec![s("10.0.0.0/8")]),
        When::Port(vec![Ports { from: 443, to: 443 }]),
        When::Program(vec![s("curl")]),
        When::Transport(Transport::Tcp),
    ] {
        assert!(matches!(book.names(&[bad]), Err(RouteError::When(_))));
    }

    let acheck = book
        .addresses(&[
            When::Country(vec![s("LAN")]),
            When::All(vec![
                When::Address(vec![s("8.8.8.0/24")]),
                When::AddressTail(vec![s("0.0.0.8/8")]),
            ]),
        ])
        .unwrap();
    assert!(acheck(IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3))));
    assert!(acheck(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));
    assert!(!acheck(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 9))));

    // addresses 拒绝域名、来源地址、端口等条件。
    for bad in [
        When::Name(vec![s("a.example")]),
        When::From(vec![s("10.0.0.0/8")]),
        When::Port(vec![Ports { from: 80, to: 80 }]),
    ] {
        assert!(matches!(book.addresses(&[bad]), Err(RouteError::When(_))));
    }
}

#[test]
fn bad_regex_size_limit_and_deep_nesting_fail_build() {
    let book = empty_book();
    // 语法错误。
    let bad_syntax = vec![rule(When::Pattern(vec![s("[unclosed")]), LINE_A)];
    assert!(matches!(Rules::build(bad_syntax, &book), Err(RouteError::Rule { at: 1, .. })));

    // 超过编译大小限制的恶意正则。
    let giant = vec![rule(When::Pattern(vec![s("a{1000}{1000}")]), LINE_A)];
    assert!(matches!(Rules::build(giant, &book), Err(RouteError::Rule { at: 1, .. })));

    // 超深嵌套条件拒绝编译，不栈溢出。
    let mut deep = When::Always;
    for _ in 0..40 {
        deep = When::Not(Box::new(deep));
    }
    assert!(matches!(
        Rules::build(vec![rule(deep, LINE_A)], &book),
        Err(RouteError::Rule { at: 1, .. })
    ));
}

/// 一条里有好几个条件时从前往后看：排在前面、写明不查的，不能用后面才查到的地址。
#[test]
fn addresses_are_only_known_from_where_they_were_asked() {
    let host = Host::parse("a.example").unwrap();
    let here = || When::Address(vec![s("192.0.2.0/24")]);
    let known = || When::Known(Box::new(here()));
    let other = || When::Address(vec![s("198.51.100.0/24")]);
    let port = || When::Port(vec![Ports { from: 1, to: 2 }]);
    let found = [IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7))];
    let line = To::Line(LineId([1; 16]));
    // 照核心的用法走一遍，返回落到第几条、查没查过。
    let walk = |rules: Vec<Rule<To>>| {
        let rules = Rules::build(rules, &empty_book()).unwrap();
        let mut facts = facts_host(&host);
        loop {
            match rules.next(&facts, facts.asked_at.unwrap_or(0)) {
                Next::NeedAddress { at } => {
                    assert!(facts.addresses.is_none(), "只查一次");
                    facts.addresses = Some(&found);
                    facts.asked_at = Some(at);
                }
                Next::To { at, .. } => break (Some(at), facts.addresses.is_some()),
                _ => break (None, facts.addresses.is_some()),
            }
        }
    };
    let last = || rule(When::Always, To::Direct);
    let either = |a, b| rule_lookup(When::Either(vec![a, b]), line);
    assert_eq!(walk(vec![either(known(), other()), last()]), (Some(1), true));
    assert_eq!(walk(vec![either(other(), known()), last()]), (Some(0), true));
    // 下一条再看时就都知道了。
    assert_eq!(walk(vec![either(known(), other()), rule(here(), line)]), (Some(1), true));
    // 前面的已经对不上，后面的就不用查；反过来先看到要地址的，就先查。
    let all = |a, b| rule_lookup(When::All(vec![a, b]), line);
    assert_eq!(walk(vec![all(port(), here()), rule(here(), line)]), (None, false));
    assert_eq!(walk(vec![all(here(), port()), rule(here(), line)]), (Some(1), true));
}
