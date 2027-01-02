//! 订阅里有用不了的线路时，绝不悄悄变成直连。

use model::{Aim, Draft, Ports, Transport, When};

use crate::set::place_in;
use crate::{Options, subscription};

fn read(rest: &str) -> Draft {
    let text = format!(
        "proxies:\n\
         - {{name: 好, type: ss, server: 192.0.2.1, port: 1, cipher: aes-128-gcm, password: a}}\n\
         - {{name: 不支持, type: snell, server: 192.0.2.1, port: 1, psk: a}}\n{rest}"
    );
    let options = Options { folder: "rules".into(), parts: Default::default(), fits: None };
    subscription(text.as_bytes(), &options).unwrap().draft
}

fn groups(list: &[(&str, &str, &str)]) -> String {
    let one = |(name, kind, members): &(&str, &str, &str)| {
        format!("- {{name: {name}, type: {kind}, proxies: [{members}]}}\n")
    };
    format!("proxy-groups:\n{}", list.iter().map(one).collect::<String>())
}

#[test]
fn direct_is_never_picked_in_place_of_a_line_we_cannot_use() {
    let draft = read(&groups(&[
        ("甲", "select", "不支持, DIRECT, 好"),
        ("乙", "select", "DIRECT, 不支持"),
        ("丙", "select", "不支持, 好, DIRECT"),
        ("丁", "fallback", "不支持, DIRECT"),
        ("戊", "url-test", "DIRECT, 好, 不支持"),
    ]));
    let line = || Some(Aim::Line("好".into()));
    let picked: Vec<_> = draft.group.iter().map(|g| g.picked.clone()).collect();
    assert_eq!(picked, [None, Some(Aim::Direct), line(), None, None]);
    assert_eq!(draft.group[3].members, [Aim::Refuse]);
    assert_eq!(draft.group[4].members, [Aim::Direct, line().unwrap()]);
}

#[test]
fn rules_pointing_at_something_we_cannot_use_refuse() {
    let draft = read(
        "rules:\n\
         - DOMAIN,a.example,不支持\n\
         - DOMAIN,b.example,没有这个组\n\
         - DOMAIN,c.example,PASS\n\
         - MATCH,DIRECT\n",
    );
    let to: Vec<_> = draft.rule.iter().map(|r| r.to.clone()).collect();
    assert_eq!(to, [Aim::Refuse, Aim::Direct]);
    assert!(draft.check().is_ok());
}

/// 看末尾几位的规则，末尾要原样留着：改成网段的话就对不上了，该拒绝的会放过去。
#[test]
fn tail_rules_keep_their_tail() {
    let draft = read(
        "rules:\n\
         - IP-SUFFIX,0.0.0.8/8,REJECT\n\
         - IP-SUFFIX,::5/16,REJECT,no-resolve\n\
         - SRC-IP-SUFFIX,0.0.3.5/16,REJECT\n\
         - IP-SUFFIX,0.0.0.8/33,DIRECT\n\
         - MATCH,DIRECT\n",
    );
    let when: Vec<_> = draft.rule.iter().map(|r| r.when.clone()).collect();
    let tail = |s: &str| vec![s.into()];
    assert_eq!(
        when,
        [
            When::AddressTail(tail("0.0.0.8/8")),
            When::AddressTail(tail("::5/16")),
            When::FromTail(tail("0.0.3.5/16")),
            When::Unsure,
            When::Always
        ]
    );
}

/// 不支持的规则不让整份配置作废，也不悄悄漏掉：管不到的照走，管得到的不许直连。
#[test]
fn rules_we_cannot_read_are_kept_as_doubts() {
    let draft = read(
        "rules:\n\
         - URL-REGEX,^http://a\\.example/,好\n\
         - USER-AGENT,Curl*,好\n\
         - DSCP,4,好\n\
         - SOMETHING-NEW,x,好\n\
         - AND,((DOMAIN,b.example),(SOMETHING-NEW,x)),好\n\
         - 'DOMAIN-REGEX,^a{1,3}\\.example$,好'\n\
         - 'AND,((DOMAIN-REGEX,^(a|b){1,3}$),(NETWORK,tcp)),好'\n\
         - 'DOMAIN-REGEX,a(,好'\n\
         - MATCH,DIRECT\n",
    );
    let port = When::Not(Box::new(When::Port(vec![Ports { from: 443, to: 443 }])));
    let plain = When::All(vec![When::Transport(Transport::Tcp), port, When::Unsure]);
    let from = When::EntryKind(vec!["tproxy".into()]);
    let pattern = |p: &str| When::Pattern(vec![p.into()]);
    let when: Vec<_> = draft.rule.iter().map(|r| r.when.clone()).collect();
    assert_eq!(
        when,
        [
            plain.clone(),
            plain,
            When::All(vec![When::Transport(Transport::Udp), from, When::Unsure]),
            When::Unsure,
            When::All(vec![When::Name(vec!["b.example".into()]), When::Unsure]),
            pattern(r"^a{1,3}\.example$"),
            When::All(vec![pattern("^(a|b){1,3}$"), When::Transport(Transport::Tcp)]),
            When::Unsure,
            When::Always,
        ]
    );
    assert!(draft.check().is_ok());
}

/// 完整路径只认工作文件夹里面的。
#[test]
fn full_paths_must_stay_inside_the_folder() {
    let root = if cfg!(windows) { r"C:\Users\a\Myntra" } else { "/Users/a/Myntra" };
    let folder = std::path::Path::new(root);
    let inside = folder.join("providers").join("甲.yaml");
    assert_eq!(place_in(folder, inside.to_str().unwrap()), Some(inside.clone()));
    assert_eq!(place_in(folder, "./providers/甲.yaml"), Some(inside));
    for bad in ["", "..", "../x", "/", "/etc/hosts", r"\\别人\x", "a\0b"] {
        assert_eq!(place_in(folder, bad), None, "{bad}");
    }
    for bad in ["", "/", "/..", "/../x", "/a/../../x", "2/x"] {
        assert_eq!(place_in(folder, &format!("{root}{bad}")), None, "{bad}");
    }
    assert_eq!(place_in(std::path::Path::new("sets"), "/sets/x"), None);
    #[cfg(windows)]
    for same in [r"c:\users\A\myntra\x", r"\\?\C:\Users\a\Myntra\x", "C:/Users/a/Myntra/x"] {
        assert_eq!(place_in(folder, same), Some(folder.join("x")), "{same}");
    }
}

/// 没写从哪里下载就照规则走，写的线路不存在就不下载，都不许偷偷直连。
#[test]
fn rule_sets_are_never_fetched_directly_on_our_own() {
    let set = |name: &str, proxy: &str| {
        format!(
            "  {name}: {{type: http, behavior: domain, url: 'https://a.example/{name}'{proxy}}}\n"
        )
    };
    let text = ["rule-providers:\n".to_owned(), set("甲", ""), set("乙", ", proxy: 没有")];
    let draft = read(&(text.concat() + &set("丙", ", proxy: DIRECT") + &set("丁", ", proxy: 好")));
    let via: Vec<_> = draft.set.iter().map(|s| s.update.as_ref().unwrap().via.clone()).collect();
    let line = Aim::Line("好".into());
    assert_eq!(via, [None, Some(Aim::Refuse), Some(Aim::Direct), Some(line)]);
}

fn lines(text: &str) -> Draft {
    let options = Options { folder: "rules".into(), parts: Default::default(), fits: None };
    let read = subscription(text.as_bytes(), &options).unwrap();
    assert!(read.draft.clone().check().is_ok());
    read.draft
}

/// 先走另一条的线路：对得上线路也对得上组；对不上的、指着自己的改成拒绝，绝不自己直接去。
#[test]
fn a_line_that_goes_through_another_never_goes_alone() {
    let ss = "type: ss, server: a.example, port: 1, cipher: aes-128-gcm, password: a";
    let one = |name: &str, via: &str| format!("  - {{name: {name}, {ss}, dialer-proxy: {via}}}\n");
    let draft = lines(&format!(
        "proxies:\n  - {{name: 前, {ss}}}\n  - {{name: 坏, type: snell}}\n{}{}{}{}{}{}\
         proxy-groups:\n  - {{name: 组, type: select, proxies: [前, 一]}}\nrules: ['MATCH,组']\n",
        one("一", "前"),
        one("二", "组"),
        one("三", "没有"),
        one("四", "坏"),
        one("五", "五"),
        one("六", "DIRECT"),
    ));
    let via: Vec<_> = draft.line.iter().map(|l| (&*l.name, l.via.clone())).collect();
    let refuse = Some(Aim::Refuse);
    assert_eq!(
        via,
        [
            ("前", None),
            ("一", Some(Aim::Line("前".into()))),
            ("二", Some(Aim::Group("组".into()))),
            ("三", refuse.clone()),
            ("四", refuse.clone()),
            ("五", refuse),
            ("六", None),
        ]
    );
}

/// Naive 借同一台服务器的 HY2 传数据报，只有先走的线路也一样时才借。
#[test]
fn packets_are_not_lent_past_the_front_line() {
    let udp_via = |naive: &str, hy2: &str| {
        let text = "proxies:
  - {name: 前, type: hysteria2, server: b.example, port: 2, password: p}
  - {name: 网, type: naive, server: a.example, port: 1, username: u, password: p甲}
  - {name: 快, type: hysteria2, server: a.example, port: 1, password: p乙}
";
        lines(&text.replace('甲', naive).replace('乙', hy2)).line[1].udp_via.clone()
    };
    let (front, lent) = (", dialer-proxy: 前", Some("快".into()));
    assert_eq!((udp_via("", ""), udp_via(front, front)), (lent.clone(), lent));
    assert_eq!((udp_via(front, ""), udp_via("", front)), (None, None));
}

/// 自己写的直连线路就是直连，所有防漏的规矩照样管它。
#[test]
fn a_direct_line_is_just_another_name_for_direct() {
    let groups = groups(&[
        ("选", "select", "家里, 好"),
        ("快", "url-test", "不支持, 家里"),
        ("少", "select", "不支持, 家里"),
    ]);
    let proxies =
        "- {name: 家里, type: direct}\n- {name: 网卡, type: direct, interface-name: en9}\n";
    let draft =
        read(&(proxies.to_owned() + &groups + "rules: ['DOMAIN,a.example,家里', 'MATCH,网卡']\n"));
    assert!(draft.clone().check().is_ok());
    assert_eq!(draft.line.len(), 1);
    assert_eq!(draft.group[0].members, [Aim::Direct, Aim::Line("好".into())]);
    assert_eq!(draft.group[0].picked, Some(Aim::Direct));
    // 别的成员都用不了，只剩直连：自动组改成拒绝，手选组不替用户选它。
    assert_eq!(draft.group[1].members, [Aim::Refuse]);
    assert_eq!(draft.group[2].picked, None);
    assert_eq!(draft.rule[0].to, Aim::Direct);
    assert_eq!(draft.rule[1].to, Aim::Refuse);
}

#[test]
fn plain_proxies_are_read() {
    let draft = lines(
        "proxies:\n\
         - {name: 甲, type: http, server: a.example, port: 8080, username: u, password: p, \
            headers: {X-A: b}, tls: true, sni: b.example}\n\
         - {name: 乙, type: socks5, server: 192.0.2.1, port: 1080, udp: false}\n",
    );
    let (http, socks) = (&draft.line[0], &draft.line[1]);
    assert_eq!((&*http.kind, &*socks.kind, socks.no_udp), ("http", "socks5", true));
    let want = "username='u'\npassword='p'\nheaders={X-A='b'}\nsecure={tls={sni='b.example'}}";
    assert_eq!(http.settings, toml::from_str(want).unwrap());
    assert!(socks.settings.is_empty());
}

/// 解析服务器写明的线路用不了时拒绝。换成系统自带的去查，用户的网络就看得到查了什么。
#[test]
fn a_resolver_that_cannot_be_asked_is_not_replaced_by_the_system() {
    let names = |list: &str| read(&format!("dns: {{enable: true, nameserver: [{list}]}}\n")).names;
    for list in ["'https://192.0.2.9/dns-query#不支持'", "'192.0.2.9#没有'", "'quic://192.0.2.9'"]
    {
        let names = names(list);
        let asked: Vec<_> = names.server.iter().map(|s| (&*s.name, &s.via)).collect();
        assert_eq!(asked, [(&*names.ask[0], &Aim::Refuse)], "{list}");
    }
    // 别的还在的照用；路由器发下来的就是系统正在用的。
    let two = names("'192.0.2.9#没有', 192.0.2.10, 'quic://192.0.2.9'");
    let via: Vec<_> = two.server.iter().map(|s| s.via.clone()).collect();
    assert_eq!((via, two.ask.len()), (vec![Aim::Refuse, Aim::Direct], 2));
    assert_eq!(&*names("'dhcp://en0'").server[0].address, "system");
    // 什么都没写的，才由系统去查。
    assert!(names("").server.is_empty());
}

/// 只写了网址、没写类型的规则集也一样：没写线路就照规则走，写错了就不下载。
#[test]
fn a_set_without_a_type_is_not_fetched_directly_either() {
    let set = |name: &str, rest: &str| {
        format!("  {name}: {{behavior: domain, url: 'https://a.example/{name}'{rest}}}\n")
    };
    let text = ["rule-providers:\n".to_owned(), set("甲", ""), set("乙", ", proxy: 没有")];
    let draft = read(&text.concat());
    let via: Vec<_> = draft.set.iter().map(|s| s.update.as_ref().unwrap().via.clone()).collect();
    assert_eq!(via, [None, Some(Aim::Refuse)]);
}
