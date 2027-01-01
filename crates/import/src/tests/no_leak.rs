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
