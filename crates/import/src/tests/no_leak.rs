//! 订阅里有用不了的线路时，绝不悄悄变成直连。

use model::{Aim, Draft, When};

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
            When::Always
        ]
    );
}
