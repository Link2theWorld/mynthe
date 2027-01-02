//! 每个入口自己的去处：照办，用不了就拒绝，绝不落到总规则上去直连。

use model::{Aim, When};

use super::{given, read_checked};
use crate::own::doors;
use crate::own::tests::has_note;
use crate::{Level, own};

const LINE: &str = "proxies:\n\
    - {name: 好, type: ss, server: 192.0.2.1, port: 1, cipher: aes-128-gcm, password: a}\n\
    - {name: 不支持, type: snell, server: 192.0.2.1, port: 1, psk: a}\n\
    proxy-groups:\n- {name: 组, type: select, proxies: [好]}\n";

#[test]
fn a_gate_goes_where_it_says() {
    let own = read_checked(&format!(
        "{LINE}listeners:\n\
         - {{name: 一, type: mixed, port: 7001, proxy: 组}}\n\
         - {{name: 二, type: http, port: 7002, proxy: DIRECT, rule: 没有}}\n\
         - {{name: 三, type: socks, port: 7003, proxy: 不支持}}\n\
         - {{name: 四, type: socks, port: 7004, proxy: 没有}}\n\
         - {{name: 五, type: socks, port: 7005}}\n\
         rules: ['MATCH,DIRECT']\n"
    ));
    let to: Vec<_> = own.draft.listen.iter().map(|l| l.to.clone()).collect();
    let refuse = Some(Aim::Refuse);
    assert_eq!(
        to,
        [Some(Aim::Group("组".into())), Some(Aim::Direct), refuse.clone(), refuse, None]
    );
    assert!(has_note(&own.notes, Level::Changed, "从这里进来的都会拒绝"));
    assert_eq!(own.draft.rule.len(), 1, "总规则不受影响");
}

#[test]
fn a_gate_with_its_own_rules_never_sees_the_others() {
    let own = read_checked(&format!(
        "{LINE}listeners:\n\
         - {{name: 一, type: mixed, port: 7001, rule: 小}}\n\
         - {{name: 二, type: mixed, port: 7002, rule: 没有}}\n\
         sub-rules: {{小: ['DOMAIN,a.example,组', 'DOMAIN,b.example,DIRECT']}}\n\
         rules: ['MATCH,DIRECT']\n"
    ));
    let mine = |name: &str| When::Entry(vec![name.into()]);
    let both = |name: &str| When::All(vec![mine("一"), When::Name(vec![name.into()])]);
    let rules: Vec<_> = own.draft.rule.iter().map(|r| (r.when.clone(), r.to.clone())).collect();
    assert_eq!(
        rules,
        [
            (both("a.example"), Aim::Group("组".into())),
            (both("b.example"), Aim::Direct),
            (mine("一"), Aim::Refuse),
            (mine("二"), Aim::Refuse),
            (When::Always, Aim::Direct),
        ]
    );
    assert!(has_note(&own.notes, Level::Changed, "子规则不存在"));
}

/// 子规则靠名字认是从哪里进来的。认不出来的口子不开，不能让它照总规则走。
#[test]
fn a_gate_that_cannot_be_told_apart_is_not_opened() {
    let own = read_checked(
        "listeners:\n\
         - {type: mixed, port: 7001, rule: 小}\n\
         - {name: 二, type: mixed, port: 7002, rule: 小}\n\
         - {name: 二, type: mixed, port: 7003}\n\
         - {name: 二, type: mixed, port: 7004, rule: 小}\n\
         sub-rules: {小: ['MATCH,REJECT']}\nrules: ['MATCH,DIRECT']\n",
    );
    let ports: Vec<_> = own.draft.listen.iter().map(|l| l.address.port()).collect();
    assert_eq!(ports, [7002]);
}

/// 只读口子时不知道有哪些线路，宁可不开，也不悄悄照总规则走。
#[test]
fn a_gate_is_left_out_where_its_way_cannot_be_kept() {
    let text = "listeners:\n- {name: 一, type: mixed, port: 7001, proxy: 组}\n\
                - {name: 二, type: mixed, port: 7002}\n";
    let doors = doors(text.as_bytes()).unwrap();
    let ports: Vec<_> = doors.listen.iter().map(|l| l.address.port()).collect();
    assert_eq!(ports, [7002]);
    assert!(own::read(text.as_bytes(), &given()).is_ok());
}
