//! 写了要藏、要绕，却写得不标准的：照做，或者按不通处理，绝不当成没写。

use model::{Aim, NameServer};

use super::{given, has_note, read_ok};
use crate::Level;
use crate::own::{Own, read};

const LINES: &str = "proxies:\n- {name: a, type: trojan, server: s.example, port: 443, password: p}\n\
                     - {name: b, type: trojan, server: t.example, port: 443, password: p}\n";

fn dns(text: &str) -> Own {
    let groups = "proxy-groups:\n- {name: 'A=B&C', type: select, proxies: [a]}\n";
    read_ok(&format!("{LINES}{groups}dns: {{enable: true, {text}}}\nrules: ['MATCH,a']\n"))
}

fn server<'a>(own: &'a Own, id: &str) -> &'a NameServer<Aim> {
    own.draft.names.server.iter().find(|s| &*s.name == id).unwrap()
}

#[test]
fn a_resolver_goes_where_it_says() {
    let group = Aim::Group("A=B&C".into());
    for (wrote, want) in [
        ("tls://192.0.2.1#A=B&C", group.clone()),
        ("https://192.0.2.1/dns-query#A=B&C&h3=true", group),
        ("tls://192.0.2.1#ecs=192.0.2.0/24", Aim::Direct),
        ("tls://192.0.2.1#foo=1", Aim::Refuse),
        ("tls://192.0.2.1#没有=这组", Aim::Refuse),
    ] {
        let own = dns(&format!("nameserver: ['{wrote}']"));
        assert_eq!(own.draft.names.server[0].via, want, "{wrote}");
        assert_eq!(
            has_note(&own.notes, Level::Changed, "都会拒绝"),
            want == Aim::Refuse,
            "{wrote}"
        );
    }
    // 要走线路去问，写得再怪也不能直接去。
    for on in ["respect_rules: 1.0", "respect-rule: true", "respect-rules: 2"] {
        let own = dns(&format!("{on}, nameserver: [tls://192.0.2.1]"));
        assert_eq!(own.draft.names.server[0].via, Aim::Line("a".into()), "{on}");
    }
}

#[test]
fn names_with_no_resolver_left_are_refused() {
    let own = dns("nameserver: [192.0.2.1], nameserver_policy: {'+.a.test': ['rcode://success'], \
         '+.b.test': {}, '+.c.test': [[x]]}, proxy-server-nameserver: ['ftp://x'], \
         direct-nameserver: ['ftp://x']");
    let names = &own.draft.names;
    let refused = |ids: &[Box<str>]| {
        assert_eq!(ids.len(), 1);
        assert_eq!(server(&own, &ids[0]).via, Aim::Refuse);
    };
    // 空的那条等于没写。
    assert_eq!(names.only.len(), 2);
    names.only.iter().for_each(|o| refused(&o.ask));
    refused(&names.for_lines);
    refused(&names.for_direct);
}

/// 只给线路的服务器用的那一份，排在前面。
#[test]
fn lines_may_have_their_own_policy() {
    let own = dns("nameserver: [192.0.2.1], proxy-server-nameserver: [192.0.2.2], \
         proxy-server-nameserver-policy: {'+.s.test': [192.0.2.3]}, \
         nameserver-policy: {'+.s.test': [192.0.2.4]}");
    let asks = own.draft.names.only.iter().map(|o| &*server(&own, &o.ask[0]).address);
    assert_eq!(asks.collect::<Vec<_>>(), ["udp://192.0.2.3:53", "udp://192.0.2.4:53"]);
}

#[test]
fn an_unreadable_filter_lets_nothing_in() {
    for (filter, want) in [
        ("filter: '(?<!x)a'", 0),
        ("exclude-filter: '(?<!x)a'", 0),
        ("exclude_filter: [a]", 0),
        ("exclude_filter: a", 1),
        ("excludefliter: a", 1),
        ("exclude-filter: 'x`a'", 1),
        ("filter: 'x`a`b'", 2),
    ] {
        let group = format!("{{name: g, type: url-test, include-all: true, {filter}}}");
        let own = read_ok(&format!("{LINES}proxy-groups: [{group}]\nrules: ['MATCH,g']\n"));
        assert_eq!(own.draft.group[0].members.len(), want, "{filter}");
        assert_eq!(has_note(&own.notes, Level::Changed, "一条线路都不放"), want == 0, "{filter}");
    }
    // 剩下的只有直连，也不能就这样直连。
    let group =
        "{name: g, type: url-test, proxies: [DIRECT], include-all: true, filter: '(?<!x)a'}";
    let own = read_ok(&format!("{LINES}proxy-groups: [{group}]\nrules: ['MATCH,g']\n"));
    assert_eq!(own.draft.group[0].members, [Aim::Refuse]);
}

/// 名单和规则集：要先走的线路、要从哪里下载，写错了也不能直接去。
#[test]
fn lists_and_sets_keep_their_way() {
    let list = |more: &str| {
        let text = "proxies: [{name: x, type: trojan, server: x.example, port: 1, password: p}]";
        let mut given = given();
        given.parts.insert("l".into(), text.into());
        let list = format!("{{type: http, url: 'https://l.example/', {more}}}");
        read(format!("{LINES}proxy-providers: {{l: {list}}}\n").as_bytes(), &given).unwrap()
    };
    for more in ["override: {dialer_proxy: a}", "overide: {dialer-proxy: a}", "dialer-proxy: a"] {
        let own = list(more);
        assert_eq!(own.draft.line[2].via, Some(Aim::Line("a".into())), "{more}");
    }
    for more in ["override: [a]", "override: {dialer-proxy: [a]}", "override: {interface-name: a0}"]
    {
        assert_eq!(list(more).draft.line.len(), 2, "{more}");
    }
    assert_eq!(list("filter: '(?<!x)x'").draft.line.len(), 2);
    assert_eq!(list("proxy: [a]").sources[0].via, Some(Aim::Refuse));
    assert_eq!(list("Proxy: a").sources[0].via, Some(Aim::Line("a".into())));
    for (way, want) in [
        ("Proxy: a", Aim::Line("a".into())),
        ("proxy: [a]", Aim::Refuse),
        ("detour: a", Aim::Refuse),
    ] {
        let set = format!("{{type: http, behavior: domain, url: 'https://s.example/', {way}}}");
        let own = read_ok(&format!("{LINES}rule-providers: {{s: {set}}}\nrules: ['MATCH,a']\n"));
        let via = own.draft.set[0].update.as_ref().unwrap().via.clone();
        assert_eq!(via, Some(want), "{way}");
    }
}

/// 组写明了要从哪张网卡出去：不照办就会从别的网卡出去，所以这个组不用，指着它的规则改成拒绝。
#[test]
fn a_group_tied_to_a_card_is_refused() {
    let group = "{name: g, type: select, proxies: [DIRECT], interface-name: a0}";
    let own = read_ok(&format!("{LINES}proxy-groups: [{group}]\nrules: ['MATCH,g']\n"));
    assert!(own.draft.group.is_empty());
    assert_eq!(own.draft.rule[0].to, Aim::Refuse);
}
