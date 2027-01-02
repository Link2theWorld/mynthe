use super::*;
use crate::{GroupId, To};
use group::Picked;

fn plan(rest: &str) -> Result<Plan, PlanError> {
    Plan::parse(&format!("format = 2\n{rest}"))
}

fn line(name: &str, extra: &str) -> String {
    format!("[[line]]\nname=\"{name}\"\nkind=\"x\"\nserver=\"a.example\"\nport=1\n{extra}\n")
}

fn why<T>(result: Result<T, PlanError>) -> String {
    result.err().map(|e| e.to_string()).unwrap_or_default()
}

#[test]
fn nothing_written_means_rules_and_no_rules() {
    let p = plan(&line("a", "")).unwrap();
    assert_eq!(p.send, Send::Rules);
    assert!(p.rules.is_empty());
}

#[test]
fn a_missing_pick_is_gone_not_replaced() {
    let group = "[[group]]\nname=\"g\"\nhow=\"pick\"\nmembers=[{line=\"a\"}]\n";
    let picked = |p: &str| plan(&format!("{}{group}{p}", line("a", ""))).unwrap().groups[0].picked;
    assert_eq!(picked(""), Picked::Nothing);
    assert_eq!(picked("picked={line=\"gone\"}\n"), Picked::Gone);
    // 存在，但不在成员里，也不算。
    assert_eq!(picked("picked=\"direct\"\n"), Picked::Gone);
    assert!(matches!(picked("picked={line=\"a\"}\n"), Picked::One(To::Line(_))));
}

#[test]
fn names_live_in_their_own_spaces() {
    let text = format!(
        "[[rule]]\nwhen=\"always\"\nto={{line=\"direct\"}}\n[[rule]]\nwhen={{suffix=[\"a\"]}}\nto=\"direct\"\n\
         [[group]]\nname=\"direct\"\nhow=\"first\"\nmembers=[\"direct\", \"refuse\"]\n{}",
        line("direct", "")
    );
    let p = plan(&text).unwrap();
    assert!(matches!(p.rules[0].to, To::Line(_)));
    assert_eq!(p.rules[1].to, To::Direct);
    assert_eq!(p.groups[0].members, [To::Direct, To::Refuse]);
}

#[test]
fn groups_cannot_go_in_circles() {
    let group = |name: &str, to: &str| {
        format!("[[group]]\nname=\"{name}\"\nhow=\"first\"\nmembers=[{{group=\"{to}\"}}]\n")
    };
    assert!(why(plan(&group("a", "a"))).contains("绕了圈"));
    let circle = [group("a", "b"), group("b", "c"), group("c", "a")].concat();
    assert!(why(plan(&circle)).contains("绕了圈"));
    let chain = |n: usize| -> String {
        (1..n).map(|i| group(&i.to_string(), &(i - 1).to_string())).collect()
    };
    let end = "[[group]]\nname=\"0\"\nhow=\"first\"\nmembers=[\"direct\"]\n";
    assert!(plan(&format!("{end}{}", chain(16))).is_ok());
    assert!(plan(&format!("{end}{}", chain(18))).is_err());
}

#[test]
fn wrong_references_are_reported_with_their_place() {
    let a = line("a", "");
    for (text, part) in [
        ("[[rule]]\nwhen=\"always\"\nto={line=\"b\"}\n".to_string(), "第 1 条规则"),
        (format!("{a}{}", line("b", "udp_via=\"c\"")), "第 2 条线路"),
        (line("a", "udp_via=\"a\""), "第 1 条线路"),
        (line("a", "via={line=\"b\"}"), "第 1 条线路"),
        (line("a", "via={line=\"a\"}"), "第 1 条线路"),
        (format!("{a}{}", line("b", "via={group=\"a\"}")), "第 2 条线路"),
        (format!("{a}{a}"), "重复"),
        ("[send]\nall={group=\"g\"}\n".into(), "总去向"),
        ("[names]\nask=[\"n\"]\n".into(), "解析服务器"),
        ("[[listen]]\naddress=\"0.0.0.0:1\"\n".into(), "本机口子"),
    ] {
        let got = why(plan(&text));
        assert!(got.contains(part), "{text} → {got}");
    }
}

/// 开给别的设备用，却没写谁能连：只听本机。不算写错，本机的程序照样要能用。
#[test]
fn a_door_for_others_needs_a_login() {
    let listens = |text: &str| -> Vec<_> {
        let plan = plan(text).unwrap();
        plan.listen.iter().map(|l| (l.address.to_string(), l.open)).collect()
    };
    let door = |at: &str, more: &str| format!("[[listen]]\naddress=\"{at}\"\nopen=true\n{more}\n");
    let login = "users=[{name=\"a\",password=\"b\"}]";
    let here = |at: &str| vec![(at.to_owned(), false)];
    assert_eq!(listens(&door("0.0.0.0:1", "")), here("127.0.0.1:1"));
    assert_eq!(listens(&door("192.0.2.1:1", "")), here("127.0.0.1:1"));
    assert_eq!(listens(&door("[::]:1", "")), here("127.0.0.1:1"));
    assert_eq!(listens(&door("[2001:db8::1]:1", "")), here("[::1]:1"));
    assert_eq!(listens(&door("0.0.0.0:1", login)), [("0.0.0.0:1".to_owned(), true)]);
    // 本机的那个已经有人写了，就不再多开一个一样的。
    let both = door("0.0.0.0:1", "") + "[[listen]]\naddress=\"127.0.0.1:1\"\n";
    assert_eq!(listens(&both), here("127.0.0.1:1"));
    // 写了去哪里的，挪了地方还认得。
    let own = plan(&door("0.0.0.0:1", "to=\"direct\"")).unwrap();
    assert!(own.ways.contains_key(&own.listen[0].address));
}

#[test]
fn line_ids_follow_content_not_names() {
    let id = |text: &str| plan(text).unwrap().lines[0].id;
    let a = id(&line("a", "[line.settings]\nx=1\ny=2"));
    assert_eq!(a, id(&line("b", "[line.settings]\ny=2\nx=1")));
    assert_ne!(a, id(&line("a", "[line.settings]\nx=1\ny=3")));
    let draft: Draft =
        toml::from_str(&format!("format=2\n{}", line("a", "[line.settings]\nx=1\ny=2"))).unwrap();
    assert_eq!(draft.line[0].id(), Some(a));

    // 一份计划里内容一样、名字不同的是两条。头一条的编号不变，第二条每次算出来也一样。
    let twins = |second: &str| {
        let text =
            line("a", "[line.settings]\nx=1\ny=2") + &line(second, "[line.settings]\nx=1\ny=2");
        let lines = plan(&text).unwrap().lines;
        (lines[0].id, lines[1].id)
    };
    assert_eq!(twins("b").0, a);
    assert_ne!(twins("b").1, a);
    assert_eq!(twins("b"), twins("b"));
    assert_ne!(twins("b").1, twins("c").1);

    // 先走的线路不一样，就是两条不一样的线路。
    let two = |via: &str| {
        let text = line("b", "") + &line("a", &format!("{via}\n[line.settings]\nx=1\ny=2"));
        plan(&text).unwrap().lines[1].id
    };
    let (none, direct, over) = (two(""), two("via=\"direct\""), two("via={line=\"b\"}"));
    assert_eq!(none, a);
    assert!(direct != a && over != a && direct != over);
}

#[test]
fn errors_do_not_quote_the_file() {
    let text = "format = 2\n[[line]]\nname = \"a\"\npassword = \"hunter2\"\n";
    assert_eq!(Plan::parse(text).unwrap_err(), PlanError::Syntax { line: 4 });
    assert!(!format!("{:?}", Plan::parse(text)).contains("hunter2"));
}

#[test]
fn other_formats_are_refused() {
    assert_eq!(Plan::parse("format = 1").unwrap_err(), PlanError::Format);
}

#[test]
fn a_full_draft_survives_writing_and_reading() {
    let text = format!(
        "format = 2\n[send]\nall = {{ group = \"g\" }}\n[names]\nask = [\"n\"]\n\
         [names.fixed]\n\"*.a.example\" = [\"1.2.3.4\"]\n\
         [[names.server]]\nname = \"n\"\naddress = \"https://1.1.1.1/dns-query\"\nvia = {{ group = \"g\" }}\n\
         [[rule]]\nto = \"refuse\"\nlook_up = true\n\
         when = {{ all = [{{ port = [80, \"90-99\"] }}, {{ not = {{ set = [\"s\"] }} }}, {{ transport = \"udp\" }}] }}\n\
         [[set]]\nname = \"s\"\nkind = \"names\"\nformat = \"yaml\"\npath = \"/x\"\n\
         update = {{ url = \"https://a.example/x\", via = \"direct\" }}\n\
         [[group]]\nname = \"g\"\nhow = {{ fastest = {{ margin_ms = 50 }} }}\nmembers = [{{ line = \"a\" }}]\nprobe = {{ every_s = 60 }}\n\
         [[group]]\nname = \"h\"\nhow = {{ spread = \"site\" }}\nmembers = [{{ group = \"g\" }}]\n{}",
        line("a", "[line.settings]\npassword = \"x\"")
    );
    let draft: Draft = toml::from_str(&text).unwrap();
    let again = toml::to_string(&draft).unwrap();
    let second: Draft = toml::from_str(&again).unwrap();
    assert_eq!(toml::to_string(&second).unwrap(), again);
    let plan = second.check().unwrap();
    assert_eq!(plan.send, Send::All(To::Group(GroupId(0))));
    assert_eq!(plan.groups[0].how, How::Fastest { margin_ms: 50 });
    assert_eq!(plan.groups[0].probe.as_ref().unwrap().every_s, 60);
    assert_eq!(plan.names.server[0].via, To::Group(GroupId(0)));
}

#[test]
fn ways_in_are_checked() {
    let bare = |text: &str| Plan::parse(&format!("format = 2\n{text}"));
    let names = "[names]\nask=[\"n\"]\n[[names.server]]\nname=\"n\"\n\
                 address=\"https://1.1.1.1/dns-query\"\nvia=\"direct\"";
    let read = |text: &str| bare(&format!("{names}\n{text}"));
    // 接管全机时不许让系统去查域名，会绕成一圈。
    assert!(bare("[tun]\naddress=[\"198.18.0.1/16\"]").is_err());
    let tun = read("[tun]\naddress=[\"198.18.0.1/16\", \"fd00::1/126\"]").unwrap().tun.unwrap();
    assert_eq!(tun.address[0].ip.to_string(), "198.18.0.1");
    assert_eq!(tun.address[0].net().unwrap().to_string(), "198.18.0.0/16");
    assert!(tun.take_names && tun.routes == Routes::All);
    let only = "routes={only=[\"10.0.0.0/8\"]}\nexcept=[\"10.1.0.0/16\"]";
    assert!(read(&format!("[tun]\naddress=[\"10.0.0.1/8\"]\n{only}")).is_ok());
    let web = "[web]\naddress=\"127.0.0.1:9090\"\ntoken=\"口令\"";
    assert!(read(web).unwrap().web.is_some());
    for bad in [
        "[tun]",
        "[tun]\naddress=[\"fd00::1/64\"]",
        "[tun]\naddress=[\"10.0.0.1\"]",
        "[tun]\naddress=[\"10.0.0.1/33\"]",
        "[tun]\naddress=[\"10.0.0.1/8\"]\nmtu=100",
        "[tun]\naddress=[\"10.0.0.1/8\"]\nname=\"a;b\"",
        "[web]\naddress=\"127.0.0.1:9090\"\ntoken=\"\"",
        "[web]\naddress=\"0.0.0.0:9090\"\ntoken=\"口令\"",
        "[[listen]]\naddress=\"127.0.0.1:1\"\n[[listen]]\naddress=\"127.0.0.1:1\"",
    ] {
        assert!(read(bad).is_err(), "{bad}");
    }
}

#[test]
fn mesh_is_checked() {
    let plan = |own: &str, peers: &str| {
        let text = format!("format = 2\n[mesh]\nname = \"家\"\nkey = \"a\"\n{own}\n{peers}");
        Plan::parse(&text).map(|p| p.mesh.unwrap())
    };
    let own = "address = [\"10.66.0.1\", \"fd66::1\"]\nport = 4000\nhost = true";
    let peer = |name: &str, address: &str| {
        format!(
            "[[mesh.peer]]\nname = \"{name}\"\npublic = \"{name}\"\naddress = [\"{address}\"]\n"
        )
    };
    let two = peer("甲", "10.66.0.2") + &peer("乙", "10.66.0.3");
    assert_eq!(plan(own, &two).unwrap().peer.len(), 2);
    for (own, peers, why) in [
        ("address = []", two.clone(), "没有地址"),
        ("address = [\"10.66.0.1\", \"10.66.0.9\"]", two.clone(), "两个 IPv4"),
        ("address = [\"127.0.0.1\"]", two.clone(), "本机自己用的地址"),
        ("address = [\"10.66.0.1\"]\nhost = true", two.clone(), "会合点没写端口"),
        (own, two.clone() + &peer("甲", "10.66.0.4"), "名字重了"),
        (own, two.clone() + &peer("丙", "10.66.0.0/24"), "地址重了"),
        (own, peer("丙", "10.66.0.1"), "用了本机的地址"),
        (own, peer("丙", "0.0.0.0/0"), "把整个互联网指过去"),
        (own, peer("丙", "10.66.0.5") + "host = true\n", "会合点没写公网地址"),
        (&format!("{own}\nshare = [\"0.0.0.0/0\"]"), two.clone(), "把整个互联网分享出去"),
        (&format!("{own}\nshare = [\"127.0.0.0/8\"]"), two.clone(), "分享本机自己用的地址"),
        (&format!("{own}\nshare = [\"::ffff:127.0.0.0/104\"]"), two.clone(), "套了壳的本机地址"),
        (own, two.clone() + "[[mesh.open]]\nports = 80\nonly = [\"丁\"]\n", "没有这台设备"),
    ] {
        assert!(plan(own, &peers).is_err(), "{why}");
    }
    let open = two + "[[mesh.open]]\nports = 80\nonly = [\"甲\"]\nto = \"127.0.0.1:8080\"\n";
    assert_eq!(plan(own, &open).unwrap().open.len(), 1);
}

/// 一个只用 TCP、一个只用 UDP 的可以开在同一个端口，两样都用的不行。
#[test]
fn one_port_can_hold_a_tcp_and_a_udp_door() {
    let door = |name: &str, kind: &str| {
        format!(
            "[[serve]]\nname=\"{name}\"\nkind=\"{kind}\"\naddress=\"0.0.0.0:443\"\n\
             users=[{{name=\"a\",password=\"b\"}}]\n"
        )
    };
    for (one, two, good) in [
        ("vless", "hy2", true),
        ("hy2", "naive", true),
        ("vless", "naive", false),
        ("hy2", "hy2", false),
        ("ss", "hy2", false),
        ("vless", "ss", false),
    ] {
        let text = format!("format = {FORMAT}\n{}{}", door("一", one), door("二", two));
        assert_eq!(Draft::read(&text).unwrap().check().is_ok(), good, "{one} {two}");
    }
}
