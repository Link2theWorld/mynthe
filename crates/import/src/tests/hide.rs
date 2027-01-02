//! 要求隐藏网站名的线路：做得到的照办，做不到的跳过并说明，绝不悄悄丢掉这一项。

use crate::share::{decode_link, encode_link};
use crate::tests::{has_note, opts};
use crate::{Imported, Level, link, subscription};

/// 官方工具给的一份公钥名单。
const LIST: &str = "AGH+DQBdAAAgACD+5RYWeARE36CRWlj1qOEEOHDXqQL9mY38VexY4jxWdAAkAAEAAQABAAIAAQADAAIAAQACAAIAAgADAAMAAQADAAIAAwADAA5wdWJsaWMuZXhhbXBsZQAA";
const ID: &str = "0d6c1a52-3b9e-4a57-8f2c-5b1f1d0c9a77";

fn read(lines: &[&str]) -> Imported {
    let one = |l: &&str| format!("- {{server: a.example, port: 443, {l}}}\n");
    // 一条都用不了时整份会报错，垫一条好的。
    let good = "- {name: 好, type: socks5, server: 192.0.2.1, port: 1}\n";
    let text = format!("proxies:\n{good}{}", lines.iter().map(one).collect::<String>());
    let imp = subscription(text.as_bytes(), &opts()).unwrap();
    imp.draft.clone().check().unwrap();
    imp
}

/// 每条线路的名字和它的 `ech` 设置。
fn hidden(imp: &Imported) -> Vec<(String, String)> {
    let get = |l: &model::LineDraft| {
        let tls = l.settings.get("secure")?.get("tls")?;
        Some((l.name.to_string(), tls.get("ech")?.to_string()))
    };
    imp.draft.line.iter().filter_map(get).collect()
}

#[test]
fn lines_that_can_hide_the_name_do() {
    let imp = read(&[
        &format!(
            "name: 一, type: vless, uuid: {ID}, tls: true, ech-opts: {{enable: true, config: '{LIST}'}}"
        ),
        &format!(
            "name: 二, type: vmess, uuid: {ID}, cipher: auto, tls: true, servername: b.example, ech-opts: {{enable: true}}"
        ),
        "name: 三, type: trojan, password: a, ech-opts: {enable: true, query-server-name: c.example}",
        "name: 四, type: http, tls: true, ech-opts: {enable: true}",
        "name: 五, type: trojan, password: a, ech-opts: {enable: false, config: '不看'}",
    ]);
    let ask = |name: &str| format!("{{ ask = \"{name}\" }}");
    let want = [
        ("一", format!("{{ config = \"{LIST}\" }}")),
        ("二", ask("b.example")),
        ("三", ask("c.example")),
        ("四", ask("a.example")),
    ];
    assert_eq!(hidden(&imp), want.map(|(name, ech)| (name.to_owned(), ech)));
    // 写明不开的，照常用。
    assert_eq!(imp.draft.line.len(), 6);
}

/// 写法不标准：意思清楚的照做，读不懂的不用这一条。哪一种都不能当成没写。
#[test]
fn loose_spellings_hide_or_are_left_out() {
    let clear = [
        "ech-opts: {enable: 1.0}",
        "ech-opts: {enable: 'Yes'}",
        "ech-opts: {enabled: on}",
        "ech-opts: {query-server-name: a.example}",
        "ech-opts: true",
        "ech_opts: {enable: true}",
        "EchOpts: {Enable: true}",
        "ech-opt: {enable: true}",
    ];
    for opts in clear {
        let imp = read(&[&format!("name: 一, type: trojan, password: a, {opts}")]);
        let want = [("一".to_owned(), "{ ask = \"a.example\" }".to_owned())];
        assert_eq!(hidden(&imp), want, "{opts}: {:?}", imp.notes);
    }
    let plain = format!("type: vmess, uuid: {ID}, cipher: auto, network: ws");
    let ss = "type: ss, cipher: aes-128-gcm, password: a";
    let trojan = "type: trojan, password: a";
    for (line, opts) in [
        (trojan, "ech-opts: {enable: 2}"),
        (trojan, "ech-opts: [1]"),
        (trojan, "ech-opts: {open: true}"),
        (trojan, "ech-opts: {enable: true, config: [a]}"),
        (trojan, "ech-config: abc"),
        (trojan, "sni: 'not a name'"),
        (trojan, "sni: [a.example]"),
        (&*plain, "ech-opts: {enable: true}"),
        (&*plain, "tls: 2"),
        (&*plain, "tls: true, reality-opts: [a]"),
        (ss, "ech-opts: {enable: true}"),
        (ss, "plugin: v2ray-plugin, plugin-opts: {tls: true, host: b.example}, ech-opts: 2"),
        (ss, "plugin: [v2ray-plugin]"),
    ] {
        let imp = read(&[&format!("name: 一, {line}, {opts}")]);
        assert_eq!(imp.draft.line.len(), 1, "{opts}");
        assert!(imp.notes.iter().any(|n| n.level == Level::Dropped), "{opts}");
    }
}

/// 先走哪条、从哪张网卡出去，也一样：照做，或者不用这一条。
#[test]
fn loose_ways_are_taken_or_left_out() {
    let line = "name: 一, type: trojan, password: a";
    for way in ["dialer_proxy", "dialerProxy", "dailer-proxy", "dialer-prxy"] {
        let imp = read(&[&format!("{line}, {way}: 好")]);
        assert_eq!(imp.draft.line[1].via, Some(model::Aim::Line("好".into())), "{way}");
    }
    let left = ["dialer-proxy: [好]", "detour: 好", "underlying-proxy: 好", "interface-name: a0"];
    for way in left {
        let imp = read(&[&format!("{line}, {way}")]);
        assert_eq!(imp.draft.line.len(), 1, "{way}");
    }
    assert!(has_note(
        &read(&[&format!("{line}, detour: 好")]).notes,
        Level::Dropped,
        "不认识 detour"
    ));
    // 空着的、别的软件自己加的，不碍事。
    let fine = read(&[&format!("{line}, dialer-proxy: '', routing-mark: 0, detour: '', _sub: 好")]);
    assert_eq!(fine.draft.line.len(), 2);
}

#[test]
fn lines_that_cannot_are_left_out() {
    let imp = read(&[
        "name: 一, type: hysteria2, password: a, ech-opts: {enable: true}",
        "name: 二, type: naive, username: a, password: b, ech-opts: {enable: true}",
        "name: 三, type: trojan, password: a, ech-opts: {enable: true, config: 'AAAA'}",
        "name: 四, type: trojan, password: a, sni: 192.0.2.1, fingerprint: chrome, ech-opts: {enable: true}",
        &format!(
            "name: 五, type: vless, uuid: {ID}, tls: true, servername: b.example, ech-opts: {{enable: true}}, reality-opts: {{public-key: jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0}}"
        ),
    ]);
    assert_eq!(imp.draft.line.len(), 1, "{:?}", imp.notes);
    let dropped = imp.notes.iter().filter(|n| n.level == Level::Dropped);
    assert_eq!(dropped.count(), 5);
    assert!(has_note(&imp.notes, Level::Dropped, "这种线路还做不到"));
}

fn hidden_link(text: &str) -> bool {
    link(text).is_ok_and(|(line, _)| crate::hide::is_done(&line))
}

#[test]
fn links_carry_it_both_ways() {
    let list = LIST.replace('+', "%2B");
    let base = format!("vless://{ID}@a.example:443?security=tls&sni=b.example");
    for (ech, want) in [
        (list.as_str(), format!("{{ config = \"{LIST}\" }}")),
        ("c.example%2Bhttps%3A%2F%2F192.0.2.1%2Fdns-query", "{ ask = \"c.example\" }".into()),
        ("https%3A%2F%2F192.0.2.1%2Fdns-query", "{ ask = \"b.example\" }".into()),
    ] {
        let text = format!("{base}&ech={ech}#a");
        let (line, _) = link(&text).unwrap();
        assert_eq!(line.settings["secure"]["tls"]["ech"].to_string(), want);
        // 换成配置里的写法，再换回链接，说的还是同一件事。
        let again = encode_link(&decode_link(&text)[0]).unwrap();
        assert_eq!(link(&again).unwrap().0.settings, line.settings, "{again}");
    }
    // 没有加密的、插件里写的，用不上就不收；换成配置写法也还带着它。
    for bad in [
        format!("vless://{ID}@a.example:80?type=ws&host=b.example&ech={list}#a"),
        format!("vless://{ID}@a.example:443?security=tls&ECHConfigList={list}#a"),
        "ss://YWVzLTEyOC1nY206YQ@a.example:1?plugin=v2ray-plugin%3Btls%3Bech%3Dabc#a".into(),
    ] {
        let raw = &decode_link(&bad)[0];
        assert!(raw.contains_key("ech-opts"), "{bad}");
        assert!(link(&bad).is_err() || hidden_link(&bad), "{bad}");
    }
    assert!(link(&format!("{base}&dialer=b#a")).is_err());
    // 链接里写不下的，不给链接。
    let ss = "{type: ss, server: a.example, port: 1, cipher: aes-128-gcm, password: a, ech-opts: {enable: 1.0}}";
    let ss = crate::share::lines_of(format!("proxies: [{ss}]").as_bytes()).unwrap();
    assert_eq!(encode_link(&ss[0]), None);
    for bad in ["vless", "hysteria2"] {
        let text = match bad {
            "vless" => format!("{base}&ech=AAAA"),
            _ => format!("hysteria2://a@a.example:443?sni=b.example&ech={list}"),
        };
        assert!(link(&text).is_err(), "{text}");
        let again = encode_link(&decode_link(&text)[0]).unwrap();
        assert!(link(&again).is_err(), "不能在来回换的时候丢掉：{again}");
    }
}
