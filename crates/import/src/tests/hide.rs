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
        &format!("name: 六, type: vless, uuid: {ID}, ech-opts: {{enable: true}}"),
    ]);
    let ask = |name: &str| format!("{{ ask = \"{name}\" }}");
    let want = [
        ("一", format!("{{ config = \"{LIST}\" }}")),
        ("二", ask("b.example")),
        ("三", ask("c.example")),
        ("四", ask("a.example")),
    ];
    assert_eq!(hidden(&imp), want.map(|(name, ech)| (name.to_owned(), ech)));
    // 没写开，或者本来就不加密、没有网站名可藏的，照常用。
    assert_eq!(imp.draft.line.len(), 7);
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
