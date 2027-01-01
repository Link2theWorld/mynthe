//! Clash 样本 01–11 的完整结果与说明断言。

use model::{Aim, How, Ports, Send, Spread, Transport, When};

use super::{assert_no_secrets_in_notes, has_note, import_ok};
use crate::{Level, Place};

#[test]
fn sample_01_basic_ss_select() {
    let imp = import_ok(include_bytes!("../samples/01_basic_ss_select.yaml"));
    assert_eq!(imp.draft.send, Send::Rules);
    assert_eq!(imp.draft.line.len(), 4);
    assert_eq!(&*imp.draft.line[0].kind, "ss");
    assert_eq!(imp.draft.line[0].settings["method"].as_str(), Some("2022-blake3-aes-128-gcm"));
    assert!(!imp.draft.line[0].no_udp);
    assert!(imp.draft.line[1].no_udp);
    assert_eq!(imp.draft.line[2].settings["plugin"]["obfs"]["mode"].as_str(), Some("http"));
    let v2ray = &imp.draft.line[3].settings["plugin"]["v2ray"];
    assert_eq!(v2ray["tls"]["sni"].as_str(), Some("ws.us1.example"));
    assert_eq!(v2ray["host"].as_str(), Some("ws.us1.example"));
    assert_eq!(v2ray["path"].as_str(), Some("/ss-ws"));
    assert_eq!(v2ray["mux"].as_bool(), Some(false));

    assert_eq!(imp.draft.group.len(), 3);
    assert_eq!(imp.draft.group[0].how, How::Pick);
    assert_eq!(imp.draft.group[0].picked, Some(Aim::Group("自动测速".into())));
    assert_eq!(imp.draft.group[1].how, How::Fastest { margin_ms: 50 });
    assert_eq!(imp.draft.group[1].probe.as_ref().unwrap().every_s, 300);
    assert_eq!(imp.draft.group[2].how, How::First);
    assert_eq!(imp.draft.rule.len(), 3);
    assert!(imp.notes.is_empty());
}

#[test]
fn sample_02_vless_reality_vision() {
    let imp = import_ok(include_bytes!("../samples/02_vless_reality_vision.yaml"));
    assert_eq!(imp.draft.line.len(), 6);
    assert_eq!(imp.draft.line[0].settings["flow"].as_str(), Some("xtls-rprx-vision"));
    assert_eq!(
        imp.draft.line[0].settings["secure"]["reality"]["sni"].as_str(),
        Some("sni.r1.example")
    );
    assert_eq!(
        imp.draft.line[0].settings["secure"]["reality"]["short_id"].as_str(),
        Some("a1b2c3d4")
    );
    assert_eq!(imp.draft.line[1].settings["flow"].as_str(), Some("xtls-rprx-vision"));
    assert_eq!(imp.draft.line[2].settings["carry"]["ws"]["path"].as_str(), Some("/vless"));
    assert_eq!(imp.draft.line[2].settings["carry"]["ws"]["early"].as_integer(), Some(2048));
    assert_eq!(
        imp.draft.line[3].settings["carry"]["http_upgrade"]["path"].as_str(),
        Some("/upgrade")
    );
    assert_eq!(
        imp.draft.line[4].settings["carry"]["grpc"]["service"].as_str(),
        Some("demoService")
    );
    assert_eq!(imp.draft.line[5].settings["carry"]["xhttp"]["mode"].as_str(), Some("auto"));

    assert!(has_note(&imp.notes, Level::Ignored, "Chrome"));
    assert!(has_note(&imp.notes, Level::Changed, "-udp443"));
    assert!(has_note(&imp.notes, Level::Dropped, "xtls-rprx-vision"));
}

#[test]
fn sample_03_vmess_transports() {
    let imp = import_ok(include_bytes!("../samples/03_vmess_transports.yaml"));
    assert_eq!(imp.draft.line.len(), 3);
    let ws = &imp.draft.line[0].settings;
    assert_eq!(ws["padding"].as_bool(), Some(true));
    assert_eq!(ws["authenticated_length"].as_bool(), Some(true));
    assert_eq!(ws["carry"]["ws"]["early"].as_integer(), Some(1024));
    assert_eq!(imp.draft.line[1].settings["carry"]["http"]["method"].as_str(), Some("GET"));
    assert_eq!(imp.draft.line[2].settings["carry"]["h2"]["path"].as_str(), Some("/h2path"));
    assert!(has_note(&imp.notes, Level::Dropped, "alterId"));
}

#[test]
fn sample_04_trojan_and_cert_policy() {
    let imp = import_ok(include_bytes!("../samples/04_trojan_and_cert_policy.yaml"));
    assert_eq!(imp.draft.line.len(), 2);
    let pin = imp.draft.line[0].settings["secure"]["tls"]["pin_sha256"].as_str().unwrap();
    assert_eq!(pin.len(), 64);
    assert!(imp.draft.line[1].settings["secure"]["tls"].get("pin_sha256").is_none());
    assert_eq!(
        imp.draft.line[1].settings["secure"]["tls"]["sni"].as_str(),
        Some("sni.tr1.example")
    );
    assert!(has_note(
        &imp.notes,
        Level::Changed,
        "订阅要求不核对证书，我们照样核对；这台服务器要是用自己签的证书就会连不上，请向提供订阅的人要证书指纹"
    ));
    assert!(has_note(&imp.notes, Level::Dropped, "没有提供可核对的域名或证书指纹"));
    assert!(has_note(&imp.notes, Level::Dropped, "Trojan-Go"));
    assert_no_secrets_in_notes(&imp.notes, &["pass-pin", "pass-strict", "pass-drop", "198.51.100"]);
}

#[test]
fn sample_05_hy2_and_naive_udp() {
    let imp = import_ok(include_bytes!("../samples/05_hy2_and_naive_udp.yaml"));
    assert_eq!(imp.draft.line.len(), 3);
    let hy2 = &imp.draft.line[0];
    assert_eq!(&*hy2.kind, "hy2");
    assert_eq!(hy2.settings["ports"].as_str(), Some("20000-20100,30000"));
    assert_eq!(hy2.settings["hop_seconds"].as_integer(), Some(25));
    assert_eq!(hy2.settings["up_mbps"].as_integer(), Some(50));
    assert_eq!(hy2.settings["down_mbps"].as_integer(), Some(1000));
    assert_eq!(hy2.settings["obfs_password"].as_str(), Some("cover-secret"));

    let naive_same = &imp.draft.line[1];
    assert_eq!(&*naive_same.kind, "naive");
    assert_eq!(naive_same.udp_via.as_deref(), Some("HY2-主节点"));
    assert!(imp.draft.line[2].udp_via.is_none());

    assert!(has_note(&imp.notes, Level::Changed, "Hysteria2"));
    assert!(has_note(&imp.notes, Level::Dropped, "QUIC"));
}

#[test]
fn sample_06_wireguard_multi_peer() {
    let imp = import_ok(include_bytes!("../samples/06_wireguard_multi_peer.yaml"));
    assert_eq!(imp.draft.line.len(), 2);
    assert_eq!(&*imp.draft.line[0].kind, "wireguard");
    assert_eq!(imp.draft.line[0].settings["mtu"].as_integer(), Some(1420));
    let peers0 = imp.draft.line[0].settings["peers"].as_array().unwrap();
    assert_eq!(peers0.len(), 1);
    assert_eq!(peers0[0]["keepalive"].as_integer(), Some(25));

    assert_eq!(&*imp.draft.line[1].server, "wg2.example");
    assert_eq!(imp.draft.line[1].port, 2408);
    let peers1 = imp.draft.line[1].settings["peers"].as_array().unwrap();
    assert_eq!(peers1.len(), 2);
}

#[test]
fn sample_07_load_balance_and_probes() {
    let imp = import_ok(include_bytes!("../samples/07_load_balance_and_probes.yaml"));
    assert_eq!(imp.draft.group.len(), 5);
    assert_eq!(imp.draft.group[0].how, How::Spread(Spread::Site));
    let p0 = imp.draft.group[0].probe.as_ref().unwrap();
    assert_eq!(p0.every_s, 120);
    assert_eq!(p0.timeout_ms, 3000);
    assert!(!p0.only_when_used);
    assert_eq!(
        p0.expect,
        vec![
            Ports { from: 200, to: 200 },
            Ports { from: 204, to: 204 },
            Ports { from: 300, to: 302 }
        ]
    );
    assert_eq!(imp.draft.group[1].how, How::Spread(Spread::Turn));
    assert!(imp.draft.group[1].probe.as_ref().unwrap().expect.is_empty());
    assert_eq!(imp.draft.group[2].how, How::Spread(Spread::SourceAndSite));
    assert_eq!(imp.draft.group[3].how, How::Spread(Spread::Site));
    assert!(has_note(&imp.notes, Level::Changed, "负载均衡策略"));
    assert_eq!(imp.draft.group[4].how, How::Fastest { margin_ms: 80 });
    assert_eq!(imp.draft.group[4].probe.as_ref().unwrap().expect.len(), 2);
}

#[test]
fn sample_08_filters_and_lookahead() {
    let imp = import_ok(include_bytes!("../samples/08_filters_and_lookahead.yaml"));
    assert_eq!(imp.draft.group[0].members.len(), 3);
    assert_eq!(imp.draft.group[1].members.len(), 3);
    assert_eq!(imp.draft.group[2].members, vec![Aim::Line("香港-01".into())]);
    assert_eq!(imp.draft.group[3].members, vec![Aim::Line("香港-倍率3x".into())]);
    assert_eq!(imp.draft.group[4].members.len(), 2);
    // 后顾环视无法改写，退回不筛选（4 条全进）并记 Changed。
    assert_eq!(imp.draft.group[5].members.len(), 4);
    assert!(has_note(&imp.notes, Level::Changed, "filter 正则"));
}

#[test]
fn sample_09_cycles_and_missing_members() {
    let imp = import_ok(include_bytes!("../samples/09_cycles_and_missing_members.yaml"));
    assert_eq!(imp.draft.group.len(), 4);
    assert!(imp.draft.group.iter().any(|g| &*g.name == "空组保留" && g.members.is_empty()));
    assert!(imp.draft.group.iter().any(|g| &*g.name == "自环组" && g.members.is_empty()));
    assert!(has_note(&imp.notes, Level::Dropped, "relay"));
    assert!(has_note(&imp.notes, Level::Changed, "PASS/COMPATIBLE"));
    assert!(has_note(&imp.notes, Level::Changed, "不存在或不支持的成员"));
    assert!(has_note(&imp.notes, Level::Changed, "形成了环"));
    assert!(imp.notes.iter().any(|n| n.place == Place::Rule && n.why.contains("改成了拒绝")));
}

#[test]
fn sample_10_dedup_and_info_nodes() {
    let imp = import_ok(include_bytes!("../samples/10_dedup_and_info_nodes.yaml"));
    // 8 条里 “相同节点甲” 和 “相同节点乙” 内容完全相同，只留 1 条，所以总计 7 条。
    assert_eq!(imp.draft.line.len(), 7);
    let names: Vec<&str> = imp.draft.line.iter().map(|l| &*l.name).collect();
    assert!(names.contains(&"香港"));
    assert!(names.contains(&"香港 2"));
    assert!(names.contains(&"香港 3"));
    assert!(names.contains(&"带控制字符"));
    assert!(names.contains(&"剩余流量：100 GB"));
    assert!(names.contains(&"到期时间：2099-01-01"));
    // 两个组分别引用“相同节点甲”和“相同节点乙”，都能找到同一条规范线路。
    assert_eq!(imp.draft.group[0].members[0], Aim::Line("相同节点甲".into()));
    assert_eq!(imp.draft.group[1].members[0], Aim::Line("相同节点甲".into()));
    assert_eq!(imp.draft.group[1].members[1], Aim::Line("带控制字符".into()));
}

#[test]
fn sample_11_rules_all_types_and_merge() {
    let imp = import_ok(include_bytes!("../samples/11_rules_all_types_and_merge.yaml"));
    let rules = &imp.draft.rule;
    // 前两条 DOMAIN 合并为 1 条，后两条 DOMAIN-SUFFIX 合并为 1 条。
    assert_eq!(rules[0].when, When::Name(vec!["a.example".into(), "b.example".into()]));
    assert_eq!(rules[1].when, When::Suffix(vec!["s1.example".into(), "s2.example".into()]));
    assert_eq!(rules[2].when, When::Keyword(vec!["kw1".into(), "kw2".into()]));
    // 两条不带 no-resolve 的 IP-CIDR 合并（look_up = true），后两条带 no-resolve 的另合并（look_up = false）。
    let ip_lu =
        rules.iter().find(|r| matches!(&r.when, When::Address(v) if v.len() == 2 && r.look_up));
    let ip_no =
        rules.iter().find(|r| matches!(&r.when, When::Address(v) if v.len() == 2 && !r.look_up));
    assert!(ip_lu.is_some());
    assert!(ip_no.is_some());
    assert!(rules.iter().any(|r| r.when == When::Transport(Transport::Udp)));
    assert!(
        rules.iter().any(|r| matches!(&r.when, When::From(v) if v.contains(&"10.1.0.0/16".into())))
    );
    assert!(imp.notes.is_empty());
}
