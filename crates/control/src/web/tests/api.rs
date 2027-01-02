//! 网页接口各路径功能测试：基础端点、配置切换、代理/组/重名/中文表情名、测速、规则、连接与 DNS。

use std::net::Ipv4Addr;
use std::time::Duration;

use model::{
    Aim, Draft, FORMAT, Group, How, LineDraft, Listen, Rule, Send, SetFormat, SetKind, SetSpec,
    Spread, Update, When,
};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use super::{
    auth_json, auth_request, draft_with_web, echo_server, open_desk, pct_encode, temp_dir, web_spec,
};

/// 一个会回指定 HTTP 状态码的本地测试目标，供 `/delay` 和规则集更新测试用。
async fn http_target(status: u16, body: &'static str, delay: Duration) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut conn, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                while let Ok(n) = conn.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                    let resp = format!(
                        "HTTP/1.1 {status} OK\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{body}",
                        body.len()
                    );
                    if conn.write_all(resp.as_bytes()).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    format!("http://{at}/test")
}

fn sample_line(name: &str) -> LineDraft {
    serde_json::from_value(json!({
        "name": name,
        "kind": "naive",
        "server": "127.0.0.1",
        "port": 1,
        "settings": { "username": "u", "password": "p", "sni": "example.com" }
    }))
    .unwrap()
}

#[tokio::test]
async fn basic_endpoints_and_configs_patch_and_put() {
    let desk = open_desk().await;
    let draft = Draft {
        format: FORMAT,
        send: Send::Rules,
        listen: vec![Listen {
            name: "混合口".into(),
            address: "127.0.0.1:0".parse().unwrap(),
            open: false,
            users: Vec::new(),
            to: None,
        }],
        group: vec![Group {
            name: "主组".into(),
            how: How::Pick,
            picked: Some(Aim::Direct),
            members: vec![Aim::Direct, Aim::Refuse],
            probe: None,
        }],
        rule: vec![
            Rule {
                when: When::Suffix(vec!["example.com".into()]),
                to: Aim::Group("主组".into()),
                look_up: false,
            },
            Rule { when: When::Always, to: Aim::Direct, look_up: false },
        ],
        ..Draft::default()
    };
    desk.apply(draft_with_web(draft, web_spec(vec![], None))).await.unwrap();
    let addr = desk.web_address().unwrap();

    assert_eq!(auth_json(addr, "GET", "/", Value::Null).await, (200, json!({ "hello": "clash" })));
    let (code, ver) = auth_json(addr, "GET", "/version", Value::Null).await;
    assert_eq!((code, &ver["meta"]), (200, &json!(true)));
    assert!(ver["version"].is_string());

    let (code, cfg) = auth_json(addr, "GET", "/configs", Value::Null).await;
    assert_eq!((code, &cfg["mode"], &cfg["log-level"]), (200, &json!("rule"), &json!("info")));

    // 计划里没有 GLOBAL 时切到 global 要回 400。
    let (code, err) = auth_json(addr, "PATCH", "/configs", json!({ "mode": "global" })).await;
    assert_eq!(code, 400);
    assert!(err["message"].is_string());

    // 切到 direct 和 warning。
    let (code, _) =
        auth_json(addr, "PATCH", "/configs", json!({ "mode": "direct", "log-level": "warning" }))
            .await;
    assert_eq!(code, 204);
    let (_, cfg) = auth_json(addr, "GET", "/configs", Value::Null).await;
    assert_eq!((&cfg["mode"], &cfg["log-level"]), (&json!("direct"), &json!("warning")));

    // 补上真正的 GLOBAL 组后再切 global 就能成功。
    let draft2 = Draft {
        format: FORMAT,
        group: vec![Group {
            name: "GLOBAL".into(),
            how: How::Pick,
            picked: Some(Aim::Direct),
            members: vec![Aim::Direct, Aim::Refuse],
            probe: None,
        }],
        ..Draft::default()
    };
    desk.apply(draft_with_web(draft2, web_spec(vec![], None))).await.unwrap();
    let (code, _) = auth_json(addr, "PATCH", "/configs", json!({ "mode": "global" })).await;
    assert_eq!(code, 204);
    let (_, cfg) = auth_json(addr, "GET", "/configs", Value::Null).await;
    assert_eq!(cfg["mode"], json!("global"));

    // PUT /configs：空 payload 或读不懂的订阅回 400。
    assert_eq!(auth_json(addr, "PUT", "/configs", json!({})).await.0, 400);
    assert_eq!(auth_json(addr, "PUT", "/configs", json!({ "payload": "not-a-sub" })).await.0, 400);

    // 不支持的端点回 501，未知路径回 404。
    assert_eq!(auth_json(addr, "POST", "/restart", Value::Null).await.0, 501);
    assert_eq!(auth_json(addr, "POST", "/upgrade", Value::Null).await.0, 501);
    assert_eq!(auth_json(addr, "POST", "/upgrade/ui", Value::Null).await.0, 501);
    assert_eq!(auth_json(addr, "GET", "/no-such-path", Value::Null).await.0, 404);
    assert_eq!(
        auth_json(addr, "GET", "/providers/proxies", Value::Null).await,
        (200, json!({ "providers": {} }))
    );
    assert_eq!(auth_request(addr, "POST", "/cache/dns/flush", "").await.status, 204);
    assert_eq!(auth_request(addr, "POST", "/cache/fakeip/flush", "").await.status, 204);
}

#[tokio::test]
async fn proxies_groups_shadowing_unicode_and_synthetic_global() {
    let desk = open_desk().await;
    let fancy = "香港/01 🚀 节点";
    let draft = Draft {
        format: FORMAT,
        line: vec![sample_line("同名"), sample_line("独苗")],
        group: vec![
            Group {
                name: "同名".into(),
                how: How::Fastest { margin_ms: 50 },
                picked: None,
                members: vec![Aim::Line("同名".into()), Aim::Direct],
                probe: None,
            },
            Group {
                name: fancy.into(),
                how: How::Pick,
                picked: Some(Aim::Direct),
                members: vec![Aim::Direct, Aim::Refuse, Aim::Line("独苗".into())],
                probe: None,
            },
            Group {
                name: "顺延".into(),
                how: How::First,
                picked: None,
                members: vec![Aim::Direct],
                probe: None,
            },
            Group {
                name: "分摊".into(),
                how: How::Spread(Spread::Site),
                picked: None,
                members: vec![Aim::Direct],
                probe: None,
            },
        ],
        ..Draft::default()
    };
    desk.apply(draft_with_web(draft, web_spec(vec![], None))).await.unwrap();
    let addr = desk.web_address().unwrap();

    let (code, body) = auth_json(addr, "GET", "/proxies", Value::Null).await;
    assert_eq!(code, 200);
    let proxies = &body["proxies"];
    // 重名时组优先，type 写成 URLTest 而不是线路的协议名。
    assert_eq!(proxies["同名"]["type"], json!("URLTest"));
    assert_eq!(proxies["独苗"]["type"], json!("naive"));
    assert_eq!(proxies[fancy]["type"], json!("Selector"));
    assert_eq!(proxies["顺延"]["type"], json!("Fallback"));
    assert_eq!(proxies["分摊"]["type"], json!("LoadBalance"));
    assert_eq!(proxies[fancy]["now"], json!("DIRECT"));
    // 自动挑的组能固定一条，也能取消；分摊的不行。
    let put = |name: &str| {
        let (path, body) = (format!("/proxies/{}", pct_encode(name)), json!({ "name": "DIRECT" }));
        async move { auth_json(addr, "PUT", &path, body).await.0 }
    };
    let same = format!("/proxies/{}", pct_encode("同名"));
    assert_eq!(proxies["同名"]["fixed"], json!(""));
    assert_eq!((put("同名").await, put("分摊").await), (204, 400));
    let held = auth_json(addr, "GET", &same, Value::Null).await.1;
    assert_eq!((&held["fixed"], &held["now"]), (&json!("DIRECT"), &json!("DIRECT")));
    assert_eq!(auth_json(addr, "DELETE", &same, Value::Null).await.0, 204);
    assert_eq!(auth_json(addr, "GET", &same, Value::Null).await.1["fixed"], json!(""));
    // 没写 GLOBAL 时自动编出只读的，成员含所有组和线路，且不能 PUT 选路。
    let global_all = proxies["GLOBAL"]["all"].as_array().unwrap();
    assert!(global_all.contains(&json!("同名")));
    assert!(global_all.contains(&json!(fancy)));
    assert!(global_all.contains(&json!("独苗")));
    assert_eq!(auth_json(addr, "PUT", "/proxies/GLOBAL", json!({ "name": "独苗" })).await.0, 400);

    // 中文、斜杠、空格、表情路径编码后正常查询、改选；手选的组没有“取消固定”。
    let enc = pct_encode(fancy);
    let (code, item) = auth_json(addr, "GET", &format!("/proxies/{enc}"), Value::Null).await;
    assert_eq!((code, &item["name"]), (200, &json!(fancy)));
    assert_eq!(
        auth_json(addr, "PUT", &format!("/proxies/{enc}"), json!({ "name": "REJECT" })).await.0,
        204
    );
    let (_, item) = auth_json(addr, "GET", &format!("/group/{enc}"), Value::Null).await;
    assert_eq!(item["now"], json!("REJECT"));
    assert_eq!(auth_request(addr, "DELETE", &format!("/proxies/{enc}"), "").await.status, 400);

    let (code, all_groups) = auth_json(addr, "GET", "/group", Value::Null).await;
    assert_eq!(code, 200);
    assert_eq!(all_groups["proxies"].as_array().unwrap().len(), 5);
}

#[tokio::test]
async fn delay_endpoints_measure_and_report_errors() {
    let desk = open_desk().await;
    let ok_url = http_target(204, "", Duration::ZERO).await;
    let slow_url = http_target(204, "", Duration::from_secs(2)).await;
    let draft = Draft {
        format: FORMAT,
        group: vec![Group {
            name: "测速组".into(),
            how: How::Pick,
            picked: Some(Aim::Direct),
            members: vec![Aim::Direct, Aim::Refuse],
            probe: None,
        }],
        ..Draft::default()
    };
    desk.apply(draft_with_web(draft, web_spec(vec![], None))).await.unwrap();
    let addr = desk.web_address().unwrap();

    // 测速成功、状态码不符（503）、拒绝节点（503）、超时（504）。
    let q_ok =
        format!("/proxies/DIRECT/delay?url={}&timeout=2000&expected=204", pct_encode(&ok_url));
    let (code, val) = auth_json(addr, "GET", &q_ok, Value::Null).await;
    assert_eq!(code, 200);
    assert!(val["delay"].as_u64().unwrap() >= 1);

    let q_bad =
        format!("/proxies/DIRECT/delay?url={}&timeout=2000&expected=200", pct_encode(&ok_url));
    assert_eq!(auth_json(addr, "GET", &q_bad, Value::Null).await.0, 503);
    let q_rej = format!("/proxies/REJECT/delay?url={}&timeout=1000", pct_encode(&ok_url));
    assert_eq!(auth_json(addr, "GET", &q_rej, Value::Null).await.0, 503);
    let q_to = format!("/proxies/DIRECT/delay?url={}&timeout=150", pct_encode(&slow_url));
    assert_eq!(auth_json(addr, "GET", &q_to, Value::Null).await.0, 504);

    // 整组测速：DIRECT 通、REJECT 不通，只返回通的那条。
    let q_grp =
        format!("/group/{}/delay?url={}&timeout=2000", pct_encode("测速组"), pct_encode(&ok_url));
    let (code, delays) = auth_json(addr, "GET", &q_grp, Value::Null).await;
    assert_eq!(code, 200);
    assert!(delays["DIRECT"].as_u64().unwrap() >= 1);
    assert!(delays.get("REJECT").is_none());
}

#[tokio::test]
async fn dns_rules_and_rule_providers() {
    let desk = open_desk().await;
    let set_url = http_target(200, "payload:\n  - 'example.org'\n", Duration::ZERO).await;
    let dir = temp_dir("rules");
    let set_path = dir.join("custom.yaml");
    std::fs::write(&set_path, "payload:\n  - 'initial.test'\n").unwrap();

    let own = dir.join("own.txt");
    std::fs::write(&own, "one.test\n").unwrap();
    let draft = Draft {
        format: FORMAT,
        set: vec![
            SetSpec {
                name: "测试集".into(),
                kind: SetKind::Names,
                format: SetFormat::Yaml,
                path: set_path.clone(),
                update: Some(Update { url: set_url.into(), every_s: 0, via: Some(Aim::Direct) }),
            },
            SetSpec {
                name: "本机的".into(),
                kind: SetKind::Names,
                format: SetFormat::Text,
                path: own.clone(),
                update: None,
            },
        ],
        rule: vec![
            Rule {
                when: When::Suffix(vec!["example.com".into()]),
                to: Aim::Direct,
                look_up: false,
            },
            Rule { when: When::Always, to: Aim::Refuse, look_up: false },
        ],
        ..Draft::default()
    };
    desk.apply(draft_with_web(draft, web_spec(vec![], None))).await.unwrap();
    let addr = desk.web_address().unwrap();

    let (code, rules) = auth_json(addr, "GET", "/rules", Value::Null).await;
    assert_eq!(code, 200);
    assert_eq!(
        rules["rules"][0],
        json!({ "type": "DOMAIN-SUFFIX", "payload": "example.com", "proxy": "DIRECT" })
    );
    let (code, provs) = auth_json(addr, "GET", "/providers/rules", Value::Null).await;
    assert_eq!((code, &provs["providers"]["测试集"]["behavior"]), (200, &json!("domain")));
    let put_path = format!("/providers/rules/{}", pct_encode("测试集"));
    assert_eq!(auth_request(addr, "PUT", &put_path, "").await.status, 204);
    assert_eq!(auth_request(addr, "PUT", "/providers/rules/missing", "").await.status, 404);
    // 本机的文件改过以后刷新一下就是新的。文件没了就说办不成，原来的接着用。
    let own_path = format!("/providers/rules/{}", pct_encode("本机的"));
    for (text, status) in [(Some("one.test\ntwo.test\nthree.test\n"), 204), (None, 503)] {
        match text {
            Some(text) => std::fs::write(&own, text).unwrap(),
            None => std::fs::remove_file(&own).unwrap(),
        }
        assert_eq!(auth_request(addr, "PUT", &own_path, "").await.status, status);
        let (_, sets) = auth_json(addr, "GET", "/providers/rules", Value::Null).await;
        assert_eq!(sets["providers"]["本机的"]["ruleCount"], 3);
    }

    // `/dns/query` 查 IP 字面量无需连外网。
    let (code, dns) = auth_json(addr, "GET", "/dns/query?name=127.0.0.1&type=A", Value::Null).await;
    assert_eq!(
        (code, &dns["Status"], &dns["Answer"][0]["data"]),
        (200, &json!(0), &json!("127.0.0.1"))
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn put_proxy_closes_active_connections_and_connections_api_works() {
    let desk = open_desk().await;
    let target = echo_server().await;
    let draft = Draft {
        format: FORMAT,
        send: Send::Rules,
        listen: vec![Listen {
            name: "入口".into(),
            address: "127.0.0.1:0".parse().unwrap(),
            open: false,
            users: Vec::new(),
            to: None,
        }],
        group: vec![Group {
            name: "选路组".into(),
            how: How::Pick,
            picked: Some(Aim::Direct),
            members: vec![Aim::Direct, Aim::Refuse],
            probe: None,
        }],
        rule: vec![Rule { when: When::Always, to: Aim::Group("选路组".into()), look_up: false }],
        ..Draft::default()
    };
    desk.apply(draft_with_web(draft, web_spec(vec![], None))).await.unwrap();
    let web_addr = desk.web_address().unwrap();
    let proxy_addr = desk.engine().addresses()[0];

    let mut conn = TcpStream::connect(proxy_addr).await.unwrap();
    conn.write_all(format!("CONNECT {target} HTTP/1.1\r\n\r\n").as_bytes()).await.unwrap();
    let mut head = [0u8; 39];
    conn.read_exact(&mut head).await.unwrap();
    assert!(head.starts_with(b"HTTP/1.1 200"));
    conn.write_all(b"hello").await.unwrap();
    let mut echo = [0u8; 5];
    conn.read_exact(&mut echo).await.unwrap();
    assert_eq!(&echo, b"hello");

    let (code, snap) = auth_json(web_addr, "GET", "/connections", Value::Null).await;
    assert_eq!(code, 200);
    let list = snap["connections"].as_array().unwrap();
    assert_eq!(list.len(), 1);
    // chains 是线路在前、组在后。
    assert_eq!(list[0]["chains"], json!(["DIRECT", "选路组"]));
    assert_eq!(list[0]["rule"], json!("MATCH"));
    assert_eq!(list[0]["upload"], json!(5));

    // PUT 换选成 REJECT 后，原来走 DIRECT 的连接立即被断开。
    let enc = pct_encode("选路组");
    assert_eq!(
        auth_json(web_addr, "PUT", &format!("/proxies/{enc}"), json!({ "name": "REJECT" })).await.0,
        204
    );
    let n = tokio::time::timeout(Duration::from_secs(3), conn.read(&mut [0u8; 1]))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(n, 0);

    // 再切回 DIRECT，测 DELETE /connections/{id} 和 DELETE /connections。
    assert_eq!(
        auth_json(web_addr, "PUT", &format!("/proxies/{enc}"), json!({ "name": "DIRECT" })).await.0,
        204
    );
    let mut c1 = TcpStream::connect(proxy_addr).await.unwrap();
    c1.write_all(format!("CONNECT {target} HTTP/1.1\r\n\r\n").as_bytes()).await.unwrap();
    c1.read_exact(&mut head).await.unwrap();
    let (_, snap) = auth_json(web_addr, "GET", "/connections", Value::Null).await;
    let id = snap["connections"][0]["id"].as_str().unwrap().to_owned();
    assert_eq!(
        auth_request(web_addr, "DELETE", &format!("/connections/{id}"), "").await.status,
        204
    );
    assert_eq!(auth_request(web_addr, "DELETE", "/connections/999999", "").await.status, 404);
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(3), c1.read(&mut [0u8; 1]))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    assert_eq!(auth_request(web_addr, "DELETE", "/connections", "").await.status, 204);
}

/// 网页口子同一个端口只换监听地址：后面没成就当没换过，成了就听新的。
#[tokio::test]
async fn the_web_port_can_move_to_another_address() {
    let desk = open_desk().await;
    let mut spec = web_spec(vec![], None);
    desk.apply(draft_with_web(Draft::default(), spec.clone())).await.unwrap();
    let here = desk.web_address().unwrap();
    spec.address = (Ipv4Addr::UNSPECIFIED, here.port()).into();
    spec.open = true;

    let busy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let taken = Listen {
        name: "被别人占着".into(),
        address: busy.local_addr().unwrap(),
        open: false,
        users: Vec::new(),
        to: None,
    };
    let bad = Draft { listen: vec![taken], ..Draft::default() };
    assert!(desk.apply(draft_with_web(bad, spec.clone())).await.is_err());
    assert_eq!(desk.web_address(), Some(here));
    assert_eq!(auth_request(here, "GET", "/version", "").await.status, 200);

    desk.apply(draft_with_web(Draft::default(), spec.clone())).await.unwrap();
    assert_eq!(desk.web_address(), Some(spec.address));
    assert_eq!(auth_request(here, "GET", "/version", "").await.status, 200);
    desk.stop().await;
}
