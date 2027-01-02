//! 界面少写、多写、换一种写法来问时怎么答。

use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;

use super::*;

/// 一个只会回这一份线路名单的网站，带着这几行头。
async fn site(extra: &'static str) -> String {
    let door = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = door.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut caller, _)) = door.accept().await {
            let mut asked = [0; 2048];
            let _ = caller.read(&mut asked).await;
            let body =
                "proxies: [{name: 甲, type: trojan, server: a.example, port: 1, password: x}]";
            let length = body.len();
            let head = format!("HTTP/1.1 200 OK\r\n{extra}Content-Length: {length}\r\n\r\n");
            let _ = caller.write_all(format!("{head}{body}").as_bytes()).await;
        }
    });
    format!("http://{at}/list")
}

/// 机场说的用量跟着名单走，核心重新启动也还在；机场不再说了，就不再显示旧的。
#[tokio::test]
async fn lists_carry_what_is_left() {
    let told = "Subscription-Userinfo: upload=1; download=2; total=3; expire=1800000000\r\n";
    let (with, without) = (site(told).await, site("").await);
    let text = |url: &str| {
        format!(
            "proxy-providers: {{外面: {{type: http, url: '{url}', proxy: DIRECT, path: ./a.yaml}}}}
proxy-groups: [{{name: 选, type: select, use: [外面]}}]
rules: ['MATCH,选']
"
        )
    };
    let info = |got: Value| got["providers"][0]["subscriptionInfo"].clone();
    let want = json!({ "upload": 1, "download": 2, "total": 3, "expire": 1_800_000_000 });
    let mut ui = Ui::new("用量").await;
    ui.greet().await;
    ui.apply(&text(&with)).await.unwrap();
    ui.ask("engine.start", json!({})).await.unwrap();
    ui.ask("provider.update", json!({ "name": "外面" })).await.unwrap();
    assert_eq!(info(ui.ask("provider.list", json!({})).await.unwrap()), want);
    let one = ui.ask("provider.get", json!({ "name": "外面" })).await.unwrap();
    assert_eq!(one["subscriptionInfo"], want);

    let mut again = Ui::new("用量二").await;
    std::mem::swap(&mut again.home, &mut ui.home);
    again.greet().await;
    again.apply(&text(&with)).await.unwrap();
    assert_eq!(info(again.ask("provider.list", json!({})).await.unwrap()), want);
    again.apply(&text(&without)).await.unwrap();
    again.ask("engine.start", json!({})).await.unwrap();
    assert_eq!(info(again.ask("provider.list", json!({})).await.unwrap()), Value::Null);
    again.ask("provider.update", json!({ "name": "外面" })).await.unwrap();
    assert_eq!(info(again.ask("provider.list", json!({})).await.unwrap()), Value::Null);
}

/// 配置直接交过来，不用先存成文件。
#[tokio::test]
async fn a_config_can_come_as_json() {
    let mut ui = Ui::new("直接交").await;
    ui.greet().await;
    let document = json!({
        "proxy-groups": [{ "name": "选择", "type": "select", "proxies": ["REJECT", "DIRECT"] }],
        "rules": ["MATCH,选择"],
    });
    let profile = json!({ "profile": { "document": document } });
    let got = ui.ask("config.validate", profile.clone()).await.unwrap();
    assert_eq!(got["issues"], json!([]));
    let whole = json!({ "document": document, "selection": { "选择": "DIRECT" } });
    let now = ui.ask("config.apply", json!({ "source": { "whole": whole } })).await.unwrap();
    assert_eq!(now["digest"].as_str().unwrap().len(), 64);
    let general = ui.ask("config.general", json!({})).await.unwrap();
    assert_eq!(general["selections"], json!({ "选择": "DIRECT" }));
    assert_eq!(ui.ask("profile.inspect", profile).await.unwrap()["rules"], 1);
    // 一段文字的，当成文件的内容。
    let whole = json!({ "source": { "whole": { "document": PLAN } } });
    ui.ask("config.apply", whole).await.unwrap();
    // 两样都没写，或者都写了。
    for whole in [json!({}), json!({ "document": document, "path": "/x" })] {
        let got = ui.ask("config.apply", json!({ "source": { "whole": whole } })).await;
        assert_eq!(got, Err("rejected".into()));
    }
}

/// 没加密的原样给；加密的要解开，解不开就说是为什么，不能把密文当成订阅交出去。
#[tokio::test]
async fn sealed_profiles_are_opened_or_refused() {
    let mut ui = Ui::new("加密").await;
    ui.greet().await;
    let sealed = include_str!("../age/word.age");
    let ask = |text: &str, key: &str| json!({ "profile": { "document": text }, "key": key });
    let got = ui.ask("config.decrypt", ask(PLAN, "")).await.unwrap();
    assert_eq!(got["text"], PLAN);
    let got = ui.ask("config.decrypt", ask(sealed, "correct horse")).await.unwrap();
    assert_eq!(got["text"], "mixed-port: 1\n");
    for (key, code) in [("", "encrypted_no_key"), ("别的", "encrypted_wrong_key")] {
        let id = ui.send("config.decrypt", ask(sealed, key)).await;
        let got = ui.read().await;
        assert_eq!((got["id"].as_u64(), &got["error"]["data"]["code"]), (Some(id), &json!(code)));
    }
}

/// 没写额度的订阅也要说话，不能说完快照就没声了。
#[tokio::test]
async fn watching_without_a_credit_still_hears() {
    let mut ui = Ui::new("没写额度").await;
    ui.greet().await;
    ui.ask("engine.state", json!({})).await.unwrap();
    ui.apply(PLAN).await.unwrap();
    assert_eq!(ui.event().await["data"], json!([{ "state": "configured" }]));
}

/// 测速没写网址和最多等多久，用平常的那个，不算参数不对。
#[tokio::test]
async fn testing_has_usual_values() {
    let mut ui = Ui::new("测速").await;
    ui.greet().await;
    ui.apply(PLAN).await.unwrap();
    ui.ask("engine.start", json!({})).await.unwrap();
    let got = ui.ask("delay.test", json!({ "proxy": "REJECT" })).await.unwrap();
    assert_eq!(got["name"], "REJECT");
    assert!(got["url"].as_str().unwrap().starts_with("http"), "{got}");
    let ask = json!({ "proxy": "REJECT", "urls": ["http://192.0.2.1/"] });
    let got = ui.ask("probe.outboundIp", ask).await.unwrap();
    assert_eq!((&got["error"], &got["code"]), (&json!("failed"), &json!("blocked_by_rule")));
}

/// 同一份配置再交一遍：什么都不重来，连“换上了”都不说。指纹看状态就有。
#[tokio::test]
async fn the_same_config_twice_changes_nothing() {
    let mut ui = Ui::new("同一份").await;
    ui.greet().await;
    let digest = ui.apply(PLAN).await.unwrap()["digest"].clone();
    ui.ask("events.watch", json!({ "credit": 10, "state": true })).await.unwrap();
    assert_eq!(ui.apply(PLAN).await.unwrap()["digest"], digest);
    let state = ui.ask("engine.state", json!({})).await.unwrap();
    assert_eq!(state["snapshot"]["digest"], digest);
    assert!(ui.said.is_empty(), "{:?}", ui.said);

    // 内容变了的照样换。
    let other = ui.apply(&format!("{PLAN}log-level: warning\n")).await.unwrap();
    assert_ne!(other["digest"], digest);
    assert!(ui.event().await["data"].to_string().contains("applied"));
}

/// 大回答写成文件，只回在哪里。小的照常回，下次启动把剩下的清掉。
#[tokio::test]
async fn big_answers_go_to_a_file() {
    let mut ui = Ui::new("大回答").await;
    ui.greet().await;
    let rules = |n: usize| {
        let all = (0..n).map(|n| format!("- DOMAIN,一条很长的名字-{n}.example,选择\n"));
        PLAN.replace(
            "rules:\n",
            &format!("rules:\n{}", all.map(|r| format!("  {r}")).collect::<String>()),
        )
    };
    let ask = json!({ "toFile": true });
    ui.apply(&rules(3)).await.unwrap();
    assert_eq!(
        ui.ask("rule.list", ask.clone()).await.unwrap()["rules"].as_array().unwrap().len(),
        4
    );
    ui.apply(&rules(20_000)).await.unwrap();
    let told = ui.ask("rule.list", ask).await.unwrap();
    let at = PathBuf::from(told["file"].as_str().unwrap());
    let read: Value = serde_json::from_slice(&std::fs::read(&at).unwrap()).unwrap();
    assert_eq!(read["rules"].as_array().unwrap().len(), 20_001);
    let home = ui.home.0.clone();
    ui.ask("core.init", json!({ "home": home })).await.unwrap();
    assert!(!at.exists());
}
