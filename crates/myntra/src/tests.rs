//! 在内存里的一条管子上装成 Myntra，和核心说话。
//! 对着真程序的整套流程在 `e2e/walkthrough.py`。

mod asks;

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use control::{Desk, Tap};
use model::Secret;
use serde_json::{Value, json};
use tokio::io::{AsyncWriteExt, DuplexStream, duplex};
use tokio::task::JoinHandle;
use tokio::time::timeout;

use crate::talk::{TalkError, talk};
use crate::wire::{self, WireError};

const TOKEN: &str = "0123456789abcdef0123456789abcdef";

/// 每个测试一个文件夹，用完就删。
struct Folder(PathBuf);

impl Folder {
    fn new(name: &str) -> Self {
        let at = std::env::temp_dir().join(format!("myntra-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&at).unwrap();
        Self(at)
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Ui {
    io: DuplexStream,
    next: u64,
    /// 等回答时顺便收到的。
    said: VecDeque<Value>,
    core: JoinHandle<Result<(), TalkError>>,
    home: Folder,
}

impl Ui {
    async fn new(name: &str) -> Self {
        let (mut near, far) = duplex(1 << 20);
        let hello = Arc::new(hello::Hello::load(None).unwrap());
        let desk = Arc::new(Desk::open(hello, Tap::default(), None).await.unwrap());
        let core = tokio::spawn(async move { talk(desk, far, &Secret::new(TOKEN.into())).await });
        assert!(wire::tests::front(&mut near, TOKEN, 2).await);
        Self { io: near, next: 0, said: VecDeque::new(), core, home: Folder::new(name) }
    }

    async fn greet(&mut self) {
        let range = json!({ "protocol": { "min": 1, "max": 1 } });
        assert_eq!(self.ask("core.hello", range).await.unwrap()["protocol"], 1);
        let home = self.home.0.clone();
        self.ask("core.init", json!({ "home": home })).await.unwrap();
    }

    async fn write(&mut self, what: Value) {
        wire::write(&mut self.io, what.to_string().as_bytes()).await.unwrap();
    }

    async fn read(&mut self) -> Value {
        let got = timeout(Duration::from_secs(5), wire::read(&mut self.io, 1 << 20)).await;
        serde_json::from_slice(&got.unwrap().unwrap().unwrap()).unwrap()
    }

    async fn send(&mut self, method: &str, params: Value) -> u64 {
        self.next += 1;
        let (id, jsonrpc) = (self.next, "2.0");
        self.write(json!({ "jsonrpc": jsonrpc, "id": id, "method": method, "params": params }))
            .await;
        id
    }

    /// 等这一句的回答。出错时回是哪一种。
    async fn answer(&mut self, id: u64) -> Result<Value, String> {
        loop {
            let got = self.read().await;
            if got["id"] == id {
                let kind = got["error"]["data"]["kind"].as_str();
                return kind.map_or(Ok(got["result"].clone()), |kind| Err(kind.into()));
            }
            self.said.push_back(got);
        }
    }

    async fn ask(&mut self, method: &str, params: Value) -> Result<Value, String> {
        let id = self.send(method, params).await;
        self.answer(id).await
    }

    /// 下一条核心主动说的。
    async fn event(&mut self) -> Value {
        let got = match self.said.pop_front() {
            Some(got) => got,
            None => self.read().await,
        };
        assert_eq!(got["method"], "$/event");
        got["params"].clone()
    }

    async fn apply(&mut self, text: &str) -> Result<Value, String> {
        let at = self.home.0.join("config.yaml");
        std::fs::write(&at, text).unwrap();
        let whole = json!({ "path": at, "selection": {} });
        self.ask("config.apply", json!({ "source": { "whole": whole } })).await
    }
}

const PLAN: &str = "
proxy-groups:
  - {name: 选择, type: select, proxies: [REJECT, DIRECT]}
rules:
  - MATCH,选择
";

#[tokio::test]
async fn nothing_before_the_greeting() {
    let mut ui = Ui::new("次序").await;
    assert_eq!(ui.ask("core.init", json!({ "home": "/x" })).await, Err("conflict".into()));
    assert_eq!(ui.ask("traffic.watch", json!({})).await, Err("conflict".into()));
    let far = json!({ "protocol": { "min": 2, "max": 3 } });
    assert_eq!(ui.ask("core.hello", far).await, Err("failed".into()));
    ui.greet().await;
    assert_eq!(ui.ask("config.general", json!({})).await, Err("conflict".into()));
    assert_eq!(ui.ask("别的", json!({})).await, Err("unsupported".into()));
    wire::write(&mut ui.io, br#"{"jsonrpc":"2.0","id":90,"method":"\u522b.\u7684"}"#)
        .await
        .unwrap();
    assert_eq!(ui.answer(90).await, Err("unsupported".into()));
    assert_eq!(ui.ask("proxy.select", json!({ "group": 1 })).await, Err("invalid_params".into()));
    // 界面走了，核心也结束，不算出错。
    drop(ui.io);
    assert!(timeout(Duration::from_secs(1), ui.core).await.unwrap().unwrap().is_ok());
}

/// 额度用完就停，补了接着说；取消了就不再说。
#[tokio::test]
async fn credit_and_cancel() {
    let mut ui = Ui::new("额度").await;
    ui.greet().await;
    let asked = ui.next + 1;
    let got = ui.ask("engine.state", json!({ "credit": 1 })).await.unwrap();
    assert_eq!(got["snapshot"], json!({ "state": "initialized" }));
    let sub = got["sub"].clone();
    ui.apply(PLAN).await.unwrap();
    assert_eq!(
        ui.event().await,
        json!({ "sub": sub, "seq": 1, "data": [{ "state": "configured" }] })
    );
    ui.ask("engine.start", json!({})).await.unwrap();
    // 没有额度：只回答，不主动说。
    ui.ask("core.stats", json!({})).await.unwrap();
    assert!(ui.said.is_empty());
    let credit = |n: u64| json!({ "jsonrpc": "2.0", "method": "$/credit", "params": { "sub": sub, "n": n } });
    ui.write(credit(1)).await;
    assert_eq!(ui.event().await["data"], json!([{ "state": "running" }]));
    ui.write(credit(4)).await;
    ui.write(json!({ "jsonrpc": "2.0", "method": "$/cancel", "params": { "id": asked } })).await;
    ui.ask("engine.stop", json!({})).await.unwrap();
    ui.ask("core.stats", json!({})).await.unwrap();
    assert!(ui.said.is_empty(), "{:?}", ui.said);
}

/// 一口气发来的，按先后办：选的是最后那个。别的事不用排在它们后面。
#[tokio::test]
async fn orders_are_done_in_order() {
    let mut ui = Ui::new("先后").await;
    ui.greet().await;
    ui.apply(PLAN).await.unwrap();
    let mut ids = Vec::new();
    for at in 0..20 {
        let to = if at % 2 == 0 { "DIRECT" } else { "REJECT" };
        ids.push(ui.send("proxy.select", json!({ "group": "选择", "proxy": to })).await);
    }
    for (at, id) in ids.into_iter().enumerate() {
        let got = ui.answer(id).await.unwrap();
        assert_eq!(got, json!({ "changed": true, "seq": at + 2 }));
    }
    let general = ui.ask("config.general", json!({})).await.unwrap();
    assert_eq!(general["selections"], json!({ "选择": "REJECT" }));
}

/// 换不上新的，旧的还在；从来没有过旧的，要说现在谁来都拒绝。
#[tokio::test]
async fn a_bad_config_changes_nothing() {
    let mut ui = Ui::new("坏配置").await;
    ui.greet().await;
    assert_eq!(ui.apply("proxies: [").await, Err("rejected".into()));
    ui.ask("engine.start", json!({})).await.unwrap();
    assert_eq!(ui.ask("config.general", json!({})).await.unwrap()["fellBack"], true);
    ui.apply(PLAN).await.unwrap();
    assert_eq!(ui.apply("proxies: [").await, Err("rejected".into()));
    assert_eq!(ui.apply(&PLAN.replace("MATCH", "DOMAIN")).await, Err("rejected".into()));
    // 界面已经把坏的那份写进文件了，改设置时照的还是原来那份。
    ui.ask("config.patch", json!({ "ipv6": false })).await.unwrap();
    let rules = ui.ask("rule.list", json!({})).await.unwrap();
    assert_eq!(rules["rules"], json!([{ "type": "Match", "payload": "", "target": "选择" }]));
}

/// 订阅里有不支持的线路：跳过它，说清楚哪个组少了线路、哪个组空了。
#[tokio::test]
async fn skipped_lines_are_told() {
    let mut ui = Ui::new("跳过").await;
    ui.greet().await;
    let text = "
proxies:
  - {name: 好, type: socks5, server: a.example, port: 1}
  - {name: 怪, type: snell, server: a.example, port: 1, psk: x}
  - {name: 写坏, type: vless, server: a.example, port: 1, uuid: 不是}
  - {name: 只有地址, type: trojan, server: 192.0.2.7, port: 1, password: x}
  - {name: 行, type: ss, server: a.example, port: 1, cipher: aes-128-gcm, password: x}
proxy-groups:
  - {name: 少了, type: select, proxies: [怪, 行]}
  - {name: 空了, type: url-test, proxies: [怪, DIRECT]}
rules: ['MATCH,少了']
";
    let got = ui.apply(text).await.unwrap();
    let told = got["warnings"].as_array().unwrap().iter().filter(|w| w["level"] == "warning");
    let told: Vec<_> = told
        .map(|w| (w["code"].as_str().unwrap(), w["subject"]["name"].as_str().unwrap()))
        .collect();
    assert!(told.contains(&("proxy_quarantined", "怪")), "{told:?}");
    assert!(told.contains(&("proxy_quarantined", "写坏")), "{told:?}");
    assert!(!told.iter().any(|(_, name)| *name == "只有地址"), "{told:?}");
    assert!(told.contains(&("group_members_dropped", "少了")), "{told:?}");
    assert!(told.contains(&("group_refused", "空了")), "{told:?}");
    assert_eq!(
        ui.ask("proxy.groups", json!({})).await.unwrap()["groups"][1]["all"],
        json!(["REJECT"])
    );
}

/// 界面要照着办的几种事各有固定的代码，不用去认说的是哪句话。
#[tokio::test]
async fn what_changed_has_a_code() {
    let mut ui = Ui::new("代码").await;
    ui.greet().await;
    let text = "
proxies: [{name: 行, type: trojan, server: a.example, port: 1, password: x, skip-cert-verify: true}]
proxy-groups: [{name: 连环, type: relay, proxies: [行]}]
proxy-providers:
  没网址: {type: http}
  没代理: {type: http, url: 'https://192.0.2.1/a', proxy: 没有}
  头不对: {type: http, url: 'https://192.0.2.1/b', proxy: REJECT, header: 不是}
rule-providers:
  没网址: {type: http, behavior: domain}
  没代理: {type: http, behavior: domain, url: 'https://192.0.2.1/c', proxy: 没有}
dns:
  enable: true
  nameserver: ['https://192.0.2.1/q#skip-cert-verify=true', 'tcp://192.0.2.1#没有']
rules: ['MATCH,行']
";
    let got = ui.apply(text).await.unwrap();
    let told = got["warnings"].as_array().unwrap().iter();
    let told = told.map(|w| {
        assert_eq!(w["level"], "info", "{w}");
        let text = |v: &Value| v.as_str().unwrap().to_owned();
        (text(&w["code"]), text(&w["subject"]["kind"]), text(&w["reason"]))
    });
    let mut told: Vec<_> = told.collect();
    told.sort_unstable();
    let want = [
        ("config_changed", "provider", "list_header_invalid"),
        ("group_dropped", "group", "group_type_unsupported"),
        ("proxy_list_download_refused", "provider", "list_way_missing"),
        ("proxy_list_dropped", "provider", "url_invalid"),
        ("resolver_certificate_checked", "dns", "resolver_certificate_checked"),
        ("resolver_refused", "dns", "resolver_way_missing"),
        ("rule_set_download_refused", "provider", "set_way_missing"),
        ("rule_set_dropped", "provider", "url_invalid"),
    ];
    let want = want.map(|(code, kind, why)| (code.into(), kind.into(), why.into()));
    assert_eq!(told, want, "{}", got["warnings"]);
}

/// 有一条规则不支持，别的照用，说清楚是哪一条。检查和换上说的一样。
#[tokio::test]
async fn one_unknown_rule_does_not_spoil_the_rest() {
    let mut ui = Ui::new("怪规则").await;
    ui.greet().await;
    for odd in ["DSCP,4,选择", "URL-REGEX,x,选择", "USER-AGENT,x,选择", "DOMAIN,a.example,PASS"]
    {
        let text = PLAN.replace("rules:", &format!("rules:\n  - {odd}"));
        assert_ne!(text, PLAN);
        let got = ui.apply(&text).await.unwrap_or_else(|e| panic!("{odd} {e:?}"));
        let told = got["warnings"].as_array().unwrap();
        assert!(
            told.iter().any(|w| w["message"].as_str().unwrap().contains("第 1 条规则")),
            "{odd}"
        );
    }
}

/// 自己写的直连线路选得中，界面上说的是它自己的名字。两跳的也照常列出来。
#[tokio::test]
async fn named_direct_lines_keep_their_name() {
    let mut ui = Ui::new("直连线路").await;
    ui.greet().await;
    let text = "
proxies:
  - {name: 家里, type: direct}
  - {name: 前, type: socks5, server: a.example, port: 1}
  - {name: 后, type: http, server: b.example, port: 1, dialer-proxy: 前}
proxy-groups:
  - {name: 选, type: select, proxies: [后, 家里]}
rules: ['MATCH,选']
";
    let got = ui.apply(text).await.unwrap();
    let told = got["warnings"].as_array().unwrap();
    assert!(told.iter().all(|w| w["level"] != "warning"), "{told:?}");
    for name in ["家里", "后", "家里"] {
        ui.ask("proxy.select", json!({ "group": "选", "proxy": name })).await.unwrap();
        let groups = ui.ask("proxy.groups", json!({})).await.unwrap();
        assert_eq!(groups["groups"][0]["now"], name);
        assert_eq!(groups["groups"][0]["all"], json!(["后", "家里"]));
    }
    let states = ui.ask("proxy.states", json!({})).await.unwrap();
    let names: Vec<_> = states["proxies"].as_array().unwrap().iter().map(|p| &p["name"]).collect();
    for name in ["家里", "前", "后"] {
        assert_eq!(names.iter().filter(|n| ***n == name).count(), 1, "{names:?}");
    }
}

#[tokio::test]
async fn nonsense_ends_the_talk() {
    for nonsense in [&[0xff; 8][..], b"\x02\0\0\0[]", b"\x05\0\0\0{\"id\"", b"\0\0\0\0"] {
        let mut ui = Ui::new("乱说").await;
        ui.io.write_all(nonsense).await.unwrap();
        let ended = timeout(Duration::from_secs(5), ui.core).await.unwrap().unwrap();
        assert!(matches!(ended, Err(TalkError::Wire(WireError::Garbled))), "{ended:?}");
    }
}

/// 一个现在没人用的本机端口。
fn free_port() -> u16 {
    let at = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    at.local_addr().unwrap().port()
}

/// 这个口子要不要密码：不带密码去问，`0xff` 是不让进。
async fn lets_in(port: u16) -> bool {
    use tokio::io::AsyncReadExt;
    let mut conn = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    conn.write_all(&[5, 1, 0]).await.unwrap();
    let mut got = [0; 2];
    conn.read_exact(&mut got).await.unwrap();
    got == [5, 0]
}

/// 打开局域网共享却没设密码：别的设备连不上，界面问得到为什么。设了就开。
#[tokio::test]
async fn sharing_needs_a_login() {
    let mut ui = Ui::new("共享").await;
    ui.greet().await;
    ui.apply(PLAN).await.unwrap();
    ui.ask("engine.start", json!({})).await.unwrap();
    let port = free_port();
    let set =
        |login: Value| json!({ "mixedPort": port, "allowLan": true, "authentication": login });
    let needs = async |ui: &mut Ui| {
        let now = ui.ask("config.general", json!({})).await.unwrap();
        (now["allowLan"].clone(), now["lanNeedsLogin"].clone())
    };
    // 界面没有密码可给时，每次都发空的来。
    ui.ask("config.patch", set(json!([]))).await.unwrap();
    assert_eq!(needs(&mut ui).await, (json!(true), json!(true)));
    assert!(lets_in(port).await);
    ui.ask("config.patch", set(json!(["甲:乙"]))).await.unwrap();
    assert_eq!(needs(&mut ui).await, (json!(true), json!(false)));
    assert!(!lets_in(port).await);

    // 订阅里写的共享也一样，提醒里有固定的代码。
    let text = format!("mixed-port: {port}\nallow-lan: true\n{PLAN}");
    let got = ui.apply(&text).await.unwrap();
    let codes: Vec<_> = got["warnings"].as_array().unwrap().iter().map(|w| &w["code"]).collect();
    assert!(codes.contains(&&json!("lan_needs_login")), "{codes:?}");
}

/// 界面盖上来的总密码，不能盖掉入口自己写的。
#[tokio::test]
async fn a_door_keeps_its_own_login() {
    let mut ui = Ui::new("自己的密码").await;
    ui.greet().await;
    let (main, own, plain) = (free_port(), free_port(), free_port());
    let text = format!(
        "mixed-port: {main}
listeners:
  - {{name: 自己的, type: socks, port: {own}, users: [{{username: 甲, password: 乙}}]}}
  - {{name: 没写, type: socks, port: {plain}}}
{PLAN}"
    );
    ui.apply(&text).await.unwrap();
    ui.ask("engine.start", json!({})).await.unwrap();
    assert!(lets_in(main).await && !lets_in(own).await && lets_in(plain).await);
    ui.ask("config.patch", json!({ "mixedPort": main, "authentication": [] })).await.unwrap();
    assert!(!lets_in(own).await);
    let login = json!({ "mixedPort": main, "authentication": ["丙:丁"] });
    ui.ask("config.patch", login).await.unwrap();
    assert!(!lets_in(main).await && !lets_in(own).await && !lets_in(plain).await);
}

/// 正在用的时候换成开不全的配置：不换，旧的接着用，旧连接一条都不断。
#[tokio::test]
async fn what_works_stays_when_the_next_one_does_not() {
    use tokio::io::AsyncReadExt;
    let mut ui = Ui::new("留着旧的").await;
    ui.greet().await;
    let port = free_port();
    let text = format!("mixed-port: {port}\n{PLAN}");
    ui.apply(&text).await.unwrap();
    ui.ask("engine.start", json!({})).await.unwrap();
    let mut old = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let busy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let taken = busy.local_addr().unwrap().port();

    // 改设置、换订阅，都一样。
    let refused = Err("rejected".to_owned());
    assert_eq!(ui.ask("config.patch", json!({ "mixedPort": taken })).await, refused);
    assert_eq!(ui.apply(&text.replace(&port.to_string(), &taken.to_string())).await, refused);
    let state = ui.ask("engine.state", json!({})).await.unwrap();
    let state = &state["snapshot"];
    assert!(state["state"] == "running" && state["faults"].is_null(), "{state}");
    let now = ui.ask("config.general", json!({})).await.unwrap();
    assert_eq!(now["mixedPort"], port);
    old.write_all(&[5, 1, 0]).await.unwrap();
    let mut got = [0; 2];
    old.read_exact(&mut got).await.unwrap();
    assert!(lets_in(port).await);
}

/// 检查和换上是同一套判断：检查说没问题的，换的时候不能再说有问题，提醒也一样多。
#[tokio::test]
async fn a_check_says_what_a_change_would_say() {
    let mut ui = Ui::new("同一套").await;
    ui.greet().await;
    let rules = |more: &str| format!("rules:\n{more}  - MATCH,选择\n");
    let base = |proxies: &str, groups: &str, rules: &str| {
        let pick = "  - {name: 选择, type: select, proxies: [REJECT, DIRECT]}";
        format!("proxies:\n{proxies}\nproxy-groups:\n{pick}\n{groups}\n{rules}")
    };
    let line = "  - {name: 好, type: socks5, server: a.example, port: 1}";
    let cases = [
        ("没毛病", base(line, "", &rules(""))),
        ("正则写错", base(line, "", &rules("  - 'DOMAIN-REGEX,^a(,选择'\n"))),
        ("正则里有逗号", base(line, "", &rules("  - 'DOMAIN-REGEX,^a{1,3}\\.example$,选择'\n"))),
        ("正则太大", base(line, "", &rules("  - 'DOMAIN-REGEX,^(a{1000}){1000}$,选择'\n"))),
        ("规则指着没有的线路", base(line, "", &rules("  - 'DOMAIN,a.example,没有'\n"))),
        (
            "组里没有这个成员",
            base(line, "  - {name: 二, type: select, proxies: [没有]}", &rules("")),
        ),
        (
            "组绕成圈",
            base(
                line,
                "  - {name: 二, type: select, proxies: [三]}\n  - {name: 三, type: select, proxies: [二]}",
                &rules(""),
            ),
        ),
        ("组的类型不认识", base(line, "  - {name: 二, type: 怪, proxies: [好]}", &rules(""))),
        ("线路缺字段", base("  - {name: 坏, type: vless, server: a.example}", "", &rules(""))),
        ("线路重名", base(&format!("{line}\n{line}2"), "", &rules(""))),
        (
            "域名服务器写错",
            base(line, "", &rules("")) + "dns: {enable: true, nameserver: ['https://']}\n",
        ),
        (
            "筛选写错",
            base(line, "  - {name: 二, type: select, proxies: [好], filter: '('}", &rules("")),
        ),
    ];
    for (what, text) in &cases {
        let at = ui.home.0.join("check.yaml");
        std::fs::write(&at, text).unwrap();
        let asked = ui.ask("config.validate", json!({ "profile": { "path": at } })).await.unwrap();
        let fine = asked["issues"] == json!([]);
        let changed = ui.apply(text).await;
        assert_eq!(fine, changed.is_ok(), "{what}：检查说 {asked}，换上说 {changed:?}");
        if let Ok(changed) = changed {
            assert_eq!(asked["warnings"], changed["warnings"], "{what}");
            let told = changed["warnings"].as_array().unwrap().len();
            assert_eq!(told == 0, matches!(*what, "没毛病" | "正则里有逗号"), "{what}：{changed}");
        }
    }
}

/// 界面照这张表决定哪些线路能新建：真会的一样都不能漏。
#[tokio::test]
async fn every_kind_of_line_is_listed() {
    let mut ui = Ui::new("会什么").await;
    ui.greet().await;
    let able = ui.ask("core.capabilities", json!({})).await.unwrap();
    for kind in line::KINDS {
        let name = if kind.name == "hy2" { "hysteria2" } else { kind.name };
        let listed = able["proxyTypes"].as_array().unwrap().contains(&json!(name));
        assert!(listed, "表里没有 {name}");
    }
    assert_eq!(able["features"]["ech"], true);
}
