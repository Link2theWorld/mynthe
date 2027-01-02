//! 像手机上那样用这个库：一对描述符当网卡，那一头装成手机上的别的软件。

#![cfg(unix)]
// 理由：台子要关描述符、数描述符，只有系统调用。
#![allow(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

mod rig;

use std::sync::atomic::Ordering::SeqCst;
use std::time::{Duration, Instant};

use model::Program;
use mynthe::{Core, Guard};
use rig::*;
use serde_json::{Value, json};

/// 反复造、反复收，描述符和线程都回到原样，收掉以后一声不吭。
#[test]
fn a_hundred_cores_leave_nothing_behind() {
    let _turn = turn();
    let round = || {
        let (core, far) = (Ui::start(), Far::new());
        core.up(DIRECT_ONLY);
        core.attach(&far);
        far.close();
        let quiet = core.app.clone();
        let start = Instant::now();
        drop(core);
        assert!(start.elapsed() < Duration::from_secs(1), "{:?}", start.elapsed());
        let said = quiet.said.load(SeqCst);
        std::thread::sleep(Duration::from_millis(5));
        assert_eq!(quiet.said.load(SeqCst), said, "收掉以后还在说话");
    };
    round();
    let (fds, before) = (descriptors(), threads());
    (0..100).for_each(|_| round());
    assert_eq!(descriptors(), fds);
    // 刚收掉的线程，系统要过一会儿才消掉，会差一两个。每遍漏一个的话，会多出一百个。
    assert!(threads() < before + 10, "{before} 变成 {}", threads());
}

/// 从网卡进来的：直连的、走线路的、问域名的，都对；每个往外的套接字都先保护过。
#[test]
fn everything_from_the_card_gets_where_it_should() {
    let _turn = turn();
    let (core, far, servers) = (Ui::start(), Far::new(), Servers::start());
    core.up(&servers.config());
    core.attach(&far);
    assert_eq!(core.state()["state"], "running");

    far.echo(servers.echo).unwrap();
    assert!(core.app.guarded.load(SeqCst) >= 1);

    // 走线路的：名字原样交给线路，本机不查。
    let fake = far.look_up("a.example").unwrap();
    assert!(fake.to_string().starts_with("10.117."), "{fake}");
    far.echo((fake, 80).into()).unwrap();
    assert_eq!(*servers.asked.lock().unwrap(), ["a.example:80"]);

    let now = core.ask("traffic.now", json!({})).unwrap();
    assert!(now["totalUp"].as_u64().unwrap() >= 10, "{now}");
    // 没有 IPv6 的网卡，查 IPv6 马上回“没有”。
    assert_eq!(far.look_up_v6("a.example"), None);
}

/// 没有描述符、报文一批一批交的，结果一样。
#[test]
fn packets_by_hand_work_the_same() {
    let _turn = turn();
    let (core, servers) = (Ui::start(), Servers::start());
    assert_eq!(core.core.feed([&[0x45][..]].into_iter()), None);
    core.up(&servers.config());
    let far = Far::by_hand(&core);
    far.echo(servers.echo).unwrap();
    let fake = far.look_up("a.example").unwrap();
    far.echo((fake, 80).into()).unwrap();
    assert_eq!(*servers.asked.lock().unwrap(), ["a.example:80"]);
    core.ask("card.detach", json!({})).unwrap();
    assert_eq!(core.core.feed([&[0x45][..]].into_iter()), None);
}

/// 保护不了的一个包都不许出去。
#[test]
fn what_cannot_be_guarded_never_leaves() {
    let _turn = turn();
    let (core, far, servers) = (Ui::start(), Far::new(), Servers::start());
    *core.app.guard.lock().unwrap() = Guard::Never;
    core.up(&servers.config());
    core.attach(&far);
    assert!(far.echo(servers.echo).is_err());
    let fake = far.look_up("a.example").unwrap();
    assert!(far.echo((fake, 80).into()).is_err());
    assert!(servers.asked.lock().unwrap().is_empty());
    assert_eq!(servers.reached.load(SeqCst), 0);
}

/// 配置装不上、一份都没有，网卡照收，来什么都马上拒绝，状态里写明原因。
#[test]
fn a_bad_config_refuses_everything_and_keeps_the_card() {
    let _turn = turn();
    let (core, far, servers) = (Ui::start(), Far::new(), Servers::start());
    core.greet();
    assert!(core.apply("proxies: [这不是配置").is_err());
    core.ask("engine.start", json!({})).unwrap();
    core.attach(&far);
    let state = core.state();
    assert_eq!(
        (&state["state"], &state["faults"][0]["service"]),
        (&json!("running"), &json!("config"))
    );
    let start = Instant::now();
    assert!(far.echo(servers.echo).is_err());
    assert!(far.look_up("a.example").is_none());
    assert!(start.elapsed() < Duration::from_secs(1), "要马上拒绝，不能让软件干等");
    assert_eq!((servers.reached.load(SeqCst), far.is_held()), (0, true));

    // 后来装上了好的，同一张网卡接着用。
    core.apply(&servers.config()).unwrap();
    far.echo(servers.echo).unwrap();
    let state = core.state();
    assert!(state["faults"].is_null(), "{state}");
}

/// 收网卡：回答时已经放手，该关的关了，不该关的还开着。再交一张照样用。
#[test]
fn cards_come_and_go() {
    let _turn = turn();
    let (core, servers) = (Ui::start(), Servers::start());
    core.up(&servers.config());
    for ours in [true, false, true] {
        let far = Far::new();
        core.attach_as(&far, ours);
        core.attach_as(&far, ours); // 同一张交两遍，什么都不重来。
        far.echo(servers.echo).unwrap();
        let start = Instant::now();
        core.ask("card.detach", json!({})).unwrap();
        assert!(start.elapsed() < Duration::from_secs(1));
        assert_eq!(far.is_held(), !ours);
        far.release();
    }
    core.ask("card.detach", json!({})).unwrap();
}

/// 参数写得不对，归我们关的也要关掉。
#[test]
fn a_bad_attach_still_closes_the_descriptor() {
    let _turn = turn();
    let (core, far) = (Ui::start(), Far::new());
    core.up(DIRECT_ONLY);
    let bad = json!({ "fd": far.near, "close": true, "mtu": "很大" });
    assert!(core.ask("card.attach", bad).is_err());
    assert!(!far.is_held());
}

/// 用户在系统里关掉 VPN：马上知道，状态变成失败，不空转。
#[test]
fn a_lost_card_is_told() {
    let _turn = turn();
    let (core, far) = (Ui::start(), Far::new());
    core.up(DIRECT_ONLY);
    core.attach(&far);
    far.close();
    let state = core.until(|s| s["state"] == "failed");
    assert_eq!(state["faults"][0]["reason"], "lost");
    let busy = cpu(|| std::thread::sleep(Duration::from_millis(300)));
    assert!(busy < Duration::from_millis(100), "{busy:?}");
    let again = Far::new();
    core.attach(&again);
    assert_eq!(core.state()["state"], "running");
}

/// 按包名的规则有效；问不到的时候照“不知道”办；卡住了也不拖累别的连接。
#[test]
fn rules_know_whose_connection_it_is() {
    let _turn = turn();
    let (core, far, servers) = (Ui::start(), Far::new(), Servers::start());
    let text = servers.config().replace("rules: [", "rules: ['PROCESS-NAME,com.bad.app,REJECT', ");
    core.up(&text);
    core.attach(&far);
    let who = |name: &str| {
        *core.app.owner.lock().unwrap() = Some(Program { path: name.into(), user: Some(10_123) });
    };
    who("com.good.app");
    far.echo(servers.echo).unwrap();
    who("com.bad.app");
    assert!(far.echo(servers.echo).is_err());
    let asked = core.app.asked.lock().unwrap().last().copied().unwrap();
    assert_eq!((asked.0.ip().to_string(), asked.1), ("10.117.0.1".into(), servers.echo));
}

/// 手机上系统的解析服务器只听界面说的。没说之前一律查不了，不去叫系统的解析函数。
#[test]
fn system_resolvers_come_from_the_app() {
    let _turn = turn();
    let (core, far, servers) = (Ui::start(), Far::new(), Servers::start());
    core.up("dns: {enable: true, nameserver: [system]}\n\
         rules: ['DOMAIN,b.example,DIRECT', 'MATCH,REJECT']\n");
    core.attach(&far);
    assert_eq!(far.look_up("b.example"), None);
    let wifi = json!({ "kind": "wifi", "id": "1", "resolvers": [servers.names.to_string()] });
    core.ask("network.update", wifi).unwrap();
    assert_eq!(far.look_up("b.example"), Some([127, 0, 0, 1].into()));
}

/// 没有网的时候新连接马上失败，有网了马上能用。只换了解析服务器的不断开任何连接。
#[test]
fn networks_come_and_go() {
    let _turn = turn();
    let (core, far, servers) = (Ui::start(), Far::new(), Servers::start());
    core.up(&servers.config());
    core.attach(&far);
    let told = |kind: &str, id: &str, at: &str| {
        let net = json!({ "kind": kind, "id": id, "resolvers": [at] });
        core.ask("network.update", net).unwrap();
    };
    told("wifi", "1", "192.0.2.1:53");
    let mut open = far.connect(servers.echo).unwrap();
    told("wifi", "1", "192.0.2.2:53");
    std::thread::sleep(Duration::from_millis(3500));
    far.say_on(&mut open).unwrap();
    told("none", "", "");
    let start = Instant::now();
    assert!(far.echo(servers.echo).is_err());
    assert!(start.elapsed() < Duration::from_secs(1));
    told("cellular", "2", "192.0.2.3");
    far.echo(servers.echo).unwrap();
}

/// 听不懂的话回一句出错，核心接着用。
#[test]
fn nonsense_does_not_stop_the_core() {
    let _turn = turn();
    let core = Ui::start();
    core.core.tell(b"{{{").unwrap();
    assert!(core.hear()["error"].is_object());
    core.greet();
    let hello: Value = core.ask("core.capabilities", json!({})).unwrap();
    assert_eq!(hello["implementation"], "mynthe");
    assert!(core.core.tell(&[]).is_ok());
    let _: &Core = &core.core;
}

/// 收包的那段出了意外：状态变成失败，网卡不还，一个包也不放出去。重新交一张就好。
#[cfg(feature = "drill")]
#[test]
fn an_inner_failure_keeps_the_card() {
    let _turn = turn();
    let (core, far, servers) = (Ui::start(), Far::new(), Servers::start());
    core.up(&servers.config());
    core.attach(&far);
    far.echo(servers.echo).unwrap();
    let reached = servers.reached.load(SeqCst);
    core.ask("drill.fail", json!({})).unwrap();
    core.until(|s| s["state"] == "failed");
    assert!(far.is_held());
    assert!(far.echo(servers.echo).is_err());
    assert_eq!(servers.reached.load(SeqCst), reached);
    let again = Far::new();
    core.attach(&again);
    again.echo(servers.echo).unwrap();
}
