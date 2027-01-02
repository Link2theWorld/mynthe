//! 真的按规则走：命中哪条去哪里，规则集没取到时绝不直连。

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use model::Dest;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::task::JoinSet;
use tokio::time::{Instant, timeout};

use super::{packets, rig::*};

/// 一份还没取到的规则集，它本来可能说走线路。
const MISSING: &str = "[[set]]\nname=\"名单\"\nkind=\"addresses\"\nformat=\"text\"\n\
                       path=\"/没有这个文件夹/名单.txt\"\n\
                       [[rule]]\nwhen={set=[\"名单\"]}\nto={line=\"通\"}\n";

/// 手选了直连的组。
const DIRECT_GROUP: &str = "[[group]]\nname=\"组\"\nhow=\"pick\"\npicked=\"direct\"\n\
                            members=[\"direct\", {line=\"通\"}]\n";

#[tokio::test]
async fn the_first_rule_that_fits_decides() {
    let rules = "[[rule]]\nwhen={address=[\"127.0.0.0/8\"]}\nto=\"direct\"\n\
                 [[rule]]\nwhen={address=[\"192.0.2.0/24\"]}\nto={line=\"通\"}\n\
                 [[rule]]\nwhen={address=[\"198.51.100.0/24\"]}\nto=\"refuse\"\n";
    let (engine, dial) = engine(rules).await;
    let (target, direct) = target().await;
    for (to, good, went_direct) in
        [(target, true, 1), (far(1), true, 1), (other(1), false, 1), (third(1), false, 1)]
    {
        let (_conn, answer) = ask(&engine, 1, to).await;
        assert_eq!(answer[1] == 0, good, "{to}");
        assert_eq!(dial.0.load(Ordering::SeqCst), went_direct, "{to}");
    }
    assert!(direct.load(Ordering::SeqCst) <= 1);
    engine.stop().await;
}

#[tokio::test]
async fn a_missing_set_never_ends_in_a_direct_connection() {
    let (target, direct) = target().await;
    let always = "[[rule]]\nwhen=\"always\"\nto=";
    for (rest, good) in [
        (format!("{always}\"direct\""), false),
        (format!("{always}{{group=\"组\"}}\n{DIRECT_GROUP}"), false),
        // 后面说走线路，不会漏，照走。
        (format!("{always}{{line=\"二\"}}"), true),
        (
            format!(
                "{always}{{group=\"组\"}}\n{}",
                DIRECT_GROUP.replace("picked=\"direct\"", "picked={line=\"通\"}")
            ),
            true,
        ),
    ] {
        let (engine, dial) = engine(&(MISSING.to_owned() + &rest)).await;
        let (_conn, answer) = ask(&engine, 1, target).await;
        assert_eq!(answer[1] == 0, good, "{rest}");
        assert_eq!(dial.0.load(Ordering::SeqCst), 0, "{rest}");
        engine.stop().await;
    }
    assert_eq!(direct.load(Ordering::SeqCst), 0);
}

/// 取规则集自己也绝不偷偷直连：没写走哪里就照规则；规则正等着这一份时，走那条规则要走的线路。
#[tokio::test]
async fn fetching_a_set_never_goes_direct_on_its_own() {
    let set = |via: &str| {
        MISSING
            .replace(
                "\n[[rule]]",
                &format!("\nupdate={{url=\"http://sets.example/x\"{via}}}\n[[rule]]"),
            )
            .replace("line=\"通\"", "line=\"750\"")
            + "[[rule]]\nwhen=\"always\"\nto=\"direct\"\n\
               [[line]]\nname=\"750\"\nkind=\"switch\"\nserver=\"a.example\"\nport=750\n"
    };
    switch(750, Some(1));
    for (via, told) in [("", "对方回了 204"), (", via=\"refuse\"", "规则写明要拒绝")] {
        let (engine, dial) = engine(&set(via)).await;
        let failed = engine.update_set("名单").await.unwrap_err().to_string();
        assert!(failed.contains(told), "{failed}");
        assert_eq!(dial.0.load(Ordering::SeqCst), 0);
        engine.stop().await;
    }
}

/// 走着线路的连接，组改选直连时要断开，不许悄悄换成直连。
#[tokio::test]
async fn picking_direct_while_a_set_is_missing_cuts_the_connection() {
    use model::Aim;
    use tokio::io::AsyncReadExt;
    let group = DIRECT_GROUP.replace("picked=\"direct\"", "picked={line=\"通\"}");
    let text = format!("{MISSING}[[rule]]\nwhen=\"always\"\nto={{group=\"组\"}}\n{group}");
    let (engine, dial) = engine(&text).await;
    let (mut conn, answer) = ask(&engine, 1, far(1)).await;
    assert_eq!(answer[1], 0);
    engine.pick("组", &Aim::Direct).await.unwrap();
    assert!(matches!(conn.read(&mut [0; 1]).await, Ok(0) | Err(_)));
    assert_ne!(ask(&engine, 1, far(1)).await.1[1], 0);
    assert_eq!(dial.0.load(Ordering::SeqCst), 0);
    engine.stop().await;
}

/// 看地址的规则要先查域名。解析服务器在线路那一头时，很多个问题合用一条通道，一次直连都没有。
#[tokio::test]
async fn names_are_looked_up_through_the_line_when_a_rule_needs_it() {
    let text = "[[line]]\nname=\"查\"\nkind=\"resolving\"\nserver=\"192.0.2.3\"\nport=1\n\
                [[line]]\nname=\"平\"\nkind=\"flat\"\nserver=\"192.0.2.4\"\nport=1\n\
                [names]\nask=[\"甲\"]\n\
                [[names.server]]\nname=\"甲\"\naddress=\"udp://192.0.2.53\"\nvia={line=\"查\"}\n\
                [[rule]]\nwhen={name=[\"no.example\"]}\nto=\"refuse\"\n\
                [[rule]]\nwhen={name=[\"flat.example\"]}\nto={line=\"平\"}\n\
                [[rule]]\nwhen={address=[\"192.0.2.7/32\"]}\nto={line=\"通\"}\nlook_up=true\n\
                [[rule]]\nwhen=\"always\"\nto=\"direct\"\n";
    let (engine, dial) = engine(text).await;
    let engine = Arc::new(engine);
    let mut asks = JoinSet::new();
    for n in 0..50 {
        let engine = engine.clone();
        asks.spawn(async move { ask_name(&engine, &format!("n{n}.example")).await });
    }
    assert!(asks.join_all().await.iter().all(|good| *good));
    assert!(!ask_name(&engine, "no.example").await);
    for n in 100..120 {
        assert!(ask_name(&engine, &format!("n{n}.example")).await);
    }
    // 线路那头不会查域名的，也用同一批解析服务器查好再给它，不问别人。
    assert!(ask_name(&engine, "flat.example").await);
    let (_control, app) = packets::open(&engine).await;
    let packed = |to: &str| intake::pack(&Dest::parse(to).unwrap(), b"hi");
    app.send(&packed("flat.example:53")).await.unwrap();
    let mut buf = [0; 99];
    let n = timeout(Duration::from_secs(2), app.recv(&mut buf)).await.unwrap().unwrap();
    assert_eq!(&buf[..n], packed("192.0.2.7:53"));
    assert_eq!((CHANNELS.load(Ordering::SeqCst), dial.0.load(Ordering::SeqCst)), (1, 0));
    engine.stop().await;
}

/// 换了网络，查域名用的通道马上换新的；没人说换了、通道自己没了回音的，也很快换新的。
#[tokio::test]
async fn name_lookups_recover_when_the_channel_goes_quiet() {
    let text = "[[line]]\nname=\"查\"\nkind=\"fading\"\nserver=\"192.0.2.3\"\nport=1\n\
                [names]\nask=[\"甲\"]\n\
                [[names.server]]\nname=\"甲\"\naddress=\"udp://192.0.2.53\"\nvia={line=\"查\"}\n\
                [[rule]]\nwhen={address=[\"192.0.2.7/32\"]}\nto={line=\"通\"}\nlook_up=true\n";
    let (engine, _) = engine(text).await;
    assert!(ask_name(&engine, "a.example").await);
    engine.hub.moved(true);
    let start = Instant::now();
    assert!(ask_name(&engine, "b.example").await);
    assert!(start.elapsed() < Duration::from_millis(500), "换了网络就不该再用旧通道");
    // 正等着回答时换网络：马上从头再问，不用等。
    let (found, ()) = tokio::join!(ask_name(&engine, "c.example"), async {
        tokio::time::sleep(Duration::from_millis(100)).await;
        engine.hub.moved(true);
    });
    assert!(found && start.elapsed() < Duration::from_millis(900));
    assert!(ask_name(&engine, "d.example").await, "没人说换了，自己也要发现");
    engine.stop().await;
}

fn far(port: u16) -> std::net::SocketAddr {
    ([192, 0, 2, 1], port).into()
}

fn other(port: u16) -> std::net::SocketAddr {
    ([198, 51, 100, 1], port).into()
}

fn third(port: u16) -> std::net::SocketAddr {
    ([203, 0, 113, 1], port).into()
}

/// 一个说过“你好”的 TLS 客户端，写着要去哪个域名。
fn client_hello(name: &str) -> Vec<u8> {
    let long = |n: usize| (n as u16).to_be_bytes();
    let mut list = vec![0];
    list.extend(long(name.len()));
    list.extend(name.bytes());
    let sni = [&[0, 0][..], &long(list.len() + 2), &long(list.len()), &list].concat();
    let fixed = [&[3, 3][..], &[7; 32], &[0, 0, 2, 0x13, 1, 1, 0], &long(sni.len()), &sni].concat();
    let body = [&[1, 0][..], &long(fixed.len()), &fixed].concat();
    [&[22, 3, 1][..], &long(body.len()), &body].concat()
}

/// 程序自己带着地址来连，规则里写的却是域名：开了“听一听”才认得出来，连的还是原来的地址。
#[tokio::test]
async fn names_are_overheard_when_asked_to() {
    let rules = "[[rule]]\nwhen={suffix=[\"example\"]}\nto={line=\"通\"}\n";
    let site = "203.0.113.5:443".parse().unwrap();
    let hello = client_hello("www.site.example");
    let (off, dial) = engine(rules).await;
    assert_ne!(ask(&off, 1, site).await.1[1], 0, "没开就认不出来，没有规则，拒绝");
    off.stop().await;

    let (on, _) = engine(&format!("[peek]\n{rules}")).await;
    let (mut conn, answer) = ask(&on, 1, site).await;
    assert_eq!(answer[1], 0);
    // 分两次说，中间停一下，也要认得出来；听到的要原样转过去。
    conn.write_all(&hello[..20]).await.unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;
    conn.write_all(&hello[20..]).await.unwrap();
    let mut back = vec![0; hello.len()];
    conn.read_exact(&mut back).await.unwrap();
    assert_eq!(back, hello);
    let flow = on.flows().remove(0);
    assert_eq!(flow.seen().name().to_string(), "www.site.example");
    assert_eq!(flow.seen().host.ip(), Some(site.ip()));
    // 说的不是写着的域名，或者一直不开口：照旧没有规则，断开。
    for words in [client_hello("site.test"), Vec::new()] {
        let (mut conn, _) = ask(&on, 1, site).await;
        conn.write_all(&words).await.unwrap();
        assert!(matches!(conn.read(&mut [0; 8]).await, Ok(0) | Err(_)));
    }
    assert_eq!(dial.0.load(Ordering::SeqCst), 0);
    on.stop().await;
}

/// 口子自己写了去处的，不看规则，也不看总去向。
#[tokio::test]
async fn a_gate_with_its_own_way_ignores_everything_else() {
    let gate = |to: &str| format!("[[listen]]\naddress=\"127.0.0.1:0\"\nto={to}\n");
    let (target, _) = target().await;
    for (to, all, good, went_direct) in [
        ("{line=\"通\"}", "\"refuse\"", true, 0),
        ("\"refuse\"", "\"direct\"", false, 0),
        ("{line=\"断\"}", "\"direct\"", false, 0),
        ("\"direct\"", "{line=\"断\"}", true, 1),
    ] {
        let always = format!("[[rule]]\nwhen=\"always\"\nto={all}\n");
        for rest in [format!("[send]\nall={all}\n"), always] {
            let (engine, dial) = engine(&format!("{}{rest}", gate(to))).await;
            let (_conn, answer) = ask(&engine, 1, target).await;
            assert_eq!(answer[1] == 0, good, "{to} {rest}");
            assert_eq!(dial.0.load(Ordering::SeqCst), went_direct, "{to} {rest}");
            engine.stop().await;
        }
    }
}
