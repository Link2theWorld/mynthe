//! 程序 ping 一个地址：有真的结果才回，别的一律不回，也绝不因此直连。

use std::io::ErrorKind::PermissionDenied;
use std::net::IpAddr;
use std::sync::atomic::Ordering;
use std::time::Duration;

use line::{Ask, Dial, Pong};
use stack::Stack;
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep, timeout};

use super::rig::*;
use super::whole::Computer;

/// 域名给假地址。`.example` 和几段地址走编号 `line` 的线路，几段拒绝，几段直连，别的都没有规则。
fn rules(line: u16) -> String {
    format!(
        "[names]\nask=[\"甲\"]\n[names.fake]\nv4=\"198.18.128.0/17\"\n\
         [[names.server]]\nname=\"甲\"\naddress=\"udp://192.0.2.53\"\nvia=\"direct\"\n\
         [[rule]]\nwhen={{suffix=[\"example\"]}}\nto={{group=\"组\"}}\n\
         [[rule]]\nwhen={{address=[\"8.8.8.0/24\", \"10.0.0.0/8\", \"203.0.113.0/24\"]}}\nto={{group=\"组\"}}\n\
         [[rule]]\nwhen={{address=[\"8.8.4.0/24\"]}}\nto=\"refuse\"\n\
         [[rule]]\nwhen={{address=[\"127.0.0.0/8\", \"192.0.2.0/24\", \"240.0.0.0/8\"]}}\nto=\"direct\"\n\
         [[group]]\nname=\"组\"\nhow=\"pick\"\npicked={{line=\"{line}\"}}\nmembers=[{{line=\"{line}\"}}]\n\
         [group.probe]\nurl=\"http://probe.example/\"\ntimeout_ms=1000\n\
         [[line]]\nname=\"{line}\"\nkind=\"switch\"\nserver=\"a.example\"\nport={line}\n"
    )
}

fn what(hops: u8, seq: u16) -> Ask {
    Ask { hops, seq, data: (0..56).collect::<Vec<u8>>().into() }
}

/// 回音和等了多久。一秒半还没有就当没有。
async fn ping(computer: &Computer, to: IpAddr, ask: &Ask) -> Option<(Pong, Duration)> {
    let start = Instant::now();
    let pong = timeout(Duration::from_millis(1500), computer.0.ping(to, ask)).await;
    Some((pong.ok()?.ok()?, start.elapsed()))
}

async fn answered(stack: &Stack, to: IpAddr, seq: u16) -> bool {
    timeout(Duration::from_secs(1), stack.ping(to, &what(64, seq))).await.is_ok_and(|p| p.is_ok())
}

/// 走线路的：线路来回一趟要多久，就多久才回；断了就不回，好了又回。
#[tokio::test]
async fn a_line_answers_as_fast_as_it_really_is() {
    switch(700, Some(80));
    let (engine, dial) = engine(&rules(700)).await;
    let computer = Computer::plug(&engine);
    let site = computer.look_up("site.example").await;
    let (first, _) = ping(&computer, site, &what(64, 1)).await.unwrap();
    assert_eq!(first.data, what(64, 1).data);
    let far = 64 - first.hops.unwrap();
    assert!((7..=18).contains(&far), "回音要像从远处来的：{far}");
    for speed in [80, 200, 30] {
        switch(700, Some(speed));
        sleep(Duration::from_millis(600)).await;
        let (again, took) = ping(&computer, site, &what(64, 2)).await.unwrap();
        assert_eq!(again.hops, first.hops, "同一个地方每次都要一样远");
        let speed = Duration::from_millis(speed);
        assert!(took >= speed && took < speed + Duration::from_millis(150), "{speed:?} {took:?}");
    }
    // 查路由的：过不了那么多个路由器，就到不了。
    assert!(ping(&computer, site, &what(1, 3)).await.is_none());
    assert!(ping(&computer, site, &what(far, 4)).await.is_none());
    assert!(ping(&computer, site, &what(far + 1, 5)).await.is_some());

    switch(700, None);
    sleep(Duration::from_millis(600)).await;
    assert!(ping(&computer, site, &what(64, 6)).await.is_none(), "线路断了");
    switch(700, Some(10));
    sleep(Duration::from_millis(600)).await;
    assert!(ping(&computer, site, &what(64, 7)).await.is_some(), "线路好了");
    assert_eq!(dial.0.load(Ordering::SeqCst), 0);
    engine.stop().await;
}

/// 该不回的都不回：没有规则、写明拒绝、没给出去的假地址、不会有人的地址、线路够不着的内网。
/// 只有我们自己网卡上的地址马上回。
#[tokio::test]
async fn silence_where_nobody_would_answer() {
    switch(710, Some(1));
    let (engine, dial) = engine(&rules(710)).await;
    let computer = Computer::plug(&engine);
    // 一起等，不用一个一个等满时间。
    let mut all = JoinSet::new();
    for to in [
        "9.9.9.9",
        "8.8.4.4",
        "198.18.200.200",
        "203.0.113.5",
        "10.1.2.3",
        "192.0.2.1",
        "240.0.0.1",
        "0.1.2.3",
    ] {
        let stack = computer.0.clone();
        all.spawn(async move { (to, answered(&stack, to.parse().unwrap(), 1).await) });
    }
    for (to, answered) in all.join_all().await {
        assert!(!answered, "{to}");
    }
    assert_eq!(dial.0.load(Ordering::SeqCst), 0, "不许偷偷直连");

    let (own, took) = ping(&computer, [198, 18, 0, 1].into(), &what(1, 2)).await.unwrap();
    assert_eq!((own.hops, own.data), (Some(64), what(1, 2).data));
    assert!(took < Duration::from_millis(50));
    assert!(ping(&computer, [8, 8, 8, 8].into(), &what(64, 3)).await.is_some(), "线路是通的");
    engine.stop().await;
}

/// 直连的真去 ping。
#[tokio::test]
async fn direct_ones_are_really_asked() {
    let here = [127, 0, 0, 1].into();
    // 有的 Linux 不让普通用户 ping，那就没得试。
    if outlet().ping(here, &what(64, 8)).await.is_err_and(|e| e.kind() == PermissionDenied) {
        return;
    }
    let (engine, dial) = engine(&rules(720)).await;
    let computer = Computer::plug(&engine);
    let (pong, _) = ping(&computer, here, &what(64, 9)).await.unwrap();
    assert_eq!(pong.data, what(64, 9).data);
    assert_eq!(dial.0.load(Ordering::SeqCst), 1);
    engine.stop().await;
}

/// 规则要看程序，ping 又查不出是谁：可能本来该走线路，绝不因此直连。
#[tokio::test]
async fn an_unknown_program_never_goes_direct() {
    let guard = "[[rule]]\nwhen={program=[\"ping\"]}\nto={line=\"通\"}\n";
    let (engine, dial) = engine(&format!("{guard}{}", rules(730))).await;
    let computer = Computer::plug(&engine);
    assert!(ping(&computer, [127, 0, 0, 1].into(), &what(64, 1)).await.is_none());
    assert_eq!(dial.0.load(Ordering::SeqCst), 0);
    engine.stop().await;
}

/// 一下子来很多：合起来量，不一个一个排队；太多的丢掉，新来的连接照样连得上。
#[tokio::test]
async fn a_flood_is_merged_and_bounded() {
    switch(740, Some(100));
    let (engine, _) = engine(&rules(740)).await;
    let computer = Computer::plug(&engine);
    assert!(ping(&computer, [8, 8, 8, 8].into(), &what(64, 0)).await.is_some());
    sleep(Duration::from_millis(600)).await;
    let (mut all, start) = (JoinSet::new(), Instant::now());
    for seq in 0..400 {
        let stack = computer.0.clone();
        let to = [8, 8, 8, (seq % 250) as u8].into();
        all.spawn(async move { answered(&stack, to, seq).await });
    }
    let site = computer.look_up("site.example").await;
    computer.0.connect((site, 80).into()).await.unwrap();
    assert!(start.elapsed() < Duration::from_millis(500));
    let answered = all.join_all().await.into_iter().filter(|a| *a).count();
    assert!((200..=256).contains(&answered), "{answered}");
    engine.stop().await;
}
