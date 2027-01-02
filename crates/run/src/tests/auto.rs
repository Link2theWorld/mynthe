//! 自动挑的组：先测再用，不通就换，都不通就拒绝，绝不直连。

use std::sync::atomic::Ordering;
use std::time::Duration;

use model::Aim;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::{Instant, sleep};

use super::rig::*;
use crate::engine::Engine;

/// 一组两条：编号 `first` 和 `first + 1`。直连也在订阅里，但不在组里。
fn group(how: &str, first: u16) -> String {
    let line = |n: u16| {
        format!("[[line]]\nname=\"{n}\"\nkind=\"switch\"\nserver=\"a.example\"\nport={n}\n")
    };
    let (a, b) = (first, first + 1);
    format!(
        "[send]\nall = {{group=\"组\"}}\n[[group]]\nname=\"组\"\nhow={how}\n\
         members=[{{line=\"{a}\"}}, {{line=\"{b}\"}}]\n\
         [group.probe]\nurl=\"http://probe.example/\"\ntimeout_ms=1000\n{}{}",
        line(a),
        line(b)
    )
}

/// 发一个请求，看是哪条线路回的。被拒绝就是空的。
async fn who(engine: &Engine) -> Option<u16> {
    let (mut conn, answer) = ask(engine, 1, "192.0.2.1:80".parse().unwrap()).await;
    if answer[1] != 0 {
        return None;
    }
    conn.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
    let mut got = [0; 31];
    conn.read_exact(&mut got).await.unwrap();
    std::str::from_utf8(&got[25..30]).ok()?.trim().parse().ok()
}

#[tokio::test]
async fn the_fastest_is_found_and_kept() {
    switch(100, Some(120));
    switch(101, Some(5));
    let (engine, dial) = engine(&group("{fastest={margin_ms=20}}", 100)).await;
    // 头一条连接来的时候谁都没测过：等第一个结果，不乱猜。
    assert_eq!(who(&engine).await, Some(101));
    sleep(Duration::from_millis(400)).await;
    let view = engine.groups().remove(0);
    assert_eq!(view.now, Some(Aim::Line("101".into())));
    assert!(view.members.iter().all(|m| m.history.len() == 1));
    assert_eq!(dial.0.load(Ordering::SeqCst), 0);
    engine.stop().await;
}

/// 正用着的线路断了：同一条连接马上换一条，程序看不出来。
#[tokio::test]
async fn a_dead_line_is_replaced_within_the_same_connection() {
    for how in ["\"first\"", "{fastest={}}", "{spread=\"site\"}"] {
        switch(110, Some(1));
        switch(111, None);
        let (engine, _) = engine(&group(how, 110)).await;
        assert_eq!(who(&engine).await, Some(110), "{how}");
        switch(111, Some(1));
        engine.test_group("组").unwrap();
        sleep(Duration::from_millis(200)).await;
        switch(110, None);
        assert_eq!(who(&engine).await, Some(111), "{how}");
        engine.stop().await;
    }
}

#[tokio::test]
async fn all_down_means_refused_until_one_is_back() {
    switch(120, None);
    switch(121, None);
    let (engine, dial) = engine(&group("{fastest={}}", 120)).await;
    let start = Instant::now();
    assert_eq!(who(&engine).await, None);
    assert!(start.elapsed() < Duration::from_secs(1));
    // 刚测过都不通，接着来的马上拒绝，不再一遍遍地测。
    assert_eq!(who(&engine).await, None);
    assert!(engine.groups()[0].members.iter().all(|m| m.history.len() == 1));
    switch(121, Some(1));
    sleep(Duration::from_millis(5100)).await;
    assert_eq!(who(&engine).await, Some(121));
    assert_eq!(dial.0.load(Ordering::SeqCst), 0);
    engine.stop().await;
}

/// 有的网站答完一次就断开。第二次没问成，不能把通的线路当成不通。
#[tokio::test]
async fn a_site_that_answers_only_once_still_counts() {
    switch(190, Some(1));
    switch(191, Some(1));
    let text = group("\"first\"", 190).replace("kind=\"switch\"", "kind=\"once\"");
    let (engine, _) = engine(&text).await;
    assert_eq!(who(&engine).await, Some(190));
    assert!(engine.groups()[0].members[0].history.iter().all(|s| s.delay.is_some()));
    engine.stop().await;
}

/// 一开起来就自己测，不等有人来用；没开口子的只是放着，什么都不测。
#[tokio::test]
async fn groups_are_tested_as_soon_as_the_core_is_in_use() {
    switch(140, Some(1));
    switch(141, Some(60));
    let tested = |engine: &Engine| {
        engine.groups()[0].members.iter().filter(|m| !m.history.is_empty()).count()
    };
    let text = group("{fastest={}}", 140);
    let (engine, _) = engine(&text).await;
    sleep(Duration::from_millis(500)).await;
    assert_eq!(tested(&engine), 2);
    engine.stop().await;
    let idle = plan(&text.replace("组", "闲").replace("http://probe", "http://other"));
    let idle = model::Plan { listen: Vec::new(), ..idle };
    let (engine, _) = super::rig::engine(&text).await;
    engine.apply(idle).await.unwrap();
    sleep(Duration::from_millis(300)).await;
    assert_eq!(tested(&engine), 0);
    engine.stop().await;
}

/// 测速迟迟没有结果：先拿一条顶着用，不让程序干等。
#[tokio::test]
async fn nobody_waits_long_for_the_first_test() {
    switch(150, Some(900));
    switch(151, Some(900));
    let text = group("{fastest={}}", 150).replace("timeout_ms=1000", "timeout_ms=9000");
    let (engine, _) = engine(&text).await;
    let began = Instant::now();
    let (_conn, answer) = ask(&engine, 1, "192.0.2.1:80".parse().unwrap()).await;
    assert_eq!(answer[1], 0);
    let took = began.elapsed();
    assert!(took > Duration::from_millis(900) && took < Duration::from_millis(1500), "{took:?}");
    assert_eq!(engine.groups()[0].now, Some(Aim::Line("150".into())));
    engine.stop().await;
}
