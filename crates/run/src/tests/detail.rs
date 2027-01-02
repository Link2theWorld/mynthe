//! 连接详情：每一步各用了多久，真正连的是哪里，走了多少。

use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

use super::rig::*;
use crate::flows::{Change, Flow, Moved};

/// 走自己服务器的线路：第一条真去连，后面的共用它。
fn hop(server: u16) -> String {
    format!(
        "[[line]]\nname=\"真\"\nkind=\"hop\"\nserver=\"127.0.0.1\"\nport={server}\n\
         [send]\nall = {{line=\"真\"}}\n"
    )
}

async fn next(rx: &mut tokio::sync::broadcast::Receiver<Change>) -> std::sync::Arc<Flow> {
    loop {
        let change = timeout(Duration::from_secs(5), rx.recv()).await.unwrap().unwrap();
        if let Change::Opened(flow) | Change::Failed(flow) = change {
            return flow;
        }
    }
}

#[tokio::test]
async fn a_line_tells_where_it_really_went_and_how_long_each_step_took() {
    let (server, _) = target().await;
    let (engine, _) = engine(&hop(server.port())).await;
    let mut changes = engine.watch_flows();
    let (_conn, answer) = ask(&engine, 1, "192.0.2.1:80".parse().unwrap()).await;
    assert_eq!(answer[1], 0);
    let flow = next(&mut changes).await;
    assert_eq!(flow.remote(), Some(server.ip()));
    let timing = flow.timing();
    let connect = timing.connect.expect("连上用了多久要记");
    assert!(timing.dial_start.unwrap() <= connect.from && connect.from <= connect.to);
    assert!(connect.to <= timing.dial_end.unwrap());
    // 没有加密，也没查过域名：不许编一个出来。
    assert_eq!((timing.secure, timing.names, timing.asked), (None, None, None));
    engine.stop().await;
}

#[tokio::test]
async fn a_looked_up_name_is_timed_and_numbered() {
    let (server, _) = target().await;
    let plan = "[send]\nall = \"direct\"\n[names]\nask=[\"甲\"]\n\
                [[names.server]]\nname=\"甲\"\naddress=\"udp://127.0.0.1:1\"\nvia=\"refuse\"\n\
                [names.fixed]\n\"here.example\" = [\"127.0.0.1\"]\n";
    let (engine, _) = engine(plan).await;
    let (mut changes, mut asked) = (engine.watch_flows(), engine.watch_names());
    assert!(ask_at(&engine, "here.example", server.port()).await);
    let flow = next(&mut changes).await;
    let seen = timeout(Duration::from_secs(5), asked.recv()).await.unwrap().unwrap();
    assert_eq!((&*seen.name, flow.timing().asked), ("here.example", Some(seen.id)));
    assert!(flow.timing().names.is_some_and(|n| n.from <= n.to));
    assert_eq!(flow.remote(), Some(server.ip()));
    engine.stop().await;
}

/// 还没关的连接也能随时记账，合起来不多不少。
#[tokio::test]
async fn open_connections_can_be_billed_over_and_over() {
    let (engine, _) = engine("[send]\nall = {line=\"通\"}").await;
    let (mut conn, _) = ask(&engine, 1, "192.0.2.1:80".parse().unwrap()).await;
    let mut sum = Moved::default();
    for n in 1..=3u64 {
        conn.write_all(&[7; 1000]).await.unwrap();
        conn.read_exact(&mut [0; 1000]).await.unwrap();
        let flow = engine.flows().pop().unwrap();
        sum += flow.bill();
        assert_eq!(sum, Moved { up: 1000 * n, down: 1000 * n });
        assert_eq!(flow.bill(), Moved::default());
    }
    engine.stop().await;
}
