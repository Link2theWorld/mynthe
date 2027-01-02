//! 网页接口长连接流、WebSocket 和生命周期测试。

use std::net::SocketAddr;
use std::time::Duration;

use futures_util::StreamExt;
use model::{Aim, Draft, FORMAT, Group, How, Listen, Rule, Secret, Send, WebSpec, When};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use tokio_tungstenite::client_async;
use tokio_tungstenite::tungstenite::Message;

use super::{
    TOKEN, auth_request, draft_with_web, echo_server, open_desk, pct_encode, request, web_spec,
};

async fn ws_connect(addr: SocketAddr, path: &str) -> tokio_tungstenite::WebSocketStream<TcpStream> {
    let tcp = TcpStream::connect(addr).await.unwrap();
    let uri = format!("ws://{addr}{path}");
    let (ws, resp) =
        timeout(Duration::from_secs(5), client_async(uri, tcp)).await.unwrap().unwrap();
    assert_eq!(resp.status().as_u16(), 101);
    ws
}

async fn next_ws_json(ws: &mut tokio_tungstenite::WebSocketStream<TcpStream>) -> Value {
    loop {
        let msg = timeout(Duration::from_secs(5), ws.next()).await.unwrap().unwrap().unwrap();
        if let Message::Text(text) = msg {
            return serde_json::from_str(&text).unwrap();
        }
    }
}

#[tokio::test]
async fn websocket_connections_and_traffic_live_updates() {
    let desk = open_desk().await;
    let target = echo_server().await;
    let draft = Draft {
        format: FORMAT,
        send: Send::Rules,
        listen: vec![Listen {
            name: "混合".into(),
            address: "127.0.0.1:0".parse().unwrap(),
            open: false,
            users: Vec::new(),
            to: None,
        }],
        group: vec![Group {
            name: "代理".into(),
            how: How::Pick,
            picked: Some(Aim::Direct),
            members: vec![Aim::Direct],
            probe: None,
        }],
        rule: vec![Rule { when: When::Always, to: Aim::Group("代理".into()), look_up: false }],
        ..Draft::default()
    };
    desk.apply(draft_with_web(draft, web_spec(vec![], None))).await.unwrap();
    let web_addr = desk.web_address().unwrap();
    let proxy_addr = desk.engine().addresses()[0];
    let q = pct_encode(TOKEN);

    // 建一条经代理走通的连接并收发 6 字节。
    let mut proxy_conn = TcpStream::connect(proxy_addr).await.unwrap();
    proxy_conn.write_all(format!("CONNECT {target} HTTP/1.1\r\n\r\n").as_bytes()).await.unwrap();
    let mut head = [0u8; 39];
    proxy_conn.read_exact(&mut head).await.unwrap();
    proxy_conn.write_all(b"abcdef").await.unwrap();
    let mut back = [0u8; 6];
    proxy_conn.read_exact(&mut back).await.unwrap();

    // WebSocket 看 `/connections?token=...`：能看到活跃连接和反向 chains。
    let mut ws_conn = ws_connect(web_addr, &format!("/connections?token={q}&interval=200")).await;
    let snap = next_ws_json(&mut ws_conn).await;
    assert_eq!(snap["connections"].as_array().unwrap().len(), 1);
    assert_eq!(snap["connections"][0]["chains"], json!(["DIRECT", "代理"]));
    assert_eq!(snap["uploadTotal"], json!(6));
    assert_eq!(snap["downloadTotal"], json!(6));

    // WebSocket 看 `/traffic?token=...`：再传 4 字节，下一个刻度里 upTotal/downTotal 变成 10。
    let mut ws_tr = ws_connect(web_addr, &format!("/traffic?token={q}")).await;
    let first = next_ws_json(&mut ws_tr).await;
    assert_eq!(first["upTotal"], json!(6));
    proxy_conn.write_all(b"1234").await.unwrap();
    let mut back4 = [0u8; 4];
    proxy_conn.read_exact(&mut back4).await.unwrap();
    let second = next_ws_json(&mut ws_tr).await;
    assert_eq!(second["upTotal"], json!(10));
    assert_eq!(second["downTotal"], json!(10));
    assert_eq!(second["up"], json!(4));
    assert_eq!(second["down"], json!(4));

    // WebSocket 看 `/memory?token=...`。
    let mut ws_mem = ws_connect(web_addr, &format!("/memory?token={q}")).await;
    let mem = next_ws_json(&mut ws_mem).await;
    assert!(mem["inuse"].is_u64());
    assert_eq!(mem["oslimit"], json!(0));
    drop(proxy_conn);
}

#[tokio::test]
async fn http_chunked_streams_for_traffic_memory_and_logs() {
    let desk = open_desk().await;
    desk.apply(draft_with_web(Draft::default(), web_spec(vec![], None))).await.unwrap();
    let addr = desk.web_address().unwrap();
    let q = pct_encode(TOKEN);

    // 测 `/traffic` 与 `/memory` 普通 HTTP 长流（一行一个 JSON，认 `?token=`）。
    for (path, key) in
        [(format!("/traffic?token={q}"), "up"), (format!("/memory?token={q}"), "inuse")]
    {
        let mut tcp = TcpStream::connect(addr).await.unwrap();
        tcp.write_all(format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let mut reader = BufReader::new(tcp);
        let mut line = String::new();
        // 读过回应头直到空行。
        loop {
            line.clear();
            timeout(Duration::from_secs(5), reader.read_line(&mut line)).await.unwrap().unwrap();
            if line == "\r\n" {
                break;
            }
        }
        // 分块编码：先是块长度行，再是 JSON 行。
        let mut size_line = String::new();
        timeout(Duration::from_secs(5), reader.read_line(&mut size_line)).await.unwrap().unwrap();
        let mut json_line = String::new();
        timeout(Duration::from_secs(5), reader.read_line(&mut json_line)).await.unwrap().unwrap();
        let val: Value = serde_json::from_str(json_line.trim()).unwrap();
        assert!(val.get(key).is_some(), "{path}: {val}");
    }

    // 测 `/logs`：把日志直接挂到当前测试的 subscriber 里发事件，并验证 level 过滤。
    use tracing_subscriber::prelude::*;
    let sub = tracing_subscriber::registry().with(desk.logs.clone());
    let mut ws_logs = ws_connect(addr, &format!("/logs?token={q}&level=error")).await;
    tracing::subscriber::with_default(sub, || {
        tracing::info!("应被过滤的普通日志");
        tracing::error!("测试错误日志");
    });
    let got = next_ws_json(&mut ws_logs).await;
    assert_eq!(got["type"], json!("error"));
    assert_eq!(got["payload"], json!("测试错误日志"));
}

#[tokio::test]
async fn apply_updates_hot_fails_atomically_and_drop_closes_cleanly() {
    let desk = open_desk().await;
    let first_spec = web_spec(vec![], None);
    desk.apply(draft_with_web(Draft::default(), first_spec)).await.unwrap();
    let addr = desk.web_address().unwrap();

    // 地址没变：热替换口令，不断开也不换端口。
    let updated_spec = WebSpec {
        address: "127.0.0.1:0".parse().unwrap(),
        token: Secret::new("new-token".into()),
        open: false,
        pages: Vec::new(),
        folder: None,
    };
    desk.apply(draft_with_web(Draft::default(), updated_spec)).await.unwrap();
    assert_eq!(desk.web_address(), Some(addr));
    assert_eq!(auth_request(addr, "GET", "/version", "").await.status, 401);
    assert_eq!(
        request(addr, "GET", "/version", &[("authorization", "Bearer new-token")], "").await.status,
        200
    );

    // 新口子端口被占住时，换计划整体失败，旧口子和旧口令原样可用。
    let occupied = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bad_spec = WebSpec {
        address: occupied.local_addr().unwrap(),
        token: Secret::new("bad".into()),
        open: false,
        pages: Vec::new(),
        folder: None,
    };
    assert!(desk.apply(draft_with_web(Draft::default(), bad_spec)).await.is_err());
    assert_eq!(desk.web_address(), Some(addr));
    assert_eq!(
        request(addr, "GET", "/version", &[("authorization", "Bearer new-token")], "").await.status,
        200
    );
    drop(occupied);

    // 换上不含 web 的计划：口子立刻关掉，规则表也释放。
    let no_web = Draft { format: FORMAT, ..Draft::default() };
    desk.apply(no_web).await.unwrap();
    assert_eq!(desk.web_address(), None);
    assert!(desk.rules().is_none());
    assert!(TcpStream::connect(addr).await.is_err());

    // 重新打开口子、挂一条 WebSocket，然后直接丢掉 Desk：口子马上关，WS 立刻断开，Weak 归零。
    desk.apply(draft_with_web(Draft::default(), web_spec(vec![], None))).await.unwrap();
    let addr2 = desk.web_address().unwrap();
    let mut ws = ws_connect(addr2, &format!("/traffic?token={}", pct_encode(TOKEN))).await;
    let _ = next_ws_json(&mut ws).await;
    let weak = std::sync::Arc::downgrade(&desk);
    drop(desk);
    assert!(weak.upgrade().is_none(), "网页任务不许反向拽住 Desk");
    // WebSocket 被服务端马上关闭，端口也不能再连。
    let ended = timeout(Duration::from_secs(3), async {
        while let Some(Ok(Message::Text(_))) = ws.next().await {}
    })
    .await;
    assert!(ended.is_ok(), "Desk 丢掉后长连接任务没有退出");
    // 让被 abort 的接收任务跑完一次调度即释放监听端口。
    tokio::task::yield_now().await;
    assert!(TcpStream::connect(addr2).await.is_err(), "Desk 丢掉后监听端口还开着");
}
