//! 用假线路试总控：默认拒绝、不偷偷直连、上限、停止、换计划。

mod auto;
mod chain;
mod change;
mod detail;
mod ending;
mod events;
#[cfg(feature = "server")]
mod home;
mod moves;
#[cfg(feature = "server")]
mod outside;
mod packets;
#[cfg(unix)]
mod phone;
mod ping;
mod rig;
mod rules;
mod whole;

use std::sync::atomic::Ordering;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

use rig::*;

#[tokio::test]
async fn goes_through_the_picked_line() {
    let (engine, dial) = engine("[send]\nall = {line=\"通\"}").await;
    let (target, direct) = target().await;
    let (mut conn, answer) = ask(&engine, 1, target).await;
    assert_eq!(answer[1], 0);
    let data = vec![7; 1 << 20];
    let (mut r, mut w) = conn.split();
    let send = async {
        w.write_all(&data).await.unwrap();
        w.shutdown().await.unwrap();
    };
    let mut back = Vec::new();
    let (_, got) = tokio::join!(send, r.read_to_end(&mut back));
    assert_eq!((got.unwrap(), back == data), (data.len(), true));
    assert_eq!((direct.load(Ordering::SeqCst), dial.0.load(Ordering::SeqCst)), (0, 0));
    engine.stop().await;
}

#[tokio::test]
async fn never_goes_direct_on_its_own() {
    for send in ["", "[send]\nall = {line=\"断\"}", GONE, NOT_PICKED] {
        let (engine, dial) = engine(send).await;
        let (target, direct) = target().await;
        for command in [1, 3] {
            let (mut conn, answer) = ask(&engine, command, target).await;
            assert_ne!(answer[1], 0, "{send}");
            assert_eq!(conn.read(&mut [0; 16]).await.unwrap(), 0);
        }
        assert_eq!((direct.load(Ordering::SeqCst), dial.0.load(Ordering::SeqCst)), (0, 0));
        engine.stop().await;
    }
}

#[tokio::test]
async fn direct_only_when_written_down() {
    let (engine, dial) = engine("[send]\nall = \"direct\"").await;
    let (target, _) = target().await;
    let (mut conn, answer) = ask(&engine, 1, target).await;
    let mut got = Vec::new();
    conn.read_to_end(&mut got).await.unwrap();
    assert_eq!((answer[1], &got[..], dial.0.load(Ordering::SeqCst)), (0, &b"direct"[..], 1));
    engine.stop().await;
}

#[tokio::test]
async fn http_proxy_works_on_the_same_port() {
    let (engine, _) = engine("[send]\nall = {line=\"通\"}").await;
    let mut conn = TcpStream::connect(gate(&engine)).await.unwrap();
    conn.write_all(b"GET http://a.example/x HTTP/1.1\r\nHost: a.example\r\n\r\n").await.unwrap();
    let want = b"GET /x HTTP/1.1\r\nHost: a.example\r\nConnection: close\r\n\r\n";
    let mut got = vec![0; want.len()];
    conn.read_exact(&mut got).await.unwrap();
    assert_eq!(got, want);
    engine.stop().await;
}

/// 有的程序不等“通了”就接着发内容，和请求挤在一个包里。一个字都不能丢。
#[tokio::test]
async fn words_sent_before_the_answer_are_kept() {
    let (engine, _) = engine("[send]\nall = {line=\"通\"}").await;
    let mut conn = TcpStream::connect(gate(&engine)).await.unwrap();
    conn.write_all(b"CONNECT 192.0.2.1:1 HTTP/1.1\r\nHost: a\r\n\r\nearly").await.unwrap();
    conn.write_all(b" and late").await.unwrap();
    let want = b"HTTP/1.1 200 Connection established\r\n\r\nearly and late";
    let mut got = vec![0; want.len()];
    conn.read_exact(&mut got).await.unwrap();
    assert_eq!(got, want);
    engine.stop().await;
}

#[tokio::test]
async fn full_house_refuses_newcomers_only() {
    let (engine, _) = engine("[limits]\nconnections = 2\n[send]\nall = {line=\"通\"}").await;
    let far = "192.0.2.1:1".parse().unwrap();
    let (mut a, _) = ask(&engine, 1, far).await;
    let (b, _) = ask(&engine, 1, far).await;
    let mut c = TcpStream::connect(gate(&engine)).await.unwrap();
    assert!(matches!(c.read(&mut [0; 1]).await, Ok(0) | Err(_)));
    a.write_all(b"still here").await.unwrap();
    a.read_exact(&mut [0; 10]).await.unwrap();
    // 走了一个，就能再进来一个。
    drop(b);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(ask(&engine, 1, far).await.1[1], 0);
    engine.stop().await;
}

#[tokio::test]
async fn stop_closes_everything_quickly() {
    let (engine, _) = engine("[send]\nall = {line=\"通\"}").await;
    let address = gate(&engine);
    let (mut conn, _) = ask(&engine, 1, "192.0.2.1:1".parse().unwrap()).await;
    timeout(Duration::from_secs(2), engine.stop()).await.unwrap();
    assert!(matches!(conn.read(&mut [0; 1]).await, Ok(0) | Err(_)));
    assert!(TcpStream::connect(address).await.is_err());
}

/// 目标写成核心自己的端口：直连过去会一圈一圈绕，直到用光所有连接。
#[tokio::test]
async fn direct_to_itself_is_refused() {
    let (engine, dial) = engine("[send]\nall = \"direct\"").await;
    let (_, answer) = ask(&engine, 1, gate(&engine)).await;
    assert_eq!((answer[1], dial.0.load(Ordering::SeqCst)), (2, 0));
    engine.stop().await;
}

#[tokio::test]
async fn login_is_checked_both_ways() {
    let users = "[[listen]]\naddress=\"127.0.0.1:0\"\nname=\"要登录\"\n\
                 users=[{name=\"甲\", password=\"对的\"}]\n[send]\nall={line=\"通\"}";
    let (engine, _) = engine(users).await;
    for (password, good) in [("对的", true), ("错的", false)] {
        let mut conn = TcpStream::connect(gate(&engine)).await.unwrap();
        conn.write_all(&[5, 1, 2]).await.unwrap();
        let mut answer = [0; 2];
        conn.read_exact(&mut answer).await.unwrap();
        assert_eq!(answer, [5, 2]);
        let mut login = vec![1, 3];
        login.extend("甲".bytes());
        login.push(6);
        login.extend(password.bytes());
        conn.write_all(&login).await.unwrap();
        conn.read_exact(&mut answer).await.unwrap();
        assert_eq!(answer, [1, u8::from(!good)]);

        let mut conn = TcpStream::connect(gate(&engine)).await.unwrap();
        let code = if good { "55SyOuWvueeahA==" } else { "55SyOumUmeeahA==" };
        let head = format!("CONNECT a:1 HTTP/1.1\r\nProxy-Authorization: Basic {code}\r\n\r\n");
        conn.write_all(head.as_bytes()).await.unwrap();
        let mut answer = [0; 12];
        conn.read_exact(&mut answer).await.unwrap();
        assert_eq!(&answer, if good { b"HTTP/1.1 200" } else { b"HTTP/1.1 407" });
    }
    // 不带密码的不让进。
    let mut conn = TcpStream::connect(gate(&engine)).await.unwrap();
    conn.write_all(&[5, 1, 0]).await.unwrap();
    let mut answer = [0; 2];
    conn.read_exact(&mut answer).await.unwrap();
    assert_eq!(answer, [5, 0xff]);
    engine.stop().await;
}

/// 停了以后什么都不剩：线路、计划、总控都要放掉，不能互相拽着。
#[tokio::test]
async fn nothing_is_left_after_stopping() {
    let (engine, dial) = engine("[send]\nall = {line=\"通\"}").await;
    let (conn, _) = ask(&engine, 1, "192.0.2.1:1".parse().unwrap()).await;
    engine.stop().await;
    drop((conn, engine));
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(std::sync::Arc::strong_count(&dial), 1);
}
