//! 换计划、选线路这几件事，和从哪条通道来无关。

use std::sync::Arc;

use model::{Aim, Draft};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::desk::Desk;
use crate::logs::Tap;

fn plan(port: u16) -> Draft {
    let text = format!(
        r#"format = 2
[send]
all = {{ group = "组" }}
[[listen]]
address = "127.0.0.1:{port}"
[[group]]
name = "组"
how = "pick"
members = ["direct", "refuse"]
"#
    );
    Draft::read(&text).unwrap()
}

/// 没选线路就是拒绝；选了能连；换计划时没写选谁，接着用亲手选过的。
#[tokio::test]
async fn nothing_picked_means_no() {
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = target.local_addr().unwrap();
    tokio::spawn(async move { while target.accept().await.is_ok() {} });
    let hello = Arc::new(hello::Hello::load(None).unwrap());
    let desk = Arc::new(Desk::open(hello, Tap::default(), None).await.unwrap());
    let knock = async || {
        let mut conn = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        conn.write_all(format!("CONNECT {at} HTTP/1.1\r\n\r\n").as_bytes()).await.unwrap();
        let mut answer = [0; 12];
        conn.read_exact(&mut answer).await.unwrap();
        answer[9..] == *b"200"
    };
    desk.apply(plan(port)).await.unwrap();
    assert!(!knock().await);
    desk.pick("组", &Aim::Direct).await.unwrap();
    assert!(knock().await);
    desk.apply(plan(port)).await.unwrap();
    assert!(knock().await);
    desk.stop().await;
}
