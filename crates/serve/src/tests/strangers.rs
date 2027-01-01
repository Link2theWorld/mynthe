//! 来逛后备网站的人：不登录也不赶人；冒名占位子的挡不住真访客。

use std::time::Duration;

use bytes::Bytes;
use http::{Request, StatusCode};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

use super::cover::{connect_h3_probe, decode_h3_response, encode_h3_request};
use super::{
    CertBundle, TEST_NAME, build_client_line, build_door, spawn_inbox, tcp_target, within,
};

fn settings(certs: &CertBundle) -> String {
    let (cert, key) = (&certs.cert_path, &certs.key_path);
    format!("name = \"{TEST_NAME}\"\ncert = \"{cert}\"\nkey = \"{key}\"\n")
}

async fn ask_h3(conn: &quinn::Connection) -> u16 {
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    send.write_all(&encode_h3_request("GET", "/", None, b"")).await.unwrap();
    send.finish().unwrap();
    let raw = within(recv.read_to_end(1 << 16)).await.unwrap();
    decode_h3_response(&raw).unwrap().status
}

async fn ask_h2(h2: &h2::client::SendRequest<Bytes>) -> StatusCode {
    let ask = Request::get(format!("https://{TEST_NAME}/")).body(()).unwrap();
    let (answer, _) = h2.clone().ready().await.unwrap().send_request(ask, true).unwrap();
    within(answer).await.unwrap().status()
}

/// 连上以后十几秒不说话，或者看过一页再歇十几秒，都还能接着要网页。
#[tokio::test(flavor = "multi_thread")]
async fn visitors_are_not_hurried_out() {
    let certs = CertBundle::generate();
    let hy2 = build_door("hy2", vec![("a", "b")], 8, &settings(&certs)).unwrap();
    let naive = build_door("naive", vec![("a", "b")], 8, &settings(&certs)).unwrap();
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let hy2_port = socket.local_addr().unwrap().port();
    let (inbox, _pump) = spawn_inbox();
    let hy2_inbox = inbox.clone();
    tokio::spawn(async move { hy2.udp(socket, hy2_inbox).await });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let naive_port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((conn, from)) = listener.accept().await {
            let (door, inbox) = (naive.clone(), inbox.clone());
            tokio::spawn(async move { door.tcp(conn, from, inbox).await });
        }
    });

    let hello = hello::Hello::load(Some(certs.root_pem.clone())).unwrap();
    let mut pages = Vec::new();
    for browsed in [false, true] {
        let (end, quic) = connect_h3_probe(hy2_port, &certs.root_pem).await;
        let tcp = TcpStream::connect(("127.0.0.1", naive_port)).await.unwrap();
        let tls = hello.browser().unwrap().connect(TEST_NAME, tcp).await.unwrap();
        let (h2, driver) = h2::client::handshake(tls).await.unwrap();
        tokio::spawn(driver);
        if browsed {
            assert_eq!((ask_h3(&quic).await, ask_h2(&h2).await), (404, StatusCode::NOT_FOUND));
        }
        pages.push((end, quic, h2));
    }
    tokio::time::sleep(Duration::from_millis(11_500)).await;
    for (_end, quic, h2) in &pages {
        assert_eq!((ask_h3(quic).await, ask_h2(h2).await), (404, StatusCode::NOT_FOUND));
    }
}

/// 同一个地址占了一半以上的位子，新来的要先证明地址是真的。真访客照样登录得上。
#[tokio::test(flavor = "multi_thread")]
async fn guests_get_in_past_a_crowd() {
    let certs = CertBundle::generate();
    let door = build_door("hy2", vec![("a", "b")], 8, &settings(&certs)).unwrap();
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    let (inbox, _pump) = spawn_inbox();
    tokio::spawn(async move { door.udp(socket, inbox).await });

    let mut crowd = Vec::new();
    for _ in 0..crate::gate::PER_IP / 2 + 8 {
        crowd.push(connect_h3_probe(port, &certs.root_pem).await);
    }
    let login = format!("password = \"b\"\nsni = \"{TEST_NAME}\"\n");
    let line = build_client_line("hy2", port, &login, &certs.root_pem);
    let mut stream = within(line.open(&tcp_target().await)).await.unwrap();
    stream.write_all(b"Ehi").await.unwrap();
    stream.flush().await.unwrap();
    let mut back = [0; 2];
    within(stream.read_exact(&mut back)).await.unwrap();
    assert_eq!(&back, b"hi");
}
