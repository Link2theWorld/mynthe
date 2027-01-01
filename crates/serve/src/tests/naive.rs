//! Naive 服务端测试：BoringSSL + H2、填充协商、普通 H2 代理客户端、`curl --proxy-http2`、
//! 并发流互不拖累、绝不回 407、连接数限制与释放。

use std::net::{IpAddr, Ipv4Addr};
use std::process::Command;
use std::time::Duration;

use bytes::Bytes;
use http::header::PROXY_AUTHORIZATION;
use http::{Method, Request, StatusCode};
use line::LineError;
use model::Dest;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use super::{
    CertBundle, TEST_NAME, build_client_line, build_door, pattern, spawn_inbox, tcp_target, within,
};

async fn start_naive(
    certs: &CertBundle,
    users: Vec<(&str, &str)>,
    connections: usize,
    extra: &str,
) -> (u16, tokio::task::JoinHandle<()>, tokio::task::JoinHandle<()>) {
    let settings = format!(
        "name = \"{TEST_NAME}\"\ncert = \"{}\"\nkey = \"{}\"\n{extra}",
        certs.cert_path, certs.key_path
    );
    let door = build_door("naive", users, connections, &settings).unwrap();
    assert_eq!(door.needs(), crate::Needs { tcp: true, udp: false });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (inbox, inbox_task) = spawn_inbox();
    let door_task = tokio::spawn(async move {
        let mut conns = tokio::task::JoinSet::new();
        while let Ok((conn, from)) = listener.accept().await {
            let (door, inbox) = (door.clone(), inbox.clone());
            conns.spawn(async move {
                door.tcp(conn, from, inbox).await;
            });
        }
    });
    (port, door_task, inbox_task)
}

async fn connect_raw_h2(
    port: u16,
    root_pem: &[u8],
) -> (h2::client::SendRequest<Bytes>, tokio::task::JoinHandle<()>) {
    let hello = hello::Hello::load(Some(root_pem.to_vec())).unwrap();
    let tcp = TcpStream::connect((IpAddr::V4(Ipv4Addr::LOCALHOST), port)).await.unwrap();
    let tls = hello.browser().unwrap().connect(TEST_NAME, tcp).await.unwrap();
    assert_eq!(tls.ssl().selected_alpn_protocol(), Some(b"h2".as_slice()));
    let (send, conn) = h2::client::handshake(tls).await.unwrap();
    let driver = tokio::spawn(async move {
        let _ = conn.await;
    });
    (send, driver)
}

#[tokio::test(flavor = "multi_thread")]
async fn naive_client_transfer_half_close_and_unreachable_target() {
    let certs = CertBundle::generate();
    let target = tcp_target().await;
    let (port, door_task, inbox_task) =
        start_naive(&certs, vec![("小明", "口令"), ("alice", "pass")], 128, "").await;

    let client_cfg = format!("username = \"小明\"\npassword = \"口令\"\nsni = \"{TEST_NAME}\"\n");
    let line = build_client_line("naive", port, &client_cfg, &certs.root_pem);

    // 小往返 + 跨块大小
    let mut s = within(line.open(&target)).await.unwrap();
    s.write_all(b"E").await.unwrap();
    for size in [1usize, 100, 5000, 70_000] {
        let data: Vec<u8> = (0..size).map(pattern).collect();
        s.write_all(&data).await.unwrap();
        s.flush().await.unwrap();
        let mut back = vec![0u8; size];
        within(s.read_exact(&mut back)).await.unwrap();
        assert_eq!(back, data);
    }

    // 20 MiB 下载 + 20 MiB 上传
    let total = 20 << 20;
    let mut dl = within(line.open(&target)).await.unwrap();
    dl.write_all(b"D").await.unwrap();
    dl.write_u64(total as u64).await.unwrap();
    dl.flush().await.unwrap();
    let mut got = Vec::new();
    within(dl.read_to_end(&mut got)).await.unwrap();
    assert_eq!(got.len(), total);
    assert!(got.iter().enumerate().all(|(i, b)| *b == pattern(i)));

    let mut ul = within(line.open(&target)).await.unwrap();
    ul.write_all(b"U").await.unwrap();
    ul.write_u64(total as u64).await.unwrap();
    let send_data: Vec<u8> = (0..total).map(pattern).collect();
    within(ul.write_all(&send_data)).await.unwrap();
    ul.flush().await.unwrap();
    assert_eq!(within(ul.read_u8()).await.unwrap(), b'!');

    // 半关闭
    let mut h = within(line.open(&target)).await.unwrap();
    let payload = vec![0x3c; 8192];
    h.write_all(b"H").await.unwrap();
    h.write_all(&payload).await.unwrap();
    h.shutdown().await.unwrap();
    assert_eq!(within(h.read_u64()).await.unwrap(), payload.len() as u64);

    // 目标不可达：必须回 502（客户端表现为 LineError::Target）
    let mut bad = within(line.open(&Dest::parse("127.0.0.1:1").unwrap())).await.unwrap();
    bad.flush().await.unwrap();
    let err = within(bad.read_u8()).await.unwrap_err();
    let inner = err.into_inner().unwrap().downcast::<LineError>().unwrap();
    assert!(matches!(*inner, LineError::Target), "实际错误: {inner}");

    line.close();
    door_task.abort();
    inbox_task.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn naive_many_streams_and_no_head_of_line_blocking() {
    let certs = CertBundle::generate();
    let target = tcp_target().await;
    let (port, door_task, inbox_task) = start_naive(&certs, vec![("alice", "pass")], 300, "").await;
    let client_cfg = format!("username = \"alice\"\npassword = \"pass\"\nsni = \"{TEST_NAME}\"\n");
    let line = build_client_line("naive", port, &client_cfg, &certs.root_pem);

    // 先开一条会堵住的流：目标往它猛写 2 MiB，但客户端一直不读，让它的流控窗口顶满。
    let mut stalled = within(line.open(&target)).await.unwrap();
    stalled.write_all(b"D").await.unwrap();
    stalled.write_u64(2 << 20).await.unwrap();
    stalled.flush().await.unwrap();

    // 在同一条底层 H2 连接上并发跑 80 条正常流，必须全部迅速完成，不受堵住流拖累。
    let mut tasks = Vec::new();
    for i in 0..80usize {
        let (line, target) = (line.clone(), target.clone());
        tasks.push(tokio::spawn(async move {
            let mut s = within(line.open(&target)).await.unwrap();
            let msg = format!("h2-stream-{i}-").repeat(30);
            s.write_all(b"E").await.unwrap();
            s.write_all(msg.as_bytes()).await.unwrap();
            s.flush().await.unwrap();
            let mut back = vec![0u8; msg.len()];
            within(s.read_exact(&mut back)).await.unwrap();
            assert_eq!(back, msg.as_bytes());
        }));
    }
    for t in tasks {
        t.await.unwrap();
    }

    drop(stalled);
    line.close();
    door_task.abort();
    inbox_task.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn naive_wrong_auth_never_returns_407_and_plain_h2_client_works() {
    let certs = CertBundle::generate();
    let target = tcp_target().await;
    let (port, door_task, inbox_task) = start_naive(&certs, vec![("alice", "pass")], 32, "").await;

    // 1. 我们的客户端用错密码：服务端绝不回 407（应回 404），客户端看到的是 Target 而非 Auth。
    let bad_cfg = format!("username = \"alice\"\npassword = \"wrong\"\nsni = \"{TEST_NAME}\"\n");
    let bad_line = build_client_line("naive", port, &bad_cfg, &certs.root_pem);
    let mut s = within(bad_line.open(&target)).await.unwrap();
    let err = within(s.read_u8()).await.unwrap_err();
    let inner = err.into_inner().unwrap().downcast::<LineError>().unwrap();
    assert!(matches!(*inner, LineError::Target), "绝不能回 407 触发 Auth，实际: {inner}");

    // 2. 用原始 H2 客户端发带错密码的 CONNECT 与无密码的 GET：验证状态码 404 且无任何代理头。
    let (h2, driver) = connect_raw_h2(port, &certs.root_pem).await;
    let bad_connect = Request::builder()
        .method(Method::CONNECT)
        .uri(target.to_string())
        .header(PROXY_AUTHORIZATION, "Basic YWxpdmU6d3Jvbmc=")
        .body(())
        .unwrap();
    let (resp_fut, _send) =
        h2.clone().ready().await.unwrap().send_request(bad_connect, false).unwrap();
    let resp = within(resp_fut).await.unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    assert_ne!(resp.status(), StatusCode::PROXY_AUTHENTICATION_REQUIRED);
    for name in resp.headers().keys() {
        let lower = name.as_str();
        assert!(!lower.contains("proxy") && !lower.contains("via") && !lower.contains("padding"));
    }

    // 3. 普通 HTTP/2 代理客户端（不带 padding / padding-type-request 头）也能正常 CONNECT 通信。
    // "alice:pass" 的 Base64 为 "YWxpY2U6cGFzcw=="
    let plain_connect = Request::builder()
        .method(Method::CONNECT)
        .uri(target.to_string())
        .header(PROXY_AUTHORIZATION, "Basic YWxpY2U6cGFzcw==")
        .body(())
        .unwrap();
    let (resp_fut, mut send_stream) =
        h2.ready().await.unwrap().send_request(plain_connect, false).unwrap();
    let resp = within(resp_fut).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(!resp.headers().contains_key("padding"));
    assert!(!resp.headers().contains_key("padding-type-reply"));

    send_stream.send_data(Bytes::from_static(b"Eplain-h2-ok"), true).unwrap();
    let mut body = resp.into_body();
    let mut received = Vec::new();
    while let Some(chunk) = within(body.data()).await {
        let chunk = chunk.unwrap();
        let _ = body.flow_control().release_capacity(chunk.len());
        received.extend_from_slice(&chunk);
    }
    assert_eq!(received, b"plain-h2-ok");

    driver.abort();
    door_task.abort();
    inbox_task.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn naive_works_with_system_curl_proxy_http2() {
    let about = Command::new("curl").arg("--version").output().unwrap().stdout;
    if !String::from_utf8_lossy(&about).contains("HTTP2") {
        eprintln!("这台机器的 curl 不带 HTTP/2（Windows 自带的就是），跳过");
        return;
    }
    let certs = CertBundle::generate();
    // 启一个最小 HTTP 目标服务器，给 curl 通过我们的 Naive HTTP/2 代理访问。
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = listener.local_addr().unwrap().port();
    let http_target = tokio::spawn(async move {
        if let Ok((mut conn, _)) = listener.accept().await {
            let mut req = [0u8; 2048];
            let _ = conn.read(&mut req).await;
            let body = b"hello-from-naive-curl";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = conn.write_all(resp.as_bytes()).await;
            let _ = conn.write_all(body).await;
            let _ = conn.shutdown().await;
        }
    });

    let (port, door_task, inbox_task) = start_naive(&certs, vec![("alice", "pass")], 32, "").await;
    let proxy = format!("https://{TEST_NAME}:{port}");
    let resolve = format!("{TEST_NAME}:{port}:127.0.0.1");
    let url = format!("http://127.0.0.1:{target_port}/test");
    let root_path = certs.root_path.clone();

    let output = within(tokio::task::spawn_blocking(move || {
        Command::new("curl")
            .args([
                "--silent",
                "--show-error",
                "--fail",
                "--max-time",
                "10",
                "--proxy-http2",
                "--proxytunnel",
                "--proxy",
                &proxy,
                "--resolve",
                &resolve,
                "--proxy-cacert",
                &root_path,
                "--proxy-user",
                "alice:pass",
                &url,
            ])
            .output()
            .unwrap()
    }))
    .await
    .unwrap();

    assert!(
        output.status.success(),
        "curl 失败: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    assert_eq!(output.stdout, b"hello-from-naive-curl");

    http_target.abort();
    door_task.abort();
    inbox_task.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn naive_rejects_bad_settings_and_enforces_seats() {
    let certs = CertBundle::generate();
    let bad_cfg = format!(
        "name = \"{TEST_NAME}\"\ncert = \"{}\"\nkey = \"{}\"\nextra = true\n",
        certs.cert_path, certs.key_path
    );
    assert!(matches!(
        build_door("naive", vec![("alice", "pass")], 8, &bad_cfg),
        Err(crate::ServeError::Field(_))
    ));
    let good_cfg = format!(
        "name = \"{TEST_NAME}\"\ncert = \"{}\"\nkey = \"{}\"\n",
        certs.cert_path, certs.key_path
    );
    assert!(matches!(
        build_door("naive", vec![("bad:user", "pass")], 8, &good_cfg),
        Err(crate::ServeError::Field(_))
    ));

    let target = tcp_target().await;
    let (port, door_task, inbox_task) = start_naive(&certs, vec![("alice", "pass")], 1, "").await;
    let client_cfg = format!("username = \"alice\"\npassword = \"pass\"\nsni = \"{TEST_NAME}\"\n");
    let line = build_client_line("naive", port, &client_cfg, &certs.root_pem);

    let mut first = within(line.open(&target)).await.unwrap();
    first.write_all(b"Eok").await.unwrap();
    first.flush().await.unwrap();
    let mut got = [0u8; 2];
    within(first.read_exact(&mut got)).await.unwrap();
    assert_eq!(&got, b"ok");

    // 第二条流超名额应被拒绝
    let mut second = within(line.open(&target)).await.unwrap();
    assert!(within(second.read_u8()).await.is_err());

    // 丢掉第一条流释放名额后，再开恢复正常
    drop(first);
    within(async {
        loop {
            if let Ok(mut third) = line.open(&target).await
                && third.write_all(b"Ego").await.is_ok()
                && third.flush().await.is_ok()
            {
                let mut ok = [0u8; 2];
                if third.read_exact(&mut ok).await.is_ok() && &ok == b"go" {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;

    line.close();
    door_task.abort();
    inbox_task.abort();
}
