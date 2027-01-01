//! 网页接口安全防线测试：口令、退避、Origin/Host、预检、`/ui/` 逃逸、超大头、慢请求与连接上限。

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use model::{Draft, FORMAT};
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::time::{Instant, timeout};

use super::super::{serve_test_io, test_shared};

use super::{
    TOKEN, auth_request, draft_with_web, header_val, open_desk, pct_encode, raw_exchange, request,
    temp_dir, web_spec,
};

#[tokio::test]
async fn auth_missing_wrong_and_query_token_rules() {
    let desk = open_desk().await;
    desk.apply(draft_with_web(Draft::default(), web_spec(vec![], None))).await.unwrap();
    let addr = desk.web_address().unwrap();

    // 没口令、错口令、对普通 REST 路径用 `?token=` 一律 401。
    assert_eq!(request(addr, "GET", "/version", &[], "").await.status, 401);
    assert_eq!(
        request(addr, "GET", "/version", &[("authorization", "Bearer wrong")], "").await.status,
        401
    );
    assert_eq!(request(addr, "GET", "/no-such-path", &[], "").await.status, 401);
    let q_rest = format!("/version?token={}", pct_encode(TOKEN));
    assert_eq!(request(addr, "GET", &q_rest, &[], "").await.status, 401);
    // 普通 GET /connections（非 WebSocket）也不认 `?token=`。
    let q_conn = format!("/connections?token={}", pct_encode(TOKEN));
    assert_eq!(request(addr, "GET", &q_conn, &[], "").await.status, 401);
    // 正确 Bearer 通过。
    assert_eq!(auth_request(addr, "GET", "/version", "").await.status, 200);
}

#[tokio::test]
async fn origin_host_and_preflight_checks() {
    let desk = open_desk().await;
    let spec = web_spec(vec!["https://panel.example.com"], None);
    desk.apply(draft_with_web(Draft::default(), spec)).await.unwrap();
    let addr = desk.web_address().unwrap();
    let auth = format!("Bearer {TOKEN}");

    // 合法本机 Origin、同源、名单内 Origin 放行且回具体 Origin（绝不回 `*`）。
    let same = format!("http://{addr}");
    for ok_origin in [
        "http://127.0.0.1:3000",
        "http://localhost:5173",
        "http://[::1]:8080",
        same.as_str(),
        "https://panel.example.com",
    ] {
        let ans = request(
            addr,
            "GET",
            "/version",
            &[("authorization", &auth), ("origin", ok_origin)],
            "",
        )
        .await;
        assert_eq!(ans.status, 200, "{ok_origin}");
        assert_eq!(header_val(&ans, "access-control-allow-origin"), Some(ok_origin));
        assert_ne!(header_val(&ans, "access-control-allow-origin"), Some("*"));
    }

    // 外来 Origin 回 403 且不带任何跨域头。
    for bad_origin in
        ["https://evil.com", "http://localhost.evil.com", "http://127.0.0.1.evil.com:3000", "null"]
    {
        let ans = request(
            addr,
            "GET",
            "/version",
            &[("authorization", &auth), ("origin", bad_origin)],
            "",
        )
        .await;
        assert_eq!(ans.status, 403, "{bad_origin}");
        assert!(ans.headers.iter().all(|(k, _)| !k.starts_with("access-control-")));
        let pre = request(addr, "OPTIONS", "/version", &[("origin", bad_origin)], "").await;
        assert_eq!(pre.status, 403, "preflight {bad_origin}");
        assert!(pre.headers.iter().all(|(k, _)| !k.starts_with("access-control-")));
    }

    // 名单内预检不需口令，回 204 且带 Access-Control-Allow-Private-Network。
    let pre =
        request(addr, "OPTIONS", "/configs", &[("origin", "https://panel.example.com")], "").await;
    assert_eq!(pre.status, 204);
    assert_eq!(header_val(&pre, "access-control-allow-origin"), Some("https://panel.example.com"));
    assert_eq!(header_val(&pre, "access-control-allow-private-network"), Some("true"));

    // Host 防重绑定：IP、localhost、pages 主机放行；其它域一律 403。
    for ok_host in [
        format!("127.0.0.1:{}", addr.port()),
        "localhost:9090".into(),
        "panel.example.com:9090".into(),
    ] {
        let raw = format!(
            "GET /version HTTP/1.1\r\nHost: {ok_host}\r\nAuthorization: Bearer {TOKEN}\r\nConnection: close\r\n\r\n"
        );
        let resp = raw_exchange(addr, raw.as_bytes()).await;
        assert!(resp.starts_with("HTTP/1.1 200"), "{ok_host}: {resp}");
    }
    for bad_host in ["evil.com", "evil.com:9090", "localhost.evil.com:9090"] {
        let raw = format!(
            "GET /version HTTP/1.1\r\nHost: {bad_host}\r\nAuthorization: Bearer {TOKEN}\r\nConnection: close\r\n\r\n"
        );
        let resp = raw_exchange(addr, raw.as_bytes()).await;
        assert!(resp.starts_with("HTTP/1.1 403"), "{bad_host}: {resp}");
    }
}

#[tokio::test]
async fn ui_serves_files_and_blocks_all_escapes() {
    let dir = temp_dir("ui");
    let outside = temp_dir("ui-outside");
    let secret_file = outside.join("secret.txt");
    std::fs::write(&secret_file, "top-secret").unwrap();
    std::fs::create_dir_all(dir.join("assets")).unwrap();
    std::fs::write(dir.join("index.html"), "<h1>panel</h1>").unwrap();
    std::fs::write(dir.join("assets/app.js"), "console.log(1);").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&secret_file, dir.join("link.txt")).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&outside, dir.join("symdir")).unwrap();

    let desk = open_desk().await;
    desk.apply(draft_with_web(Draft::default(), web_spec(vec![], Some(dir.clone()))))
        .await
        .unwrap();
    let addr = desk.web_address().unwrap();

    // 正常打开 `/ui`（跳转）与 `/ui/`、`/ui/assets/app.js`，带 MIME 和 nosniff。
    let r = request(addr, "GET", "/ui", &[], "").await;
    assert_eq!((r.status, header_val(&r, "location")), (301, Some("/ui/")));
    let idx = request(addr, "GET", "/ui/", &[], "").await;
    assert_eq!(idx.status, 200);
    assert_eq!(header_val(&idx, "content-type"), Some("text/html; charset=utf-8"));
    assert_eq!(header_val(&idx, "x-content-type-options"), Some("nosniff"));
    assert_eq!(&idx.body[..], b"<h1>panel</h1>");
    let js = request(addr, "GET", "/ui/assets/app.js", &[], "").await;
    assert_eq!(js.status, 200);
    assert_eq!(header_val(&js, "content-type"), Some("application/javascript; charset=utf-8"));
    assert_eq!(header_val(&js, "x-content-type-options"), Some("nosniff"));

    // 各种逃逸写法全部拦截。没有做链接的系统上，指着链接的那两条不算。
    let links = ["/ui/link.txt", "/ui/symdir/secret.txt"];
    for bad in [
        "/ui/../secret.txt",
        "/ui/assets/../../secret.txt",
        "/ui/%2e%2e/secret.txt",
        "/ui/%2E%2E%2Fsecret.txt",
        "/ui/..%5csecret.txt",
        "/ui/a\\b",
        "/ui/index.html%00.txt",
    ]
    .into_iter()
    .chain(links.into_iter().filter(|_| cfg!(unix)))
    {
        let raw = format!("GET {bad} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
        let resp = raw_exchange(addr, raw.as_bytes()).await;
        assert!(
            resp.starts_with("HTTP/1.1 403") || resp.starts_with("HTTP/1.1 400"),
            "{bad}: {resp}"
        );
        assert!(!resp.contains("top-secret"), "泄漏了外部文件：{bad}");
    }
    let _ = std::fs::remove_dir_all(dir);
    let _ = std::fs::remove_dir_all(outside);
}

#[tokio::test]
async fn oversize_headers_and_body_are_rejected() {
    let desk = open_desk().await;
    desk.apply(draft_with_web(Draft::default(), web_spec(vec![], None))).await.unwrap();
    let addr = desk.web_address().unwrap();

    // 超过 32 KB 的请求头：被 431 拒绝或直接断开。
    let big = "a".repeat(40 * 1024);
    let raw = format!(
        "GET /version HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {TOKEN}\r\nX-Big: {big}\r\nConnection: close\r\n\r\n"
    );
    let resp = raw_exchange(addr, raw.as_bytes()).await;
    assert!(
        resp.is_empty() || resp.starts_with("HTTP/1.1 431") || resp.starts_with("HTTP/1.1 400"),
        "{resp}"
    );

    // 声明 Content-Length 超过 1 MB：服务端立刻回 413 而不读正文。
    let oversize_head = format!(
        "PUT /configs HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {TOKEN}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        (1usize << 20) + 16
    );
    let resp = raw_exchange(addr, oversize_head.as_bytes()).await;
    assert!(resp.starts_with("HTTP/1.1 413"), "{resp}");

    // 分块传输实际发超过 1 MB：同样被 413 拦下。
    let mut conn = TcpStream::connect(addr).await.unwrap();
    let head = format!(
        "PUT /configs HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {TOKEN}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
    );
    conn.write_all(head.as_bytes()).await.unwrap();
    let chunk = format!("{:x}\r\n{}\r\n", 128 * 1024, "x".repeat(128 * 1024));
    for _ in 0..9 {
        if conn.write_all(chunk.as_bytes()).await.is_err() {
            break;
        }
    }
    let mut out = Vec::new();
    let _ = timeout(Duration::from_secs(5), conn.read_to_end(&mut out)).await;
    assert!(String::from_utf8_lossy(&out).starts_with("HTTP/1.1 413"));
}

/// 用内存管道 + 暂停时间精确验证连续错 10 次后的退避，不靠碰运气等待。
#[tokio::test(start_paused = true)]
async fn auth_backoff_kicks_in_after_ten_failures() {
    let desk = open_desk().await;
    let shared = test_shared(Arc::downgrade(&desk), web_spec(vec![], None));
    let peer: SocketAddr = "127.0.0.1:45678".parse().unwrap();
    let (_tx, stop) = watch::channel(false);

    let send_once = |raw: String| {
        let (shared, stop) = (shared.clone(), stop.clone());
        async move {
            let (mut client, server) = duplex(64 * 1024);
            let task = tokio::spawn(serve_test_io(server, peer, shared, stop));
            client.write_all(raw.as_bytes()).await.unwrap();
            let mut resp = Vec::new();
            client.read_to_end(&mut resp).await.unwrap();
            let _ = task.await;
            String::from_utf8_lossy(&resp).into_owned()
        }
    };

    let bad_req = "GET /version HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer nope\r\nConnection: close\r\n\r\n";
    let ok_req = format!(
        "GET /version HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {TOKEN}\r\nConnection: close\r\n\r\n"
    );

    for _ in 0..10 {
        let t0 = Instant::now();
        assert!(send_once(bad_req.into()).await.starts_with("HTTP/1.1 401"));
        assert_eq!(t0.elapsed(), Duration::ZERO);
    }
    let t11 = Instant::now();
    assert!(send_once(bad_req.into()).await.starts_with("HTTP/1.1 401"));
    assert_eq!(t11.elapsed(), Duration::from_secs(1));

    let t12 = Instant::now();
    assert!(send_once(bad_req.into()).await.starts_with("HTTP/1.1 401"));
    assert_eq!(t12.elapsed(), Duration::from_secs(2));

    assert!(send_once(ok_req).await.starts_with("HTTP/1.1 200"));
    let t_after = Instant::now();
    assert!(send_once(bad_req.into()).await.starts_with("HTTP/1.1 401"));
    assert_eq!(t_after.elapsed(), Duration::ZERO);
}

/// 用内存管道 + 暂停时间验证空连、慢发请求头、慢发请求正文都在 10 秒断开。
#[tokio::test(start_paused = true)]
async fn slow_requests_time_out_after_ten_seconds() {
    let desk = open_desk().await;
    let shared = test_shared(Arc::downgrade(&desk), web_spec(vec![], None));
    let peer: SocketAddr = "127.0.0.1:45679".parse().unwrap();
    let (_tx, stop) = watch::channel(false);

    // 慢发请求头：10 秒后服务端断开。
    let t_slow = Instant::now();
    let (mut client, server) = duplex(64 * 1024);
    let task = tokio::spawn(serve_test_io(server, peer, shared.clone(), stop.clone()));
    client.write_all(b"GET /version HTTP/1.1\r\nHost: 127.0.0.1\r\n").await.unwrap();
    let mut buf = [0u8; 64];
    let n = client.read(&mut buf).await.unwrap();
    assert!(n == 0 || buf.starts_with(b"HTTP/1.1 408"));
    assert_eq!(t_slow.elapsed(), Duration::from_secs(10));
    let _ = task.await;

    // 连上以后一个字节都不发：10 秒后服务端断开。
    let t_silent = Instant::now();
    let (mut client, server) = duplex(64 * 1024);
    let task = tokio::spawn(serve_test_io(server, peer, shared.clone(), stop.clone()));
    let n = client.read(&mut buf).await.unwrap();
    assert_eq!(n, 0);
    assert_eq!(t_silent.elapsed(), Duration::from_secs(10));
    let _ = task.await;

    // 慢发请求正文：10 秒后回 408。
    let t_body = Instant::now();
    let (mut client, server) = duplex(64 * 1024);
    let task = tokio::spawn(serve_test_io(server, peer, shared, stop));
    let req = format!(
        "PUT /configs HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {TOKEN}\r\nContent-Length: 100\r\nConnection: close\r\n\r\n{{"
    );
    client.write_all(req.as_bytes()).await.unwrap();
    let mut resp = Vec::new();
    client.read_to_end(&mut resp).await.unwrap();
    assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 408"));
    assert_eq!(t_body.elapsed(), Duration::from_secs(10));
    let _ = task.await;
}

#[tokio::test]
async fn connection_limit_caps_at_sixty_four() {
    let desk = open_desk().await;
    desk.apply(draft_with_web(Draft::default(), web_spec(vec![], None))).await.unwrap();
    let addr = desk.web_address().unwrap();

    // 占满 64 条长连接流，第 65 条立刻被关掉。
    let mut held = Vec::new();
    let req = format!("GET /memory?token={} HTTP/1.1\r\nHost: {addr}\r\n\r\n", pct_encode(TOKEN));
    for _ in 0..64 {
        let mut c = TcpStream::connect(addr).await.unwrap();
        c.write_all(req.as_bytes()).await.unwrap();
        let mut line = [0u8; 32];
        let n = timeout(Duration::from_secs(5), c.read(&mut line)).await.unwrap().unwrap();
        assert!(n > 0);
        held.push(c);
    }
    let mut extra = TcpStream::connect(addr).await.unwrap();
    let _ = extra.write_all(req.as_bytes()).await;
    let mut buf = [0u8; 16];
    let got = timeout(Duration::from_secs(3), extra.read(&mut buf)).await.unwrap();
    assert!(matches!(got, Ok(0) | Err(_)), "第 65 条连接应该被关掉，实际收到 {got:?}");
    drop(held);
    let _ = FORMAT;
}
