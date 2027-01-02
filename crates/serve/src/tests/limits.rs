//! 预认证限额与超时、多访客独立名额、空闲零缓冲、乱数据入口和性能/内存量测测试。

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use http::header::{HeaderName, HeaderValue, PROXY_AUTHORIZATION};
use http::{Method, Request, StatusCode};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

use super::{
    CertBundle, TEST_NAME, build_client_line, build_door, pattern, spawn_inbox, tcp_target, within,
};

#[tokio::test(start_paused = true)]
async fn pre_auth_timeout_closes_silent_naive_connection() {
    let certs = CertBundle::generate();
    let settings = format!(
        "name = \"{TEST_NAME}\"\ncert = \"{}\"\nkey = \"{}\"\n",
        certs.cert_path, certs.key_path
    );
    let door = build_door("naive", vec![("alice", "pass")], 8, &settings).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (inbox, _inbox_task) = spawn_inbox();
    let server = tokio::spawn(async move {
        let (conn, from) = listener.accept().await.unwrap();
        door.tcp(conn, from, inbox).await;
    });

    // 连上 TCP 后一言不发：十秒时不断（真网站不会这么急），一分钟后断。
    let mut client = TcpStream::connect(addr).await.unwrap();
    let mut buf = [0u8; 8];
    assert!(tokio::time::timeout(Duration::from_secs(55), client.read(&mut buf)).await.is_err());
    tokio::time::advance(Duration::from_secs(6)).await;
    assert_eq!(client.read(&mut buf).await.unwrap(), 0);
    server.await.unwrap();
}

const ALONE: &str = "MYNTHE_TEST_ALONE";

/// 把下面那项单独放进一个程序里再跑一遍，好数清楚缓冲。
#[test]
fn idle_streams_hold_no_buffers() {
    let name = "tests::limits::multi_user_seats_are_independent_and_idle_holds_zero_pool_bufs";
    let mut alone = std::process::Command::new(std::env::current_exe().unwrap());
    assert!(alone.args(["--exact", name]).env(ALONE, "1").status().unwrap().success());
}

#[tokio::test(flavor = "multi_thread")]
async fn multi_user_seats_are_independent_and_idle_holds_zero_pool_bufs() {
    let certs = CertBundle::generate();
    let target = tcp_target().await;
    let settings = format!(
        "name = \"{TEST_NAME}\"\ncert = \"{}\"\nkey = \"{}\"\n",
        certs.cert_path, certs.key_path
    );
    // 每位访客最多 1 条并发流：用户 0 占满后不影响用户 1。
    let door = build_door("naive", vec![("u0", "p0"), ("u1", "p1")], 1, &settings).unwrap();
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

    let line0 = build_client_line(
        "naive",
        port,
        &format!("username = \"u0\"\npassword = \"p0\"\nsni = \"{TEST_NAME}\"\n"),
        &certs.root_pem,
    );
    let line1 = build_client_line(
        "naive",
        port,
        &format!("username = \"u1\"\npassword = \"p1\"\nsni = \"{TEST_NAME}\"\n"),
        &certs.root_pem,
    );

    let mut s0 = within(line0.open(&target)).await.unwrap();
    s0.write_all(b"E0").await.unwrap();
    s0.flush().await.unwrap();
    assert_eq!(within(s0.read_u8()).await.unwrap(), b'0');

    // 用户 0 第二条流应被拒，但用户 1 的第一条流必须正常放行。
    let mut s0_extra = within(line0.open(&target)).await.unwrap();
    assert!(within(s0_extra.read_u8()).await.is_err());

    let mut s1 = within(line1.open(&target)).await.unwrap();
    s1.write_all(b"E1").await.unwrap();
    s1.flush().await.unwrap();
    assert_eq!(within(s1.read_u8()).await.unwrap(), b'1');

    // 空闲流不攥着任何 pool::Buf。这个数是整个程序合计的，只有单独跑时才看得准。
    if std::env::var_os(ALONE).is_some() {
        // 刚读到回话时，别的线程可能正写着协议自己的小包，那一块写完就还。一直不还的才算攥着。
        let given_back = async {
            while pool::lent() != 0 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        };
        let done = tokio::time::timeout(Duration::from_secs(5), given_back).await;
        assert!(done.is_ok(), "五秒了还攥着 {} 字节", pool::lent());
    }

    drop((s0, s1));
    line0.close();
    line1.close();
    door_task.abort();
    inbox_task.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn naive_door_drop_and_pre_auth_32k_limit() {
    let certs = CertBundle::generate();
    let target = tcp_target().await;
    let cover = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let settings = format!(
        "name = \"{TEST_NAME}\"\ncert = \"{}\"\nkey = \"{}\"\ncover = \"http://{}\"\n",
        certs.cert_path,
        certs.key_path,
        cover.local_addr().unwrap()
    );
    // 后备网站什么都收，拦下来的只能是上限。
    tokio::spawn(async move {
        while let Ok((mut conn, _)) = cover.accept().await {
            let _ = conn.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n").await;
        }
    });
    let door = build_door("naive", vec![("alice", "pass")], 32, &settings).unwrap();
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

    // 1. 未认证 POST 正文超过 32 KB 时必须被拒绝（重置流）。
    let hello = hello::Hello::load(Some(certs.root_pem.clone())).unwrap();
    let tcp = TcpStream::connect((IpAddr::V4(Ipv4Addr::LOCALHOST), port)).await.unwrap();
    let tls = hello.browser().unwrap().connect(TEST_NAME, tcp).await.unwrap();
    let (h2, driver) = h2::client::handshake(tls).await.unwrap();
    let drv = tokio::spawn(async move {
        let _ = driver.await;
    });
    let big_req = Request::builder()
        .method(Method::POST)
        .uri(format!("https://{TEST_NAME}/up"))
        .body(())
        .unwrap();
    let (rf, mut send) = h2.clone().ready().await.unwrap().send_request(big_req, false).unwrap();
    let _ = send.send_data(vec![b'a'; 40 << 10].into(), true);
    assert!(within(rf).await.is_err(), "未认证超过 32 KB 应被拒绝");
    drv.abort();

    // 2. 丢掉 Door 的 future 后，已建立的代理流必须立刻断开。
    let cfg = format!("username = \"alice\"\npassword = \"pass\"\nsni = \"{TEST_NAME}\"\n");
    let line = build_client_line("naive", port, &cfg, &certs.root_pem);
    let mut s = within(line.open(&target)).await.unwrap();
    s.write_all(b"Ehi").await.unwrap();
    s.flush().await.unwrap();
    let mut back = [0u8; 2];
    within(s.read_exact(&mut back)).await.unwrap();
    assert_eq!(&back, b"hi");

    door_task.abort();
    let _ = door_task.await;
    let mut end = [0u8; 1];
    assert!(matches!(within(s.read(&mut end)).await, Ok(0) | Err(_)));
    line.close();
    inbox_task.abort();
}

#[test]
fn all_fuzz_entrypoints_survive_arbitrary_bytes() {
    let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next_u8 = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        (seed & 0xff) as u8
    };
    let mut cases: Vec<Vec<u8>> =
        vec![vec![], vec![0], vec![0xff; 64], b"GET / HTTP/1.1\r\n\r\n".to_vec()];
    for len in [1usize, 3, 8, 17, 64, 256, 1024] {
        for _ in 0..32 {
            cases.push((0..len).map(|_| next_u8()).collect());
        }
    }
    for kind in crate::KINDS {
        assert!(!kind.fuzz.is_empty(), "{} 缺少乱数据入口", kind.name);
        for (_, func) in kind.fuzz {
            for input in &cases {
                func(input);
            }
        }
    }
    let _ = HeaderName::from_static("padding");
    let _ = HeaderValue::from_static("1");
}

async fn measure_line_throughput(
    line: &dyn line::Line,
    target: &model::Dest,
    total: usize,
) -> (f64, f64) {
    let t0 = Instant::now();
    let mut s = within(line.open(target)).await.unwrap();
    s.write_all(b"D").await.unwrap();
    s.write_u64(total as u64).await.unwrap();
    s.flush().await.unwrap();
    let mut buf = vec![0u8; 64 << 10];
    let mut got = 0usize;
    while got < total {
        let n = s.read(&mut buf).await.unwrap();
        if n == 0 {
            break;
        }
        got += n;
    }
    let dl_mbs = (got as f64 / (1024.0 * 1024.0)) / t0.elapsed().as_secs_f64();

    let t1 = Instant::now();
    let mut u = within(line.open(target)).await.unwrap();
    u.write_all(b"U").await.unwrap();
    u.write_u64(total as u64).await.unwrap();
    let mut sent = 0usize;
    while sent < total {
        let block: Vec<u8> = (sent..sent + (64 << 10)).map(pattern).collect();
        u.write_all(&block).await.unwrap();
        sent += block.len();
    }
    u.flush().await.unwrap();
    assert_eq!(u.read_u8().await.unwrap(), b'!');
    let ul_mbs = (sent as f64 / (1024.0 * 1024.0)) / t1.elapsed().as_secs_f64();
    (dl_mbs, ul_mbs)
}

async fn measure_idle_10k_naive(certs: &CertBundle) {
    let rss_kb = || -> usize {
        let out = std::process::Command::new("ps")
            .args(["-o", "rss=", "-p", &std::process::id().to_string()])
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout).trim().parse().unwrap_or(0)
    };
    let settings = format!(
        "name = \"{TEST_NAME}\"\ncert = \"{}\"\nkey = \"{}\"\n",
        certs.cert_path, certs.key_path
    );
    let door = build_door("naive", vec![("u", "p")], 20_000, &settings).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (inbox, mut rx) = tokio::sync::mpsc::channel(256);
    let held_server = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let held_clone = held_server.clone();
    let inbox_task = tokio::spawn(async move {
        while let Some(crate::Arrival::Stream { seat, stream, answer, .. }) = rx.recv().await {
            answer.tell(true);
            held_clone.lock().await.push((seat, stream));
        }
    });
    let door_task = tokio::spawn(async move {
        let mut conns = tokio::task::JoinSet::new();
        while let Ok((conn, from)) = listener.accept().await {
            let (door, inbox) = (door.clone(), inbox.clone());
            conns.spawn(async move {
                door.tcp(conn, from, inbox).await;
            });
        }
    });

    let before = rss_kb();
    let mut drivers = Vec::new();
    let mut client_streams = Vec::with_capacity(10_000);
    let hello = hello::Hello::load(Some(certs.root_pem.clone())).unwrap();
    for _ in 0..50 {
        let tcp = TcpStream::connect((IpAddr::V4(Ipv4Addr::LOCALHOST), port)).await.unwrap();
        let tls = hello.browser().unwrap().connect(TEST_NAME, tcp).await.unwrap();
        let (h2, conn) = h2::client::handshake(tls).await.unwrap();
        drivers.push(tokio::spawn(async move {
            let _ = conn.await;
        }));
        for _ in 0..200 {
            let req = Request::builder()
                .method(Method::CONNECT)
                .uri("127.0.0.1:443")
                .header(PROXY_AUTHORIZATION, "Basic dTpw")
                .body(())
                .unwrap();
            let (rf, send) = h2.clone().ready().await.unwrap().send_request(req, false).unwrap();
            let resp = rf.await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            client_streams.push((send, resp.into_body()));
        }
    }
    let after = rss_kb();
    let delta_kb = after.saturating_sub(before);
    println!(
        "IDLE 10000 NAIVE STREAMS: before={before}KB after={after}KB delta={delta_kb}KB (~{:.2} KB/stream 含双端), pool_lent={}",
        delta_kb as f64 / 10_000.0,
        pool::lent()
    );
    drop(client_streams);
    held_server.lock().await.clear();
    for d in drivers {
        d.abort();
    }
    door_task.abort();
    inbox_task.abort();
}

/// 性能与万级空闲流内存量测（按需运行：`cargo test -p serve perf_and_idle_memory -- --ignored --nocapture`）。
#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn perf_and_idle_memory() {
    let certs = CertBundle::generate();
    let target = tcp_target().await;
    let total = 64usize << 20;
    let settings = format!(
        "name = \"{TEST_NAME}\"\ncert = \"{}\"\nkey = \"{}\"\n",
        certs.cert_path, certs.key_path
    );

    let hy2_door = build_door("hy2", vec![("u", "p")], 64, &settings).unwrap();
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let hy2_port = sock.local_addr().unwrap().port();
    let (hy2_in, hy2_in_task) = spawn_inbox();
    let hy2_task = tokio::spawn(async move { hy2_door.udp(sock, hy2_in).await });
    let hy2_line = build_client_line(
        "hy2",
        hy2_port,
        &format!("password = \"p\"\nsni = \"{TEST_NAME}\"\n"),
        &certs.root_pem,
    );
    let (dl, ul) = measure_line_throughput(&*hy2_line, &target, total).await;
    println!("PERF HY2: download={dl:.1} MB/s upload={ul:.1} MB/s");
    hy2_line.close();
    hy2_task.abort();
    hy2_in_task.abort();

    let naive_door = build_door("naive", vec![("u", "p")], 64, &settings).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let naive_port = listener.local_addr().unwrap().port();
    let (n_in, n_in_task) = spawn_inbox();
    let naive_task = tokio::spawn(async move {
        let mut conns = tokio::task::JoinSet::new();
        while let Ok((conn, from)) = listener.accept().await {
            let (d, i) = (naive_door.clone(), n_in.clone());
            conns.spawn(async move { d.tcp(conn, from, i).await });
        }
    });
    let naive_line = build_client_line(
        "naive",
        naive_port,
        &format!("username = \"u\"\npassword = \"p\"\nsni = \"{TEST_NAME}\"\n"),
        &certs.root_pem,
    );
    let (dl, ul) = measure_line_throughput(&*naive_line, &target, total).await;
    println!("PERF NAIVE: download={dl:.1} MB/s upload={ul:.1} MB/s");
    naive_line.close();
    naive_task.abort();
    n_in_task.abort();

    measure_idle_10k_naive(&certs).await;
}
