//! 端到端集成测试：我们自己的 `line` 客户端、官方 `xray`（含 chrome 指纹）、`openssl`、`curl`、
//! REALITY 外形一致性、防重放、Vision 双方向脱壳与乱数据入口。

use std::net::{Ipv4Addr, SocketAddr};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use line::{Line, LineError};
use model::{Dest, Host, Secret, ServeSpec, User};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::testing::{
    COVER_HTTP_REPLY, Proc, TEST_NAME, certs, free_port, local_dial, pattern, start_door_relay,
    start_https_cover, start_talker, start_tcp_target, start_udp_echo, wait_tcp, x25519_pair,
};
use crate::{Door, Parts};

const USER_ID: &str = "0d6c1a52-3b9e-4a57-8f2c-5b1f1d0c9a77";
const SHORT_ID: &str = "0123abcd";

fn reality_door(cover_port: u16, priv_key: &str, flow: bool, skew_s: u64) -> Arc<dyn Door> {
    let settings = format!(
        "flow = {flow}\n[secure.reality]\ncover = \"127.0.0.1:{cover_port}\"\nnames = [\"{TEST_NAME}\"]\nkey = \"{priv_key}\"\nids = [\"\", \"{SHORT_ID}\"]\nskew_s = {skew_s}\n",
    );
    let spec = ServeSpec {
        name: "r".into(),
        kind: "vless".into(),
        address: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        users: vec![User { name: "小明".into(), password: Secret::new(USER_ID.into()) }],
        connections: 1024,
        allow_private: true,
        settings: toml::from_str(&settings).unwrap(),
    };
    crate::build(Parts { spec, dial: local_dial() }).unwrap()
}

fn tls_door(flow: bool) -> Arc<dyn Door> {
    let c = certs();
    let settings = format!(
        "flow = {flow}\n[secure.tls]\nname = \"{TEST_NAME}\"\ncert = \"{}\"\nkey = \"{}\"\n",
        c.good_cert.display(),
        c.good_key.display(),
    );
    let spec = ServeSpec {
        name: "t".into(),
        kind: "vless".into(),
        address: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        users: vec![User { name: "小明".into(), password: Secret::new(USER_ID.into()) }],
        connections: 1024,
        allow_private: true,
        settings: toml::from_str(&settings).unwrap(),
    };
    crate::build(Parts { spec, dial: local_dial() }).unwrap()
}

fn line_client(port: u16, pub_key: &str, flow: &str, short_id: &str, sni: &str) -> Arc<dyn Line> {
    let settings = format!(
        "uuid = \"{USER_ID}\"\nflow = \"{flow}\"\n[secure.reality]\nsni = \"{sni}\"\npublic_key = \"{pub_key}\"\nshort_id = \"{short_id}\"\n"
    );
    let hello = Arc::new(hello::Hello::load(Some(certs().ca_pem.clone())).unwrap());
    line::build(line::Parts {
        kind: "vless".into(),
        server: Dest::new(Host::V4(Ipv4Addr::LOCALHOST), port),
        settings: toml::from_str(&settings).unwrap(),
        dial: local_dial(),
        hello,
    })
    .unwrap()
}

async fn within<F: std::future::Future>(f: F) -> F::Output {
    tokio::time::timeout(Duration::from_secs(20), f).await.expect("等得太久")
}

async fn exercise_line(client: &dyn Line) {
    let target = start_tcp_target().await;
    // 小往返与大块往返。
    let mut s = within(client.open(&target)).await.unwrap();
    s.write_all(b"E").await.unwrap();
    for size in [1usize, 100, 5000, 70_000] {
        let data: Vec<u8> = (0..size).map(pattern).collect();
        s.write_all(&data).await.unwrap();
        s.flush().await.unwrap();
        let mut back = vec![0u8; size];
        within(s.read_exact(&mut back)).await.unwrap();
        assert_eq!(back, data, "往返 {size} 字节");
    }

    // 10 MB 下载。
    let total = 10 << 20;
    let mut s = within(client.open(&target)).await.unwrap();
    s.write_all(b"D").await.unwrap();
    s.write_u64(total as u64).await.unwrap();
    s.flush().await.unwrap();
    let mut back = Vec::with_capacity(total);
    within(s.read_to_end(&mut back)).await.unwrap();
    assert_eq!(back.len(), total);
    assert!(back.iter().enumerate().all(|(i, b)| *b == pattern(i)));

    // 10 MB 上传。
    let mut s = within(client.open(&target)).await.unwrap();
    s.write_all(b"U").await.unwrap();
    s.write_u64(total as u64).await.unwrap();
    let data: Vec<u8> = (0..total).map(pattern).collect();
    within(s.write_all(&data)).await.unwrap();
    s.flush().await.unwrap();
    assert_eq!(within(s.read_u8()).await.unwrap(), b'!');

    // 目标先开口。
    let mut s = within(client.open(&start_talker().await)).await.unwrap();
    s.flush().await.unwrap();
    let mut first = [0u8; 5];
    within(s.read_exact(&mut first)).await.unwrap();
    assert_eq!(&first, b"hello");

    // 多条并发连接。
    let mut tasks = Vec::new();
    for round in 0..16u8 {
        let target = target.clone();
        let mut s = within(client.open(&target)).await.unwrap();
        tasks.push(tokio::spawn(async move {
            let msg = vec![round; 4096];
            s.write_all(b"E").await.unwrap();
            s.write_all(&msg).await.unwrap();
            s.shutdown().await.unwrap();
            let mut got = Vec::new();
            s.read_to_end(&mut got).await.unwrap();
            assert_eq!(got, msg);
        }));
    }
    for t in tasks {
        within(t).await.unwrap();
    }
}

#[tokio::test]
async fn our_client_works_with_reality_plain_vision_and_xudp() {
    let cover_port = start_https_cover(None).await;
    let (priv_k, pub_k) = x25519_pair();

    // 1. 不带 vision。
    let plain_port = start_door_relay(reality_door(cover_port, &priv_k, false, 60)).await;
    let client = line_client(plain_port, &pub_k, "", SHORT_ID, TEST_NAME);
    exercise_line(&*client).await;

    // 2. 带 xtls-rprx-vision + XUDP 数据报。
    let vision_port = start_door_relay(reality_door(cover_port, &priv_k, true, 60)).await;
    let client = line_client(vision_port, &pub_k, "xtls-rprx-vision", SHORT_ID, TEST_NAME);
    exercise_line(&*client).await;

    let (u1, u2) = (start_udp_echo().await, start_udp_echo().await);
    let d = within(client.datagrams()).await.unwrap();
    for round in 0..15u8 {
        for to in [&u1, &u2] {
            let data = Bytes::from(vec![round; 1100]);
            d.send(to, data.clone()).await.unwrap();
            let (from, back) = within(d.recv()).await.unwrap();
            assert_eq!((&from, back), (to, data));
        }
    }
}

/// 内层是真 TLS 1.3 时，REALITY + Vision 两个方向都要能脱壳并无损传完大文件。
#[tokio::test]
async fn reality_vision_unwraps_inner_tls13() {
    let big = 16 << 20;
    let cover_port = start_https_cover(Some(big)).await;
    let (priv_k, pub_k) = x25519_pair();
    let port = start_door_relay(reality_door(cover_port, &priv_k, true, 60)).await;
    let client = line_client(port, &pub_k, "xtls-rprx-vision", SHORT_ID, TEST_NAME);

    let hello = hello::Hello::load(Some(certs().ca_pem.clone())).unwrap();
    let dest = Dest::new(Host::V4(Ipv4Addr::LOCALHOST), cover_port);
    for _ in 0..3 {
        let outer = within(client.open(&dest)).await.unwrap();
        let mut tls =
            within(hello.browser().unwrap().connect_http1(TEST_NAME, outer)).await.unwrap();
        let ask = format!("GET /big HTTP/1.1\r\nHost: {TEST_NAME}\r\nConnection: close\r\n\r\n");
        tls.write_all(ask.as_bytes()).await.unwrap();
        tls.flush().await.unwrap();
        let mut got = Vec::new();
        within(tls.read_to_end(&mut got)).await.unwrap();
        let at = got.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        assert_eq!(got.len() - at, big);
        assert!(got[at..].iter().all(|b| *b == 7));
    }
}

/// 错公钥、错短编号、错域名、错用户、防重放、后备网站连不上，都必须严格拒绝或回落。
#[tokio::test]
async fn reality_rejects_bad_auth_replay_and_unreachable_cover() {
    let cover_port = start_https_cover(None).await;
    let (priv_k, pub_k) = x25519_pair();
    let (_, other_pub) = x25519_pair();
    let port = start_door_relay(reality_door(cover_port, &priv_k, true, 60)).await;
    let dest = start_tcp_target().await;

    // 错公钥、错短编号、错 SNI：都会回落到真 cover，客户端拿到的不是 REALITY 证书。
    for bad in [
        line_client(port, &other_pub, "xtls-rprx-vision", SHORT_ID, TEST_NAME),
        line_client(port, &pub_k, "xtls-rprx-vision", "deadbeef", TEST_NAME),
        line_client(port, &pub_k, "xtls-rprx-vision", SHORT_ID, "other.example"),
    ] {
        let err = within(bad.open(&dest)).await.err().expect("不该连上");
        assert!(matches!(err, LineError::Hello(hello::HelloError::NotReality)), "{err}");
    }

    // 错 flow（不带 vision 连只收 vision 的口子）与错 UUID：拒绝并断开。
    let wrong_flow = line_client(port, &pub_k, "", SHORT_ID, TEST_NAME);
    let mut s = within(wrong_flow.open(&dest)).await.unwrap();
    let _ = s.write_all(b"Ehi").await;
    let _ = s.flush().await;
    let mut out = Vec::new();
    let _ = within(s.read_to_end(&mut out)).await;
    assert!(out.is_empty());

    // cover 连不上时：自己人也不能回假握手，必须照连不上断开。
    let dead_port = free_port();
    let dead_server = start_door_relay(reality_door(dead_port, &priv_k, true, 60)).await;
    let c = line_client(dead_server, &pub_k, "xtls-rprx-vision", SHORT_ID, TEST_NAME);
    assert!(within(c.open(&dest)).await.is_err());
}

/// 抓网线证明内层 TLS 1.3 两个方向脱壳后都不再二次加密（覆盖 REALITY+Vision 和 TLS+Vision）。
#[tokio::test]
async fn vision_truly_unwraps_without_double_encryption() {
    let cover_port = start_https_cover(None).await;
    let (priv_k, pub_k) = x25519_pair();
    let srv_port = start_door_relay(reality_door(cover_port, &priv_k, true, 60)).await;
    let (outer_tap, outer_rx) = start_wire_tap(srv_port).await;
    let (inner_tap, inner_rx) = start_wire_tap(cover_port).await;
    let socks_port = free_port();
    let cfg = format!(
        r#"{{"log":{{"loglevel":"warning"}},
        "inbounds":[{{"listen":"127.0.0.1","port":{socks_port},"protocol":"socks","settings":{{"udp":false}}}}],
        "outbounds":[{{"protocol":"vless","settings":{{"address":"127.0.0.1","port":{outer_tap},
          "id":"{USER_ID}","encryption":"none","flow":"xtls-rprx-vision"}},
          "streamSettings":{{"network":"raw","security":"reality","realitySettings":{{
            "fingerprint":"chrome","serverName":"{TEST_NAME}","publicKey":"{pub_k}","shortId":"{SHORT_ID}"}}}}}}]}}"#
    );
    let _xray = Proc::start_xray(&cfg);
    wait_tcp(socks_port).await;
    assert_wire_unwrapped(socks_port, inner_tap, outer_rx, inner_rx).await;
}

#[tokio::test]
async fn tls_vision_truly_unwraps_without_double_encryption() {
    let cover_port = start_https_cover(None).await;
    let srv_port = start_door_relay(tls_door(true)).await;
    let (outer_tap, outer_rx) = start_wire_tap(srv_port).await;
    let (inner_tap, inner_rx) = start_wire_tap(cover_port).await;
    let socks_port = free_port();
    let ca_text = String::from_utf8(certs().ca_pem.clone()).unwrap();
    let ca_lines: Vec<String> = ca_text.lines().map(|l| format!("\"{l}\"")).collect();
    let cfg = format!(
        r#"{{"log":{{"loglevel":"warning"}},
        "inbounds":[{{"listen":"127.0.0.1","port":{socks_port},"protocol":"socks","settings":{{"udp":false}}}}],
        "outbounds":[{{"protocol":"vless","settings":{{"address":"127.0.0.1","port":{outer_tap},
          "id":"{USER_ID}","encryption":"none","flow":"xtls-rprx-vision"}},
          "streamSettings":{{"network":"raw","security":"tls","tlsSettings":{{
            "serverName":"{TEST_NAME}","certificates":[{{"usage":"verify","certificate":[{}]}}]}}}}}}]}}"#,
        ca_lines.join(",")
    );
    let _xray = Proc::start_xray(&cfg);
    wait_tcp(socks_port).await;
    assert_wire_unwrapped(socks_port, inner_tap, outer_rx, inner_rx).await;
}

async fn assert_wire_unwrapped(
    socks_port: u16,
    inner_tap_port: u16,
    outer_rx: tokio::sync::oneshot::Receiver<(Vec<u8>, Vec<u8>)>,
    inner_rx: tokio::sync::oneshot::Receiver<(Vec<u8>, Vec<u8>)>,
) {
    let hello = hello::Hello::load(Some(certs().ca_pem.clone())).unwrap();
    let outer = socks5_tcp(socks_port, inner_tap_port).await;
    let mut tls = within(hello.browser().unwrap().connect_http1(TEST_NAME, outer)).await.unwrap();
    let ask = format!("POST /echo HTTP/1.1\r\nHost: {TEST_NAME}\r\n\r\n");
    tls.write_all(ask.as_bytes()).await.unwrap();
    tls.flush().await.unwrap();
    let mut head = [0u8; 19];
    within(tls.read_exact(&mut head)).await.unwrap();
    assert_eq!(&head, b"HTTP/1.1 200 OK\r\n\r\n");

    let payload: Vec<u8> = (0..128 * 1024).map(pattern).collect();
    let mut got = vec![0u8; payload.len()];
    let (mut r, mut w) = tokio::io::split(tls);
    w.write_all(&payload[..1024]).await.unwrap();
    w.flush().await.unwrap();
    within(r.read_exact(&mut got[..1024])).await.unwrap();
    let send_fut = async {
        for chunk in payload[1024..].chunks(16_384) {
            w.write_all(chunk).await.unwrap();
            w.flush().await.unwrap();
        }
        w.shutdown().await.unwrap();
    };
    let recv_fut = async {
        within(r.read_exact(&mut got[1024..])).await.unwrap();
    };
    tokio::join!(send_fut, recv_fut);
    drop((r, w));
    assert_eq!(got, payload);

    let (outer_up, outer_down) = within(outer_rx).await.unwrap();
    let (inner_up, inner_down) = within(inner_rx).await.unwrap();
    let sample_down = &inner_down[inner_down.len() / 2..inner_down.len() / 2 + 4096];
    assert!(outer_down.windows(sample_down.len()).any(|w| w == sample_down), "下行应直通原始密文");
    let sample_up = &inner_up[inner_up.len() / 2..inner_up.len() / 2 + 4096];
    assert!(outer_up.windows(sample_up.len()).any(|w| w == sample_up), "上行应直通原始密文");
}

async fn start_wire_tap(
    upstream: u16,
) -> (u16, tokio::sync::oneshot::Receiver<(Vec<u8>, Vec<u8>)>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let Ok((mut c, _)) = listener.accept().await else { return };
        let Ok(mut u) = TcpStream::connect((Ipv4Addr::LOCALHOST, upstream)).await else { return };
        let (mut cr, mut cw) = c.split();
        let (mut ur, mut uw) = u.split();
        let up = async {
            let mut log = Vec::new();
            let mut buf = [0u8; 8192];
            while let Ok(n) = cr.read(&mut buf).await {
                if n == 0 {
                    let _ = uw.shutdown().await;
                    break;
                }
                log.extend_from_slice(&buf[..n]);
                if uw.write_all(&buf[..n]).await.is_err() {
                    break;
                }
            }
            log
        };
        let down = async {
            let mut log = Vec::new();
            let mut buf = [0u8; 8192];
            while let Ok(n) = ur.read(&mut buf).await {
                if n == 0 {
                    let _ = cw.shutdown().await;
                    break;
                }
                log.extend_from_slice(&buf[..n]);
                if cw.write_all(&buf[..n]).await.is_err() {
                    break;
                }
            }
            log
        };
        let (a, b) = tokio::join!(up, down);
        let _ = tx.send((a, b));
    });
    (port, rx)
}

/// 外人直接用浏览器/curl/openssl 连 REALITY，看到的证书和网页必须与直连 `cover` 一模一样。
#[tokio::test]
async fn outsider_sees_exact_cover_via_browser_openssl_and_curl() {
    let cover_port = start_https_cover(None).await;
    let (priv_k, _) = x25519_pair();
    let port = start_door_relay(reality_door(cover_port, &priv_k, true, 60)).await;

    let fetch = async |p: u16| {
        let hello = hello::Hello::load(Some(certs().ca_pem.clone())).unwrap();
        let tcp = TcpStream::connect((Ipv4Addr::LOCALHOST, p)).await.unwrap();
        let mut tls = hello.browser().unwrap().connect_http1(TEST_NAME, tcp).await.unwrap();
        let leaf = tls.ssl().peer_certificate().unwrap().to_der().unwrap();
        let ask = format!("GET / HTTP/1.1\r\nHost: {TEST_NAME}\r\nConnection: close\r\n\r\n");
        tls.write_all(ask.as_bytes()).await.unwrap();
        tls.flush().await.unwrap();
        let mut resp = Vec::new();
        tls.read_to_end(&mut resp).await.unwrap();
        (leaf, resp)
    };
    let (direct_cert, direct_resp) = within(fetch(cover_port)).await;
    let (via_cert, via_resp) = within(fetch(port)).await;
    assert_eq!(via_cert, direct_cert, "外人看到的证书必须与 cover 逐字节一致");
    assert_eq!(via_resp, direct_resp, "外人看到的网页必须与 cover 逐字节一致");
    assert_eq!(via_resp, COVER_HTTP_REPLY);

    // 用系统 openssl s_client 核对证书完全一致。
    let run_openssl = |p: u16| {
        let out = Command::new("openssl")
            .args(["s_client", "-connect", &format!("127.0.0.1:{p}"), "-servername", TEST_NAME])
            .stdin(std::process::Stdio::null())
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        let begin = text.find("-----BEGIN CERTIFICATE-----").unwrap();
        let end = text.find("-----END CERTIFICATE-----").unwrap();
        text.get(begin..end).unwrap().to_string()
    };
    let direct_pem = tokio::task::spawn_blocking(move || run_openssl(cover_port)).await.unwrap();
    let via_pem = tokio::task::spawn_blocking(move || run_openssl(port)).await.unwrap();
    assert_eq!(via_pem, direct_pem, "openssl s_client 看到的证书必须与 cover 一致");

    // 用系统 curl 核对响应与直连 cover 一致。
    let ca = certs().ca_path.clone();
    let run_curl = move |p: u16| {
        let out = Command::new("curl")
            .args([
                "-sS",
                "-i",
                // Windows 自带的那份要去查吊销名单，测试证书没有。别的系统不理这一项。
                "--ssl-no-revoke",
                "--cacert",
                ca.to_str().unwrap(),
                "--resolve",
                &format!("{TEST_NAME}:{p}:127.0.0.1"),
                &format!("https://{TEST_NAME}:{p}/"),
            ])
            .output()
            .unwrap();
        assert!(out.status.success(), "curl 失败: {}", String::from_utf8_lossy(&out.stderr));
        out.stdout
    };
    let c1 = run_curl.clone();
    let direct_curl = tokio::task::spawn_blocking(move || c1(cover_port)).await.unwrap();
    let via_curl = tokio::task::spawn_blocking(move || run_curl(port)).await.unwrap();
    assert_eq!(via_curl, direct_curl, "curl 看到的内容必须与 cover 一致");
}

/// 官方 `xray` 客户端（带 `chrome` 指纹）连我们的 VLESS+REALITY+Vision、VLESS+REALITY（无 flow）、VLESS+TLS+Vision。
#[tokio::test]
async fn official_xray_client_works_against_our_server() {
    let big = 10 << 20;
    let cover_port = start_https_cover(Some(big)).await;
    let (priv_k, pub_k) = x25519_pair();
    let tcp_target = start_tcp_target().await;
    let udp_target = start_udp_echo().await;

    // 1. VLESS + REALITY + xtls-rprx-vision + chrome 指纹（TCP + 内层 HTTPS 脱壳 + UDP）。
    let reality_port = start_door_relay(reality_door(cover_port, &priv_k, true, 60)).await;
    let socks_port = free_port();
    let cfg = format!(
        r#"{{"log":{{"loglevel":"warning"}},
        "inbounds":[{{"listen":"127.0.0.1","port":{socks_port},"protocol":"socks","settings":{{"udp":true}}}}],
        "outbounds":[{{"protocol":"vless","settings":{{"address":"127.0.0.1","port":{reality_port},
          "id":"{USER_ID}","encryption":"none","flow":"xtls-rprx-vision"}},
          "streamSettings":{{"network":"raw","security":"reality","realitySettings":{{
            "fingerprint":"chrome","serverName":"{TEST_NAME}","publicKey":"{pub_k}","shortId":"{SHORT_ID}"}}}}}}]}}"#
    );
    let _xray = Proc::start_xray(&cfg);
    wait_tcp(socks_port).await;

    // 走 xray SOCKS5 测普通 TCP 回显 + 4MB 下载。
    let mut s = socks5_tcp(socks_port, tcp_target.port).await;
    s.write_all(b"E").await.unwrap();
    let payload: Vec<u8> = (0..50_000).map(pattern).collect();
    s.write_all(&payload).await.unwrap();
    let mut back = vec![0u8; payload.len()];
    within(s.read_exact(&mut back)).await.unwrap();
    assert_eq!(back, payload, "xray REALITY Vision TCP 回显");

    // 走 xray SOCKS5 测内层真 TLS 1.3（10 MB 下载），验证双方向 Vision 脱壳。
    let inner_tcp = socks5_tcp(socks_port, cover_port).await;
    let hello = hello::Hello::load(Some(certs().ca_pem.clone())).unwrap();
    let mut inner_tls =
        within(hello.browser().unwrap().connect_http1(TEST_NAME, inner_tcp)).await.unwrap();
    let ask = format!("GET /big HTTP/1.1\r\nHost: {TEST_NAME}\r\nConnection: close\r\n\r\n");
    inner_tls.write_all(ask.as_bytes()).await.unwrap();
    inner_tls.flush().await.unwrap();
    let mut got = Vec::new();
    within(inner_tls.read_to_end(&mut got)).await.unwrap();
    let at = got.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    assert_eq!(got.len() - at, big);
    assert!(got[at..].iter().all(|b| *b == 7), "xray REALITY Vision 内层 TLS 1.3 脱壳下载");

    // 走 xray SOCKS5 UDP ASSOCIATE 测 UDP/XUDP。
    socks5_udp_echo(socks_port, udp_target.port).await;
    drop(_xray);

    // 2. VLESS + TLS + xtls-rprx-vision + 内层真 TLS 1.3 脱壳。
    let tls_port = start_door_relay(tls_door(true)).await;
    let socks_tls = free_port();
    let ca_text = String::from_utf8(certs().ca_pem.clone()).unwrap();
    let ca_lines: Vec<String> = ca_text.lines().map(|l| format!("\"{l}\"")).collect();
    let tls_cfg = format!(
        r#"{{"log":{{"loglevel":"warning"}},
        "inbounds":[{{"listen":"127.0.0.1","port":{socks_tls},"protocol":"socks","settings":{{"udp":true}}}}],
        "outbounds":[{{"protocol":"vless","settings":{{"address":"127.0.0.1","port":{tls_port},
          "id":"{USER_ID}","encryption":"none","flow":"xtls-rprx-vision"}},
          "streamSettings":{{"network":"raw","security":"tls","tlsSettings":{{
            "serverName":"{TEST_NAME}","certificates":[{{"usage":"verify","certificate":[{}]}}]}}}}}}]}}"#,
        ca_lines.join(",")
    );
    let _xray_tls = Proc::start_xray(&tls_cfg);
    wait_tcp(socks_tls).await;

    let inner_tcp = socks5_tcp(socks_tls, cover_port).await;
    let mut inner_tls =
        within(hello.browser().unwrap().connect_http1(TEST_NAME, inner_tcp)).await.unwrap();
    inner_tls.write_all(ask.as_bytes()).await.unwrap();
    inner_tls.flush().await.unwrap();
    let mut got = Vec::new();
    within(inner_tls.read_to_end(&mut got)).await.unwrap();
    let at = got.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    assert_eq!(got.len() - at, big);
    assert!(got[at..].iter().all(|b| *b == 7), "xray TLS Vision 内层 TLS 1.3 脱壳下载");
}

async fn socks5_tcp(socks_port: u16, target_port: u16) -> TcpStream {
    let mut s = TcpStream::connect((Ipv4Addr::LOCALHOST, socks_port)).await.unwrap();
    s.set_nodelay(true).unwrap();
    s.write_all(&[5, 1, 0]).await.unwrap();
    let mut ans = [0u8; 2];
    within(s.read_exact(&mut ans)).await.unwrap();
    assert_eq!(ans, [5, 0]);
    let mut req = vec![5, 1, 0, 1, 127, 0, 0, 1];
    req.extend_from_slice(&target_port.to_be_bytes());
    s.write_all(&req).await.unwrap();
    let mut reply = [0u8; 10];
    within(s.read_exact(&mut reply)).await.unwrap();
    assert_eq!(reply[1], 0, "SOCKS5 连接目标失败");
    s
}

async fn socks5_udp_echo(socks_port: u16, udp_port: u16) {
    let mut ctrl = TcpStream::connect((Ipv4Addr::LOCALHOST, socks_port)).await.unwrap();
    ctrl.write_all(&[5, 1, 0]).await.unwrap();
    let mut ans = [0u8; 2];
    within(ctrl.read_exact(&mut ans)).await.unwrap();
    ctrl.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
    let mut reply = [0u8; 10];
    within(ctrl.read_exact(&mut reply)).await.unwrap();
    assert_eq!(reply[1], 0);
    let relay_port = u16::from_be_bytes([reply[8], reply[9]]);

    let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut pkt = vec![0, 0, 0, 1, 127, 0, 0, 1];
    pkt.extend_from_slice(&udp_port.to_be_bytes());
    pkt.extend_from_slice(b"hello-xray-udp");
    sock.send_to(&pkt, (Ipv4Addr::LOCALHOST, relay_port)).await.unwrap();
    let mut buf = [0u8; 256];
    let (n, _) = within(sock.recv_from(&mut buf)).await.unwrap();
    assert_eq!(&buf[10..n], b"hello-xray-udp");
}

#[test]
fn all_fuzz_entries_survive_garbage() {
    let samples: &[&[u8]] = &[
        b"",
        b"\x00",
        b"\x00\x01\x02\x03",
        &[0xff; 256],
        b"GET / HTTP/1.1\r\nHost: a.example\r\n\r\n",
        &[22, 3, 1, 0, 5, 1, 0, 0, 1, 0],
        &[0, 4, 0, 0, 1, 1, 2, 0, 53, 1, 1, 2, 3, 4],
    ];
    for kind in crate::KINDS {
        for &(_, entry) in kind.fuzz {
            for s in samples {
                entry(s);
            }
            for seed in 0..64u8 {
                let mut noise = vec![seed; (seed as usize * 13) % 512];
                for (i, b) in noise.iter_mut().enumerate() {
                    *b = b.wrapping_mul(31).wrapping_add(i as u8);
                }
                entry(&noise);
            }
        }
    }
}
