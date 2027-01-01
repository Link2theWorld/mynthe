//! `web` 的单元测试：网址解析、HTTP/1.1、HTTP/2、证书核对、并发、取消与乱数据。
//!
//! 假服务器通过进程内内存双工流（`tokio::io::duplex`）连接，无需抢端口，也不依赖外部网络。

mod url;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use boring::asn1::Asn1Time;
use boring::bn::BigNum;
use boring::ec::{EcGroup, EcKey};
use boring::hash::MessageDigest;
use boring::nid::Nid;
use boring::pkey::PKey;
use boring::ssl::{AlpnError, SslAcceptor, SslFiletype, SslMethod};
use boring::x509::extension::{
    BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAlternativeName,
};
use boring::x509::{X509, X509NameBuilder};
use bytes::Bytes;
use hello::{CertError, Hello, HelloError};
use http::{Response, StatusCode};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::sync::{Barrier, Notify};
use tokio::time::timeout;

use crate::{Ask, FUZZ, Session, Url, WebError};

const NAME: &str = "test.example";
const H1_ALPN: &[u8] = b"\x08http/1.1";
const H2_ALPN: &[u8] = b"\x02h2";
const PIPE: usize = 64 << 10;

fn cert_path(name: &str) -> PathBuf {
    let start = Path::new(env!("CARGO_MANIFEST_DIR"));
    start
        .ancestors()
        .map(|p| p.join("e2e/certs").join(name))
        .find(|p| p.exists())
        .unwrap_or_else(|| panic!("找不到测试证书 {name}，请先运行 bash e2e/make_certs.sh"))
}

fn test_hello() -> Hello {
    Hello::load(Some(std::fs::read(cert_path("root.pem")).unwrap())).unwrap()
}

fn acceptor(cert: &str, key: &str, alpn: &'static [u8]) -> SslAcceptor {
    let mut tls = SslAcceptor::mozilla_modern(SslMethod::tls()).unwrap();
    tls.set_certificate_chain_file(cert_path(cert)).unwrap();
    tls.set_private_key_file(cert_path(key), SslFiletype::PEM).unwrap();
    tls.set_alpn_select_callback(move |_, offered| {
        boring::ssl::select_next_proto(alpn, offered).ok_or(AlpnError::NOACK)
    });
    tls.build()
}

/// 用测试根证书在内存里签一张带 IP SAN 的叶证书，测 IP 目标的 TLS 核对。
fn ip_acceptor(ips: &[&str], alpn: &'static [u8]) -> SslAcceptor {
    let ca_cert = X509::from_pem(&std::fs::read(cert_path("root.pem")).unwrap()).unwrap();
    let ca_key =
        PKey::private_key_from_pem(&std::fs::read(cert_path("root.key")).unwrap()).unwrap();
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    let key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();

    let mut b = X509::builder().unwrap();
    b.set_version(2).unwrap();
    let serial = BigNum::from_u32(42).unwrap().to_asn1_integer().unwrap();
    b.set_serial_number(&serial).unwrap();
    let mut subj = X509NameBuilder::new().unwrap();
    subj.append_entry_by_text("CN", "ip-test").unwrap();
    b.set_subject_name(&subj.build()).unwrap();
    b.set_issuer_name(ca_cert.subject_name()).unwrap();
    b.set_pubkey(&key).unwrap();
    b.set_not_before(&Asn1Time::days_from_now(0).unwrap()).unwrap();
    b.set_not_after(&Asn1Time::days_from_now(30).unwrap()).unwrap();
    b.append_extension(&BasicConstraints::new().build().unwrap()).unwrap();
    b.append_extension(&KeyUsage::new().digital_signature().build().unwrap()).unwrap();
    b.append_extension(&ExtendedKeyUsage::new().server_auth().build().unwrap()).unwrap();
    let mut san = SubjectAlternativeName::new();
    for ip in ips {
        san.ip(ip);
    }
    let ext = san.build(&b.x509v3_context(Some(&ca_cert), None)).unwrap();
    b.append_extension(&ext).unwrap();
    b.sign(&ca_key, MessageDigest::sha256()).unwrap();
    let leaf = b.build();

    let mut tls = SslAcceptor::mozilla_modern(SslMethod::tls()).unwrap();
    tls.set_certificate(&leaf).unwrap();
    tls.add_extra_chain_cert(ca_cert).unwrap();
    tls.set_private_key(&key).unwrap();
    tls.set_alpn_select_callback(move |_, offered| {
        boring::ssl::select_next_proto(alpn, offered).ok_or(AlpnError::NOACK)
    });
    tls.build()
}

async fn within<F: std::future::Future>(f: F) -> F::Output {
    timeout(Duration::from_secs(10), f).await.expect("测试超时")
}

fn pair() -> (DuplexStream, DuplexStream) {
    tokio::io::duplex(PIPE)
}

fn get<'a>(url: &'a Url, most: usize) -> Ask<'a> {
    Ask { method: "GET", url, headers: &[], body: Bytes::new(), most, clip: false }
}

async fn read_h1_req<S: AsyncReadExt + Unpin>(s: &mut S) -> Option<(String, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 1024];
    let head_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        let n = s.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
    };
    let head = String::from_utf8(buf[..head_end].to_vec()).ok()?;
    let cl = head
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case("content-length").then(|| v.trim().parse::<usize>().ok())?
        })
        .unwrap_or(0);
    let mut body = buf[head_end..].to_vec();
    while body.len() < cl {
        let n = s.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(cl);
    Some((head, body))
}

#[tokio::test]
async fn h1_tls_normal_and_no_magic() {
    let (client, server_io) = pair();
    let tls = acceptor("good.pem", "good.key", H1_ALPN);
    let server = tokio::spawn(async move {
        let mut s = tokio_boring::accept(&tls, server_io).await.unwrap();
        let (head, body) = read_h1_req(&mut s).await.unwrap();
        assert!(head.starts_with("POST /echo?a=1 HTTP/1.1\r\n") && body == b"ping");
        let reply = b"HTTP/1.1 302 Found\r\nLocation: /other\r\nSet-Cookie: sid=1\r\n\
                      Content-Encoding: gzip\r\nContent-Length: 4\r\n\r\nraw!";
        s.write_all(reply).await.unwrap();

        let (head, _) = read_h1_req(&mut s).await.unwrap();
        assert!(!head.to_ascii_lowercase().contains("cookie:"));
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 99999\r\n\r\n").await.unwrap();

        let _ = read_h1_req(&mut s).await.unwrap();
        s.write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 3\r\n\r\nbye")
            .await
            .unwrap();
        s.shutdown().await.unwrap();
    });

    let hello = test_hello();
    let u1 = Url::parse(&format!("https://{NAME}/echo?a=1")).unwrap();
    let sess = within(Session::open(Box::new(client), &hello, &u1)).await.unwrap();
    let ans = within(sess.send(&Ask {
        method: "POST",
        url: &u1,
        headers: &[("X-Test", "ok")],
        body: Bytes::from_static(b"ping"),
        most: 1024,
        clip: false,
    }))
    .await
    .unwrap();
    assert_eq!((ans.status, &ans.body[..]), (302, b"raw!".as_slice()));
    assert!(ans.headers.iter().any(|(k, v)| &**k == "content-encoding" && &**v == b"gzip"));

    let u2 = Url::parse(&format!("https://{NAME}/info")).unwrap();
    let ans = within(sess.send(&Ask { method: "HEAD", ..get(&u2, 10) })).await.unwrap();
    assert!(ans.body.is_empty() && sess.alive());

    let ans = within(sess.send(&get(&u2, 10))).await.unwrap();
    assert_eq!(&ans.body[..], b"bye");
    assert!(!sess.alive());
    assert!(matches!(sess.send(&get(&u2, 10)).await, Err(WebError::Closed)));
    within(server).await.unwrap();
}

#[tokio::test]
async fn h1_chunked_and_until_close() {
    let hello = test_hello();
    let url = Url::parse("http://127.0.0.1/c").unwrap();

    // 分块传输：带 100 Continue、扩展、尾头，按 3 字节切分测跨包边界
    let (c, mut s) = pair();
    let srv = tokio::spawn(async move {
        let _ = read_h1_req(&mut s).await.unwrap();
        s.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await.unwrap();
        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nX-Mix: Val\r\n\r\n\
                        5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\nX-Tail: ok\r\n\r\n";
        for part in chunked.chunks(3) {
            s.write_all(part).await.unwrap();
            s.flush().await.unwrap();
        }
    });
    let sess = Session::open(Box::new(c), &hello, &url).await.unwrap();
    let ans = within(sess.send(&get(&url, 1024))).await.unwrap();
    assert_eq!((ans.status, &ans.body[..]), (200, b"hello world".as_slice()));
    assert!(ans.headers.iter().any(|(k, v)| &**k == "x-mix" && &**v == b"Val"));
    assert!(sess.alive());
    drop(sess);
    within(srv).await.unwrap();

    // 读到断开为止
    let (c, mut s) = pair();
    let srv = tokio::spawn(async move {
        let _ = read_h1_req(&mut s).await.unwrap();
        s.write_all(b"HTTP/1.1 200 OK\r\n\r\nabc").await.unwrap();
        s.write_all(b"def").await.unwrap();
        s.shutdown().await.unwrap();
    });
    let sess = Session::open(Box::new(c), &hello, &url).await.unwrap();
    let ans = within(sess.send(&get(&url, 10))).await.unwrap();
    assert_eq!(&ans.body[..], b"abcdef");
    assert!(!sess.alive());
    within(srv).await.unwrap();
}

/// 说好只要前面一段的：太长了不算错，给那么多就停，也不等对方发完。
#[tokio::test]
async fn h1_clips_when_asked_to() {
    let hello = test_hello();
    let url = Url::parse("http://127.0.0.1/big").unwrap();
    let payloads: [(&[u8], &[u8]); 3] = [
        (b"HTTP/1.1 200 OK\r\nContent-Length: 5000\r\n\r\n1234567890123", b"1234567890"),
        (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n1234\r\n64\r\n567", b"1234"),
        (b"HTTP/1.1 200 OK\r\n\r\n12345678901", b"1234567890"),
    ];
    for (raw, want) in payloads {
        let (c, mut s) = pair();
        let srv = tokio::spawn(async move {
            let _ = read_h1_req(&mut s).await.unwrap();
            s.write_all(raw).await.unwrap();
            let _ = s.read(&mut [0; 8]).await;
        });
        let sess = Session::open(Box::new(c), &hello, &url).await.unwrap();
        let ans = within(sess.send(&Ask { clip: true, ..get(&url, 10) })).await.unwrap();
        assert_eq!((&ans.body[..], sess.alive()), (want, false));
        within(srv).await.unwrap();
    }
}

#[tokio::test]
async fn h1_too_big_stops_immediately() {
    let hello = test_hello();
    let url = Url::parse("http://127.0.0.1/big").unwrap();
    // 三种传输方式都在发现超过 most 的那一刻立刻报 TooBig，不等对方发完
    let payloads: [&[u8]; 3] = [
        b"HTTP/1.1 200 OK\r\nContent-Length: 5000\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n64\r\n",
        b"HTTP/1.1 200 OK\r\n\r\n12345678901",
    ];
    for raw in payloads {
        let (c, mut s) = pair();
        let srv = tokio::spawn(async move {
            let _ = read_h1_req(&mut s).await.unwrap();
            s.write_all(raw).await.unwrap();
            let mut buf = [0u8; 8];
            let _ = s.read(&mut buf).await;
        });
        let sess = Session::open(Box::new(c), &hello, &url).await.unwrap();
        let err = within(sess.send(&get(&url, 10))).await.err().unwrap();
        assert!(matches!(err, WebError::TooBig) && !sess.alive());
        within(srv).await.unwrap();
    }
}

#[tokio::test]
async fn h1_truncated_cancel_and_twenty_concurrent() {
    let hello = test_hello();
    let url = Url::parse("http://127.0.0.1/t").unwrap();

    // 1. 半截断开
    let (c, mut s) = pair();
    let srv = tokio::spawn(async move {
        let _ = read_h1_req(&mut s).await.unwrap();
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\nhalf").await.unwrap();
    });
    let sess = Session::open(Box::new(c), &hello, &url).await.unwrap();
    assert!(matches!(within(sess.send(&get(&url, 100))).await, Err(WebError::Closed)));
    assert!(!sess.alive());
    within(srv).await.unwrap();

    // 2. 半路丢掉 send future 后连接作废
    let got_req = Arc::new(Notify::new());
    let got_req_srv = got_req.clone();
    let (c, mut s) = pair();
    let srv = tokio::spawn(async move {
        let _ = read_h1_req(&mut s).await.unwrap();
        got_req_srv.notify_one();
        let mut buf = [0u8; 8];
        let _ = s.read(&mut buf).await;
    });
    let sess = Session::open(Box::new(c), &hello, &url).await.unwrap();
    {
        let ask = get(&url, 100);
        let fut = sess.send(&ask);
        tokio::pin!(fut);
        tokio::select! {
            _ = &mut fut => panic!("服务器还没回"),
            () = got_req.notified() => {}
        }
    }
    assert!(!sess.alive());
    assert!(matches!(sess.send(&get(&url, 100)).await, Err(WebError::Closed)));
    within(srv).await.unwrap();

    // 3. 同时发二十个请求，在同一条连接上排队全部成功
    let served = Arc::new(AtomicUsize::new(0));
    let served_srv = served.clone();
    let (c, mut s) = pair();
    let srv = tokio::spawn(async move {
        while let Some((head, _)) = read_h1_req(&mut s).await {
            let path = head.lines().next().unwrap().split_whitespace().nth(1).unwrap();
            let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{path}", path.len());
            s.write_all(resp.as_bytes()).await.unwrap();
            served_srv.fetch_add(1, Ordering::SeqCst);
        }
    });
    let sess = Arc::new(Session::open(Box::new(c), &hello, &url).await.unwrap());
    let mut set = tokio::task::JoinSet::new();
    for i in 0..20 {
        let sess = sess.clone();
        let u = Url::parse(&format!("http://127.0.0.1/item/{i}")).unwrap();
        set.spawn(async move {
            let ans = sess.send(&get(&u, 64)).await.unwrap();
            assert_eq!((ans.status, &ans.body[..]), (200, format!("/item/{i}").as_bytes()));
        });
    }
    while let Some(res) = within(set.join_next()).await {
        res.unwrap();
    }
    assert_eq!(served.load(Ordering::SeqCst), 20);
    assert!(sess.alive());
    drop(sess);
    within(srv).await.unwrap();
}

#[tokio::test]
async fn h1_rejects_header_injection_and_bad_responses() {
    let hello = test_hello();
    let url = Url::parse("http://127.0.0.1/").unwrap();
    let mut too_many = String::from("HTTP/1.1 200 OK\r\n");
    for i in 0..70 {
        too_many.push_str(&format!("X-H{i}: v\r\n"));
    }
    too_many.push_str("\r\n");
    let too_big_head = format!("HTTP/1.1 200 OK\r\nX-Big: {}\r\n\r\n", "a".repeat(33 << 10));

    // 先测请求头混进换行直接被拒，且不废连接
    let (c, mut s) = pair();
    let srv = tokio::spawn(async move {
        let _ = read_h1_req(&mut s).await.unwrap();
        let _ = s.write_all(too_many.as_bytes()).await;
    });
    let sess = Session::open(Box::new(c), &hello, &url).await.unwrap();
    for headers in [&[("X-A", "1\r\nEvil: 2")][..], &[("Bad\nName", "1")][..]] {
        let err = sess.send(&Ask { headers, ..get(&url, 64) }).await.err().unwrap();
        assert!(matches!(err, WebError::Protocol(_)) && sess.alive());
    }
    assert!(matches!(within(sess.send(&get(&url, 64))).await, Err(WebError::Protocol(_))));
    within(srv).await.unwrap();

    // 再测超过 32 KB 的回应头
    let (c, mut s) = pair();
    let srv = tokio::spawn(async move {
        let _ = read_h1_req(&mut s).await.unwrap();
        let _ = s.write_all(too_big_head.as_bytes()).await;
    });
    let sess = Session::open(Box::new(c), &hello, &url).await.unwrap();
    assert!(matches!(within(sess.send(&get(&url, 64))).await, Err(WebError::Protocol(_))));
    within(srv).await.unwrap();
}

fn spawn_h2_server(
    server_io: DuplexStream,
    tls: SslAcceptor,
    barrier: Arc<Barrier>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let tls_s = tokio_boring::accept(&tls, server_io).await.unwrap();
        let mut h2s = h2::server::handshake(tls_s).await.unwrap();
        while let Some(Ok((mut req, mut respond))) = h2s.accept().await {
            let path = req.uri().path().to_string();
            let bar = barrier.clone();
            tokio::spawn(async move {
                let mut got = Vec::new();
                while let Some(Ok(chunk)) = req.body_mut().data().await {
                    got.extend_from_slice(&chunk);
                    let _ = req.body_mut().flow_control().release_capacity(chunk.len());
                }
                match path.as_str() {
                    "/echo" => {
                        let resp = Response::builder().status(StatusCode::OK).body(()).unwrap();
                        let mut send = respond.send_response(resp, false).unwrap();
                        send.send_data(got.into(), true).unwrap();
                    }
                    "/big" => {
                        let resp = Response::builder().status(StatusCode::OK).body(()).unwrap();
                        let mut send = respond.send_response(resp, false).unwrap();
                        let _ = send.send_data(Bytes::from(vec![b'x'; 200]), false);
                        let _ = std::future::poll_fn(|cx| send.poll_reset(cx)).await;
                    }
                    "/big-cl" => {
                        let resp = Response::builder()
                            .status(StatusCode::OK)
                            .header("content-length", "5000")
                            .body(())
                            .unwrap();
                        let mut send = respond.send_response(resp, false).unwrap();
                        let _ = std::future::poll_fn(|cx| send.poll_reset(cx)).await;
                    }
                    "/cut" => {
                        let resp = Response::builder().status(StatusCode::OK).body(()).unwrap();
                        let mut send = respond.send_response(resp, false).unwrap();
                        let _ = send.send_data(Bytes::from_static(b"part"), false);
                        send.send_reset(h2::Reason::INTERNAL_ERROR);
                    }
                    _ if path.starts_with("/par/") => {
                        bar.wait().await;
                        let resp = Response::builder().status(StatusCode::OK).body(()).unwrap();
                        let mut send = respond.send_response(resp, false).unwrap();
                        send.send_data(Bytes::from(path), true).unwrap();
                    }
                    _ => {}
                }
            });
        }
    })
}

#[tokio::test]
async fn h2_normal_concurrent_too_big_truncated_and_drop() {
    let (client, server_io) = pair();
    let server = spawn_h2_server(
        server_io,
        acceptor("good.pem", "good.key", H2_ALPN),
        Arc::new(Barrier::new(20)),
    );
    let hello = test_hello();
    let echo = Url::parse(&format!("https://{NAME}/echo")).unwrap();
    let sess = Arc::new(within(Session::open(Box::new(client), &hello, &echo)).await.unwrap());
    assert!(sess.alive());

    // 1. 大正文 POST（超过初始 64 KB 流控窗口）
    let big_post = Bytes::from(vec![0x5a; 80_000]);
    let ans = within(sess.send(&Ask {
        method: "POST",
        url: &echo,
        headers: &[("content-type", "application/octet-stream")],
        body: big_post.clone(),
        most: 100_000,
        clip: false,
    }))
    .await
    .unwrap();
    assert_eq!((ans.status, &ans.body), (200, &big_post));

    // 2. 同时 20 个并发请求（服务端等齐 20 个才回）
    let mut set = tokio::task::JoinSet::new();
    for i in 0..20 {
        let sess = sess.clone();
        let u = Url::parse(&format!("https://{NAME}/par/{i}")).unwrap();
        set.spawn(async move {
            let ans = sess.send(&get(&u, 64)).await.unwrap();
            assert_eq!(&ans.body[..], format!("/par/{i}").as_bytes());
        });
    }
    while let Some(res) = within(set.join_next()).await {
        res.unwrap();
    }

    // 3. 流式超限、长度头超限、半截断开
    for (path, want_big) in [("/big", true), ("/big-cl", true), ("/cut", false)] {
        let u = Url::parse(&format!("https://{NAME}{path}")).unwrap();
        let err = within(sess.send(&get(&u, 50))).await.err().unwrap();
        assert!(if want_big {
            matches!(err, WebError::TooBig)
        } else {
            matches!(err, WebError::Closed)
        });
        assert!(sess.alive());
    }

    let u = Url::parse(&format!("https://{NAME}/big")).unwrap();
    let ans = within(sess.send(&Ask { clip: true, ..get(&u, 50) })).await.unwrap();
    assert_eq!((ans.status, ans.body.len(), sess.alive()), (200, 50, true));

    // 4. 丢掉 Session 后后台任务停止，服务端连接跟着结束
    drop(sess);
    within(server).await.unwrap();
}

#[tokio::test]
async fn tls_bad_certificates_and_ip_verification() {
    let hello = test_hello();
    let cases = [
        ("other.pem", "other.key", CertError::WrongName),
        ("expired.pem", "expired.key", CertError::Expired),
        ("self.pem", "self.key", CertError::Untrusted),
    ];
    for (cert, key, want) in cases {
        for alpn in [H1_ALPN, H2_ALPN] {
            let (c, s) = pair();
            let tls = acceptor(cert, key, alpn);
            let srv = tokio::spawn(async move {
                let _ = tokio_boring::accept(&tls, s).await;
            });
            let url = Url::parse(&format!("https://{NAME}/")).unwrap();
            let res = within(Session::open(Box::new(c), &hello, &url)).await;
            assert!(matches!(res, Err(WebError::Hello(HelloError::Cert(c))) if c == want));
            let _ = within(srv).await;
        }
    }

    // 用 IPv4 和 IPv6 连带 IP SAN 的合法证书：验证 hello 能正确核对 IP 证书
    for (url_text, ip) in [("https://127.0.0.1/ok", "127.0.0.1"), ("https://[::1]/ok", "::1")] {
        let (c, s) = pair();
        let tls = ip_acceptor(&[ip], H1_ALPN);
        let srv = tokio::spawn(async move {
            let mut s = tokio_boring::accept(&tls, s).await.unwrap();
            let _ = read_h1_req(&mut s).await.unwrap();
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await.unwrap();
        });
        let url = Url::parse(url_text).unwrap();
        let sess = within(Session::open(Box::new(c), &hello, &url)).await.unwrap();
        let ans = within(sess.send(&get(&url, 32))).await.unwrap();
        assert_eq!(&ans.body[..], b"ok");
        drop(sess);
        within(srv).await.unwrap();
    }
}

#[test]
fn fuzz_entries_never_panic() {
    let samples: &[&[u8]] = &[
        b"",
        b"\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 99999999999999999999999999\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 1, 2\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n",
        b"5\r\nhello\r\n0\r\n\r\n",
        b"ffffffffffffffff\r\n",
        b"1;ext=1\r\na\r\n0\r\nX-T: 1\r\n\r\n",
        &[0xff; 512],
    ];
    for (_, func) in FUZZ {
        for sample in samples {
            func(sample);
        }
        let mut state: u64 = 0x1234_5678_9abc_def0;
        for len in [1, 2, 7, 31, 128, 1024] {
            let mut buf = vec![0u8; len];
            for b in &mut buf {
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                *b = (state >> 32) as u8;
            }
            func(&buf);
        }
    }
}
