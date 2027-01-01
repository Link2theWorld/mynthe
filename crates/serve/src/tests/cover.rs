//! 后备网页逐字节对比、预认证限额与超时、乱数据入口和性能/内存量测测试。

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use bytes::Bytes;
use hello::wire::{Put, Reader};
use http::header::PROXY_AUTHORIZATION;
use http::{Method, Request, StatusCode};
use line::parts::hy2::wire::{number, put_number, put_sized};
use quinn::crypto::rustls::QuicClientConfig;
use quinn::{ClientConfig, Endpoint};
use rustls::pki_types::CertificateDer;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

use super::{CertBundle, TEST_NAME, build_door, spawn_inbox, within};

#[derive(Debug, PartialEq, Eq)]
pub(super) struct HttpSnapshot {
    pub(super) status: u16,
    headers: Vec<(String, Vec<u8>)>,
    body: Vec<u8>,
}

/// 测试用的后备网站：支持定长、分块、POST 回显、204 无正文、多同名头，以及两种中途异常断开。
async fn start_cover_site() -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        while let Ok((conn, _)) = listener.accept().await {
            tokio::spawn(serve_cover_conn(conn));
        }
    });
    (port, task)
}

async fn serve_cover_conn(mut conn: TcpStream) {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 2048];
    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
        let Ok(n) = conn.read(&mut tmp).await else { return };
        if n == 0 {
            return;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    let head_end = buf.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    let mut headers = [httparse::EMPTY_HEADER; 32];
    let mut req = httparse::Request::new(&mut headers);
    let Ok(httparse::Status::Complete(_)) = req.parse(&buf[..head_end]) else { return };
    let method = req.method.unwrap_or("").to_owned();
    let path = req.path.unwrap_or("/").to_owned();
    let content_len: usize = req
        .headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case("content-length"))
        .and_then(|h| std::str::from_utf8(h.value).ok())
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0);
    let mut body = buf[head_end..].to_vec();
    while body.len() < content_len {
        let Ok(n) = conn.read(&mut tmp).await else { return };
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(content_len);
    write_cover_route(&mut conn, &method, &path, &body).await;
}

async fn write_cover_route(conn: &mut TcpStream, method: &str, path: &str, body: &[u8]) {
    match (method, path) {
        ("GET", "/fixed") => {
            let payload = b"<html>hello cover fixed</html>\x00\xff";
            let mut raw = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n\
                 X-Site: origin-site\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\n\
                 Content-Length: {}\r\nConnection: close\r\n\r\n",
                payload.len()
            )
            .into_bytes();
            raw.extend_from_slice(payload);
            let _ = conn.write_all(&raw).await;
        }
        ("GET", "/chunked") => {
            let raw = b"HTTP/1.1 200 OK\r\nX-Mode: chunked\r\n\
                        Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n\
                        5\r\nhello\r\n7\r\n-world!\r\n0\r\n\r\n";
            let _ = conn.write_all(raw).await;
        }
        ("POST", "/echo") => {
            let mut raw = format!(
                "HTTP/1.1 201 Created\r\nX-Echoed: yes\r\nContent-Length: {}\r\n\
                 Connection: close\r\n\r\n",
                body.len()
            )
            .into_bytes();
            raw.extend_from_slice(body);
            let _ = conn.write_all(&raw).await;
        }
        ("GET", "/empty") => {
            let _ = conn
                .write_all(b"HTTP/1.1 204 No Content\r\nX-Empty: 1\r\nConnection: close\r\n\r\n")
                .await;
        }
        ("GET", "/abort-head") => return,
        ("GET", "/abort-body") => {
            let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 5000\r\nConnection: close\r\n\r\nhalf-";
            let _ = conn.write_all(raw).await;
            return;
        }
        _ => {
            let msg = format!("cover-miss:{method}:{path}");
            let raw = format!(
                "HTTP/1.1 404 Not Found\r\nX-Cover-Fallback: true\r\n\
                 Content-Length: {}\r\nConnection: close\r\n\r\n{msg}",
                msg.len()
            );
            let _ = conn.write_all(raw.as_bytes()).await;
        }
    }
    let _ = conn.shutdown().await;
}

/// 直接连后备网站拿到标准基线（去掉 HTTP/1.1 逐跳头，与 H2/H3 语义一致）。
async fn fetch_direct(
    port: u16,
    method: &str,
    target: &str,
    body: &[u8],
) -> Result<HttpSnapshot, ()> {
    let mut conn =
        TcpStream::connect((IpAddr::V4(Ipv4Addr::LOCALHOST), port)).await.map_err(|_| ())?;
    let mut req =
        format!("{method} {target} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n");
    if !body.is_empty() || method == "POST" {
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    req.push_str("\r\n");
    conn.write_all(req.as_bytes()).await.map_err(|_| ())?;
    if !body.is_empty() {
        conn.write_all(body).await.map_err(|_| ())?;
    }
    let mut raw = Vec::new();
    conn.read_to_end(&mut raw).await.map_err(|_| ())?;
    let head_end = raw.windows(4).position(|w| w == b"\r\n\r\n").ok_or(())? + 4;
    let mut hbuf = [httparse::EMPTY_HEADER; 32];
    let mut res = httparse::Response::new(&mut hbuf);
    res.parse(&raw[..head_end]).map_err(|_| ())?;
    let status = res.code.ok_or(())?;
    let mut chunked = false;
    let mut cl: Option<usize> = None;
    let mut headers = Vec::new();
    for h in res.headers.iter() {
        let k = h.name.to_ascii_lowercase();
        let v = h.value.trim_ascii().to_vec();
        if k == "transfer-encoding" {
            chunked = true;
            continue;
        }
        if k == "connection" {
            continue;
        }
        if k == "content-length" {
            cl = std::str::from_utf8(&v).ok().and_then(|s| s.parse().ok());
        }
        headers.push((k, v));
    }
    let rest = &raw[head_end..];
    let decoded = if chunked {
        let mut out = Vec::new();
        let mut slice = rest;
        loop {
            let nl = slice.windows(2).position(|w| w == b"\r\n").ok_or(())?;
            let n = usize::from_str_radix(std::str::from_utf8(&slice[..nl]).map_err(|_| ())?, 16)
                .map_err(|_| ())?;
            slice = &slice[nl + 2..];
            if n == 0 {
                break;
            }
            if slice.len() < n + 2 {
                return Err(());
            }
            out.extend_from_slice(&slice[..n]);
            slice = &slice[n + 2..];
        }
        out
    } else if let Some(n) = cl {
        if rest.len() != n {
            return Err(());
        }
        rest.to_vec()
    } else {
        rest.to_vec()
    };
    Ok(HttpSnapshot { status, headers, body: decoded })
}

/// 构造最简 HTTP/3 请求（无动态 QPACK 表），给未登录探针直接打 HY2 端口。
pub(super) fn encode_h3_request(
    method: &str,
    path: &str,
    auth_header: Option<&str>,
    body: &[u8],
) -> Vec<u8> {
    let put_str = |out: &mut Vec<u8>, first: u8, bits: u32, text: &[u8]| {
        let full = (1usize << bits) - 1;
        if text.len() < full {
            out.push(first | text.len() as u8);
        } else {
            out.push(first | full as u8);
            let mut rest = text.len() - full;
            while rest >= 0x80 {
                out.push(rest as u8 | 0x80);
                rest >>= 7;
            }
            out.push(rest as u8);
        }
        out.bytes(text);
    };
    let mut block = vec![0u8, 0];
    let m_idx = match method {
        "GET" => 17,
        "POST" => 20,
        _ => 17,
    };
    block.push(0xc0 | m_idx);
    block.push(0xc0 | 23); // :scheme https
    block.push(0x50 | 1); // :path
    put_str(&mut block, 0, 7, path.as_bytes());
    block.push(0x50); // :authority
    put_str(&mut block, 0, 7, b"hysteria");
    if let Some(pw) = auth_header {
        put_str(&mut block, 0x20, 3, b"hysteria-auth");
        put_str(&mut block, 0, 7, pw.as_bytes());
    }
    let mut out = Vec::new();
    put_number(&mut out, 1); // HEADERS
    put_sized(&mut out, &block);
    if !body.is_empty() {
        put_number(&mut out, 0); // DATA
        put_sized(&mut out, body);
    }
    out
}

fn read_qpack_int(r: &mut Reader<'_>, first: u8, bits: u32) -> Option<usize> {
    let full = (1 << bits) - 1;
    let mut val = usize::from(first) & full;
    if val == full {
        for shift in [0, 7, 14] {
            let b = usize::from(r.u8()?);
            val += (b & 0x7f) << shift;
            if b < 0x80 {
                return Some(val);
            }
        }
        return None;
    }
    Some(val)
}

pub(super) fn decode_h3_response(raw: &[u8]) -> Result<HttpSnapshot, ()> {
    let mut r = Reader::new(raw);
    let mut status = 0u16;
    let mut headers = Vec::new();
    let mut body = Vec::new();
    let mut got_head = false;
    while !r.is_empty() {
        let kind = number(&mut r).ok_or(())?;
        let len = usize::try_from(number(&mut r).ok_or(())?).map_err(|_| ())?;
        let payload = r.take(len).ok_or(())?;
        match kind {
            1 => {
                let mut hr = Reader::new(payload);
                if hr.array::<2>() != Some([0, 0]) {
                    return Err(());
                }
                while let Some(first) = hr.u8() {
                    match first {
                        0xc0.. => {
                            let idx = read_qpack_int(&mut hr, first, 6).ok_or(())?;
                            status = match idx {
                                24 => 103,
                                25 => 200,
                                26 => 304,
                                27 => 404,
                                28 => 503,
                                63 => 100,
                                64 => 204,
                                65 => 206,
                                66 => 302,
                                67 => 400,
                                68 => 403,
                                69 => 421,
                                70 => 425,
                                71 => 500,
                                _ => return Err(()),
                            };
                        }
                        0x50..=0x5f | 0x70..=0x7f => {
                            let idx = read_qpack_int(&mut hr, first, 4).ok_or(())?;
                            let vf = hr.u8().ok_or(())?;
                            let vlen = read_qpack_int(&mut hr, vf, 7).ok_or(())?;
                            let val = hr.take(vlen).ok_or(())?;
                            if idx == 24 {
                                status = std::str::from_utf8(val)
                                    .ok()
                                    .and_then(|s| s.parse().ok())
                                    .ok_or(())?;
                            }
                        }
                        0x20..=0x3f => {
                            let nlen = read_qpack_int(&mut hr, first, 3).ok_or(())?;
                            let name =
                                std::str::from_utf8(hr.take(nlen).ok_or(())?).map_err(|_| ())?;
                            let vf = hr.u8().ok_or(())?;
                            let vlen = read_qpack_int(&mut hr, vf, 7).ok_or(())?;
                            let val = hr.take(vlen).ok_or(())?;
                            headers.push((name.to_owned(), val.to_vec()));
                        }
                        _ => return Err(()),
                    }
                }
                got_head = true;
            }
            0 => body.extend_from_slice(payload),
            _ => {}
        }
    }
    if got_head { Ok(HttpSnapshot { status, headers, body }) } else { Err(()) }
}

pub(super) async fn connect_h3_probe(port: u16, root_pem: &[u8]) -> (Endpoint, quinn::Connection) {
    let ca = boring::x509::X509::from_pem(root_pem).unwrap().to_der().unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from(ca)).unwrap();
    #[expect(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let client_cfg = ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls).unwrap()));
    let mut ep = Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    ep.set_default_client_config(client_cfg);
    let conn = ep
        .connect(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port), TEST_NAME)
        .unwrap()
        .await
        .unwrap();
    let mut ctrl = conn.open_uni().await.unwrap();
    ctrl.write_all(&[0, 4, 0]).await.unwrap();
    std::mem::forget(ctrl);
    (ep, conn)
}

#[tokio::test(flavor = "multi_thread")]
async fn hy2_cover_matches_origin_byte_for_byte() {
    let certs = CertBundle::generate();
    let (cover_port, cover_task) = start_cover_site().await;
    let settings = format!(
        "name = \"{TEST_NAME}\"\ncert = \"{}\"\nkey = \"{}\"\ncover = \"http://127.0.0.1:{cover_port}\"\n",
        certs.cert_path, certs.key_path
    );
    let door = build_door("hy2", vec![("小明", "口令")], 32, &settings).unwrap();
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = sock.local_addr().unwrap().port();
    let (inbox, inbox_task) = spawn_inbox();
    let door_task = tokio::spawn(async move {
        door.udp(sock, inbox).await;
    });

    let (_ep, conn) = connect_h3_probe(port, &certs.root_pem).await;
    for (method, path, auth, body) in [
        ("GET", "/fixed", None, b"".as_slice()),
        ("GET", "/chunked", None, b"".as_slice()),
        ("POST", "/echo", None, b"probe-body-123".as_slice()),
        ("GET", "/empty", None, b"".as_slice()),
        ("POST", "/auth", Some("wrong-pass"), b"".as_slice()),
    ] {
        let want = fetch_direct(cover_port, method, path, body).await.unwrap();
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        send.write_all(&encode_h3_request(method, path, auth, body)).await.unwrap();
        send.finish().unwrap();
        let raw = within(recv.read_to_end(1 << 20)).await.unwrap();
        let got = decode_h3_response(&raw).unwrap();
        assert_eq!(got, want, "HY2 后备与直连不一致: {method} {path}");
    }

    // 后备网站直接断链或发一半断链：HY2 必须也异常断开，而不是伪造正常结束。
    for path in ["/abort-head", "/abort-body"] {
        assert!(fetch_direct(cover_port, "GET", path, b"").await.is_err());
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        send.write_all(&encode_h3_request("GET", path, None, b"")).await.unwrap();
        send.finish().unwrap();
        assert!(within(recv.read_to_end(1 << 20)).await.is_err(), "HY2 {path} 应同步断开");
    }

    // 认证失败后，同条连接即使用对密码也不允许再登录（防单连接暴力猜密）。
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    send.write_all(&encode_h3_request("POST", "/auth", Some("口令"), b"")).await.unwrap();
    send.finish().unwrap();
    let raw = within(recv.read_to_end(1 << 20)).await.unwrap();
    assert_eq!(decode_h3_response(&raw).unwrap().status, 404);

    conn.close(0u32.into(), b"");
    door_task.abort();
    inbox_task.abort();
    cover_task.abort();
}

async fn fetch_h2(
    h2: &h2::client::SendRequest<Bytes>,
    req: Request<()>,
    body: &[u8],
) -> Result<HttpSnapshot, ()> {
    let end = body.is_empty() && req.method() != Method::CONNECT;
    let (rf, mut send) =
        h2.clone().ready().await.map_err(|_| ())?.send_request(req, end).map_err(|_| ())?;
    if !body.is_empty() {
        send.send_data(Bytes::copy_from_slice(body), true).map_err(|_| ())?;
    }
    let resp = within(rf).await.map_err(|_| ())?;
    assert_ne!(resp.status(), StatusCode::PROXY_AUTHENTICATION_REQUIRED);
    let status = resp.status().as_u16();
    let headers = resp
        .headers()
        .iter()
        .map(|(k, v)| (k.as_str().to_owned(), v.as_bytes().to_vec()))
        .collect();
    let mut rbody = resp.into_body();
    let mut got_body = Vec::new();
    while let Some(chunk) = within(rbody.data()).await {
        let chunk = chunk.map_err(|_| ())?;
        let _ = rbody.flow_control().release_capacity(chunk.len());
        got_body.extend_from_slice(&chunk);
    }
    Ok(HttpSnapshot { status, headers, body: got_body })
}

#[tokio::test(flavor = "multi_thread")]
async fn naive_cover_matches_origin_byte_for_byte_h2_and_h1() {
    let certs = CertBundle::generate();
    let (cover_port, cover_task) = start_cover_site().await;
    let settings = format!(
        "name = \"{TEST_NAME}\"\ncert = \"{}\"\nkey = \"{}\"\ncover = \"http://127.0.0.1:{cover_port}\"\n",
        certs.cert_path, certs.key_path
    );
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

    let hello = hello::Hello::load(Some(certs.root_pem.clone())).unwrap();
    let tcp = TcpStream::connect((IpAddr::V4(Ipv4Addr::LOCALHOST), port)).await.unwrap();
    let tls = hello.browser().unwrap().connect(TEST_NAME, tcp).await.unwrap();
    let (h2, driver) = h2::client::handshake(tls).await.unwrap();
    let drv = tokio::spawn(async move {
        let _ = driver.await;
    });

    for (method, path, body) in [
        (Method::GET, "/fixed", b"".as_slice()),
        (Method::GET, "/chunked", b"".as_slice()),
        (Method::POST, "/echo", b"h2-cover-body".as_slice()),
        (Method::GET, "/empty", b"".as_slice()),
    ] {
        let want = fetch_direct(cover_port, method.as_str(), path, body).await.unwrap();
        let req = Request::builder()
            .method(method.clone())
            .uri(format!("https://{TEST_NAME}{path}"))
            .body(())
            .unwrap();
        assert_eq!(
            fetch_h2(&h2, req, body).await.unwrap(),
            want,
            "Naive H2 不一致: {method} {path}"
        );
    }

    // 带错密码的 CONNECT 必须转给后备网站，绝不回 407，响应与直连完全一致。
    let want_connect = fetch_direct(cover_port, "CONNECT", "example.com:443", b"").await.unwrap();
    let bad_req = Request::builder()
        .method(Method::CONNECT)
        .uri("example.com:443")
        .header(PROXY_AUTHORIZATION, "Basic YWxpdmU6d3Jvbmc=")
        .body(())
        .unwrap();
    assert_eq!(fetch_h2(&h2, bad_req, b"").await.unwrap(), want_connect);

    for path in ["/abort-head", "/abort-body"] {
        let req = Request::builder()
            .method(Method::GET)
            .uri(format!("https://{TEST_NAME}{path}"))
            .body(())
            .unwrap();
        assert!(fetch_h2(&h2, req, b"").await.is_err(), "Naive H2 {path} 应同步断开");
    }

    // HTTP/1.1 ALPN 回退：收到的原始响应与直连逐字节相同。
    let tcp1 = TcpStream::connect((IpAddr::V4(Ipv4Addr::LOCALHOST), port)).await.unwrap();
    let mut tls1 = hello.browser().unwrap().connect_http1(TEST_NAME, tcp1).await.unwrap();
    assert_eq!(tls1.ssl().selected_alpn_protocol(), Some(b"http/1.1".as_slice()));
    let raw_req =
        format!("GET /fixed HTTP/1.1\r\nHost: 127.0.0.1:{cover_port}\r\nConnection: close\r\n\r\n");
    tls1.write_all(raw_req.as_bytes()).await.unwrap();
    let mut via_naive = Vec::new();
    within(tls1.read_to_end(&mut via_naive)).await.unwrap();

    let mut direct =
        TcpStream::connect((IpAddr::V4(Ipv4Addr::LOCALHOST), cover_port)).await.unwrap();
    direct.write_all(raw_req.as_bytes()).await.unwrap();
    let mut via_direct = Vec::new();
    within(direct.read_to_end(&mut via_direct)).await.unwrap();
    assert_eq!(via_naive, via_direct);

    drv.abort();
    door_task.abort();
    inbox_task.abort();
    cover_task.abort();
}
