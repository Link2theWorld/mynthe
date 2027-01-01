//! 网页控制接口测试：公共客户端工具，以及规则表与时间格式单元测试。

mod api;
mod security;
mod streams;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use bytes::Bytes;
use model::{Aim, Draft, FORMAT, Rule, Secret, WebSpec, When};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use web::{Answer, Ask, Session, Url};

use crate::desk::Desk;
use crate::logs::Tap;
use crate::rules::RuleTable;

pub(super) const TOKEN: &str = "s3cr3t-口令-tok";

pub(super) async fn open_desk() -> Arc<Desk> {
    let hello = Arc::new(hello::Hello::load(None).unwrap());
    Arc::new(Desk::open(hello, Tap::default(), None).await.unwrap())
}

pub(super) fn web_spec(pages: Vec<&str>, folder: Option<PathBuf>) -> WebSpec {
    WebSpec {
        address: "127.0.0.1:0".parse().unwrap(),
        token: Secret::new(TOKEN.to_owned()),
        open: false,
        pages: pages.into_iter().map(Into::into).collect(),
        folder,
    }
}

pub(super) fn draft_with_web(mut draft: Draft, spec: WebSpec) -> Draft {
    draft.format = FORMAT;
    draft.web = Some(spec);
    draft
}

/// 用 `crates/web` 的 `Session` 发一次普通 HTTP 请求，方便复用与检验真实 HTTP/1.1 交互。
pub(super) async fn request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: impl Into<Bytes>,
) -> Answer {
    let stream = TcpStream::connect(addr).await.unwrap();
    let url = Url::parse(&format!("http://{addr}{path}")).unwrap();
    let hello = hello::Hello::load(None).unwrap();
    let session = Session::open(Box::new(stream), &hello, &url).await.unwrap();
    let ask = Ask { method, url: &url, headers, body: body.into(), most: 4 << 20, clip: false };
    timeout(Duration::from_secs(5), session.send(&ask)).await.unwrap().unwrap()
}

pub(super) async fn auth_request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    body: impl Into<Bytes>,
) -> Answer {
    let auth = format!("Bearer {TOKEN}");
    request(addr, method, path, &[("authorization", &auth)], body).await
}

pub(super) async fn auth_json(
    addr: SocketAddr,
    method: &str,
    path: &str,
    body: Value,
) -> (u16, Value) {
    let payload = if body.is_null() { Bytes::new() } else { Bytes::from(body.to_string()) };
    let ans = auth_request(addr, method, path, payload).await;
    let val = if ans.body.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&ans.body).unwrap_or(Value::Null)
    };
    (ans.status, val)
}

/// 直接写原始字节并读完整个回应（带 `Connection: close`），测恶意 Host、畸形头、超大头。
pub(super) async fn raw_exchange(addr: SocketAddr, raw: &[u8]) -> String {
    let mut conn = TcpStream::connect(addr).await.unwrap();
    conn.write_all(raw).await.unwrap();
    let mut out = Vec::new();
    let _ = timeout(Duration::from_secs(5), conn.read_to_end(&mut out)).await;
    String::from_utf8_lossy(&out).into_owned()
}

pub(super) async fn echo_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut conn, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut r, mut w) = conn.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    at
}

pub(super) fn header_val<'a>(ans: &'a Answer, name: &str) -> Option<&'a str> {
    ans.headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .and_then(|(_, v)| std::str::from_utf8(v).ok())
}

pub(super) fn pct_encode(s: &str) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    for b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(*b as char);
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

pub(super) fn temp_dir(tag: &str) -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("mynthe-web-{tag}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn rule_table_fits_two_megabytes_for_twenty_thousand_rules() {
    let rules: Vec<Rule<Aim>> = (0..20_000)
        .map(|i| Rule {
            when: When::Suffix(vec![format!("site-{i}.example.com").into()]),
            to: if i % 2 == 0 { Aim::Direct } else { Aim::Group("代理".into()) },
            look_up: false,
        })
        .collect();
    let table = RuleTable::build(&rules);
    assert!(table.bytes() < (2 << 20), "规则表占了 {} 字节", table.bytes());
    let first = table.get(0).unwrap();
    assert_eq!(
        (first.kind, first.payload, first.proxy),
        ("DOMAIN-SUFFIX", "site-0.example.com", "DIRECT")
    );
    let second = table.get(1).unwrap();
    assert_eq!(
        (second.kind, second.payload, second.proxy),
        ("DOMAIN-SUFFIX", "site-1.example.com", "代理")
    );
    assert_eq!(table.iter().count(), 20_000);
}

#[test]
fn rfc3339_handles_epoch_and_leap_years() {
    let fmt = |secs: u64, ms: u64| {
        super::shape::rfc3339(UNIX_EPOCH + Duration::from_secs(secs) + Duration::from_millis(ms))
    };
    assert_eq!(fmt(0, 0), "1970-01-01T00:00:00.000Z");
    assert_eq!(fmt(951_782_400, 123), "2000-02-29T00:00:00.123Z");
    assert_eq!(fmt(1_709_164_800, 456), "2024-02-29T00:00:00.456Z");
    assert_eq!(fmt(1_798_761_599, 999), "2026-12-31T23:59:59.999Z");
}

#[test]
fn fuzz_entry_points_never_panic() {
    let samples: &[&[u8]] = &[
        b"",
        b"/",
        b"///%ZZ%2F..%5C%00",
        b"/proxies/%E9%A6%99%E6%B8%AF%2F%F0%9F%9A%80?timeout=0&expected=200-299/404&url=http://127.0.0.1",
        b"../../etc/passwd",
        b"%2e%2e/%2e%2e/secret",
        b"a\\b\\c",
        b"C:\\Windows\\System32",
        &[0xff, 0xfe, b'%', 0x80, 0x00, b'/'],
    ];
    for (_, f) in crate::FUZZ {
        for sample in samples {
            f(sample);
        }
    }
    let _ = json!({});
}
