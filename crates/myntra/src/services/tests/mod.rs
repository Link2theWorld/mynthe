//! 网站检测测试台子与通用边界测试：请求头、计时、跳转安全、超大体、乱码、序列化与乱数据。

mod sites;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use futures_util::future::BoxFuture;

use super::{Ask, Found, Get, GetError, NAMES, Reply, Status, check};

#[derive(Clone)]
pub(crate) enum Step {
    Reply { status: u16, headers: Vec<(String, Vec<u8>)>, body: Vec<u8>, wait: Duration },
    Error { err: GetError, wait: Duration },
}

pub(crate) fn ok(body: impl Into<Vec<u8>>) -> Step {
    Step::Reply { status: 200, headers: Vec::new(), body: body.into(), wait: Duration::ZERO }
}

pub(crate) fn reply(status: u16, headers: &[(&str, &str)], body: impl Into<Vec<u8>>) -> Step {
    let headers = headers.iter().map(|(k, v)| ((*k).to_owned(), v.as_bytes().to_vec())).collect();
    Step::Reply { status, headers, body: body.into(), wait: Duration::ZERO }
}

pub(crate) fn reply_wait(
    status: u16,
    headers: &[(&str, &str)],
    body: impl Into<Vec<u8>>,
    wait: Duration,
) -> Step {
    let headers = headers.iter().map(|(k, v)| ((*k).to_owned(), v.as_bytes().to_vec())).collect();
    Step::Reply { status, headers, body: body.into(), wait }
}

pub(crate) fn err(err: GetError) -> Step {
    Step::Error { err, wait: Duration::ZERO }
}

pub(crate) struct Recorded {
    pub url: String,
    pub headers: Vec<(String, String)>,
}

/// 按精确 URL 映射喂固定回答的假 `Get`，并记录每一次发出的请求。
pub(crate) struct FakeGet {
    routes: HashMap<String, Step>,
    calls: Arc<Mutex<Vec<Recorded>>>,
}

impl FakeGet {
    pub fn new(routes: impl IntoIterator<Item = (&'static str, Step)>) -> Self {
        let routes = routes.into_iter().map(|(u, s)| (u.to_owned(), s)).collect();
        Self { routes, calls: Arc::new(Mutex::new(Vec::new())) }
    }

    pub fn calls(&self) -> Vec<Recorded> {
        self.calls
            .lock()
            .unwrap()
            .iter()
            .map(|r| Recorded { url: r.url.clone(), headers: r.headers.clone() })
            .collect()
    }
}

impl Get for FakeGet {
    fn get<'a>(&'a self, ask: Ask<'a>) -> BoxFuture<'a, Result<Reply, GetError>> {
        let url = ask.url.to_owned();
        let headers =
            ask.headers.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect::<Vec<_>>();
        self.calls.lock().unwrap().push(Recorded { url: url.clone(), headers });
        let step = self.routes.get(&url).cloned();
        Box::pin(async move {
            match step {
                Some(Step::Reply { status, headers, body, wait }) => {
                    if !wait.is_zero() {
                        tokio::time::sleep(wait).await;
                    }
                    let headers = headers
                        .into_iter()
                        .map(|(k, v)| (k.into_boxed_str(), v.into_boxed_slice()))
                        .collect();
                    Ok(Reply { status, headers, body: Bytes::from(body), took: None })
                }
                Some(Step::Error { err, wait }) => {
                    if !wait.is_zero() {
                        tokio::time::sleep(wait).await;
                    }
                    Err(err)
                }
                None => Err(GetError::Failed),
            }
        })
    }
}

pub(crate) const TRACE_US: &str = "fl=114f1\nh=chatgpt.com\nip=192.0.2.7\nts=1798767695.003\nvisit_scheme=https\ncolo=SJC\nloc=US\n";

#[tokio::test]
async fn unknown_name_returns_none_and_status_serializes_as_kebab_case() {
    let fake = FakeGet::new([]);
    assert!(check("unknown-site", &fake, Duration::from_secs(5)).await.is_none());
    assert!(fake.calls().is_empty());

    let sample = Found {
        name: "bilibili".into(),
        status: Status::UnsupportedRegion,
        region: None,
        ip: None,
        delay: Some(356),
    };
    assert_eq!(
        serde_json::to_string(&sample).unwrap(),
        r#"{"name":"bilibili","status":"unsupported-region","delay":356}"#
    );
    let timeout = Found {
        name: "chatgpt".into(),
        status: Status::Timeout,
        region: None,
        ip: None,
        delay: None,
    };
    assert_eq!(
        serde_json::to_string(&timeout).unwrap(),
        r#"{"name":"chatgpt","status":"timeout"}"#
    );
    assert_eq!(NAMES.len(), 13);
}

#[tokio::test]
async fn headers_look_like_chrome_and_leak_no_identity() {
    let fake =
        FakeGet::new([("https://www.google.com/generate_204", reply(204, &[], Vec::<u8>::new()))]);
    let got = check("google", &fake, Duration::from_secs(5)).await.unwrap();
    assert_eq!(got.status, Status::Available);
    let calls = fake.calls();
    assert_eq!(calls.len(), 1);
    let ua = calls[0].headers.iter().find(|(k, _)| k == "user-agent").map(|(_, v)| v.as_str());
    assert!(ua.is_some_and(|u| u.starts_with("Mozilla/5.0 ") && u.contains("AppleWebKit/537.36")));
    for (k, v) in &calls[0].headers {
        let lower_k = k.to_ascii_lowercase();
        let lower_v = v.to_ascii_lowercase();
        assert!(!matches!(lower_k.as_str(), "cookie" | "authorization" | "x-api-key"));
        assert!(!lower_v.contains("myntra") && !lower_v.contains("concord"));
    }
}

#[tokio::test(start_paused = true)]
async fn delay_is_first_response_and_patience_enforces_timeout() {
    // 第一跳 13ms，第二跳 80ms：delay 必须是第一个回答到达的时间 13ms。
    let fake = FakeGet::new([
        (
            "https://chatgpt.com/cdn-cgi/trace",
            reply_wait(200, &[], TRACE_US, Duration::from_millis(13)),
        ),
        (
            "https://chatgpt.com/",
            reply_wait(200, &[], "<html><title>ChatGPT</title></html>", Duration::from_millis(80)),
        ),
    ]);
    let got = check("chatgpt", &fake, Duration::from_secs(5)).await.unwrap();
    assert_eq!(got.status, Status::Available);
    assert_eq!(got.region.as_deref(), Some("US"));
    assert_eq!(got.ip.as_deref(), Some("192.0.2.7"));
    assert_eq!(got.delay, Some(13));

    // 第二跳超过总耐心时间：返回 timeout 且不写 delay。
    let slow = FakeGet::new([
        (
            "https://chatgpt.com/cdn-cgi/trace",
            reply_wait(200, &[], TRACE_US, Duration::from_millis(10)),
        ),
        (
            "https://chatgpt.com/",
            reply_wait(200, &[], "<html>ChatGPT</html>", Duration::from_secs(5)),
        ),
    ]);
    let timed = check("chatgpt", &slow, Duration::from_millis(50)).await.unwrap();
    assert_eq!(timed.status, Status::Timeout);
    assert_eq!(timed.delay, None);
    assert_eq!(timed.region, None);
    assert_eq!(timed.ip, None);
}

#[tokio::test]
async fn oversized_and_garbled_bodies_always_fail() {
    // 单个回答超过 4 MiB -> failed。
    let huge = FakeGet::new([("https://www.primevideo.com/", ok(vec![b'a'; 4 * 1024 * 1024 + 1]))]);
    assert_eq!(
        check("prime-video", &huge, Duration::from_secs(5)).await.unwrap().status,
        Status::Failed
    );

    // 两次回答累计超过 4 MiB -> failed。
    let half_plus = vec![b' '; 2_200_000];
    let mut trace_big = TRACE_US.as_bytes().to_vec();
    trace_big.extend_from_slice(&half_plus);
    let mut page_big = b"<html>ChatGPT</html>".to_vec();
    page_big.extend_from_slice(&half_plus);
    let split_big = FakeGet::new([
        ("https://chatgpt.com/cdn-cgi/trace", ok(trace_big)),
        ("https://chatgpt.com/", ok(page_big)),
    ]);
    assert_eq!(
        check("chatgpt", &split_big, Duration::from_secs(5)).await.unwrap().status,
        Status::Failed
    );

    // 乱码（非法 UTF-8）-> failed。
    let garbled = FakeGet::new([
        ("https://www.youtube.com/", ok(vec![0xff, 0xfe, 0x00, 0x80, 0x81])),
        (
            "https://api.bilibili.com/pgc/player/web/playurl?ep_id=307247&qn=0&otype=json",
            ok(vec![0xff, 0x00]),
        ),
    ]);
    assert_eq!(
        check("youtube", &garbled, Duration::from_secs(5)).await.unwrap().status,
        Status::Failed
    );
    assert_eq!(
        check("bilibili", &garbled, Duration::from_secs(5)).await.unwrap().status,
        Status::Failed
    );
}

#[tokio::test]
async fn redirect_loops_excess_hops_and_unsafe_targets_fail() {
    // 1. 自环跳转。
    let self_loop = FakeGet::new([(
        "https://www.spotify.com/",
        reply(302, &[("location", "https://www.spotify.com/")], ""),
    )]);
    assert_eq!(
        check("spotify", &self_loop, Duration::from_secs(5)).await.unwrap().status,
        Status::Failed
    );
    assert_eq!(self_loop.calls().len(), 1);

    // 2. A -> B -> A 绕圈跳转。
    let ab_loop = FakeGet::new([
        ("https://www.spotify.com/", reply(302, &[("location", "https://www.spotify.com/a")], "")),
        ("https://www.spotify.com/a", reply(302, &[("location", "https://www.spotify.com/")], "")),
    ]);
    assert_eq!(
        check("spotify", &ab_loop, Duration::from_secs(5)).await.unwrap().status,
        Status::Failed
    );
    assert_eq!(ab_loop.calls().len(), 2);

    // 3. 超过 3 次请求的连续跳转 -> 必须停在第 3 次并判 failed。
    let too_many = FakeGet::new([
        ("https://www.spotify.com/", reply(302, &[("location", "https://www.spotify.com/1")], "")),
        ("https://www.spotify.com/1", reply(302, &[("location", "https://www.spotify.com/2")], "")),
        ("https://www.spotify.com/2", reply(302, &[("location", "https://www.spotify.com/3")], "")),
        ("https://www.spotify.com/3", ok("Spotify")),
    ]);
    assert_eq!(
        check("spotify", &too_many, Duration::from_secs(5)).await.unwrap().status,
        Status::Failed
    );
    assert_eq!(too_many.calls().len(), 3);

    // 4. 跨站、HTTP 降级、IP 地址、非常规端口跳转全部拒绝且不发第二请求。
    for bad in [
        "https://evil.example/us/",
        "http://www.spotify.com/us/",
        "https://127.0.0.1/us/",
        "https://www.spotify.com:8443/us/",
    ] {
        let fake =
            FakeGet::new([("https://www.spotify.com/", reply(302, &[("location", bad)], ""))]);
        assert_eq!(
            check("spotify", &fake, Duration::from_secs(5)).await.unwrap().status,
            Status::Failed,
            "{bad}"
        );
        assert_eq!(fake.calls().len(), 1, "{bad}");
    }
}

#[test]
fn fuzz_entry_never_panics_on_arbitrary_bytes() {
    let run = super::fuzz;
    let samples: &[&[u8]] = &[
        b"",
        b"\x00",
        b"\xff\xff\x00\xff\xfe\x80",
        b"\x00\xc8location: https://www.netflix.com/jp/title/1\nx-originating-url: /us/title/1\0{\"countryCode\":\"US\",\"code\":-10403}",
        b"\x01\x93cf-mitigated: challenge\0Just a moment...",
        b"\x00\xc8\0fl=1\nip=2001:db8::1\nloc=XX\n",
    ];
    for sample in samples {
        run(sample);
    }
    let repeating = vec![b'"'; 64 * 1024];
    run(&repeating);
}
