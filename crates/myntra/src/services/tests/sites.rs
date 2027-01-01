//! 全部 13 个网站的每一种结果测试：`available`、`blocked`、`unsupported-region`、`timeout`、`failed`。

use std::time::Duration;

use super::{FakeGet, TRACE_US, err, ok, reply};
use crate::services::{GetError, Status, check};

const P: Duration = Duration::from_secs(5);

async fn run(
    name: &str,
    routes: impl IntoIterator<Item = (&'static str, super::Step)>,
) -> crate::services::Found {
    let fake = FakeGet::new(routes);
    check(name, &fake, P).await.unwrap()
}

#[tokio::test]
async fn google_all_outcomes() {
    let u = "https://www.google.com/generate_204";
    let avail = run("google", [(u, reply(204, &[], ""))]).await;
    assert_eq!((avail.status, avail.region), (Status::Available, None));
    assert_eq!(
        run("google", [(u, reply(302, &[("location", "https://www.google.com/sorry/index")], ""))])
            .await
            .status,
        Status::Blocked
    );
    assert_eq!(
        run("google", [(u, reply(429, &[], "unusual traffic"))]).await.status,
        Status::Blocked
    );
    assert_eq!(run("google", [(u, reply(451, &[], ""))]).await.status, Status::UnsupportedRegion);
    assert_eq!(run("google", [(u, err(GetError::Timeout))]).await.status, Status::Timeout);
    // 200（例如登录门户劫持）或 204 带非空正文都必须算 failed。
    assert_eq!(
        run("google", [(u, ok("<html>captive portal</html>"))]).await.status,
        Status::Failed
    );
    assert_eq!(run("google", [(u, reply(204, &[], "unexpected"))]).await.status, Status::Failed);
}

#[tokio::test]
async fn github_all_outcomes() {
    let u = "https://github.com/robots.txt";
    let avail = run("github", [(u, ok("User-agent: *\nDisallow: /login\n"))]).await;
    assert_eq!((avail.status, avail.region), (Status::Available, None));
    assert_eq!(
        run("github", [(u, reply(403, &[], "Access denied"))]).await.status,
        Status::Blocked
    );
    assert_eq!(
        run("github", [(u, reply(451, &[], "OFAC trade controls"))]).await.status,
        Status::UnsupportedRegion
    );
    assert_eq!(run("github", [(u, err(GetError::Timeout))]).await.status, Status::Timeout);
    assert_eq!(run("github", [(u, ok("<html>not robots</html>"))]).await.status, Status::Failed);
}

#[tokio::test]
async fn youtube_all_outcomes() {
    let u = "https://www.youtube.com/";
    let avail =
        run("youtube", [(u, ok(r#"<script>ytcfg.set({"INNERTUBE_CONTEXT_GL":"US"});</script>"#))])
            .await;
    assert_eq!((avail.status, avail.region.as_deref()), (Status::Available, Some("US")));
    // 无地区字段时不猜测。
    let no_region = run("youtube", [(u, ok(r#"<script>ytcfg.set({});</script>"#))]).await;
    assert_eq!((no_region.status, no_region.region), (Status::Available, None));
    // 欧盟同意页跳转仍可识别地区与可用性。
    let consent = run(
        "youtube",
        [
            (u, reply(302, &[("location", "https://consent.youtube.com/m?gl=DE")], "")),
            (
                "https://consent.youtube.com/m?gl=DE",
                ok("<html>Before you continue to YouTube</html>"),
            ),
        ],
    )
    .await;
    assert_eq!((consent.status, consent.region.as_deref()), (Status::Available, Some("DE")));
    assert_eq!(
        run("youtube", [(u, ok("Sign in to confirm you're not a bot"))]).await.status,
        Status::Blocked
    );
    assert_eq!(
        run("youtube", [(u, ok("YouTube is not available in your country"))]).await.status,
        Status::UnsupportedRegion
    );
    assert_eq!(run("youtube", [(u, err(GetError::Timeout))]).await.status, Status::Timeout);
    assert_eq!(run("youtube", [(u, ok("<html>random</html>"))]).await.status, Status::Failed);
}

#[tokio::test]
async fn chatgpt_all_outcomes() {
    let t = "https://chatgpt.com/cdn-cgi/trace";
    let h = "https://chatgpt.com/";
    let avail =
        run("chatgpt", [(t, ok(TRACE_US)), (h, ok("<html><title>ChatGPT</title></html>"))]).await;
    assert_eq!(
        (avail.status, avail.region.as_deref(), avail.ip.as_deref()),
        (Status::Available, Some("US"), Some("192.0.2.7"))
    );
    let blocked = run(
        "chatgpt",
        [(t, ok(TRACE_US)), (h, reply(403, &[("cf-mitigated", "challenge")], "Just a moment..."))],
    )
    .await;
    // 要浏览器先跑一段脚本的，真浏览器自己就过去了；看不到内容，照地区说。
    assert_eq!((blocked.status, blocked.region.as_deref()), (Status::Available, Some("US")));
    let wall = || reply(403, &[("cf-mitigated", "challenge")], "Just a moment...");
    for (place, status) in [
        ("JP", Status::Available),
        ("HK", Status::UnsupportedRegion),
        ("CN", Status::UnsupportedRegion),
    ] {
        let trace = || ok(format!("fl=1\nip=198.51.100.2\nloc={place}\n"));
        let claude = [("https://claude.ai/cdn-cgi/trace", trace()), ("https://claude.ai/", wall())];
        assert_eq!(run("claude", claude).await.status, status, "{place}");
        assert_eq!(run("chatgpt", [(t, trace()), (h, wall())]).await.status, status, "{place}");
    }
    let blocked = run("chatgpt", [(t, ok(TRACE_US)), (h, reply(403, &[], "error 1020"))]).await;
    assert_eq!((blocked.status, blocked.region.as_deref()), (Status::Blocked, Some("US")));
    let unsup = run(
        "chatgpt",
        [
            (t, ok("fl=1\nip=198.51.100.2\nloc=HK\n")),
            (h, reply(403, &[], r#"{"error":{"code":"unsupported_country_region_territory"}}"#)),
        ],
    )
    .await;
    assert_eq!((unsup.status, unsup.region.as_deref()), (Status::UnsupportedRegion, Some("HK")));
    assert_eq!(run("chatgpt", [(t, err(GetError::Timeout))]).await.status, Status::Timeout);
    // trace 读不懂或主页读不懂都算 failed。
    assert_eq!(run("chatgpt", [(t, ok("not a trace"))]).await.status, Status::Failed);
    assert_eq!(
        run("chatgpt", [(t, ok(TRACE_US)), (h, ok("<html>other site</html>"))]).await.status,
        Status::Failed
    );
}

#[tokio::test]
async fn claude_all_outcomes() {
    let t = "https://claude.ai/cdn-cgi/trace";
    let h = "https://claude.ai/";
    let avail = run(
        "claude",
        [
            (t, ok(TRACE_US)),
            (h, reply(302, &[("location", "https://claude.ai/login")], "")),
            ("https://claude.ai/login", ok("<html><title>Claude</title></html>")),
        ],
    )
    .await;
    assert_eq!(
        (avail.status, avail.region.as_deref(), avail.ip.as_deref()),
        (Status::Available, Some("US"), Some("192.0.2.7"))
    );
    let blocked =
        run("claude", [(t, ok(TRACE_US)), (h, reply(403, &[], "Sorry, you have been blocked"))])
            .await;
    assert_eq!(blocked.status, Status::Blocked);
    let unsup = run(
        "claude",
        [
            (t, ok("fl=1\nip=198.51.100.3\nloc=CN\n")),
            (h, reply(302, &[("location", "https://claude.ai/app-unavailable-in-region")], "")),
        ],
    )
    .await;
    assert_eq!((unsup.status, unsup.region.as_deref()), (Status::UnsupportedRegion, Some("CN")));
    assert_eq!(run("claude", [(t, err(GetError::Timeout))]).await.status, Status::Timeout);
    assert_eq!(
        run("claude", [(t, ok(TRACE_US)), (h, ok("<html>junk</html>"))]).await.status,
        Status::Failed
    );
}

#[tokio::test]
async fn gemini_all_outcomes() {
    let u = "https://gemini.google.com/";
    let avail = run(
        "gemini",
        [(u, ok(r#"<script>window.WIZ_global_data={"countryCode":"US"};</script>"#))],
    )
    .await;
    assert_eq!((avail.status, avail.region.as_deref()), (Status::Available, Some("US")));
    for (page, region) in [
        (r#"WIZ_global_data [[null,2,1,200,"JPN"],"en"]"#, Some("JP")),
        (r#"WIZ_global_data [[null,2,1,200,"XYZ"],"en"]"#, None),
    ] {
        let avail = run("gemini", [(u, ok(page))]).await;
        assert_eq!((avail.status, avail.region.as_deref()), (Status::Available, region));
    }
    let blocked =
        run("gemini", [(u, reply(302, &[("location", "https://www.google.com/sorry/index")], ""))])
            .await;
    assert_eq!(blocked.status, Status::Blocked);
    let unsup_redir =
        run("gemini", [(u, reply(302, &[("location", "https://gemini.google.com/faq")], ""))])
            .await;
    assert_eq!(unsup_redir.status, Status::UnsupportedRegion);
    let unsup_body =
        run("gemini", [(u, ok("Gemini isn’t currently supported in your country."))]).await;
    assert_eq!(unsup_body.status, Status::UnsupportedRegion);
    assert_eq!(run("gemini", [(u, err(GetError::Timeout))]).await.status, Status::Timeout);
    assert_eq!(run("gemini", [(u, ok("<html>unknown</html>"))]).await.status, Status::Failed);
}

#[tokio::test]
async fn netflix_all_outcomes() {
    let non_orig = "https://www.netflix.com/title/81280792";
    let orig = "https://www.netflix.com/title/80018499";
    let avail = run(
        "netflix",
        [(
            non_orig,
            reply(
                200,
                &[("x-originating-url", "https://www.netflix.com/jp/title/81280792")],
                "<html>Netflix</html>",
            ),
        )],
    )
    .await;
    assert_eq!((avail.status, avail.region.as_deref()), (Status::Available, Some("JP")));
    // 首片 404 时降级查测试片 80018499，从正文读地区。
    let fallback = run(
        "netflix",
        [
            (non_orig, reply(404, &[], "Netflix Not Found")),
            (
                orig,
                ok(r#"<html>Netflix "requestCountry":{"supportedLocales":["en"],"id":"US"}</html>"#),
            ),
        ],
    )
    .await;
    assert_eq!((fallback.status, fallback.region.as_deref()), (Status::OriginalsOnly, Some("US")));
    // 两部均 404 且带 Netflix 特征 -> blocked；403 -> blocked。
    let both_404 = run(
        "netflix",
        [(non_orig, reply(404, &[], "Netflix")), (orig, reply(404, &[], "Netflix"))],
    )
    .await;
    assert_eq!(both_404.status, Status::Blocked);
    assert_eq!(
        run("netflix", [(non_orig, reply(403, &[], "NSEZ-403"))]).await.status,
        Status::Blocked
    );
    assert_eq!(
        run("netflix", [(non_orig, ok("Netflix is not available in your country"))]).await.status,
        Status::UnsupportedRegion
    );
    assert_eq!(run("netflix", [(non_orig, err(GetError::Timeout))]).await.status, Status::Timeout);
    // 非 Netflix 的 404 或无关 200 -> failed。
    assert_eq!(
        run("netflix", [(non_orig, reply(404, &[], "plain")), (orig, reply(404, &[], "plain"))])
            .await
            .status,
        Status::Failed
    );
    assert_eq!(
        run("netflix", [(non_orig, ok("<html>unrelated</html>"))]).await.status,
        Status::Failed
    );
}

#[tokio::test]
async fn disney_plus_all_outcomes() {
    let u = "https://www.disneyplus.com/";
    let avail = run(
        "disney-plus",
        [
            (u, reply(302, &[("location", "https://www.disneyplus.com/en-us")], "")),
            ("https://www.disneyplus.com/en-us", ok("<html><title>Disney+</title></html>")),
        ],
    )
    .await;
    assert_eq!((avail.status, avail.region.as_deref()), (Status::Available, Some("US")));
    assert_eq!(
        run("disney-plus", [(u, reply(403, &[], "Access Denied"))]).await.status,
        Status::Blocked
    );
    assert_eq!(
        run(
            "disney-plus",
            [(u, reply(302, &[("location", "https://www.disneyplus.com/unavailable")], ""))]
        )
        .await
        .status,
        Status::UnsupportedRegion
    );
    let unsup_json =
        run("disney-plus", [(u, ok(r#"{"countryCode":"CN","inSupportedLocation":false}"#))]).await;
    assert_eq!(
        (unsup_json.status, unsup_json.region.as_deref()),
        (Status::UnsupportedRegion, Some("CN"))
    );
    assert_eq!(run("disney-plus", [(u, err(GetError::Timeout))]).await.status, Status::Timeout);
    assert_eq!(run("disney-plus", [(u, ok("<html>other</html>"))]).await.status, Status::Failed);
}

#[tokio::test]
async fn prime_video_all_outcomes() {
    let u = "https://www.primevideo.com/";
    let avail =
        run("prime-video", [(u, ok(r#"<script>{"currentTerritory":"SG"}</script>"#))]).await;
    assert_eq!((avail.status, avail.region.as_deref()), (Status::Available, Some("SG")));
    assert_eq!(
        run("prime-video", [(u, ok("Sorry, we just need to make sure you're not a robot"))])
            .await
            .status,
        Status::Blocked
    );
    let unsup =
        run("prime-video", [(u, ok(r#"{"currentTerritory":"CN","isServiceRestricted":true}"#))])
            .await;
    assert_eq!((unsup.status, unsup.region.as_deref()), (Status::UnsupportedRegion, Some("CN")));
    assert_eq!(run("prime-video", [(u, err(GetError::Timeout))]).await.status, Status::Timeout);
    assert_eq!(run("prime-video", [(u, ok("<html>mystery</html>"))]).await.status, Status::Failed);
}

#[tokio::test]
async fn spotify_all_outcomes() {
    let player = "https://open.spotify.com/";
    let page = ok("<html><title>Spotify</title><script src=captcha.js></script>\
        <script id=\"appServerConfig\" type=\"text/plain\">eyJhcHBOYW1lIjoid2ViX3BsYXllcl9wcm90b3R5cGUiLCJtYXJrZXQiOiJVUyJ9</script></html>");
    let first = ("https://www.spotify.com/", reply(301, &[("location", player)], ""));
    let avail = run("spotify", [first, (player, page)]).await;
    assert_eq!((avail.status, avail.region.as_deref()), (Status::Available, Some("US")));

    let u = "https://www.spotify.com/";
    let avail = run(
        "spotify",
        [
            (u, reply(302, &[("location", "https://www.spotify.com/uk/")], "")),
            ("https://www.spotify.com/uk/", ok("<html><title>Spotify</title></html>")),
        ],
    )
    .await;
    assert_eq!((avail.status, avail.region.as_deref()), (Status::Available, Some("GB")));
    assert_eq!(
        run("spotify", [(u, reply(403, &[], "Access denied"))]).await.status,
        Status::Blocked
    );
    assert_eq!(
        run(
            "spotify",
            [(u, reply(302, &[("location", "https://www.spotify.com/why-not-available/")], ""))]
        )
        .await
        .status,
        Status::UnsupportedRegion
    );
    assert_eq!(run("spotify", [(u, err(GetError::Timeout))]).await.status, Status::Timeout);
    assert_eq!(run("spotify", [(u, ok("<html>blank</html>"))]).await.status, Status::Failed);
}

#[tokio::test]
async fn tiktok_all_outcomes() {
    let u = "https://www.tiktok.com/";
    let avail = run(
        "tiktok",
        [(u, ok(r#"<script id="__UNIVERSAL_DATA_FOR_REHYDRATION__">{"region":"JP"}</script>"#))],
    )
    .await;
    assert_eq!((avail.status, avail.region.as_deref()), (Status::Available, Some("JP")));
    // 美国的写法不一样；正常的网页里也有“captcha”这个词。
    let usa = ok(r#"<script id="__UNIVERSAL_DATA_FOR_REHYDRATION__">{"region":"US-TTP"}</script>
        ["captcha-ie.js"]"#);
    let usa = run("tiktok", [(u, usa)]).await;
    assert_eq!((usa.status, usa.region.as_deref()), (Status::Available, Some("US")));
    assert_eq!(
        run("tiktok", [(u, reply(403, &[], "Access Denied"))]).await.status,
        Status::Blocked
    );
    assert_eq!(
        run("tiktok", [(u, ok("TikTok is not available in your region"))]).await.status,
        Status::UnsupportedRegion
    );
    assert_eq!(run("tiktok", [(u, err(GetError::Timeout))]).await.status, Status::Timeout);
    assert_eq!(run("tiktok", [(u, ok("<html>empty shell</html>"))]).await.status, Status::Failed);
}

#[tokio::test]
async fn discord_all_outcomes() {
    let t = "https://discord.com/api/v10/auth/location-metadata";
    let g = "https://discord.com/api/v10/gateway";
    let here = r#"{"consent_required":false,"country_code":"US","minimum_age":13}"#;
    let avail = run("discord", [(t, ok(here))]).await;
    assert_eq!((avail.status, avail.region.as_deref()), (Status::Available, Some("US")));
    // 问不到地区的，再看接口通不通。
    let shy = reply(403, &[], "");
    let open = ok(r#"{"url":"wss://gateway.discord.gg"}"#);
    let avail = run("discord", [(t, shy.clone()), (g, open)]).await;
    assert_eq!((avail.status, avail.region), (Status::Available, None));
    let blocked = run("discord", [(t, shy.clone()), (g, reply(429, &[], "error 1015"))]).await;
    assert_eq!(blocked.status, Status::Blocked);
    assert_eq!(
        run("discord", [(t, shy.clone()), (g, reply(451, &[], ""))]).await.status,
        Status::UnsupportedRegion
    );
    assert_eq!(run("discord", [(t, err(GetError::Timeout))]).await.status, Status::Timeout);
    assert_eq!(
        run("discord", [(t, shy), (g, ok(r#"{"url":"http://not-ws"}"#))]).await.status,
        Status::Failed
    );
}

#[tokio::test]
async fn bilibili_all_outcomes() {
    let u = "https://api.bilibili.com/pgc/player/web/playurl?ep_id=307247&qn=0&otype=json";
    let avail = run("bilibili", [(u, ok(r#"{"code":0,"message":"success","result":{}}"#))]).await;
    assert_eq!((avail.status, avail.region), (Status::Available, None));
    assert_eq!(run("bilibili", [(u, reply(412, &[], ""))]).await.status, Status::Blocked);
    assert_eq!(
        run("bilibili", [(u, ok(r#"{"code":-352,"message":"risk"}"#))]).await.status,
        Status::Blocked
    );
    assert_eq!(
        run("bilibili", [(u, ok(r#"{"code":-10403,"message":"抱歉您所在地区不可观看！"}"#))])
            .await
            .status,
        Status::UnsupportedRegion
    );
    assert_eq!(run("bilibili", [(u, err(GetError::Timeout))]).await.status, Status::Timeout);
    assert_eq!(run("bilibili", [(u, ok("{broken json"))]).await.status, Status::Failed);
    assert_eq!(run("bilibili", [(u, ok(r#"{"code":999}"#))]).await.status, Status::Failed);
}
