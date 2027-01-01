//! 13 个网站的检测流程与响应判定。
//!
//! 管：每个网站问哪些网址、如何从回答里判断状态和提取地区/地址。
//! 不管：HTTP 抓取限流（在 `fetch.rs`）和底层字符串解析（在 `parse.rs`）。
//!
//! 说明：判定依据均来自各站公开接口或网页实测行为（如 Cloudflare `/cdn-cgi/trace`、
//! Google `generate_204`、Discord 公开 Gateway API、YouTube `ytcfg`、Bilibili PGC API、
//! Prime Video `currentTerritory` 等）。看不出地区就不写；回答读不懂一律判 `Failed`。

use super::fetch::{Client, FetchError, Fetched, Mode};
use super::parse::{
    Trace, body_text, contains_ascii_ci, find_json_region, has_json_bool, header, is_cf_block,
    netflix_url_region, parse_cf_trace, query_param, region_from_cc_prefix,
    region_from_lang_cc_prefix, valid_region,
};
use super::{Reply, Status, talkers};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    pub status: Status,
    pub region: Option<Box<str>>,
    pub ip: Option<Box<str>>,
}

impl Verdict {
    pub fn simple(status: Status) -> Self {
        Self { status, region: None, ip: None }
    }

    pub fn with_region(status: Status, region: Option<Box<str>>) -> Self {
        Self { status, region, ip: None }
    }

    pub fn with_trace(status: Status, trace: Trace) -> Self {
        if status == Status::Failed {
            return Self::simple(status);
        }
        Self { status, region: trace.region, ip: trace.ip }
    }
}

/// 抽取 UTF-8 正文；451 直接判地区不支持，非 UTF-8 且为 403/429 判拦截，其余非 UTF-8 判失败。
pub fn utf8_or_status(reply: &Reply) -> Result<&str, Status> {
    if reply.status == 451 {
        return Err(Status::UnsupportedRegion);
    }
    match body_text(reply) {
        Some(text) => Ok(text),
        None if matches!(reply.status, 403 | 429) => Err(Status::Blocked),
        None => Err(Status::Failed),
    }
}

pub fn any_ci(text: &str, needles: &[&str]) -> bool {
    needles.iter().any(|n| contains_ascii_ci(text, n))
}

pub fn allowed_domains(name: &str) -> Option<&'static [&'static str]> {
    Some(match name {
        "google" => &["google.com", "gstatic.com"],
        "github" => &["github.com"],
        "youtube" => &["youtube.com", "google.com"],
        "chatgpt" => &["chatgpt.com", "openai.com"],
        "claude" => &["claude.ai", "anthropic.com"],
        "gemini" => &["google.com"],
        "netflix" => &["netflix.com"],
        "disney-plus" => &["disneyplus.com", "bamgrid.com"],
        "prime-video" => &["primevideo.com", "amazon.com"],
        "spotify" => &["spotify.com"],
        "tiktok" => &["tiktok.com"],
        "discord" => &["discord.com"],
        "bilibili" => &["bilibili.com"],
        _ => return None,
    })
}

pub async fn probe(name: &str, client: &mut Client<'_>) -> Result<Verdict, FetchError> {
    match name {
        "google" => probe_google(client).await,
        "github" => probe_github(client).await,
        "youtube" => probe_youtube(client).await,
        "chatgpt" => talkers::probe_chatgpt(client).await,
        "claude" => talkers::probe_claude(client).await,
        "gemini" => talkers::probe_gemini(client).await,
        "netflix" => probe_netflix(client).await,
        "disney-plus" => probe_disney_plus(client).await,
        "prime-video" => probe_prime_video(client).await,
        "spotify" => probe_spotify(client).await,
        "tiktok" => probe_tiktok(client).await,
        "discord" => probe_discord(client).await,
        "bilibili" => probe_bilibili(client).await,
        _ => Err(FetchError::Failed),
    }
}

/// 1. Google：`https://www.google.com/generate_204`（Chromium/Android 公开连通性检测地址）。
async fn probe_google(client: &mut Client<'_>) -> Result<Verdict, FetchError> {
    let f = client
        .get_follow("https://www.google.com/generate_204", Mode::Api, |u| {
            contains_ascii_ci(u, "/sorry")
        })
        .await?;
    Ok(classify_google(&f))
}

pub fn classify_google(f: &Fetched) -> Verdict {
    if contains_ascii_ci(&f.final_url, "/sorry") {
        return Verdict::simple(Status::Blocked);
    }
    match f.reply.status {
        204 if f.reply.body.is_empty() => Verdict::simple(Status::Available),
        204 => Verdict::simple(Status::Failed),
        451 => Verdict::simple(Status::UnsupportedRegion),
        403 | 429 => Verdict::simple(Status::Blocked),
        _ if body_text(&f.reply)
            .is_some_and(|t| any_ci(t, &["g-recaptcha", "unusual traffic"])) =>
        {
            Verdict::simple(Status::Blocked)
        }
        _ => Verdict::simple(Status::Failed),
    }
}

/// 2. GitHub：`https://github.com/robots.txt`（轻量、不消耗 API 匿名额度）。
async fn probe_github(client: &mut Client<'_>) -> Result<Verdict, FetchError> {
    let f = client.get_follow("https://github.com/robots.txt", Mode::Api, |_| false).await?;
    Ok(classify_github(&f))
}

pub fn classify_github(f: &Fetched) -> Verdict {
    let text = match utf8_or_status(&f.reply) {
        Ok(t) => t,
        Err(st) => return Verdict::simple(st),
    };
    if any_ci(text, &["trade controls", "ofac", "not available in your region"]) {
        return Verdict::simple(Status::UnsupportedRegion);
    }
    if matches!(f.reply.status, 403 | 429)
        || is_cf_block(&f.reply, text)
        || any_ci(text, &["rate limit", "access denied"])
    {
        return Verdict::simple(Status::Blocked);
    }
    if f.reply.status == 200
        && contains_ascii_ci(text, "user-agent:")
        && contains_ascii_ci(text, "disallow:")
    {
        return Verdict::simple(Status::Available);
    }
    Verdict::simple(Status::Failed)
}

/// 3. YouTube：`https://www.youtube.com/`（网页 `ytcfg` 内嵌 `INNERTUBE_CONTEXT_GL` / `GL`）。
async fn probe_youtube(client: &mut Client<'_>) -> Result<Verdict, FetchError> {
    let f = client
        .get_follow("https://www.youtube.com/", Mode::Document, |u| contains_ascii_ci(u, "/sorry"))
        .await?;
    Ok(classify_youtube(&f))
}

pub fn classify_youtube(f: &Fetched) -> Verdict {
    if contains_ascii_ci(&f.final_url, "/sorry") {
        return Verdict::simple(Status::Blocked);
    }
    let text = match utf8_or_status(&f.reply) {
        Ok(t) => t,
        Err(st) => return Verdict::simple(st),
    };
    if matches!(f.reply.status, 403 | 429)
        || any_ci(
            text,
            &[
                "g-recaptcha",
                "unusual traffic",
                "confirm you're not a bot",
                "confirm you\u{2019}re not a bot",
            ],
        )
    {
        return Verdict::simple(Status::Blocked);
    }
    if any_ci(
        text,
        &["youtube is not available in your country", "youtube is not available in your region"],
    ) {
        return Verdict::simple(Status::UnsupportedRegion);
    }
    let region = ["INNERTUBE_CONTEXT_GL", "GL", "countryCode", "gl"]
        .into_iter()
        .find_map(|k| find_json_region(text, k))
        .or_else(|| query_param(&f.final_url, "gl").and_then(valid_region));
    let is_yt = text.contains("ytcfg")
        || text.contains("INNERTUBE_CONTEXT")
        || (contains_ascii_ci(&f.final_url, "consent.") && contains_ascii_ci(text, "youtube"));
    if f.reply.status == 200 && is_yt {
        return Verdict::with_region(Status::Available, region);
    }
    Verdict::simple(Status::Failed)
}

/// 共用前置步骤：请求 Cloudflare `/cdn-cgi/trace`，提取 `loc` 和 `ip`。
pub async fn fetch_cf_trace(
    client: &mut Client<'_>,
    url: &str,
) -> Result<Result<Trace, Verdict>, FetchError> {
    let reply = client.get_once(url, Mode::Api).await?;
    let text = match utf8_or_status(&reply) {
        Ok(t) => t,
        Err(st) => return Ok(Err(Verdict::simple(st))),
    };
    if matches!(reply.status, 403 | 429) || is_cf_block(&reply, text) {
        return Ok(Err(Verdict::simple(Status::Blocked)));
    }
    if reply.status != 200 {
        return Ok(Err(Verdict::simple(Status::Failed)));
    }
    Ok(parse_cf_trace(text).ok_or_else(|| Verdict::simple(Status::Failed)))
}

/// 7. Netflix：先问非自制剧 `81280792`，若 `404` 再问全球自制测试片 `80018499`。
async fn probe_netflix(client: &mut Client<'_>) -> Result<Verdict, FetchError> {
    let first = client
        .get_follow("https://www.netflix.com/title/81280792", Mode::Document, |_| false)
        .await?;
    if first.reply.status != 404 {
        return Ok(classify_netflix(&first, false));
    }
    let second = client
        .get_follow("https://www.netflix.com/title/80018499", Mode::Document, |_| false)
        .await?;
    let mut found = classify_netflix(&second, has_netflix_signature(&first));
    // 别家的剧看不了，只看得到它自己拍的。
    if found.status == Status::Available {
        found.status = Status::OriginalsOnly;
    }
    Ok(found)
}

fn has_netflix_signature(f: &Fetched) -> bool {
    header(&f.reply, "x-originating-url").is_some()
        || f.reply.headers.iter().any(|(k, _)| k.starts_with("x-netflix"))
        || body_text(&f.reply).is_some_and(|t| contains_ascii_ci(t, "netflix"))
}

pub fn classify_netflix(f: &Fetched, prior_is_netflix: bool) -> Verdict {
    let region = header(&f.reply, "x-originating-url")
        .and_then(netflix_url_region)
        .or_else(|| netflix_url_region(&f.final_url))
        .or_else(|| f.redirects.iter().find_map(|u| netflix_url_region(u)))
        .or_else(|| {
            // `"requestCountry":{…,"id":"US",…}` 是按来的地址认出的地区。
            body_text(&f.reply)
                .and_then(|t| t.split("\"requestCountry\"").nth(1))
                .and_then(|rest| find_json_region(rest.split('}').next()?, "id"))
        });
    let text = match utf8_or_status(&f.reply) {
        Ok(t) => t,
        Err(st) => return Verdict::simple(st),
    };
    if any_ci(text, &["netflix is not available", "not available in your country"]) {
        return Verdict::with_region(Status::UnsupportedRegion, region);
    }
    if matches!(f.reply.status, 403 | 429) || any_ci(text, &["nsez-403", "access denied"]) {
        return Verdict::with_region(Status::Blocked, region);
    }
    if f.reply.status == 404 && (prior_is_netflix || has_netflix_signature(f)) {
        return Verdict::with_region(Status::Blocked, region);
    }
    if f.reply.status == 200 && has_netflix_signature(f) {
        return Verdict::with_region(Status::Available, region);
    }
    Verdict::simple(Status::Failed)
}

/// 8. Disney+：`https://www.disneyplus.com/`。
async fn probe_disney_plus(client: &mut Client<'_>) -> Result<Verdict, FetchError> {
    let f = client
        .get_follow("https://www.disneyplus.com/", Mode::Document, |u| {
            any_ci(u, &["/unavailable", "preview.disneyplus.com"])
        })
        .await?;
    Ok(classify_disney_plus(&f))
}

pub fn classify_disney_plus(f: &Fetched) -> Verdict {
    let url_region = region_from_lang_cc_prefix(&f.final_url)
        .or_else(|| f.redirects.iter().find_map(|u| region_from_lang_cc_prefix(u)));
    if any_ci(&f.final_url, &["/unavailable", "preview.disneyplus.com"]) {
        return Verdict::with_region(Status::UnsupportedRegion, url_region);
    }
    let text = match utf8_or_status(&f.reply) {
        Ok(t) => t,
        Err(st) => return Verdict::simple(st),
    };
    let region = find_json_region(text, "countryCode")
        .or(url_region)
        .or_else(|| find_json_region(text, "region"));
    if has_json_bool(text, "inSupportedLocation", false)
        || any_ci(
            text,
            &["error code 73", "not available in your region", "not available in your country"],
        )
    {
        return Verdict::with_region(Status::UnsupportedRegion, region);
    }
    if matches!(f.reply.status, 403 | 429)
        || is_cf_block(&f.reply, text)
        || any_ci(text, &["access denied", "you don't have permission", "error code 83"])
    {
        return Verdict::with_region(Status::Blocked, region);
    }
    if f.reply.status == 200 && any_ci(text, &["disneyplus", "disney+"]) {
        return Verdict::with_region(Status::Available, region);
    }
    Verdict::simple(Status::Failed)
}

/// 9. Prime Video：`https://www.primevideo.com/`（网页内嵌 `"currentTerritory"`）。
async fn probe_prime_video(client: &mut Client<'_>) -> Result<Verdict, FetchError> {
    let f = client.get_follow("https://www.primevideo.com/", Mode::Document, |_| false).await?;
    Ok(classify_prime_video(&f))
}

pub fn classify_prime_video(f: &Fetched) -> Verdict {
    let text = match utf8_or_status(&f.reply) {
        Ok(t) => t,
        Err(st) => return Verdict::simple(st),
    };
    let region = find_json_region(text, "currentTerritory");
    if has_json_bool(text, "isServiceRestricted", true)
        || any_ci(text, &["unable to offer our service", "not available in your location"])
    {
        return Verdict::with_region(Status::UnsupportedRegion, region);
    }
    if matches!(f.reply.status, 403 | 429)
        || any_ci(
            text,
            &[
                "api-services-support@amazon.com",
                "not a robot",
                "enter the characters you see below",
            ],
        )
    {
        return Verdict::with_region(Status::Blocked, region);
    }
    if f.reply.status == 200 && (region.is_some() || any_ci(text, &["primevideo", "prime video"])) {
        return Verdict::with_region(Status::Available, region);
    }
    Verdict::simple(Status::Failed)
}

/// 10. Spotify：`https://www.spotify.com/`（按 IP 跳转到 `/{cc}/` 或 `/why-not-available/`）。
async fn probe_spotify(client: &mut Client<'_>) -> Result<Verdict, FetchError> {
    let f = client
        .get_follow("https://www.spotify.com/", Mode::Document, |u| {
            contains_ascii_ci(u, "why-not-available")
        })
        .await?;
    Ok(classify_spotify(&f))
}

pub fn classify_spotify(f: &Fetched) -> Verdict {
    if contains_ascii_ci(&f.final_url, "why-not-available") {
        return Verdict::simple(Status::UnsupportedRegion);
    }
    let url_region = region_from_cc_prefix(&f.final_url)
        .or_else(|| f.redirects.iter().find_map(|u| region_from_cc_prefix(u)));
    let text = match utf8_or_status(&f.reply) {
        Ok(t) => t,
        Err(st) => return Verdict::simple(st),
    };
    if any_ci(text, &["why-not-available", "not available in your country"]) {
        return Verdict::simple(Status::UnsupportedRegion);
    }
    // 正常的网页里也有“captcha”这个词，所以先看是不是它的网页。
    if f.reply.status == 200 && contains_ascii_ci(text, "spotify") {
        let region = url_region.or_else(|| spotify_market(text));
        return Verdict::with_region(Status::Available, region);
    }
    if matches!(f.reply.status, 403 | 429)
        || is_cf_block(&f.reply, text)
        || any_ci(text, &["access denied", "captcha"])
    {
        return Verdict::simple(Status::Blocked);
    }
    Verdict::simple(Status::Failed)
}

/// 网页里有一段编过码的设置（`id="appServerConfig"`），`market` 是按来的地址认出的地区。
fn spotify_market(text: &str) -> Option<Box<str>> {
    let code = text.split("id=\"appServerConfig\"").nth(1)?.split('>').nth(1)?.split('<').next()?;
    let plain = hello::wire::unbase64(code.trim())?;
    find_json_region(std::str::from_utf8(&plain).ok()?, "market")
}

/// 11. TikTok：`https://www.tiktok.com/`（网页内嵌 `__UNIVERSAL_DATA_FOR_REHYDRATION__` 里的 `"region"`）。
async fn probe_tiktok(client: &mut Client<'_>) -> Result<Verdict, FetchError> {
    let f = client.get_follow("https://www.tiktok.com/", Mode::Document, |_| false).await?;
    Ok(classify_tiktok(&f))
}

pub fn classify_tiktok(f: &Fetched) -> Verdict {
    let text = match utf8_or_status(&f.reply) {
        Ok(t) => t,
        Err(st) => return Verdict::simple(st),
    };
    if any_ci(
        text,
        &[
            "tiktok is not available",
            "not available in your region",
            "not available in your country",
        ],
    ) {
        return Verdict::simple(Status::UnsupportedRegion);
    }
    // 正常的网页里也有“captcha”这个词，所以先看是不是它的网页。
    let is_tt = text.contains("__UNIVERSAL_DATA_FOR_REHYDRATION__")
        || text.contains("SIGI_STATE")
        || text.contains("webapp.app-context");
    if f.reply.status == 200 && is_tt {
        // 美国的写成 `US-TTP`。
        let usa = || text.contains("\"region\":\"US-TTP\"").then(|| "US".into());
        let region = find_json_region(text, "region").or_else(usa);
        return Verdict::with_region(Status::Available, region);
    }
    if matches!(f.reply.status, 403 | 429)
        || is_cf_block(&f.reply, text)
        || any_ci(text, &["access denied", "verify_center", "captcha"])
    {
        return Verdict::simple(Status::Blocked);
    }
    Verdict::simple(Status::Failed)
}

/// 12. Discord：登录页自己也问的 `/auth/location-metadata` 会写明地区；问不到再问免登录的 `/gateway`。
///
/// 它的 `/cdn-cgi/trace` 现在不让问了。
async fn probe_discord(client: &mut Client<'_>) -> Result<Verdict, FetchError> {
    let place = "https://discord.com/api/v10/auth/location-metadata";
    let reply = client.get_once(place, Mode::Api).await?;
    let region = body_text(&reply).and_then(|t| find_json_region(t, "country_code"));
    if reply.status == 200 && region.is_some() {
        return Ok(Verdict::with_region(Status::Available, region));
    }
    let trace = Trace { region: None, ip: None };
    let f = client.get_follow("https://discord.com/api/v10/gateway", Mode::Api, |_| false).await?;
    Ok(classify_discord(&f, trace))
}

pub fn classify_discord(f: &Fetched, trace: Trace) -> Verdict {
    let text = match utf8_or_status(&f.reply) {
        Ok(t) => t,
        Err(st) => return Verdict::with_trace(st, trace),
    };
    if matches!(f.reply.status, 403 | 429) || is_cf_block(&f.reply, text) {
        return Verdict::with_trace(Status::Blocked, trace);
    }
    if f.reply.status == 200
        && let Ok(val) = serde_json::from_str::<serde_json::Value>(text)
        && val
            .get("url")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|u| u.starts_with("wss://"))
    {
        return Verdict::with_trace(Status::Available, trace);
    }
    Verdict::simple(Status::Failed)
}

/// 13. Bilibili：问公开番剧播放地址接口，`code: 0` 可用、`-10403` 地区受限、`412/-412/-352` 风控拦截。
async fn probe_bilibili(client: &mut Client<'_>) -> Result<Verdict, FetchError> {
    let url = "https://api.bilibili.com/pgc/player/web/playurl?ep_id=307247&qn=0&otype=json";
    let f = client.get_follow(url, Mode::Api, |_| false).await?;
    Ok(classify_bilibili(&f))
}

pub fn classify_bilibili(f: &Fetched) -> Verdict {
    if f.reply.status == 412 {
        return Verdict::simple(Status::Blocked);
    }
    let text = match utf8_or_status(&f.reply) {
        Ok(t) => t,
        Err(st) => return Verdict::simple(st),
    };
    match f.reply.status {
        200 => {}
        403 | 429 => return Verdict::simple(Status::Blocked),
        _ => return Verdict::simple(Status::Failed),
    }
    let said = serde_json::from_str::<serde_json::Value>(text).unwrap_or_default();
    match said.get("code").and_then(serde_json::Value::as_i64) {
        Some(0) => Verdict::simple(Status::Available),
        Some(-10403) => Verdict::simple(Status::UnsupportedRegion),
        Some(-412 | -352) => Verdict::simple(Status::Blocked),
        _ => Verdict::simple(Status::Failed),
    }
}
