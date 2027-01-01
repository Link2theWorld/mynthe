//! 检测：从某条线路出去，各个网站能不能用、认我们在哪个地区。
//!
//! 管：每个网站问哪个网址、回答怎么看、请求限流与同家族安全跳转、乱数据入口。
//! 不管：连接怎么开（给进来一个 `Get`）。
//!
//! # 检测对照表
//!
//! | 网站 | 问的网址（最多 3 个请求，含跳转） | `available` | `blocked` | `unsupported-region` | `region` / `ip` |
//! |---|---|---|---|---|---|
//! | `google` | `https://www.google.com/generate_204` | `204` 且空正文 | 跳 `/sorry`、`403`/`429`、`g-recaptcha`/`unusual traffic` | `451` | 无 |
//! | `github` | `https://github.com/robots.txt` | `200` 且含 `user-agent:` 与 `disallow:` | `403`/`429`、CF/限流/拦截字样 | `451`、`trade controls`/`ofac`/`not available in your region` | 无 |
//! | `youtube` | `https://www.youtube.com/` | `200` 且含 `ytcfg`/`INNERTUBE_CONTEXT`（或同意页） | 跳 `/sorry`、`403`/`429`、人机验证字样 | `451`、`YouTube is not available in your country/region` | `INNERTUBE_CONTEXT_GL`/`GL`/`countryCode`/`gl` 或同意页 `gl=` |
//! | `chatgpt` | 1. `https://chatgpt.com/cdn-cgi/trace`<br>2. `https://chatgpt.com/` | trace 合法且主页 `200` 含 `chatgpt`/`openai`/`__reactRouterContext`/`__NEXT_DATA__` | 任一步 `403`/`429`/CF 拦截 | `451`、`unsupported_country`/`not available in your country/region` | trace 的 `loc=` 与 `ip=` |
//! | `claude` | 1. `https://claude.ai/cdn-cgi/trace`<br>2. `https://claude.ai/` | trace 合法且主页 `200` 含 `claude`/`anthropic`/`__NEXT_DATA__` | 任一步 `403`/`429`/CF 拦截 | 跳 `unavailable`/`unsupported`、`451`、`app-unavailable-in-region`/`not available in your` | trace 的 `loc=` 与 `ip=` |
//! | `gemini` | `https://gemini.google.com/` | `200` 且含 `WIZ_global_data`/`gemini.google.com`/`Google Gemini` | 跳 `/sorry`、`403`/`429`、人机验证字样 | 跳 `/faq`/`support.google.com`、`451`、`currently supported in your country`/`45631641,null,false` | `countryCode`/`gl`（无则不写） |
//! | `netflix` | 1. `https://www.netflix.com/title/81280792`<br>2. 若 `404` 再问 `.../title/80018499` | 第一步 `200` 且含 Netflix 特征；第二步才 `200` 是 `originals-only` | `403`/`429`/`NSEZ-403` 或两部均 `404` 且有 Netflix 特征 | `451`、`Netflix is not available`/`not available in your country` | `x-originating-url` / 跳转 `/{cc}/title/` / 正文 `countryCode`/`currentCountry` |
//! | `disney-plus` | `https://www.disneyplus.com/` | `200` 且含 `disneyplus`/`Disney+` | `403`/`429`/CF/Access Denied/`Error Code 83` | 跳 `/unavailable`/`preview.disneyplus.com`、`451`、`"inSupportedLocation":false`/`Error Code 73`/`not available in your` | 正文 `countryCode`、跳转 `/{lang}-{cc}` |
//! | `prime-video` | `https://www.primevideo.com/` | `200` 且含 `currentTerritory`/`primevideo`/`Prime Video` | `403`/`429`/Amazon 验证码字样 | `451`、`"isServiceRestricted":true`/`unable to offer our service`/`not available in your location` | 正文 `currentTerritory` |
//! | `spotify` | `https://www.spotify.com/` | `200` 且含 `spotify` | `403`/`429`/CF/`Access denied`/`captcha` | 跳 `/why-not-available`、`451`、`why-not-available`/`not available in your country` | 跳转 `/{cc}/` 或 `/{cc}-{lang}/`、正文 `country`/`market` |
//! | `tiktok` | `https://www.tiktok.com/` | `200` 且含 `__UNIVERSAL_DATA_FOR_REHYDRATION__`/`SIGI_STATE`/`webapp.app-context` | `403`/`429`/CF/`Access Denied`/`verify_center`/`captcha` | `451`、`TikTok is not available`/`not available in your region/country` | 正文 `region` |
//! | `discord` | 1. `https://discord.com/cdn-cgi/trace`<br>2. `https://discord.com/api/v10/gateway` | trace 合法且 `200` JSON 含 `"url":"wss://..."` | 任一步 `403`/`429`/CF 拦截 | `451` | trace 的 `loc=` 与 `ip=` |
//! | `bilibili` | `https://api.bilibili.com/pgc/player/web/playurl?ep_id=307247&qn=0&otype=json` | `200` 且 JSON `"code": 0` | `412`/`403`/`429` 或 `"code"` 为 `-412`/`-352` | `451` 或 JSON `"code": -10403` | 无（不猜） |

mod fetch;
mod parse;
mod sites;
mod talkers;

pub use fetch::MAX_BODY_BYTES;
#[cfg(test)]
mod tests;

use std::time::Duration;

use bytes::Bytes;
use futures_util::future::BoxFuture;
use serde::Serialize;

use fetch::{Client, FetchError, Fetched};
use sites::Verdict;

/// 问一个网址。不跟着跳转走，什么状态码都回。
pub struct Ask<'a> {
    pub method: &'a str,
    pub url: &'a str,
    pub headers: &'a [(&'a str, &'a str)],
    pub body: Bytes,
}

pub struct Reply {
    pub status: u16,
    /// 名字都是小写。
    pub headers: Vec<(Box<str>, Box<[u8]>)>,
    pub body: Bytes,
    /// 从发出到收到回应头用了多久。网页大的，下完要多等很久，不算在里面。
    pub took: Option<Duration>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GetError {
    Timeout,
    Failed,
}

/// 从选好的那条线路出去问。证书照常严格核对。
pub trait Get: Send + Sync {
    fn get<'a>(&'a self, ask: Ask<'a>) -> BoxFuture<'a, Result<Reply, GetError>>;
}

/// 一个网站的结果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Found {
    pub name: Box<str>,
    pub status: Status,
    /// 两个大写字母。不知道就没有。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub region: Option<Box<str>>,
    /// 网站看到的地址。不知道就没有。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip: Option<Box<str>>,
    /// 毫秒。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delay: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Status {
    Available,
    Blocked,
    UnsupportedRegion,
    OriginalsOnly,
    Timeout,
    Failed,
}

/// 认得的网站，次序就是界面上的次序。
pub const NAMES: &[&str] = &[
    "google",
    "github",
    "youtube",
    "chatgpt",
    "claude",
    "gemini",
    "netflix",
    "disney-plus",
    "prime-video",
    "spotify",
    "tiktok",
    "discord",
    "bilibili",
];

/// 查一个网站，最多等 `patience`。认不出名字就是空的。
pub async fn check(name: &str, by: &dyn Get, patience: Duration) -> Option<Found> {
    let allowed = sites::allowed_domains(name)?;
    let mut client = Client::new(by, patience, allowed);
    let result = sites::probe(name, &mut client).await;
    let delay = client.first_delay();
    Some(match result {
        Ok(Verdict { status: Status::Failed, .. }) => {
            Found { name: name.into(), status: Status::Failed, region: None, ip: None, delay }
        }
        Ok(Verdict { status, region, ip }) => {
            Found { name: name.into(), status, region, ip, delay }
        }
        Err(FetchError::Timeout) => Found {
            name: name.into(),
            status: Status::Timeout,
            region: None,
            ip: None,
            delay: None,
        },
        Err(FetchError::Failed) => {
            Found { name: name.into(), status: Status::Failed, region: None, ip: None, delay }
        }
    })
}

/// 乱数据入口：将任意输入拆成状态码、头、URL 与正文，跑遍全部解析器和 13 个站点判定。
pub(crate) fn fuzz(data: &[u8]) {
    let capped = data.get(..fetch::MAX_BODY_BYTES).unwrap_or(data);
    let status = match (capped.first(), capped.get(1)) {
        (Some(&hi), Some(&lo)) => u16::from_be_bytes([hi, lo]) % 600,
        _ => 200,
    };
    let rest = capped.get(2..).unwrap_or(&[]);
    let cut = rest.iter().position(|&b| b == 0).unwrap_or(0);
    let head_slice = rest.get(..cut).unwrap_or(&[]);
    let body_slice = rest.get(cut.saturating_add(1)..).unwrap_or(rest);
    let head_text = std::str::from_utf8(head_slice).unwrap_or("");

    let mut headers: Vec<(Box<str>, Box<[u8]>)> = Vec::new();
    for line in head_text.lines().take(16) {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_ascii_lowercase().into(), v.trim().as_bytes().into()));
        }
    }
    let final_url = if head_text.is_empty() {
        "https://www.example.com/".to_owned()
    } else {
        head_text.lines().next().unwrap_or("").to_owned()
    };

    if let Ok(base) = web::Url::parse("https://www.example.com/")
        && let Ok(joined) = base.join(&final_url)
    {
        let _ = fetch::validate_url(&joined, &["example.com"]);
    }
    let trace = parse::parse_cf_trace(std::str::from_utf8(body_slice).unwrap_or(""))
        .unwrap_or(parse::Trace { region: None, ip: None });
    let fetched = Fetched {
        final_url: final_url.clone(),
        redirects: vec![final_url],
        reply: Reply { status, headers, body: Bytes::copy_from_slice(body_slice), took: None },
    };

    let _ = sites::classify_google(&fetched);
    let _ = sites::classify_github(&fetched);
    let _ = sites::classify_youtube(&fetched);
    let _ = talkers::classify_chatgpt(&fetched, trace.clone());
    let _ = talkers::classify_claude(&fetched, trace.clone());
    let _ = talkers::classify_gemini(&fetched);
    let _ = sites::classify_netflix(&fetched, status % 2 == 0);
    let _ = sites::classify_disney_plus(&fetched);
    let _ = sites::classify_prime_video(&fetched);
    let _ = sites::classify_spotify(&fetched);
    let _ = sites::classify_tiktok(&fetched);
    let _ = sites::classify_discord(&fetched, trace);
    let _ = sites::classify_bilibili(&fetched);
}
