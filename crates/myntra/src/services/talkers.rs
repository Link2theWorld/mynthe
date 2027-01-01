//! ChatGPT、Claude、Gemini 三家怎么看能不能用。
//!
//! 管：问哪些网址、从回答里看状态和地区。
//! 不管：别的网站（在 `sites`），怎么问（在 `fetch`）。

use super::Status;
use super::fetch::{Client, FetchError, Fetched, Mode};
use super::parse::{
    Trace, contains_ascii_ci, find_json_region, is_cf_block, is_challenge, short_region,
};
use super::sites::{Verdict, any_ci, fetch_cf_trace, utf8_or_status};

/// 4. ChatGPT：先问 `/cdn-cgi/trace` 拿地区和地址，再问主页确认未被 WAF 拦截或地区受限。
pub async fn probe_chatgpt(client: &mut Client<'_>) -> Result<Verdict, FetchError> {
    let trace = match fetch_cf_trace(client, "https://chatgpt.com/cdn-cgi/trace").await? {
        Ok(t) => t,
        Err(v) => return Ok(v),
    };
    let f = client.get_follow("https://chatgpt.com/", Mode::Document, |_| false).await?;
    Ok(classify_chatgpt(&f, trace))
}

pub fn classify_chatgpt(f: &Fetched, trace: Trace) -> Verdict {
    let text = match utf8_or_status(&f.reply) {
        Ok(t) => t,
        Err(st) => return Verdict::with_trace(st, trace),
    };
    if any_ci(
        text,
        &["unsupported_country", "not available in your country", "not available in your region"],
    ) {
        return Verdict::with_trace(Status::UnsupportedRegion, trace);
    }
    if is_challenge(&f.reply) {
        return behind_challenge(trace);
    }
    if matches!(f.reply.status, 403 | 429) || is_cf_block(&f.reply, text) {
        return Verdict::with_trace(Status::Blocked, trace);
    }
    let is_gpt = any_ci(text, &["chatgpt", "openai"])
        || text.contains("__reactRouterContext")
        || text.contains("__NEXT_DATA__");
    if f.reply.status == 200 && is_gpt {
        return Verdict::with_trace(Status::Available, trace);
    }
    Verdict::simple(Status::Failed)
}

/// ChatGPT 和 Claude 都不提供服务的地区（两家公开的支持名单里都没有）。
const NOT_SERVED: &[&str] = &["CN", "HK", "MO", "RU", "BY", "KP", "IR", "SY", "CU", "AF"];

/// 网页藏在一段要浏览器跑的脚本后面，看不到内容，只能照地区说。
fn behind_challenge(trace: Trace) -> Verdict {
    let served = trace.region.as_deref().is_some_and(|r| !NOT_SERVED.contains(&r));
    let status = if served { Status::Available } else { Status::UnsupportedRegion };
    if trace.region.is_none() {
        return Verdict::with_trace(Status::Available, trace);
    }
    Verdict::with_trace(status, trace)
}

/// 5. Claude：先问 `/cdn-cgi/trace` 拿地区和地址，再问主页确认是否跳转地区不可用或遭拦截。
pub async fn probe_claude(client: &mut Client<'_>) -> Result<Verdict, FetchError> {
    let trace = match fetch_cf_trace(client, "https://claude.ai/cdn-cgi/trace").await? {
        Ok(t) => t,
        Err(v) => return Ok(v),
    };
    let f = client
        .get_follow("https://claude.ai/", Mode::Document, |u| {
            any_ci(u, &["unavailable", "unsupported"])
        })
        .await?;
    Ok(classify_claude(&f, trace))
}

pub fn classify_claude(f: &Fetched, trace: Trace) -> Verdict {
    if any_ci(&f.final_url, &["unavailable", "unsupported"]) {
        return Verdict::with_trace(Status::UnsupportedRegion, trace);
    }
    let text = match utf8_or_status(&f.reply) {
        Ok(t) => t,
        Err(st) => return Verdict::with_trace(st, trace),
    };
    if any_ci(
        text,
        &[
            "app-unavailable-in-region",
            "not available in your region",
            "not available in your country",
        ],
    ) {
        return Verdict::with_trace(Status::UnsupportedRegion, trace);
    }
    if is_challenge(&f.reply) {
        return behind_challenge(trace);
    }
    if matches!(f.reply.status, 403 | 429) || is_cf_block(&f.reply, text) {
        return Verdict::with_trace(Status::Blocked, trace);
    }
    let is_claude = any_ci(text, &["claude", "anthropic"]) || text.contains("__NEXT_DATA__");
    if f.reply.status == 200 && is_claude {
        return Verdict::with_trace(Status::Available, trace);
    }
    Verdict::simple(Status::Failed)
}

/// 6. Gemini：`https://gemini.google.com/`（不支持地区会跳 `/faq` 或提示不支持）。
pub async fn probe_gemini(client: &mut Client<'_>) -> Result<Verdict, FetchError> {
    let f = client
        .get_follow("https://gemini.google.com/", Mode::Document, |u| {
            any_ci(u, &["/sorry", "/faq", "support.google.com"])
        })
        .await?;
    Ok(classify_gemini(&f))
}

pub fn classify_gemini(f: &Fetched) -> Verdict {
    if contains_ascii_ci(&f.final_url, "/sorry") {
        return Verdict::simple(Status::Blocked);
    }
    if any_ci(&f.final_url, &["/faq", "support.google.com"]) {
        return Verdict::simple(Status::UnsupportedRegion);
    }
    let text = match utf8_or_status(&f.reply) {
        Ok(t) => t,
        Err(st) => return Verdict::simple(st),
    };
    if matches!(f.reply.status, 403 | 429) || any_ci(text, &["g-recaptcha", "unusual traffic"]) {
        return Verdict::simple(Status::Blocked);
    }
    if any_ci(
        text,
        &[
            "currently supported in your country",
            "not available in your country",
            "not supported in your country",
        ],
    ) || text.contains("45631641,null,false")
    {
        return Verdict::simple(Status::UnsupportedRegion);
    }
    // 网页里有一段 `,2,1,200,"USA"`，是按来的地址认出的地区。
    let after = text.split(",2,1,200,\"").nth(1).and_then(|rest| rest.get(..4));
    let region = after
        .and_then(|code| short_region(code.strip_suffix('"')?))
        .or_else(|| find_json_region(text, "countryCode"));
    let is_gemini =
        text.contains("WIZ_global_data") || any_ci(text, &["gemini.google.com", "google gemini"]);
    if f.reply.status == 200 && is_gemini {
        return Verdict::with_region(Status::Available, region);
    }
    Verdict::simple(Status::Failed)
}
