//! 网站检测用的 HTTP 抓取器：附带普通 Chrome 请求头、计时、限流和安全跳转。
//!
//! 管：请求头组装、4 MB 总读取上限、最多 3 个请求、同家族域名跳转与成环检测、超时控制。
//! 不管：具体网站怎么判定结果（在 `sites.rs`）。

use std::sync::LazyLock;
use std::time::Duration;

use bytes::Bytes;
use model::Host;
use tokio::time::Instant;
use web::Url;

use super::{Ask, Get, GetError, Reply};

/// 单次检测累计最多读取 4 MiB 响应体。Disney+ 的首页就有两兆半。
pub const MAX_BODY_BYTES: usize = 4 * 1024 * 1024;
/// 单次检测最多发出的请求数（含跳转）。
pub const MAX_REQUESTS: u8 = 3;
/// 单次抓取最多跟随的跳转次数。
pub const MAX_REDIRECTS: u8 = 2;

#[derive(Clone, Copy)]
pub enum Mode {
    Document,
    Api,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FetchError {
    Timeout,
    Failed,
}

pub struct Fetched {
    pub final_url: String,
    pub redirects: Vec<String>,
    pub reply: Reply,
}

struct BrowserHeaders {
    user_agent: Box<str>,
    sec_ch_ua: Box<str>,
    platform: &'static str,
}

/// 浏览器大版本号只从 `hello/` 数据文件读取，避免在代码里写死版本。
static BROWSER: LazyLock<BrowserHeaders> = LazyLock::new(|| {
    let major = hello::Hello::load(None)
        .ok()
        .and_then(|h| h.shape.version.split('.').next().map(str::to_owned))
        .filter(|m| !m.is_empty() && m.bytes().all(|b| b.is_ascii_digit()));
    let (system, platform) = if cfg!(target_os = "macos") {
        ("Macintosh; Intel Mac OS X 10_15_7", "\"macOS\"")
    } else if cfg!(target_os = "windows") {
        ("Windows NT 10.0; Win64; x64", "\"Windows\"")
    } else {
        ("X11; Linux x86_64", "\"Linux\"")
    };
    match major {
        Some(m) => BrowserHeaders {
            user_agent: format!(
                "Mozilla/5.0 ({system}) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{m}.0.0.0 Safari/537.36"
            )
            .into(),
            sec_ch_ua: format!(
                "\"Chromium\";v=\"{m}\", \"Google Chrome\";v=\"{m}\", \"Not=A?Brand\";v=\"24\""
            )
            .into(),
            platform,
        },
        None => BrowserHeaders {
            user_agent: format!(
                "Mozilla/5.0 ({system}) AppleWebKit/537.36 (KHTML, like Gecko) Safari/537.36"
            )
            .into(),
            sec_ch_ua: "".into(),
            platform,
        },
    }
});

pub struct Client<'a> {
    by: &'a dyn Get,
    started: Instant,
    deadline: Instant,
    first_delay: Option<u32>,
    requests: u8,
    total_bytes: usize,
    allowed_domains: &'static [&'static str],
}

impl<'a> Client<'a> {
    pub fn new(
        by: &'a dyn Get,
        patience: Duration,
        allowed_domains: &'static [&'static str],
    ) -> Self {
        let started = Instant::now();
        let deadline = started.checked_add(patience).unwrap_or(started);
        Self {
            by,
            started,
            deadline,
            first_delay: None,
            requests: 0,
            total_bytes: 0,
            allowed_domains,
        }
    }

    pub fn first_delay(&self) -> Option<u32> {
        self.first_delay
    }

    /// 发出单次 GET，不自动跟随跳转。
    pub async fn get_once(&mut self, url: &str, mode: Mode) -> Result<Reply, FetchError> {
        if self.requests >= MAX_REQUESTS {
            return Err(FetchError::Failed);
        }
        let parsed = Url::parse(url).map_err(|_| FetchError::Failed)?;
        validate_url(&parsed, self.allowed_domains)?;
        if Instant::now() >= self.deadline {
            return Err(FetchError::Timeout);
        }
        self.requests = self.requests.saturating_add(1);
        let headers = build_headers(mode);
        let ask = Ask { method: "GET", url, headers: &headers, body: Bytes::new() };
        let res = tokio::time::timeout_at(self.deadline, self.by.get(ask)).await;
        let reply = match res {
            Ok(Ok(reply)) => reply,
            Ok(Err(GetError::Timeout)) | Err(_) => return Err(FetchError::Timeout),
            Ok(Err(GetError::Failed)) => return Err(FetchError::Failed),
        };
        if self.first_delay.is_none() {
            let took = reply.took.unwrap_or_else(|| self.started.elapsed());
            let ms = u32::try_from(took.as_millis()).unwrap_or(u32::MAX);
            self.first_delay = Some(ms);
        }
        let Some(next_total) = self.total_bytes.checked_add(reply.body.len()) else {
            return Err(FetchError::Failed);
        };
        if next_total > MAX_BODY_BYTES {
            return Err(FetchError::Failed);
        }
        self.total_bytes = next_total;
        Ok(reply)
    }

    /// 发出 GET 并自行处理同家族 HTTPS 跳转；`stop` 返回 `true` 时提前停下把该跳转交给调用方判断。
    pub async fn get_follow(
        &mut self,
        start_url: &str,
        mode: Mode,
        stop: fn(&str) -> bool,
    ) -> Result<Fetched, FetchError> {
        let mut current = Url::parse(start_url).map_err(|_| FetchError::Failed)?;
        validate_url(&current, self.allowed_domains)?;
        let mut current_str = format_url(&current);
        let mut visited = vec![current_str.clone()];
        let mut redirects = Vec::new();
        let mut hops = 0u8;

        loop {
            let reply = self.get_once(&current_str, mode).await?;
            if !is_redirect(reply.status) {
                return Ok(Fetched { final_url: current_str, redirects, reply });
            }
            let loc = super::parse::header(&reply, "location").ok_or(FetchError::Failed)?;
            let next = current.join(loc).map_err(|_| FetchError::Failed)?;
            validate_url(&next, self.allowed_domains)?;
            let next_str = format_url(&next);
            if visited.iter().any(|u| u == &next_str) {
                return Err(FetchError::Failed);
            }
            redirects.push(next_str.clone());
            if stop(&next_str) {
                return Ok(Fetched { final_url: next_str, redirects, reply });
            }
            if hops >= MAX_REDIRECTS {
                return Err(FetchError::Failed);
            }
            hops = hops.saturating_add(1);
            visited.push(next_str.clone());
            current = next;
            current_str = next_str;
        }
    }
}

/// 组装常见 Chrome 请求头，不带登录态、Cookie 或任何本程序标识。
fn build_headers(mode: Mode) -> Vec<(&'static str, &'static str)> {
    let b = &*BROWSER;
    let mut headers = Vec::with_capacity(10);
    headers.push(("user-agent", &*b.user_agent));
    match mode {
        Mode::Document => {
            headers.push((
                "accept",
                "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
            ));
            headers.push(("accept-language", "en-US,en;q=0.9"));
            if !b.sec_ch_ua.is_empty() {
                headers.push(("sec-ch-ua", &*b.sec_ch_ua));
            }
            headers.push(("sec-ch-ua-mobile", "?0"));
            headers.push(("sec-ch-ua-platform", b.platform));
            headers.push(("sec-fetch-dest", "document"));
            headers.push(("sec-fetch-mode", "navigate"));
            headers.push(("sec-fetch-site", "none"));
            headers.push(("upgrade-insecure-requests", "1"));
        }
        Mode::Api => {
            headers.push(("accept", "application/json, text/plain, */*"));
            headers.push(("accept-language", "en-US,en;q=0.9"));
            if !b.sec_ch_ua.is_empty() {
                headers.push(("sec-ch-ua", &*b.sec_ch_ua));
            }
            headers.push(("sec-ch-ua-mobile", "?0"));
            headers.push(("sec-ch-ua-platform", b.platform));
            headers.push(("sec-fetch-dest", "empty"));
            headers.push(("sec-fetch-mode", "cors"));
            headers.push(("sec-fetch-site", "same-origin"));
        }
    }
    headers
}

/// RFC 9110 第 15.4 节定义的跳转状态码。
pub fn is_redirect(status: u16) -> bool {
    matches!(status, 301 | 302 | 303 | 307 | 308)
}

/// 只允许 HTTPS、默认 443 端口且域名属于同一家族；拒绝降级 HTTP、IP 地址及跨站跳转。
pub fn validate_url(url: &Url, allowed_domains: &[&str]) -> Result<(), FetchError> {
    if !url.tls || url.dest.port != 443 {
        return Err(FetchError::Failed);
    }
    let Host::Name(host) = &url.dest.host else {
        return Err(FetchError::Failed);
    };
    if is_same_family(host, allowed_domains) { Ok(()) } else { Err(FetchError::Failed) }
}

pub fn is_same_family(host: &str, allowed_domains: &[&str]) -> bool {
    let host = host.trim_end_matches('.');
    allowed_domains.iter().any(|&family| {
        if host.eq_ignore_ascii_case(family) {
            return true;
        }
        let Some(prefix_len) = host.len().checked_sub(family.len() + 1) else {
            return false;
        };
        host.as_bytes().get(prefix_len) == Some(&b'.')
            && host.get(prefix_len + 1..).is_some_and(|tail| tail.eq_ignore_ascii_case(family))
    })
}

pub fn format_url(url: &Url) -> String {
    let scheme = if url.tls { "https" } else { "http" };
    let default = if url.tls { 443 } else { 80 };
    if url.dest.port == default {
        format!("{scheme}://{}{}", url.dest.host, url.path)
    } else {
        format!("{scheme}://{}{}", url.dest, url.path)
    }
}
