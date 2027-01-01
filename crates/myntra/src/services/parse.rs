//! 响应解析辅助：地区码和地址校验、Cloudflare trace、JSON 字段查找、常见拦截判定。
//!
//! 管：纯函数解析，保证线性时间、零崩溃、零猜地区。
//! 不管：网络请求（在 `fetch.rs`）和具体网站流程（在 `sites.rs`）。

use std::net::IpAddr;

use super::Reply;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Trace {
    pub region: Option<Box<str>>,
    pub ip: Option<Box<str>>,
}

/// 取出指定名字的响应头（不区分大小写）并要求为合法 UTF-8。
pub fn header<'a>(reply: &'a Reply, name: &str) -> Option<&'a str> {
    let (_, value) = reply.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name))?;
    std::str::from_utf8(value).ok().map(str::trim).filter(|v| !v.is_empty())
}

/// 响应体必须为合法 UTF-8，否则按读不懂处理。
pub fn body_text(reply: &Reply) -> Option<&str> {
    std::str::from_utf8(&reply.body).ok()
}

/// 校验两位 ISO 国家/地区码；不合法或占位码（`XX`、`ZZ`）一律返回 `None`，不猜测。
/// `UK` 统一规整为 ISO 3166-1 alpha-2 的 `GB`。
pub fn valid_region(raw: &str) -> Option<Box<str>> {
    let raw = raw.trim();
    let bytes = raw.as_bytes();
    if bytes.len() != 2 || !bytes.iter().all(u8::is_ascii_alphabetic) {
        return None;
    }
    let code = raw.to_ascii_uppercase();
    match code.as_str() {
        "XX" | "ZZ" => None,
        "UK" => Some("GB".into()),
        _ => Some(code.into_boxed_str()),
    }
}

/// 校验 IPv4 / IPv6 文字。
pub fn valid_ip(raw: &str) -> Option<Box<str>> {
    let ip: IpAddr = raw.trim().parse().ok()?;
    Some(ip.to_string().into_boxed_str())
}

/// 解析 Cloudflare `/cdn-cgi/trace` 的 `key=value` 纯文本。
/// 必须同时包含 Cloudflare 固定结构字段和有效的 `ip=` 或 `loc=`，防止把杂乱文本误认成 trace。
pub fn parse_cf_trace(text: &str) -> Option<Trace> {
    let mut has_cf_field = false;
    let mut has_loc_key = false;
    let mut region = None;
    let mut ip = None;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let (key, val) = line.split_once('=')?;
        match key {
            "fl" | "h" | "ts" | "colo" | "visit_scheme" | "uag" | "http" | "tls" => {
                has_cf_field = true;
            }
            "loc" => {
                has_loc_key = true;
                region = valid_region(val);
            }
            "ip" => {
                ip = valid_ip(val);
            }
            _ => {}
        }
    }
    if has_cf_field && (ip.is_some() || (has_loc_key && region.is_some())) {
        Some(Trace { region, ip })
    } else {
        None
    }
}

/// 零分配、不区分 ASCII 大小写的子串查找。
pub fn contains_ascii_ci(haystack: &str, needle: &str) -> bool {
    let n = needle.as_bytes();
    if n.is_empty() {
        return true;
    }
    let Some(&first) = n.first() else {
        return true;
    };
    let h = haystack.as_bytes();
    if h.len() < n.len() {
        return false;
    }
    let limit = h.len() - n.len();
    for i in 0..=limit {
        let Some(&b) = h.get(i) else {
            return false;
        };
        if b.eq_ignore_ascii_case(&first)
            && h.get(i..i + n.len()).is_some_and(|win| win.eq_ignore_ascii_case(n))
        {
            return true;
        }
    }
    false
}

/// 在文本里线性扫描 `"key":"<region>"` 形态，返回第一个合法的两位地区码。
pub fn find_json_region(mut text: &str, key: &str) -> Option<Box<str>> {
    let needle = format!("\"{key}\"");
    while let Some(pos) = text.find(&needle) {
        let after_key = text.get(pos.saturating_add(needle.len())..)?;
        let rest = after_key.trim_start_matches([' ', '\t', '\r', '\n']);
        if let Some(after_colon) = rest.strip_prefix(':') {
            let val_start = after_colon.trim_start_matches([' ', '\t', '\r', '\n']);
            if let Some(inside) = val_start.strip_prefix('"')
                && let Some(end) = inside.find(['"', '\\', '\n', '\r'])
                && inside.as_bytes().get(end) == Some(&b'"')
                && let Some(val) = inside.get(..end)
                && let Some(code) = valid_region(val)
            {
                return Some(code);
            }
        }
        text = after_key;
    }
    None
}

/// Cloudflare 要浏览器先跑一段脚本。真的浏览器自己就过去了，不等于被拦住。
pub fn is_challenge(reply: &Reply) -> bool {
    header(reply, "cf-mitigated").is_some_and(|v| v.eq_ignore_ascii_case("challenge"))
}

/// 三个字母的地区代号换成两个字母的。只收常见的，认不出就不写。
pub fn short_region(long: &str) -> Option<Box<str>> {
    const PAIRS: &str = "USAUS CANCA MEXMX BRABR ARGAR CHLCL COLCO PERPE GBRGB IRLIE FRAFR DEUDE NLDNL BELBE \
        LUXLU CHECH AUTAT ITAIT ESPES PRTPT GRCGR SWESE NORNO DNKDK FINFI ISLIS POLPL CZECZ SVKSK HUNHU ROUROU \
        BGRBG HRVHR SRBRS SVNSI ESTEE LVALV LTULT UKRUA MDAMD TURTR ISRIL ARESA SAUSA QATQA KWTKW EGYEG ZAFZA \
        NGANG KENKE MARMA INDIN PAKPK BGDBD LKALK NPLNP THATH VNMVN MYSMY SGPSG IDNID PHLPH KHMKH JPNJP KORKR \
        TWNTW HKGHK MACMO CHNCN MNGMN AUSAU NZLNZ KAZKZ UZBUZ GEOGE ARMAM AZEAZ RUSRU BLRBY";
    let pair = PAIRS.split_whitespace().find(|p| p.get(..3) == Some(long))?;
    pair.get(3..).and_then(valid_region)
}

/// 判断是否命中 Cloudflare 人机验证或 WAF 拦截。
pub fn is_cf_block(reply: &Reply, text: &str) -> bool {
    if header(reply, "cf-mitigated").is_some_and(|v| v.eq_ignore_ascii_case("challenge")) {
        return true;
    }
    if matches!(reply.status, 403 | 429 | 503) {
        return contains_ascii_ci(text, "just a moment")
            || contains_ascii_ci(text, "attention required")
            || contains_ascii_ci(text, "you have been blocked")
            || contains_ascii_ci(text, "enable javascript and cookies")
            || contains_ascii_ci(text, "cf-chl-")
            || contains_ascii_ci(text, "error 1015")
            || contains_ascii_ci(text, "error 1020")
            || contains_ascii_ci(text, "access denied");
    }
    false
}

/// 在文本里线性扫描 `"key":true` 或 `"key":false`（允许冒号前后有空白）。
pub fn has_json_bool(mut text: &str, key: &str, want: bool) -> bool {
    let needle = format!("\"{key}\"");
    let lit = if want { "true" } else { "false" };
    while let Some(pos) = text.find(&needle) {
        let Some(after_key) = text.get(pos.saturating_add(needle.len())..) else {
            return false;
        };
        let rest = after_key.trim_start_matches([' ', '\t', '\r', '\n']);
        if let Some(after_colon) = rest.strip_prefix(':') {
            let val = after_colon.trim_start_matches([' ', '\t', '\r', '\n']);
            if let Some(tail) = val.strip_prefix(lit)
                && !tail.as_bytes().first().is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
            {
                return true;
            }
        }
        text = after_key;
    }
    false
}

/// 从 URL 路径首段提取 `/{cc}` 或 `/{cc}-{lang}` 中的国家码（Spotify、Netflix 用）。
pub fn region_from_cc_prefix(url_or_path: &str) -> Option<Box<str>> {
    let path = extract_path(url_or_path)?;
    let first = path.strip_prefix('/')?.split(['/', '?']).next()?;
    if first.len() == 2 {
        // 排除常见纯语言路径段（如 `/en/`）。
        if first.eq_ignore_ascii_case("en") {
            return None;
        }
        return valid_region(first);
    }
    let (cc, lang) = first.split_once('-')?;
    if cc.len() == 2 && lang.len() == 2 && lang.bytes().all(|b| b.is_ascii_alphabetic()) {
        valid_region(cc)
    } else {
        None
    }
}

/// 从 Netflix 的路径或 `x-originating-url` 提取 `/{cc}/title/...` 或 `/{cc}-{lang}/title/...` 里的地区码。
pub fn netflix_url_region(url_or_path: &str) -> Option<Box<str>> {
    let path = extract_path(url_or_path)?;
    let mut parts = path.strip_prefix('/')?.split(['/', '?']);
    let first = parts.next()?;
    let second = parts.next()?;
    if !second.eq_ignore_ascii_case("title") {
        return None;
    }
    if first.len() == 2 {
        return valid_region(first);
    }
    let (cc, lang) = first.split_once('-')?;
    if cc.len() == 2 && lang.len() == 2 && lang.bytes().all(|b| b.is_ascii_alphabetic()) {
        valid_region(cc)
    } else {
        None
    }
}

/// 从 URL 路径首段提取 `/{lang}-{cc}` 中的国家码（Disney+ 用，如 `/en-us`、`/zh-hk`）。
pub fn region_from_lang_cc_prefix(url_or_path: &str) -> Option<Box<str>> {
    let path = extract_path(url_or_path)?;
    let first = path.strip_prefix('/')?.split(['/', '?']).next()?;
    let (lang, cc) = first.split_once('-')?;
    if lang.len() == 2 && lang.bytes().all(|b| b.is_ascii_alphabetic()) && cc.len() == 2 {
        valid_region(cc)
    } else {
        None
    }
}

fn extract_path(url_or_path: &str) -> Option<&str> {
    if url_or_path.starts_with('/') {
        return Some(url_or_path);
    }
    let (_, rest) = url_or_path.split_once("://")?;
    let cut = rest.find('/')?;
    rest.get(cut..)
}

/// 从查询串中读取指定键的值（如 `gl=DE`）。
pub fn query_param<'a>(url: &'a str, key: &str) -> Option<&'a str> {
    let (_, query) = url.split_once('?')?;
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == key
        {
            return Some(v);
        }
    }
    None
}
