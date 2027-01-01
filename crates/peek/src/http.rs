//! 从 HTTP/1 请求头里认出域名（`Host` 头或请求行里的完整网址）。
//!
//! 管：HTTP/1.0、HTTP/1.1 请求行和请求头的解析与域名校验（RFC 9112 第 3 节、RFC 9110 第 7.2 节）。
//! 不管：HTTP/2（明文直接返回 `Nothing`）、HTTP 响应、请求体或代理转发。

use std::net::Ipv6Addr;

use model::Host;

use crate::Peek;

/// 常见 HTTP/1 方法名加空格（RFC 9110 第 9.3 节与 RFC 5789）。不在这个名单里的马上拒绝。
const METHODS: &[&[u8]] = &[
    b"GET ",
    b"HEAD ",
    b"POST ",
    b"PUT ",
    b"DELETE ",
    b"CONNECT ",
    b"OPTIONS ",
    b"TRACE ",
    b"PATCH ",
];

/// 单条 HTTP/1 请求最多解析的头部数量，避免为畸形请求无限制分配栈空间。
const MAX_HEADERS: usize = 128;

enum TargetHost {
    None,
    Domain(Host),
    Ip,
    Bad,
}

/// 检查 TCP 开头已收到的字节是不是 HTTP/1 请求，并提取其中的合法域名。
pub(crate) fn peek(seen: &[u8]) -> Peek {
    // 先按常见方法名快速拦截（包括 HTTP/2 明文前导 `PRI ` 及其它未知协议）。
    if !METHODS.iter().any(|m| seen.starts_with(m)) {
        return if METHODS.iter().any(|m| m.starts_with(seen)) {
            Peek::More
        } else {
            Peek::Nothing
        };
    }

    let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut req = httparse::Request::new(&mut headers);
    match req.parse(seen) {
        Ok(httparse::Status::Complete(_)) => extract_host(&req),
        Ok(httparse::Status::Partial) => Peek::More,
        Err(_) => Peek::Nothing,
    }
}

/// 只有在收齐整段请求头之后才提取域名，保证后出现第二个 `Host` 时不会推翻前面的结论。
fn extract_host(req: &httparse::Request<'_, '_>) -> Peek {
    let (Some(method), Some(path)) = (req.method, req.path) else {
        return Peek::Nothing;
    };
    let mut host_header = TargetHost::None;
    let mut host_count = 0usize;
    for header in req.headers.iter() {
        if header.name.eq_ignore_ascii_case("host") {
            host_count += 1;
            // RFC 9112 第 3.2 节：出现多个 Host 头是非法请求，必须拒绝。
            if host_count > 1 {
                return Peek::Nothing;
            }
            host_header = parse_host_header(header.value);
        }
    }
    let line_host = parse_request_target(method, path);
    combine_hosts(host_header, line_host)
}

/// 合并 `Host` 头和请求行里的目标主机；任一不合法或两者冲突时一律返回 `Nothing`。
fn combine_hosts(header: TargetHost, line: TargetHost) -> Peek {
    match (header, line) {
        (TargetHost::Bad, _) | (_, TargetHost::Bad) => Peek::Nothing,
        (TargetHost::Domain(a), TargetHost::Domain(b)) if a == b => Peek::Name(a),
        (TargetHost::Domain(a), TargetHost::None) | (TargetHost::None, TargetHost::Domain(a)) => {
            Peek::Name(a)
        }
        _ => Peek::Nothing,
    }
}

/// 解析 `Host` 请求头值（RFC 9110 第 7.2 节：`uri-host [ ":" port ]`）。
fn parse_host_header(value: &[u8]) -> TargetHost {
    let Ok(text) = std::str::from_utf8(value) else {
        return TargetHost::Bad;
    };
    // 去掉末尾可选空白 OWS（RFC 9110 第 5.5 节），开头空白 httparse 已去掉。
    parse_authority(text.trim_end_matches([' ', '\t']), false)
}

/// 解析请求行中的 `request-target`（RFC 9112 第 3.2 节的四种形式）。
fn parse_request_target(method: &str, path: &str) -> TargetHost {
    if path.starts_with('/') {
        return TargetHost::None;
    }
    if path == "*" && method == "OPTIONS" {
        return TargetHost::None;
    }
    if method == "CONNECT" {
        // RFC 9112 第 3.2.3 节：CONNECT 使用 authority-form，必须包含端口。
        return parse_authority(path, true);
    }
    if let Some(rest) = strip_http_scheme(path) {
        // RFC 3986 第 3.2 节：authority 截止到第一个 `/`, `?` 或 `#`。
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        return parse_authority(authority, false);
    }
    TargetHost::Bad
}

fn strip_http_scheme(path: &str) -> Option<&str> {
    let (scheme, rest) = path.split_once("://")?;
    if scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https") {
        Some(rest)
    } else {
        None
    }
}

/// 解析 `host[:port]`。不收带 `@` 的用户信息（RFC 9110 第 4.2.4 节禁止），防止走私歧义。
fn parse_authority(text: &str, require_port: bool) -> TargetHost {
    if text.is_empty() {
        return TargetHost::Bad;
    }
    if let Some(rest) = text.strip_prefix('[') {
        let Some((inside, tail)) = rest.split_once(']') else {
            return TargetHost::Bad;
        };
        if inside.parse::<Ipv6Addr>().is_err() {
            return TargetHost::Bad;
        }
        return match tail {
            "" if !require_port => TargetHost::Ip,
            t => match t.strip_prefix(':') {
                Some(port) if valid_port(port) => TargetHost::Ip,
                _ => TargetHost::Bad,
            },
        };
    }
    let host = match text.split_once(':') {
        Some((host, port)) if valid_port(port) => host,
        Some(_) => return TargetHost::Bad,
        None if require_port => return TargetHost::Bad,
        None => text,
    };
    match Host::parse(host) {
        Ok(h @ Host::Name(_)) => TargetHost::Domain(h),
        Ok(Host::V4(_)) => TargetHost::Ip,
        // 不带方括号的 IPv6 不能直接出现在 Host 头或 URI authority 里（RFC 3986 第 3.2.2 节）。
        Ok(Host::V6(_)) | Err(_) => TargetHost::Bad,
    }
}

fn valid_port(port: &str) -> bool {
    !port.is_empty()
        && port.bytes().all(|b| b.is_ascii_digit())
        && port.parse::<u16>().is_ok_and(|p| p != 0)
}
