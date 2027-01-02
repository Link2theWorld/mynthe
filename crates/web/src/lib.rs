//! 在一条已经通了的连接上取网页。
//!
//! 管：HTTP/1.1 和 HTTP/2 的请求和回应，加密时的握手和证书核对。
//! 不管：连接从哪里来（调用的人给）、要不要跟着跳转、存到哪里。
//!
//! 给这几处用：加密的域名解析、线路测速、更新规则集和订阅。

mod chunk;
mod h1;
mod h2;
#[cfg(test)]
mod tests;

use std::time::Duration;

use bytes::Bytes;
use hello::{Hello, HelloError};
use model::{Dest, Host};
use pool::Stream;

/// 乱数据测试的入口：回应头和分块读法，收任意字节都不许崩溃。
pub const FUZZ: &[hello::Fuzz] = &[("web-head", h1::fuzz_head), ("web-chunk", chunk::fuzz)];

/// 一个 `http://` 或 `https://` 网址。
#[derive(Clone, PartialEq, Eq)]
pub struct Url {
    pub tls: bool,
    pub dest: Dest,
    /// 路径和问号后面的部分，以 `/` 开头。
    pub path: Box<str>,
}

/// 网址里可能有口令，调试输出不带内容。
impl std::fmt::Debug for Url {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<网址>")
    }
}

#[derive(Debug, Clone, thiserror::Error)]
pub enum WebError {
    #[error("网址写得不对")]
    Url,
    #[error(transparent)]
    Hello(#[from] HelloError),
    #[error("连接断了")]
    Closed,
    #[error("对方的回应不合规矩：{0}")]
    Protocol(&'static str),
    #[error("回应太大")]
    TooBig,
}

pub struct Ask<'a> {
    pub method: &'a str,
    pub url: &'a Url,
    /// `host`、`content-length` 这些由这里自己写，不用给。
    pub headers: &'a [(&'a str, &'a str)],
    pub body: Bytes,
    /// 回应的内容最多收多少字节，超过就报 `TooBig`。
    pub most: usize,
    /// 超过了不算错：收到那么多就停，给前面一段。只想在网页里找几个字的时候用。
    pub clip: bool,
}

pub struct Answer {
    pub status: u16,
    /// 名字都是小写。
    pub headers: Vec<(Box<str>, Box<[u8]>)>,
    pub body: Bytes,
    /// 从开始发请求到收到回应头用了多久。握手、下内容都不算在里面。
    pub waited: Duration,
}

/// 一条可以反复用的连接。丢掉就关。
pub struct Session {
    inner: Kind,
}

enum Kind {
    Http1(h1::Conn1),
    Http2(h2::Conn2),
}

impl Url {
    pub fn parse(text: &str) -> Result<Self, WebError> {
        if text.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err(WebError::Url);
        }
        // RFC 3986 第 3.5 节：片段不发给服务器，直接去掉。
        let text = text.split_once('#').map_or(text, |(before, _)| before);
        let (scheme, rest) = text.split_once("://").ok_or(WebError::Url)?;
        let tls = if scheme.eq_ignore_ascii_case("http") {
            false
        } else if scheme.eq_ignore_ascii_case("https") {
            true
        } else {
            return Err(WebError::Url);
        };
        let cut = rest.find(['/', '?']).unwrap_or(rest.len());
        let (authority, tail) = rest.split_at_checked(cut).ok_or(WebError::Url)?;
        let dest = parse_authority(authority, if tls { 443 } else { 80 })?;
        if !valid_path(tail) {
            return Err(WebError::Url);
        }
        let path: Box<str> = if tail.is_empty() {
            "/".into()
        } else if tail.starts_with('/') {
            tail.into()
        } else {
            format!("/{tail}").into()
        };
        Ok(Self { tls, dest, path })
    }

    /// `Host` 或 `:authority` 的值，默认端口省略（RFC 9110 第 7.2 节）。
    pub fn authority(&self) -> String {
        let default = if self.tls { 443 } else { 80 };
        if self.dest.port == default { self.dest.host.to_string() } else { self.dest.to_string() }
    }

    /// 证书核对用的名字：域名直接用，IP 用不带方括号的文字。
    pub fn cert_name(&self) -> String {
        match &self.dest.host {
            Host::Name(name) => name.to_string(),
            Host::V4(ip) => ip.to_string(),
            Host::V6(ip) => ip.to_string(),
        }
    }

    /// 跳转时用：`to` 可以是完整的网址，也可以只写路径（RFC 3986 第 5.2 节）。
    pub fn join(&self, to: &str) -> Result<Self, WebError> {
        let to = to.split_once('#').map_or(to, |(before, _)| before);
        // 冒号前面没有 `/` 和 `?`，就是带协议名的完整网址。
        if to.split(['/', '?']).next().is_some_and(|head| head.contains(':')) {
            return Self::parse(to);
        }
        if to.starts_with("//") {
            return Self::parse(&format!("{}:{to}", if self.tls { "https" } else { "http" }));
        }
        let old = self.path.split('?').next().unwrap_or("/");
        let path = if to.is_empty() {
            self.path.to_string()
        } else if to.starts_with('?') {
            format!("{old}{to}")
        } else if to.starts_with('/') {
            without_dots(to)
        } else {
            let folder = old.rsplit_once('/').map_or("", |(folder, _)| folder);
            without_dots(&format!("{folder}/{to}"))
        };
        if !valid_path(&path) {
            return Err(WebError::Url);
        }
        Ok(Self { tls: self.tls, dest: self.dest.clone(), path: path.into() })
    }
}

/// 去掉路径里的 `.` 和 `..`（RFC 3986 第 5.2.4 节）。
fn without_dots(path: &str) -> String {
    let (path, query) = path.find('?').map_or((path, ""), |at| path.split_at(at));
    let mut out: Vec<&str> = Vec::new();
    for part in path.split('/').skip(1) {
        match part {
            "." => {}
            ".." => drop(out.pop()),
            part => out.push(part),
        }
    }
    let folder = path.ends_with("/.") || path.ends_with("/..");
    format!("/{}{}{query}", out.join("/"), if folder && !out.is_empty() { "/" } else { "" })
}

fn parse_authority(authority: &str, default_port: u16) -> Result<Dest, WebError> {
    if authority.is_empty() || authority.contains('@') {
        return Err(WebError::Url);
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let (inside, after) = rest.split_once(']').ok_or(WebError::Url)?;
        // 方括号里只收 IPv6 文字，不能套域名。
        if !inside.contains(':') {
            return Err(WebError::Url);
        }
        let host = Host::parse(inside).map_err(|_| WebError::Url)?;
        if host.ip().is_none() {
            return Err(WebError::Url);
        }
        let port = if after.is_empty() {
            default_port
        } else {
            parse_port(after.strip_prefix(':').ok_or(WebError::Url)?)?
        };
        return Ok(Dest::new(host, port));
    }
    if authority.contains('[') || authority.contains(']') {
        return Err(WebError::Url);
    }
    let (host_str, port) = match authority.split_once(':') {
        Some((h, p)) => (h, parse_port(p)?),
        None => (authority, default_port),
    };
    let host = Host::parse(host_str).map_err(|_| WebError::Url)?;
    Ok(Dest::new(host, port))
}

fn parse_port(text: &str) -> Result<u16, WebError> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(WebError::Url);
    }
    let port: u16 = text.parse().map_err(|_| WebError::Url)?;
    if port == 0 { Err(WebError::Url) } else { Ok(port) }
}

/// 路径和查询串里只允许可打印的非空 ASCII 字符，杜绝空格、控制字符和换行。
pub(crate) fn valid_path(text: &str) -> bool {
    text.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

/// RFC 9110 第 5.6.2 节的 token 字符，用于方法和请求头名字。
pub(crate) fn valid_token(text: &str) -> bool {
    !text.is_empty()
        && text.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

/// 请求头的值里不许出现换行、空字节和其它控制字符（允许水平制表符，RFC 9110 第 5.5 节）。
pub(crate) fn valid_header_value(text: &str) -> bool {
    text.bytes().all(|b| b == b'\t' || (b >= 0x20 && b != 0x7f))
}

/// 校验请求的方法、路径和请求头，防止把换行混进报文。
pub(crate) fn validate_ask(ask: &Ask<'_>) -> Result<(), WebError> {
    if !valid_token(ask.method) {
        return Err(WebError::Protocol("请求方法不合规矩"));
    }
    if !ask.url.path.starts_with('/') || !valid_path(&ask.url.path) {
        return Err(WebError::Url);
    }
    for (name, value) in ask.headers {
        if !valid_token(name) || !valid_header_value(value) {
            return Err(WebError::Protocol("请求头不合规矩"));
        }
        if name.eq_ignore_ascii_case("transfer-encoding") {
            return Err(WebError::Protocol("请求头不合规矩"));
        }
    }
    Ok(())
}

/// 这些方法即使正文为空，也写明 `Content-Length: 0`（RFC 9110 第 8.6 节）。
pub(crate) fn needs_content_length(ask: &Ask<'_>) -> bool {
    !ask.body.is_empty()
        || ask.method.eq_ignore_ascii_case("POST")
        || ask.method.eq_ignore_ascii_case("PUT")
        || ask.method.eq_ignore_ascii_case("PATCH")
}

impl Session {
    /// `stream` 已经连到 `url` 的主机。加密的先握手、核对证书，能用 HTTP/2 就用。
    pub async fn open(stream: Stream, hello: &Hello, url: &Url) -> Result<Self, WebError> {
        if !url.tls {
            return Ok(Self { inner: Kind::Http1(h1::Conn1::new(stream)) });
        }
        let name = url.cert_name();
        let tls = hello.browser()?.connect(&name, stream).await?;
        if tls.ssl().selected_alpn_protocol() == Some(b"h2") {
            Ok(Self { inner: Kind::Http2(h2::Conn2::open(tls).await?) })
        } else {
            Ok(Self { inner: Kind::Http1(h1::Conn1::new(Box::new(tls))) })
        }
    }

    /// 发一个请求，等完整的回应。可以同时发好几个：HTTP/2 一起走，HTTP/1.1 排队。
    /// 中途丢掉这个 future 是安全的。
    pub async fn send(&self, ask: &Ask<'_>) -> Result<Answer, WebError> {
        validate_ask(ask)?;
        match &self.inner {
            Kind::Http1(c) => c.send(ask).await,
            Kind::Http2(c) => c.send(ask).await,
        }
    }

    /// 还能不能接着用。
    pub fn alive(&self) -> bool {
        match &self.inner {
            Kind::Http1(c) => c.alive(),
            Kind::Http2(c) => c.alive(),
        }
    }
}
