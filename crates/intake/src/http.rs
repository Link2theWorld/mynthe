//! HTTP 代理（RFC 9110 第 9.3.6 节的 `CONNECT`，RFC 9112 第 3.2.2 节的完整网址请求）。

use bytes::Bytes;
use hello::wire::unbase64;
use model::{Dest, User};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::{Ask, BadAsk, Connect, Guest, How};

/// 请求头最长允许多少。
const MAX_HEAD: usize = 64 << 10;

/// 只管这一段连接的头，不能转给目标（RFC 9110 第 7.6.1 节）。
const HOP: [&str; 5] =
    ["connection", "proxy-connection", "proxy-authorization", "keep-alive", "upgrade"];

pub async fn greet(mut conn: TcpStream, users: &[User]) -> Result<(Ask, Guest), BadAsk> {
    let (head, body) = read_head(&mut conn).await?;
    let user = if users.is_empty() { Some(Box::default()) } else { log_in(&head, users) };
    let Some(user) = user else {
        let _ = conn.write_all(ASK_LOGIN).await;
        return Err(BadAsk::Login);
    };
    let Some((dest, first)) = parse(&head, &body) else {
        let _ = conn.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n").await;
        return Err(BadAsk::Garbled);
    };
    let how = first.map_or(How::Tunnel(body), |f| How::Plain(f.into()));
    Ok((Ask::Connect(Connect { dest, conn, how }), Guest { kind: "http", user }))
}

/// 程序头一次来通常不带密码，要先这样问它（RFC 9110 第 11.7.1 节）。
const ASK_LOGIN: &[u8] = b"HTTP/1.1 407 Proxy Authentication Required\r\n\
    Proxy-Authenticate: Basic realm=\"proxy\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

/// 读 `Proxy-Authorization: Basic …`（RFC 7617）。
fn log_in(head: &str, users: &[User]) -> Option<Box<str>> {
    let mut fields = head.split("\r\n").skip(1).filter_map(|l| l.split_once(':'));
    let (_, value) = fields.find(|(name, _)| name.eq_ignore_ascii_case("proxy-authorization"))?;
    let (kind, code) = value.trim().split_once(' ')?;
    kind.eq_ignore_ascii_case("basic").then_some(())?;
    let plain = zeroize::Zeroizing::new(unbase64(code.trim())?);
    let at = plain.iter().position(|b| *b == b':')?;
    let (name, password) = plain.split_at_checked(at)?;
    crate::login(users, name, password.get(1..)?)
}

/// 读到空行为止。返回请求头，和跟着一起来的正文。
async fn read_head(conn: &mut TcpStream) -> Result<(String, Bytes), BadAsk> {
    let mut buf = Vec::with_capacity(1024);
    loop {
        let from = buf.len().saturating_sub(3);
        if conn.read_buf(&mut buf).await? == 0 {
            return Err(BadAsk::Garbled);
        }
        let new = buf.get(from..).unwrap_or(&[]);
        if let Some(at) = new.windows(4).position(|w| w == b"\r\n\r\n") {
            let body = buf.split_off(from + at + 4);
            buf.truncate(from + at);
            return Ok((String::from_utf8(buf).map_err(|_| BadAsk::Garbled)?, body.into()));
        }
        if buf.len() > MAX_HEAD {
            return Err(BadAsk::Garbled);
        }
    }
}

/// 读出目标。普通请求还要改写成发给目标的样子。
fn parse(head: &str, body: &[u8]) -> Option<(Dest, Option<Vec<u8>>)> {
    let mut lines = head.split("\r\n");
    let mut first = lines.next()?.split(' ');
    let (method, target, version) = (first.next()?, first.next()?, first.next()?);
    (first.next().is_none() && version.starts_with("HTTP/1.")).then_some(())?;
    if method == "CONNECT" {
        // 有的程序不等回话就接着发内容，跟着一起来的由外面转给目标。
        return Dest::parse(target).ok().map(|d| (d, None));
    }
    let rest = target.strip_prefix("http://")?;
    let cut = rest.find(['/', '?']).unwrap_or(rest.len());
    let (host, path) = rest.split_at_checked(cut)?;
    let host = host.rsplit_once('@').map_or(host, |(_, h)| h);
    let dest = Dest::parse(host).or_else(|_| Dest::parse(&format!("{host}:80"))).ok()?;

    let slash = if path.starts_with('/') { "" } else { "/" };
    let mut out = format!("{method} {slash}{path} HTTP/1.1\r\n");
    for line in lines {
        let (name, _) = line.split_once(':')?;
        if !HOP.contains(&name.to_ascii_lowercase().as_str()) {
            out.push_str(line);
            out.push_str("\r\n");
        }
    }
    // 同一条连接上的下一个请求可能是给别的目标的，所以一个请求用一条连接。
    out.push_str("Connection: close\r\n\r\n");
    let mut out = out.into_bytes();
    out.extend_from_slice(body);
    Some((dest, Some(out)))
}

pub fn fuzz(data: &[u8]) {
    if let Ok(head) = std::str::from_utf8(data) {
        parse(head, b"body");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connect_rewrites_nothing() {
        for body in [&b""[..], b"early"] {
            let (dest, first) = parse("CONNECT example.com:443 HTTP/1.1\r\nHost: x", body).unwrap();
            assert_eq!((dest.to_string().as_str(), first), ("example.com:443", None));
        }
    }

    #[test]
    fn plain_requests_are_rewritten() {
        let head = "GET http://example.com/a?b=1 HTTP/1.1\r\nHost: example.com\r\n\
                    Proxy-Connection: keep-alive\r\nAccept: */*";
        let (dest, first) = parse(head, b"body").unwrap();
        assert_eq!(dest.to_string(), "example.com:80");
        assert_eq!(
            String::from_utf8(first.unwrap()).unwrap(),
            "GET /a?b=1 HTTP/1.1\r\nHost: example.com\r\nAccept: */*\r\nConnection: close\r\n\r\nbody"
        );
        let (dest, _) = parse("GET http://[2001:db8::1]:8080 HTTP/1.1", b"").unwrap();
        assert_eq!(dest.to_string(), "[2001:db8::1]:8080");
    }

    #[test]
    fn nonsense_is_refused() {
        for bad in [
            "",
            "GET / HTTP/1.1",
            "GET ftp://a/ HTTP/1.1",
            "CONNECT a HTTP/1.1",
            "CONNECT a:1",
            "GET http://a b/ HTTP/1.1",
        ] {
            assert!(parse(bad, b"").is_none(), "{bad}");
        }
    }
}
