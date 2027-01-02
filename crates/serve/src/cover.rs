//! 后备网页：把没登录的、登录不对的、以及普通网页请求转给后备网站，不写就回 404。
//!
//! 管：解析 `cover` 地址、通过 `Parts::dial` 向后备网站发 HTTP/1.1 请求并流式读回响应头与正文
//! （支持定长、分块、读到断开，以及把突然断开原样传回给访客）。
//! 不管：具体的 HTTP/2 或 HTTP/3 帧编码（由各协议模块把这里读出的响应写回去）。

use std::future::poll_fn;
use std::pin::Pin;
use std::sync::Arc;
use std::task::Poll;

use bytes::Bytes;
use hello::Hello;
use line::Dial;
use model::{Dest, Host};
use pool::{Buf, Stream};
use tokio::io::{AsyncRead, AsyncWriteExt, ReadBuf};

use crate::ServeError;
use crate::chunk::{ChunkDecoder, trim_ows};

/// 回应头的各项上限。
const MAX_HEADERS: usize = 64;
const MAX_HEAD_BYTES: usize = 32 << 10;
const MAX_INFO: usize = 8;

/// 后备网站的设置。
#[derive(Clone)]
pub struct Cover {
    backend: Option<Arc<Backend>>,
}

struct Backend {
    dest: Dest,
    authority: Box<str>,
    tls: Option<(Box<str>, Arc<Hello>)>,
}

/// 要转给后备网站的请求。
pub struct CoverRequest {
    pub method: Vec<u8>,
    pub target: Vec<u8>,
    pub host: Option<Vec<u8>>,
    pub headers: Vec<(Vec<u8>, Vec<u8>)>,
    pub body: Vec<u8>,
}

/// 后备网站返回的响应头和流式正文。
pub struct CoverResponse {
    pub status: u16,
    pub headers: Vec<(Box<str>, Vec<u8>)>,
    pub body: CoverBody,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoverError {
    /// 连不上后备网站，或者对方在说完之前突然断开。
    Aborted,
    /// 后备网站的回应不合规矩。
    BadResponse,
}

impl Cover {
    /// 解析可选的 `cover` 设置。不写时一律回 404。
    pub fn parse(raw: Option<&str>) -> Result<Self, ServeError> {
        let Some(url) = raw else { return Ok(Self { backend: None }) };
        let bad = || ServeError::Field("cover");
        let (https, rest) = url
            .strip_prefix("http://")
            .map(|r| (false, r))
            .or_else(|| url.strip_prefix("https://").map(|r| (true, r)))
            .ok_or_else(bad)?;
        let rest = rest.strip_suffix('/').unwrap_or(rest);
        if rest.is_empty() || rest.contains(['/', '?', '#', '@']) {
            return Err(bad());
        }
        let default_port = if https { 443 } else { 80 };
        let dest = Dest::parse(rest)
            .or_else(|_| Host::parse(rest).map(|h| Dest::new(h, default_port)))
            .map_err(|_| bad())?;
        let authority: Box<str> = if dest.port == default_port {
            dest.host.to_string().into()
        } else {
            dest.to_string().into()
        };
        let tls = if https {
            let Host::Name(ref name) = dest.host else { return Err(bad()) };
            let hello = Hello::load(None).map_err(|_| bad())?;
            Some((name.as_ref().into(), Arc::new(hello)))
        } else {
            None
        };
        Ok(Self { backend: Some(Arc::new(Backend { dest, authority, tls })) })
    }

    /// 有没有写后备网站。没写的一律回 404，用不着看请求里说了什么。
    pub fn is_empty(&self) -> bool {
        self.backend.is_none()
    }

    /// 打开一条直连后备网站的流（给 HTTP/1.1 透传用）。不配置时返回 `None`。
    pub async fn dial_raw(&self, dial: &Arc<dyn Dial>) -> Result<Option<Stream>, CoverError> {
        let Some(backend) = &self.backend else { return Ok(None) };
        Ok(Some(connect(backend, dial).await?))
    }

    /// 发请求给后备网站，读出响应头后返回可逐块读正文的 `CoverResponse`。
    pub async fn send(
        &self,
        dial: &Arc<dyn Dial>,
        req: &CoverRequest,
    ) -> Result<CoverResponse, CoverError> {
        let Some(backend) = &self.backend else {
            return Ok(CoverResponse {
                status: 404,
                headers: Vec::new(),
                body: CoverBody::empty(),
            });
        };
        let mut stream = connect(backend, dial).await?;
        let head = build_request(req, &backend.authority)?;
        stream.write_all(&head).await.map_err(|_| CoverError::Aborted)?;
        if !req.body.is_empty() {
            stream.write_all(&req.body).await.map_err(|_| CoverError::Aborted)?;
        }
        stream.flush().await.map_err(|_| CoverError::Aborted)?;

        let mut left = Vec::new();
        let parsed = read_final_head(&mut stream, &mut left).await?;
        let kind = body_kind(&req.method, &parsed)?;
        let headers = filter_response_headers(&parsed.headers);
        let body = CoverBody { stream: Some(stream), left, state: kind };
        Ok(CoverResponse { status: parsed.status, headers, body })
    }
}

async fn connect(backend: &Backend, dial: &Arc<dyn Dial>) -> Result<Stream, CoverError> {
    let tcp = dial.tcp(&backend.dest).await.map_err(|_| CoverError::Aborted)?;
    let Some((sni, hello)) = &backend.tls else {
        return Ok(Box::new(tcp));
    };
    let browser = hello.browser().map_err(|_| CoverError::Aborted)?;
    let tls = browser.connect_http1(sni, tcp).await.map_err(|_| CoverError::Aborted)?;
    Ok(Box::new(tls))
}

fn build_request(req: &CoverRequest, default_host: &str) -> Result<Vec<u8>, CoverError> {
    if !valid_token(&req.method) || !valid_target(&req.target) {
        return Err(CoverError::BadResponse);
    }
    let host = req
        .host
        .as_deref()
        .filter(|h| !h.is_empty() && valid_value(h))
        .unwrap_or(default_host.as_bytes());
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(&req.method);
    out.push(b' ');
    out.extend_from_slice(&req.target);
    out.extend_from_slice(b" HTTP/1.1\r\nHost: ");
    out.extend_from_slice(host);
    out.extend_from_slice(b"\r\nConnection: close\r\n");
    for (name, value) in &req.headers {
        if !valid_token(name) || !valid_value(value) || skip_request_header(name) {
            continue;
        }
        out.extend_from_slice(name);
        out.extend_from_slice(b": ");
        out.extend_from_slice(value);
        out.extend_from_slice(b"\r\n");
    }
    if !req.body.is_empty() || needs_length(&req.method) {
        out.extend_from_slice(b"Content-Length: ");
        out.extend_from_slice(req.body.len().to_string().as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
    Ok(out)
}

fn valid_token(s: &[u8]) -> bool {
    const EXTRA: &[u8] = b"!#$%&'*+-.^_`|~";
    !s.is_empty() && s.iter().all(|b| b.is_ascii_alphanumeric() || EXTRA.contains(b))
}

fn valid_target(s: &[u8]) -> bool {
    !s.is_empty() && s.iter().all(|&b| (0x21..=0x7e).contains(&b))
}

fn valid_value(s: &[u8]) -> bool {
    s.iter().all(|&b| b == b'\t' || (0x20..=0x7e).contains(&b) || b >= 0x80)
}

fn skip_request_header(name: &[u8]) -> bool {
    const SKIP: &[&[u8]] = &[
        b"host",
        b"connection",
        b"keep-alive",
        b"transfer-encoding",
        b"upgrade",
        b"proxy-connection",
        b"proxy-authorization",
        b"te",
        b"content-length",
    ];
    SKIP.iter().any(|h| name.eq_ignore_ascii_case(h))
}

fn needs_length(method: &[u8]) -> bool {
    [b"POST".as_slice(), b"PUT", b"PATCH"].iter().any(|m| method.eq_ignore_ascii_case(m))
}

/// 去掉 HTTP/1.1 逐跳头（RFC 9110 第 7.6.1 节；HTTP/2 和 HTTP/3 禁止发这些头），其余原样保留。
fn filter_response_headers(raw: &[(Box<str>, Vec<u8>)]) -> Vec<(Box<str>, Vec<u8>)> {
    const HOP: &[&str] =
        &["connection", "keep-alive", "transfer-encoding", "upgrade", "proxy-connection", "te"];
    let mut extra_hop = Vec::new();
    for (name, val) in raw.iter().filter(|(n, _)| &**n == "connection") {
        let _ = name;
        for part in val.split(|&b| b == b',').map(trim_ows).filter(|p| !p.is_empty()) {
            if let Ok(s) = std::str::from_utf8(part) {
                extra_hop.push(s.to_ascii_lowercase());
            }
        }
    }
    raw.iter()
        .filter(|(n, _)| !HOP.contains(&&**n) && !extra_hop.iter().any(|h| h == &**n))
        .cloned()
        .collect()
}

struct ParsedHead {
    status: u16,
    headers: Vec<(Box<str>, Vec<u8>)>,
}

enum HeadStep {
    NeedMore,
    Done(ParsedHead, usize),
}

fn parse_head(buf: &[u8]) -> Result<HeadStep, CoverError> {
    let mut raw = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut res = httparse::Response::new(&mut raw);
    match res.parse(buf) {
        Ok(httparse::Status::Complete(used)) => {
            if used > MAX_HEAD_BYTES {
                return Err(CoverError::BadResponse);
            }
            let status = res.code.ok_or(CoverError::BadResponse)?;
            if !(100..=599).contains(&status) {
                return Err(CoverError::BadResponse);
            }
            let headers = res
                .headers
                .iter()
                .map(|h| (h.name.to_ascii_lowercase().into_boxed_str(), trim_ows(h.value).to_vec()))
                .collect();
            Ok(HeadStep::Done(ParsedHead { status, headers }, used))
        }
        Ok(httparse::Status::Partial) => {
            if buf.len() >= MAX_HEAD_BYTES {
                Err(CoverError::BadResponse)
            } else {
                Ok(HeadStep::NeedMore)
            }
        }
        Err(_) => Err(CoverError::BadResponse),
    }
}

async fn read_final_head(
    stream: &mut Stream,
    left: &mut Vec<u8>,
) -> Result<ParsedHead, CoverError> {
    for _ in 0..=MAX_INFO {
        let head = read_one_head(stream, left).await?;
        if head.status == 101 {
            return Err(CoverError::BadResponse);
        }
        if !(100..=199).contains(&head.status) {
            return Ok(head);
        }
    }
    Err(CoverError::BadResponse)
}

async fn read_one_head(stream: &mut Stream, left: &mut Vec<u8>) -> Result<ParsedHead, CoverError> {
    let mut buf = std::mem::take(left);
    loop {
        match parse_head(&buf)? {
            HeadStep::Done(head, used) => {
                *left = buf.get(used..).map_or_else(Vec::new, |r| r.to_vec());
                return Ok(head);
            }
            HeadStep::NeedMore => {
                let room = MAX_HEAD_BYTES.saturating_sub(buf.len());
                if room == 0 {
                    return Err(CoverError::BadResponse);
                }
                let n = read_into(stream, &mut buf, room).await?;
                if n == 0 {
                    return Err(CoverError::Aborted);
                }
            }
        }
    }
}

enum BodyState {
    Done,
    Fixed(u64),
    Chunked(ChunkDecoder),
    UntilClose,
}

/// 按 RFC 9112 第 6.3 节决定正文的边界。
fn body_kind(method: &[u8], head: &ParsedHead) -> Result<BodyState, CoverError> {
    let mut chunked = false;
    let mut content_len: Option<u64> = None;
    for (name, val) in &head.headers {
        match &**name {
            "transfer-encoding" => {
                let mut parts = val.split(|&b| b == b',').map(trim_ows).filter(|p| !p.is_empty());
                let first = parts.next().ok_or(CoverError::BadResponse)?;
                if !first.eq_ignore_ascii_case(b"chunked") || parts.next().is_some() {
                    return Err(CoverError::BadResponse);
                }
                chunked = true;
            }
            "content-length" => {
                let n = parse_content_length(val)?;
                if content_len.is_some_and(|prev| prev != n) {
                    return Err(CoverError::BadResponse);
                }
                content_len = Some(n);
            }
            _ => {}
        }
    }
    if chunked && content_len.is_some() {
        return Err(CoverError::BadResponse);
    }
    if method.eq_ignore_ascii_case(b"HEAD") || matches!(head.status, 204 | 304 | 100..=199) {
        return Ok(BodyState::Done);
    }
    if chunked {
        Ok(BodyState::Chunked(ChunkDecoder::new()))
    } else if let Some(len) = content_len {
        Ok(if len == 0 { BodyState::Done } else { BodyState::Fixed(len) })
    } else {
        Ok(BodyState::UntilClose)
    }
}

fn parse_content_length(val: &[u8]) -> Result<u64, CoverError> {
    let mut parsed: Option<u64> = None;
    for part in val.split(|&b| b == b',') {
        let s = trim_ows(part);
        if s.is_empty() || !s.iter().all(u8::is_ascii_digit) {
            return Err(CoverError::BadResponse);
        }
        let n: u64 = std::str::from_utf8(s)
            .ok()
            .and_then(|t| t.parse().ok())
            .ok_or(CoverError::BadResponse)?;
        if parsed.is_some_and(|prev| prev != n) {
            return Err(CoverError::BadResponse);
        }
        parsed = Some(n);
    }
    parsed.ok_or(CoverError::BadResponse)
}

/// 流式响应正文，一次只读一小块，空闲时不攥着 `pool::Buf`。
pub struct CoverBody {
    stream: Option<Stream>,
    left: Vec<u8>,
    state: BodyState,
}

impl CoverBody {
    fn empty() -> Self {
        Self { stream: None, left: Vec::new(), state: BodyState::Done }
    }

    pub fn is_empty(&self) -> bool {
        matches!(self.state, BodyState::Done)
    }

    /// 取下一块正文；`Ok(None)` 表示正常结束；`Err(Aborted)` 表示后备网站中途断开。
    pub async fn next_chunk(&mut self) -> Result<Option<Bytes>, CoverError> {
        loop {
            match self.state {
                BodyState::Done => return Ok(None),
                BodyState::Fixed(rem) => {
                    if rem == 0 {
                        self.state = BodyState::Done;
                        return Ok(None);
                    }
                    let want = usize::try_from(rem).unwrap_or(usize::MAX).min(pool::RECORD);
                    let chunk = self.take_or_read(want).await?;
                    if chunk.is_empty() {
                        return Err(CoverError::Aborted);
                    }
                    let left = rem - chunk.len() as u64;
                    self.state = if left == 0 { BodyState::Done } else { BodyState::Fixed(left) };
                    return Ok(Some(chunk));
                }
                BodyState::UntilClose => {
                    let chunk = self.take_or_read(pool::RECORD).await?;
                    if chunk.is_empty() {
                        self.state = BodyState::Done;
                        return Ok(None);
                    }
                    return Ok(Some(chunk));
                }
                BodyState::Chunked(ref mut dec) => {
                    let mut out = Vec::new();
                    if !self.left.is_empty() {
                        let used = dec.feed(&self.left, &mut out)?;
                        self.left.drain(..used);
                        if dec.done {
                            self.state = BodyState::Done;
                            return Ok((!out.is_empty()).then(|| out.into()));
                        }
                        if !out.is_empty() {
                            return Ok(Some(out.into()));
                        }
                    }
                    let Some(stream) = &mut self.stream else { return Err(CoverError::Aborted) };
                    let n = read_into(stream, &mut self.left, pool::RECORD).await?;
                    if n == 0 {
                        return Err(CoverError::Aborted);
                    }
                }
            }
        }
    }

    async fn take_or_read(&mut self, limit: usize) -> Result<Bytes, CoverError> {
        if !self.left.is_empty() {
            let take = self.left.len().min(limit);
            let out: Vec<u8> = self.left.drain(..take).collect();
            if self.left.is_empty() {
                self.left = Vec::new();
            }
            return Ok(out.into());
        }
        let Some(stream) = &mut self.stream else { return Ok(Bytes::new()) };
        let mut out = Vec::new();
        let n = read_into(stream, &mut out, limit).await?;
        if n == 0 { Ok(Bytes::new()) } else { Ok(out.into()) }
    }
}

/// 等不到数据时立刻归还 `pool::Buf`。
async fn read_into(
    stream: &mut Stream,
    dst: &mut Vec<u8>,
    limit: usize,
) -> Result<usize, CoverError> {
    poll_fn(|cx| {
        let mut buf = Buf::record();
        let cap = buf.len().min(limit);
        let Some(slice) = buf.get_mut(..cap) else { return Poll::Ready(Ok(0)) };
        let mut room = ReadBuf::new(slice);
        match Pin::new(&mut *stream).poll_read(cx, &mut room) {
            Poll::Ready(Ok(())) => {
                let filled = room.filled();
                dst.extend_from_slice(filled);
                Poll::Ready(Ok(filled.len()))
            }
            Poll::Ready(Err(_)) => Poll::Ready(Err(CoverError::Aborted)),
            Poll::Pending => {
                drop(buf);
                Poll::Pending
            }
        }
    })
    .await
}

pub fn fuzz(data: &[u8]) {
    if let Ok(HeadStep::Done(head, _)) = parse_head(data) {
        let _ = body_kind(b"GET", &head);
        let _ = filter_response_headers(&head.headers);
    }
    let mut dec = ChunkDecoder::new();
    let mut out = Vec::new();
    let _ = dec.feed(data, &mut out);
}
