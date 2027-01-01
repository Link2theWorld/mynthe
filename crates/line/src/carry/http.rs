//! HTTP/1.1 回应头解析、chunked 解码，以及给 TCP 套 HTTP/1.1 头的伪装传输（`carry = { http = ... }`）。
//!
//! 管：安全的 HTTP/1.1 回应头解析（带长度和个数上限，防止恶意长头占内存）、
//! HTTP/1.1 头的格式校验、`http` 传输的请求头拼接和回应头剥离。
//! 不管：WebSocket 帧（见 `ws`）、HTTP/2（见 `h2pool` / `h2` / `grpc` / `xhttp`）。

use std::collections::BTreeMap;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use pool::Held;
use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::{BuildError, LineError, Stream};

/// 回应头最长允许 16 KB，超过直接断开，防止对方发一个不结束的头撑爆内存。
pub const MAX_HEAD: usize = 16 * 1024;
/// 最多解析这么多条头。
const MAX_HEADERS: usize = 64;
/// HTTP/1.1 chunked 单块上限（4 MiB）。
const MAX_CHUNK: usize = 4 << 20;
/// 单个 chunk 大小行（含扩展）最长 64 字节。
const MAX_CHUNK_LINE: usize = 64;

/// 已经解析好的 HTTP/1.1 回应头。
pub struct ParsedResponse {
    pub code: u16,
    /// 回应头占用的总字节数（包含末尾 `\r\n\r\n`）。
    pub head_len: usize,
    pub headers: Vec<(String, String)>,
}

impl ParsedResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }

    pub fn has_token(&self, name: &str, token: &str) -> bool {
        self.headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(name))
            .flat_map(|(_, v)| v.split(','))
            .any(|part| part.trim().eq_ignore_ascii_case(token))
    }
}

/// 尝试从 `buf` 开头解析一条完整的 HTTP/1.1 回应头。
/// 返回 `Ok(None)` 表示还没收全；超过 `MAX_HEAD` 或格式不对都报错。
pub fn parse_response(buf: &[u8]) -> Result<Option<ParsedResponse>, &'static str> {
    let mut slots = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut resp = httparse::Response::new(&mut slots);
    match resp.parse(buf) {
        Ok(httparse::Status::Complete(head_len)) => {
            if head_len > MAX_HEAD {
                return Err("HTTP 回应头太长");
            }
            let code = resp.code.ok_or("HTTP 回应缺少状态码")?;
            let mut headers = Vec::with_capacity(resp.headers.len());
            for h in resp.headers {
                let val = std::str::from_utf8(h.value).map_err(|_| "HTTP 回应头不是有效文本")?;
                headers.push((h.name.to_owned(), val.to_owned()));
            }
            Ok(Some(ParsedResponse { code, head_len, headers }))
        }
        Ok(httparse::Status::Partial) => {
            if buf.len() >= MAX_HEAD {
                Err("HTTP 回应头太长")
            } else {
                Ok(None)
            }
        }
        Err(_) => Err("HTTP 回应头不合规矩"),
    }
}

/// 校验 HTTP 头名字：只收 RFC 9110 第 5.6.2 节的 tchar。
pub fn valid_token(text: &str) -> bool {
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

/// 校验 HTTP 头的值：不许夹带 CR、LF 或控制字符，防止头注入。
pub fn valid_header_value(text: &str) -> bool {
    text.bytes().all(|b| b == b'\t' || (0x20..=0x7e).contains(&b))
}

/// 校验请求路径：必须以 `/` 开头，不许夹带空白或控制字符。
pub fn valid_path(text: &str) -> bool {
    text.starts_with('/') && text.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

pub fn check_headers(headers: &BTreeMap<Box<str>, Box<str>>) -> Result<(), BuildError> {
    for (k, v) in headers {
        if !valid_token(k) || !valid_header_value(v) {
            return Err(BuildError::Field("headers"));
        }
    }
    Ok(())
}

/// `http` 伪装设置里的头值可以是单个字符串或字符串列表。
#[derive(Deserialize)]
#[serde(untagged)]
pub enum HeaderValueSpec {
    One(Box<str>),
    Many(Vec<Box<str>>),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpSpec {
    #[serde(default = "default_get")]
    pub method: Box<str>,
    #[serde(default = "default_paths")]
    pub path: Vec<Box<str>>,
    #[serde(default)]
    pub host: Vec<Box<str>>,
    #[serde(default)]
    pub headers: BTreeMap<Box<str>, HeaderValueSpec>,
}

fn default_get() -> Box<str> {
    "GET".into()
}

fn default_paths() -> Vec<Box<str>> {
    vec!["/".into()]
}

pub struct HttpConfig {
    method: Box<str>,
    paths: Vec<Box<str>>,
    hosts: Vec<Box<str>>,
    headers: Vec<(Box<str>, Vec<Box<str>>)>,
    user_agent: Box<str>,
}

impl HttpConfig {
    pub fn parse(spec: HttpSpec, default_host: &str, ua: &str) -> Result<Self, BuildError> {
        if !valid_token(&spec.method) {
            return Err(BuildError::Field("method"));
        }
        if spec.path.is_empty() || !spec.path.iter().all(|p| valid_path(p)) {
            return Err(BuildError::Field("path"));
        }
        let hosts = if spec.host.is_empty() { vec![default_host.into()] } else { spec.host };
        if !hosts.iter().all(|h| !h.is_empty() && valid_header_value(h)) {
            return Err(BuildError::Field("host"));
        }
        let mut headers = Vec::with_capacity(spec.headers.len());
        for (k, v) in spec.headers {
            if !valid_token(&k) {
                return Err(BuildError::Field("headers"));
            }
            let vals = match v {
                HeaderValueSpec::One(s) => vec![s],
                HeaderValueSpec::Many(list) => list,
            };
            if vals.is_empty() || !vals.iter().all(|s| valid_header_value(s)) {
                return Err(BuildError::Field("headers"));
            }
            headers.push((k, vals));
        }
        Ok(Self { method: spec.method, paths: spec.path, hosts, headers, user_agent: ua.into() })
    }

    pub fn wrap(&self, io: Stream) -> Result<HttpMaskStream, LineError> {
        let head = self.build_request()?;
        Ok(HttpMaskStream {
            io,
            head,
            out: Vec::new(),
            out_at: 0,
            stripped: false,
            down: Held::default(),
        })
    }

    fn build_request(&self) -> Result<Vec<u8>, LineError> {
        let path = pick(&self.paths)?;
        let host = pick(&self.hosts)?;
        let mut out = Vec::with_capacity(256);
        out.extend_from_slice(self.method.as_bytes());
        out.extend_from_slice(b" ");
        out.extend_from_slice(path.as_bytes());
        out.extend_from_slice(b" HTTP/1.1\r\nHost: ");
        out.extend_from_slice(host.as_bytes());
        out.extend_from_slice(b"\r\n");
        let has = |name: &str| self.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case(name));
        if !has("User-Agent") {
            out.extend_from_slice(b"User-Agent: ");
            out.extend_from_slice(self.user_agent.as_bytes());
            out.extend_from_slice(b"\r\n");
        }
        if !has("Accept-Encoding") {
            out.extend_from_slice(b"Accept-Encoding: gzip, deflate\r\n");
        }
        if !has("Connection") {
            out.extend_from_slice(b"Connection: keep-alive\r\n");
        }
        if !has("Pragma") {
            out.extend_from_slice(b"Pragma: no-cache\r\n");
        }
        for (k, vals) in &self.headers {
            if k.eq_ignore_ascii_case("Host") {
                continue;
            }
            let val = pick(vals)?;
            out.extend_from_slice(k.as_bytes());
            out.extend_from_slice(b": ");
            out.extend_from_slice(val.as_bytes());
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(b"\r\n");
        Ok(out)
    }
}

pub fn pick<T>(items: &[T]) -> Result<&T, LineError> {
    let mut b = [0u8; 2];
    hello::random(&mut b)?;
    let idx = usize::from(u16::from_be_bytes(b)) % items.len().max(1);
    items.get(idx).ok_or(LineError::Protocol("候选列表为空"))
}

/// 给字节流套一个 HTTP/1.1 壳：写时把请求头和第一批内容合在一个包里，读时剥掉回应头。
pub struct HttpMaskStream {
    io: Stream,
    head: Vec<u8>,
    /// 正在发送的首包（请求头 + 第一批内容）。发完就清空释放。
    out: Vec<u8>,
    out_at: usize,
    stripped: bool,
    down: Held,
}

impl HttpMaskStream {
    fn poll_drain_out(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.out_at < self.out.len() {
            let slice = self.out.get(self.out_at..).unwrap_or(&[]);
            let n = ready!(Pin::new(&mut self.io).poll_write(cx, slice))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.out_at += n;
        }
        if !self.out.is_empty() {
            self.out = Vec::new();
            self.out_at = 0;
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for HttpMaskStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = &mut *self;
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if me.stripped {
                if !me.down.is_empty() {
                    let n = me.down.len().min(out.remaining());
                    out.put_slice(me.down.data().get(..n).unwrap_or(&[]));
                    me.down.eat(n);
                    return Poll::Ready(Ok(()));
                }
                return Pin::new(&mut me.io).poll_read(cx, out);
            }
            if let Some(resp) = parse_response(me.down.data())
                .map_err(|e| io::Error::other(LineError::Protocol(e)))?
            {
                if !(200..300).contains(&resp.code) {
                    return Poll::Ready(Err(
                        LineError::Protocol("HTTP 伪装回应不是成功状态").into()
                    ));
                }
                me.down.eat(resp.head_len);
                me.stripped = true;
                continue;
            }
            me.down.compact();
            let mut room = ReadBuf::new(me.down.room());
            let polled = Pin::new(&mut me.io).poll_read(cx, &mut room);
            let n = room.filled().len();
            me.down.fill(n);
            me.down.release_if_empty();
            ready!(polled)?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
        }
    }
}

impl AsyncWrite for HttpMaskStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let me = &mut *self;
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        ready!(me.poll_drain_out(cx))?;
        if !me.head.is_empty() {
            // 把 HTTP 请求头和首批数据合进同一个包发出。
            let take = data.len().min(16 * 1024 - me.head.len().min(16 * 1024 - 1));
            let mut packet = std::mem::take(&mut me.head);
            packet.extend_from_slice(data.get(..take).unwrap_or(data));
            me.out = packet;
            me.out_at = 0;
            if let Poll::Ready(Err(e)) = me.poll_drain_out(cx) {
                return Poll::Ready(Err(e));
            }
            return Poll::Ready(Ok(take));
        }
        Pin::new(&mut me.io).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let me = &mut *self;
        if !me.head.is_empty() {
            me.out = std::mem::take(&mut me.head);
            me.out_at = 0;
        }
        ready!(me.poll_drain_out(cx))?;
        Pin::new(&mut me.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.as_mut().poll_flush(cx))?;
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

/// HTTP/1.1 Transfer-Encoding: chunked 解码器（RFC 9112 第 7.1 节），给 `xhttp` 走 HTTP/1.1 时用。
#[derive(Default)]
pub struct ChunkedDecoder {
    state: ChunkState,
    line: Vec<u8>,
}

#[derive(Default, Clone, Copy, PartialEq, Eq)]
enum ChunkState {
    #[default]
    SizeLine,
    Data(usize),
    DataCr,
    DataLf,
    Trailer,
    Done,
}

/// 喂给 chunked 解码器一段字节后的动作。
#[derive(Debug, PartialEq, Eq)]
pub enum ChunkStep {
    /// 需要更多字节；已吃掉 `used` 字节。
    More(usize),
    /// 已吃掉 `skip` 字节，接着 `take` 字节是明文内容。
    Data { skip: usize, take: usize },
    /// 整个 chunked 正文正常结束；已吃掉 `used` 字节。
    Done(usize),
}

impl ChunkedDecoder {
    pub fn next(&mut self, data: &[u8], limit: usize) -> Result<ChunkStep, &'static str> {
        let mut at = 0;
        loop {
            match self.state {
                ChunkState::Done => return Ok(ChunkStep::Done(at)),
                ChunkState::Data(left) if left > 0 => {
                    let take = left.min(data.len().saturating_sub(at)).min(limit);
                    if take == 0 {
                        return Ok(ChunkStep::More(at));
                    }
                    self.state = if left == take {
                        ChunkState::DataCr
                    } else {
                        ChunkState::Data(left - take)
                    };
                    return Ok(ChunkStep::Data { skip: at, take });
                }
                ChunkState::Data(_) => self.state = ChunkState::DataCr,
                ChunkState::DataCr => {
                    let Some(&b) = data.get(at) else { return Ok(ChunkStep::More(at)) };
                    if b != b'\r' {
                        return Err("chunk 末尾缺少 CR");
                    }
                    at += 1;
                    self.state = ChunkState::DataLf;
                }
                ChunkState::DataLf => {
                    let Some(&b) = data.get(at) else { return Ok(ChunkStep::More(at)) };
                    if b != b'\n' {
                        return Err("chunk 末尾缺少 LF");
                    }
                    at += 1;
                    self.state = ChunkState::SizeLine;
                }
                ChunkState::SizeLine => {
                    let Some(&b) = data.get(at) else { return Ok(ChunkStep::More(at)) };
                    at += 1;
                    self.line.push(b);
                    if self.line.len() > MAX_CHUNK_LINE {
                        return Err("chunk 长度行太长");
                    }
                    if self.line.ends_with(b"\r\n") {
                        let size = parse_chunk_size(&self.line)?;
                        self.line.clear();
                        self.state =
                            if size == 0 { ChunkState::Trailer } else { ChunkState::Data(size) };
                    }
                }
                ChunkState::Trailer => {
                    let Some(&b) = data.get(at) else { return Ok(ChunkStep::More(at)) };
                    at += 1;
                    self.line.push(b);
                    if self.line.len() > MAX_HEAD {
                        return Err("chunk 尾部太长");
                    }
                    if self.line == b"\r\n" {
                        self.line.clear();
                        self.state = ChunkState::Done;
                    } else if self.line.ends_with(b"\r\n") {
                        self.line.clear();
                    }
                }
            }
        }
    }
}

fn parse_chunk_size(line: &[u8]) -> Result<usize, &'static str> {
    let trimmed = line.strip_suffix(b"\r\n").ok_or("chunk 长度行不完整")?;
    let hex_part = trimmed.split(|b| *b == b';').next().unwrap_or(&[]);
    let text = std::str::from_utf8(hex_part).map_err(|_| "chunk 长度不是 ASCII")?.trim();
    if text.is_empty() || text.len() > 8 {
        return Err("chunk 长度不对");
    }
    let size = usize::from_str_radix(text, 16).map_err(|_| "chunk 长度不是十六进制")?;
    if size > MAX_CHUNK {
        return Err("chunk 太大");
    }
    Ok(size)
}

pub fn fuzz(data: &[u8]) {
    let _ = parse_response(data);
    let mut dec = ChunkedDecoder::default();
    let mut at = 0;
    while let Some(rest) = data.get(at..).filter(|r| !r.is_empty()) {
        match dec.next(rest, 64) {
            Ok(ChunkStep::More(u)) => at += u.max(1),
            Ok(ChunkStep::Data { skip, take }) => at += (skip + take).max(1),
            Ok(ChunkStep::Done(_)) | Err(_) => break,
        }
    }
}
