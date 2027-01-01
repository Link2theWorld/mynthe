//! HTTP/1.1 连接：排队发请求、用 `httparse` 读回应头、按长度/分块/断开三种方式收正文。
//!
//! 管：单条 HTTP/1.1 持久连接的串行复用、半路取消时废掉连接、按需借还 `pool::Buf`。
//! 不管：TLS 握手、跳转、解压、cookie。

use std::future::poll_fn;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::Poll;

use pool::{Buf, Stream};
use tokio::io::{AsyncRead, AsyncWriteExt, ReadBuf};
use tokio::sync::Mutex;
use tokio::time::Instant;

use crate::chunk::{ChunkDecoder, trim_ows};
use crate::{Answer, Ask, WebError, authority_header, needs_content_length};

/// 回应头最多允许多少项。
const MAX_HEADERS: usize = 64;
/// 回应头（含状态行和空行）合计最多 32 KB。
const MAX_HEAD_BYTES: usize = 32 << 10;
/// 最多跳过多少个 1xx 临时回应。
const MAX_INFO: usize = 8;
/// 一次性预分配上限，避免恶意大长度头直接撑爆内存。
const PREALLOC_CAP: usize = 64 << 10;

pub(crate) struct Conn1 {
    slot: Mutex<Option<Wire>>,
    alive: AtomicBool,
}

struct Wire {
    stream: Stream,
    /// 上一段多读出来的字节；空闲时为空，不占堆内存。
    left: Vec<u8>,
}

/// 守卫：请求正常完成且连接可复用才放行；出错或 future 被半路丢掉时立刻标记连接不可再用。
struct Guard<'a> {
    alive: &'a AtomicBool,
    ok: bool,
}

impl Drop for Guard<'_> {
    fn drop(&mut self) {
        if !self.ok {
            self.alive.store(false, Ordering::Release);
        }
    }
}

impl Conn1 {
    pub(crate) fn new(stream: Stream) -> Self {
        Self {
            slot: Mutex::new(Some(Wire { stream, left: Vec::new() })),
            alive: AtomicBool::new(true),
        }
    }

    pub(crate) fn alive(&self) -> bool {
        self.alive.load(Ordering::Acquire)
    }

    pub(crate) async fn send(&self, ask: &Ask<'_>) -> Result<Answer, WebError> {
        let request = build_request(ask);
        let began = Instant::now();
        let mut slot = self.slot.lock().await;
        let Some(mut wire) = slot.take() else {
            return Err(WebError::Closed);
        };
        let mut guard = Guard { alive: &self.alive, ok: false };

        wire.stream.write_all(&request).await.map_err(|_| WebError::Closed)?;
        if !ask.body.is_empty() {
            wire.stream.write_all(&ask.body).await.map_err(|_| WebError::Closed)?;
        }
        wire.stream.flush().await.map_err(|_| WebError::Closed)?;

        let head = read_final_head(&mut wire).await?;
        let waited = began.elapsed();
        let plan = body_plan(ask.method, &head)?;
        let (mut body, mut whole) = (Vec::new(), true);
        let read = match plan.body {
            BodyKind::Empty => Ok(()),
            BodyKind::Fixed(len) if ask.clip && len > ask.most => {
                whole = false;
                read_fixed(&mut wire, &mut body, ask.most, ask.most).await
            }
            BodyKind::Fixed(len) => read_fixed(&mut wire, &mut body, len, ask.most).await,
            BodyKind::Chunked => read_chunked(&mut wire, &mut body, ask.most).await,
            BodyKind::UntilClose => read_until_close(&mut wire, &mut body, ask.most).await,
        };
        match read {
            Err(WebError::TooBig) if ask.clip => {
                whole = false;
                body.truncate(ask.most);
            }
            read => read?,
        }

        // 没收完的连接里还有剩下的内容，不能再用。
        if plan.keep_alive && whole {
            if wire.left.is_empty() {
                wire.left = Vec::new();
            }
            *slot = Some(wire);
            guard.ok = true;
        }
        Ok(Answer { status: head.status, headers: head.headers, body: body.into(), waited })
    }
}

fn build_request(ask: &Ask<'_>) -> Vec<u8> {
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(ask.method.as_bytes());
    out.push(b' ');
    out.extend_from_slice(ask.url.path.as_bytes());
    out.extend_from_slice(b" HTTP/1.1\r\nHost: ");
    out.extend_from_slice(authority_header(ask.url).as_bytes());
    out.extend_from_slice(b"\r\n");
    for (name, value) in ask.headers {
        if name.eq_ignore_ascii_case("host") || name.eq_ignore_ascii_case("content-length") {
            continue;
        }
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(value.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    if needs_content_length(ask) {
        out.extend_from_slice(b"Content-Length: ");
        out.extend_from_slice(ask.body.len().to_string().as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out
}

struct ParsedHead {
    version: u8,
    status: u16,
    headers: Vec<(Box<str>, Box<[u8]>)>,
}

enum HeadStep {
    NeedMore,
    Done(ParsedHead, usize),
}

fn parse_head(buf: &[u8]) -> Result<HeadStep, WebError> {
    let mut raw = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut res = httparse::Response::new(&mut raw);
    match res.parse(buf) {
        Ok(httparse::Status::Complete(used)) => {
            if used > MAX_HEAD_BYTES {
                return Err(WebError::Protocol("回应头太大"));
            }
            let version = res.version.ok_or(WebError::Protocol("缺少协议版本"))?;
            let status = res.code.ok_or(WebError::Protocol("缺少状态码"))?;
            if !(100..=599).contains(&status) {
                return Err(WebError::Protocol("状态码不合规矩"));
            }
            let mut headers = Vec::with_capacity(res.headers.len());
            for h in res.headers.iter() {
                let name = h.name.to_ascii_lowercase().into_boxed_str();
                let value = trim_ows(h.value).to_vec().into_boxed_slice();
                headers.push((name, value));
            }
            Ok(HeadStep::Done(ParsedHead { version, status, headers }, used))
        }
        Ok(httparse::Status::Partial) => {
            if buf.len() >= MAX_HEAD_BYTES {
                Err(WebError::Protocol("回应头太大"))
            } else {
                Ok(HeadStep::NeedMore)
            }
        }
        Err(httparse::Error::TooManyHeaders) => Err(WebError::Protocol("回应头太多")),
        Err(_) => Err(WebError::Protocol("回应头不合规矩")),
    }
}

async fn read_final_head(wire: &mut Wire) -> Result<ParsedHead, WebError> {
    for _ in 0..=MAX_INFO {
        let head = read_one_head(wire).await?;
        if head.status == 101 {
            return Err(WebError::Protocol("不支持切换协议"));
        }
        if !(100..=199).contains(&head.status) {
            return Ok(head);
        }
    }
    Err(WebError::Protocol("临时回应太多"))
}

async fn read_one_head(wire: &mut Wire) -> Result<ParsedHead, WebError> {
    let mut buf = std::mem::take(&mut wire.left);
    loop {
        match parse_head(&buf)? {
            HeadStep::Done(head, used) => {
                wire.left = buf.get(used..).map_or_else(Vec::new, |rest| rest.to_vec());
                return Ok(head);
            }
            HeadStep::NeedMore => {
                let room = MAX_HEAD_BYTES.saturating_sub(buf.len());
                if room == 0 {
                    return Err(WebError::Protocol("回应头太大"));
                }
                let n = read_into(&mut wire.stream, &mut buf, room).await?;
                if n == 0 {
                    return Err(WebError::Closed);
                }
            }
        }
    }
}

enum BodyKind {
    Empty,
    Fixed(usize),
    Chunked,
    UntilClose,
}

struct BodyPlan {
    body: BodyKind,
    keep_alive: bool,
}

/// 按 RFC 9112 第 6.3 节决定正文的读法，并按第 9.3 节判断连接能否复用。
fn body_plan(method: &str, head: &ParsedHead) -> Result<BodyPlan, WebError> {
    let mut has_te = false;
    let mut chunked = false;
    let mut content_len: Option<u64> = None;
    let mut conn_close = false;
    let mut conn_keep = false;

    for (name, value) in &head.headers {
        match &**name {
            "transfer-encoding" => {
                has_te = true;
                chunked = parse_transfer_encoding(value)?;
            }
            "content-length" => {
                let parsed = parse_content_length(value)?;
                if let Some(prev) = content_len {
                    if prev != parsed {
                        return Err(WebError::Protocol("长度头互相矛盾"));
                    }
                } else {
                    content_len = Some(parsed);
                }
            }
            "connection" => {
                for token in value.split(|&b| b == b',') {
                    let t = trim_ows(token);
                    if t.eq_ignore_ascii_case(b"close") {
                        conn_close = true;
                    } else if t.eq_ignore_ascii_case(b"keep-alive") {
                        conn_keep = true;
                    }
                }
            }
            _ => {}
        }
    }
    if has_te && content_len.is_some() {
        return Err(WebError::Protocol("同时带了分块和长度"));
    }

    let no_body =
        method.eq_ignore_ascii_case("HEAD") || matches!(head.status, 204 | 304 | 100..=199);
    let body = if no_body {
        BodyKind::Empty
    } else if chunked {
        BodyKind::Chunked
    } else if let Some(len) = content_len {
        let len = usize::try_from(len).map_err(|_| WebError::TooBig)?;
        BodyKind::Fixed(len)
    } else {
        BodyKind::UntilClose
    };

    let keep_alive = match body {
        BodyKind::UntilClose => false,
        _ if conn_close => false,
        _ if head.version == 1 => true,
        _ => conn_keep,
    };
    Ok(BodyPlan { body, keep_alive })
}

fn parse_transfer_encoding(value: &[u8]) -> Result<bool, WebError> {
    let mut parts = value.split(|&b| b == b',').map(trim_ows).filter(|p| !p.is_empty());
    let first = parts.next().ok_or(WebError::Protocol("传输编码为空"))?;
    if !first.eq_ignore_ascii_case(b"chunked") || parts.next().is_some() {
        return Err(WebError::Protocol("不支持的传输编码"));
    }
    Ok(true)
}

fn parse_content_length(value: &[u8]) -> Result<u64, WebError> {
    let mut result: Option<u64> = None;
    for part in value.split(|&b| b == b',') {
        let s = trim_ows(part);
        if s.is_empty() || !s.iter().all(u8::is_ascii_digit) {
            return Err(WebError::Protocol("长度头不是数字"));
        }
        let text = std::str::from_utf8(s).map_err(|_| WebError::Protocol("长度头不是数字"))?;
        let n: u64 = text.parse().map_err(|_| WebError::TooBig)?;
        if let Some(prev) = result {
            if prev != n {
                return Err(WebError::Protocol("长度头互相矛盾"));
            }
        } else {
            result = Some(n);
        }
    }
    result.ok_or(WebError::Protocol("长度头为空"))
}

async fn read_fixed(
    wire: &mut Wire,
    out: &mut Vec<u8>,
    len: usize,
    most: usize,
) -> Result<(), WebError> {
    if len > most {
        return Err(WebError::TooBig);
    }
    out.reserve(len.min(PREALLOC_CAP));
    if !wire.left.is_empty() {
        let take = wire.left.len().min(len);
        if let Some(head) = wire.left.get(..take) {
            out.extend_from_slice(head);
        }
        wire.left.drain(..take);
    }
    while out.len() < len {
        let need = len - out.len();
        let n = read_into(&mut wire.stream, out, need).await?;
        if n == 0 {
            return Err(WebError::Closed);
        }
    }
    Ok(())
}

async fn read_until_close(wire: &mut Wire, out: &mut Vec<u8>, most: usize) -> Result<(), WebError> {
    *out = std::mem::take(&mut wire.left);
    if out.len() > most {
        return Err(WebError::TooBig);
    }
    loop {
        // 最多多读 1 字节就能立刻发现超过上限，不必先把后续数据都收完。
        let room = (most - out.len()).saturating_add(1);
        let n = read_into(&mut wire.stream, out, room).await?;
        if n == 0 {
            return Ok(());
        }
        if out.len() > most {
            return Err(WebError::TooBig);
        }
    }
}

async fn read_chunked(wire: &mut Wire, out: &mut Vec<u8>, most: usize) -> Result<(), WebError> {
    let mut dec = ChunkDecoder::new(most);
    let mut pending = std::mem::take(&mut wire.left);
    loop {
        if !pending.is_empty() {
            let consumed = dec.feed(&pending, out)?;
            pending.drain(..consumed);
            if dec.is_done() {
                wire.left = pending;
                return Ok(());
            }
        }
        let n = read_into(&mut wire.stream, &mut pending, Buf::record().len()).await?;
        if n == 0 {
            return Err(WebError::Closed);
        }
    }
}

/// 等不到数据时马上归还 `pool::Buf`，不攥着大缓冲。
async fn read_into(
    stream: &mut Stream,
    dst: &mut Vec<u8>,
    limit: usize,
) -> Result<usize, WebError> {
    poll_fn(|cx| {
        let mut buf = Buf::record();
        let cap = buf.len().min(limit);
        let Some(slice) = buf.get_mut(..cap) else {
            return Poll::Ready(Ok(0));
        };
        let mut room = ReadBuf::new(slice);
        match Pin::new(&mut *stream).poll_read(cx, &mut room) {
            Poll::Ready(Ok(())) => {
                let filled = room.filled();
                dst.extend_from_slice(filled);
                Poll::Ready(Ok(filled.len()))
            }
            Poll::Ready(Err(_)) => Poll::Ready(Err(WebError::Closed)),
            Poll::Pending => {
                drop(buf);
                Poll::Pending
            }
        }
    })
    .await
}

pub(crate) fn fuzz_head(data: &[u8]) {
    if let Ok(HeadStep::Done(head, _)) = parse_head(data) {
        let _ = body_plan("GET", &head);
        let _ = body_plan("HEAD", &head);
    }
}
