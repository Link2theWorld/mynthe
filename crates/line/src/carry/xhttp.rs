//! XHTTP（SplitHTTP）传输（`carry = { xhttp = ... }`）。
//!
//! 管：`packet-up`、`stream-up`、`stream-one`、`auto` 四种模式，
//! 按 Xray 公开说明的默认参数（单包上限 1 MB、最小间隔 30 ms、并发上限 30、
//! `Referer` 里带 100..=1000 字节随机长度的 `x_padding`）经共享 HTTP/2 连接池收发。
//! 不管：HTTP/1.1 退路（在 `xhttp_h1.rs`）、`packet-up` 后台发包任务（在 `xhttp_up.rs`）。

use std::collections::BTreeMap;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use bytes::{Buf as _, Bytes};
use h2::client::ResponseFuture;
use h2::{Reason, RecvStream, SendStream};
use http::header::{CONTENT_LENGTH, CONTENT_TYPE, HeaderName, HeaderValue, REFERER, USER_AGENT};
use http::{Method, Request, StatusCode, Uri, Version};
use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::h2::H2Stream;
use super::http::{check_headers, valid_header_value, valid_path};
use super::secure::Secure;
use super::xhttp_h1::XhttpH1;
use super::xhttp_up::{UpBuf, run_h2_uploader};
use crate::h2pool::{CHUNK, Opened, Pool, Seat, failure};
use crate::{BuildError, LineError, Stream};

/// Xray 公开说明里的 XHTTP 默认值：单包 1 MB、最小间隔 30 ms、最多并发 30 个上行包。
pub const SC_MAX_EACH_POST_BYTES: usize = 1_000_000;
pub const SC_MIN_POSTS_INTERVAL: Duration = Duration::from_millis(30);
pub const SC_MAX_BUFFERED_POSTS: usize = 30;
/// `x_padding` 默认长度范围：100 到 1000 字节。
const PADDING_MIN: usize = 100;
const PADDING_MAX: usize = 1000;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XhttpSpec {
    #[serde(default = "default_path")]
    pub path: Box<str>,
    pub host: Option<Box<str>>,
    #[serde(default = "default_auto")]
    pub mode: Box<str>,
    #[serde(default)]
    pub headers: BTreeMap<Box<str>, Box<str>>,
}

fn default_path() -> Box<str> {
    "/".into()
}

fn default_auto() -> Box<str> {
    "auto".into()
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    PacketUp,
    StreamUp,
    StreamOne,
}

pub struct XhttpMeta {
    pub scheme: &'static str,
    pub host: Box<str>,
    /// 以 `/` 开头且以 `/` 结尾的路径，和 Xray 的 `GetNormalizedPath` 一致。
    pub base_path: Box<str>,
    pub mode: Mode,
    pub headers: Vec<(Box<str>, Box<str>)>,
    pub user_agent: Box<str>,
}

impl XhttpMeta {
    pub fn resolved_mode(&self) -> Mode {
        self.mode
    }

    pub fn build_h2_request(
        &self,
        method: Method,
        path: &str,
        content_type: Option<&'static str>,
        content_length: Option<usize>,
    ) -> Result<Request<()>, LineError> {
        const BAD: LineError = LineError::Protocol("XHTTP 请求头写不出来");
        let uri = Uri::builder()
            .scheme(self.scheme)
            .authority(self.host.as_ref())
            .path_and_query(path)
            .build()
            .map_err(|_| BAD)?;
        let mut req = Request::new(());
        *req.method_mut() = method;
        *req.version_mut() = Version::HTTP_2;
        *req.uri_mut() = uri;
        let headers = req.headers_mut();
        let has_ua = self.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("user-agent"));
        if !has_ua {
            let ua = HeaderValue::from_str(&self.user_agent).map_err(|_| BAD)?;
            headers.insert(USER_AGENT, ua);
        }
        if let Some(ct) = content_type {
            headers.insert(CONTENT_TYPE, HeaderValue::from_static(ct));
        }
        if let Some(len) = content_length {
            let val = HeaderValue::from_str(&len.to_string()).map_err(|_| BAD)?;
            headers.insert(CONTENT_LENGTH, val);
        }
        let mut referer =
            HeaderValue::from_str(&self.referer_with_padding(path)?).map_err(|_| BAD)?;
        referer.set_sensitive(true); // 每次长度不同，不占 HPACK 表
        headers.insert(REFERER, referer);
        for (k, v) in &self.headers {
            if k.eq_ignore_ascii_case("host")
                || k.eq_ignore_ascii_case("referer")
                || k.eq_ignore_ascii_case("content-length")
            {
                continue;
            }
            let name = HeaderName::from_bytes(k.as_bytes()).map_err(|_| BAD)?;
            let val = HeaderValue::from_str(v).map_err(|_| BAD)?;
            headers.insert(name, val);
        }
        Ok(req)
    }

    pub fn h1_request(
        &self,
        method: &str,
        path: &str,
        content_type: Option<&str>,
        content_length: Option<usize>,
        chunked: bool,
    ) -> Result<Vec<u8>, LineError> {
        let mut out = Vec::with_capacity(512);
        out.extend_from_slice(method.as_bytes());
        out.extend_from_slice(b" ");
        out.extend_from_slice(path.as_bytes());
        out.extend_from_slice(b" HTTP/1.1\r\nHost: ");
        out.extend_from_slice(self.host.as_bytes());
        out.extend_from_slice(b"\r\n");
        let has_ua = self.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("user-agent"));
        if !has_ua {
            out.extend_from_slice(b"User-Agent: ");
            out.extend_from_slice(self.user_agent.as_bytes());
            out.extend_from_slice(b"\r\n");
        }
        if let Some(ct) = content_type {
            out.extend_from_slice(b"Content-Type: ");
            out.extend_from_slice(ct.as_bytes());
            out.extend_from_slice(b"\r\n");
        }
        if let Some(len) = content_length {
            out.extend_from_slice(format!("Content-Length: {len}\r\n").as_bytes());
        } else if chunked {
            out.extend_from_slice(b"Transfer-Encoding: chunked\r\n");
        }
        out.extend_from_slice(b"Referer: ");
        out.extend_from_slice(self.referer_with_padding(path)?.as_bytes());
        out.extend_from_slice(b"\r\nConnection: close\r\n");
        for (k, v) in &self.headers {
            if k.eq_ignore_ascii_case("host")
                || k.eq_ignore_ascii_case("referer")
                || k.eq_ignore_ascii_case("content-length")
                || k.eq_ignore_ascii_case("transfer-encoding")
                || k.eq_ignore_ascii_case("connection")
            {
                continue;
            }
            out.extend_from_slice(k.as_bytes());
            out.extend_from_slice(b": ");
            out.extend_from_slice(v.as_bytes());
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(b"\r\n");
        Ok(out)
    }

    fn referer_with_padding(&self, path: &str) -> Result<String, LineError> {
        let mut r = [0u8; 2];
        hello::random(&mut r)?;
        let span = PADDING_MAX - PADDING_MIN + 1;
        let len = PADDING_MIN + usize::from(u16::from_be_bytes(r)) % span;
        let mut url = String::with_capacity(self.host.len() + path.len() + len + 32);
        url.push_str(self.scheme);
        url.push_str("://");
        url.push_str(&self.host);
        url.push_str(path);
        url.push_str("?x_padding=");
        url.extend(std::iter::repeat_n('X', len));
        Ok(url)
    }
}

pub enum XhttpTransport {
    H2 { meta: Arc<XhttpMeta>, pool: Arc<Pool> },
    H1(XhttpH1),
}

impl XhttpTransport {
    pub fn new(
        spec: XhttpSpec,
        secure: Arc<Secure>,
        parts: &crate::Parts,
        default_host: &str,
        ua: &str,
        pool: Option<Arc<Pool>>,
    ) -> Result<Self, BuildError> {
        if !valid_path(&spec.path) {
            return Err(BuildError::Field("path"));
        }
        let host = spec.host.as_deref().unwrap_or(default_host);
        if host.is_empty() || !valid_header_value(host) {
            return Err(BuildError::Field("host"));
        }
        check_headers(&spec.headers)?;
        let mode = match &*spec.mode {
            "auto" if secure.is_reality() => Mode::StreamOne,
            "auto" | "packet-up" => Mode::PacketUp,
            "stream-up" => Mode::StreamUp,
            "stream-one" => Mode::StreamOne,
            _ => return Err(BuildError::Field("mode")),
        };
        let base_path: Box<str> =
            if spec.path.ends_with('/') { spec.path } else { format!("{}/", spec.path).into() };
        let scheme = if secure.is_secure() { "https" } else { "http" };
        let meta = Arc::new(XhttpMeta {
            scheme,
            host: host.into(),
            base_path,
            mode,
            headers: spec.headers.into_iter().collect(),
            user_agent: ua.into(),
        });
        if let Some(pool) = pool {
            Ok(Self::H2 { meta, pool })
        } else {
            Ok(Self::H1(XhttpH1::new(
                meta,
                secure,
                parts.dial.clone(),
                parts.hello.clone(),
                parts.server.clone(),
            )))
        }
    }

    pub async fn connect(&self) -> Result<Stream, LineError> {
        match self {
            Self::H1(h1) => h1.connect().await,
            Self::H2 { meta, pool } => match meta.mode {
                Mode::StreamOne => {
                    let opened = pool
                        .open(false, || {
                            meta.build_h2_request(
                                Method::POST,
                                &meta.base_path,
                                Some("application/grpc"),
                                None,
                            )
                        })
                        .await?;
                    Ok(Box::new(H2Stream::new(opened)) as Stream)
                }
                Mode::StreamUp => {
                    let session = new_session_id()?;
                    let path = format!("{}{session}", meta.base_path);
                    let down = pool
                        .open(true, || meta.build_h2_request(Method::GET, &path, None, None))
                        .await?;
                    let up = pool
                        .open(false, || {
                            meta.build_h2_request(
                                Method::POST,
                                &path,
                                Some("application/grpc"),
                                None,
                            )
                        })
                        .await?;
                    Ok(Box::new(SplitH2Stream::new(down, up)) as Stream)
                }
                Mode::PacketUp => {
                    let session = new_session_id()?;
                    let path = format!("{}{session}", meta.base_path);
                    let down = pool
                        .open(true, || meta.build_h2_request(Method::GET, &path, None, None))
                        .await?;
                    let up = Arc::new(UpBuf::new());
                    tokio::spawn(run_h2_uploader(meta.clone(), pool.clone(), path, up.clone()));
                    Ok(Box::new(PacketUpStream::new(down, up)) as Stream)
                }
            },
        }
    }

    pub fn moved(&self) {
        if let Self::H2 { pool, .. } = self {
            pool.leave();
        }
    }

    pub fn close(&self) {
        if let Self::H2 { pool, .. } = self {
            pool.close();
        }
    }
}

/// 生成随机 UUID v4（RFC 4122 第 4.4 节）用作 XHTTP 会话编号。
pub fn new_session_id() -> Result<String, LineError> {
    let mut b = [0u8; 16];
    hello::random(&mut b)?;
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    Ok(format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0],
        b[1],
        b[2],
        b[3],
        b[4],
        b[5],
        b[6],
        b[7],
        b[8],
        b[9],
        b[10],
        b[11],
        b[12],
        b[13],
        b[14],
        b[15]
    ))
}

/// 下行 HTTP/2 `GET` 流的读端，给 `stream-up` 和 `packet-up` 共用。
struct H2Down {
    incoming: DownState,
    held: Bytes,
    error: Option<LineError>,
    send: SendStream<Bytes>,
    _seat: Seat,
}

enum DownState {
    Waiting(ResponseFuture),
    Open(RecvStream),
    Finished,
}

impl H2Down {
    fn new(opened: Opened) -> Self {
        Self {
            incoming: DownState::Waiting(opened.response),
            held: Bytes::new(),
            error: None,
            send: opened.send,
            _seat: opened.seat,
        }
    }

    fn fail(&mut self, e: LineError) -> Poll<io::Result<()>> {
        self.error = Some(e.clone());
        self.incoming = DownState::Finished;
        self.held = Bytes::new();
        self.send.send_reset(Reason::CANCEL);
        Poll::Ready(Err(e.into()))
    }

    fn poll_read_inner(
        &mut self,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if let Some(e) = &self.error {
            return Poll::Ready(Err(e.clone().into()));
        }
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if let DownState::Waiting(resp) = &mut self.incoming {
            match Pin::new(resp).poll(cx) {
                Poll::Ready(Ok(r)) if r.status() == StatusCode::OK => {
                    self.incoming = DownState::Open(r.into_body());
                }
                Poll::Ready(Ok(_)) => {
                    return self.fail(LineError::Protocol("XHTTP 下行请求被拒绝"));
                }
                Poll::Ready(Err(e)) => return self.fail(failure(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        let before = out.filled().len();
        while out.remaining() > 0 {
            let DownState::Open(incoming) = &mut self.incoming else { break };
            if !self.held.is_empty() {
                let n = self.held.len().min(out.remaining());
                out.put_slice(self.held.get(..n).unwrap_or_default());
                let _ = incoming.flow_control().release_capacity(n);
                self.held.advance(n);
                if self.held.is_empty() {
                    self.held = Bytes::new();
                }
                continue;
            }
            let got = out.filled().len() > before;
            match incoming.poll_data(cx) {
                Poll::Ready(Some(Ok(data))) => self.held = data,
                Poll::Ready(None) => {
                    self.incoming = DownState::Finished;
                    break;
                }
                Poll::Pending if got => break,
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(Err(e))) => {
                    let failed = self.fail(failure(e));
                    return if got { Poll::Ready(Ok(())) } else { failed };
                }
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for H2Down {
    fn drop(&mut self) {
        if !matches!(self.incoming, DownState::Finished) {
            self.send.send_reset(Reason::CANCEL);
        }
    }
}

/// `stream-up`：一条 `GET` 读，一条 `POST` 写。
struct SplitH2Stream {
    down: H2Down,
    up_send: SendStream<Bytes>,
    _up_resp: ResponseFuture,
    up_ended: bool,
    up_err: Option<LineError>,
    _up_seat: Seat,
}

impl SplitH2Stream {
    fn new(down: Opened, up: Opened) -> Self {
        Self {
            down: H2Down::new(down),
            up_send: up.send,
            _up_resp: up.response,
            up_ended: false,
            up_err: None,
            _up_seat: up.seat,
        }
    }
}

impl AsyncRead for SplitH2Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.down.poll_read_inner(cx, out)
    }
}

impl AsyncWrite for SplitH2Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let me = &mut *self;
        if let Some(e) = &me.up_err {
            return Poll::Ready(Err(e.clone().into()));
        }
        if me.up_ended {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let most = data.len().min(CHUNK);
        me.up_send.reserve_capacity(most);
        loop {
            let room = me.up_send.capacity();
            if room > 0 {
                let take = room.min(most);
                let piece = Bytes::copy_from_slice(data.get(..take).unwrap_or(data));
                return match me.up_send.send_data(piece, false) {
                    Ok(()) => Poll::Ready(Ok(take)),
                    Err(e) => {
                        let err = failure(e);
                        me.up_err = Some(err.clone());
                        Poll::Ready(Err(err.into()))
                    }
                };
            }
            match ready!(me.up_send.poll_capacity(cx)) {
                Some(Ok(_)) => {}
                Some(Err(e)) => {
                    let err = failure(e);
                    me.up_err = Some(err.clone());
                    return Poll::Ready(Err(err.into()));
                }
                None => {
                    me.up_err = Some(LineError::Closed);
                    return Poll::Ready(Err(LineError::Closed.into()));
                }
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(self.up_err.clone().map_or(Ok(()), |e| Err(e.into())))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.up_ended {
            if let Err(e) = self.up_send.send_data(Bytes::new(), true) {
                let err = failure(e);
                self.up_err = Some(err.clone());
                return Poll::Ready(Err(err.into()));
            }
            self.up_ended = true;
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for SplitH2Stream {
    fn drop(&mut self) {
        if !self.up_ended {
            self.up_send.send_reset(Reason::CANCEL);
        }
    }
}

struct PacketUpStream {
    down: H2Down,
    up: Arc<UpBuf>,
}

impl PacketUpStream {
    fn new(down: Opened, up: Arc<UpBuf>) -> Self {
        Self { down: H2Down::new(down), up }
    }
}

impl AsyncRead for PacketUpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if let Some(err) = self.up.error() {
            return Poll::Ready(Err(err.into()));
        }
        self.down.poll_read_inner(cx, out)
    }
}

impl AsyncWrite for PacketUpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.up.poll_push(cx, data)
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(self.up.error().map_or(Ok(()), |e| Err(e.into())))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.up.poll_close(cx)
    }
}

impl Drop for PacketUpStream {
    fn drop(&mut self) {
        self.up.abort();
    }
}
