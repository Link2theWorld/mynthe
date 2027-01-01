//! Naive 服务端的 HTTP/2 连接调度与 HTTP/1.1 网页回退。
//!
//! 管：按 Caddy（Go `golang.org/x/net/http2/server.go`）默认值配置 `h2` 服务端、
//! 独立任务并发处理同一底层连接上的多条流使彼此不拖累、处理 `CONNECT` 认证与填充协商、
//! 把未认证和普通请求转给 `cover`（绝不回 407、不带代理专用的头）。
//! 不管：TLS 握手（在 `tls.rs`）、单流读写（在 `stream.rs`）。

use std::future::poll_fn;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use h2::server::{Builder, SendResponse};
use h2::{Reason, RecvStream, SendStream};
use http::header::{HOST, HeaderName, HeaderValue, PROXY_AUTHORIZATION};
use http::{HeaderMap, Method, Request, Response, StatusCode};
use line::Dial;
use line::parts::naive::padding::Mode;
use model::Dest;
use pool::Stream;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::oneshot;
use tokio::task::JoinSet;
use tokio::time::timeout;

use super::AuthTable;
use super::stream::NaiveServerStream;
use crate::cover::{Cover, CoverRequest};
use crate::gate::{MAX_BYTES, Permit};
use crate::guests::Guests;
use crate::{Answer, Arrival, Inbox};

/// HTTP/2 服务端设置，参照 Caddy 所用的 Go `golang.org/x/net/http2/server.go` 默认值：
/// - `defaultMaxStreams = 250`（RFC 9113 第 5.1.2 节建议不低于 100）
/// - `defaultMaxReadFrameSize = 1 << 20`（1 MiB）
/// - `MaxUploadBufferPerStream = 256 << 10`（256 KiB）
/// - `header_table_size = 4096`（RFC 9113 第 6.5.2 节默认值）
///
/// 连接级接收窗口设为 4 MiB（高于 Go 的 1 MiB 最低值，为单流窗口的 16 倍），
/// 确保少数流堵住时不会耗尽整条连接的接收窗口而拖累同连接上的其余流。
const MAX_CONCURRENT_STREAMS: u32 = 250;
const MAX_FRAME_SIZE: u32 = 1 << 20;
const STREAM_WINDOW: u32 = 256 << 10;
const CONNECTION_WINDOW: u32 = 4 << 20;
const HEADER_TABLE_SIZE: u32 = 4096;
const MAX_SEND_BUFFER: usize = 256 << 10;

/// NaiveProxy 填充协商头（见 NaiveProxy 文档及 `padding_utils.cc`）。
const PADDING: HeaderName = HeaderName::from_static("padding");
const PADDING_REQ: HeaderName = HeaderName::from_static("padding-type-request");
const PADDING_REPLY: HeaderName = HeaderName::from_static("padding-type-reply");
/// 响应头填充字符表：避开 HPACK 霍夫曼短编码，与客户端 `line/src/naive/head.rs` 一致。
const LETTERS: &[u8; 17] = b"!\"#$&'()*+,;<>?@X";

/// 协商出的填充方案。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PaddingPlan {
    pub mode: Mode,
    /// 若客户端发了 `padding-type-request`，回应时带上对应 `padding-type-reply`。
    pub reply_type: Option<&'static str>,
    /// 是否在 200 回应头里附带随机 `padding` 头。
    pub header_pad: bool,
}

/// 根据客户端 `CONNECT` 请求头协商填充方式。
/// 没带填充头的普通 HTTP/2 代理客户端（如 `curl --proxy-http2`）走 `Mode::Off` 且不加额外头。
pub fn negotiate_padding(headers: &HeaderMap) -> PaddingPlan {
    if let Some(req) = headers.get(&PADDING_REQ) {
        let supports_v1 =
            req.as_bytes().split(|&b| b == b',').any(|part| part.trim_ascii() == b"1");
        if supports_v1 {
            return PaddingPlan { mode: Mode::On, reply_type: Some("1"), header_pad: true };
        }
        return PaddingPlan { mode: Mode::Off, reply_type: Some("0"), header_pad: false };
    }
    if headers.contains_key(&PADDING) {
        return PaddingPlan { mode: Mode::On, reply_type: None, header_pad: true };
    }
    PaddingPlan { mode: Mode::Off, reply_type: None, header_pad: false }
}

/// 与一条 TCP 连接绑定的共享上下文。
pub struct ConnCtx {
    pub from: std::net::SocketAddr,
    pub auth: Arc<AuthTable>,
    pub guests: Arc<Guests>,
    pub cover: Cover,
    pub dial: Arc<dyn Dial>,
    pub inbox: Inbox,
}

/// 逛网站的人手上一条请求都没有了，再留这么久。和 Caddy 的默认值一样。
const IDLE: Duration = Duration::from_secs(300);

/// 驱动一条协商成 `h2` 的连接。每条流独立派生到局部 `JoinSet`，连接丢掉时全部取消。
///
/// 过了 `patience` 还没登录，或者来要网页的，当成逛网站的人：换一份名额接着伺候，不赶人。
pub async fn serve_h2<S>(io: S, permit: Permit, patience: Duration, ctx: Arc<ConnCtx>)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let handshake = Builder::new()
        .max_concurrent_streams(MAX_CONCURRENT_STREAMS)
        .max_frame_size(MAX_FRAME_SIZE)
        .initial_window_size(STREAM_WINDOW)
        .initial_connection_window_size(CONNECTION_WINDOW)
        .header_table_size(HEADER_TABLE_SIZE)
        .max_header_list_size(MAX_BYTES as u32)
        .max_send_buffer_size(MAX_SEND_BUFFER)
        .handshake::<_, Bytes>(io);
    let Some((Ok(mut conn), permit)) = permit.listen(handshake).await else { return };

    let mut streams = JoinSet::new();
    // 登录成功以后就没有名额这回事了，也不再限时。
    let mut permit = Some(permit);
    let mut wait = patience;
    loop {
        while streams.try_join_next().is_some() {}
        let next = if permit.is_some() {
            match timeout(wait, conn.accept()).await {
                Ok(item) => item,
                Err(_) => {
                    let idle = wait == IDLE && streams.is_empty();
                    permit = permit.take().filter(|_| !idle).and_then(Permit::stay);
                    if permit.is_none() {
                        break;
                    }
                    wait = IDLE;
                    continue;
                }
            }
        } else {
            conn.accept().await
        };
        let Some(Ok((req, respond))) = next else { break };
        if let Some(user) = authed_connect(&req, &ctx.auth) {
            permit = None;
            let ctx = ctx.clone();
            streams.spawn(handle_connect(req, respond, user, ctx));
            continue;
        }
        if let Some(waiting) = permit.take() {
            permit = waiting.stay();
            if permit.is_none() {
                break;
            }
            wait = IDLE;
        }
        let ctx = ctx.clone();
        streams.spawn(handle_cover_stream(req, respond, ctx));
    }
}

/// 判断是不是带合法凭据的 `CONNECT` 请求；有多个 `proxy-authorization` 头时一律拒绝。
fn authed_connect(req: &Request<RecvStream>, auth: &AuthTable) -> Option<usize> {
    if req.method() != Method::CONNECT {
        return None;
    }
    let mut all = req.headers().get_all(PROXY_AUTHORIZATION).iter();
    let offered = all.next()?;
    if all.next().is_some() {
        return None;
    }
    auth.verify(offered.as_bytes())
}

async fn handle_connect(
    req: Request<RecvStream>,
    mut respond: SendResponse<Bytes>,
    user: usize,
    ctx: Arc<ConnCtx>,
) {
    let Some(authority) = req.uri().authority() else {
        send_empty_status(&mut respond, StatusCode::BAD_REQUEST);
        return;
    };
    let Ok(dest) = Dest::parse(authority.as_str()) else {
        send_empty_status(&mut respond, StatusCode::BAD_REQUEST);
        return;
    };
    let Some(seat) = ctx.guests.seat(user) else {
        respond.send_reset(Reason::REFUSED_STREAM);
        return;
    };
    let plan = negotiate_padding(req.headers());
    let (ans_tx, ans_rx) = oneshot::channel::<bool>();
    let (send_tx, send_rx) = oneshot::channel::<SendStream<Bytes>>();
    let stream: Stream = Box::new(NaiveServerStream::new(req.into_body(), plan.mode, send_rx));
    let arrival = Arrival::Stream {
        seat,
        from: ctx.from,
        to: dest,
        stream,
        answer: Answer::new(move |ok| {
            let _ = ans_tx.send(ok);
        }),
    };
    if ctx.inbox.send(arrival).await.is_err() {
        respond.send_reset(Reason::INTERNAL_ERROR);
        return;
    }
    if !ans_rx.await.unwrap_or(false) {
        send_empty_status(&mut respond, StatusCode::BAD_GATEWAY);
        return;
    }
    let Some(resp) = build_connect_ok(plan) else {
        respond.send_reset(Reason::INTERNAL_ERROR);
        return;
    };
    if let Ok(send) = respond.send_response(resp, false) {
        let _ = send_tx.send(send);
    }
}

/// 构造 `CONNECT` 成功的 200 响应头：不带 `server`、`via` 等任何代理标识。
fn build_connect_ok(plan: PaddingPlan) -> Option<Response<()>> {
    let mut builder = Response::builder().status(StatusCode::OK);
    if let Some(kind) = plan.reply_type {
        builder = builder.header(PADDING_REPLY, HeaderValue::from_static(kind));
    }
    if plan.header_pad {
        builder = builder.header(PADDING, header_padding()?);
    }
    builder.body(()).ok()
}

fn header_padding() -> Option<HeaderValue> {
    let mut random = [0u8; 9];
    hello::random(&mut random).ok()?;
    let [len_byte, bits @ ..] = random;
    let length = 16 + usize::from(len_byte % 17);
    let letters = bits.iter().flat_map(|b| [b & 15, b >> 4]).chain(std::iter::repeat(16));
    let text: Vec<u8> =
        letters.take(length).filter_map(|n| LETTERS.get(usize::from(n)).copied()).collect();
    let mut val = HeaderValue::from_bytes(&text).ok()?;
    val.set_sensitive(true);
    Some(val)
}

fn send_empty_status(respond: &mut SendResponse<Bytes>, status: StatusCode) {
    if let Ok(resp) = Response::builder().status(status).body(()) {
        let _ = respond.send_response(resp, true);
    }
}

/// 把未认证、认证失败或普通 HTTP/2 请求转给 `cover`；绝不回 407，回答不夹带代理专用的头。
async fn handle_cover_stream(
    req: Request<RecvStream>,
    mut respond: SendResponse<Bytes>,
    ctx: Arc<ConnCtx>,
) {
    let cover_req = match read_cover_request(req).await {
        Some(r) => r,
        None => {
            respond.send_reset(Reason::CANCEL);
            return;
        }
    };
    let Ok(mut resp) = ctx.cover.send(&ctx.dial, &cover_req).await else {
        respond.send_reset(Reason::CANCEL);
        return;
    };
    let Some(head) = build_cover_head(resp.status, &resp.headers) else {
        respond.send_reset(Reason::CANCEL);
        return;
    };
    let empty = resp.body.is_empty();
    let Ok(mut send) = respond.send_response(head, empty) else { return };
    if empty {
        return;
    }
    loop {
        match resp.body.next_chunk().await {
            Ok(Some(chunk)) => {
                if write_h2_chunk(&mut send, chunk).await.is_err() {
                    return;
                }
            }
            Ok(None) => {
                let _ = send.send_data(Bytes::new(), true);
                return;
            }
            Err(_) => {
                send.send_reset(Reason::CANCEL);
                return;
            }
        }
    }
}

async fn read_cover_request(req: Request<RecvStream>) -> Option<CoverRequest> {
    let method = req.method().as_str().as_bytes().to_vec();
    let is_connect = req.method() == Method::CONNECT;
    let target = if is_connect {
        req.uri()
            .authority()
            .map(|a| a.as_str().as_bytes().to_vec())
            .unwrap_or_else(|| b"/".to_vec())
    } else {
        req.uri()
            .path_and_query()
            .map(|p| p.as_str().as_bytes().to_vec())
            .unwrap_or_else(|| b"/".to_vec())
    };
    let host = req
        .uri()
        .authority()
        .map(|a| a.as_str().as_bytes().to_vec())
        .or_else(|| req.headers().get(HOST).map(|v| v.as_bytes().to_vec()));
    let headers: Vec<(Vec<u8>, Vec<u8>)> = req
        .headers()
        .iter()
        .map(|(k, v)| (k.as_str().as_bytes().to_vec(), v.as_bytes().to_vec()))
        .collect();

    let mut body = Vec::new();
    let mut recv = req.into_body();
    // 认证失败的 CONNECT 不会主动发 END_STREAM，不等待正文直接转给后备网站。
    if !is_connect && !recv.is_end_stream() {
        while let Some(chunk) = recv.data().await {
            let chunk = chunk.ok()?;
            let _ = recv.flow_control().release_capacity(chunk.len());
            if body.len().saturating_add(chunk.len()) > MAX_BYTES {
                return None;
            }
            body.extend_from_slice(&chunk);
        }
    }
    Some(CoverRequest { method, target, host, headers, body })
}

fn build_cover_head(status: u16, headers: &[(Box<str>, Vec<u8>)]) -> Option<Response<()>> {
    // 没登录的绝不回 407（Proxy Authentication Required）。
    let code =
        if status == 407 { StatusCode::NOT_FOUND } else { StatusCode::from_u16(status).ok()? };
    let mut resp = Response::builder().status(code).body(()).ok()?;
    let map = resp.headers_mut();
    for (name, val) in headers {
        if let (Ok(k), Ok(v)) =
            (HeaderName::from_bytes(name.as_bytes()), HeaderValue::from_bytes(val))
        {
            map.append(k, v);
        }
    }
    Some(resp)
}

async fn write_h2_chunk(send: &mut SendStream<Bytes>, mut chunk: Bytes) -> Result<(), ()> {
    while !chunk.is_empty() {
        let want = chunk.len().min(16 * 1024 - 9);
        send.reserve_capacity(want);
        let avail = poll_fn(|cx| {
            let c = send.capacity();
            if c > 0 {
                return std::task::Poll::Ready(Ok(c));
            }
            match send.poll_capacity(cx) {
                std::task::Poll::Ready(Some(Ok(n))) if n > 0 => std::task::Poll::Ready(Ok(n)),
                std::task::Poll::Ready(Some(Ok(_))) => std::task::Poll::Pending,
                std::task::Poll::Ready(_) => std::task::Poll::Ready(Err(())),
                std::task::Poll::Pending => std::task::Poll::Pending,
            }
        })
        .await?;
        let part = chunk.split_to(avail.min(want));
        send.send_data(part, false).map_err(|_| ())?;
    }
    Ok(())
}

/// 当访客 ALPN 选了 `http/1.1`（或没发 ALPN）时，直接透传给后备网站或回 404。
pub async fn serve_http1<S>(mut tls: S, permit: Permit, cover: &Cover, dial: &Arc<dyn Dial>)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    // 我们的协议只走 h2，走到这里的都是来逛网站的。
    let Some(permit) = permit.stay() else { return };
    match cover.dial_raw(dial).await {
        Ok(Some(mut upstream)) => {
            let _ = tokio::io::copy_bidirectional(&mut tls, &mut upstream).await;
        }
        Ok(None) => {
            if let Some((true, _permit)) = permit.listen(read_head(&mut tls)).await {
                let _ = tls
                    .write_all(
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await;
                let _ = tls.shutdown().await;
            }
        }
        Err(_) => {}
    }
}

/// 读完一份请求头。太长或者没说完就走的返回假。
async fn read_head<S: tokio::io::AsyncRead + Unpin>(tls: &mut S) -> bool {
    let (mut seen, mut chunk) = (Vec::new(), [0u8; 1024]);
    while !seen.windows(4).any(|w| w == b"\r\n\r\n") {
        let room = MAX_BYTES.saturating_sub(seen.len()).min(chunk.len());
        match tls.read(chunk.get_mut(..room).unwrap_or_default()).await {
            Ok(0) | Err(_) => return false,
            Ok(n) => seen.extend_from_slice(chunk.get(..n).unwrap_or_default()),
        }
    }
    true
}

pub fn fuzz_padding_header(data: &[u8]) {
    let mut headers = HeaderMap::new();
    if let Ok(val) = HeaderValue::from_bytes(data) {
        headers.insert(PADDING_REQ, val);
    }
    let _ = negotiate_padding(&headers);
}
