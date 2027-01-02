//! 一个普通的 HTTPS 网站，代理藏在它后面：NaiveProxy 和 2Simple 共用。
//!
//! 管：HTTP/2 连接的循环、名额和时限、没认出来的请求转给 `cover`、HTTP/1.1 网页。
//! 不管：TLS 握手、怎么认人、认出来以后怎么办（各协议实现 `Host`）。

use std::future::poll_fn;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use h2::server::{Builder, Connection, SendResponse};
use h2::{Reason, RecvStream, SendStream};
use http::header::{HOST, HeaderName, HeaderValue};
use http::{Method, Request, Response, StatusCode};
use line::Dial;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::task::JoinSet;
use tokio::time::timeout;

use crate::cover::{Cover, CoverRequest};
use crate::gate::{MAX_BYTES, Permit};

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

/// 逛网站的人手上一条请求都没有了，再留这么久。和 Caddy 的默认值一样。
const IDLE: Duration = Duration::from_secs(300);
/// 该多给的一时放不开，隔这么久再试。
const AGAIN: Duration = Duration::from_millis(50);

/// 挂在网站后面的代理：哪些请求是自己人的、怎么办。别的都交给网站。
pub trait Host: Send + Sync + 'static {
    /// 认出来以后要记的。
    type Guest: Send + 'static;

    fn know(&self, request: &Request<RecvStream>) -> Option<Self::Guest>;

    fn serve(
        self: Arc<Self>,
        guest: Self::Guest,
        request: Request<RecvStream>,
        respond: SendResponse<Bytes>,
    ) -> impl Future<Output = ()> + Send;

    /// 是不是自己人会发的那种请求，只是凭证不对。它的正文不会有说完的时候，不能等。
    fn endless(&self, request: &Request<RecvStream>) -> bool;

    fn site(&self) -> (&Cover, &Arc<dyn Dial>);

    /// 认出自己人以后，可以多给一些的在这里放开。返回假就是现在还放不开，过一会儿再来。
    fn welcome<S: AsyncRead + AsyncWrite + Unpin>(&self, conn: &mut Connection<S, Bytes>) -> bool {
        let _ = conn;
        true
    }
}

/// 驱动一条协商成 `h2` 的连接。每条流独立派生到局部 `JoinSet`，连接丢掉时全部取消。
///
/// 过了 `patience` 还没登录，或者来要网页的，当成逛网站的人：换一份名额接着伺候，不赶人。
pub async fn serve_h2<S, H>(io: S, permit: Permit, patience: Duration, host: Arc<H>)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    H: Host,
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
    let mut welcomed = true;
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
        } else if welcomed {
            conn.accept().await
        } else {
            let Ok(item) = timeout(AGAIN, conn.accept()).await else {
                welcomed = host.welcome(&mut conn);
                continue;
            };
            item
        };
        let Some(Ok((req, respond))) = next else { break };
        if let Some(guest) = host.know(&req) {
            if permit.take().is_some() {
                welcomed = host.welcome(&mut conn);
            }
            streams.spawn(host.clone().serve(guest, req, respond));
            continue;
        }
        if let Some(waiting) = permit.take() {
            permit = waiting.stay();
            if permit.is_none() {
                break;
            }
            wait = IDLE;
        }
        streams.spawn(handle_cover_stream(req, respond, host.clone()));
    }
}

pub fn send_empty_status(respond: &mut SendResponse<Bytes>, status: StatusCode) {
    if let Ok(resp) = Response::builder().status(status).body(()) {
        let _ = respond.send_response(resp, true);
    }
}

/// 把未认证、认证失败或普通 HTTP/2 请求转给 `cover`；绝不回 407，回答不夹带代理专用的头。
async fn handle_cover_stream<H: Host>(
    req: Request<RecvStream>,
    mut respond: SendResponse<Bytes>,
    host: Arc<H>,
) {
    let (cover, dial) = host.site();
    if cover.is_empty() {
        send_empty_status(&mut respond, StatusCode::NOT_FOUND);
        return;
    }
    let endless = host.endless(&req);
    let cover_req = match read_cover_request(req, endless).await {
        Some(r) => r,
        None => {
            respond.send_reset(Reason::CANCEL);
            return;
        }
    };
    let Ok(mut resp) = cover.send(dial, &cover_req).await else {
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

async fn read_cover_request(req: Request<RecvStream>, endless: bool) -> Option<CoverRequest> {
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
    if !endless && !recv.is_end_stream() {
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
    S: AsyncRead + AsyncWrite + Unpin,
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
async fn read_head<S: AsyncRead + Unpin>(tls: &mut S) -> bool {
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
