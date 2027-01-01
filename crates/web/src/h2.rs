//! HTTP/2 连接：用 `h2` 零件并行发请求，后台任务随连接丢弃而停。
//!
//! 管：HTTP/2 握手、请求发送、流控上传正文、限长接收回应、连接存活状态。
//! 不管：TLS 握手、跳转、解压、cookie。

use std::future::poll_fn;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use bytes::Bytes;
use h2::client::{Builder, SendRequest};
use hello::browser::SslStream;
use http::header::{CONTENT_LENGTH, HeaderName, HeaderValue};
use http::{Method, Request, Uri};
use pool::Stream;
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::{Answer, Ask, WebError, authority_header, needs_content_length};

/// 单条流的初始接收窗口。
const STREAM_WINDOW: u32 = 256 << 10;
/// 整条连接的初始接收窗口。
const CONNECTION_WINDOW: u32 = 1 << 20;
/// 回应头上限（RFC 9113 第 6.5.2 节）。
const MAX_HEADER_LIST: u32 = 32 << 10;
/// 回应头最多允许多少项。
const MAX_HEADERS: usize = 64;

/// HTTP/2 里禁止出现的逐跳头（RFC 9113 第 8.2.2 节）。
const FORBIDDEN: [&str; 5] =
    ["connection", "keep-alive", "proxy-connection", "transfer-encoding", "upgrade"];

pub(crate) struct Conn2 {
    send: SendRequest<Bytes>,
    alive: Arc<AtomicBool>,
    task: JoinHandle<()>,
}

impl Drop for Conn2 {
    fn drop(&mut self) {
        self.alive.store(false, Ordering::Release);
        self.task.abort();
    }
}

impl Conn2 {
    pub(crate) async fn open(tls: SslStream<Stream>) -> Result<Self, WebError> {
        let (send, conn) = Builder::new()
            .enable_push(false)
            .initial_window_size(STREAM_WINDOW)
            .initial_connection_window_size(CONNECTION_WINDOW)
            .max_header_list_size(MAX_HEADER_LIST)
            .handshake::<_, Bytes>(tls)
            .await
            .map_err(h2_err)?;
        let alive = Arc::new(AtomicBool::new(true));
        let flag = alive.clone();
        let task = tokio::spawn(async move {
            let _ = conn.await;
            flag.store(false, Ordering::Release);
        });
        Ok(Self { send, alive, task })
    }

    pub(crate) fn alive(&self) -> bool {
        self.alive.load(Ordering::Acquire) && !self.task.is_finished()
    }

    pub(crate) async fn send(&self, ask: &Ask<'_>) -> Result<Answer, WebError> {
        if !self.alive() {
            return Err(WebError::Closed);
        }
        let req = build_request(ask)?;
        let began = Instant::now();
        let mut ready = self.send.clone().ready().await.map_err(|e| self.mark_err(e))?;
        let end = ask.body.is_empty();
        let (resp_fut, mut send_body) =
            ready.send_request(req, end).map_err(|e| self.mark_err(e))?;
        if !end {
            self.upload_body(&mut send_body, ask.body.clone()).await?;
        }

        let response = resp_fut.await.map_err(|e| self.mark_err(e))?;
        let waited = began.elapsed();
        let status = response.status().as_u16();
        let head = response.headers();
        if head.len() > MAX_HEADERS {
            return Err(WebError::Protocol("回应头太多"));
        }
        let is_head = ask.method.eq_ignore_ascii_case("HEAD");
        if !is_head && !ask.clip {
            for val in head.get_all(CONTENT_LENGTH) {
                if let Ok(text) = val.to_str()
                    && let Ok(len) = text.trim().parse::<u64>()
                    && len > ask.most as u64
                {
                    return Err(WebError::TooBig);
                }
            }
        }

        let mut headers = Vec::with_capacity(head.len());
        for (name, value) in head {
            headers.push((name.as_str().into(), value.as_bytes().into()));
        }

        let mut stream = response.into_body();
        let mut body = Vec::new();
        while let Some(chunk) = stream.data().await {
            let chunk = chunk.map_err(|e| self.mark_err(e))?;
            let room = ask.most.saturating_sub(body.len());
            if chunk.len() > room {
                if !ask.clip {
                    return Err(WebError::TooBig);
                }
                body.extend_from_slice(chunk.get(..room).unwrap_or(&chunk));
                break;
            }
            if !chunk.is_empty() {
                body.extend_from_slice(&chunk);
                let _ = stream.flow_control().release_capacity(chunk.len());
            }
        }
        Ok(Answer { status, headers, body: body.into(), waited })
    }

    fn mark_err(&self, e: h2::Error) -> WebError {
        if e.is_io() || e.is_go_away() {
            self.alive.store(false, Ordering::Release);
        }
        h2_err(e)
    }

    async fn upload_body(
        &self,
        send: &mut h2::SendStream<Bytes>,
        mut left: Bytes,
    ) -> Result<(), WebError> {
        while !left.is_empty() {
            send.reserve_capacity(left.len());
            let cap = match poll_fn(|cx| send.poll_capacity(cx)).await {
                Some(Ok(n)) => n,
                Some(Err(e)) => return Err(self.mark_err(e)),
                None => return Err(WebError::Closed),
            };
            if cap == 0 {
                continue;
            }
            let take = cap.min(left.len());
            let chunk = left.split_to(take);
            send.send_data(chunk, left.is_empty()).map_err(|e| self.mark_err(e))?;
        }
        Ok(())
    }
}

fn build_request(ask: &Ask<'_>) -> Result<Request<()>, WebError> {
    let method = Method::from_bytes(ask.method.as_bytes())
        .map_err(|_| WebError::Protocol("请求方法不对"))?;
    let uri = Uri::builder()
        .scheme(if ask.url.tls { "https" } else { "http" })
        .authority(authority_header(ask.url))
        .path_and_query(&*ask.url.path)
        .build()
        .map_err(|_| WebError::Url)?;
    let mut builder = Request::builder().method(method).uri(uri);
    for (name, value) in ask.headers {
        let lower = name.to_ascii_lowercase();
        if lower == "host" || lower == "content-length" {
            continue;
        }
        if FORBIDDEN.contains(&lower.as_str()) {
            return Err(WebError::Protocol("请求头不合规矩"));
        }
        let header_name = HeaderName::from_bytes(lower.as_bytes())
            .map_err(|_| WebError::Protocol("请求头不对"))?;
        let header_value =
            HeaderValue::from_str(value).map_err(|_| WebError::Protocol("请求头不对"))?;
        builder = builder.header(header_name, header_value);
    }
    if needs_content_length(ask) {
        builder = builder.header(CONTENT_LENGTH, ask.body.len());
    }
    builder.body(()).map_err(|_| WebError::Protocol("拼不出请求"))
}

fn h2_err(e: h2::Error) -> WebError {
    if e.is_io() || e.is_reset() || e.is_go_away() {
        WebError::Closed
    } else {
        WebError::Protocol("HTTP/2 报文不对")
    }
}
