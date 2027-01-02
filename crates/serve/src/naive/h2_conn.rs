//! Naive 服务端怎么认人、认出来的 `CONNECT` 怎么办。
//!
//! 管：认证与填充协商、等目标连上再回 200。
//! 不管：连接的循环和网站（在 `site`）、单流读写（在 `stream`）。

use std::sync::Arc;

use bytes::Bytes;
use h2::server::SendResponse;
use h2::{Reason, RecvStream, SendStream};
use http::header::{HeaderName, HeaderValue, PROXY_AUTHORIZATION};
use http::{HeaderMap, Method, Request, Response, StatusCode};
use line::Dial;
use line::parts::naive::padding::Mode;
use model::Dest;
use pool::Stream;
use tokio::sync::oneshot;

use super::AuthTable;
use super::stream::NaiveServerStream;
use crate::cover::Cover;
use crate::guests::Guests;
use crate::site::{Host, send_empty_status};
use crate::{Answer, Arrival, Inbox};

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

impl Host for ConnCtx {
    type Guest = usize;

    fn know(&self, request: &Request<RecvStream>) -> Option<usize> {
        authed_connect(request, &self.auth)
    }

    async fn serve(
        self: Arc<Self>,
        user: usize,
        request: Request<RecvStream>,
        respond: SendResponse<Bytes>,
    ) {
        handle_connect(request, respond, user, self).await;
    }

    fn endless(&self, request: &Request<RecvStream>) -> bool {
        request.method() == Method::CONNECT
    }

    fn site(&self) -> (&Cover, &Arc<dyn Dial>) {
        (&self.cover, &self.dial)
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

pub fn fuzz_padding_header(data: &[u8]) {
    let mut headers = HeaderMap::new();
    if let Ok(val) = HeaderValue::from_bytes(data) {
        headers.insert(PADDING_REQ, val);
    }
    let _ = negotiate_padding(&headers);
}
