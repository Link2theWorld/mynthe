//! HY2 服务端的最小 HTTP/3（RFC 9114）与静态 QPACK（RFC 9204）读写。
//!
//! 管：开服务端控制流、吞掉客户端单向控制/QPACK 流（兼容客户端心跳 `NUDGE`）、
//! 读客户端请求（受 32 KB 未认证上限约束）、编码登录成功 233 回应、把未登录请求转给 `cover`。
//! 不管：密码核对、QUIC 传输配置、代理流转发。

use std::sync::{Arc, LazyLock};

use hello::wire::{Put, Reader};
use line::Dial;
use line::parts::hy2::wire::{number, padding, put_number, put_sized};
use quinn::{Connection, RecvStream, SendStream, VarInt};

use tokio::task::JoinSet;

use crate::cover::{Cover, CoverRequest};
use crate::gate::MAX_BYTES;

/// RFC 9114 第 7.2 节帧编号。
const FRAME_DATA: u64 = 0x00;
const FRAME_HEADERS: u64 = 0x01;
const FRAME_SETTINGS: u64 = 0x04;

/// RFC 9114 第 6.2 节单向流种类。
const UNI_CONTROL: u64 = 0x00;
const UNI_QPACK_ENC: u64 = 0x02;
const UNI_QPACK_DEC: u64 = 0x03;

/// RFC 9114 第 8.1 节错误码：控制流被关、请求被取消。
const H3_CLOSED_CRITICAL: u32 = 0x104;
const H3_REQUEST_CANCELLED: u32 = 0x10c;
const H3_STREAM_CREATION: u32 = 0x10b;

/// 单次控制帧最大允许字节数，防止恶意大帧耗尽内存。
const MAX_CTRL_FRAME: usize = 16 << 10;
/// 请求里最多允许多少条头。
const MAX_HEADERS: usize = 128;

/// 读出来的 HTTP/3 请求。
#[derive(Debug, Default, PartialEq, Eq)]
pub struct H3Request {
    pub method: Vec<u8>,
    pub path: Vec<u8>,
    pub authority: Vec<u8>,
    pub scheme: Vec<u8>,
    pub headers: Vec<(Vec<u8>, Vec<u8>)>,
    pub body: Vec<u8>,
}

impl H3Request {
    /// 取出第一个同名请求头（按小写比较）。
    pub fn header(&self, name: &[u8]) -> Option<&[u8]> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_slice())
    }

    /// 是不是 HY2 协议规定的登录请求：`POST https://hysteria/auth`。
    pub fn is_hy2_auth(&self) -> bool {
        let host = if self.authority.is_empty() {
            self.header(b"host").unwrap_or(&[])
        } else {
            self.authority.as_slice()
        };
        self.method == b"POST" && self.path == b"/auth" && host.eq_ignore_ascii_case(b"hysteria")
    }

    /// 客户端报的最大接收速率（字节每秒）；没写或写错视为 0（服务端走 BBR）。
    pub fn cc_rx(&self) -> u64 {
        self.header(b"hysteria-cc-rx")
            .and_then(|v| std::str::from_utf8(v).ok())
            .and_then(|s| s.parse().ok())
            .unwrap_or(0)
    }
}

/// 打开服务端单向 HTTP/3 控制流并发送空 SETTINGS（声明不用动态 QPACK 表，RFC 9204 第 5 节）。
/// 返回的 `SendStream` 必须在整条连接存活期间一直握着，关掉会触发 H3_CLOSED_CRITICAL_STREAM。
pub async fn open_control(quic: &Connection) -> Result<SendStream, ()> {
    let mut control = quic.open_uni().await.map_err(|_| ())?;
    control.write_all(&[UNI_CONTROL as u8, FRAME_SETTINGS as u8, 0]).await.map_err(|_| ())?;
    Ok(control)
}

/// 持续收完客户端开的单向流（控制流、QPACK 编解码流）。本任务取消时所有子任务一并中止。
pub async fn drain_uni(quic: Connection) {
    let mut seen_control = false;
    let mut readers = JoinSet::new();
    while let Ok(mut recv) = quic.accept_uni().await {
        while readers.try_join_next().is_some() {}
        let Some(kind) = read_varint(&mut recv).await else { continue };
        match kind {
            UNI_CONTROL => {
                if seen_control {
                    quic.close(VarInt::from_u32(H3_STREAM_CREATION), b"");
                    return;
                }
                seen_control = true;
                let conn = quic.clone();
                readers.spawn(async move {
                    if !read_control_stream(recv).await {
                        conn.close(VarInt::from_u32(H3_CLOSED_CRITICAL), b"");
                    }
                });
            }
            UNI_QPACK_ENC | UNI_QPACK_DEC => {
                // 不启用动态表，但客户端可能照规矩开着这两条单向流，安静放着即可。
                readers.spawn(async move {
                    let mut sink = [0u8; 256];
                    while let Ok(Some(_)) = recv.read(&mut sink).await {}
                });
            }
            _ => {
                let _ = recv.stop(VarInt::from_u32(H3_STREAM_CREATION));
            }
        }
    }
}

/// 读控制流里的帧：跳过 SETTINGS 和保留/GREASE 帧（包括客户端用来探活的 0x21）。
async fn read_control_stream(mut recv: RecvStream) -> bool {
    let mut first = true;
    loop {
        let Some(kind) = read_varint(&mut recv).await else { return false };
        let Some(len) = read_varint(&mut recv).await else { return false };
        if first && kind != FRAME_SETTINGS {
            return false;
        }
        first = false;
        let Ok(len) = usize::try_from(len) else { return false };
        if len > MAX_CTRL_FRAME {
            return false;
        }
        let mut left = len;
        let mut discard = [0u8; 512];
        while left > 0 {
            let want = left.min(discard.len());
            let Some(slice) = discard.get_mut(..want) else { return false };
            match recv.read(slice).await {
                Ok(Some(n)) if n > 0 => left -= n,
                _ => return false,
            }
        }
    }
}

async fn read_varint(recv: &mut RecvStream) -> Option<u64> {
    let mut first = [0u8; 1];
    recv.read_exact(&mut first).await.ok()?;
    let extra = (1usize << (first[0] >> 6)) - 1;
    let mut rest = [0u8; 7];
    let tail = rest.get_mut(..extra)?;
    if extra > 0 {
        recv.read_exact(tail).await.ok()?;
    }
    Some(tail.iter().fold(u64::from(first[0] & 0x3f), |n, b| (n << 8) | u64::from(*b)))
}

/// 从客户端双工流读出一条完整 HTTP/3 请求，总字节数不超过 `MAX_BYTES`。
pub async fn read_request(recv: &mut RecvStream) -> Option<H3Request> {
    let mut raw = Vec::new();
    let mut buf = [0u8; 2048];
    loop {
        let room = MAX_BYTES.saturating_sub(raw.len());
        let cap = room.min(buf.len());
        let slice = buf.get_mut(..cap)?;
        if slice.is_empty() {
            // 再试着看是不是已经到流末尾，还有多余字节就拒绝。
            let mut one = [0u8; 1];
            return match recv.read(&mut one).await {
                Ok(None) => parse_request(&raw),
                _ => None,
            };
        }
        match recv.read(slice).await {
            Ok(Some(n)) => raw.extend_from_slice(slice.get(..n)?),
            Ok(None) => return parse_request(&raw),
            Err(_) => return None,
        }
    }
}

/// 把收到的整段 HTTP/3 请求流解析成 `H3Request`。
pub fn parse_request(data: &[u8]) -> Option<H3Request> {
    let mut r = Reader::new(data);
    let mut req = H3Request::default();
    let mut got_headers = false;
    while !r.is_empty() {
        let kind = number(&mut r)?;
        let len = usize::try_from(number(&mut r)?).ok()?;
        let body = r.take(len)?;
        match kind {
            FRAME_HEADERS => {
                if !got_headers {
                    decode_headers(body, &mut req)?;
                    got_headers = true;
                }
            }
            FRAME_DATA => {
                if !got_headers {
                    return None;
                }
                req.body.extend_from_slice(body);
            }
            _ => {}
        }
    }
    (got_headers && !req.method.is_empty()).then_some(req)
}

/// 编码 HY2 登录成功回应（状态码 233，携带 UDP 开关、下行限速和随机填充）。
pub fn encode_auth_ok(down_bytes: u64) -> Option<Vec<u8>> {
    let pad = padding(256, 2048).ok()?;
    let down = down_bytes.to_string();
    let headers = [
        ("hysteria-udp".into(), b"true".to_vec()),
        ("hysteria-cc-rx".into(), down.into_bytes()),
        ("hysteria-padding".into(), pad),
    ];
    Some(encode_response_headers(233, &headers))
}

/// 编码 HTTP/3 响应头帧（不依赖动态表，RFC 9204 第 4.5 节）。
pub fn encode_response_headers(status: u16, headers: &[(Box<str>, Vec<u8>)]) -> Vec<u8> {
    let mut block = Vec::with_capacity(256);
    block.bytes(&[0, 0]);
    if let Some(index) = static_status_index(status) {
        put_int(&mut block, 0xc0, 6, index);
    } else {
        // 静态表第 24 项的名字是 `:status`，用静态名引用的字面量写出自定义状态码（如 233）。
        put_int(&mut block, 0x50, 4, 24);
        let text = status.to_string();
        put_text(&mut block, 0, 7, text.as_bytes());
    }
    for (name, value) in headers {
        put_text(&mut block, 0x20, 3, name.as_bytes());
        put_text(&mut block, 0, 7, value);
    }
    let mut out = Vec::with_capacity(block.len() + 8);
    put_number(&mut out, FRAME_HEADERS);
    put_sized(&mut out, &block);
    out
}

/// 编码一个 HTTP/3 DATA 帧。
pub fn encode_data_frame(chunk: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(chunk.len() + 8);
    put_number(&mut out, FRAME_DATA);
    put_sized(&mut out, chunk);
    out
}

/// 把一条未登录的 HTTP/3 请求转给后备网站（不配置时回 404），流式写回并保留断开语义。
pub async fn serve_cover(
    mut send: SendStream,
    req: H3Request,
    cover: &Cover,
    dial: &Arc<dyn Dial>,
) {
    let target = if req.path.is_empty() { b"/".to_vec() } else { req.path };
    let host = (!req.authority.is_empty()).then_some(req.authority);
    let cover_req =
        CoverRequest { method: req.method, target, host, headers: req.headers, body: req.body };
    let Ok(mut resp) = cover.send(dial, &cover_req).await else {
        let _ = send.reset(VarInt::from_u32(H3_REQUEST_CANCELLED));
        return;
    };
    let head = encode_response_headers(resp.status, &resp.headers);
    if send.write_all(&head).await.is_err() {
        return;
    }
    loop {
        match resp.body.next_chunk().await {
            Ok(Some(chunk)) => {
                let frame = encode_data_frame(&chunk);
                if send.write_all(&frame).await.is_err() {
                    return;
                }
            }
            Ok(None) => {
                let _ = send.finish();
                return;
            }
            Err(_) => {
                let _ = send.reset(VarInt::from_u32(H3_REQUEST_CANCELLED));
                return;
            }
        }
    }
}

/// 这条请求看不懂，或者等不到它说完：只放弃这一条，别的照常。
pub fn refuse(mut send: SendStream, mut recv: RecvStream) {
    let _ = send.reset(VarInt::from_u32(H3_REQUEST_CANCELLED));
    let _ = recv.stop(VarInt::from_u32(H3_REQUEST_CANCELLED));
}

fn static_status_index(status: u16) -> Option<usize> {
    match status {
        103 => Some(24),
        200 => Some(25),
        304 => Some(26),
        404 => Some(27),
        503 => Some(28),
        100 => Some(63),
        204 => Some(64),
        206 => Some(65),
        302 => Some(66),
        400 => Some(67),
        403 => Some(68),
        421 => Some(69),
        425 => Some(70),
        500 => Some(71),
        _ => None,
    }
}

/// 解码静态 QPACK 字段块（RFC 9204 第 4.5 节）。动态表容量为 0，所以前缀必须为 `[0, 0]`。
fn decode_headers(block: &[u8], out: &mut H3Request) -> Option<()> {
    let mut r = Reader::new(block);
    if r.array()? != [0, 0] {
        return None;
    }
    let mut count = 0usize;
    while let Some(first) = r.u8() {
        count += 1;
        if count > MAX_HEADERS {
            return None;
        }
        let (name, value) = match first {
            // 静态表完整索引（1 T=1 Index(6+)）
            0xc0.. => {
                let (k, v) = STATIC_TABLE.get(integer(&mut r, first, 6)?)?;
                (k.as_bytes().to_vec(), v.as_bytes().to_vec())
            }
            // 静态表名 + 字面值（0 1 N T=1 NameIdx(4+)）
            0x50..=0x5f | 0x70..=0x7f => {
                let (k, _) = STATIC_TABLE.get(integer(&mut r, first, 4)?)?;
                let v = read_text(&mut r, 7)?;
                (k.as_bytes().to_vec(), v)
            }
            // 字面名 + 字面值（0 0 1 N H NameLen(3+)）
            0x20..=0x3f => {
                let len = integer(&mut r, first, 3)?;
                let k = plain(r.take(len)?, first & 0x08 != 0)?;
                let v = read_text(&mut r, 7)?;
                (k, v)
            }
            _ => return None,
        };
        record_field(out, name, value);
    }
    Some(())
}

fn record_field(out: &mut H3Request, name: Vec<u8>, value: Vec<u8>) {
    match name.as_slice() {
        b":method" => out.method = value,
        b":path" => out.path = value,
        b":authority" => out.authority = value,
        b":scheme" => out.scheme = value,
        _ if name.starts_with(b":") => {}
        _ => out.headers.push((name, value)),
    }
}

fn integer(r: &mut Reader<'_>, first: u8, bits: u32) -> Option<usize> {
    let full = (1 << bits) - 1;
    let mut value = usize::from(first) & full;
    if value == full {
        for shift in [0, 7, 14] {
            let next = usize::from(r.u8()?);
            value += (next & 0x7f) << shift;
            if next < 0x80 {
                return Some(value);
            }
        }
        return None;
    }
    Some(value)
}

fn put_int(out: &mut Vec<u8>, first: u8, bits: u32, value: usize) {
    let full = (1 << bits) - 1;
    if value < full {
        out.push(first | value as u8);
    } else {
        out.push(first | full as u8);
        let mut rest = value - full;
        while rest >= 0x80 {
            out.push(rest as u8 | 0x80);
            rest >>= 7;
        }
        out.push(rest as u8);
    }
}

fn put_text(out: &mut Vec<u8>, first: u8, bits: u32, text: &[u8]) {
    put_int(out, first, bits, text.len());
    out.bytes(text);
}

fn read_text(r: &mut Reader<'_>, bits: u32) -> Option<Vec<u8>> {
    let first = r.u8()?;
    let len = integer(r, first, bits)?;
    plain(r.take(len)?, (first >> bits) & 1 == 1)
}

fn plain(raw: &[u8], packed: bool) -> Option<Vec<u8>> {
    if packed { unpack(raw) } else { Some(raw.to_vec()) }
}

/// RFC 7541 附录 B 霍夫曼编码位长表（最后一个为 EOS）。
const HUFFMAN_LEN: [u8; 257] = [
    13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 30, 28,
    28, 28, 28, 28, 28, 28, 28, 28, 6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6, //
    5, 5, 5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10, 13, 6, 7, 7, 7, 7, 7, 7, //
    7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6, //
    15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6, 6, 5, 6, 7, 6, 5, 5, 6, 7, 7, //
    7, 7, 7, 15, 11, 14, 13, 28, 20, 22, 20, 20, 22, 22, 22, 23, 22, 23, 23, 23, 23, 23, 24, 23,
    24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24, 22, 21, 20, 22, 22, 23, 23, 21,
    23, 22, 22, 24, 21, 22, 23, 23, 21, 21, 22, 21, 23, 22, 23, 23, 20, 22, 22, 22, 23, 22, 22, 23,
    26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25, 19, 21, 26, 27, 27, 26, 27, 24,
    21, 21, 26, 26, 28, 27, 27, 27, 20, 24, 20, 21, 22, 21, 21, 23, 22, 22, 25, 25, 24, 24, 26, 23,
    26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26, 30,
];

static HUFFMAN: LazyLock<Vec<(u32, Vec<usize>)>> = LazyLock::new(|| {
    let mut next = 0u32;
    (1..=30)
        .map(|bits| {
            let bytes: Vec<usize> = HUFFMAN_LEN
                .iter()
                .enumerate()
                .filter(|(_, l)| **l == bits)
                .map(|(b, _)| b)
                .collect();
            next *= 2;
            let first = next;
            next += bytes.len() as u32;
            (first, bytes)
        })
        .collect()
});

/// 解码霍夫曼压缩文字（RFC 7541 第 5.2 节）。
fn unpack(data: &[u8]) -> Option<Vec<u8>> {
    let (mut out, mut code, mut bits) = (Vec::new(), 0u32, 0usize);
    for at in 0..data.len() * 8 {
        code = (code << 1) | u32::from((data.get(at / 8)? >> (7 - at % 8)) & 1);
        let (first, bytes) = HUFFMAN.get(bits)?;
        bits += 1;
        if let Some(byte) = code.checked_sub(*first).and_then(|n| bytes.get(n as usize)) {
            out.push(u8::try_from(*byte).ok()?);
            (code, bits) = (0, 0);
        }
    }
    (bits < 8 && code + 1 == (1 << bits)).then_some(out)
}

/// RFC 9204 附录 A 静态表（共 99 项，0 到 98）。
const STATIC_TABLE: [(&str, &str); 99] = [
    (":authority", ""),
    (":path", "/"),
    ("age", "0"),
    ("content-disposition", ""),
    ("content-length", "0"),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("referer", ""),
    ("set-cookie", ""),
    (":method", "CONNECT"),
    (":method", "DELETE"),
    (":method", "GET"),
    (":method", "HEAD"),
    (":method", "OPTIONS"),
    (":method", "POST"),
    (":method", "PUT"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "103"),
    (":status", "200"),
    (":status", "304"),
    (":status", "404"),
    (":status", "503"),
    ("accept", "*/*"),
    ("accept", "application/dns-message"),
    ("accept-encoding", "gzip, deflate, br"),
    ("accept-ranges", "bytes"),
    ("access-control-allow-headers", "cache-control"),
    ("access-control-allow-headers", "content-type"),
    ("access-control-allow-origin", "*"),
    ("cache-control", "max-age=0"),
    ("cache-control", "max-age=2592000"),
    ("cache-control", "max-age=604800"),
    ("cache-control", "no-cache"),
    ("cache-control", "no-store"),
    ("cache-control", "public, max-age=31536000"),
    ("content-encoding", "br"),
    ("content-encoding", "gzip"),
    ("content-type", "application/dns-message"),
    ("content-type", "application/javascript"),
    ("content-type", "application/json"),
    ("content-type", "application/x-www-form-urlencoded"),
    ("content-type", "image/gif"),
    ("content-type", "image/jpeg"),
    ("content-type", "image/png"),
    ("content-type", "text/css"),
    ("content-type", "text/html; charset=utf-8"),
    ("content-type", "text/plain"),
    ("content-type", "text/plain;charset=utf-8"),
    ("range", "bytes=0-"),
    ("strict-transport-security", "max-age=31536000"),
    ("strict-transport-security", "max-age=31536000; includesubdomains"),
    ("strict-transport-security", "max-age=31536000; includesubdomains; preload"),
    ("vary", "accept-encoding"),
    ("vary", "origin"),
    ("x-content-type-options", "nosniff"),
    ("x-xss-protection", "1; mode=block"),
    (":status", "100"),
    (":status", "204"),
    (":status", "206"),
    (":status", "302"),
    (":status", "400"),
    (":status", "403"),
    (":status", "421"),
    (":status", "425"),
    (":status", "500"),
    ("accept-language", ""),
    ("access-control-allow-credentials", "FALSE"),
    ("access-control-allow-credentials", "TRUE"),
    ("access-control-allow-headers", "*"),
    ("access-control-allow-methods", "get"),
    ("access-control-allow-methods", "get, post, options"),
    ("access-control-allow-methods", "options"),
    ("access-control-expose-headers", "content-length"),
    ("access-control-request-headers", "content-type"),
    ("access-control-request-method", "get"),
    ("access-control-request-method", "post"),
    ("alt-svc", "clear"),
    ("authorization", ""),
    ("content-security-policy", "script-src 'none'; object-src 'none'; base-uri 'none'"),
    ("early-data", "1"),
    ("expect-ct", ""),
    ("forwarded", ""),
    ("if-range", ""),
    ("origin", ""),
    ("purpose", "prefetch"),
    ("server", ""),
    ("timing-allow-origin", "*"),
    ("upgrade-insecure-requests", "1"),
    ("user-agent", ""),
    ("x-forwarded-for", ""),
    ("x-frame-options", "deny"),
    ("x-frame-options", "sameorigin"),
];

pub fn fuzz(data: &[u8]) {
    let _ = parse_request(data);
    let mut req = H3Request::default();
    let _ = decode_headers(data, &mut req);
    let _ = unpack(data);
}
