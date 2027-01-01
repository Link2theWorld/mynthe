//! HY2 服务端的 TCP 代理流：读客户端的 `0x401` 请求头、按 `Answer` 写回应、双向透传。
//!
//! 管：请求头解析、回应编码、零空闲缓冲的 `Duplex` 包装与背压透传。
//! 不管：登录认证、访客连接数限制、目标拨号。

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use bytes::{Buf, Bytes};
use hello::wire::{Put, Reader};
use line::parts::hy2::wire::{number, padding, put_sized};
use model::Dest;
use quinn::{RecvStream, SendStream, VarInt};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::oneshot;

/// HY2 协议说明规定的 TCP 代理请求帧编号。
const CONNECT: u64 = 0x401;
/// 协议说明和官方服务端里的上限。
const MAX_ADDRESS: usize = 2048;
const MAX_PADDING: usize = 4096;
/// 一条完整请求头的最大字节数（帧类型 + 长度 + 地址 + 长度 + 填充）。
const MAX_REQUEST_HEAD: usize = 16 + MAX_ADDRESS + MAX_PADDING;

/// 解析出来的 TCP 代理请求。
pub struct TcpRequest {
    pub dest: Dest,
    /// 请求头占了多少字节，后面紧跟着的就是客户端发往目标的第一批数据。
    pub consumed: usize,
}

/// 尝试从缓冲中解析 HY2 的 `0x401` 请求头。
/// 返回 `Ok(None)` 表示还没收齐；返回 `Err(())` 表示格式非法或超长。
pub fn parse_request(data: &[u8]) -> Result<Option<TcpRequest>, ()> {
    let mut r = Reader::new(data);
    let Some(frame) = number(&mut r) else { return Ok(None) };
    if frame != CONNECT {
        return Err(());
    }
    let Some(addr_len) = number(&mut r) else { return Ok(None) };
    let addr_len = usize::try_from(addr_len).ok().filter(|n| *n <= MAX_ADDRESS).ok_or(())?;
    let Some(addr_bytes) = r.take(addr_len) else { return Ok(None) };
    let addr_str = std::str::from_utf8(addr_bytes).map_err(|_| ())?;
    let dest = Dest::parse(addr_str).map_err(|_| ())?;

    let Some(pad_len) = number(&mut r) else { return Ok(None) };
    let pad_len = usize::try_from(pad_len).ok().filter(|n| *n <= MAX_PADDING).ok_or(())?;
    if r.take(pad_len).is_none() {
        return Ok(None);
    }
    let consumed = data.len() - r.rest().len();
    Ok(Some(TcpRequest { dest, consumed }))
}

/// 从客户端 QUIC 双向流里读出目标地址和紧跟其后的第一批载荷。
pub async fn read_request(recv: &mut RecvStream) -> Option<(Dest, Bytes)> {
    let mut seen = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        if let Some(req) = parse_request(&seen).ok()? {
            let early = if req.consumed < seen.len() {
                Bytes::from(seen).split_off(req.consumed)
            } else {
                Bytes::new()
            };
            return Some((req.dest, early));
        }
        if seen.len() >= MAX_REQUEST_HEAD {
            return None;
        }
        let room = (MAX_REQUEST_HEAD - seen.len()).min(chunk.len());
        let slice = chunk.get_mut(..room)?;
        match recv.read(slice).await {
            Ok(Some(n)) if n > 0 => seen.extend_from_slice(slice.get(..n)?),
            _ => return None,
        }
    }
}

/// 编码 HY2 的 TCP 回应头（状态码 0x00 成功 / 0x01 失败 + 简短无敏感信息提示 + 随机填充）。
pub fn encode_reply(ok: bool) -> Option<Vec<u8>> {
    let pad = padding(64, 512).ok()?;
    let msg: &[u8] = if ok { b"" } else { b"connect failed" };
    let mut out = Vec::with_capacity(16 + msg.len() + pad.len());
    out.u8(if ok { 0 } else { 1 });
    put_sized(&mut out, msg);
    put_sized(&mut out, &pad);
    Some(out)
}

enum SendHalf {
    /// 正在等 `Answer` 把回应头写完再交接 `SendStream`。
    Pending(oneshot::Receiver<SendStream>),
    Open(SendStream),
    Closed,
}

/// 交给 `inbox` 的 HY2 代理流。
///
/// 空闲时不攥着 `pool::Buf`；`poll_read` 直接读 QUIC 流，`run` 不读时 QUIC 流控自然顶回访客。
pub struct HyServerStream {
    recv: RecvStream,
    early: Bytes,
    send: SendHalf,
    ended: bool,
}

impl HyServerStream {
    pub fn new(recv: RecvStream, early: Bytes, send_rx: oneshot::Receiver<SendStream>) -> Self {
        Self { recv, early, send: SendHalf::Pending(send_rx), ended: false }
    }

    fn poll_send_half(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<&mut SendStream>> {
        if let SendHalf::Pending(rx) = &mut self.send {
            match ready!(Pin::new(rx).poll(cx)) {
                Ok(stream) => self.send = SendHalf::Open(stream),
                Err(_) => {
                    self.send = SendHalf::Closed;
                    return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
                }
            }
        }
        match &mut self.send {
            SendHalf::Open(stream) => Poll::Ready(Ok(stream)),
            _ => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
        }
    }
}

impl AsyncRead for HyServerStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.early.is_empty() {
            let take = self.early.len().min(out.remaining());
            out.put_slice(self.early.get(..take).unwrap_or(&[]));
            self.early.advance(take);
            if self.early.is_empty() {
                self.early = Bytes::new();
            }
            return Poll::Ready(Ok(()));
        }
        self.recv.poll_read_buf(cx, out).map_err(|_| io::ErrorKind::ConnectionReset.into())
    }
}

impl AsyncWrite for HyServerStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.ended {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let stream = ready!(self.poll_send_half(cx))?;
        Pin::new(stream).poll_write(cx, data).map_err(|_| io::ErrorKind::BrokenPipe.into())
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let _ = ready!(self.poll_send_half(cx))?;
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.ended {
            let stream = ready!(self.poll_send_half(cx))?;
            let _ = stream.finish();
            self.ended = true;
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for HyServerStream {
    fn drop(&mut self) {
        if let SendHalf::Open(send) = &mut self.send
            && !self.ended
        {
            let _ = send.reset(VarInt::from_u32(0));
        }
        let _ = self.recv.stop(VarInt::from_u32(0));
    }
}

pub fn fuzz(data: &[u8]) {
    let _ = parse_request(data);
}
