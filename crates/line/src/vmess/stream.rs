//! VMess 的异步流封装，客户端和服务端共用：头和第一块内容合在一起发，收时先核对头再解分块。
//!
//! 管：TCP 字节流（`VmessStream`）和单目标 UDP 分块读写（`VmessUdpStream`）。
//! 不管：UDP 多目标映射表（见 `udp.rs`）。

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use bytes::Bytes;
use pool::Held;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

use super::chunk::{ChunkDecoder, ChunkEncoder, DecodedChunk, MAX_CHUNK_PLAIN};
use super::header::{ResponseHeaderDecoder, Session, Side};
use crate::{LineError, Stream};

pub struct VmessStream {
    io: Stream,
    /// 还没发出去的 AEAD 请求头。
    head: Vec<u8>,
    encoder: ChunkEncoder,
    /// 正在发送的密文块（发完即释放）。
    out: Vec<u8>,
    out_at: usize,
    eof_sent: bool,
    /// 回应头还没核对完时有值。
    resp_head: Option<ResponseHeaderDecoder>,
    decoder: ChunkDecoder,
    /// 从底层收到、还没解码完的密文字节（空了自动还缓冲）。
    raw_in: Held,
    /// 已经解密、还没被调用方取走的明文。
    plain_in: Vec<u8>,
    plain_at: usize,
    read_eof: bool,
}

struct Codec {
    encoder: ChunkEncoder,
    decoder: ChunkDecoder,
    resp_head: Option<ResponseHeaderDecoder>,
}

impl Codec {
    fn new(session: &Session, side: Side) -> Result<Self, LineError> {
        Ok(Self {
            encoder: ChunkEncoder::new(session, side)?,
            decoder: ChunkDecoder::new(session, side)?,
            resp_head: (side == Side::Client).then(|| ResponseHeaderDecoder::new(session)),
        })
    }
}

impl VmessStream {
    /// `head` 是还没发的那个头：客户端的请求头，或者服务端的回应头。服务端收的那个头已经看过了。
    pub fn new(
        io: Stream,
        head: Vec<u8>,
        session: &Session,
        side: Side,
    ) -> Result<Self, LineError> {
        let Codec { encoder, decoder, resp_head } = Codec::new(session, side)?;
        Ok(Self {
            io,
            head,
            encoder,
            out: Vec::new(),
            out_at: 0,
            eof_sent: false,
            resp_head,
            decoder,
            raw_in: Held::default(),
            plain_in: Vec::new(),
            plain_at: 0,
            read_eof: false,
        })
    }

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

    fn give_plain(&mut self, out: &mut ReadBuf<'_>) -> bool {
        let avail = self.plain_in.len().saturating_sub(self.plain_at);
        if avail == 0 {
            return false;
        }
        let n = avail.min(out.remaining());
        out.put_slice(self.plain_in.get(self.plain_at..self.plain_at + n).unwrap_or(&[]));
        self.plain_at += n;
        if self.plain_at >= self.plain_in.len() {
            self.plain_in = Vec::new();
            self.plain_at = 0;
        }
        true
    }
}

impl AsyncRead for VmessStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = &mut *self;
        if out.remaining() == 0 || me.read_eof {
            return Poll::Ready(Ok(()));
        }
        loop {
            if me.give_plain(out) {
                return Poll::Ready(Ok(()));
            }
            if let Some(head_dec) = &mut me.resp_head {
                if let Some(used) = head_dec
                    .parse(me.raw_in.data())
                    .map_err(|e| io::Error::other(LineError::Protocol(e)))?
                {
                    me.raw_in.eat(used);
                    me.resp_head = None;
                    continue;
                }
            } else if me.decoder.is_zero() {
                if !me.raw_in.is_empty() {
                    let n = me.raw_in.len().min(out.remaining());
                    out.put_slice(me.raw_in.data().get(..n).unwrap_or(&[]));
                    me.raw_in.eat(n);
                    return Poll::Ready(Ok(()));
                }
                return Pin::new(&mut me.io).poll_read(cx, out);
            } else {
                match me
                    .decoder
                    .decode(me.raw_in.data())
                    .map_err(|e| io::Error::other(LineError::Protocol(e)))?
                {
                    DecodedChunk::Data { consumed, plain } => {
                        me.raw_in.eat(consumed);
                        me.plain_in = plain;
                        me.plain_at = 0;
                        continue;
                    }
                    DecodedChunk::Eof { consumed } => {
                        me.raw_in.eat(consumed);
                        me.read_eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    DecodedChunk::NeedMore => {}
                }
            }
            me.raw_in.compact();
            let mut room = ReadBuf::new(me.raw_in.room());
            let polled = Pin::new(&mut me.io).poll_read(cx, &mut room);
            let n = room.filled().len();
            me.raw_in.fill(n);
            me.raw_in.release_if_empty();
            ready!(polled)?;
            if n == 0 {
                if me.resp_head.is_some() || !me.raw_in.is_empty() {
                    return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                }
                me.read_eof = true;
                return Poll::Ready(Ok(()));
            }
        }
    }
}

impl AsyncWrite for VmessStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let me = &mut *self;
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if me.eof_sent {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        ready!(me.poll_drain_out(cx))?;
        let take = data.len().min(MAX_CHUNK_PLAIN);
        let piece = data.get(..take).unwrap_or(data);
        let mut packet = std::mem::take(&mut me.head);
        me.encoder.encode(&mut packet, piece).map_err(io::Error::other)?;
        me.out = packet;
        me.out_at = 0;
        if let Poll::Ready(Err(e)) = me.poll_drain_out(cx) {
            return Poll::Ready(Err(e));
        }
        Poll::Ready(Ok(take))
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
        let me = &mut *self;
        ready!(me.poll_drain_out(cx))?;
        if !me.eof_sent {
            let mut packet = std::mem::take(&mut me.head);
            if !me.decoder.is_zero() {
                me.encoder.encode(&mut packet, &[]).map_err(io::Error::other)?;
            }
            if !packet.is_empty() {
                me.out = packet;
                me.out_at = 0;
            }
            me.eof_sent = true;
        }
        ready!(me.poll_drain_out(cx))?;
        if !me.read_eof && !me.decoder.is_zero() {
            // 服务端读到结束块就不再读了。这时再发加密层的“再见”，它关连接时那边还有没读的字节，
            // 系统会直接重置，还在路上的最后一截就丢了。等它也说完再关。
            return Pin::new(&mut me.io).poll_flush(cx);
        }
        Pin::new(&mut me.io).poll_shutdown(cx)
    }
}

/// 一条绑定单一目标的 VMess UDP 流：每次写入一个完整数据报分块，每次读出一个完整数据报分块。
pub struct VmessUdpWriter {
    io: tokio::io::WriteHalf<Stream>,
    head: Vec<u8>,
    encoder: ChunkEncoder,
}

pub struct VmessUdpReader {
    io: tokio::io::ReadHalf<Stream>,
    resp_head: Option<ResponseHeaderDecoder>,
    decoder: ChunkDecoder,
    raw: Held,
}

pub fn split_udp(
    io: Stream,
    head: Vec<u8>,
    session: &Session,
    side: Side,
) -> Result<(VmessUdpWriter, VmessUdpReader), LineError> {
    let Codec { encoder, decoder, resp_head } = Codec::new(session, side)?;
    let (r, w) = tokio::io::split(io);
    Ok((
        VmessUdpWriter { io: w, head, encoder },
        VmessUdpReader { io: r, resp_head, decoder, raw: Held::default() },
    ))
}

impl VmessUdpWriter {
    pub async fn send_datagram(&mut self, payload: &[u8]) -> Result<(), LineError> {
        let mut packet = std::mem::take(&mut self.head);
        self.encoder.encode(&mut packet, payload)?;
        self.io.write_all(&packet).await.map_err(|_| LineError::Closed)?;
        self.io.flush().await.map_err(|_| LineError::Closed)
    }
}

impl VmessUdpReader {
    pub async fn recv_datagram(&mut self) -> Result<Option<Bytes>, LineError> {
        loop {
            if let Some(head_dec) = &mut self.resp_head {
                if let Some(used) = head_dec.parse(self.raw.data()).map_err(LineError::Protocol)? {
                    self.raw.eat(used);
                    self.resp_head = None;
                    continue;
                }
            } else {
                match self.decoder.decode(self.raw.data()).map_err(LineError::Protocol)? {
                    DecodedChunk::Data { consumed, plain } => {
                        self.raw.eat(consumed);
                        return Ok(Some(Bytes::from(plain)));
                    }
                    DecodedChunk::Eof { consumed } => {
                        self.raw.eat(consumed);
                        return Ok(None);
                    }
                    DecodedChunk::NeedMore => {}
                }
            }
            self.raw.compact();
            // 轮询时借缓冲，若底层返回 Pending 且里面没数据则立刻还回池子，空闲不占缓冲。
            let n = std::future::poll_fn(|cx| {
                let mut room = ReadBuf::new(self.raw.room());
                let polled = Pin::new(&mut self.io).poll_read(cx, &mut room);
                let got = room.filled().len();
                self.raw.fill(got);
                self.raw.release_if_empty();
                polled.map_ok(|()| got)
            })
            .await
            .map_err(|_| LineError::Closed)?;
            if n == 0 {
                return Ok(None);
            }
        }
    }
}
