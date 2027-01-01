//! Trojan 的 UDP over TCP 数据报通道（`CMD = 0x03`）。
//!
//! 管：把第一个数据报和 Trojan UDP ASSOCIATE 请求头合在一个包里发出去，
//! 之后每个数据报按 Trojan UDP 帧格式收发；等不到数据时把借来的缓冲还给池子。
//! 不管：底层加密和传输（都在 `Stream` 里）。

use std::pin::Pin;

use bytes::Bytes;
use model::Dest;
use pool::Held;
use tokio::io::{AsyncRead, AsyncWriteExt, ReadBuf, ReadHalf, WriteHalf};
use tokio::sync::Mutex;

use super::wire::{CMD_UDP, encode_udp, parse_udp, request_head};
use crate::{BoxFuture, Datagrams, LineError, Stream};

pub struct TrojanUdp {
    write: Mutex<Writer>,
    read: Mutex<ReaderState>,
}

struct Writer {
    io: WriteHalf<Stream>,
    /// 还没发出去的密码摘要；发第一个数据报时和请求头一起送出。
    hash: Option<[u8; 56]>,
}

struct ReaderState {
    io: ReadHalf<Stream>,
    buf: Held,
}

impl TrojanUdp {
    pub fn new(stream: Stream, hash: [u8; 56]) -> Self {
        let (read, write) = tokio::io::split(stream);
        Self {
            write: Mutex::new(Writer { io: write, hash: Some(hash) }),
            read: Mutex::new(ReaderState { io: read, buf: Held::default() }),
        }
    }
}

impl Datagrams for TrojanUdp {
    fn send<'a>(&'a self, to: &'a Dest, data: Bytes) -> BoxFuture<'a, Result<(), LineError>> {
        Box::pin(async move {
            if u16::try_from(data.len()).is_err() {
                return Ok(());
            }
            let mut w = self.write.lock().await;
            let mut frame = if let Some(hash) = w.hash.take() {
                // 请求头和第一个 UDP 报文合进同一个包发出。
                request_head(&hash, CMD_UDP, to)
            } else {
                Vec::with_capacity(data.len() + 64)
            };
            if encode_udp(&mut frame, to, &data).is_none() {
                return Ok(());
            }
            w.io.write_all(&frame).await.map_err(|_| LineError::Closed)?;
            w.io.flush().await.map_err(|_| LineError::Closed)
        })
    }

    fn recv(&self) -> BoxFuture<'_, Result<(Dest, Bytes), LineError>> {
        Box::pin(async move {
            let mut r = self.read.lock().await;
            loop {
                if let Some(frame) = parse_udp(r.buf.data()).map_err(LineError::Protocol)? {
                    let payload = Bytes::copy_from_slice(
                        r.buf.data().get(frame.payload_start..frame.total).unwrap_or(&[]),
                    );
                    r.buf.eat(frame.total);
                    return Ok((frame.from, payload));
                }
                let ReaderState { io, buf } = &mut *r;
                buf.compact();
                // 轮询时借缓冲，若底层返回 Pending 且里面没数据则立刻还回池子。
                let n = std::future::poll_fn(|cx| {
                    let mut room = ReadBuf::new(buf.room());
                    let polled = Pin::new(&mut *io).poll_read(cx, &mut room);
                    let got = room.filled().len();
                    buf.fill(got);
                    buf.release_if_empty();
                    polled.map_ok(|()| got)
                })
                .await
                .map_err(|_| LineError::Closed)?;
                if n == 0 {
                    return Err(LineError::Closed);
                }
            }
        })
    }
}

pub fn fuzz(data: &[u8]) {
    let mut rest = data;
    while let Ok(Some(frame)) = parse_udp(rest) {
        rest = rest.get(frame.total..).unwrap_or(&[]);
    }
}
