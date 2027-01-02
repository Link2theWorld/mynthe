//! Trojan 的 UDP：一条流里接着放很多个包，每个包前面写着目标和长度。

use bytes::{Bytes, BytesMut};
use line::parts::trojan::wire::{encode_udp, parse_udp};
use line::{BoxFuture, Datagrams, LineError};
use model::Dest;
use pool::Stream;
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::Mutex;

pub struct Packets {
    read: Mutex<(ReadHalf<Stream>, BytesMut)>,
    write: Mutex<WriteHalf<Stream>>,
}

impl Packets {
    pub fn new(stream: Stream) -> Self {
        let (read, write) = tokio::io::split(stream);
        Self { read: Mutex::new((read, BytesMut::new())), write: Mutex::new(write) }
    }
}

impl Datagrams for Packets {
    fn send<'a>(&'a self, from: &'a Dest, data: Bytes) -> BoxFuture<'a, Result<(), LineError>> {
        Box::pin(async move {
            let mut frame = Vec::with_capacity(data.len() + 32);
            if encode_udp(&mut frame, from, &data).is_none() {
                return Ok(());
            }
            let mut write = self.write.lock().await;
            write.write_all(&frame).await.map_err(|_| LineError::Closed)?;
            write.flush().await.map_err(|_| LineError::Closed)
        })
    }

    fn recv(&self) -> BoxFuture<'_, Result<(Dest, Bytes), LineError>> {
        Box::pin(async move {
            let mut read = self.read.lock().await;
            let (io, buf) = &mut *read;
            loop {
                if let Some(frame) = parse_udp(buf).map_err(LineError::Protocol)? {
                    let data = buf.split_to(frame.total).split_off(frame.payload_start).freeze();
                    if buf.is_empty() {
                        // 读空就还掉内存，闲着的不占地方。
                        *buf = BytesMut::new();
                    }
                    return Ok((frame.from, data));
                }
                buf.reserve(2048);
                if io.read_buf(buf).await.map_err(|_| LineError::Closed)? == 0 {
                    return Err(LineError::Closed);
                }
            }
        })
    }
}

pub fn fuzz(data: &[u8]) {
    let mut rest = data;
    while let Ok(Some(frame)) = parse_udp(rest) {
        rest = rest.get(frame.total..).unwrap_or_default();
    }
}
