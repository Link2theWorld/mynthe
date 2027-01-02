//! 服务端 VLESS 的普通 UDP（命令 2）。
//!
//! 管：按协议拆包/组包，实现 `line::Datagrams`，空闲时释放读缓冲不占内存。
//! 不管：怎么把数据报发到外网目标（那些在 `run`）。

use std::sync::Arc;

use bytes::{Bytes, BytesMut};
use hello::wire::Put;
use line::{BoxFuture, Datagrams, LineError};
use model::Dest;
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::Mutex;

use super::stream::ServerStream;

/// 普通 VLESS UDP（命令 2）：目标固定写在请求头里，后面每包都是 2 字节大端长度加内容。
pub struct PlainUdp {
    dest: Dest,
    read: Mutex<PlainRead>,
    write: Mutex<WriteHalf<ServerStream>>,
}

struct PlainRead {
    io: ReadHalf<ServerStream>,
    buf: BytesMut,
}

impl PlainUdp {
    pub fn new(stream: ServerStream, dest: Dest) -> Self {
        let (read, write) = tokio::io::split(stream);
        Self {
            dest,
            read: Mutex::new(PlainRead { io: read, buf: BytesMut::new() }),
            write: Mutex::new(write),
        }
    }
}

impl Datagrams for PlainUdp {
    fn send<'a>(&'a self, _from: &'a Dest, data: Bytes) -> BoxFuture<'a, Result<(), LineError>> {
        Box::pin(async move {
            let Ok(len) = u16::try_from(data.len()) else { return Ok(()) };
            let mut w = self.write.lock().await;
            let mut frame = Vec::with_capacity(2 + data.len());
            frame.u16(len);
            frame.bytes(&data);
            w.write_all(&frame).await.map_err(|_| LineError::Closed)?;
            w.flush().await.map_err(|_| LineError::Closed)
        })
    }

    fn recv(&self) -> BoxFuture<'_, Result<(Dest, Bytes), LineError>> {
        Box::pin(async move {
            let mut r = self.read.lock().await;
            loop {
                if let Some(&[hi, lo]) = r.buf.first_chunk::<2>() {
                    let len = usize::from(u16::from_be_bytes([hi, lo]));
                    if r.buf.len() >= 2 + len {
                        let mut whole = r.buf.split_to(2 + len);
                        if r.buf.is_empty() {
                            // 读空就归还堆内存，空闲数据报通道不占缓冲。
                            r.buf = BytesMut::new();
                        }
                        let data = whole.split_off(2).freeze();
                        return Ok((self.dest.clone(), data));
                    }
                }
                let PlainRead { io, buf } = &mut *r;
                buf.reserve(2048);
                let n = io.read_buf(buf).await.map_err(|_| LineError::Closed)?;
                if n == 0 {
                    return Err(LineError::Closed);
                }
            }
        })
    }
}

const _: fn(Arc<PlainUdp>) -> Arc<dyn Datagrams> = |x| x;
