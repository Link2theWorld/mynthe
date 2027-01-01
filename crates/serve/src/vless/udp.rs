//! 服务端 VLESS 数据报通道：支持普通 UDP（命令 2）和 XUDP（命令 3，Mux.Cool）。
//!
//! 管：按协议拆包/组包，实现 `line::Datagrams`，空闲时释放读缓冲不占内存。
//! 不管：怎么把数据报发到外网目标（那些在 `run`）。

use std::sync::Arc;
use std::sync::atomic::{AtomicU16, Ordering};

use bytes::{Bytes, BytesMut};
use hello::wire::{Put, Reader};
use line::parts::vless::header::address;
use line::{BoxFuture, Datagrams, LineError};
use model::Dest;
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::Mutex;

use super::header::parse_address;
use super::stream::ServerStream;

mod status {
    pub const NEW: u8 = 1;
    pub const KEEP: u8 = 2;
    pub const END: u8 = 3;
    pub const KEEP_ALIVE: u8 = 4;
}
const HAS_DATA: u8 = 1;
const NETWORK_UDP: u8 = 2;
/// 帧头最大长度（会话 2 + 状态 1 + 选项 1 + 网络 1 + 端口 2 + 地址最长 257 + 全局编号 8）。
const MAX_META: usize = 512;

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

/// 服务端 XUDP（命令 3，Mux.Cool）：每帧自带目标地址，回包也写明来自哪个目标。
pub struct Xudp {
    read: Mutex<XudpRead>,
    write: Mutex<WriteHalf<ServerStream>>,
    session: AtomicU16,
}

struct XudpRead {
    io: ReadHalf<ServerStream>,
    last: Option<Dest>,
    buf: BytesMut,
}

impl Xudp {
    pub fn new(stream: ServerStream) -> Self {
        let (read, write) = tokio::io::split(stream);
        Self {
            read: Mutex::new(XudpRead { io: read, last: None, buf: BytesMut::new() }),
            write: Mutex::new(write),
            session: AtomicU16::new(0),
        }
    }
}

impl Datagrams for Xudp {
    fn send<'a>(&'a self, from: &'a Dest, data: Bytes) -> BoxFuture<'a, Result<(), LineError>> {
        Box::pin(async move {
            let Ok(len) = u16::try_from(data.len()) else { return Ok(()) };
            let session = self.session.load(Ordering::Relaxed);
            let mut w = self.write.lock().await;
            let mut frame = Vec::with_capacity(data.len() + 64);
            frame.sized(2, |v| {
                v.u16(session);
                v.u8(status::KEEP);
                v.u8(HAS_DATA);
                v.u8(NETWORK_UDP);
                address(v, from);
            });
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
                match parse_xudp(&r.buf).map_err(LineError::Protocol)? {
                    Some(frame) => {
                        let mut whole = r.buf.split_to(frame.total);
                        if r.buf.is_empty() {
                            r.buf = BytesMut::new();
                        }
                        if frame.end {
                            return Err(LineError::Closed);
                        }
                        if !frame.keep_alive {
                            self.session.store(frame.session, Ordering::Relaxed);
                        }
                        if frame.dest.is_some() {
                            r.last.clone_from(&frame.dest);
                        }
                        if frame.has_data && !frame.keep_alive {
                            let dest = r.last.clone().ok_or(LineError::Protocol("缺少目标地址"))?;
                            let data = whole.split_off(frame.total - frame.data).freeze();
                            return Ok((dest, data));
                        }
                    }
                    None => {
                        let XudpRead { io, buf, .. } = &mut *r;
                        buf.reserve(2048);
                        let n = io.read_buf(buf).await.map_err(|_| LineError::Closed)?;
                        if n == 0 {
                            return Err(LineError::Closed);
                        }
                    }
                }
            }
        })
    }
}

struct Frame {
    total: usize,
    data: usize,
    session: u16,
    has_data: bool,
    end: bool,
    keep_alive: bool,
    dest: Option<Dest>,
}

fn parse_xudp(buf: &[u8]) -> Result<Option<Frame>, &'static str> {
    let mut r = Reader::new(buf);
    let Some(len) = r.u16() else { return Ok(None) };
    if !(4..=MAX_META).contains(&usize::from(len)) {
        return Err("数据报帧头长度不对");
    }
    let Some(meta) = r.take(len.into()) else { return Ok(None) };
    let mut m = Reader::new(meta);
    let (Some(session), Some(status), Some(option)) = (m.u16(), m.u8(), m.u8()) else {
        return Err("数据报帧头不完整");
    };
    if !(status::NEW..=status::KEEP_ALIVE).contains(&status) {
        return Err("数据报帧状态不认识");
    }
    let has_data = option & HAS_DATA != 0;
    let mut data = 0;
    if has_data {
        let Some(body) = r.vec16() else { return Ok(None) };
        data = body.rest().len();
    }
    let dest = if m.is_empty() || status == status::KEEP_ALIVE || status == status::END {
        None
    } else {
        if m.u8() != Some(NETWORK_UDP) {
            return Err("只收 UDP 数据报");
        }
        Some(parse_address(&mut m)?.ok_or("数据报目标地址不完整")?)
    };
    let total = buf.len() - r.rest().len();
    Ok(Some(Frame {
        total,
        data,
        session,
        has_data,
        end: status == status::END,
        keep_alive: status == status::KEEP_ALIVE,
        dest,
    }))
}

pub fn fuzz(data: &[u8]) {
    let mut rest = data;
    while let Ok(Some(frame)) = parse_xudp(rest) {
        rest = rest.get(frame.total..).unwrap_or(&[]);
    }
}

const _: fn(Arc<PlainUdp>) -> Arc<dyn Datagrams> = |x| x;
const _: fn(Arc<Xudp>) -> Arc<dyn Datagrams> = |x| x;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xudp_parses_new_keep_keepalive_and_end() {
        let mut frame = Vec::new();
        frame.sized(2, |v| {
            v.u16(0);
            v.u8(status::NEW);
            v.u8(HAS_DATA);
            v.u8(NETWORK_UDP);
            address(v, &Dest::parse("1.2.3.4:53").unwrap());
            v.bytes(&[7; 8]); // global_id
        });
        frame.u16(3);
        frame.bytes(b"hey");
        for cut in 0..frame.len() {
            assert!(parse_xudp(&frame[..cut]).unwrap().is_none());
        }
        let parsed = parse_xudp(&frame).unwrap().unwrap();
        assert_eq!((parsed.total, parsed.data, parsed.session), (frame.len(), 3, 0));
        assert_eq!(parsed.dest.unwrap().to_string(), "1.2.3.4:53");

        let ka = [0, 4, 0, 0, status::KEEP_ALIVE, HAS_DATA, 0, 2, 0, 0];
        let parsed = parse_xudp(&ka).unwrap().unwrap();
        assert!(parsed.keep_alive && parsed.total == ka.len());

        let end = [0, 4, 0, 0, status::END, 0];
        assert!(parse_xudp(&end).unwrap().unwrap().end);
        assert!(parse_xudp(&[0, 3, 0, 0, 1]).is_err());
    }
}
