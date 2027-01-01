//! 用 VLESS 传数据报：在多路复用的帧里装 UDP 包（XUDP）。
//!
//! 帧的格式见公开说明 https://xtls.github.io/en/development/protocols/muxcool.html ；
//! XUDP 是它的用法之一：会话编号固定为 0，每一帧都带上这个包的对方地址。
//!
//! 每个 `Datagrams` 独占一条 VLESS 连接，和官方客户端一样。

use std::sync::Arc;

use bytes::{Bytes, BytesMut};
use hello::wire::{Put, Reader};
use model::{Dest, Host};
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::Mutex;

use super::header;
use super::stream::VlessStream;
use crate::{BoxFuture, Datagrams, LineError};

mod status {
    pub const NEW: u8 = 1;
    pub const KEEP: u8 = 2;
    pub const END: u8 = 3;
    pub const KEEP_ALIVE: u8 = 4;
}
const HAS_DATA: u8 = 1;
const NETWORK_UDP: u8 = 2;
/// 帧头最长：会话 2 + 状态 1 + 选项 1 + 网络 1 + 端口 2 + 种类 1 + 域名 256 + 全局编号 8。
const MAX_META: usize = 512;

pub struct Xudp {
    write: Mutex<Writer>,
    read: Mutex<Reading>,
}

struct Writer {
    io: WriteHalf<VlessStream>,
    global_id: Option<[u8; 8]>,
}

struct Reading {
    io: ReadHalf<VlessStream>,
    /// 对方省略地址时，沿用上一个。
    last: Option<Dest>,
    /// 收到一半的帧。`recv` 被中途丢掉时，进度留在这里。
    buf: BytesMut,
}

impl Xudp {
    pub fn new(stream: VlessStream) -> Result<Self, LineError> {
        let (read, write) = tokio::io::split(stream);
        let mut global_id = [0; 8];
        hello::random(&mut global_id)?;
        Ok(Self {
            write: Mutex::new(Writer { io: write, global_id: Some(global_id) }),
            read: Mutex::new(Reading { io: read, last: None, buf: BytesMut::new() }),
        })
    }
}

impl Datagrams for Xudp {
    fn send<'a>(&'a self, to: &'a Dest, data: Bytes) -> BoxFuture<'a, Result<(), LineError>> {
        Box::pin(async move {
            let Ok(len) = u16::try_from(data.len()) else { return Ok(()) };
            let mut w = self.write.lock().await;
            let global_id = w.global_id.take();
            let mut frame = Vec::with_capacity(data.len() + 64);
            frame.sized(2, |v| {
                v.u16(0);
                v.u8(if global_id.is_some() { status::NEW } else { status::KEEP });
                v.u8(HAS_DATA);
                v.u8(NETWORK_UDP);
                header::address(v, to);
                if let Some(id) = global_id {
                    v.bytes(&id);
                }
            });
            frame.u16(len);
            frame.bytes(&data);
            w.io.write_all(&frame).await.map_err(|_| LineError::Closed)?;
            w.io.flush().await.map_err(|_| LineError::Closed)
        })
    }

    fn recv(&self) -> BoxFuture<'_, Result<(Dest, Bytes), LineError>> {
        Box::pin(async move {
            let mut r = self.read.lock().await;
            loop {
                match parse(&r.buf).map_err(LineError::Protocol)? {
                    Some(frame) => {
                        let mut whole = r.buf.split_to(frame.total);
                        if frame.end {
                            return Err(LineError::Closed);
                        }
                        if frame.from.is_some() {
                            r.last.clone_from(&frame.from);
                        }
                        let data = whole.split_off(frame.total - frame.data).freeze();
                        if let (true, Some(from)) = (frame.has_data, r.last.clone()) {
                            return Ok((from, data));
                        }
                    }
                    None => {
                        let Reading { io, buf, .. } = &mut *r;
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
    has_data: bool,
    end: bool,
    from: Option<Dest>,
}

/// 看看开头是不是一个完整的帧。
fn parse(buf: &[u8]) -> Result<Option<Frame>, &'static str> {
    let mut r = Reader::new(buf);
    let Some(len) = r.u16() else { return Ok(None) };
    if !(4..=MAX_META).contains(&usize::from(len)) {
        return Err("数据报的帧头长度不对");
    }
    let Some(meta) = r.take(len.into()) else { return Ok(None) };
    let mut m = Reader::new(meta);
    let (Some(_session), Some(status), Some(option)) = (m.u16(), m.u8(), m.u8()) else {
        return Err("数据报的帧头不完整");
    };
    if !(status::NEW..=status::KEEP_ALIVE).contains(&status) {
        return Err("数据报的帧状态不认识");
    }
    let has_data = option & HAS_DATA != 0;
    let mut data = 0;
    if has_data {
        let Some(body) = r.vec16() else { return Ok(None) };
        data = body.rest().len();
    }
    let from = if m.is_empty() || status == status::KEEP_ALIVE { None } else { address(&mut m) };
    let total = buf.len() - r.rest().len();
    Ok(Some(Frame { total, data, has_data, end: status == status::END, from }))
}

fn address(m: &mut Reader<'_>) -> Option<Dest> {
    (m.u8()? == NETWORK_UDP).then_some(())?;
    let port = m.u16()?;
    let host = match m.u8()? {
        1 => Host::V4(m.array::<4>()?.into()),
        2 => Host::parse(std::str::from_utf8(m.vec8()?.rest()).ok()?).ok()?,
        3 => Host::from(std::net::IpAddr::V6(m.array::<16>()?.into())),
        _ => return None,
    };
    Some(Dest::new(host, port))
}

pub fn fuzz(data: &[u8]) {
    let mut rest = data;
    while let Ok(Some(frame)) = parse(rest) {
        rest = rest.get(frame.total..).unwrap_or(&[]);
    }
}

// `Arc<dyn Datagrams>` 要能在多个任务间共用。
const _: fn(Arc<Xudp>) -> Arc<dyn Datagrams> = |x| x;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_are_read_whole_or_not_at_all() {
        // 会话 0、状态 2、有数据、UDP、端口 53、IPv4，然后是 3 字节内容。
        let frame = [0, 12, 0, 0, 2, 1, 2, 0, 53, 1, 1, 2, 3, 4, 0, 3, b'a', b'b', b'c', 99];
        for cut in 0..frame.len() - 1 {
            assert!(parse(&frame[..cut]).unwrap().is_none(), "{cut}");
        }
        let f = parse(&frame).unwrap().unwrap();
        assert_eq!((f.total, f.data, f.has_data, f.end), (19, 3, true, false));
        assert_eq!(f.from.unwrap().to_string(), "1.2.3.4:53");
        assert!(parse(&[0, 4, 0, 0, 3, 0]).unwrap().unwrap().end);
        assert!(parse(&[0, 1, 0]).is_err() && parse(&[0, 4, 0, 0, 9, 0]).is_err());
    }
}
