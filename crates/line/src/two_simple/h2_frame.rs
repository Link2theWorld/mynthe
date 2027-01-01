//! HTTP/2 帧常量、帧头编码、流式帧解析与乱数据测试入口（RFC 9113 第 4、6 节）。
//!
//! 管：帧头/帧体增量解析、填充剥离、状态码解析、帧头拼接。
//! 不管：连接状态与流量控制（在 `h2_conn`、`h2_drive`）。

use bytes::{Buf, Bytes};

use super::shape::Shaper;
use crate::LineError;

pub const MAX_FRAME: usize = 16 << 10;
pub const HEADER_TABLE_SIZE: u32 = 65_536;
pub const MAX_HEADER_LIST: u32 = 262_144;
pub const MAX_WINDOW: i64 = 0x7fff_ffff;

/// HTTP/2 帧类型（RFC 9113 第 6 节）。
pub const F_DATA: u8 = 0;
pub const F_HEADERS: u8 = 1;
pub const F_PRIORITY: u8 = 2;
pub const F_RST_STREAM: u8 = 3;
pub const F_SETTINGS: u8 = 4;
pub const F_PUSH_PROMISE: u8 = 5;
pub const F_PING: u8 = 6;
pub const F_GOAWAY: u8 = 7;
pub const F_WINDOW_UPDATE: u8 = 8;
pub const F_CONTINUATION: u8 = 9;

pub const FLAG_END_STREAM: u8 = 0x1;
pub const FLAG_ACK: u8 = 0x1;
pub const FLAG_END_HEADERS: u8 = 0x4;
pub const FLAG_PADDED: u8 = 0x8;
pub const FLAG_PRIORITY: u8 = 0x20;
pub const ERR_CANCEL: u32 = 0x8;

pub struct RawFrame {
    pub kind: u8,
    pub flags: u8,
    pub stream_id: u32,
    pub payload: Bytes,
}

/// 增量解析 HTTP/2 帧头和载荷；空闲时不占堆内存。
#[derive(Default)]
pub struct FrameRx {
    head: [u8; 9],
    head_have: usize,
    payload: Vec<u8>,
    need: usize,
    kind: u8,
    flags: u8,
    stream_id: u32,
}

impl FrameRx {
    pub fn push(&mut self, data: &mut &[u8]) -> Result<Option<RawFrame>, LineError> {
        if self.head_have < 9 {
            let take = (9 - self.head_have).min(data.len());
            if let Some(dst) = self.head.get_mut(self.head_have..self.head_have + take) {
                dst.copy_from_slice(data.get(..take).unwrap_or_default());
            }
            *data = data.get(take..).unwrap_or_default();
            self.head_have += take;
            if self.head_have < 9 {
                return Ok(None);
            }
            let len = usize::from(self.head[0]) << 16
                | usize::from(self.head[1]) << 8
                | usize::from(self.head[2]);
            if len > MAX_FRAME {
                return Err(LineError::Protocol("对方发来的帧超过最大长度"));
            }
            self.need = len;
            self.kind = self.head[3];
            self.flags = self.head[4];
            self.stream_id =
                u32::from_be_bytes([self.head[5], self.head[6], self.head[7], self.head[8]])
                    & 0x7fff_ffff;
            if self.need == 0 {
                self.head_have = 0;
                return Ok(Some(RawFrame {
                    kind: self.kind,
                    flags: self.flags,
                    stream_id: self.stream_id,
                    payload: Bytes::new(),
                }));
            }
            self.payload = Vec::with_capacity(self.need);
        }
        let take = (self.need - self.payload.len()).min(data.len());
        self.payload.extend_from_slice(data.get(..take).unwrap_or_default());
        *data = data.get(take..).unwrap_or_default();
        if self.payload.len() == self.need {
            self.head_have = 0;
            let payload = Bytes::from(std::mem::take(&mut self.payload));
            return Ok(Some(RawFrame {
                kind: self.kind,
                flags: self.flags,
                stream_id: self.stream_id,
                payload,
            }));
        }
        Ok(None)
    }
}

pub fn strip_padding(mut payload: Bytes, flags: u8) -> Result<Bytes, LineError> {
    if flags & FLAG_PADDED == 0 {
        return Ok(payload);
    }
    let pad = usize::from(*payload.first().ok_or(LineError::Protocol("填充长度缺失"))?);
    payload.advance(1);
    if pad > payload.len() {
        return Err(LineError::Protocol("填充比帧正文还长"));
    }
    payload.truncate(payload.len() - pad);
    Ok(payload)
}

pub fn parse_status(bytes: &[u8]) -> u16 {
    if bytes.len() != 3 || !bytes.iter().all(u8::is_ascii_digit) {
        return 0;
    }
    bytes.iter().fold(0u16, |acc, &b| acc * 10 + u16::from(b - b'0'))
}

pub fn write_frame_head(out: &mut Vec<u8>, len: usize, kind: u8, flags: u8, stream_id: u32) {
    out.extend_from_slice(&[
        ((len >> 16) & 0xff) as u8,
        ((len >> 8) & 0xff) as u8,
        (len & 0xff) as u8,
        kind,
        flags,
    ]);
    out.extend_from_slice(&(stream_id & 0x7fff_ffff).to_be_bytes());
}

pub fn send_window_update(shaper: &Shaper, stream_id: u32, inc: u32) {
    let mut frame = Vec::with_capacity(13);
    write_frame_head(&mut frame, 4, F_WINDOW_UPDATE, 0, stream_id);
    frame.extend_from_slice(&(inc & 0x7fff_ffff).to_be_bytes());
    shaper.control(frame);
}

/// 乱数据测试：把任意字节喂进 HTTP/2 帧解析器，不能崩溃。
pub fn fuzz(data: &[u8]) {
    let mut rx = FrameRx::default();
    let mut slice = data;
    while !slice.is_empty() {
        match rx.push(&mut slice) {
            Ok(Some(f)) => {
                let _ = strip_padding(f.payload, f.flags);
            }
            Ok(None) | Err(_) => break,
        }
    }
}
