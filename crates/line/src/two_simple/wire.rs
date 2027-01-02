//! 2Simple 的隧道报文格式：帧、开头填充、请求头里的目标编码（`Hello`）。
//!
//! 管：帧的编码与逐字节流式解码、分路扩展帧识别、请求头 `cookie` 编解码。
//! 不管：HTTP/2 帧、字典压缩算法（在 `pack`）、分路调度（在 `stripe`）。
//!
//! 格式照 2Simple 原版（Apache-2.0，`wire/wire.go`）。

use std::collections::VecDeque;

use bytes::Bytes;
use hello::wire::{Put, Reader, base64url, unbase64};

use super::pack::{PACK_FLAG, PACK_MAX, PACK_MIN, pack, unpack};
use crate::LineError;

/// 每个方向开头带随机填充的帧数（2Simple `wire/wire.go`）。
pub const PADDED_FRAMES: u8 = 8;
pub const HEAD_LEN: usize = 4;
/// 一帧正好装进一个 16 KiB 的 HTTP/2 数据帧。
pub const MAX_DATA: usize = (16 << 10) - HEAD_LEN;
pub const MAX_PAD: usize = 1024;
/// 下行比这短的帧至少填 `LEAST_PAD`。
const SMALL: usize = 512;
const LEAST_PAD: usize = 128;

/// 分路扩展帧标志位：数据长度次高位为 1。
pub const EXT_FLAG: u16 = 1 << 14;
/// 分路帧正文头：种类(1) + 位置(8)。
pub const EXT_HEAD: usize = 9;
pub const MAX_CHUNK: usize = MAX_DATA - EXT_HEAD;

/// 分路帧种类（2Simple `wire/wire.go`）。
pub const EXT_START: u8 = 1;
pub const EXT_CHUNK: u8 = 2;
pub const EXT_END: u8 = 3;
pub const EXT_ACK: u8 = 4;

/// 放在 `cookie: s=...` 里的隧道头。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hello {
    /// 目标 `主机:端口`；为空表示给已有隧道加一路。
    pub target: String,
    pub id: [u8; 8],
    /// 加的这一路搬上行还是下行。
    pub up: bool,
    /// 分路时客户端最多替没到齐的数据留多少兆字节。
    pub room: u8,
}

impl Hello {
    /// 编成：`标志(1) 编号(8) 地址长度(1) 地址 随机填充(0..8)`，再用无补位 base64url 编码。
    pub fn encode(&self) -> Result<String, LineError> {
        let len = u8::try_from(self.target.len())
            .map_err(|_| LineError::Protocol("目标地址太长写不进请求头"))?;
        let mut raw = Vec::with_capacity(10 + self.target.len() + 8);
        let flag = (self.room & 0x7f) | if self.up { 0x80 } else { 0 };
        raw.u8(flag);
        raw.bytes(&self.id);
        raw.u8(len);
        raw.bytes(self.target.as_bytes());
        let mut r = [0u8; 1];
        hello::random(&mut r)?;
        let pad = usize::from(r[0] % 8);
        raw.resize(raw.len() + pad, 0);
        Ok(base64url(&raw))
    }

    /// 反解 `Hello::encode` 的结果。
    pub fn parse(text: &str) -> Result<Self, LineError> {
        const BAD: LineError = LineError::Protocol("请求头格式不对");
        if text.is_empty() || text.contains(['=', '+', '/']) {
            return Err(BAD);
        }
        let raw = unbase64(text).ok_or(BAD)?;
        let mut r = Reader::new(&raw);
        let flag = r.u8().ok_or(BAD)?;
        let id = r.array::<8>().ok_or(BAD)?;
        let target = r.vec8().ok_or(BAD)?.rest();
        let target = std::str::from_utf8(target).map_err(|_| BAD)?.to_owned();
        Ok(Self { target, id, up: flag & 0x80 != 0, room: flag & 0x7f })
    }
}

/// 帧编码器：只记发过几帧，不在空闲时留着缓冲。
#[derive(Default)]
pub struct FrameEncoder {
    sent: u8,
    /// 下行的填充长一些，也不压缩。
    down: bool,
}

impl FrameEncoder {
    /// 服务端用的。
    pub fn down() -> Self {
        Self { sent: 0, down: true }
    }

    /// 开头几帧各填多少。上行的长短由节奏表管，只填一点点。
    fn pad(&mut self, len: usize) -> Result<usize, LineError> {
        if self.sent >= PADDED_FRAMES {
            return Ok(0);
        }
        self.sent += 1;
        let mut random = [0u8; 2];
        hello::random(&mut random)?;
        let random = usize::from(u16::from_be_bytes(random));
        Ok(match (self.down, len < SMALL) {
            (false, _) => random % 16,
            (true, true) => LEAST_PAD + random % (MAX_PAD - LEAST_PAD),
            (true, false) => random % 256,
        })
    }

    /// 编码一帧普通数据（`data.len() <= MAX_DATA`），`data` 为空表示正常结束。
    pub fn encode_data(&mut self, data: &[u8], out: &mut Vec<u8>) -> Result<(), LineError> {
        if data.len() > MAX_DATA {
            return Err(LineError::Protocol("帧太长"));
        }
        let packed_buf;
        let (payload, flag) =
            if !self.down && self.sent == 0 && (PACK_MIN..=PACK_MAX).contains(&data.len()) {
                let compressed = pack(data);
                if compressed.len() < data.len() * 19 / 20 {
                    packed_buf = compressed;
                    (packed_buf.as_slice(), PACK_FLAG)
                } else {
                    (data, 0u16)
                }
            } else {
                (data, 0u16)
            };
        let pad = self.pad(payload.len())?;
        let dlen = u16::try_from(payload.len()).map_err(|_| LineError::Protocol("帧太长"))?;
        let plen = u16::try_from(pad).map_err(|_| LineError::Protocol("填充太长"))?;
        out.reserve(HEAD_LEN + payload.len() + pad);
        out.u16(dlen | flag);
        out.u16(plen);
        out.bytes(payload);
        out.resize(out.len() + pad, 0);
        Ok(())
    }

    /// 编码一个分路扩展帧（`data.len() <= MAX_CHUNK`）。
    pub fn encode_ext(kind: u8, at: u64, data: &[u8], out: &mut Vec<u8>) -> Result<(), LineError> {
        if data.len() > MAX_CHUNK {
            return Err(LineError::Protocol("分路帧太长"));
        }
        let total =
            u16::try_from(EXT_HEAD + data.len()).map_err(|_| LineError::Protocol("帧太长"))?;
        out.reserve(HEAD_LEN + EXT_HEAD + data.len());
        out.u16(total | EXT_FLAG);
        out.u16(0);
        out.u8(kind);
        out.bytes(&at.to_be_bytes());
        out.bytes(data);
        Ok(())
    }
}

/// 解码后交给上层的事件。
#[derive(Debug, PartialEq, Eq)]
pub enum Event {
    Data(Bytes),
    Ext { kind: u8, at: u64, data: Bytes },
    End,
}

enum State {
    Head { buf: [u8; HEAD_LEN], have: u8 },
    Data { left: usize, pad: usize },
    Packed { buf: Vec<u8>, need: usize, pad: usize },
    Ext { buf: Vec<u8>, need: usize },
    Pad { left: usize, end_after: bool },
    End,
}

/// 流式帧解码器：一次喂任意字节数（哪怕每次 1 字节）都能解，且先验长度再分配。
pub struct FrameDecoder {
    state: State,
}

impl Default for FrameDecoder {
    fn default() -> Self {
        Self { state: State::Head { buf: [0; HEAD_LEN], have: 0 } }
    }
}

impl FrameDecoder {
    pub fn is_ended(&self) -> bool {
        matches!(self.state, State::End)
    }

    /// 数据正常结束后继续读尾部扩展帧（比如分路收尾的 `Ack`），照原版 `Reader::Rest`。
    pub fn resume_ext(&mut self) {
        if matches!(self.state, State::End) {
            self.state = State::Head { buf: [0; HEAD_LEN], have: 0 };
        }
    }

    /// 喂入一段原始流字节，把解出来的事件放进 `events`。
    pub fn feed(
        &mut self,
        mut chunk: Bytes,
        events: &mut VecDeque<Event>,
    ) -> Result<(), LineError> {
        while !chunk.is_empty() {
            match &mut self.state {
                State::Head { buf, have } => {
                    let want = HEAD_LEN - usize::from(*have);
                    let take = want.min(chunk.len());
                    if let Some(dst) = buf.get_mut(usize::from(*have)..usize::from(*have) + take) {
                        dst.copy_from_slice(chunk.get(..take).unwrap_or_default());
                    }
                    let _ = chunk.split_to(take);
                    *have += u8::try_from(take).unwrap_or(0);
                    if usize::from(*have) == HEAD_LEN {
                        let head = *buf;
                        self.enter_frame(head, events)?;
                    }
                }
                State::Data { left, pad } => {
                    let take = (*left).min(chunk.len());
                    let piece = chunk.split_to(take);
                    *left -= take;
                    events.push_back(Event::Data(piece));
                    if *left == 0 {
                        let p = *pad;
                        self.finish_payload(p, false, events);
                    }
                }
                State::Packed { buf, need, pad } => {
                    let take = (*need - buf.len()).min(chunk.len());
                    buf.extend_from_slice(chunk.get(..take).unwrap_or_default());
                    let _ = chunk.split_to(take);
                    if buf.len() == *need {
                        let raw = std::mem::take(buf);
                        let p = *pad;
                        let plain = unpack(&raw)?;
                        if !plain.is_empty() {
                            events.push_back(Event::Data(Bytes::from(plain)));
                        }
                        self.finish_payload(p, false, events);
                    }
                }
                State::Ext { buf, need } => {
                    let take = (*need - buf.len()).min(chunk.len());
                    buf.extend_from_slice(chunk.get(..take).unwrap_or_default());
                    let _ = chunk.split_to(take);
                    if buf.len() == *need {
                        let raw = std::mem::take(buf);
                        self.emit_ext(&raw, events)?;
                        self.state = State::Head { buf: [0; HEAD_LEN], have: 0 };
                    }
                }
                State::Pad { left, end_after } => {
                    let take = (*left).min(chunk.len());
                    let _ = chunk.split_to(take);
                    *left -= take;
                    if *left == 0 {
                        if *end_after {
                            self.state = State::End;
                            events.push_back(Event::End);
                        } else {
                            self.state = State::Head { buf: [0; HEAD_LEN], have: 0 };
                        }
                    }
                }
                State::End => return Err(LineError::Protocol("结束之后还有多余数据")),
            }
        }
        Ok(())
    }

    fn enter_frame(
        &mut self,
        head: [u8; HEAD_LEN],
        events: &mut VecDeque<Event>,
    ) -> Result<(), LineError> {
        const BAD: LineError = LineError::Protocol("帧格式不对");
        let mut r = Reader::new(&head);
        let raw_len = r.u16().ok_or(BAD)?;
        let pad = usize::from(r.u16().ok_or(BAD)?);
        let packed = raw_len & PACK_FLAG != 0;
        let ext = raw_len & EXT_FLAG != 0;
        let data = usize::from(raw_len & !(PACK_FLAG | EXT_FLAG));
        if ext {
            if packed || pad > 0 || !(EXT_HEAD..=MAX_DATA).contains(&data) {
                return Err(BAD);
            }
            self.state = State::Ext { buf: Vec::with_capacity(data), need: data };
            return Ok(());
        }
        if data > MAX_DATA || pad > MAX_PAD || (packed && (data == 0 || data > PACK_MAX)) {
            return Err(BAD);
        }
        if data == 0 {
            self.finish_payload(pad, true, events);
        } else if packed {
            self.state = State::Packed { buf: Vec::with_capacity(data), need: data, pad };
        } else {
            self.state = State::Data { left: data, pad };
        }
        Ok(())
    }

    fn finish_payload(&mut self, pad: usize, end_after: bool, events: &mut VecDeque<Event>) {
        if pad > 0 {
            self.state = State::Pad { left: pad, end_after };
        } else if end_after {
            self.state = State::End;
            events.push_back(Event::End);
        } else {
            self.state = State::Head { buf: [0; HEAD_LEN], have: 0 };
        }
    }

    fn emit_ext(&self, raw: &[u8], events: &mut VecDeque<Event>) -> Result<(), LineError> {
        const BAD: LineError = LineError::Protocol("分路帧不对");
        let mut r = Reader::new(raw);
        let kind = r.u8().ok_or(BAD)?;
        let at = u64::from_be_bytes(r.array::<8>().ok_or(BAD)?);
        let data = Bytes::copy_from_slice(r.rest());
        events.push_back(Event::Ext { kind, at, data });
        Ok(())
    }
}

/// 乱数据测试：收帧和解析请求头；整段喂和切碎喂结果要一致。
pub fn fuzz(data: &[u8]) {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = Hello::parse(text);
    }
    let whole = decode_all(data, data.len().max(1));
    let step = data.first().map_or(1, |b| usize::from(*b % 17) + 1);
    assert_eq!(whole, decode_all(data, step));
}

#[derive(Debug, PartialEq, Eq)]
struct Decoded {
    plain: Vec<u8>,
    exts: Vec<(u8, u64, usize)>,
    ended: bool,
}

fn decode_all(data: &[u8], step: usize) -> Result<Decoded, ()> {
    let mut dec = FrameDecoder::default();
    let mut events = VecDeque::new();
    let mut plain = Vec::new();
    let mut exts = Vec::new();
    for piece in data.chunks(step) {
        dec.feed(Bytes::copy_from_slice(piece), &mut events).map_err(|_| ())?;
        while let Some(ev) = events.pop_front() {
            match ev {
                Event::Data(b) => plain.extend_from_slice(&b),
                Event::Ext { kind, at, data } => exts.push((kind, at, data.len())),
                Event::End => {}
            }
        }
    }
    Ok(Decoded { plain, exts, ended: dec.is_ended() })
}
