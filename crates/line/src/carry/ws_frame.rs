//! WebSocket 帧的编解码（RFC 6455 第 5 节）。
//!
//! 管：客户端发帧（带 4 字节随机掩码，帧头与内容写进同一块缓冲）、
//! 服务端收帧（处理分片、ping/pong/close，拒绝 RSV 非零、带掩码、控制帧分片和超长帧）。
//! 不管：HTTP/1.1 升级握手与流包装（在 `ws.rs`）。

use crate::LineError;

/// 收到的单帧上限（16 MiB），超过直接断开。
const MAX_FRAME: usize = 16 << 20;
/// 控制帧（ping/pong/close）内容上限（RFC 6455 第 5.5 节）。
pub const MAX_CTRL: usize = 125;

pub const OP_CONT: u8 = 0x0;
pub const OP_TEXT: u8 = 0x1;
pub const OP_BIN: u8 = 0x2;
pub const OP_CLOSE: u8 = 0x8;
pub const OP_PING: u8 = 0x9;
pub const OP_PONG: u8 = 0xA;

/// 打包一个客户端发往服务器的 WebSocket 帧（RFC 6455 第 5.2 节，必带 4 字节随机掩码）。
/// 帧头和加完掩码的内容写进同一块缓冲，一次发出去，不多拆小包。
pub fn encode_frame(out: &mut Vec<u8>, opcode: u8, payload: &[u8]) -> Result<(), LineError> {
    let mut mask = [0u8; 4];
    hello::random(&mut mask)?;
    let len = payload.len();
    out.reserve(14 + len);
    out.push(0x80 | (opcode & 0x0f));
    if len <= 125 {
        out.push(0x80 | u8::try_from(len).unwrap_or(0));
    } else if let Ok(short) = u16::try_from(len) {
        out.push(0x80 | 126);
        out.extend_from_slice(&short.to_be_bytes());
    } else {
        out.push(0x80 | 127);
        out.extend_from_slice(&(len as u64).to_be_bytes());
    }
    out.extend_from_slice(&mask);
    let start = out.len();
    out.extend_from_slice(payload);
    if let Some(body) = out.get_mut(start..) {
        apply_mask(body, mask);
    }
    Ok(())
}

fn apply_mask(data: &mut [u8], mask: [u8; 4]) {
    let wide = u64::from_ne_bytes([
        mask[0], mask[1], mask[2], mask[3], mask[0], mask[1], mask[2], mask[3],
    ]);
    let (chunks, tail) = data.as_chunks_mut::<8>();
    for chunk in chunks {
        *chunk = (u64::from_ne_bytes(*chunk) ^ wide).to_ne_bytes();
    }
    for (b, m) in tail.iter_mut().zip(mask.iter().cycle()) {
        *b ^= *m;
    }
}

/// WebSocket 收帧状态机，只接收服务端发来的无掩码帧（RFC 6455 第 5.1 节）。
pub struct FrameDecoder {
    state: FrameState,
    /// 当前是否正在收一个多帧分片消息。
    in_fragment: bool,
    ctrl_buf: [u8; MAX_CTRL],
    ctrl_len: usize,
}

impl Default for FrameDecoder {
    fn default() -> Self {
        Self { state: FrameState::Head0, in_fragment: false, ctrl_buf: [0; MAX_CTRL], ctrl_len: 0 }
    }
}

enum FrameState {
    Head0,
    Head1 { opcode: u8 },
    ExtLen { opcode: u8, need: usize, buf: [u8; 8], got: usize },
    DataPayload(usize),
    CtrlPayload { opcode: u8, left: usize },
}

#[derive(Debug, PartialEq, Eq)]
pub enum FrameEvent {
    NeedMore { used: usize },
    Data { skip: usize, take: usize },
    Ping { used: usize, payload: Vec<u8> },
    Pong { used: usize },
    Close { used: usize },
}

impl FrameDecoder {
    pub fn at_boundary(&self) -> bool {
        matches!(self.state, FrameState::Head0) && !self.in_fragment
    }

    pub fn next(&mut self, data: &[u8], limit: usize) -> Result<FrameEvent, &'static str> {
        let mut at = 0;
        loop {
            match &mut self.state {
                FrameState::DataPayload(left) if *left > 0 => {
                    let take = (*left).min(data.len().saturating_sub(at)).min(limit);
                    if take == 0 {
                        return Ok(FrameEvent::NeedMore { used: at });
                    }
                    *left -= take;
                    if *left == 0 {
                        self.state = FrameState::Head0;
                    }
                    return Ok(FrameEvent::Data { skip: at, take });
                }
                FrameState::DataPayload(_) => self.state = FrameState::Head0,
                FrameState::CtrlPayload { .. } => {
                    if let Some(ev) = self.read_ctrl(data, &mut at)? {
                        return Ok(ev);
                    }
                    return Ok(FrameEvent::NeedMore { used: at });
                }
                FrameState::Head0 => {
                    let Some(&b0) = data.get(at) else {
                        return Ok(FrameEvent::NeedMore { used: at });
                    };
                    at += 1;
                    self.parse_head0(b0)?;
                }
                FrameState::Head1 { opcode } => {
                    let Some(&b1) = data.get(at) else {
                        return Ok(FrameEvent::NeedMore { used: at });
                    };
                    at += 1;
                    let op = *opcode;
                    self.parse_head1(op, b1)?;
                }
                FrameState::ExtLen { .. } => {
                    if !self.read_ext_len(data, &mut at)? {
                        return Ok(FrameEvent::NeedMore { used: at });
                    }
                }
            }
        }
    }

    fn parse_head0(&mut self, b0: u8) -> Result<(), &'static str> {
        if b0 & 0x70 != 0 {
            return Err("WebSocket 帧保留位非零");
        }
        let fin = b0 & 0x80 != 0;
        let opcode = b0 & 0x0f;
        match opcode {
            OP_CONT if !self.in_fragment => return Err("WebSocket 出现孤立续帧"),
            OP_TEXT | OP_BIN if self.in_fragment => return Err("WebSocket 分片中夹了新消息"),
            OP_CONT | OP_TEXT | OP_BIN => self.in_fragment = !fin,
            OP_CLOSE | OP_PING | OP_PONG if !fin => return Err("WebSocket 控制帧不允许分片"),
            OP_CLOSE | OP_PING | OP_PONG => {}
            _ => return Err("WebSocket 操作码不认识"),
        }
        self.state = FrameState::Head1 { opcode };
        Ok(())
    }

    fn parse_head1(&mut self, opcode: u8, b1: u8) -> Result<(), &'static str> {
        if b1 & 0x80 != 0 {
            return Err("服务器发来的 WebSocket 帧带了掩码");
        }
        let len7 = usize::from(b1 & 0x7f);
        if opcode >= OP_CLOSE && len7 > MAX_CTRL {
            return Err("WebSocket 控制帧超过 125 字节");
        }
        self.state = match len7 {
            126 => FrameState::ExtLen { opcode, need: 2, buf: [0; 8], got: 0 },
            127 => FrameState::ExtLen { opcode, need: 8, buf: [0; 8], got: 0 },
            n if opcode >= OP_CLOSE => FrameState::CtrlPayload { opcode, left: n },
            0 => FrameState::Head0,
            n => FrameState::DataPayload(n),
        };
        Ok(())
    }

    fn read_ext_len(&mut self, data: &[u8], at: &mut usize) -> Result<bool, &'static str> {
        let FrameState::ExtLen { opcode, need, buf, got } = &mut self.state else {
            return Ok(true);
        };
        while *got < *need {
            let Some(&b) = data.get(*at) else { return Ok(false) };
            if let Some(slot) = buf.get_mut(*got) {
                *slot = b;
            }
            *got += 1;
            *at += 1;
        }
        let len = if *need == 2 {
            usize::from(u16::from_be_bytes([buf[0], buf[1]]))
        } else {
            if buf[0] & 0x80 != 0 {
                return Err("WebSocket 帧长度最高位非零");
            }
            let raw = u64::from_be_bytes(*buf);
            usize::try_from(raw).map_err(|_| "WebSocket 帧太长")?
        };
        if len > MAX_FRAME {
            return Err("WebSocket 帧太长");
        }
        let op = *opcode;
        self.state = if op >= OP_CLOSE {
            return Err("WebSocket 控制帧超过 125 字节");
        } else if len == 0 {
            FrameState::Head0
        } else {
            FrameState::DataPayload(len)
        };
        Ok(true)
    }

    fn read_ctrl(
        &mut self,
        data: &[u8],
        at: &mut usize,
    ) -> Result<Option<FrameEvent>, &'static str> {
        let FrameState::CtrlPayload { opcode, left } = &mut self.state else {
            return Ok(None);
        };
        let take = (*left).min(data.len().saturating_sub(*at));
        if take > 0 {
            let dst = self.ctrl_buf.get_mut(self.ctrl_len..self.ctrl_len + take);
            let src = data.get(*at..*at + take);
            if let (Some(dst), Some(src)) = (dst, src) {
                dst.copy_from_slice(src);
            }
            self.ctrl_len += take;
            *left -= take;
            *at += take;
        }
        if *left > 0 {
            return Ok(None);
        }
        let op = *opcode;
        let len = std::mem::take(&mut self.ctrl_len);
        self.state = FrameState::Head0;
        Ok(Some(match op {
            OP_PING => FrameEvent::Ping {
                used: *at,
                payload: self.ctrl_buf.get(..len).unwrap_or(&[]).to_vec(),
            },
            OP_PONG => FrameEvent::Pong { used: *at },
            OP_CLOSE if len == 1 => return Err("WebSocket 关闭帧长度不对"),
            _ => FrameEvent::Close { used: *at },
        }))
    }
}

pub fn fuzz(data: &[u8]) {
    for step in [data.len().max(1), 1] {
        let mut dec = FrameDecoder::default();
        let mut at = 0;
        while at < data.len() {
            let end = (at + step).min(data.len());
            let slice = data.get(at..end).unwrap_or(&[]);
            match dec.next(slice, 64) {
                Ok(FrameEvent::Data { skip, take }) => at += (skip + take).max(1),
                Ok(FrameEvent::Ping { used, .. } | FrameEvent::Pong { used }) => {
                    at += used.max(1);
                }
                Ok(FrameEvent::NeedMore { used }) => at += used.max(slice.len()),
                Ok(FrameEvent::Close { .. }) | Err(_) => break,
            }
        }
    }
}
