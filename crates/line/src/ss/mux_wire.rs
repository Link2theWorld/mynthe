//! Mux.Cool 多路复用帧编解码（v2ray-plugin 的 `mux = true` 模式）。
//!
//! 管：按公开说明（https://xtls.github.io/en/development/protocols/muxcool.html）编码客户端发往
//! `v1.mux.cool` 的新建/续传/关闭帧、流式解码服务端回帧、以及乱数据测试入口。
//! 不管：底层连接池、子流调度、背压与超时回收（见 `mux.rs`）。

use hello::wire::{Put, Reader};

/// Mux.Cool 帧状态码（公开说明 "Sub-connection Status" 一节）。
pub const STATUS_NEW: u8 = 1;
pub const STATUS_KEEP: u8 = 2;
pub const STATUS_END: u8 = 3;
pub const STATUS_KEEP_ALIVE: u8 = 4;

/// Mux.Cool 选项位：第 0 位表示帧后紧跟 `[2 字节长度][载荷]`，第 1 位表示异常中止。
pub const OPT_DATA: u8 = 0x01;
pub const OPT_ERROR: u8 = 0x02;

/// Mux.Cool 网络类型与地址类型（公开说明 "Target Address" 一节）：TCP=1，域名=2。
const NETWORK_TCP: u8 = 1;
const ADDR_DOMAIN: u8 = 2;
/// Mux.Cool 约定的伪目标域名与端口（`v1.mux.cool:666`），服务端据此触发多路复用解包。
const MUX_TARGET_HOST: &[u8] = b"v1.mux.cool";
const MUX_TARGET_PORT: u16 = 666;

/// 帧头长度上限（会话 2 + 状态 1 + 选项 1 + 网络 1 + 端口 2 + 域名最长 257 + 预留），先校验再读。
pub const MAX_META: usize = 512;
/// 单次上行载荷上限：加上最长的 24 字节 `New` 帧头仍小于一条 16 KB WebSocket 帧，避免大流饿死小流。
pub const MAX_WRITE_PAYLOAD: usize = 16 * 1024 - 32;

/// 编码 `STATUS_NEW` 帧：目标固定 `v1.mux.cool:666`，有首批数据时一并带上，省一次往返。
pub fn encode_new(id: u16, payload: &[u8]) -> Result<Vec<u8>, &'static str> {
    let data_len = u16::try_from(payload.len()).map_err(|_| "多路复用载荷太长")?;
    let has_data = !payload.is_empty();
    let opt = if has_data { OPT_DATA } else { 0 };
    let mut out = Vec::with_capacity(24 + payload.len());
    out.sized(2, |m| {
        m.u16(id);
        m.u8(STATUS_NEW);
        m.u8(opt);
        m.u8(NETWORK_TCP);
        m.u16(MUX_TARGET_PORT);
        m.u8(ADDR_DOMAIN);
        m.sized(1, |h| h.bytes(MUX_TARGET_HOST));
    });
    if has_data {
        out.u16(data_len);
        out.bytes(payload);
    }
    Ok(out)
}

/// 编码 `STATUS_KEEP` 数据帧。
pub fn encode_keep(id: u16, payload: &[u8]) -> Result<Vec<u8>, &'static str> {
    let data_len = u16::try_from(payload.len()).map_err(|_| "多路复用载荷太长")?;
    if data_len == 0 {
        return Err("多路复用数据帧不能为空");
    }
    let mut out = Vec::with_capacity(8 + payload.len());
    out.u16(4);
    out.u16(id);
    out.u8(STATUS_KEEP);
    out.u8(OPT_DATA);
    out.u16(data_len);
    out.bytes(payload);
    Ok(out)
}

/// 自己编好的一帧是哪条子流的。
pub fn frame_id(frame: &[u8]) -> Option<u16> {
    frame.get(2..4).and_then(|id| id.try_into().ok()).map(u16::from_be_bytes)
}

/// 自己编好的一帧是不是“新开一条”。
pub fn is_new(frame: &[u8]) -> bool {
    frame.get(4) == Some(&STATUS_NEW)
}

/// 编码 `STATUS_END` 关闭帧。两种都是整条关掉，没有“只关一半”：官方服务端收到就不再回内容。
/// `error` 为真表示异常中止。
pub fn encode_end(id: u16, error: bool) -> Vec<u8> {
    let opt = if error { OPT_ERROR } else { 0 };
    let mut out = Vec::with_capacity(6);
    out.u16(4);
    out.u16(id);
    out.u8(STATUS_END);
    out.u8(opt);
    out
}

/// 喂给流式解码器一段字节后产出的事件。
#[derive(Debug, PartialEq, Eq)]
pub enum FrameEvent {
    /// 还没凑齐下一个头或载荷，已吃掉 `used` 字节。
    NeedMore(usize),
    /// 吃掉前 `skip` 字节后，紧接着 `take` 字节属于会话 `id`；`end` 为真表示本段刚好结束 `END` 帧。
    Data { id: u16, skip: usize, take: usize, end: bool, error: bool },
    /// 不带数据（或带 0 字节数据）的 `END` 帧。
    End { id: u16, used: usize, error: bool },
}

#[derive(Default, Clone, Copy)]
enum DecodeState {
    #[default]
    MetaLen,
    Meta {
        len: usize,
    },
    DataLen {
        id: u16,
        status: u8,
        error: bool,
    },
    Payload {
        id: u16,
        status: u8,
        error: bool,
        left: usize,
    },
}

/// 客户端侧 Mux.Cool 流式解码器：支持逐字节到达和最大 65535 字节帧，不要求整帧连续攒在内存里。
#[derive(Default)]
pub struct MuxFrameDecoder {
    state: DecodeState,
}

impl MuxFrameDecoder {
    /// 是否正好停在帧边界上，用来区分干净关闭和半截断开。
    pub fn at_boundary(&self) -> bool {
        matches!(self.state, DecodeState::MetaLen)
    }

    pub fn step(&mut self, buf: &[u8]) -> Result<FrameEvent, &'static str> {
        let mut at = 0;
        loop {
            match self.state {
                DecodeState::MetaLen => {
                    let Some(head) = buf.get(at..at + 2) else {
                        return Ok(FrameEvent::NeedMore(at));
                    };
                    let mut r = Reader::new(head);
                    let len = usize::from(r.u16().ok_or("帧头长度不完整")?);
                    if !(4..=MAX_META).contains(&len) {
                        return Err("多路复用帧头长度不对");
                    }
                    at += 2;
                    self.state = DecodeState::Meta { len };
                }
                DecodeState::Meta { len } => {
                    let Some(meta) = buf.get(at..at + len) else {
                        return Ok(FrameEvent::NeedMore(at));
                    };
                    let mut r = Reader::new(meta);
                    let (Some(id), Some(status), Some(opt)) = (r.u16(), r.u8(), r.u8()) else {
                        return Err("多路复用帧头不完整");
                    };
                    if !matches!(status, STATUS_KEEP | STATUS_END | STATUS_KEEP_ALIVE) {
                        return Err("多路复用帧状态不对");
                    }
                    let has_data = opt & OPT_DATA != 0;
                    let error = opt & OPT_ERROR != 0;
                    at += len;
                    if has_data {
                        self.state = DecodeState::DataLen { id, status, error };
                    } else {
                        self.state = DecodeState::MetaLen;
                        if status == STATUS_END {
                            return Ok(FrameEvent::End { id, used: at, error });
                        }
                    }
                }
                DecodeState::DataLen { id, status, error } => {
                    let Some(raw) = buf.get(at..at + 2) else {
                        return Ok(FrameEvent::NeedMore(at));
                    };
                    let mut r = Reader::new(raw);
                    let data_len = usize::from(r.u16().ok_or("载荷长度不完整")?);
                    at += 2;
                    if data_len == 0 {
                        self.state = DecodeState::MetaLen;
                        if status == STATUS_END {
                            return Ok(FrameEvent::End { id, used: at, error });
                        }
                    } else {
                        self.state = DecodeState::Payload { id, status, error, left: data_len };
                    }
                }
                DecodeState::Payload { id, status, error, left } => {
                    let avail = buf.len().saturating_sub(at);
                    if avail == 0 {
                        return Ok(FrameEvent::NeedMore(at));
                    }
                    let take = left.min(avail);
                    let done = take == left;
                    self.state = if done {
                        DecodeState::MetaLen
                    } else {
                        DecodeState::Payload { id, status, error, left: left - take }
                    };
                    if status == STATUS_KEEP_ALIVE {
                        at += take;
                        continue;
                    }
                    let end = done && status == STATUS_END;
                    return Ok(FrameEvent::Data { id, skip: at, take, end, error: end && error });
                }
            }
        }
    }
}

/// 乱数据测试入口：把任意字节喂给多路复用帧解码器，确保不崩溃、不死循环。
pub fn fuzz(data: &[u8]) {
    let mut dec = MuxFrameDecoder::default();
    let mut at = 0;
    while let Some(rest) = data.get(at..).filter(|r| !r.is_empty()) {
        match dec.step(rest) {
            Ok(FrameEvent::NeedMore(u)) => {
                if u == 0 {
                    break;
                }
                at += u;
            }
            Ok(FrameEvent::Data { skip, take, .. }) => at += skip + take,
            Ok(FrameEvent::End { used, .. }) => at += used,
            Err(_) => break,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_new_has_v1_mux_cool_target_and_optional_payload() {
        let f = encode_new(7, b"hello").unwrap();
        // MetaLen = 20: id(2)+status(1)+opt(1)+tcp(1)+port(2)+domain(1)+len(1)+"v1.mux.cool"(11)
        assert_eq!(&f[..2], &20u16.to_be_bytes());
        assert_eq!(&f[2..4], &7u16.to_be_bytes());
        assert_eq!(f[4], STATUS_NEW);
        assert_eq!(f[5], OPT_DATA);
        assert_eq!(f[6], NETWORK_TCP);
        assert_eq!(&f[7..9], &MUX_TARGET_PORT.to_be_bytes());
        assert_eq!(f[9], ADDR_DOMAIN);
        assert_eq!(f[10], 11);
        assert_eq!(&f[11..22], b"v1.mux.cool");
        assert_eq!(&f[22..24], &5u16.to_be_bytes());
        assert_eq!(&f[24..], b"hello");

        let empty = encode_new(1, b"").unwrap();
        assert_eq!(empty.len(), 22);
        assert_eq!(empty[5], 0);
    }

    #[test]
    fn decode_handles_one_byte_trickle_keepalive_and_end_with_data() {
        let mut wire = Vec::new();
        // 1. KeepAlive 带 3 字节垃圾数据（应静默跳过）
        wire.extend_from_slice(&[0, 4, 0, 0, STATUS_KEEP_ALIVE, OPT_DATA, 0, 3, 9, 8, 7]);
        // 2. 会话 3 的 Keep 数据 "ab"
        wire.extend_from_slice(&encode_keep(3, b"ab").unwrap());
        // 3. 会话 3 的 End 同时携带 "cd" 与错误位
        wire.extend_from_slice(&[0, 4, 0, 3, STATUS_END, OPT_DATA | OPT_ERROR, 0, 2, b'c', b'd']);
        // 4. 会话 4 的纯正常 End
        wire.extend_from_slice(&encode_end(4, false));

        // 每次只喂 1 字节，检验流式解码结果与整包一致
        let mut dec = MuxFrameDecoder::default();
        let mut buf = Vec::new();
        let mut got_3 = Vec::new();
        let mut end_3 = None;
        let mut end_4 = None;
        for &b in &wire {
            buf.push(b);
            loop {
                match dec.step(&buf).unwrap() {
                    FrameEvent::NeedMore(u) => {
                        buf.drain(..u);
                        break;
                    }
                    FrameEvent::Data { id, skip, take, end, error } => {
                        assert_eq!(id, 3);
                        got_3.extend_from_slice(&buf[skip..skip + take]);
                        buf.drain(..skip + take);
                        if end {
                            end_3 = Some(error);
                        }
                    }
                    FrameEvent::End { id, used, error } => {
                        buf.drain(..used);
                        assert_eq!(id, 4);
                        end_4 = Some(error);
                    }
                }
            }
        }
        assert!(dec.at_boundary() && buf.is_empty());
        assert_eq!(got_3, b"abcd");
        assert_eq!(end_3, Some(true));
        assert_eq!(end_4, Some(false));
    }

    #[test]
    fn decode_rejects_bad_lengths_and_status() {
        for bad in [
            &[0u8, 3, 0, 1, 2][..],
            &[2, 1, 0, 1, 2, 0],
            &[0, 4, 0, 1, STATUS_NEW, 0],
            &[0, 4, 0, 1, 9, 0],
        ] {
            let mut dec = MuxFrameDecoder::default();
            assert!(dec.step(bad).is_err());
        }
    }
}
