//! 从 QUIC 第一版和第二版 Initial UDP 数据报里认出域名。
//!
//! 管：拆分同一数据报中拼接的多个 QUIC 包、解开 Initial 包、驱动 CRYPTO 流重组，
//! 并跟上 Retry 换连接编号后的重发。
//! 不管：建立 QUIC 连接、服务端回包、0-RTT/Handshake/1-RTT 解密。

pub(crate) mod frames;
pub(crate) mod keys;
mod reassemble;

use hello::wire::Reader;
use model::Host;

use self::frames::{MAX_CID, SingleFrame, inspect_single_frame, parse_frames_into, varint};
use self::keys::{InitialKeys, PacketKind, SAMPLE_LEN, TAG_LEN, Version};
use self::reassemble::{CryptoStream, check_crypto_prefix};
use crate::{ENOUGH, Peek};

pub(crate) use self::frames::{fuzz_datagrams, fuzz_frames};

/// 一场 UDP 对话最多看多少个数据报，超过还认不出就放弃。
const MAX_PACKETS: usize = 8;
/// 常见 UDP 包在栈上解密的缓冲大小，覆盖标准 MTU 而不分配堆内存。
const STACK_BUF: usize = 2048;
/// 常见 Initial 包头（作为 AEAD 附加数据）的栈缓冲大小。
const STACK_AAD: usize = 256;

/// 一场 UDP 对话。QUIC 的开场白可能分在几个包里，所以要记着前面的。
#[derive(Default)]
pub struct Datagrams {
    state: State,
}

#[derive(Default)]
enum State {
    #[default]
    Start,
    Collecting(Box<Collector>),
    Done(Host),
    Dead,
}

struct Collector {
    version: Version,
    dcid: [u8; MAX_CID],
    dcid_len: u8,
    keys: InitialKeys,
    largest_pn: Option<u64>,
    crypto: CryptoStream,
    packets: usize,
    total_bytes: usize,
}

impl Collector {
    fn new(version: Version, dcid: &[u8], keys: InitialKeys, pn: u64) -> Self {
        let mut out = Self {
            version,
            dcid: [0; MAX_CID],
            dcid_len: 0,
            keys,
            largest_pn: Some(pn),
            crypto: CryptoStream::default(),
            packets: 0,
            total_bytes: 0,
        };
        out.set_dcid(dcid);
        out
    }

    fn dcid_slice(&self) -> &[u8] {
        self.dcid.get(..usize::from(self.dcid_len)).unwrap_or(&[])
    }

    fn set_dcid(&mut self, dcid: &[u8]) {
        let n = dcid.len().min(MAX_CID);
        if let (Some(dst), Some(src)) = (self.dcid.get_mut(..n), dcid.get(..n)) {
            dst.copy_from_slice(src);
        }
        self.dcid_len = n as u8;
    }

    fn matches(&self, version: Version, dcid: &[u8]) -> bool {
        self.version == version && self.dcid_slice() == dcid
    }
}

struct InitialSlice<'a> {
    version: Version,
    dcid: &'a [u8],
    pkt: &'a [u8],
    pn_offset: usize,
}

enum Coalesced<'a> {
    Initial(InitialSlice<'a>),
    Skip,
    Stop,
    BadVersion,
}

/// 解密时借用的临时缓冲：常见包放栈上，超大包退回堆上，避免返回大枚举拷贝。
struct Scratch {
    stack: [u8; STACK_BUF],
    heap: Vec<u8>,
}

impl Scratch {
    fn new() -> Self {
        Self { stack: [0; STACK_BUF], heap: Vec::new() }
    }

    fn slot(&mut self, len: usize) -> Option<&mut [u8]> {
        if len <= STACK_BUF {
            self.stack.get_mut(..len)
        } else {
            self.heap.resize(len, 0);
            Some(&mut self.heap)
        }
    }
}

impl Datagrams {
    /// 程序又发来一个包。
    pub fn push(&mut self, packet: &[u8]) -> Peek {
        match &self.state {
            State::Done(host) => return Peek::Name(host.clone()),
            State::Dead => return Peek::Nothing,
            State::Start | State::Collecting(_) => {}
        }
        if packet.is_empty() || packet.len() > ENOUGH {
            return self.kill();
        }
        if let State::Collecting(col) = &self.state
            && (col.packets >= MAX_PACKETS || col.total_bytes.saturating_add(packet.len()) > ENOUGH)
        {
            return self.kill();
        }

        let mut scratch = Scratch::new();
        let mut r = Reader::new(packet);
        while !r.is_empty() {
            match next_coalesced(&mut r) {
                Coalesced::Initial(init) => {
                    if let Some(done) = self.handle_initial(init, &mut scratch) {
                        return done;
                    }
                }
                Coalesced::Skip => {}
                Coalesced::Stop => break,
                Coalesced::BadVersion => return self.kill(),
            }
        }
        self.finish_datagram(packet.len())
    }

    fn kill(&mut self) -> Peek {
        self.state = State::Dead;
        Peek::Nothing
    }

    fn finish_datagram(&mut self, packet_len: usize) -> Peek {
        match &mut self.state {
            State::Done(host) => Peek::Name(host.clone()),
            State::Dead | State::Start => self.kill(),
            State::Collecting(col) => {
                col.packets += 1;
                col.total_bytes += packet_len;
                // 已达包数或字节上限仍未收全，不再保留状态等待下一个包。
                if col.packets >= MAX_PACKETS || col.total_bytes >= ENOUGH {
                    self.kill()
                } else {
                    Peek::More
                }
            }
        }
    }

    fn handle_initial(&mut self, init: InitialSlice<'_>, scratch: &mut Scratch) -> Option<Peek> {
        match &mut self.state {
            State::Start => self.handle_first_initial(init, scratch),
            State::Collecting(col) => {
                if col.matches(init.version, init.dcid) {
                    let (pn, plain) = decrypt_initial(
                        &mut col.keys,
                        col.largest_pn,
                        init.pkt,
                        init.pn_offset,
                        scratch,
                    )?;
                    col.largest_pn = Some(col.largest_pn.map_or(pn, |old| old.max(pn)));
                    self.ingest_frames(plain)
                } else {
                    // 收到 Retry 后客户端会换新 DCID 重发 Initial；先验解密再清旧状态，避免伪造包破坏现场。
                    let mut new_keys = InitialKeys::derive(init.version, init.dcid)?;
                    let (pn, plain) =
                        decrypt_initial(&mut new_keys, None, init.pkt, init.pn_offset, scratch)?;
                    col.version = init.version;
                    col.set_dcid(init.dcid);
                    col.keys = new_keys;
                    col.largest_pn = Some(pn);
                    col.crypto.clear();
                    self.ingest_frames(plain)
                }
            }
            State::Done(_) | State::Dead => None,
        }
    }

    /// 首个合法 Initial 包的快路径：如果整条 ClientHello 就在单个偏移 0 的 CRYPTO 帧里，零堆分配直接返回。
    fn handle_first_initial(
        &mut self,
        init: InitialSlice<'_>,
        scratch: &mut Scratch,
    ) -> Option<Peek> {
        let mut keys = InitialKeys::derive(init.version, init.dcid)?;
        let (pn, plain) = decrypt_initial(&mut keys, None, init.pkt, init.pn_offset, scratch)?;
        match inspect_single_frame(plain) {
            SingleFrame::Bad => return Some(self.kill()),
            SingleFrame::OneAtZero(data) => match check_crypto_prefix(data, ENOUGH) {
                Peek::Name(host) => {
                    self.state = State::Done(host.clone());
                    return Some(Peek::Name(host));
                }
                Peek::Nothing => return Some(self.kill()),
                Peek::More => {
                    let mut col = Box::new(Collector::new(init.version, init.dcid, keys, pn));
                    if col.crypto.insert(0, data, ENOUGH).is_err() {
                        return Some(self.kill());
                    }
                    self.state = State::Collecting(col);
                    return None;
                }
            },
            SingleFrame::NeedStream => {}
        }
        let col = Box::new(Collector::new(init.version, init.dcid, keys, pn));
        self.state = State::Collecting(col);
        self.ingest_frames(plain)
    }

    fn ingest_frames(&mut self, plain: &[u8]) -> Option<Peek> {
        let State::Collecting(col) = &mut self.state else {
            return None;
        };
        if parse_frames_into(plain, &mut col.crypto).is_err() {
            return Some(self.kill());
        }
        match col.crypto.check_client_hello(ENOUGH) {
            Peek::Name(host) => {
                self.state = State::Done(host.clone());
                Some(Peek::Name(host))
            }
            Peek::Nothing => Some(self.kill()),
            Peek::More => None,
        }
    }
}

/// 从拼接的 UDP 数据报里切出下一个 QUIC 包（RFC 9000 第 12.2 节、第 17.2 节）。
fn next_coalesced<'a>(r: &mut Reader<'a>) -> Coalesced<'a> {
    let start = r.rest();
    let Some(first) = r.u8() else {
        return Coalesced::Stop;
    };
    // 短包头（Header Form = 0）没有长度字段，只能出现在数据报末尾。
    if first & 0x80 == 0 {
        return Coalesced::Stop;
    }
    let Some(ver_bytes) = r.array::<4>() else {
        return Coalesced::Stop;
    };
    // 版本协商（0）和不认识的版本都直接判死，不必继续等。
    let Some(version) = Version::from_wire(u32::from_be_bytes(ver_bytes)) else {
        return Coalesced::BadVersion;
    };
    // RFC 9000 第 17.2 节：v1/v2 长包头的固定位（Fixed Bit）必须为 1。
    if first & 0x40 == 0 {
        return Coalesced::Stop;
    }
    let (Some(dcid), Some(scid)) = (r.vec8(), r.vec8()) else {
        return Coalesced::Stop;
    };
    if dcid.rest().len() > MAX_CID || scid.rest().len() > MAX_CID {
        return Coalesced::Stop;
    }
    match version.packet_kind((first & 0x30) >> 4) {
        PacketKind::Retry => Coalesced::Stop,
        PacketKind::ZeroRtt | PacketKind::Handshake => {
            let Some(len) = varint(r).and_then(|v| usize::try_from(v).ok()) else {
                return Coalesced::Stop;
            };
            if r.take(len).is_some() { Coalesced::Skip } else { Coalesced::Stop }
        }
        PacketKind::Initial => {
            let Some(tok_len) = varint(r).and_then(|v| usize::try_from(v).ok()) else {
                return Coalesced::Stop;
            };
            if r.take(tok_len).is_none() {
                return Coalesced::Stop;
            }
            let Some(payload_len) = varint(r).and_then(|v| usize::try_from(v).ok()) else {
                return Coalesced::Stop;
            };
            let pn_offset = start.len().saturating_sub(r.rest().len());
            if r.take(payload_len).is_none() {
                return Coalesced::Stop;
            }
            let Some(pkt) = start.get(..pn_offset + payload_len) else {
                return Coalesced::Stop;
            };
            Coalesced::Initial(InitialSlice { version, dcid: dcid.rest(), pkt, pn_offset })
        }
    }
}

/// 去除 Initial 包的头保护并用 AES-128-GCM 解密（RFC 9001 第 5.3、5.4 节）。
fn decrypt_initial<'s>(
    keys: &mut InitialKeys,
    largest_pn: Option<u64>,
    pkt: &[u8],
    pn_offset: usize,
    scratch: &'s mut Scratch,
) -> Option<(u64, &'s [u8])> {
    // 采样起点假定包号占满 4 字节（RFC 9001 第 5.4.2 节）。
    let sample_at = pn_offset.checked_add(4)?;
    let sample = *pkt.get(sample_at..sample_at + SAMPLE_LEN)?.first_chunk::<SAMPLE_LEN>()?;
    let mask = keys.header_mask(sample)?;

    let first_plain = *pkt.first()? ^ (mask[0] & 0x0f);
    let pn_len = usize::from(first_plain & 0x03) + 1;
    let header_len = pn_offset.checked_add(pn_len)?;
    let cipher_and_tag = pkt.get(header_len..)?;
    if cipher_and_tag.len() < TAG_LEN {
        return None;
    }

    let (pn, pn_plain) =
        unmask_pn(pkt.get(pn_offset..header_len)?, mask.get(1..1 + pn_len)?, largest_pn);

    // 还原未保护包头作为 AAD，常见长度放栈上。
    let mut aad_stack = [0u8; STACK_AAD];
    let mut aad_heap = Vec::new();
    let aad: &mut [u8] = if header_len <= STACK_AAD {
        aad_stack.get_mut(..header_len)?
    } else {
        aad_heap.resize(header_len, 0);
        &mut aad_heap
    };
    aad.copy_from_slice(pkt.get(..header_len)?);
    if let Some(slot) = aad.first_mut() {
        *slot = first_plain;
    }
    aad.get_mut(pn_offset..header_len)?.copy_from_slice(pn_plain.get(..pn_len)?);

    let work = scratch.slot(cipher_and_tag.len())?;
    work.copy_from_slice(cipher_and_tag);
    let plain_len = keys.open(pn, aad, work)?;
    // 验签通过后再核对保留位必须为 0（RFC 9000 第 17.2 节）。
    if first_plain & 0x0c != 0 {
        return None;
    }
    Some((pn, work.get(..plain_len)?))
}

fn unmask_pn(encoded: &[u8], mask: &[u8], largest_pn: Option<u64>) -> (u64, [u8; 4]) {
    let mut trunc_pn = 0u64;
    let mut pn_plain = [0u8; 4];
    for (i, (&enc, &m)) in encoded.iter().zip(mask).enumerate() {
        let byte = enc ^ m;
        if let Some(slot) = pn_plain.get_mut(i) {
            *slot = byte;
        }
        trunc_pn = trunc_pn << 8 | u64::from(byte);
    }
    (decode_pn(largest_pn, trunc_pn, encoded.len()), pn_plain)
}

/// 按 RFC 9000 附录 A.3 从截断包号恢复完整 62 位包号。
pub(crate) fn decode_pn(largest: Option<u64>, truncated: u64, pn_len: usize) -> u64 {
    let expected = largest.map_or(0, |n| n.saturating_add(1));
    let pn_win = 1u64 << (pn_len * 8);
    let pn_hwin = pn_win / 2;
    let pn_mask = pn_win - 1;
    let candidate = (expected & !pn_mask) | truncated;
    if candidate.saturating_add(pn_hwin) <= expected && candidate < (1u64 << 62) - pn_win {
        candidate + pn_win
    } else if candidate > expected.saturating_add(pn_hwin) && candidate >= pn_win {
        candidate - pn_win
    } else {
        candidate
    }
}
