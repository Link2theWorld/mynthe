//! QUIC Initial 包里的帧解码、变长整数读写、测试/乱数据用打包及乱数据入口。
//!
//! 管：按 RFC 9000 第 12.4、16、19 节解析 Initial 允许的帧并喂给 CRYPTO 流；
//! 按 RFC 9001 / RFC 9369 加密打包 Initial 供乱数据入口与测试使用。
//! 不管：UDP 数据报级别的连接状态、Retry 切换或 ClientHello SNI 解析。

use hello::wire::Reader;

use super::Datagrams;
use super::keys::{InitialKeys, SAMPLE_LEN, TAG_LEN, Version};
use super::reassemble::CryptoStream;
use crate::ENOUGH;

/// QUIC v1/v2 连接编号长度上限（RFC 9000 第 17.2 节）。
pub(crate) const MAX_CID: usize = 20;

pub(crate) enum SingleFrame<'a> {
    OneAtZero(&'a [u8]),
    NeedStream,
    Bad,
}

/// 扫描解密后的 Initial 帧：若全包只有一个偏移 0 的 CRYPTO 帧，直接借用它，省去缓冲区分配。
pub(crate) fn inspect_single_frame(plain: &[u8]) -> SingleFrame<'_> {
    let mut found: Option<&[u8]> = None;
    let mut multiple = false;
    let ok = walk_initial_frames(plain, |offset, data| {
        if offset == 0 && found.is_none() && !multiple {
            found = Some(data);
        } else {
            multiple = true;
            found = None;
        }
        Ok(())
    });
    if ok.is_err() {
        return SingleFrame::Bad;
    }
    match found {
        Some(data) if !multiple => SingleFrame::OneAtZero(data),
        _ => SingleFrame::NeedStream,
    }
}

pub(crate) fn parse_frames_into(plain: &[u8], stream: &mut CryptoStream) -> Result<(), ()> {
    walk_initial_frames(plain, |offset, data| stream.insert(offset, data, ENOUGH))
}

/// 遍历 Initial 包里合法的帧（RFC 9000 第 12.4 节表 3：PADDING/PING/ACK/CRYPTO/CONNECTION_CLOSE）。
fn walk_initial_frames<'a>(
    plain: &'a [u8],
    mut on_crypto: impl FnMut(u64, &'a [u8]) -> Result<(), ()>,
) -> Result<(), ()> {
    let mut r = Reader::new(plain);
    while !r.is_empty() {
        // Initial 末尾通常有大片 0x00 填充，成段跳过减少循环开销。
        if r.rest().first() == Some(&0x00) {
            let zeros = r.rest().iter().take_while(|b| **b == 0x00).count();
            let _ = r.take(zeros);
            continue;
        }
        let kind = varint(&mut r).ok_or(())?;
        match kind {
            // PING（RFC 9000 第 19.2 节）
            0x01 => {}
            // ACK 与 ACK_ECN（RFC 9000 第 19.3 节）
            0x02 | 0x03 => skip_ack(&mut r, kind == 0x03).ok_or(())?,
            // CRYPTO（RFC 9000 第 19.6 节）
            0x06 => {
                let offset = varint(&mut r).ok_or(())?;
                let len = varint(&mut r).and_then(|v| usize::try_from(v).ok()).ok_or(())?;
                let data = r.take(len).ok_or(())?;
                on_crypto(offset, data)?;
            }
            // CONNECTION_CLOSE（传输层，RFC 9000 第 19.19 节）
            0x1c => {
                let _ = varint(&mut r).ok_or(())?;
                let _ = varint(&mut r).ok_or(())?;
                let len = varint(&mut r).and_then(|v| usize::try_from(v).ok()).ok_or(())?;
                let _ = r.take(len).ok_or(())?;
            }
            // 其余帧类型不允许出现在 Initial 包中。
            _ => return Err(()),
        }
    }
    Ok(())
}

fn skip_ack(r: &mut Reader<'_>, has_ecn: bool) -> Option<()> {
    let _ = varint(r)?;
    let _ = varint(r)?;
    let range_count = varint(r)?;
    let _ = varint(r)?;
    // 每条 ACK Range 至少占 2 字节，先核对上限避免超大计数空转。
    if range_count > (r.rest().len() / 2) as u64 {
        return None;
    }
    for _ in 0..range_count {
        let _ = varint(r)?;
        let _ = varint(r)?;
    }
    if has_ecn {
        let _ = varint(r)?;
        let _ = varint(r)?;
        let _ = varint(r)?;
    }
    Some(())
}

/// 读取 QUIC 变长整数（RFC 9000 第 16 节）。
pub(crate) fn varint(r: &mut Reader<'_>) -> Option<u64> {
    let first = r.u8()?;
    let head = u64::from(first & 0x3f);
    match first >> 6 {
        0 => Some(head),
        1 => Some(head << 8 | u64::from(r.u8()?)),
        2 => {
            let [a, b, c] = r.array::<3>()?;
            Some(head << 24 | u64::from(a) << 16 | u64::from(b) << 8 | u64::from(c))
        }
        _ => {
            let rest = r.array::<7>()?;
            Some(rest.into_iter().fold(head, |acc, b| acc << 8 | u64::from(b)))
        }
    }
}

/// 写入 QUIC 变长整数（RFC 9000 第 16 节），供乱数据入口与测试打包 Initial 用。
pub(crate) fn put_varint(out: &mut Vec<u8>, v: u64) -> Option<()> {
    if v < (1 << 6) {
        out.push(v as u8);
    } else if v < (1 << 14) {
        out.extend_from_slice(&((v as u16) | 0x4000).to_be_bytes());
    } else if v < (1 << 30) {
        out.extend_from_slice(&((v as u32) | 0x8000_0000).to_be_bytes());
    } else if v < (1 << 62) {
        out.extend_from_slice(&(v | 0xc000_0000_0000_0000).to_be_bytes());
    } else {
        return None;
    }
    Some(())
}

/// 按 RFC 9001 / RFC 9369 加密并加上头保护，构造一条真实的 Initial 包（固定 4 字节包号）。
pub(crate) fn seal_initial(
    version: Version,
    dcid: &[u8],
    scid: &[u8],
    token: &[u8],
    pn: u32,
    frames: &[u8],
) -> Option<Vec<u8>> {
    if dcid.len() > MAX_CID || scid.len() > MAX_CID {
        return None;
    }
    let pn_len = 4usize;
    let payload_len = pn_len.checked_add(frames.len())?.checked_add(TAG_LEN)?;
    let mut pkt = Vec::with_capacity(32 + dcid.len() + scid.len() + token.len() + payload_len);
    pkt.push(version.initial_first_bits() | (pn_len - 1) as u8);
    pkt.extend_from_slice(&version.to_wire().to_be_bytes());
    pkt.push(dcid.len() as u8);
    pkt.extend_from_slice(dcid);
    pkt.push(scid.len() as u8);
    pkt.extend_from_slice(scid);
    put_varint(&mut pkt, token.len() as u64)?;
    pkt.extend_from_slice(token);
    put_varint(&mut pkt, payload_len as u64)?;
    let pn_offset = pkt.len();
    pkt.extend_from_slice(&pn.to_be_bytes());

    let mut keys = InitialKeys::derive(version, dcid)?;
    let mut body = frames.to_vec();
    let tag = keys.seal(u64::from(pn), &pkt, &mut body)?;
    body.extend_from_slice(&tag);
    // 4 字节包号时，采样正好是密文+标签的前 16 字节（RFC 9001 第 5.4.2 节）。
    let sample = *body.first_chunk::<SAMPLE_LEN>()?;
    let mask = keys.header_mask(sample)?;
    if let Some(first) = pkt.first_mut() {
        *first ^= mask[0] & 0x0f;
    }
    for (dst, &m) in pkt.get_mut(pn_offset..pn_offset + pn_len)?.iter_mut().zip(mask.get(1..5)?) {
        *dst ^= m;
    }
    pkt.extend_from_slice(&body);
    Some(pkt)
}

/// 乱数据入口：把输入切分成多个 UDP 数据报喂给 `Datagrams`。
pub(crate) fn fuzz_datagrams(data: &[u8]) {
    let _ = Datagrams::default().push(data);
    let mut r = Reader::new(data);
    let mut d = Datagrams::default();
    for _ in 0..12 {
        let Some(len) = r.u16() else {
            break;
        };
        let take = usize::from(len).min(r.rest().len());
        let Some(chunk) = r.take(take) else {
            break;
        };
        let _ = d.push(chunk);
        if r.is_empty() {
            break;
        }
    }
}

/// 乱数据入口：先把任意输入正确加密成合法 QUIC Initial 包，再交给 `Datagrams` 解析乱帧。
pub(crate) fn fuzz_frames(data: &[u8]) {
    let Some((&ctrl, body)) = data.split_first() else {
        return;
    };
    let version = if ctrl & 1 == 0 { Version::V1 } else { Version::V2 };
    let dcid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
    let body = body.get(..ENOUGH.saturating_sub(64)).unwrap_or(body);
    if let Some(pkt) = seal_initial(version, &dcid, &[], &[], 0, body) {
        let _ = Datagrams::default().push(&pkt);
    }
    // 同时把乱帧拆成两三个真实加密包连续送入，覆盖跨包重组与换 DCID 路径。
    let parts = usize::from((ctrl >> 1) & 3) + 2;
    let step = (body.len() / parts).max(1);
    let mut d = Datagrams::default();
    for (idx, chunk) in body.chunks(step).take(parts).enumerate() {
        let cid = if ctrl & 8 != 0 && idx == 1 { dcid.get(..4).unwrap_or(&dcid) } else { &dcid };
        if let Some(pkt) = seal_initial(version, cid, &[], &[], idx as u32, chunk) {
            let _ = d.push(&pkt);
        }
    }
}
