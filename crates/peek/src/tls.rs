//! 从 TLS 开场白（ClientHello）里认出域名（SNI）。
//!
//! 管：TLS 记录层重组（单条零分配、多条拼接）以及 ClientHello 里的 `server_name` 扩展解析；
//! 同时向 QUIC 模块提供不含记录头的 ClientHello 报文解析。
//! 不管：TLS 加密解密、证书校验，也不管 QUIC 帧格式。

use hello::wire::Reader;
use model::Host;

use crate::{ENOUGH, Peek, domain};

/// TLS 握手记录类型（RFC 8446 第 5.1 节）。
pub(crate) const HANDSHAKE_RECORD: u8 = 22;
/// ClientHello 握手消息类型（RFC 8446 第 4 节）。
pub(crate) const CLIENT_HELLO: u8 = 1;
/// 单条 TLS 明文记录长度上限 2^14 字节（RFC 8446 第 5.1 节）。
const MAX_RECORD_PLAIN: usize = 1 << 14;
/// ClientHello 体最小字节数：2 版本 + 32 随机数 + 1 会话号长 + 2 套件长 + 1 压缩长（RFC 8446 第 4.1.2 节）。
pub(crate) const MIN_CLIENT_HELLO: usize = 38;
/// 会话编号最长 32 字节（RFC 8446 第 4.1.2 节）。
const MAX_SESSION_ID: usize = 32;
/// `server_name` 扩展编号与 `host_name` 类型（RFC 6066 第 3 节）。
const EXT_SERVER_NAME: u16 = 0;
const NAME_HOST: u8 = 0;

enum HeaderState {
    Complete(usize),
    Partial,
    Bad,
}

enum Scan {
    /// 整条 ClientHello 在头一条记录里，直接借用切片，不分配内存。
    Single { start: usize, len: usize },
    /// 跨了多条记录，且已经收够整条 ClientHello 的载荷字节。
    Multi { total: usize },
    /// 像 TLS ClientHello，还没收齐。
    More,
    /// 不是合法的 TLS ClientHello。
    Bad,
}

/// 检查 TCP 开头已收到的字节是不是 TLS ClientHello，并提取其中的域名。
pub(crate) fn peek(seen: &[u8]) -> Peek {
    match scan_records(seen) {
        Scan::Single { start, len } => match seen.get(start..start + len) {
            Some(msg) => parse_client_hello(msg).map_or(Peek::Nothing, Peek::Name),
            None => Peek::Nothing,
        },
        Scan::Multi { total } => match assemble_multi(seen, total) {
            Some(buf) => parse_client_hello(&buf).map_or(Peek::Nothing, Peek::Name),
            None => Peek::Nothing,
        },
        Scan::More => Peek::More,
        Scan::Bad => Peek::Nothing,
    }
}

/// 只扫记录头和握手头（前 6 字节），不复制载荷；收到整条 ClientHello 前都是 O(记录数) 零分配。
fn scan_records(seen: &[u8]) -> Scan {
    let (mut pos, mut records, mut payload_have) = (0usize, 0usize, 0usize);
    let (mut hs_head, mut hs_head_len, mut hs_total) = ([0u8; 6], 0usize, None);

    while pos < seen.len() {
        let rem = seen.get(pos..).unwrap_or(&[]);
        let rec_len = match record_header(rem) {
            HeaderState::Complete(n) => n,
            HeaderState::Partial => return Scan::More,
            HeaderState::Bad => return Scan::Bad,
        };
        records += 1;
        let body_start = pos + 5;
        let avail_len = (seen.len() - body_start).min(rec_len);
        let avail = seen.get(body_start..body_start + avail_len).unwrap_or(&[]);

        if hs_head_len < hs_head.len() {
            let take = (hs_head.len() - hs_head_len).min(avail.len());
            if let (Some(dst), Some(src)) =
                (hs_head.get_mut(hs_head_len..hs_head_len + take), avail.get(..take))
            {
                dst.copy_from_slice(src);
                hs_head_len += take;
            }
            if !check_hs_head(hs_head, hs_head_len, &mut hs_total, ENOUGH - 5) {
                return Scan::Bad;
            }
        }

        payload_have += avail.len();
        if let Some(total) = hs_total
            && payload_have >= total
        {
            return if records == 1 {
                Scan::Single { start: 5, len: total }
            } else {
                Scan::Multi { total }
            };
        }
        if avail_len < rec_len {
            return Scan::More;
        }
        pos = body_start + rec_len;
    }
    Scan::More
}

/// 逐字节检查 5 字节 TLS 记录头（RFC 8446 第 5.1 节），不像 TLS 时头几个字节立刻拒绝。
fn record_header(rem: &[u8]) -> HeaderState {
    let Some(&kind) = rem.first() else {
        return HeaderState::Partial;
    };
    if kind != HANDSHAKE_RECORD {
        return HeaderState::Bad;
    }
    // 允许 SSL 3.0 到 TLS 1.2 的记录版本号（0x0300..=0x0303）；TLS 1.3 的记录头也写 0x0301 或 0x0303。
    if let Some(&major) = rem.get(1)
        && major != 3
    {
        return HeaderState::Bad;
    }
    if let Some(&minor) = rem.get(2)
        && minor > 3
    {
        return HeaderState::Bad;
    }
    if let Some(&hi) = rem.get(3)
        && hi > 0x40
    {
        return HeaderState::Bad;
    }
    let Some(&[_, _, _, hi, lo]) = rem.first_chunk::<5>() else {
        return HeaderState::Partial;
    };
    let len = usize::from(u16::from_be_bytes([hi, lo]));
    // RFC 8446 第 5.1 节禁止长度为 0 或超过 2^14 的握手记录。
    if len == 0 || len > MAX_RECORD_PLAIN {
        return HeaderState::Bad;
    }
    HeaderState::Complete(len)
}

/// 检查握手消息前 6 字节：类型（1）、长度（3）和 ClientHello 的 `legacy_version`（2）。
pub(crate) fn check_hs_head(
    head: [u8; 6],
    have: usize,
    total: &mut Option<usize>,
    max_total: usize,
) -> bool {
    let [hs_type, l0, l1, l2, ver_hi, ver_lo] = head;
    if have >= 1 && hs_type != CLIENT_HELLO {
        return false;
    }
    if have >= 4 && total.is_none() {
        let len = usize::from(l0) << 16 | usize::from(l1) << 8 | usize::from(l2);
        let need = 4 + len;
        if len < MIN_CLIENT_HELLO || need > max_total {
            return false;
        }
        *total = Some(need);
    }
    if have >= 5 && ver_hi != 3 {
        return false;
    }
    if have >= 6 && ver_lo > 3 {
        return false;
    }
    true
}

/// 把跨多条记录的 ClientHello 载荷拼成连续缓冲区。
fn assemble_multi(seen: &[u8], total: usize) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(total);
    let mut pos = 0usize;
    while out.len() < total {
        let head = seen.get(pos..pos + 5)?;
        let &[_, _, _, hi, lo] = head.first_chunk::<5>()?;
        let rec_len = usize::from(u16::from_be_bytes([hi, lo]));
        let body_start = pos + 5;
        let want = (total - out.len()).min(rec_len);
        out.extend_from_slice(seen.get(body_start..body_start + want)?);
        pos = body_start + rec_len;
    }
    Some(out)
}

/// 解析完整的 ClientHello 握手报文（含 4 字节握手头，不含记录头；RFC 8446 第 4.1.2 节）。
///
/// 遇到 ECH（draft-ietf-tls-esni）时，外层 ClientHello 里的 `server_name` 仍是公开域名，照样返回。
pub(crate) fn parse_client_hello(message: &[u8]) -> Option<Host> {
    let mut r = Reader::new(message);
    (r.u8()? == CLIENT_HELLO).then_some(())?;
    let mut body = r.vec24()?;
    r.is_empty().then_some(())?;

    let version = body.u16()?;
    (0x0300..=0x0303).contains(&version).then_some(())?;
    body.take(32)?;
    let session_id = body.vec8()?;
    (session_id.rest().len() <= MAX_SESSION_ID).then_some(())?;
    let ciphers = body.vec16()?;
    (!ciphers.is_empty() && ciphers.rest().len().is_multiple_of(2)).then_some(())?;
    let compression = body.vec8()?;
    (!compression.is_empty()).then_some(())?;

    if body.is_empty() {
        return None;
    }
    let exts = body.vec16()?;
    body.is_empty().then_some(())?;
    parse_extensions(exts)
}

/// 遍历所有扩展（RFC 8446 第 4.2 节），同时确认后续扩展格式完整、没有重复的 SNI 扩展。
fn parse_extensions(mut exts: Reader<'_>) -> Option<Host> {
    let mut seen_sni = false;
    let mut host = None;
    while !exts.is_empty() {
        let ext_type = exts.u16()?;
        let ext_body = exts.vec16()?;
        if ext_type == EXT_SERVER_NAME {
            if seen_sni {
                return None;
            }
            seen_sni = true;
            host = parse_sni(ext_body)?;
        }
    }
    host
}

/// 解析 `server_name` 扩展内容（RFC 6066 第 3 节）。外层 `None` 表示格式不合法。
fn parse_sni(mut ext_body: Reader<'_>) -> Option<Option<Host>> {
    let mut list = ext_body.vec16()?;
    (ext_body.is_empty() && !list.is_empty()).then_some(())?;
    let mut found = None;
    while !list.is_empty() {
        let name_type = list.u8()?;
        let name = list.vec16()?.rest();
        (!name.is_empty()).then_some(())?;
        if name_type == NAME_HOST {
            if found.is_some() {
                return None;
            }
            let text = std::str::from_utf8(name).ok()?;
            // RFC 6066 第 3 节禁止在 SNI 中放字面量 IP，非域名一律当成认不出来。
            found = Some(domain(text)?);
        }
    }
    Some(found)
}
