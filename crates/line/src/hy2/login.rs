//! 登录：连上以后装成一次 HTTP/3 请求，`POST https://hysteria/auth`，密码放在请求头里。
//!
//! 只写了登录这一下要用的 HTTP/3（RFC 9114）和头部压缩（QPACK，RFC 9204）：
//! 发的时候不压缩内容，收的时候只认编号固定的那张表，会随连接变化的那张在开头就声明不用。
//! 回应里只有状态码和两项设置有用，别的读过去就算。

use std::sync::LazyLock;

use hello::wire::{Put, Reader};
use model::Secret;
use quinn::{Connection, SendStream};

use super::wire::{number, padding, put_number, put_sized};
use crate::LineError;

const DATA: u64 = 0;
const HEADERS: u64 = 1;
const SETTINGS: u64 = 4;
/// 留给以后用的帧编号，对方必须当没看见（RFC 9114 第 7.2.8 节）。
const RESERVED: u8 = 0x21;
/// 协议说明规定的“登录成功”。
const WELCOME: u16 = 233;
/// 回应最多收这么多，再长就不对劲了。
const MOST: usize = 64 << 10;

/// 发在控制流上，对方会回一个“收到”，别的什么也不做。
pub const NUDGE: [u8; 2] = [RESERVED, 0];

/// 服务器最多肯收多快（字节每秒）。
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Limit {
    /// 零是不限。
    Bytes(u64),
    /// 它也不知道，让我们自己摸索。
    Unknown,
}

#[derive(Debug, PartialEq)]
pub struct Answer {
    status: u16,
    pub datagrams: bool,
    pub limit: Limit,
}

/// 登录。`down` 是我们的下行带宽（字节每秒，零是不知道）。
/// 一起返回的控制流不能关，关了服务器会断开连接（RFC 9114 第 6.2.1 节）。
pub async fn login(
    quic: &Connection,
    password: &Secret,
    down: u64,
) -> Result<(Answer, SendStream), LineError> {
    let lost = |_| LineError::Closed;
    let mut control = quic.open_uni().await.map_err(lost)?;
    // 流的种类是 0（控制流），接着是一个空的设置帧：两张表的大小默认就是零。
    control.write_all(&[0, SETTINGS as u8, 0]).await.map_err(|_| LineError::Closed)?;

    let (mut send, mut recv) = quic.open_bi().await.map_err(lost)?;
    send.write_all(&request(password, down)?).await.map_err(|_| LineError::Closed)?;
    let _ = send.finish();
    let mut seen = Vec::new();
    let answer = loop {
        if let Some(answer) = answer(&seen)? {
            break answer;
        }
        let more = recv.read_chunk(MOST, true).await.map_err(|_| LineError::Closed)?;
        seen.extend_from_slice(&more.ok_or(LineError::Closed)?.bytes);
        if seen.len() > MOST {
            return Err(LineError::Protocol("登录的回应太长"));
        }
    };
    // 密码不对时，服务器会装成普通网站，回别的状态码。
    if answer.status == WELCOME { Ok((answer, control)) } else { Err(LineError::Auth) }
}

fn request(password: &Secret, down: u64) -> Result<Vec<u8>, LineError> {
    // 前两字节说明没有用到会变的那张表。后面几个是固定表里的编号（RFC 9204 附录 A）。
    let mut block = vec![0, 0, 0xc0 | 20, 0xc0 | 23]; // :method POST、:scheme https
    for (name, value) in [(1, "/auth"), (0, "hysteria")] {
        block.push(0x50 | name); // :path、:authority
        put_text(&mut block, 0, 7, value.as_bytes());
    }
    let padding = padding(256, 2048)?;
    let down = down.to_string();
    for (name, value) in [
        ("hysteria-auth", password.reveal().as_bytes()),
        ("hysteria-cc-rx", down.as_bytes()),
        ("hysteria-padding", &padding),
    ] {
        put_text(&mut block, 0x20, 3, name.as_bytes());
        put_text(&mut block, 0, 7, value);
    }
    let mut out = Vec::with_capacity(block.len() + 8);
    put_number(&mut out, HEADERS);
    put_sized(&mut out, &block);
    Ok(out)
}

/// 从收到的内容里找回应。还没收全时是 `Ok(None)`。
fn answer(data: &[u8]) -> Result<Option<Answer>, LineError> {
    let bad = LineError::Protocol("登录的回应读不懂");
    let mut r = Reader::new(data);
    loop {
        let (Some(kind), Some(len)) = (number(&mut r), number(&mut r)) else { return Ok(None) };
        let Some(body) = usize::try_from(len).ok().and_then(|n| r.take(n)) else { return Ok(None) };
        match kind {
            HEADERS => match fields(body) {
                Some(answer) if answer.status < 200 => {} // 后面还有正式的回应
                Some(answer) => return Ok(Some(answer)),
                None => return Err(bad),
            },
            DATA => return Err(bad),
            _ => {}
        }
    }
}

/// 读一组头。
fn fields(block: &[u8]) -> Option<Answer> {
    let mut r = Reader::new(block);
    // 开头两个数都是零才说明没用到会变的那张表。
    if r.array()? != [0, 0] {
        return None;
    }
    let mut out = Answer { status: 0, datagrams: false, limit: Limit::Bytes(0) };
    while let Some(first) = r.u8() {
        match first {
            // 名字和值都在固定表里
            0xc0.. => {
                if let Some(status) = fixed(integer(&mut r, first, 6)?)? {
                    out.status = status;
                }
            }
            // 名字在固定表里
            0x50..=0x5f | 0x70..=0x7f => {
                let status = fixed(integer(&mut r, first, 4)?)?.is_some();
                let value = text(&mut r, 7)?;
                if status {
                    out.status = std::str::from_utf8(&value).ok()?.parse().ok()?;
                }
            }
            0x20..=0x3f => {
                let len = integer(&mut r, first, 3)?;
                let name = plain(r.take(len)?, first & 0x08 != 0)?;
                let value = text(&mut r, 7)?;
                match &*name {
                    b"hysteria-udp" => out.datagrams = value == b"true",
                    b"hysteria-cc-rx" if value == b"auto" => out.limit = Limit::Unknown,
                    b"hysteria-cc-rx" => {
                        out.limit = Limit::Bytes(std::str::from_utf8(&value).ok()?.parse().ok()?);
                    }
                    _ => {}
                }
            }
            _ => return None,
        }
    }
    Some(out)
}

/// 固定表里这一项是不是状态码，是几。表里没有这一项时返回 `None`。
fn fixed(at: usize) -> Option<Option<u16>> {
    const EARLY: [u16; 5] = [103, 200, 304, 404, 503]; // 第 24 到 28 项
    const LATE: [u16; 9] = [100, 204, 206, 302, 400, 403, 421, 425, 500]; // 第 63 到 71 项
    let late = || at.checked_sub(63).and_then(|n| LATE.get(n));
    let found = at.checked_sub(24).and_then(|n| EARLY.get(n)).or_else(late);
    (at < 99).then_some(found.copied())
}

/// 头几位放在一个字节里剩下的地方，放不下再往后接（RFC 7541 第 5.1 节）。
fn integer(r: &mut Reader<'_>, first: u8, bits: u32) -> Option<usize> {
    let full = (1 << bits) - 1;
    let mut value = usize::from(first) & full;
    if value == full {
        // 我们收的内容不超过 64 KB，三个字节足够了，更长的就是乱写的。
        for shift in [0, 7, 14] {
            let next = usize::from(r.u8()?);
            value += (next & 0x7f) << shift;
            if next < 0x80 {
                return Some(value);
            }
        }
        return None;
    }
    Some(value)
}

fn put_text(out: &mut Vec<u8>, first: u8, bits: u32, text: &[u8]) {
    let (full, len) = ((1 << bits) - 1, text.len());
    if len < full {
        out.push(first | len as u8);
    } else {
        out.push(first | full as u8);
        let mut rest = len - full;
        while rest >= 0x80 {
            out.push(rest as u8 | 0x80);
            rest >>= 7;
        }
        out.push(rest as u8);
    }
    out.bytes(text);
}

fn text(r: &mut Reader<'_>, bits: u32) -> Option<Vec<u8>> {
    let first = r.u8()?;
    let len = integer(r, first, bits)?;
    plain(r.take(len)?, first >> bits & 1 == 1)
}

fn plain(raw: &[u8], packed: bool) -> Option<Vec<u8>> {
    if packed { unpack(raw) } else { Some(raw.to_vec()) }
}

/// 每个字节的编码有几位（RFC 7541 附录 B），最后一个是“结束”。
/// 编码本身不用写：先按长短、再按大小排好队，依次加一就是。
const LENGTHS: [u8; 257] = [
    13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 30, 28,
    28, 28, 28, 28, 28, 28, 28, 28, 6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6, //
    5, 5, 5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10, 13, 6, 7, 7, 7, 7, 7, 7, //
    7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6, //
    15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6, 6, 5, 6, 7, 6, 5, 5, 6, 7, 7, //
    7, 7, 7, 15, 11, 14, 13, 28, 20, 22, 20, 20, 22, 22, 22, 23, 22, 23, 23, 23, 23, 23, 24, 23,
    24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24, 22, 21, 20, 22, 22, 23, 23, 21,
    23, 22, 22, 24, 21, 22, 23, 23, 21, 21, 22, 21, 23, 22, 23, 23, 20, 22, 22, 22, 23, 22, 22, 23,
    26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25, 19, 21, 26, 27, 27, 26, 27, 24,
    21, 21, 26, 26, 28, 27, 27, 27, 20, 24, 20, 21, 22, 21, 21, 23, 22, 22, 25, 25, 24, 24, 26, 23,
    26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26, 30,
];

/// 每种长度的编码从几开始，对应哪些字节。
static CODES: LazyLock<Vec<(u32, Vec<usize>)>> = LazyLock::new(|| {
    let mut next = 0;
    let of_length = |bits| {
        let which = LENGTHS.iter().enumerate().filter(move |(_, l)| **l == bits);
        let bytes: Vec<_> = which.map(|(byte, _)| byte).collect();
        next *= 2;
        let first = next;
        next += bytes.len() as u32;
        (first, bytes)
    };
    (1..=30).map(of_length).collect()
});

/// 解开压缩过的文字（RFC 7541 第 5.2 节）。
fn unpack(data: &[u8]) -> Option<Vec<u8>> {
    let (mut out, mut code, mut bits) = (Vec::new(), 0u32, 0usize);
    for at in 0..data.len() * 8 {
        code = code << 1 | u32::from(data.get(at / 8)? >> (7 - at % 8) & 1);
        let (first, bytes) = CODES.get(bits)?;
        bits += 1;
        if let Some(byte) = code.checked_sub(*first).and_then(|n| bytes.get(n as usize)) {
            out.push(u8::try_from(*byte).ok()?);
            (code, bits) = (0, 0);
        }
    }
    // 剩下不满一个字节，全用一补齐。
    (bits < 8 && code + 1 == 1 << bits).then_some(out)
}

pub fn fuzz(data: &[u8]) {
    let _ = answer(data);
    let _ = fields(data);
    let _ = unpack(data);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(text: &str) -> Vec<u8> {
        hello::template::hex(text).unwrap()
    }

    #[test]
    fn unpacks_the_examples_in_the_standard() {
        // RFC 7541 附录 C.4 和 C.6
        for (packed, text) in [
            ("f1e3c2e5f23a6ba0ab90f4ff", "www.example.com"),
            ("a8eb10649cbf", "no-cache"),
            ("25a849e95ba97d7f", "custom-key"),
            ("6402", "302"),
            ("d07abe941054d444a8200595040b8166e082a62d1bff", "Mon, 21 Oct 2013 20:13:21 GMT"),
            ("9d29ad171863c78f0b97c8e9ae82ae43d3", "https://www.example.com"),
        ] {
            assert_eq!(unpack(&hex(packed)).unwrap(), text.as_bytes());
        }
        // 补齐的不是一、补了一整个字节、出现“结束”，都不收。
        for bad in ["18", "6402ff", "ffffffff"] {
            assert_eq!(unpack(&hex(bad)), None);
        }
    }

    #[test]
    fn request_can_be_read_back() {
        let sent = request(&Secret::new("密码 very long ".repeat(40)), 25_000_000).unwrap();
        let mut r = Reader::new(&sent);
        assert_eq!(number(&mut r), Some(HEADERS));
        let block = super::super::wire::sized(&mut r).unwrap();
        assert!(r.is_empty());
        assert_eq!(fields(block).unwrap().limit, Limit::Bytes(25_000_000));
        let find = |text: &str| block.windows(text.len()).any(|w| w == text.as_bytes());
        assert!(find("/auth") && find("hysteria-auth") && find(&"密码 very long ".repeat(40)));
    }

    fn frame(kind: u64, body: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        put_number(&mut out, kind);
        put_sized(&mut out, body);
        out
    }

    #[test]
    fn reads_answers() {
        // 状态码 233 不在固定表里，写成“名字在第 24 项”加压缩过的值。
        let mut block = hex("00005f0982");
        block.extend(hex("113f"));
        assert_eq!(fields(&block).map(|a| a.status), None, "压缩过的内容不完整");
        let mut block = hex("00005f0903");
        block.extend(b"233");
        for (name, value) in [("hysteria-udp", "true"), ("hysteria-cc-rx", "auto"), ("date", "x")] {
            put_text(&mut block, 0x20, 3, name.as_bytes());
            put_text(&mut block, 0, 7, value.as_bytes());
        }
        let want = Answer { status: 233, datagrams: true, limit: Limit::Unknown };
        // 前面可以有不认识的帧和“请稍等”的回应。
        let all = [frame(0x40, b"??"), frame(HEADERS, &hex("0000d8")), frame(HEADERS, &block)];
        let all = all.concat();
        for cut in 0..all.len() {
            assert_eq!(answer(&all[..cut]).unwrap(), None);
        }
        assert_eq!(answer(&all).unwrap(), Some(want));

        for (bad, why) in [
            (frame(DATA, b"x"), "先来了正文"),
            (frame(HEADERS, &hex("0100")), "用了会变的表"),
            (frame(HEADERS, &hex("000080")), "指着会变的表"),
            (frame(HEADERS, &hex("0000ff25")), "固定表没有这一项"),
            (frame(HEADERS, &hex("0000ffffffffffff7f")), "数字太长"),
        ] {
            assert!(answer(&bad).is_err(), "{why}");
        }
        let not_found = answer(&frame(HEADERS, &hex("0000db"))).unwrap().unwrap();
        assert_eq!(not_found.status, 404);
    }
}
