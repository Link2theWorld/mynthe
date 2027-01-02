//! 头部压缩（QPACK，RFC 9204）。
//!
//! 发的时候不压缩内容；收的时候只认编号固定的那张表，会随连接变化的那张在开头就声明不用。

use std::sync::LazyLock;

use hello::wire::{Put, Reader};

/// 一项头：名字和值。
pub type Field = (Box<[u8]>, Box<[u8]>);

/// 一组头最多几项。
const MOST: usize = 128;

/// 编号固定的那张表（RFC 9204 附录 A），从 0 数。
const FIXED: [(&str, &str); 99] = [
    (":authority", ""),
    (":path", "/"),
    ("age", "0"),
    ("content-disposition", ""),
    ("content-length", "0"),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("referer", ""),
    ("set-cookie", ""),
    (":method", "CONNECT"),
    (":method", "DELETE"),
    (":method", "GET"),
    (":method", "HEAD"),
    (":method", "OPTIONS"),
    (":method", "POST"),
    (":method", "PUT"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "103"),
    (":status", "200"),
    (":status", "304"),
    (":status", "404"),
    (":status", "503"),
    ("accept", "*/*"),
    ("accept", "application/dns-message"),
    ("accept-encoding", "gzip, deflate, br"),
    ("accept-ranges", "bytes"),
    ("access-control-allow-headers", "cache-control"),
    ("access-control-allow-headers", "content-type"),
    ("access-control-allow-origin", "*"),
    ("cache-control", "max-age=0"),
    ("cache-control", "max-age=2592000"),
    ("cache-control", "max-age=604800"),
    ("cache-control", "no-cache"),
    ("cache-control", "no-store"),
    ("cache-control", "public, max-age=31536000"),
    ("content-encoding", "br"),
    ("content-encoding", "gzip"),
    ("content-type", "application/dns-message"),
    ("content-type", "application/javascript"),
    ("content-type", "application/json"),
    ("content-type", "application/x-www-form-urlencoded"),
    ("content-type", "image/gif"),
    ("content-type", "image/jpeg"),
    ("content-type", "image/png"),
    ("content-type", "text/css"),
    ("content-type", "text/html; charset=utf-8"),
    ("content-type", "text/plain"),
    ("content-type", "text/plain;charset=utf-8"),
    ("range", "bytes=0-"),
    ("strict-transport-security", "max-age=31536000"),
    ("strict-transport-security", "max-age=31536000; includesubdomains"),
    ("strict-transport-security", "max-age=31536000; includesubdomains; preload"),
    ("vary", "accept-encoding"),
    ("vary", "origin"),
    ("x-content-type-options", "nosniff"),
    ("x-xss-protection", "1; mode=block"),
    (":status", "100"),
    (":status", "204"),
    (":status", "206"),
    (":status", "302"),
    (":status", "400"),
    (":status", "403"),
    (":status", "421"),
    (":status", "425"),
    (":status", "500"),
    ("accept-language", ""),
    ("access-control-allow-credentials", "FALSE"),
    ("access-control-allow-credentials", "TRUE"),
    ("access-control-allow-headers", "*"),
    ("access-control-allow-methods", "get"),
    ("access-control-allow-methods", "get, post, options"),
    ("access-control-allow-methods", "options"),
    ("access-control-expose-headers", "content-length"),
    ("access-control-request-headers", "content-type"),
    ("access-control-request-method", "get"),
    ("access-control-request-method", "post"),
    ("alt-svc", "clear"),
    ("authorization", ""),
    ("content-security-policy", "script-src 'none'; object-src 'none'; base-uri 'none'"),
    ("early-data", "1"),
    ("expect-ct", ""),
    ("forwarded", ""),
    ("if-range", ""),
    ("origin", ""),
    ("purpose", "prefetch"),
    ("server", ""),
    ("timing-allow-origin", "*"),
    ("upgrade-insecure-requests", "1"),
    ("user-agent", ""),
    ("x-forwarded-for", ""),
    ("x-frame-options", "deny"),
    ("x-frame-options", "sameorigin"),
];

/// 写一组头。名字要是小写的。
pub fn pack(fields: &[(&str, &[u8])]) -> Vec<u8> {
    // 前两字节说明没有用到会变的那张表。
    let mut out = vec![0, 0];
    for (name, value) in fields {
        let whole = FIXED.iter().position(|(n, v)| n == name && v.as_bytes() == *value);
        if let Some(at) = whole {
            put_integer(&mut out, 0xc0, 6, at);
            continue;
        }
        match FIXED.iter().position(|(n, _)| n == name) {
            Some(at) => put_integer(&mut out, 0x50, 4, at),
            None => put_text(&mut out, 0x20, 3, name.as_bytes()),
        }
        put_text(&mut out, 0, 7, value);
    }
    out
}

/// 读一组头。用到了会变的那张表，或者写得不对，都是 `None`。
pub fn unpack(block: &[u8]) -> Option<Vec<Field>> {
    let mut r = Reader::new(block);
    // 开头两个数都是零才说明没用到会变的那张表。
    if r.array()? != [0, 0] {
        return None;
    }
    let mut out: Vec<Field> = Vec::new();
    while let Some(first) = r.u8() {
        if out.len() == MOST {
            return None;
        }
        let fixed = |at| FIXED.get(at).map(|(n, v): &(&str, &str)| (n.as_bytes(), v.as_bytes()));
        out.push(match first {
            // 名字和值都在固定表里
            0xc0.. => fixed(integer(&mut r, first, 6)?).map(|(n, v)| (n.into(), v.into()))?,
            // 名字在固定表里
            0x50..=0x5f | 0x70..=0x7f => {
                let (name, _) = fixed(integer(&mut r, first, 4)?)?;
                (name.into(), text(&mut r, 7)?.into())
            }
            0x20..=0x3f => {
                let len = integer(&mut r, first, 3)?;
                let name = plain(r.take(len)?, first & 0x08 != 0)?;
                (name.into(), text(&mut r, 7)?.into())
            }
            _ => return None,
        });
    }
    Some(out)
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

fn put_integer(out: &mut Vec<u8>, first: u8, bits: u32, n: usize) {
    let full = (1 << bits) - 1;
    if n < full {
        out.push(first | n as u8);
    } else {
        out.push(first | full as u8);
        let mut rest = n - full;
        while rest >= 0x80 {
            out.push(rest as u8 | 0x80);
            rest >>= 7;
        }
        out.push(rest as u8);
    }
}

fn put_text(out: &mut Vec<u8>, first: u8, bits: u32, text: &[u8]) {
    put_integer(out, first, bits, text.len());
    out.bytes(text);
}

fn text(r: &mut Reader<'_>, bits: u32) -> Option<Vec<u8>> {
    let first = r.u8()?;
    let len = integer(r, first, bits)?;
    plain(r.take(len)?, first >> bits & 1 == 1)
}

fn plain(raw: &[u8], packed: bool) -> Option<Vec<u8>> {
    if packed { inflate(raw) } else { Some(raw.to_vec()) }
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
fn inflate(data: &[u8]) -> Option<Vec<u8>> {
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
    let _ = unpack(data);
    let _ = inflate(data);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(text: &str) -> Vec<u8> {
        hello::template::hex(text).unwrap()
    }

    #[test]
    fn inflates_the_examples_in_the_standard() {
        // RFC 7541 附录 C.4 和 C.6
        for (packed, text) in [
            ("f1e3c2e5f23a6ba0ab90f4ff", "www.example.com"),
            ("a8eb10649cbf", "no-cache"),
            ("25a849e95ba97d7f", "custom-key"),
            ("6402", "302"),
            ("d07abe941054d444a8200595040b8166e082a62d1bff", "Mon, 21 Oct 2013 20:13:21 GMT"),
            ("9d29ad171863c78f0b97c8e9ae82ae43d3", "https://www.example.com"),
        ] {
            assert_eq!(inflate(&hex(packed)).unwrap(), text.as_bytes());
        }
        // 补齐的不是一、补了一整个字节、出现“结束”，都不收。
        for bad in ["18", "6402ff", "ffffffff"] {
            assert_eq!(inflate(&hex(bad)), None);
        }
    }

    #[test]
    fn what_is_packed_comes_back() {
        let long = "很长".repeat(200);
        let fields: [(&str, &[u8]); 8] = [
            (":method", b"CONNECT"),
            (":authority", b"a.example:443"),
            ("x-frame-options", b"sameorigin"),
            ("x-frame-options", b"no"),
            ("user-agent", b""),
            ("user-agent", b"x"),
            ("padding-type-request", b"1, 0"),
            ("a", long.as_bytes()),
        ];
        let packed = pack(&fields);
        let back = unpack(&packed).unwrap();
        assert!(back.iter().map(|(n, v)| (&**n, &**v)).eq(fields.map(|(n, v)| (n.as_bytes(), v))));
        for cut in 1..packed.len() {
            // 少一截就读不全，不能当成是完整的。
            assert_ne!(unpack(&packed[..cut]).map(|f| f.len()), Some(fields.len()), "{cut}");
        }
    }

    #[test]
    fn refuses_what_was_never_agreed() {
        for (bad, why) in [
            ("0100", "用了会变的表"),
            ("000080", "指着会变的表"),
            ("0000ff25", "固定表没有这一项"),
            ("0000ffffffffffff7f", "数字太长"),
            ("00", "不完整"),
        ] {
            assert_eq!(unpack(&hex(bad)), None, "{why}");
        }
        assert_eq!(unpack(&hex("0000db")).unwrap(), [(b":status"[..].into(), b"404"[..].into())]);
        let many = [&[0, 0][..], &[0xdb; 200]].concat();
        assert_eq!(unpack(&many), None);
    }
}
