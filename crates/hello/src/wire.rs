//! 读写报文的小工具。读越界返回 `None`，不会崩溃。

/// 从前往后读一段字节。
#[derive(Clone, Copy)]
pub struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self(data)
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn rest(&self) -> &'a [u8] {
        self.0
    }

    pub fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, tail) = self.0.split_at_checked(n)?;
        self.0 = tail;
        Some(head)
    }

    pub fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        let (head, tail) = self.0.split_first_chunk::<N>()?;
        self.0 = tail;
        Some(*head)
    }

    pub fn u8(&mut self) -> Option<u8> {
        self.array::<1>().map(|[b]| b)
    }

    pub fn u16(&mut self) -> Option<u16> {
        self.array().map(u16::from_be_bytes)
    }

    pub fn u24(&mut self) -> Option<usize> {
        self.array::<3>()
            .map(|[a, b, c]| usize::from(a) << 16 | usize::from(b) << 8 | usize::from(c))
    }

    /// 前面带 1 字节长度的一段。
    pub fn vec8(&mut self) -> Option<Reader<'a>> {
        let n = self.u8()?;
        self.take(n.into()).map(Reader)
    }

    /// 前面带 2 字节长度的一段。
    pub fn vec16(&mut self) -> Option<Reader<'a>> {
        let n = self.u16()?;
        self.take(n.into()).map(Reader)
    }

    /// 前面带 3 字节长度的一段。
    pub fn vec24(&mut self) -> Option<Reader<'a>> {
        let n = self.u24()?;
        self.take(n).map(Reader)
    }

    /// 剩下的全部当作一串两字节的编号。
    pub fn codes(mut self) -> Option<Vec<u16>> {
        let mut out = Vec::with_capacity(self.0.len() / 2);
        while !self.is_empty() {
            out.push(self.u16()?);
        }
        Some(out)
    }
}

/// 往后面写报文。带长度的段先留空，写完再回填。
pub trait Put {
    fn u8(&mut self, v: u8);
    fn u16(&mut self, v: u16);
    fn bytes(&mut self, v: &[u8]);
    /// 写一段前面带 `width` 字节长度的内容。
    fn sized(&mut self, width: usize, body: impl FnOnce(&mut Self));
}

impl Put for Vec<u8> {
    fn u8(&mut self, v: u8) {
        self.push(v);
    }

    fn u16(&mut self, v: u16) {
        self.extend_from_slice(&v.to_be_bytes());
    }

    fn bytes(&mut self, v: &[u8]) {
        self.extend_from_slice(v);
    }

    fn sized(&mut self, width: usize, body: impl FnOnce(&mut Self)) {
        let at = self.len();
        self.resize(at + width, 0);
        body(self);
        let len = (self.len() - at - width).to_be_bytes();
        let low = len.get(len.len().saturating_sub(width)..).unwrap_or(&[]);
        if let Some(slot) = self.get_mut(at..at + width) {
            slot.copy_from_slice(low);
        }
    }
}

/// RFC 8701 留给浏览器随便填的编号：两个字节相同，低四位是 a。
pub fn is_grease(code: u16) -> bool {
    let [a, b] = code.to_be_bytes();
    a == b && a & 0x0f == 0x0a
}

/// 标准 base64（RFC 4648 第 4 节）。
pub fn base64(input: &[u8]) -> String {
    encode_b64(input, b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/", true)
}

/// 不带补位的 base64url（RFC 4648 第 5 节）。
pub fn base64url(input: &[u8]) -> String {
    encode_b64(input, b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_", false)
}

fn encode_b64(input: &[u8], table: &[u8; 64], pad: bool) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for group in input.chunks(3) {
        let bits = (0..3).fold(0u32, |n, i| (n << 8) | group.get(i).map_or(0, |b| u32::from(*b)));
        for i in 0..4 {
            if i <= group.len() {
                if let Some(letter) = table.get(((bits >> (18 - 6 * i)) & 63) as usize) {
                    out.push(char::from(*letter));
                }
            } else if pad {
                out.push('=');
            }
        }
    }
    out
}

/// 解 base64（RFC 4648）。两种字母表都认，末尾的 `=` 可有可无；夹着别的字符就不收。
pub fn unbase64(text: &str) -> Option<Vec<u8>> {
    let text = text.trim_end_matches('=');
    let (mut out, mut bits, mut have) = (Vec::with_capacity(text.len() * 3 / 4), 0u32, 0u32);
    for c in text.bytes() {
        let value = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        };
        bits = bits << 6 | u32::from(value);
        have += 6;
        if have >= 8 {
            have -= 8;
            out.push((bits >> have & 0xff) as u8);
        }
    }
    // 剩下 6 位说明少了字符；剩下的位不是零说明写错了。
    (have < 6 && bits & ((1 << have) - 1) == 0).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reading_past_the_end_is_none() {
        let mut r = Reader::new(&[0, 3, 1, 2]);
        assert!(r.vec16().is_none());
        let mut r = Reader::new(&[1, 7, 9]);
        assert_eq!(r.vec8().unwrap().rest(), [7]);
        assert_eq!(r.u16(), None);
        assert_eq!(r.u8(), Some(9));
    }

    #[test]
    fn lengths_are_filled_in_afterwards() {
        let mut v = vec![9];
        v.sized(2, |v| v.sized(1, |v| v.bytes(&[1, 2])));
        assert_eq!(v, [9, 0, 3, 2, 1, 2]);
    }

    #[test]
    fn grease_values() {
        assert!(is_grease(0x0a0a) && is_grease(0xfafa));
        assert!(!is_grease(0x0a1a) && !is_grease(0x1301));
    }

    #[test]
    fn base64_reads_both_alphabets() {
        // RFC 4648 第 10 节的例子。
        for (text, plain) in [("", ""), ("Zg==", "f"), ("Zm8", "fo"), ("Zm9vYmFy", "foobar")] {
            assert_eq!(unbase64(text).as_deref(), Some(plain.as_bytes()));
        }
        assert_eq!(unbase64("-_-_"), unbase64("+/+/"));
        for bad in ["Z", "Zh==", "Zm 8", "Zm8\n"] {
            assert_eq!(unbase64(bad), None, "{bad:?}");
        }
    }
}
