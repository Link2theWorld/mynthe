//! 写 `.mrs` 规则集：用户自己加的名单压紧一份，下次读得快。
//!
//! 排法见 `mrs.rs` 开头，写出来的和官方程序写的一样，别的软件也读得了。

use std::collections::{BTreeSet, VecDeque};
use std::net::IpAddr;

use model::SetKind;
use ruzstd::encoding::{CompressionLevel, compress_to_vec};

use crate::address::AddressSetBuilder;

/// 一行一条的名单压成一份。两种都不是、里面有读不懂的，就是空的。
pub fn pack(text: &str, kind: SetKind) -> Option<Vec<u8>> {
    let lines = text.lines().map(str::trim).filter(|l| !l.is_empty());
    let open = match kind {
        SetKind::Names => names(lines)?,
        SetKind::Addresses => addresses(lines)?,
        SetKind::Mixed => return None,
    };
    Some(compress_to_vec(&open[..], CompressionLevel::Fastest))
}

/// 开头：记号、种类、条数、没有附加内容、正文的版本。
fn head(kind: u8, count: usize) -> Vec<u8> {
    let mut open = b"MRS\x01".to_vec();
    open.push(kind);
    put(&mut open, count);
    put(&mut open, 0);
    open.push(1);
    open
}

fn put(open: &mut Vec<u8>, number: usize) {
    open.extend((number as u64).to_be_bytes());
}

fn addresses<'a>(lines: impl Iterator<Item = &'a str>) -> Option<Vec<u8>> {
    let (mut set, mut count) = (AddressSetBuilder::new(), 0);
    for line in lines {
        set.add_str(line).then_some(())?;
        count += 1;
    }
    let ranges = set.build().ranges();
    let mut open = head(1, count);
    put(&mut open, ranges.len());
    let wide = |ip: IpAddr| match ip {
        IpAddr::V4(ip) => ip.to_ipv6_mapped().octets(),
        IpAddr::V6(ip) => ip.octets(),
    };
    for (from, to) in ranges {
        open.extend(wide(from));
        open.extend(wide(to));
    }
    Some(open)
}

/// 一长串比特，低位在前，64 个一组。
#[derive(Default)]
struct Bits {
    words: Vec<u64>,
    len: usize,
}

impl Bits {
    fn push(&mut self, on: bool) {
        if self.len.is_multiple_of(64) {
            self.words.push(0);
        }
        if let Some(last) = self.words.last_mut() {
            *last |= u64::from(on) << (self.len % 64);
        }
        self.len += 1;
    }

    fn write(&self, open: &mut Vec<u8>) {
        put(open, self.words.len());
        self.words.iter().for_each(|w| open.extend(w.to_be_bytes()));
    }
}

fn names<'a>(lines: impl Iterator<Item = &'a str>) -> Option<Vec<u8>> {
    let (mut all, mut count) = (BTreeSet::new(), 0);
    let back = |name: &str| name.chars().rev().collect::<String>().into_bytes();
    for line in lines {
        let name = line.to_ascii_lowercase();
        if name.len() > 255 || name.contains(char::is_whitespace) {
            return None;
        }
        // `+.a` 连它自己也算，`.a` 只算下面的。
        if let Some(rest) = name.strip_prefix("+.") {
            all.insert(back(rest));
            all.insert(back(&name));
        } else if name.starts_with('.') {
            all.insert(back(&format!("+{name}")));
        } else {
            all.insert(back(&name));
        }
        count += 1;
    }
    let all: Vec<_> = all.into_iter().collect();
    let (ends, shape, letters) = tree(&all);
    let mut open = head(0, count);
    ends.write(&mut open);
    shape.write(&mut open);
    put(&mut open, letters.len());
    open.extend(letters);
    Some(open)
}

/// 倒着写、排好序的名字排成一层一层的字典树。
fn tree(all: &[Vec<u8>]) -> (Bits, Bits, Vec<u8>) {
    let (mut ends, mut shape, mut letters) = (Bits::default(), Bits::default(), Vec::new());
    // 一个节点：下面是哪几个名字，走到第几个字了。
    let mut next = VecDeque::from([(all, 0usize)]);
    while let Some((mut some, depth)) = next.pop_front() {
        let end = some.first().is_some_and(|name| name.len() == depth);
        if end {
            some = some.get(1..).unwrap_or_default();
        }
        ends.push(end);
        for part in some.chunk_by(|a, b| a.get(depth) == b.get(depth)) {
            letters.extend(part.first().and_then(|name| name.get(depth)));
            shape.push(false);
            next.push_back((part, depth + 1));
        }
        shape.push(true);
    }
    (ends, shape, letters)
}

#[cfg(test)]
mod tests {
    use std::io::Read;

    use super::*;
    use crate::mrs::{Mrs, read};

    fn open(packed: &[u8]) -> Vec<u8> {
        let mut open = Vec::new();
        ruzstd::decoding::StreamingDecoder::new(packed).unwrap().read_to_end(&mut open).unwrap();
        open
    }

    /// 和官方程序写出来的一个字节都不差。
    #[test]
    fn same_bytes_as_the_original() {
        let text = "1.2.3.0/24\n1.2.4.0/24\n10.0.0.0/8\n2001:db8::/32\n9.9.9.9/32\n";
        let ours = open(&pack(text, SetKind::Addresses).unwrap());
        assert_eq!(ours, open(include_bytes!("../tests/mrs/ip.mrs")));
        let text = "a.test\n+.b.test\n*.c.test\n.d.test\nx.*.e.test\n中文.test\n";
        let ours = open(&pack(text, SetKind::Names).unwrap());
        assert_eq!(ours, open(include_bytes!("../tests/mrs/mix.mrs")));
    }

    /// 拆开以后是原来那些；再压一遍，一个字节都不差。
    #[test]
    fn unpacked_text_packs_the_same() {
        for (file, kind) in [
            (&include_bytes!("../tests/mrs/ip.mrs")[..], SetKind::Addresses),
            (include_bytes!("../tests/mrs/mix.mrs"), SetKind::Names),
        ] {
            let (found, text) = crate::unpack(file).unwrap();
            assert_eq!(found, kind);
            let (ours, theirs) = (open(&pack(&text, kind).unwrap()), open(file));
            // 网段并过，条数不一样；正文要一样。
            assert_eq!(ours[21..], theirs[21..], "{text}");
        }
        let text = "0.0.0.0/0\n::/0\n";
        let all = crate::unpack(&pack(text, SetKind::Addresses).unwrap()).unwrap();
        assert_eq!(all.1, text);
        let odd = "10.0.0.1/32\n10.0.0.2/31\n10.0.0.4/32\n2001:db8::1/128\n";
        let all = crate::unpack(&pack(odd, SetKind::Addresses).unwrap()).unwrap();
        assert_eq!(all.1, odd);
    }

    #[test]
    fn what_we_write_we_can_read() {
        let many: String = (0..20_000).map(|i| format!("+.n{i}.example\nx{i}.test\n")).collect();
        let packed = pack(&many, SetKind::Names).unwrap();
        let Ok(Mrs::Names(set, count)) = read(&packed) else { panic!("该是域名") };
        let set = set.build().unwrap();
        assert_eq!(count, 40_000);
        for yes in ["n7.example", "a.n19999.example", "x0.test"] {
            assert!(set.matches(yes), "{yes}");
        }
        for no in ["n20000.example", "a.x0.test", "example", "test"] {
            assert!(!set.matches(no), "{no}");
        }
        assert!(packed.len() * 3 < many.len(), "{} 比 {}", packed.len(), many.len());
        let packed = pack("", SetKind::Addresses).unwrap();
        assert!(matches!(read(&packed), Ok(Mrs::Addresses(_, 0))));
        assert_eq!(pack("不是网段", SetKind::Addresses), None);
    }
}
