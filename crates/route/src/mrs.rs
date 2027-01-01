//! 读 `.mrs` 规则集：把域名或者网段压紧存放的一种文件，别家订阅和 Myntra 自带的数据都用它。
//!
//! 它没有公开的格式说明。这里写的是拿官方程序当黑盒子，喂已知的名单、看它写出来的字节推出来的；
//! 样本在 `tests/mrs/`。字典树的排法和公开的“简洁字典树”一样（openacid/succinct，MIT）。
//!
//! 整个文件用 Zstandard（RFC 8878）压过。解开以后：
//! `MRS`、版本 1、种类（0 域名，1 网段）、条数（8 字节）、附加内容的长度（8 字节）和附加内容，
//! 然后是正文。数字都是大端。

use std::io::Read;
use std::net::{IpAddr, Ipv6Addr};

use model::SetKind;

use crate::address::AddressSetBuilder;
use crate::domain::DomainSetBuilder;

const MAGIC: &[u8] = b"MRS\x01";
/// 域名和网段正文的版本号。
const BODY: u8 = 1;
/// 解开以后最多这么大，防压缩炸弹。现在最大的名单解开不到 20 MB。
const MAX_OPEN: u64 = 128 << 20;
/// 域名最长 253 个字节（RFC 1035 第 2.3.4 节），加上前面的 `+.`。
const MAX_NAME: usize = 255;

const BROKEN: &str = "规则集文件坏了";

/// 读出来的一份：种类由文件自己写明。
pub(crate) enum Mrs {
    Names(DomainSetBuilder, usize),
    Addresses(AddressSetBuilder, usize),
}

pub(crate) fn read(packed: &[u8]) -> Result<Mrs, &'static str> {
    parse(&open(packed)?).ok_or(BROKEN)
}

fn open(packed: &[u8]) -> Result<Vec<u8>, &'static str> {
    let mut open = Vec::new();
    let mut unpack = ruzstd::decoding::StreamingDecoder::new(packed).map_err(|_| BROKEN)?;
    unpack.by_ref().take(MAX_OPEN + 1).read_to_end(&mut open).map_err(|_| BROKEN)?;
    if open.len() as u64 > MAX_OPEN {
        return Err("规则集解开以后太大");
    }
    Ok(open)
}

pub(crate) fn parse(open: &[u8]) -> Option<Mrs> {
    let (kind, left) = body(open)?;
    match kind {
        SetKind::Names => read_names(left).map(|(set, count)| Mrs::Names(set, count)),
        _ => read_addresses(left).map(|(set, count)| Mrs::Addresses(set, count)),
    }
}

/// 看过开头，剩下正文。
fn body(open: &[u8]) -> Option<(SetKind, &[u8])> {
    let mut left = open.strip_prefix(MAGIC)?;
    let (kind, _count) = (byte(&mut left)?, number(&mut left)?);
    let extra = number(&mut left)?;
    take(&mut left, extra)?;
    if byte(&mut left)? != BODY {
        return None;
    }
    match kind {
        0 => Some((SetKind::Names, left)),
        1 => Some((SetKind::Addresses, left)),
        _ => None,
    }
}

fn take<'a>(left: &mut &'a [u8], length: usize) -> Option<&'a [u8]> {
    let (head, tail) = left.split_at_checked(length)?;
    *left = tail;
    Some(head)
}

fn byte(left: &mut &[u8]) -> Option<u8> {
    take(left, 1)?.first().copied()
}

fn number(left: &mut &[u8]) -> Option<usize> {
    let bytes = take(left, 8)?.first_chunk::<8>()?;
    usize::try_from(u64::from_be_bytes(*bytes)).ok()
}

/// 一长串比特，低位在前。
struct Bits<'a>(&'a [u8]);

impl<'a> Bits<'a> {
    fn read(left: &mut &'a [u8]) -> Option<Self> {
        let words = number(left)?;
        take(left, words.checked_mul(8)?).map(Self)
    }

    fn get(&self, at: usize) -> Option<bool> {
        // 每 8 个字节是一个大端的数，所以一个数里面字节要倒着找。
        let byte = self.0.get(at / 64 * 8 + 7 - at % 64 / 8)?;
        Some(byte >> (at % 8) & 1 == 1)
    }
}

/// 网段：一段段的首尾，都写成 IPv6 的样子。
fn read_addresses(mut left: &[u8]) -> Option<(AddressSetBuilder, usize)> {
    let count = number(&mut left)?;
    let (pairs, rest) = left.as_chunks::<32>();
    if count != pairs.len() || !rest.is_empty() {
        return None;
    }
    let mut set = AddressSetBuilder::new();
    for pair in pairs {
        let (from, to) = (pair.first_chunk::<16>()?, pair.last_chunk::<16>()?);
        let [from, to] = [from, to].map(|b| IpAddr::V6(Ipv6Addr::from(*b)).to_canonical());
        if !set.add_range(from, to) {
            return None;
        }
    }
    Some((set, count))
}

/// 一份里有什么，一行一条的文字。网段里连着的已经并在一起，所以不一定和原来的写法一样。
pub fn unpack(packed: &[u8]) -> Result<(SetKind, String), &'static str> {
    let open = open(packed)?;
    let (kind, left) = body(&open).ok_or(BROKEN)?;
    let mut text = String::new();
    let mut line = |one: &str| {
        text.push_str(one);
        text.push('\n');
    };
    match kind {
        SetKind::Names => {
            let each = |name: &str, way| match way {
                Way::Exact => line(name),
                Way::Below => line(&format!(".{name}")),
                Way::Both => line(&format!("+.{name}")),
            };
            each_name(left, each).ok_or(BROKEN)?;
        }
        _ => {
            let (set, _) = read_addresses(left).ok_or(BROKEN)?;
            set.build().nets().iter().for_each(|net| line(&net.to_string()));
        }
    }
    Ok((kind, text))
}

/// 一条域名管到哪里。
enum Way {
    /// 照原样，可能带 `*`。
    Exact,
    /// 只管下面的。
    Below,
    /// 它自己和下面的。
    Both,
}

fn read_names(left: &[u8]) -> Option<(DomainSetBuilder, usize)> {
    let (mut set, mut count) = (DomainSetBuilder::new(), 0);
    each_name(left, |name, way| {
        let added = match way {
            Way::Exact => set.add_names_entry(name),
            Way::Below => set.add_sub_only(name),
            Way::Both => set.add_suffix(name),
        };
        count += usize::from(added);
    })?;
    Some((set, count))
}

/// 域名：倒着写的字典树，一层一层排。每个节点先给每个孩子写一个 0，最后写一个 1；
/// 孩子的字按同样的次序排在 `letters` 里。`ends` 记哪些节点是一个域名的结尾。
fn each_name(mut left: &[u8], mut each: impl FnMut(&str, Way)) -> Option<()> {
    let (ends, shape) = (Bits::read(&mut left)?, Bits::read(&mut left)?);
    let length = number(&mut left)?;
    let letters = take(&mut left, length)?;
    // 除了根，每个节点正好有一个字：第 n 个节点的字是 letters[n - 1]。先记下每个节点的父亲。
    let mut parents: Vec<u32> = Vec::with_capacity(letters.len());
    let mut at = 0;
    for node in 0..=u32::try_from(letters.len()).ok()? {
        // 每个节点都得先有人认它当孩子，不然就是坏的，往回走会绕不出去。
        if usize::try_from(node).ok()? > parents.len() {
            return None;
        }
        while !shape.get(at)? {
            parents.push(node);
            at += 1;
            if parents.len() > letters.len() {
                return None;
            }
        }
        at += 1;
    }
    let tree = Tree { letters, parents };
    let mut name = Vec::new();
    // 深的在后面。倒着看，先碰到 `+.a`，就能和 `a` 并成一条。
    let mut merged = vec![false; letters.len() + 1];
    for node in (0..=letters.len()).rev() {
        if !ends.get(node).unwrap_or(false) || merged.get(node).copied().unwrap_or(true) {
            continue;
        }
        let whole = tree.name(node, &mut name)?;
        match whole.strip_prefix("+.") {
            None => each(&whole, Way::Exact),
            Some(rest) => {
                let owner = tree.parent(tree.parent(node)?)?;
                let both = ends.get(owner).unwrap_or(false);
                if both && let Some(slot) = merged.get_mut(owner) {
                    *slot = true;
                }
                each(rest, if both { Way::Both } else { Way::Below });
            }
        }
    }
    Some(())
}

struct Tree<'a> {
    letters: &'a [u8],
    parents: Vec<u32>,
}

impl Tree<'_> {
    fn parent(&self, node: usize) -> Option<usize> {
        usize::try_from(*self.parents.get(node.checked_sub(1)?)?).ok()
    }

    /// 从结尾走回根。倒着写是按字倒的，一个普通话的字里面几个字节的次序没有倒。
    fn name(&self, mut node: usize, bytes: &mut Vec<u8>) -> Option<String> {
        bytes.clear();
        while node > 0 {
            if bytes.len() >= MAX_NAME {
                return None;
            }
            bytes.push(*self.letters.get(node - 1)?);
            node = self.parent(node)?;
        }
        bytes.reverse();
        std::str::from_utf8(bytes).ok().map(|text| text.chars().rev().collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(packed: &[u8]) -> (crate::domain::DomainSet, usize) {
        let Ok(Mrs::Names(set, count)) = read(packed) else { panic!("该是域名") };
        (set.build().unwrap(), count)
    }

    #[test]
    fn reads_names_written_by_the_original() {
        let (set, count) = names(include_bytes!("../tests/mrs/mix.mrs"));
        assert_eq!(count, 6);
        for yes in [
            "a.test",
            "b.test",
            "x.y.b.test",
            "x.c.test",
            "x.d.test",
            "x.y.e.test",
            "xn--fiq228c.test",
        ] {
            assert!(set.matches(yes), "{yes}");
        }
        for no in ["x.a.test", "c.test", "x.y.c.test", "d.test", "x.e.test", "test", "ab.test"] {
            assert!(!set.matches(no), "{no}");
        }
    }

    #[test]
    fn reads_addresses_written_by_the_original() {
        let Ok(Mrs::Addresses(set, count)) = read(include_bytes!("../tests/mrs/ip.mrs")) else {
            panic!("该是网段")
        };
        let set = set.build();
        assert_eq!(count, 4);
        for yes in ["1.2.3.0", "1.2.4.255", "10.9.8.7", "2001:db8::9", "9.9.9.9"] {
            assert!(set.contains(yes.parse().unwrap()), "{yes}");
        }
        for no in ["1.2.2.255", "1.2.5.0", "9.9.9.8", "11.0.0.0", "2001:db9::"] {
            assert!(!set.contains(no.parse().unwrap()), "{no}");
        }
    }

    #[test]
    fn broken_files_are_refused() {
        let good = include_bytes!("../tests/mrs/mix.mrs");
        let mut open = Vec::new();
        ruzstd::decoding::StreamingDecoder::new(&good[..]).unwrap().read_to_end(&mut open).unwrap();
        assert!(parse(&open).is_some());
        for cut in 0..open.len() {
            assert!(parse(&open[..cut]).is_none(), "少了一截还读成了：{cut}");
        }
        for at in 0..open.len() * 8 {
            let mut bad = open.clone();
            bad[at / 8] ^= 1 << (at % 8);
            let _ = parse(&bad);
        }
        assert!(read(&good[..good.len() - 6]).is_err());
        assert!(read(b"payload:\n  - a.test\n").is_err());
    }
}
