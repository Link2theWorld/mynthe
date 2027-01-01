//! 握手里一段内容的写法：固定的部分写十六进制，每次都变的部分写在花括号里。
//!
//! 例如 `000a {group} 11ec 001d 0017 0018`。这样 Chrome 换了数值，只要改数据文件。

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, de::Error as _};

/// 哪一处的随机编号（GREASE）。同一处在一次握手里只取一个值：
/// 比如“支持的密钥交换”和“附带的密钥”里的编号必须相同。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Slot {
    Cipher,
    Group,
    Version,
    Signature,
    First,
    Last,
}

impl Slot {
    pub const ALL: [(Self, &'static str); 6] = [
        (Self::Cipher, "cipher"),
        (Self::Group, "group"),
        (Self::Version, "version"),
        (Self::Signature, "signature"),
        (Self::First, "first"),
        (Self::Last, "last"),
    ];

    fn name(self) -> &'static str {
        Self::ALL.iter().find(|(s, _)| *s == self).map_or("", |(_, n)| n)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Part {
    Bytes(Vec<u8>),
    Grease(Slot),
    /// 某种密钥交换的公钥，长度由种类决定。
    Share(u16),
    /// 服务器域名列表（RFC 6066 第 3 节的格式）。
    Names,
    Random(u16),
    /// 假 ECH 的密文，带两字节长度。每次从这几个长度里随机挑一个。
    EchPayload(Vec<u16>),
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Template(pub Vec<Part>);

#[derive(Debug, Clone, thiserror::Error)]
#[error("握手数据写错了：{0}")]
pub struct BadTemplate(pub String);

impl Template {
    pub fn push_bytes(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        if let Some(Part::Bytes(last)) = self.0.last_mut() {
            last.extend_from_slice(bytes);
        } else {
            self.0.push(Part::Bytes(bytes.to_vec()));
        }
    }

    pub fn push(&mut self, part: Part) {
        self.0.push(part);
    }

    /// 只有固定内容和随机编号时，展开成字节；随机编号一律写成 `0a0a`。
    pub fn flat(&self) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        for part in &self.0 {
            match part {
                Part::Bytes(b) => out.extend_from_slice(b),
                Part::Grease(_) => out.extend_from_slice(&[0x0a, 0x0a]),
                _ => return None,
            }
        }
        Some(out)
    }
}

impl FromStr for Template {
    type Err = BadTemplate;

    fn from_str(text: &str) -> Result<Self, BadTemplate> {
        let mut out = Self::default();
        for word in text.split_whitespace() {
            match word.strip_prefix('{').and_then(|w| w.strip_suffix('}')) {
                Some(field) => out.push(field_part(field).ok_or_else(|| BadTemplate(word.into()))?),
                None => out.push_bytes(&hex(word).ok_or_else(|| BadTemplate(word.into()))?),
            }
        }
        Ok(out)
    }
}

fn field_part(field: &str) -> Option<Part> {
    if let Some((slot, _)) = Slot::ALL.iter().find(|(_, name)| *name == field) {
        return Some(Part::Grease(*slot));
    }
    let (name, arg) = field.split_once(':').unwrap_or((field, ""));
    Some(match name {
        "names" => Part::Names,
        "share" => Part::Share(u16::from_str_radix(arg, 16).ok()?),
        "random" => Part::Random(arg.parse().ok()?),
        "ech-payload" => {
            Part::EchPayload(arg.split(',').map(|n| n.parse().ok()).collect::<Option<_>>()?)
        }
        _ => return None,
    })
}

pub fn hex(text: &str) -> Option<Vec<u8>> {
    let digits: Option<Vec<u8>> =
        text.chars().map(|c| c.to_digit(16).and_then(|d| u8::try_from(d).ok())).collect();
    let digits = digits.filter(|d| d.len().is_multiple_of(2))?;
    Some(digits.as_chunks::<2>().0.iter().map(|[a, b]| a << 4 | b).collect())
}

impl fmt::Display for Template {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (at, part) in self.0.iter().enumerate() {
            if at > 0 {
                f.write_str(" ")?;
            }
            match part {
                Part::Bytes(b) => write_hex(f, b)?,
                Part::Grease(slot) => write!(f, "{{{}}}", slot.name())?,
                Part::Share(group) => write!(f, "{{share:{group:04x}}}")?,
                Part::Names => f.write_str("{names}")?,
                Part::Random(n) => write!(f, "{{random:{n}}}")?,
                Part::EchPayload(sizes) => {
                    let sizes: Vec<String> = sizes.iter().map(u16::to_string).collect();
                    write!(f, "{{ech-payload:{}}}", sizes.join(","))?;
                }
            }
        }
        Ok(())
    }
}

/// 每两个字节空一格，和编号的宽度一样，好读。
fn write_hex(f: &mut fmt::Formatter<'_>, bytes: &[u8]) -> fmt::Result {
    for (at, pair) in bytes.chunks(2).enumerate() {
        if at > 0 {
            f.write_str(" ")?;
        }
        pair.iter().try_for_each(|b| write!(f, "{b:02x}"))?;
    }
    Ok(())
}

impl<'de> Deserialize<'de> for Template {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        String::deserialize(d)?.parse().map_err(D::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_round_trip() {
        for text in [
            "",
            "000a {group} 11ec 001d",
            "{first}",
            "00 {names} {share:11ec} {random:32} {ech-payload:144,176}",
        ] {
            assert_eq!(text.parse::<Template>().unwrap().to_string(), text);
        }
    }

    #[test]
    fn mistakes_are_reported() {
        for bad in ["0", "zz", "{what}", "{share:xyz}", "{ech-payload:}", "{random:-1}"] {
            assert!(bad.parse::<Template>().is_err(), "{bad}");
        }
    }
}
