//! 规则和规则集。从上往下，头一条对得上的说了算；一条都对不上就拒绝。

use std::fmt;
use std::path::PathBuf;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::Transport;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule<T> {
    pub when: When,
    pub to: T,
    /// 目标是域名、条件要看地址时，允不允许为它查一次地址。查到的结果后面接着用，不查第二遍。
    /// 一条里有好几个条件的，从前往后看，真看到要地址的那个才查。
    /// 不允许、前面的规则又没查过，这条就当对不上。
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub look_up: bool,
}

/// 一个条件。同一个条件里写了好几项的，对上一项就算。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum When {
    Always,
    /// 看不懂的条件，不知道对不对得上。排在后面的要是说直连，就拒绝：本来可能该走线路。
    Unsure,

    // 看目标的域名。大小写不分。
    /// 正好是这个域名。
    Name(Vec<Box<str>>),
    /// 这个域名和它下面的所有域名。
    Suffix(Vec<Box<str>>),
    Keyword(Vec<Box<str>>),
    /// `*` 代表任意多个字符，`?` 代表一个字符。
    Wildcard(Vec<Box<str>>),
    Pattern(Vec<Box<str>>),
    /// geosite.dat 里的分类，可以带 `@属性`。
    Site(Vec<Box<str>>),

    // 看目标的地址。
    Address(Vec<Box<str>>),
    /// 地址的最后几位，写成 `0.0.0.8/8`。
    AddressTail(Vec<Box<str>>),
    /// 两个字母的国家代号，`LAN` 表示内网和本机。
    Country(Vec<Box<str>>),
    Asn(Vec<u32>),

    // 看是谁、从哪里来的。
    From(Vec<Box<str>>),
    FromTail(Vec<Box<str>>),
    FromCountry(Vec<Box<str>>),
    FromAsn(Vec<u32>),
    FromPort(Vec<Ports>),
    /// 本机口子的名字。
    Entry(Vec<Box<str>>),
    EntryPort(Vec<Ports>),
    /// 怎么进来的：`http`、`socks`、`tun`、`redirect`、`tproxy`。
    EntryKind(Vec<Box<str>>),
    /// 登录用的名字。
    EntryUser(Vec<Box<str>>),

    // 看本机是哪个程序。
    Program(Vec<Box<str>>),
    ProgramPath(Vec<Box<str>>),
    ProgramPattern(Vec<Box<str>>),
    ProgramPathPattern(Vec<Box<str>>),
    /// 系统用户编号。
    UserId(Vec<u32>),

    Port(Vec<Ports>),
    Transport(Transport),

    /// 规则集的名字。
    Set(Vec<Box<str>>),
    /// 拿来源的地址去对规则集里的地址。
    FromSet(Vec<Box<str>>),

    All(Vec<When>),
    Either(Vec<When>),
    Not(Box<When>),
    /// 里面看目标地址的条件不为它去查地址：看到这里时已经查过就用，没查过就当对不上。
    Known(Box<When>),
}

impl Serialize for Transport {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        })
    }
}

impl<'de> Deserialize<'de> for Transport {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        match &*Box::<str>::deserialize(d)? {
            "tcp" => Ok(Self::Tcp),
            "udp" => Ok(Self::Udp),
            _ => Err(serde::de::Error::custom("只能写 tcp 或 udp")),
        }
    }
}

/// 一个端口或者一段端口，写成 `443` 或 `"1000-2000"`。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ports {
    pub from: u16,
    pub to: u16,
}

impl Ports {
    pub fn parse(text: &str) -> Option<Self> {
        let (from, to) = text.split_once('-').unwrap_or((text, text));
        let (from, to) = (from.trim().parse().ok()?, to.trim().parse().ok()?);
        (from <= to).then_some(Self { from, to })
    }

    pub fn contains(&self, port: u16) -> bool {
        (self.from..=self.to).contains(&port)
    }
}

impl fmt::Display for Ports {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.from == self.to { self.from.fmt(f) } else { write!(f, "{}-{}", self.from, self.to) }
    }
}

impl Serialize for Ports {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Ports {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Either {
            One(u16),
            Text(Box<str>),
        }
        match Either::deserialize(d)? {
            Either::One(port) => Ok(Self { from: port, to: port }),
            Either::Text(text) => {
                Self::parse(&text).ok_or_else(|| serde::de::Error::custom("端口写得不对"))
            }
        }
    }
}

/// 一份规则集：存在本机的一个文件，可以写明去哪里更新。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetSpec<T> {
    pub name: Box<str>,
    pub kind: SetKind,
    pub format: SetFormat,
    pub path: PathBuf,
    // 写明用哪个默认值，不然编译器会要求 `T` 也有默认值，而去处不许有默认值。
    #[serde(default = "Option::default", skip_serializing_if = "Option::is_none")]
    pub update: Option<Update<T>>,
}

/// 里面装的是什么。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SetKind {
    Names,
    Addresses,
    /// 一行一个条件，写法和 Clash 的规则一样，只是没有去处。
    Mixed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SetFormat {
    Yaml,
    Text,
    /// 压缩过的专用格式。
    Mrs,
}

/// 去哪里更新、多久一次、走哪条路去拿。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Update<T> {
    pub url: Box<str>,
    /// 隔多少秒更新一次，0 表示只在文件不存在时取一次。
    #[serde(default)]
    pub every_s: u64,
    /// 空的就照规则走。规则正等着这一份时，走那条规则要走的线路，绝不直连。
    #[serde(default = "Option::default", skip_serializing_if = "Option::is_none")]
    pub via: Option<T>,
}
