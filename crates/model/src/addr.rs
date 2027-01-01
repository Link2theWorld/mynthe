//! 目的地址：域名或者 IP，加端口。

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// 域名最长 253 个字符（RFC 1035 第 2.3.4 节）。
const MAX_NAME: usize = 253;
/// 两个点之间最长 63 个字符。
const MAX_LABEL: usize = 63;

#[derive(Clone, PartialEq, Eq, Hash)]
pub enum Host {
    Name(Arc<str>),
    V4(Ipv4Addr),
    V6(Ipv6Addr),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("地址写得不对")]
pub struct BadHost;

impl Host {
    /// 读一个地址。写成文字的 IP 会认成 IP，不会当成域名再去解析一次。
    pub fn parse(text: &str) -> Result<Self, BadHost> {
        let name = &*crate::plain_name(text.strip_suffix('.').unwrap_or(text));
        let bare = name.strip_prefix('[').and_then(|t| t.strip_suffix(']')).unwrap_or(name);
        if let Ok(ip) = bare.parse::<IpAddr>() {
            return Ok(Self::from(ip));
        }
        // 只收能出现在域名里的字符：不可信的输入不许把换行、空格、冒号带进协议报文。
        let label = |l: &str| {
            (1..=MAX_LABEL).contains(&l.len())
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        };
        // 最后一段全是数字的（比如 127.1），有的系统会当成 IP，这里一律不收。
        let last = name.rsplit('.').next().unwrap_or("");
        let ok = name.len() <= MAX_NAME
            && name.split('.').all(label)
            && !last.bytes().all(|b| b.is_ascii_digit());
        if ok { Ok(Self::Name(name.to_ascii_lowercase().into())) } else { Err(BadHost) }
    }

    pub fn ip(&self) -> Option<IpAddr> {
        match self {
            Self::Name(_) => None,
            Self::V4(ip) => Some(IpAddr::V4(*ip)),
            Self::V6(ip) => Some(IpAddr::V6(*ip)),
        }
    }
}

impl From<IpAddr> for Host {
    fn from(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(ip) => Self::V4(ip),
            IpAddr::V6(ip) => ip.to_ipv4_mapped().map_or(Self::V6(ip), Self::V4),
        }
    }
}

/// 显示出来就是能写进网址里的样子，IPv6 带方括号。
impl fmt::Display for Host {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Name(name) => f.write_str(name),
            Self::V4(ip) => ip.fmt(f),
            Self::V6(ip) => write!(f, "[{ip}]"),
        }
    }
}

/// 日志默认不写目标，所以调试输出也不带。
impl fmt::Debug for Host {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Name(_) => "<域名>",
            Self::V4(_) => "<IPv4>",
            Self::V6(_) => "<IPv6>",
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Dest {
    pub host: Host,
    pub port: u16,
}

impl Dest {
    pub fn new(host: Host, port: u16) -> Self {
        Self { host, port }
    }

    /// 读 `主机:端口`，IPv6 要带方括号。
    pub fn parse(text: &str) -> Result<Self, BadHost> {
        let (host, port) = text.rsplit_once(':').ok_or(BadHost)?;
        if host.contains(':') && !host.starts_with('[') {
            return Err(BadHost);
        }
        let port = port.parse().map_err(|_| BadHost)?;
        Ok(Self { host: Host::parse(host)?, port })
    }
}

impl From<SocketAddr> for Dest {
    fn from(addr: SocketAddr) -> Self {
        Self { host: addr.ip().into(), port: addr.port() }
    }
}

impl fmt::Display for Dest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.host, self.port)
    }
}

/// 一段地址，写成 `10.0.0.0/8`。不写长度就是单独一个地址。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Net {
    /// 长度以外的位都清成零。
    pub base: IpAddr,
    pub bits: u8,
}

impl Net {
    pub fn new(ip: IpAddr, bits: u8) -> Result<Self, BadHost> {
        let base = match ip {
            IpAddr::V4(ip) if bits <= 32 => {
                let mask = u32::MAX.checked_shl(32 - u32::from(bits)).unwrap_or(0);
                IpAddr::V4(Ipv4Addr::from(u32::from(ip) & mask))
            }
            IpAddr::V6(ip) if bits <= 128 => {
                let mask = u128::MAX.checked_shl(128 - u32::from(bits)).unwrap_or(0);
                IpAddr::V6(Ipv6Addr::from(u128::from(ip) & mask))
            }
            _ => return Err(BadHost),
        };
        Ok(Self { base, bits })
    }

    pub fn parse(text: &str) -> Result<Self, BadHost> {
        let (ip, bits) = text.split_once('/').map_or((text, None), |(ip, bits)| (ip, Some(bits)));
        let ip: IpAddr = ip.parse().map_err(|_| BadHost)?;
        let most = if ip.is_ipv4() { 32 } else { 128 };
        Self::new(ip, bits.map_or(Ok(most), |b| b.parse().map_err(|_| BadHost))?)
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        Self::new(ip, self.bits).is_ok_and(|n| n.base == self.base)
    }
}

impl Serialize for Net {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Net {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let text = Box::<str>::deserialize(d)?;
        Self::parse(&text).map_err(|_| serde::de::Error::custom("地址段写得不对"))
    }
}

impl fmt::Display for Net {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.base, self.bits)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ip_text_is_never_a_name() {
        assert_eq!(Host::parse("1.2.3.4"), Ok(Host::V4(Ipv4Addr::new(1, 2, 3, 4))));
        assert_eq!(Host::parse("[::1]"), Ok(Host::V6(Ipv6Addr::LOCALHOST)));
        assert_eq!(Host::parse("::ffff:1.2.3.4"), Ok(Host::V4(Ipv4Addr::new(1, 2, 3, 4))));
        assert_eq!(Host::parse("1.2.3.4."), Ok(Host::V4(Ipv4Addr::new(1, 2, 3, 4))));
        assert_eq!(Host::parse("127.1"), Err(BadHost));
    }

    #[test]
    fn names_are_cleaned_and_checked() {
        assert_eq!(Host::parse("Example.COM.").unwrap().to_string(), "example.com");
        assert_eq!(Host::parse("例子.com").unwrap().to_string(), "xn--fsqu00a.com");
        // 全角数字写的不是地址，也不会被当成地址。
        assert!(Host::parse("１.２.３.４").is_ok_and(|h| h.ip().is_none()));
        let long = ["a".repeat(63), "b".repeat(63), "c".repeat(63), "d".repeat(62)].join(".");
        for bad in [long.as_str(), "", ".", "a b", "a\r\nb", "a:b", "a..b", "a..", &"a".repeat(64)]
        {
            assert_eq!(Host::parse(bad), Err(BadHost), "{bad:?}");
        }
    }

    #[test]
    fn dest_round_trip() {
        for text in ["example.com:443", "1.2.3.4:80", "[2001:db8::1]:8443"] {
            assert_eq!(Dest::parse(text).unwrap().to_string(), text);
        }
        for bad in ["example.com", "2001:db8::1:443", "a:70000", ":80"] {
            assert!(Dest::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn nets_contain_what_they_should() {
        let net = Net::parse("10.1.2.3/8").unwrap();
        assert_eq!(net.to_string(), "10.0.0.0/8");
        assert!(net.contains("10.255.0.1".parse().unwrap()));
        assert!(!net.contains("11.0.0.1".parse().unwrap()));
        assert!(!net.contains("::1".parse().unwrap()));
        assert!(Net::parse("0.0.0.0/0").unwrap().contains("8.8.8.8".parse().unwrap()));
        assert!(Net::parse("::/0").unwrap().contains("2001:db8::1".parse().unwrap()));
        assert_eq!(Net::parse("::1").unwrap().bits, 128);
        for bad in ["1.2.3.4/33", "::/129", "a/8", "1.2.3.4/", "1.2.3.4/-1"] {
            assert!(Net::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn debug_output_hides_the_target() {
        assert!(!format!("{:?}", Dest::parse("secret.example:1").unwrap()).contains("secret"));
    }
}
