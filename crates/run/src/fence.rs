//! 哪些地址不许外面来的访客去。
//!
//! 访客登录了也只是借路上网，不能借着服务器去碰它自己的端口、同一个机房的别的机器、云厂商的管理接口。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// 不是公网上谁都能去的地址（IANA 两份特殊用途地址登记表，RFC 6890）。
pub(crate) fn is_private(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(ip) => is_private_v4(ip),
        IpAddr::V6(ip) => is_private_v6(ip),
    }
}

fn is_private_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    matches!(
        (a, b, c),
        (0 | 10 | 127 | 224.., _, _)
            | (100, 64..=127, _)
            | (169, 254, _)
            | (172, 16..=31, _)
            | (192, 168, _)
            | (192, 0, 0)
            | (198, 18..=19, _)
    )
}

fn is_private_v6(ip: Ipv6Addr) -> bool {
    let [a, b, c, d, .., y, z] = ip.segments();
    let inner = |high: u16, low: u16| {
        let ([p, q], [r, s]) = (high.to_be_bytes(), low.to_be_bytes());
        is_private_v4(Ipv4Addr::new(p, q, r, s))
    };
    match (a, b) {
        // `::`、`::1`，和早就作废的“兼容 IPv4”写法。
        (0, 0) => true,
        // 里面包着一个 IPv4 地址的：NAT64（RFC 6052）和 6to4（RFC 3056），看包着的那个。
        (0x64, 0xff9b) if c == 0 && d == 0 => inner(y, z),
        (0x64, 0xff9b) => true,
        (0x2002, _) => inner(b, c),
        _ => a & 0xfe00 == 0xfc00 || a & 0xff80 == 0xfe80 || a & 0xff00 == 0xff00,
    }
}

/// 谁都不会在那里的地址：没分配出去的、只给文档和测试用的、本来就不是给电脑用的
/// （同两份登记表）。
pub(crate) fn is_nowhere(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            matches!(
                (a, b, c),
                (0 | 224.., _, _)
                    | (192, 0, 0 | 2)
                    | (198, 18..=19, _)
                    | (198, 51, 100)
                    | (203, 0, 113)
            )
        }
        IpAddr::V6(ip) => {
            let [a, b, c, d, .., y, z] = ip.segments();
            let ([p, q], [r, s]) = (y.to_be_bytes(), z.to_be_bytes());
            match (a, b) {
                _ if ip.is_loopback() => false,
                (0x64, 0xff9b) if c == 0 && d == 0 => is_nowhere([p, q, r, s].into()),
                (0x64, 0xff9b) => c != 1,
                (0x2001, 0xdb8) | (0x3fff, 0..=0xfff) => true,
                // 公网现在只用 2000::/3，另外就是内网的和本地的。
                _ => a & 0xe000 != 0x2000 && a & 0xfe00 != 0xfc00 && a & 0xffc0 != 0xfe80,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nobody_lives_there() {
        for empty in [
            "0.1.2.3",
            "192.0.0.8",
            "192.0.2.1",
            "198.18.0.1",
            "198.51.100.1",
            "203.0.113.9",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::ffff:203.0.113.9",
            "64:ff9b::192.0.2.1",
            "100::1",
            "2001:db8::1",
            "3fff:12::1",
            "4000::1",
            "fec0::1",
            "ff02::1",
        ] {
            assert!(is_nowhere(empty.parse().unwrap()), "{empty}");
        }
        for real in [
            "1.1.1.1",
            "10.0.0.1",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.1.1",
            "192.0.1.1",
            "192.168.1.1",
            "223.255.255.1",
            "::1",
            "64:ff9b::8.8.8.8",
            "64:ff9b:1::1",
            "2001:4860:4860::8888",
            "3fff:1000::1",
            "fd00::1",
            "fe80::1",
        ] {
            assert!(!is_nowhere(real.parse().unwrap()), "{real}");
        }
    }

    #[test]
    fn inner_places_are_known() {
        for inner in [
            "0.0.0.0",
            "10.1.2.3",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.169.254",
            "172.31.0.1",
            "192.168.1.1",
            "192.0.0.8",
            "198.18.0.1",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::ffff:10.0.0.1",
            "::10.0.0.1",
            "64:ff9b::a00:1",
            "64:ff9b:1::1",
            "2002:a00:1::1",
            "fc00::1",
            "fd12::1",
            "fe80::1",
            "fec0::1",
            "ff02::1",
        ] {
            assert!(is_private(inner.parse().unwrap()), "{inner}");
        }
        for outer in [
            "1.1.1.1",
            "9.9.9.9",
            "100.63.0.1",
            "100.128.0.1",
            "172.15.0.1",
            "172.32.0.1",
            "192.0.1.1",
            "198.17.0.1",
            "198.20.0.1",
            "223.255.255.255",
            "2606:4700::1111",
            "::ffff:8.8.8.8",
            "64:ff9b::808:808",
            "2002:808:808::1",
        ] {
            assert!(!is_private(outer.parse().unwrap()), "{outer}");
        }
    }
}
