//! SOCKS5 地址格式读写（RFC 1928 第 5 节），供 Shadowsocks TCP 和 UDP 报文共用。
//!
//! 管：IPv4 / 域名 / IPv6 + 端口的编码、解码和长度计算。
//! 不管：网络传输和加密。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use hello::wire::Reader;
use model::{Dest, Host};

const ATYP_V4: u8 = 1;
const ATYP_DOMAIN: u8 = 3;
const ATYP_V6: u8 = 4;

/// 计算 SOCKS5 地址占用的字节数（RFC 1928 第 5 节）。
pub fn addr_len(dest: &Dest) -> Result<usize, &'static str> {
    match &dest.host {
        Host::V4(_) => Ok(1 + 4 + 2),
        Host::V6(_) => Ok(1 + 16 + 2),
        Host::Name(name) => {
            if name.is_empty() || name.len() > usize::from(u8::MAX) {
                return Err("域名长度不对");
            }
            Ok(1 + 1 + name.len() + 2)
        }
    }
}

/// 把 SOCKS5 地址直接写进固定切片，返回写入字节数，避免中间分配。
pub fn write_addr_into(dst: &mut [u8], dest: &Dest) -> Result<usize, &'static str> {
    let need = addr_len(dest)?;
    let slot = dst.get_mut(..need).ok_or("地址缓冲不够")?;
    match &dest.host {
        Host::V4(ip) => {
            let (head, rest) = slot.split_at_mut_checked(5).ok_or("地址缓冲不够")?;
            let (atyp, body) = head.split_first_mut().ok_or("地址缓冲不够")?;
            *atyp = ATYP_V4;
            body.copy_from_slice(&ip.octets());
            rest.copy_from_slice(&dest.port.to_be_bytes());
        }
        Host::V6(ip) => {
            let (head, rest) = slot.split_at_mut_checked(17).ok_or("地址缓冲不够")?;
            let (atyp, body) = head.split_first_mut().ok_or("地址缓冲不够")?;
            *atyp = ATYP_V6;
            body.copy_from_slice(&ip.octets());
            rest.copy_from_slice(&dest.port.to_be_bytes());
        }
        Host::Name(name) => {
            let n = u8::try_from(name.len()).map_err(|_| "域名太长")?;
            let (prefix, rest) = slot.split_at_mut_checked(2).ok_or("地址缓冲不够")?;
            if let Some(p) = prefix.first_chunk_mut::<2>() {
                *p = [ATYP_DOMAIN, n];
            }
            let (body, port) = rest.split_at_mut_checked(name.len()).ok_or("地址缓冲不够")?;
            body.copy_from_slice(name.as_bytes());
            port.copy_from_slice(&dest.port.to_be_bytes());
        }
    }
    Ok(need)
}

/// 往 `Vec<u8>` 追加 SOCKS5 地址（供测试和服务端拼报文用）。
#[cfg(test)]
pub fn write_addr(out: &mut Vec<u8>, dest: &Dest) -> Result<(), &'static str> {
    use hello::wire::Put;
    match &dest.host {
        Host::V4(ip) => {
            out.u8(ATYP_V4);
            out.bytes(&ip.octets());
        }
        Host::V6(ip) => {
            out.u8(ATYP_V6);
            out.bytes(&ip.octets());
        }
        Host::Name(name) => {
            if name.is_empty() || name.len() > usize::from(u8::MAX) {
                return Err("域名长度不对");
            }
            out.u8(ATYP_DOMAIN);
            out.sized(1, |v| v.bytes(name.as_bytes()));
        }
    }
    out.u16(dest.port);
    Ok(())
}

/// 从 `Reader` 读出一个 SOCKS5 地址，越界或非法域名返回 `None`。
pub fn read_addr(r: &mut Reader<'_>) -> Option<Dest> {
    let host = match r.u8()? {
        ATYP_V4 => Host::V4(Ipv4Addr::from(r.array::<4>()?)),
        ATYP_DOMAIN => {
            let raw = r.vec8()?.rest();
            if raw.is_empty() {
                return None;
            }
            Host::parse(std::str::from_utf8(raw).ok()?).ok()?
        }
        ATYP_V6 => Host::from(IpAddr::V6(Ipv6Addr::from(r.array::<16>()?))),
        _ => return None,
    };
    let port = r.u16()?;
    Some(Dest::new(host, port))
}
