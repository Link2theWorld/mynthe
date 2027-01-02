//! Trojan 协议的报文读写，照它公开的协议说明写。
//!
//! 管：密码的 SHA-224 小写十六进制、TCP/UDP 请求头、SOCKS5 风格地址编码、
//! 以及 UDP over TCP 报文的打包和流式解析。
//! 不管：底层加密和传输（在 `carry`）。

use std::net::IpAddr;

use hello::wire::{Put, Reader};
use model::{Dest, Host};

/// 命令字节（Trojan 协议说明）：1 为 CONNECT（TCP），3 为 UDP ASSOCIATE（UDP）。
pub const CMD_CONNECT: u8 = 1;
pub const CMD_UDP: u8 = 3;

/// SOCKS5 地址种类（RFC 1928 第 5 节）。
const ATYP_V4: u8 = 1;
const ATYP_NAME: u8 = 3;
const ATYP_V6: u8 = 4;

pub const CRLF: &[u8; 2] = b"\r\n";

/// 把密码算成 56 字节小写十六进制的 SHA-224。
pub fn password_hash(password: &str) -> [u8; 56] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = boring::sha::sha224(password.as_bytes());
    let mut out = [0u8; 56];
    for (i, &byte) in digest.iter().enumerate() {
        if let (Some(slot), Some(&ch)) = (out.get_mut(i * 2), HEX.get(usize::from(byte >> 4))) {
            *slot = ch;
        }
        if let (Some(slot), Some(&ch)) = (out.get_mut(i * 2 + 1), HEX.get(usize::from(byte & 0x0f)))
        {
            *slot = ch;
        }
    }
    out
}

/// 拼 Trojan 请求头：`[56B hash]\r\n[cmd][atyp][addr][port]\r\n`。
pub fn request_head(hash: &[u8; 56], cmd: u8, dest: &Dest) -> Vec<u8> {
    let mut out = Vec::with_capacity(96);
    out.bytes(hash);
    out.bytes(CRLF);
    out.u8(cmd);
    put_address(&mut out, dest);
    out.bytes(CRLF);
    out
}

/// 写地址与端口：`[atyp][addr][port 2B BE]`。
pub fn put_address(out: &mut Vec<u8>, dest: &Dest) {
    match &dest.host {
        Host::V4(ip) => {
            out.u8(ATYP_V4);
            out.bytes(&ip.octets());
        }
        Host::Name(name) => {
            out.u8(ATYP_NAME);
            out.sized(1, |v| v.bytes(name.as_bytes()));
        }
        Host::V6(ip) => {
            out.u8(ATYP_V6);
            out.bytes(&ip.octets());
        }
    }
    out.u16(dest.port);
}

/// 读地址与端口。没收齐返回 `Ok(None)`。
pub fn read_address(r: &mut Reader<'_>) -> Result<Option<Dest>, &'static str> {
    let Some(atyp) = r.u8() else { return Ok(None) };
    let host = match atyp {
        ATYP_V4 => {
            let Some(ip) = r.array::<4>() else { return Ok(None) };
            Host::V4(ip.into())
        }
        ATYP_NAME => {
            let Some(len) = r.u8() else { return Ok(None) };
            if len == 0 {
                return Err("Trojan 域名为空");
            }
            let Some(raw) = r.take(usize::from(len)) else { return Ok(None) };
            let text = std::str::from_utf8(raw).map_err(|_| "Trojan 域名不是文本")?;
            Host::parse(text).map_err(|_| "Trojan 域名不合法")?
        }
        ATYP_V6 => {
            let Some(ip) = r.array::<16>() else { return Ok(None) };
            Host::from(IpAddr::V6(ip.into()))
        }
        _ => return Err("Trojan 地址种类不认识"),
    };
    Ok(r.u16().map(|port| Dest::new(host, port)))
}

/// 写一条 Trojan UDP 报文：`[atyp][addr][port][len 2B BE]\r\n[payload]`。
pub fn encode_udp(out: &mut Vec<u8>, dest: &Dest, payload: &[u8]) -> Option<()> {
    let len = u16::try_from(payload.len()).ok()?;
    put_address(out, dest);
    out.u16(len);
    out.bytes(CRLF);
    out.bytes(payload);
    Some(())
}

/// 解析出的一条完整 UDP 报文的位置和来源地址。
#[derive(Debug, PartialEq, Eq)]
pub struct UdpFrame {
    pub from: Dest,
    pub payload_start: usize,
    pub payload_len: usize,
    pub total: usize,
}

/// 尝试从 `buf` 开头解析一条完整的 Trojan UDP 报文。不够长返回 `Ok(None)`，非法返回 `Err`。
pub fn parse_udp(buf: &[u8]) -> Result<Option<UdpFrame>, &'static str> {
    let mut r = Reader::new(buf);
    let Some(from) = read_address(&mut r)? else { return Ok(None) };
    let Some(len) = r.u16() else { return Ok(None) };
    let Some(crlf) = r.array::<2>() else { return Ok(None) };
    if &crlf != CRLF {
        return Err("Trojan UDP 报文缺少换行");
    }
    let payload_start = buf.len() - r.rest().len();
    let payload_len = usize::from(len);
    if r.take(payload_len).is_none() {
        return Ok(None);
    }
    let total = payload_start + payload_len;
    Ok(Some(UdpFrame { from, payload_start, payload_len, total }))
}
