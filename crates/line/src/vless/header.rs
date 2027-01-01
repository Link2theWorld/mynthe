//! VLESS 的请求头和回应头（公开说明里“Request & Response”一节）。

use hello::wire::Put;
use model::{Dest, Host};

pub const VISION: &str = "xtls-rprx-vision";
/// 协议版本，只有 0。
pub const VERSION: u8 = 0;

#[derive(Clone, Copy)]
pub enum Command<'a> {
    Tcp(&'a Dest),
    /// 多路复用。这时请求头里没有目标，目标写在后面的每一帧里。
    Mux,
}

pub fn request(user: &[u8; 16], vision: bool, command: Command<'_>) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    out.u8(VERSION);
    out.bytes(user);
    // 附加信息是 protobuf：第 1 个字段是 flow 的名字。
    out.sized(1, |v| {
        if vision {
            v.u8(1 << 3 | 2);
            v.sized(1, |v| v.bytes(VISION.as_bytes()));
        }
    });
    match command {
        Command::Tcp(dest) => {
            out.u8(1);
            address(&mut out, dest);
        }
        Command::Mux => out.u8(3),
    }
    out
}

/// 端口在前，地址在后。地址种类：1 是 IPv4，2 是域名，3 是 IPv6。
pub fn address(out: &mut Vec<u8>, dest: &Dest) {
    out.u16(dest.port);
    match &dest.host {
        Host::V4(ip) => {
            out.u8(1);
            out.bytes(&ip.octets());
        }
        Host::Name(name) => {
            out.u8(2);
            out.sized(1, |v| v.bytes(name.as_bytes()));
        }
        Host::V6(ip) => {
            out.u8(3);
            out.bytes(&ip.octets());
        }
    }
}
