//! 服务端读取 VLESS 请求头（公开说明“Request & Response”一节）。
//!
//! 管：拆出版本号、用户编号、protobuf 附加信息里的 flow、命令（TCP / UDP / Mux）与目标地址。
//! 不管：用户鉴权和连接管理（那些在 `vless::mod`）。

use std::net::IpAddr;

use hello::wire::Reader;
use line::parts::vless::header::{VERSION, VISION};
use model::{Dest, Host};

/// 请求头里的命令编号（VLESS 公开说明）。
const CMD_TCP: u8 = 1;
const CMD_UDP: u8 = 2;
const CMD_MUX: u8 = 3;

/// 解出来的请求头。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub user: [u8; 16],
    pub flow: Box<str>,
    pub command: Command,
    /// 请求头总共占了多少字节，后面紧跟着的就是载荷。
    pub len: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Tcp(Dest),
    Udp(Dest),
    Mux,
}

/// 看看开头够不够一整条 VLESS 请求头。不够返回 `Ok(None)`，不合规矩返回 `Err`。
pub fn parse_request(data: &[u8]) -> Result<Option<Request>, &'static str> {
    let mut r = Reader::new(data);
    let Some(version) = r.u8() else { return Ok(None) };
    if version != VERSION {
        return Err("版本不对");
    }
    let Some(user) = r.array::<16>() else { return Ok(None) };
    let Some(addons_len) = r.u8() else { return Ok(None) };
    let Some(addons) = r.take(addons_len.into()) else { return Ok(None) };
    let flow = parse_addons(addons)?;
    let Some(cmd) = r.u8() else { return Ok(None) };
    let command = match cmd {
        CMD_TCP => match parse_address(&mut r)? {
            Some(dest) => Command::Tcp(dest),
            None => return Ok(None),
        },
        CMD_UDP => match parse_address(&mut r)? {
            Some(dest) => Command::Udp(dest),
            None => return Ok(None),
        },
        CMD_MUX => Command::Mux,
        _ => return Err("命令不认识"),
    };
    let len = data.len() - r.rest().len();
    Ok(Some(Request { user, flow, command, len }))
}

/// 读 protobuf 编码的 Addons：字段 1（线型 2）是 flow 字符串，其余合法字段跳过。
fn parse_addons(bytes: &[u8]) -> Result<Box<str>, &'static str> {
    let mut r = Reader::new(bytes);
    let mut flow = String::new();
    while !r.is_empty() {
        let tag = varint(&mut r)?;
        let field = tag >> 3;
        let wire = tag & 7;
        if field == 0 {
            return Err("附加信息字段号不对");
        }
        match wire {
            0 => {
                let _ = varint(&mut r)?;
            }
            1 => {
                r.take(8).ok_or("附加信息不完整")?;
            }
            2 => {
                let len = usize::try_from(varint(&mut r)?).map_err(|_| "附加信息太长")?;
                let body = r.take(len).ok_or("附加信息不完整")?;
                if field == 1 {
                    flow = std::str::from_utf8(body).map_err(|_| "flow 不是文字")?.to_owned();
                }
            }
            5 => {
                r.take(4).ok_or("附加信息不完整")?;
            }
            _ => return Err("附加信息线型不认识"),
        }
    }
    Ok(flow.into_boxed_str())
}

fn varint(r: &mut Reader<'_>) -> Result<u64, &'static str> {
    let mut out = 0u64;
    for shift in (0..64).step_by(7) {
        let b = r.u8().ok_or("附加信息截断")?;
        out |= u64::from(b & 0x7f) << shift;
        if b & 0x80 == 0 {
            return Ok(out);
        }
    }
    Err("附加信息数字过长")
}

/// 读端口和地址（1 IPv4，2 域名，3 IPv6）。端口为 0 拒绝。
pub fn parse_address(r: &mut Reader<'_>) -> Result<Option<Dest>, &'static str> {
    let Some(port) = r.u16() else { return Ok(None) };
    let Some(kind) = r.u8() else { return Ok(None) };
    let host = match kind {
        1 => match r.array::<4>() {
            Some(ip) => Host::V4(ip.into()),
            None => return Ok(None),
        },
        2 => {
            let Some(len) = r.u8() else { return Ok(None) };
            let Some(raw) = r.take(len.into()) else { return Ok(None) };
            let text = std::str::from_utf8(raw).map_err(|_| "域名不是文字")?;
            Host::parse(text).map_err(|_| "域名写得不对")?
        }
        3 => match r.array::<16>() {
            Some(ip) => Host::from(IpAddr::V6(ip.into())),
            None => return Ok(None),
        },
        _ => return Err("地址种类不认识"),
    };
    if port == 0 {
        return Err("端口不能为零");
    }
    Ok(Some(Dest::new(host, port)))
}

/// 核对访客声明的 flow 是否符合口子设置。
pub fn flow_matches(want_vision: bool, got: &str) -> bool {
    if want_vision { got == VISION } else { got.is_empty() }
}

/// 乱数据测试入口。
pub fn fuzz(data: &[u8]) {
    let _ = parse_request(data);
    let _ = parse_addons(data);
}

#[cfg(test)]
mod tests {
    use line::parts::vless::header::{Command as ClientCmd, request};

    use super::*;

    #[test]
    fn parses_client_requests_byte_for_byte() {
        let user = [0xab; 16];
        for (vision, dest_str) in
            [(false, "1.2.3.4:80"), (true, "example.com:443"), (false, "[2001:db8::1]:8443")]
        {
            let dest = Dest::parse(dest_str).unwrap();
            let raw = request(&user, vision, ClientCmd::Tcp(&dest));
            // 任意截断都必须返回 Ok(None)。
            for cut in 0..raw.len() {
                assert_eq!(parse_request(&raw[..cut]), Ok(None), "cut={cut}");
            }
            let parsed = parse_request(&raw).unwrap().unwrap();
            assert_eq!(parsed.user, user);
            assert_eq!(&*parsed.flow, if vision { VISION } else { "" });
            assert_eq!(parsed.command, Command::Tcp(dest));
            assert_eq!(parsed.len, raw.len());
        }

        let mux = request(&user, true, ClientCmd::Mux);
        let parsed = parse_request(&mux).unwrap().unwrap();
        assert_eq!(parsed.command, Command::Mux);
        assert_eq!(&*parsed.flow, VISION);
    }

    #[test]
    fn parses_udp_and_rejects_bad_headers() {
        let mut udp = vec![0];
        udp.extend([1u8; 16]);
        udp.extend([0, CMD_UDP, 0, 53, 1, 8, 8, 8, 8]);
        let req = parse_request(&udp).unwrap().unwrap();
        assert_eq!(req.command, Command::Udp(Dest::parse("8.8.8.8:53").unwrap()));

        assert!(parse_request(&[1]).is_err());
        assert!(parse_request(&[&[0u8][..], &[0; 16], &[0, 9]].concat()).is_err());
        // 端口为 0 必须拒。
        assert!(
            parse_request(&[&[0u8][..], &[0; 16], &[0, 1, 0, 0, 1, 1, 2, 3, 4]].concat()).is_err()
        );
    }
}
