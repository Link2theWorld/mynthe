//! SOCKS5（RFC 1928），要登录时用名字和密码（RFC 1929）。

use std::io;
use std::net::{IpAddr, SocketAddr};

use hello::wire::{Put, Reader};
use model::{Dest, Host, User};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::{Ask, Associate, BadAsk, Connect, Guest, How};

pub const VERSION: u8 = 5;
const NO_AUTH: u8 = 0;
const PASSWORD: u8 = 2;
/// RFC 1929 里登录这一段自己的版本号。
const LOGIN_VERSION: u8 = 1;
const NO_METHOD: u8 = 0xff;
const CONNECT: u8 = 1;
const ASSOCIATE: u8 = 3;
const V4: u8 = 1;
const NAME: u8 = 3;
const V6: u8 = 4;

/// 第 6 节的回话代号。
pub const OK: u8 = 0;
pub const NOT_ALLOWED: u8 = 2;
pub const UNREACHABLE: u8 = 4;
const BAD_COMMAND: u8 = 7;
const BAD_ADDRESS: u8 = 8;

/// 回话。绑定地址没有意义，填零。
pub fn reply(code: u8) -> [u8; 10] {
    [VERSION, code, 0, V4, 0, 0, 0, 0, 0, 0]
}

pub async fn greet(mut conn: TcpStream, users: &[User]) -> Result<(Ask, Guest), BadAsk> {
    let _version = conn.read_u8().await?;
    let count = conn.read_u8().await?;
    let mut methods = vec![0; count.into()];
    conn.read_exact(&mut methods).await?;
    let method = if users.is_empty() { NO_AUTH } else { PASSWORD };
    if !methods.contains(&method) {
        conn.write_all(&[VERSION, NO_METHOD]).await?;
        return Err(if users.is_empty() { BadAsk::Unsupported } else { BadAsk::Login });
    }
    conn.write_all(&[VERSION, method]).await?;
    let user = if users.is_empty() { Box::default() } else { log_in(&mut conn, users).await? };
    let guest = Guest { kind: "socks", user };

    let mut head = [0; 4];
    conn.read_exact(&mut head).await?;
    let [version, command, _, kind] = head;
    if version != VERSION {
        return Err(BadAsk::Garbled);
    }
    let len = match kind {
        V4 => 4,
        V6 => 16,
        NAME => conn.read_u8().await?.into(),
        _ => return Err(no(conn, BAD_ADDRESS).await),
    };
    let mut rest = vec![0; len + 2];
    conn.read_exact(&mut rest).await?;
    let Some(dest) = address(kind, &rest) else { return Err(no(conn, BAD_ADDRESS).await) };
    match command {
        CONNECT => Ok((Ask::Connect(Connect { dest, conn, how: How::Socks }), guest)),
        // 请求里的地址是程序打算从哪里发，不可靠，不看。
        ASSOCIATE => Ok((Ask::Datagrams(Associate { conn }), guest)),
        _ => Err(no(conn, BAD_COMMAND).await),
    }
}

async fn log_in(conn: &mut TcpStream, users: &[User]) -> Result<Box<str>, BadAsk> {
    if conn.read_u8().await? != LOGIN_VERSION {
        return Err(BadAsk::Garbled);
    }
    let mut name = vec![0; conn.read_u8().await?.into()];
    conn.read_exact(&mut name).await?;
    let mut password = zeroize::Zeroizing::new(vec![0; conn.read_u8().await?.into()]);
    conn.read_exact(&mut password).await?;
    let found = crate::login(users, &name, &password);
    conn.write_all(&[LOGIN_VERSION, u8::from(found.is_none())]).await?;
    found.ok_or(BadAsk::Login)
}

async fn no(mut conn: TcpStream, code: u8) -> BadAsk {
    let _ = conn.write_all(&reply(code)).await;
    BadAsk::Unsupported
}

fn address(kind: u8, data: &[u8]) -> Option<Dest> {
    let mut r = Reader::new(data);
    let host = match kind {
        V4 => Host::V4(r.array::<4>()?.into()),
        V6 => Host::from(IpAddr::V6(r.array::<16>()?.into())),
        _ => {
            let name = r.take(data.len().checked_sub(2)?)?;
            Host::parse(std::str::from_utf8(name).ok()?).ok()?
        }
    };
    Some(Dest::new(host, r.u16()?))
}

impl Associate {
    /// 程序是从哪个地址连进来的。收数据报的口子要开在同一个地址上，它才找得到。
    /// 两种地址都收的口子把 IPv4 的写成 `::ffff:1.2.3.4`，要换回平常的写法，程序才认得。
    pub fn gate(&self) -> io::Result<IpAddr> {
        self.conn.local_addr().map(|a| a.ip().to_canonical())
    }

    /// 收数据报的口子开好了，把地址告诉程序。
    pub async fn accept(&mut self, at: SocketAddr) -> io::Result<()> {
        let mut answer = vec![VERSION, OK, 0];
        put_address(&mut answer, &at.into());
        self.conn.write_all(&answer).await
    }

    pub async fn refuse(mut self) -> io::Result<()> {
        self.conn.write_all(&reply(NOT_ALLOWED)).await?;
        self.conn.shutdown().await
    }
}

fn put_address(out: &mut Vec<u8>, dest: &Dest) {
    match &dest.host {
        Host::V4(ip) => {
            out.u8(V4);
            out.bytes(&ip.octets());
        }
        Host::V6(ip) => {
            out.u8(V6);
            out.bytes(&ip.octets());
        }
        Host::Name(name) => {
            out.u8(NAME);
            out.sized(1, |v| v.bytes(name.as_bytes()));
        }
    }
    out.u16(dest.port);
}

/// 拆开程序发来的一个数据报（第 7 节）：目标，和内容从第几个字节开始。
/// 分片很少有程序用，不支持。
pub fn unpack(packet: &[u8]) -> Option<(Dest, usize)> {
    let mut r = Reader::new(packet);
    (r.u16()? == 0 && r.u8()? == 0).then_some(())?;
    let kind = r.u8()?;
    let len = match kind {
        V4 => 4,
        V6 => 16,
        NAME => r.u8()?.into(),
        _ => return None,
    };
    let dest = address(kind, r.take(len + 2)?)?;
    Some((dest, packet.len() - r.rest().len()))
}

/// 把收到的数据报包成 SOCKS5 的样子还给程序。
pub fn pack(from: &Dest, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + 32);
    out.bytes(&[0, 0, 0]);
    put_address(&mut out, from);
    out.bytes(data);
    out
}

// 口子的地址一定是 IP。
const _: fn(SocketAddr) -> Dest = Dest::from;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packets_round_trip() {
        for to in ["1.2.3.4:53", "[2001:db8::1]:53", "example.com:443"] {
            let to = Dest::parse(to).unwrap();
            let packet = pack(&to, b"data");
            let (back, at) = unpack(&packet).unwrap();
            assert_eq!((back, &packet[at..]), (to, &b"data"[..]));
        }
    }

    #[test]
    fn broken_packets_are_dropped() {
        let good = pack(&Dest::parse("example.com:443").unwrap(), b"");
        for cut in 0..good.len() {
            assert!(unpack(&good[..cut]).is_none());
        }
        assert!(unpack(&[0, 0, 1, 1, 1, 2, 3, 4, 0, 53]).is_none(), "分片");
    }
}
