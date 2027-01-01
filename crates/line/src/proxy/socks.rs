//! SOCKS5 代理（RFC 1928、RFC 1929）。
//!
//! 数据报走另一条 UDP，不加密，就算控制连接套了 TLS 也一样：这个协议就是这么定的。

use std::net::IpAddr;
use std::sync::Arc;

use bytes::Bytes;
use hello::wire::Reader;
use model::{Dest, Host, Secret};
use pool::Buf;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Mutex;

use super::{Login, read};
use crate::carry::Carry;
use crate::ss::addr::{addr_len, read_addr, write_addr_into};
use crate::{BoxFuture, BuildError, Datagrams, Dial, Line, LineError, Parts, Stream, UdpWire};

const VERSION: u8 = 5;
const NO_LOGIN: u8 = 0;
const PASSWORD: u8 = 2;
const CONNECT: u8 = 1;
const ASSOCIATE: u8 = 3;
/// 一个数据报前面的三个字节：两个保留的零，和“没有拆开”。
const WHOLE: [u8; 3] = [0; 3];
/// 一个 UDP 包最多装这么多，再大的系统也发不出去。
const LARGEST: usize = 65_507;

struct Socks {
    carry: Carry,
    server: Dest,
    dial: Arc<dyn Dial>,
    login: Login,
}

pub fn build(parts: Parts) -> Result<Arc<dyn Line>, BuildError> {
    let (server, dial) = (parts.server.clone(), parts.dial.clone());
    let (carry, login, settings) = read(parts)?;
    if !settings.headers.is_empty() {
        return Err(BuildError::Field("headers"));
    }
    if let Some((name, word)) = &login {
        part(name).ok_or(BuildError::Field("username"))?;
        part(word).ok_or(BuildError::Field("password"))?;
    }
    Ok(Arc::new(Socks { carry, server, dial, login }))
}

/// 账号或者密码，前面带上长度（RFC 1929）。太长就是空的。
fn part(text: &Secret) -> Option<Vec<u8>> {
    let text = text.reveal().as_bytes();
    Some([&[u8::try_from(text.len()).ok()?], text].concat())
}

fn gone(_: std::io::Error) -> LineError {
    LineError::Closed
}

async fn say(io: &mut Stream, data: &[u8]) -> Result<(), LineError> {
    io.write_all(data).await.map_err(gone)?;
    io.flush().await.map_err(gone)
}

async fn hear<const N: usize>(io: &mut Stream) -> Result<[u8; N], LineError> {
    let mut got = [0; N];
    io.read_exact(&mut got).await.map_err(gone)?;
    Ok(got)
}

impl Socks {
    /// 登录，说清楚要什么，回的是服务器给的地址。正好读到回应为止，后面的一个字节也不动。
    async fn ask(&self, command: u8, dest: &Dest) -> Result<(Stream, Dest), LineError> {
        let mut io = self.carry.connect().await?;
        let ways: &[u8] = if self.login.is_some() { &[NO_LOGIN, PASSWORD] } else { &[NO_LOGIN] };
        let count = u8::try_from(ways.len()).unwrap_or(1);
        say(&mut io, &[&[VERSION, count], ways].concat()).await?;
        let [version, way] = hear(&mut io).await?;
        if version != VERSION {
            return Err(LineError::Protocol("对面不是 SOCKS5"));
        }
        match (way, &self.login) {
            (NO_LOGIN, _) => {}
            (PASSWORD, Some((name, word))) => {
                let parts = [Some(vec![1]), part(name), part(word)];
                let login: Vec<u8> = parts.into_iter().flatten().flatten().collect();
                say(&mut io, &login).await?;
                let [_, no] = hear(&mut io).await?;
                if no != 0 {
                    return Err(LineError::Auth);
                }
            }
            _ => return Err(LineError::Auth),
        }

        let size = addr_len(dest).map_err(LineError::Protocol)?;
        let mut request = vec![0; 3 + size];
        request.splice(..3, [VERSION, command, 0]);
        let room = request.get_mut(3..).unwrap_or_default();
        write_addr_into(room, dest).map_err(LineError::Protocol)?;
        say(&mut io, &request).await?;

        let [version, no, _, kind] = hear(&mut io).await?;
        if version != VERSION {
            return Err(LineError::Protocol("对面不是 SOCKS5"));
        }
        match no {
            0 => {}
            7 if command == ASSOCIATE => return Err(LineError::NoDatagram),
            1..=6 | 8 => return Err(LineError::Target),
            _ => return Err(LineError::Protocol("代理不肯转")),
        }
        let bound = match kind {
            1 => Host::V4(hear::<4>(&mut io).await?.into()),
            4 => Host::from(IpAddr::from(hear::<16>(&mut io).await?)),
            3 => {
                let [len] = hear(&mut io).await?;
                let mut name = vec![0; len.into()];
                io.read_exact(&mut name).await.map_err(gone)?;
                let name = std::str::from_utf8(&name).ok().and_then(|n| Host::parse(n).ok());
                name.unwrap_or(self.server.host.clone())
            }
            _ => return Err(LineError::Protocol("回应里的地址读不懂")),
        };
        let port = u16::from_be_bytes(hear(&mut io).await?);
        Ok((io, Dest::new(bound, port)))
    }

    /// 数据报该往哪里发。服务器在别的网络后面时，报的常是它自己内网的地址或者全零，
    /// 那样就发到它本来的地址。
    fn relay(&self, bound: Dest) -> Dest {
        let public = bound.host.ip().is_some_and(is_public);
        let host = if public { bound.host } else { self.server.host.clone() };
        Dest::new(host, bound.port)
    }
}

fn is_public(ip: IpAddr) -> bool {
    let special = ip.is_unspecified() || ip.is_loopback() || ip.is_multicast();
    !special
        && match ip.to_canonical() {
            IpAddr::V4(ip) => !(ip.is_private() || ip.is_link_local() || ip.is_broadcast()),
            IpAddr::V6(ip) => !(ip.is_unique_local() || ip.is_unicast_link_local()),
        }
}

impl Line for Socks {
    fn open<'a>(&'a self, dest: &'a Dest) -> BoxFuture<'a, Result<Stream, LineError>> {
        Box::pin(async move { Ok(self.ask(CONNECT, dest).await?.0) })
    }

    fn datagrams(&self) -> BoxFuture<'_, Result<Arc<dyn Datagrams>, LineError>> {
        Box::pin(async move {
            // 还不知道会从哪里发，照规矩写全零。
            let any = Dest::new(Host::V4([0; 4].into()), 0);
            let (control, bound) = self.ask(ASSOCIATE, &any).await?;
            let relay = self.dial.locate(&self.relay(bound)).await.map_err(LineError::dial)?;
            let wire = self.dial.udp_wire(&relay).map_err(LineError::dial)?;
            Ok(Arc::new(Packets { wire, control: control.into() }) as Arc<dyn Datagrams>)
        })
    }

    fn carries_datagrams(&self) -> bool {
        true
    }
}

struct Packets {
    wire: UdpWire,
    /// 它断了，服务器就不再转了。
    control: Mutex<Stream>,
}

impl Packets {
    /// 等到控制连接断开。
    async fn ended(&self) {
        let mut control = self.control.lock().await;
        while matches!(control.read(&mut [0; 64]).await, Ok(n) if n > 0) {}
    }
}

impl Datagrams for Packets {
    fn send<'a>(&'a self, to: &'a Dest, data: Bytes) -> BoxFuture<'a, Result<(), LineError>> {
        Box::pin(async move {
            let Ok(size) = addr_len(to) else { return Ok(()) };
            let head = WHOLE.len() + size;
            if head + data.len() > LARGEST {
                return Ok(());
            }
            loop {
                self.wire.writable().await.map_err(gone)?;
                let mut buf = Buf::large();
                let Some(packet) = buf.get_mut(..head + data.len()) else { return Ok(()) };
                let (front, body) = packet.split_at_mut(head);
                front.fill(0);
                let room = front.get_mut(WHOLE.len()..).unwrap_or_default();
                if write_addr_into(room, to).is_err() {
                    return Ok(());
                }
                body.copy_from_slice(&data);
                match self.wire.try_send(packet) {
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                    // 一个发不出去就丢掉，和普通 UDP 一样。
                    _ => return Ok(()),
                }
            }
        })
    }

    fn recv(&self) -> BoxFuture<'_, Result<(Dest, Bytes), LineError>> {
        Box::pin(async move {
            loop {
                tokio::select! {
                    ready = self.wire.readable() => ready.map_err(gone)?,
                    () = self.ended() => return Err(LineError::Closed),
                }
                let mut buf = Buf::large();
                let n = match self.wire.try_recv(&mut buf) {
                    Ok(n) => n,
                    // 服务器重启时端口关过，Windows 会从这里报“被重置”，不影响继续收。
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::ConnectionReset
                        ) =>
                    {
                        continue;
                    }
                    Err(_) => return Err(LineError::Closed),
                };
                if let Some((from, data)) = unpack(buf.get(..n).unwrap_or_default()) {
                    return Ok((from, Bytes::copy_from_slice(data)));
                }
            }
        })
    }
}

/// 拆开的不收：没有人这么发，RFC 也说可以不支持。
fn unpack(packet: &[u8]) -> Option<(Dest, &[u8])> {
    let mut r = Reader::new(packet);
    let [_, _, part] = r.array::<3>()?;
    let from = read_addr(&mut r).filter(|_| part == 0)?;
    Some((from, r.rest()))
}

pub fn fuzz(data: &[u8]) {
    let _ = unpack(data);
}
