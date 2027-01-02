//! Trojan 服务端：外面必须是 TLS 或 REALITY，里面开头写密码的摘要。
//!
//! 管：读设置、认人、把请求交进 `inbox`。
//! 不管：握手和应付外人（在 `front`）；目标能不能连、怎么往外连（那些在 `run`）。

#[cfg(test)]
mod tests;
mod udp;

use std::net::SocketAddr;
use std::sync::Arc;

use hello::tls13::handshake::same;
use hello::wire::Reader;
use line::parts::trojan::wire::{CMD_CONNECT, CMD_UDP, CRLF, password_hash, read_address};
use model::{Dest, User};
use pool::{BoxFuture, Stream};
use serde::Deserialize;
use tokio::net::{TcpStream, UdpSocket};

use self::udp::Packets;
use crate::front::ahead::Ahead;
use crate::front::{Front, SecureSpec, Step};
use crate::{Answer, Arrival, Door, Guests, Inbox, Kind, Needs, Parts, ServeError};

pub const KIND: Kind = Kind { name: "trojan", build, fuzz: &[("trojan-serve-head", fuzz)] };

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    secure: SecureSpec,
}

struct TrojanDoor {
    users: Vec<[u8; 56]>,
    guests: Guests,
    front: Front,
}

fn build(parts: Parts) -> Result<Arc<dyn Door>, ServeError> {
    let settings: Settings =
        parts.spec.settings.try_into().map_err(|_| ServeError::Field("settings"))?;
    let users = parse_users(&parts.spec.users)?;
    let guests = Guests::new(&parts.spec.users, parts.spec.connections);
    let front = Front::build(Some(settings.secure), parts.dial)?;
    Ok(Arc::new(TrojanDoor { users, guests, front }))
}

/// 认人只看密码，所以密码不能空着，也不能两个人用同一个。
fn parse_users(users: &[User]) -> Result<Vec<[u8; 56]>, ServeError> {
    let mut hashes = Vec::with_capacity(users.len());
    for user in users {
        let password = user.password.reveal();
        let hash = password_hash(password);
        if password.is_empty() || hashes.contains(&hash) {
            return Err(ServeError::Field("users"));
        }
        hashes.push(hash);
    }
    Ok(hashes)
}

impl Door for TrojanDoor {
    fn tcp<'a>(&'a self, conn: TcpStream, from: SocketAddr, inbox: Inbox) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let know = |seen: &[u8]| know(seen, &self.users);
            let Some(friend) = self.front.admit(conn, from, false, know).await else { return };
            let (user, ask) = friend.said;
            let Some(seat) = self.guests.seat(user) else { return };
            let stream: Stream = Box::new(Ahead::new(friend.rest, friend.transport));
            let arrival = match ask {
                Ask::Tcp(to) => Arrival::Stream { seat, from, to, stream, answer: Answer::none() },
                Ask::Udp => {
                    Arrival::Datagrams { seat, from, channel: Arc::new(Packets::new(stream)) }
                }
            };
            let _ = inbox.send(arrival).await;
        })
    }

    fn udp<'a>(&'a self, _socket: UdpSocket, _inbox: Inbox) -> BoxFuture<'a, ()> {
        Box::pin(async {})
    }

    fn needs(&self) -> Needs {
        Needs { tcp: true, udp: false }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Ask {
    Tcp(Dest),
    /// 每个包自己写着去哪里，开头的地址不看。
    Udp,
}

/// 开头是 56 个小写十六进制、换行、命令、地址、换行。头一个不像的字节就看得出不是。
fn know(seen: &[u8], users: &[[u8; 56]]) -> Step<(usize, Ask)> {
    let hex = |b: &u8| matches!(b, b'0'..=b'9' | b'a'..=b'f');
    if !seen.iter().take(56).all(hex) {
        return Step::Stranger;
    }
    let Some((hash, rest)) = seen.split_first_chunk::<56>() else { return Step::More };
    let Some(user) = match_user(users, hash) else { return Step::Stranger };
    match parse_ask(rest) {
        Ok(Some((ask, used))) => Step::Friend((user, ask), 56 + used),
        Ok(None) => Step::More,
        Err(_) => Step::Stranger,
    }
}

fn parse_ask(data: &[u8]) -> Result<Option<(Ask, usize)>, &'static str> {
    let mut r = Reader::new(data);
    let Some(line) = r.array::<2>() else { return Ok(None) };
    if &line != CRLF {
        return Err("缺少换行");
    }
    let Some(command) = r.u8() else { return Ok(None) };
    if command != CMD_CONNECT && command != CMD_UDP {
        return Err("命令不认识");
    }
    let Some(to) = read_address(&mut r)? else { return Ok(None) };
    let Some(line) = r.array::<2>() else { return Ok(None) };
    if &line != CRLF || command == CMD_CONNECT && to.port == 0 {
        return Err("请求写得不对");
    }
    let ask = if command == CMD_UDP { Ask::Udp } else { Ask::Tcp(to) };
    Ok(Some((ask, data.len() - r.rest().len())))
}

/// 每个人都比一遍，不提前停，耗时看不出命中的是第几个。
fn match_user(users: &[[u8; 56]], got: &[u8; 56]) -> Option<usize> {
    let mut found = None;
    for (at, user) in users.iter().enumerate() {
        if same(user, got) && found.is_none() {
            found = Some(at);
        }
    }
    found
}

fn fuzz(data: &[u8]) {
    let users = [password_hash("a")];
    let _ = know(data, &users);
    let _ = parse_ask(data);
    udp::fuzz(data);
}
