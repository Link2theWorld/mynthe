//! VLESS 服务端：支持 TLS（boring）和 REALITY，带 `xtls-rprx-vision`、XUDP 和普通 UDP。
//!
//! 管：读设置、核对访客、把请求交进 `inbox`。
//! 不管：握手和应付外人（在 `front`）；目标能不能连、怎么往外连（那些在 `run`）。

pub(crate) mod header;
mod stream;
#[cfg(test)]
mod tests;
mod udp;
#[cfg(test)]
mod units;

use std::net::SocketAddr;
use std::sync::Arc;

use hello::template::hex;
use hello::tls13::handshake::same;
use model::User;
use pool::{BoxFuture, Duplex, Stream};
use serde::Deserialize;
use tokio::net::{TcpStream, UdpSocket};

use self::header::{Command, Request, flow_matches, parse_request};
pub(crate) use self::stream::ServerStream;
use self::udp::PlainUdp;
use crate::front::transport::Transport;
use crate::front::{Front, SecureSpec, Step};
use crate::reality;
use crate::xudp::{self, Xudp};
use crate::{Answer, Arrival, Door, Guests, Inbox, Kind, Needs, Parts, ServeError};

pub const KIND: Kind = Kind {
    name: "vless",
    build,
    fuzz: &[
        ("vless-serve-head", header::fuzz),
        ("vless-serve-vision", stream::fuzz),
        ("vless-serve-xudp", xudp::fuzz),
        ("reality-hello", reality::fuzz),
    ],
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    #[serde(default)]
    flow: bool,
    secure: SecureSpec,
}

struct VlessDoor {
    users: Vec<[u8; 16]>,
    guests: Guests,
    flow: bool,
    front: Front,
}

fn build(parts: Parts) -> Result<Arc<dyn Door>, ServeError> {
    let users = parse_users(&parts.spec.users)?;
    let settings: Settings = toml::Value::Table(parts.spec.settings)
        .try_into()
        .map_err(|_| ServeError::Field("settings"))?;
    let front = Front::build(Some(settings.secure), parts.dial)?;
    let guests = Guests::new(&parts.spec.users, parts.spec.connections);
    Ok(Arc::new(VlessDoor { users, guests, flow: settings.flow, front }))
}

impl Door for VlessDoor {
    fn tcp<'a>(&'a self, conn: TcpStream, from: SocketAddr, inbox: Inbox) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let know = |seen: &[u8]| know(seen, &self.users, self.flow);
            let Some(friend) = self.front.admit(conn, from, self.flow, know).await else { return };
            let (user_idx, req) = friend.said;
            let Some(seat) = self.guests.seat(user_idx) else { return };
            dispatch(friend.transport, req, &friend.rest, seat, from, inbox, self.flow).await;
        })
    }

    fn udp<'a>(&'a self, _socket: UdpSocket, _inbox: Inbox) -> BoxFuture<'a, ()> {
        Box::pin(async {})
    }

    fn needs(&self) -> Needs {
        Needs { tcp: true, udp: false }
    }
}

/// 核对 VLESS 请求头和访客编号。
fn know(seen: &[u8], users: &[[u8; 16]], want_vision: bool) -> Step<(usize, Request)> {
    let who = |id: &[u8; 16]| match_user(users, id);
    match parse_request(seen) {
        Ok(Some(req)) => match who(&req.user).filter(|_| flow_matches(want_vision, &req.flow)) {
            Some(user_idx) => {
                let used = req.len;
                Step::Friend((user_idx, req), used)
            }
            None => Step::Stranger,
        },
        // 已经读够 17 字节却对不上任何访客，不白等。
        Ok(None) => match seen.get(1..17).and_then(|id| id.first_chunk()) {
            Some(id) if who(id).is_none() => Step::Stranger,
            _ => Step::More,
        },
        Err(_) => Step::Stranger,
    }
}

async fn dispatch(
    transport: Transport,
    req: Request,
    leftover: &[u8],
    seat: crate::Seat,
    from: SocketAddr,
    inbox: Inbox,
    vision: bool,
) {
    let stream = ServerStream::new(transport, leftover, vision.then_some(req.user));
    let arrival = match req.command {
        Command::Tcp(to) => {
            let boxed: Stream = Box::new(stream) as Box<dyn Duplex>;
            Arrival::Stream { seat, from, to, stream: boxed, answer: Answer::none() }
        }
        Command::Udp(dest) => {
            let channel = Arc::new(PlainUdp::new(stream, dest));
            Arrival::Datagrams { seat, from, channel }
        }
        Command::Mux => {
            let channel = Arc::new(Xudp::new(Box::new(stream)));
            Arrival::Datagrams { seat, from, channel }
        }
    };
    let _ = inbox.send(arrival).await;
}

/// 遍历全部访客做固定时间比对，不提前退出，防止从耗时看出命中的是第几个。
fn match_user(users: &[[u8; 16]], got: &[u8; 16]) -> Option<usize> {
    let mut found = None;
    for (at, user) in users.iter().enumerate() {
        if same(user, got) && found.is_none() {
            found = Some(at);
        }
    }
    found
}

fn parse_users(users: &[User]) -> Result<Vec<[u8; 16]>, ServeError> {
    users.iter().map(|u| uuid(u.password.reveal()).ok_or(ServeError::Field("users"))).collect()
}

pub(crate) fn uuid(text: &str) -> Option<[u8; 16]> {
    let groups: Vec<usize> = text.split('-').map(str::len).collect();
    (groups == [8, 4, 4, 4, 12]).then_some(())?;
    hex(&text.replace('-', ""))?.try_into().ok()
}
