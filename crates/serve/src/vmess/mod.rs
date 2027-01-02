//! VMess 服务端（只收 AEAD 的，也就是 `alterId` 为 0）：外面可以再套 TLS 或 REALITY，也可以不套。
//!
//! 管：读设置、认人、防重放、把请求交进 `inbox`。
//! 不管：外层握手和应付外人（在 `front`）；目标能不能连、怎么往外连（那些在 `run`）。

mod header;
#[cfg(test)]
mod tests;
mod udp;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use line::parts::vmess::header::{CipherKind, Side};
use line::parts::vmess::stream::{VmessStream, split_udp};
use model::User;
use pool::{BoxFuture, Stream};
use serde::Deserialize;
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::Instant;

use self::header::{Command, Keys, MAX_SKEW, Request, read_request, seal_answer, who};
use self::udp::OneTarget;
use crate::fresh::{Clock, SaltTable};
use crate::front::ahead::Ahead;
use crate::front::{Front, SecureSpec, Step};
use crate::vless::uuid;
use crate::xudp::Xudp;
use crate::{Answer, Arrival, Door, Guests, Inbox, Kind, Needs, Parts, Seat, ServeError};

pub const KIND: Kind = Kind { name: "vmess", build, fuzz: &[("vmess-serve-head", header::fuzz)] };

/// 编号里的时间前后都放宽，所以从收到起最多还能用两倍那么久，要一直记着。
const REMEMBER: Duration = Duration::from_secs(2 * MAX_SKEW + 1);
/// 最多记多少个编号。满了就不收新的，不忘掉旧的。
const MAX_IDS: usize = 131_072;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    #[serde(default)]
    secure: Option<SecureSpec>,
}

struct VmessDoor {
    users: Vec<Keys>,
    guests: Guests,
    front: Front,
    /// 外面没有套加密：里面不加密的就不能收，不然内容全露在外面。
    bare: bool,
    used: SaltTable,
    clock: Clock,
}

fn build(parts: Parts) -> Result<Arc<dyn Door>, ServeError> {
    Ok(Arc::new(build_with(parts, Clock::system())?))
}

fn build_with(parts: Parts, clock: Clock) -> Result<VmessDoor, ServeError> {
    let settings: Settings =
        parts.spec.settings.try_into().map_err(|_| ServeError::Field("settings"))?;
    Ok(VmessDoor {
        users: parse_users(&parts.spec.users)?,
        guests: Guests::new(&parts.spec.users, parts.spec.connections),
        bare: settings.secure.is_none(),
        front: Front::build(settings.secure, parts.dial)?,
        used: SaltTable::new(MAX_IDS, REMEMBER),
        clock,
    })
}

fn parse_users(users: &[User]) -> Result<Vec<Keys>, ServeError> {
    let mut seen = Vec::with_capacity(users.len());
    for user in users {
        let id = uuid(user.password.reveal()).filter(|id| !seen.contains(id));
        seen.push(id.ok_or(ServeError::Field("users"))?);
    }
    seen.iter().map(|id| Keys::new(id).ok_or(ServeError::Field("users"))).collect()
}

impl VmessDoor {
    fn know(&self, seen: &[u8]) -> Step<(usize, Request)> {
        let Some(id) = seen.first_chunk::<16>() else { return Step::More };
        let Some(user) = who(&self.users, id, self.clock.unix_secs()) else {
            return Step::Stranger;
        };
        let Some(keys) = self.users.get(user).filter(|_| !self.used.seen(id, Instant::now()))
        else {
            return Step::Stranger;
        };
        let request = match read_request(seen, keys) {
            Ok(Some(request)) => request,
            Ok(None) => return Step::More,
            Err(_) => return Step::Stranger,
        };
        let open = matches!(request.session.cipher, CipherKind::None | CipherKind::Zero);
        if self.bare && open || !self.used.check_and_insert(id, Instant::now()) {
            return Step::Stranger;
        }
        let used = request.len;
        Step::Friend((user, request), used)
    }
}

impl Door for VmessDoor {
    fn tcp<'a>(&'a self, conn: TcpStream, from: SocketAddr, inbox: Inbox) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let know = |seen: &[u8]| self.know(seen);
            let Some(friend) = self.front.admit(conn, from, false, know).await else { return };
            let (user, request) = friend.said;
            let Some(seat) = self.guests.seat(user) else { return };
            let stream: Stream = Box::new(Ahead::new(friend.rest, friend.transport));
            let Some(arrival) = arrival(request, stream, seat, from) else { return };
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

fn arrival(request: Request, io: Stream, seat: Seat, from: SocketAddr) -> Option<Arrival> {
    let session = request.session;
    let head = seal_answer(&session)?;
    Some(match request.command {
        Command::Udp(to) => {
            let (write, read) = split_udp(io, head, &session, Side::Server).ok()?;
            Arrival::Datagrams { seat, from, channel: Arc::new(OneTarget::new(to, write, read)) }
        }
        Command::Tcp(to) => {
            let stream = Box::new(VmessStream::new(io, head, &session, Side::Server).ok()?);
            Arrival::Stream { seat, from, to, stream, answer: Answer::none() }
        }
        Command::Mux => {
            let stream = Box::new(VmessStream::new(io, head, &session, Side::Server).ok()?);
            Arrival::Datagrams { seat, from, channel: Arc::new(Xudp::new(stream)) }
        }
    })
}
