//! 程序自己带着地址来连时，听它先说的那几句，认出它要去哪个域名。
//!
//! 名字是程序自己说的，只拿来挑规则；连的还是它原来要去的那个地址。

use std::io;
use std::time::Duration;

use bytes::Bytes;
use model::Host;
use peek::{Datagrams, ENOUGH, Peek};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::sync::mpsc;
use tokio::time::{Instant, timeout_at};

use crate::setup::Setup;
use crate::{Say, Seen};

/// 最多等程序开口这么久。有的程序要等服务器先说话，等久了就白耽误。
const PATIENCE: Duration = Duration::from_millis(300);
/// 头一次先留这么大的地方，平常一次就够。
const ROOM: usize = 2048;

impl Setup {
    /// 要不要听一听再定去向。
    pub fn overhears(&self, seen: &Seen) -> bool {
        let Some(spec) = &self.peek else { return false };
        let Some(ip) = seen.host.ip() else { return false };
        // 我们自己给的假地址，换得回域名，不用听。
        let fake = self.resolver.as_ref().is_some_and(|r| r.is_fake(ip));
        let inside = self.inside.as_ref().is_some_and(|i| i.has(ip));
        let by_rules = matches!(self.send(), model::Send::Rules) && seen.say != Say::Given;
        by_rules && !fake && !inside && spec.ports.iter().any(|p| p.contains(seen.port))
    }
}

impl Seen {
    /// 记下听来的名字。原来的地址也记着，规则里写了地址的照样比。
    pub(crate) fn overheard(&mut self, name: Option<Host>) {
        if let (Some(name), Some(ip)) = (name, self.host.ip()) {
            self.called = Some(name);
            self.addresses = Some([ip].into());
        }
    }
}

/// 听一条连接。听到的都还回来，要原样转给目标。
pub(crate) async fn stream(
    conn: &mut (impl AsyncRead + Unpin),
    first: Bytes,
) -> io::Result<(Bytes, Option<Host>)> {
    let mut heard = Vec::with_capacity(ROOM.max(first.len()));
    heard.extend_from_slice(&first);
    let until = Instant::now() + PATIENCE;
    let mut name = None;
    while heard.len() < ENOUGH {
        if !heard.is_empty() {
            match peek::stream(&heard) {
                Peek::Name(found) => name = Some(found),
                Peek::More => {}
                Peek::Nothing => break,
            }
        }
        if name.is_some() {
            break;
        }
        match timeout_at(until, conn.read_buf(&mut heard)).await {
            Ok(read) => {
                if read? == 0 {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    Ok((heard.into(), name))
}

/// 听一场数据报。
pub(crate) async fn datagrams(packets: &mut mpsc::Receiver<Bytes>) -> (Vec<Bytes>, Option<Host>) {
    let until = Instant::now() + PATIENCE;
    let (mut heard, mut talk) = (Vec::new(), Datagrams::default());
    while let Ok(Some(packet)) = timeout_at(until, packets.recv()).await {
        let found = talk.push(&packet);
        heard.push(packet);
        match found {
            Peek::Name(name) => return (heard, Some(name)),
            Peek::More => {}
            Peek::Nothing => break,
        }
    }
    (heard, None)
}
