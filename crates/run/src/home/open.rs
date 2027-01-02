//! 独立版：真的组网。

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use bytes::Bytes;
use mesh::{Arrival, Arrivals, Mesh, MeshError, Path};
use model::{Dest, MeshOpen, MeshSpec, Transport};
use tokio::sync::Mutex;
use tokio::task::AbortHandle;

use super::{KIND, PeerView};
use crate::catch::Catch;
use crate::decide::{Door, Say, Seen};
use crate::dial::open_udp;
use crate::engine::StartError;
use crate::hub::Hub;
use crate::udp::Back;

pub(crate) struct Home {
    hub: Arc<Hub>,
    now: Mutex<Option<Running>>,
}

struct Running {
    spec: MeshSpec,
    mesh: Arc<Mesh>,
    task: AbortHandle,
}

impl Drop for Running {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Home {
    pub fn new(hub: Arc<Hub>) -> Self {
        Self { hub, now: Mutex::default() }
    }

    async fn start(&self, spec: &MeshSpec) -> Result<Running, MeshError> {
        let (exit, binding) = (self.hub.exit.clone(), self.hub.exit.clone());
        let parts = mesh::Parts {
            spec: spec.clone(),
            dial: self.hub.tools.dial.clone(),
            bind: Arc::new(move |port| open_udp(&binding, port)),
            locals: Arc::new(move || exit.locals()),
        };
        let (mesh, arrivals) = Mesh::start(parts).await?;
        self.hub.tools.gateway.set(Some(mesh.clone()));
        let guard = Guard { spec: spec.clone(), mesh: mesh.clone(), hub: self.hub.clone() };
        let task = tokio::spawn(guard.receive(arrivals)).abort_handle();
        Ok(Running { spec: spec.clone(), mesh, task })
    }

    /// 换成新设置的。开不成就把旧的开回来。
    pub async fn open(&self, want: Option<&MeshSpec>) -> Result<(), StartError> {
        let mut now = self.now.lock().await;
        let same = |r: &Running| Some(&r.spec) == want && !r.task.is_finished();
        if now.as_ref().map_or(want.is_none(), same) {
            return Ok(());
        }
        // 端口常常写死，旧的不关，新的开不了。
        self.hub.tools.gateway.set(None);
        let before = match now.take() {
            Some(old) => {
                old.mesh.stop().await;
                Some(old.spec.clone())
            }
            None => None,
        };
        let Some(want) = want else { return Ok(()) };
        match self.start(want).await {
            Ok(running) => *now = Some(running),
            Err(e) => {
                if let Some(spec) = before {
                    *now = self.start(&spec).await.ok();
                }
                return Err(StartError::Mesh(e));
            }
        }
        Ok(())
    }

    pub async fn close(&self) {
        let _ = self.open(None).await;
    }

    pub async fn peers(&self) -> Vec<PeerView> {
        let now = self.now.lock().await;
        let peers = now.as_ref().map(|r| r.mesh.peers()).unwrap_or_default();
        let show = |p: mesh::PeerView| PeerView {
            name: p.name,
            path: match p.path {
                Path::Down => "down",
                Path::Direct => "direct",
                Path::Relayed => "relayed",
            },
            heard: p.heard,
            delay: p.delay,
            sent: p.sent,
            received: p.received,
        };
        peers.into_iter().map(show).collect()
    }
}

/// 管别的设备来连本机的什么。没写明的一律不给连。
struct Guard {
    spec: MeshSpec,
    mesh: Arc<Mesh>,
    hub: Arc<Hub>,
}

impl Guard {
    async fn receive(self, mut arrivals: Arrivals) {
        let mut catch = Catch::new(self.hub.clone(), KIND, &self.spec.name, false);
        loop {
            tokio::select! {
                arrival = arrivals.next() => match arrival {
                    // 不给连的丢掉，对方马上收到“拒绝”。
                    Some(Arrival::Tcp(knock)) => {
                        if let Some(seen) = self.allow(Transport::Tcp, knock.from, knock.to) {
                            catch.carry(knock, seen);
                        }
                    }
                    Some(Arrival::Udp { from, to, data }) => self.packet(&mut catch, from, to, data),
                    Some(Arrival::Ping(ping)) => ping.answer_as_self(),
                    None => return,
                },
                () = catch.tidy() => {}
            }
        }
    }

    fn packet(&self, catch: &mut Catch, from: SocketAddr, to: SocketAddr, data: Bytes) {
        let Some(seen) = self.allow(Transport::Udp, from, to) else { return };
        let Some(ip) = seen.host.ip() else { return };
        let dest = SocketAddr::new(ip, seen.port);
        let back = Arc::new(ToPeer { mesh: self.mesh.clone(), here: to, peer: from });
        catch.deliver((from, Some(to)), (dest, data), seen, back);
    }

    fn allow(&self, how: Transport, from: SocketAddr, to: SocketAddr) -> Option<Seen> {
        let (who, dest) = admit(&self.spec, |ip| self.hub.exit.is_own(ip), from.ip(), to)?;
        let door =
            Door { name: self.spec.name.clone(), kind: KIND.into(), port: to.port(), at: None };
        Some(Seen {
            transport: how,
            host: dest.ip().into(),
            port: dest.port(),
            called: None,
            from: Some(from),
            at: None,
            came_by: how,
            door: Arc::new(door),
            user: who.into(),
            addresses: None,
            asked_at: None,
            // 不是本机的程序，不用去查。
            program: Some(None),
            naming: None,
            say: Say::Given,
        })
    }
}

/// 别的设备 `from` 要连 `to`：给连的话，它叫什么，送到哪里。没写明的一律不给。
fn admit(
    spec: &MeshSpec,
    is_own: impl Fn(IpAddr) -> bool,
    from: IpAddr,
    to: SocketAddr,
) -> Option<(&str, SocketAddr)> {
    let who = spec.peer.iter().find(|p| p.address.iter().any(|n| n.contains(from)))?;
    // 套着 IPv6 外壳的 127.0.0.1，系统也当 127.0.0.1。先剥掉再看。
    let (ip, port) = (to.ip().to_canonical(), to.port());
    if ip.is_unspecified() || ip.is_multicast() || port == 0 {
        return None;
    }
    // 本机在局域网里的地址也算本机：不能借着分享局域网，绕过下面的名单。
    if spec.address.contains(&ip) || ip.is_loopback() || is_own(ip) {
        let fits = |o: &&MeshOpen| {
            o.ports.contains(port) && (o.only.is_empty() || o.only.contains(&who.name))
        };
        let open = spec.open.iter().find(fits)?;
        let to = open.to.unwrap_or_else(|| SocketAddr::new(Ipv4Addr::LOCALHOST.into(), port));
        return Some((&who.name, to));
    }
    let shared = spec.share.iter().any(|n| n.contains(ip));
    shared.then(|| (&*who.name, SocketAddr::new(ip, port)))
}

/// 把回答装成它当初发去的那个地址，送还给那台设备。
struct ToPeer {
    mesh: Arc<Mesh>,
    here: SocketAddr,
    peer: SocketAddr,
}

impl Back for ToPeer {
    fn give(&self, _: &Dest, _: Option<&Dest>, data: &[u8]) {
        let _ = self.mesh.send_from(self.here, self.peer, data);
    }
}

#[cfg(test)]
mod tests {
    use model::{MeshPeer, Net, Ports, Secret};

    use super::*;

    fn net(text: &str) -> Net {
        Net::parse(text).unwrap()
    }

    fn spec() -> MeshSpec {
        let peer = |name: &str, at: &str| MeshPeer {
            name: name.into(),
            public: name.into(),
            shared: None,
            address: vec![net(at)],
            endpoint: None,
            host: false,
        };
        let open = |port, to: Option<&str>, only: &[&str]| MeshOpen {
            ports: Ports { from: port, to: port },
            to: to.map(|t| t.parse().unwrap()),
            only: only.iter().map(|n| (*n).into()).collect(),
        };
        MeshSpec {
            name: "家".into(),
            key: Secret::new("a".into()),
            address: vec!["10.77.0.1".parse().unwrap(), "fd77::1".parse().unwrap()],
            port: 0,
            host: false,
            share: vec![net("192.168.9.0/24"), net("fd99::/64"), net("::/0")],
            open: vec![
                open(22, None, &[]),
                open(80, Some("192.168.9.5:8080"), &[]),
                open(443, None, &["手机"]),
            ],
            peer: vec![peer("手机", "10.77.0.2/32"), peer("电脑", "10.77.0.3/32")],
        }
    }

    /// 本机在局域网里是 192.168.9.1 和 fd99::1。
    fn admitted(from: &str, to: &str) -> Option<String> {
        let own = |ip: IpAddr| ["192.168.9.1", "fd99::1"].contains(&&*ip.to_string());
        admit(&spec(), own, from.parse().unwrap(), to.parse().unwrap())
            .map(|(who, to)| format!("{who} {to}"))
    }

    #[test]
    fn only_what_is_written_gets_in() {
        let ok = |from, to, want: &str| assert_eq!(admitted(from, to).as_deref(), Some(want));
        ok("10.77.0.2", "10.77.0.1:22", "手机 127.0.0.1:22");
        ok("10.77.0.3", "[fd77::1]:80", "电脑 192.168.9.5:8080");
        ok("10.77.0.2", "192.168.9.1:443", "手机 127.0.0.1:443");
        ok("10.77.0.2", "192.168.9.7:25", "手机 192.168.9.7:25");
        ok("10.77.0.2", "[fd99::7]:25", "手机 [fd99::7]:25");
        // 名单里没有的端口、没有的设备，局域网外面的，都不行。
        for (from, to) in [
            ("10.77.0.2", "10.77.0.1:25"),
            ("10.77.0.3", "10.77.0.1:443"),
            ("10.77.0.9", "10.77.0.1:22"),
            ("10.77.0.2", "192.168.8.7:25"),
            ("10.77.0.2", "192.168.9.7:0"),
        ] {
            assert_eq!(admitted(from, to), None, "{from} 去 {to}");
        }
    }

    /// 本机只有一份名单，换什么写法都绕不过去，哪怕分享的网段写得再大。
    #[test]
    fn no_spelling_gets_around_the_list() {
        for host in [
            "127.0.0.1",
            "127.9.9.9",
            "0.0.0.0",
            "192.168.9.1",
            "[::1]",
            "[::]",
            "[::ffff:127.0.0.1]",
            "[::ffff:0.0.0.0]",
            "[::ffff:192.168.9.1]",
            "[::ffff:10.77.0.1]",
            "[fd77::1]",
            "[fd99::1]",
            "[ff02::1]",
            "224.0.0.1",
        ] {
            assert_eq!(admitted("10.77.0.2", &format!("{host}:7890")), None, "{host}");
        }
    }
}
