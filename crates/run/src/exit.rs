//! 从哪张网卡出去。
//!
//! 接管全机时，没有绑网卡的连接会被系统送进我们自己的虚拟网卡，一圈一圈绕下去。
//! 所以那时每个往外的套接字都绑在真正的网卡上；没有网卡可绑就当场出错，绝不试试看。
//! 手机上不看也不绑网卡，改请界面保护（`Phone`）。

use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
#[cfg(feature = "server")]
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;

use model::{Net, TunSpec};
use socket2::Socket;
use system::net::{Near, Outlet, Outlets};
use tokio::sync::watch;
use tokio::time::Instant;

use crate::phone::Phone;

/// 系统原来问谁，隔这么久再看一次：路由器可能只换了这个，别的都没变。
const ASK_AGAIN: Duration = Duration::from_secs(5);

pub(crate) struct Exit {
    pub phone: Option<Arc<Phone>>,
    state: RwLock<State>,
    /// 网络换一次就响一次。
    moved: watch::Sender<()>,
}

struct State {
    /// 正在接管全机。
    tun: Option<Own>,
    net: Around,
    /// 核心自己看网卡最近一次处理网络变化的时刻，用来避免和界面的 `network_changed` 重复折腾。
    last_watched: Option<Instant>,
    /// 界面调用 `network_changed` 最近一次处理的时刻。
    last_external: Option<Instant>,
    /// 接管全机时，系统原来问谁，和什么时候看的。看一次要几毫秒，不能每问一次域名都看。
    asked: Option<(Instant, Vec<SocketAddr>)>,
}

/// 我们自己的虚拟网卡。
struct Own {
    name: Box<str>,
    nets: Vec<Net>,
}

/// 现在的网络是什么样。
#[derive(Default, PartialEq)]
struct Around {
    outlets: Outlets,
    near: Vec<Near>,
}

impl Around {
    fn look(except: Option<&str>) -> Self {
        // 看不出来就当没有网，等下次变化再看。
        let outlets = system::net::current(except).unwrap_or_default();
        Self { outlets, near: system::net::near(except) }
    }

    /// 正在用的网卡，和它的地址。别的网卡（虚拟机的网段之类）来来去去不影响已有的连接。
    fn used(&self) -> (&Outlets, Vec<IpAddr>) {
        let used = [&self.outlets.v4, &self.outlets.v6];
        let is_used = |n: &&Near| used.iter().any(|o| o.as_ref().is_some_and(|o| *o == n.outlet));
        let mut addresses: Vec<_> = self.near.iter().filter(is_used).map(|n| n.ip).collect();
        // 临时的 IPv6 地址本来就会换，有 IPv4 时不看它。
        if addresses.iter().any(IpAddr::is_ipv4) {
            addresses.retain(IpAddr::is_ipv4);
        }
        addresses.sort_unstable();
        (&self.outlets, addresses)
    }

    fn outlet(&self, to: IpAddr) -> Option<&Outlet> {
        let near = self.near.iter().filter(|n| n.net.contains(to)).max_by_key(|n| n.net.bits);
        let far = if to.is_ipv4() { &self.outlets.v4 } else { &self.outlets.v6 };
        near.map(|n| &n.outlet).or(far.as_ref())
    }
}

impl Exit {
    pub fn new(phone: Option<Arc<Phone>>) -> Self {
        // 先记下现在的样子，以后才知道有没有变。
        let net = if phone.is_some() { Around::default() } else { Around::look(None) };
        let state = State { tun: None, net, last_watched: None, last_external: None, asked: None };
        Self { phone, state: RwLock::new(state), moved: watch::Sender::new(()) }
    }

    fn write(&self, change: impl FnOnce(&mut State)) {
        change(&mut self.state.write().unwrap_or_else(PoisonError::into_inner));
    }

    fn read<T>(&self, look: impl FnOnce(&State) -> T) -> T {
        look(&self.state.read().unwrap_or_else(PoisonError::into_inner))
    }

    fn look(&self, except: Option<&str>) -> Around {
        if self.phone.is_some() { Around::default() } else { Around::look(except) }
    }

    /// 虚拟网卡开好了。从这里开始，往外的连接都绑网卡。
    pub fn take_over(&self, name: &str, spec: &TunSpec) {
        let nets = spec.address.iter().filter_map(model::Own::net).collect();
        let net = self.look(Some(name));
        self.write(|s| {
            s.tun = Some(Own { name: name.into(), nets });
            s.net = net;
            s.asked = None;
        });
    }

    /// 不接管了。
    pub fn let_go(&self) {
        self.write(|s| s.tun = None);
    }

    /// 手机上界面说现在没有网：什么都不用试。
    pub fn is_down(&self) -> bool {
        self.phone.as_ref().is_some_and(|p| p.is_down())
    }

    /// 重新看一眼网络。返回真表示正在用的网卡或者它的地址换了，老连接已经不通。
    pub fn refresh(&self) -> bool {
        let except = self.read(|s| s.tun.as_ref().map(|t| t.name.clone()));
        let net = self.look(except.as_deref());
        let changed = self.read(|s| s.net.used() != net.used());
        self.write(|s| {
            s.net = net;
            s.asked = None;
        });
        changed
    }

    /// 记下核心自己的网卡监听刚处理过一次变化。
    pub fn mark_watched(&self) {
        self.write(|s| s.last_watched = Some(Instant::now()));
    }

    /// 记下外部 `network_changed` 刚处理过一次变化。
    pub fn mark_external(&self) {
        self.write(|s| s.last_external = Some(Instant::now()));
    }

    /// 核心自己的网卡监听是否在 `within` 内已经处理过变化。
    pub fn recently_watched(&self, within: Duration) -> bool {
        self.read(|s| s.last_watched.is_some_and(|at| at.elapsed() < within))
    }

    /// 外部 `network_changed` 是否在 `within` 内已经处理过变化。
    pub fn recently_external(&self, within: Duration) -> bool {
        self.read(|s| s.last_external.is_some_and(|at| at.elapsed() < within))
    }

    /// 让正连到一半的从头再来。
    pub fn tell_moved(&self) {
        self.moved.send_replace(());
    }

    /// 做一件要联网的事。做到一半网络换了，就马上从头再做，不等它自己超时。
    pub async fn redo<T, F: Future<Output = T>>(&self, mut work: impl FnMut() -> F) -> T {
        let mut moved = self.moved.subscribe();
        loop {
            tokio::select! {
                biased;
                done = work() => return done,
                Ok(()) = moved.changed() => {}
            }
        }
    }

    /// 接管全机时，去 `to` 该走哪张网卡。空的是不用管，随系统走；没有网卡可走就出错。
    pub fn outlet(&self, to: IpAddr) -> io::Result<Option<Outlet>> {
        self.read(|s| {
            // 本机自己的地址不经过任何网卡，也不会进虚拟网卡。
            if self.phone.is_some()
                || s.tun.is_none()
                || to.is_loopback()
                || s.net.near.iter().any(|n| n.ip == to)
            {
                return Ok(None);
            }
            let outlet = s.net.outlet(to).ok_or(io::ErrorKind::NetworkUnreachable)?;
            Ok(Some(outlet.clone()))
        })
    }

    /// 接管全机时，把一个还没连出去的套接字绑在去 `to` 该走的网卡上。手机上是请界面保护。
    pub fn bind(&self, socket: &Socket, to: IpAddr) -> io::Result<()> {
        if let Some(phone) = &self.phone {
            return phone.guard(socket);
        }
        match self.outlet(to)? {
            Some(outlet) => system::net::bind(socket, &outlet, to.is_ipv6()),
            None => Ok(()),
        }
    }

    /// 接管全机时，把一个去哪里都用它的套接字绑在默认的网卡上。`both` 是两种地址都能发的。
    #[cfg(feature = "server")]
    pub fn bind_any(&self, socket: &Socket, both: bool) -> io::Result<()> {
        if let Some(phone) = &self.phone {
            return phone.guard(socket);
        }
        self.read(|s| {
            if s.tun.is_none() {
                return Ok(());
            }
            let v4 = s.net.outlet(Ipv4Addr::UNSPECIFIED.into());
            let v6 = s.net.outlet(Ipv6Addr::UNSPECIFIED.into()).filter(|_| both);
            let outlet = v4.or(v6).ok_or(io::ErrorKind::NetworkUnreachable)?;
            system::net::bind(socket, outlet, both)?;
            // 只有 Windows 把两种地址分开绑。
            if both && cfg!(windows) { system::net::bind(socket, outlet, false) } else { Ok(()) }
        })
    }

    /// 是不是本机自己的地址。我们自己的虚拟网卡上的也算。
    pub fn is_own(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        self.read(|s| {
            s.net.near.iter().any(|n| n.ip.to_canonical() == ip)
                || s.tun.iter().any(|t| t.nets.iter().any(|n| n.contains(ip)))
        })
    }

    /// 是不是从虚拟网卡自己的地址发来的。没接管时分不出来，都算是。
    pub fn is_from_card(&self, ip: IpAddr) -> bool {
        self.read(|s| s.tun.as_ref().is_none_or(|t| t.nets.iter().any(|n| n.contains(ip))))
    }

    /// 在虚拟网卡自己那一段里，真的网卡都够不着。那里没有别的设备，送出去只会漏到外面。
    pub fn is_hollow(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        self.read(|s| {
            s.tun.iter().any(|t| t.nets.iter().any(|n| n.contains(ip)))
                && !s.net.near.iter().any(|n| n.net.contains(ip))
        })
    }

    /// 本机在各个网络里的地址，不算本机自己用的那些。组网时告诉别的设备，好在同一个局域网里直连。
    #[cfg(feature = "server")]
    pub fn locals(&self) -> Vec<IpAddr> {
        self.read(|s| s.net.near.iter().map(|n| n.ip).filter(|ip| !ip.is_loopback()).collect())
    }

    /// 系统正在用的解析服务器，不算我们自己截下来的那些：问它们会绕回自己。
    pub fn resolvers(&self) -> Vec<SocketAddr> {
        if let Some(phone) = &self.phone {
            return phone.resolvers();
        }
        let (own, known) = self.read(|s| {
            let fresh = s.asked.as_ref().filter(|(at, _)| at.elapsed() < ASK_AGAIN);
            (s.tun.as_ref().map(|t| t.name.clone()), fresh.map(|(_, found)| found.clone()))
        });
        let Some(name) = own else { return system::net::resolvers(None) };
        if let Some(found) = known {
            return found;
        }
        let mut found = system::net::resolvers(Some(&name));
        self.write(|s| {
            found.retain(|a| !s.tun.iter().any(|t| t.nets.iter().any(|n| n.contains(a.ip()))));
            s.asked = Some((Instant::now(), found.clone()));
        });
        found
    }
}
