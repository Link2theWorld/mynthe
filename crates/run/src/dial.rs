//! 拨号口：整个程序往外的连接都从这里开。别处直接建套接字，自动检查会拦下来。
//! 接管全机时，每个套接字都经 `Exit` 绑在真正的网卡上。

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use line::{Ask, Backlog, BoxFuture, Dial, Pong};
use model::{Dest, Host};
use names::Whose;
use pool::steps::{self, Step};
use socket2::{Domain, Protocol, SockRef, Socket, TcpKeepalive, Type};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};
use tokio::time::{Instant, timeout};

use crate::exit::Exit;
use crate::setup::Now;

const CONNECT: Duration = Duration::from_secs(10);
/// 线路断了却没人通知时，靠它发现。
const KEEPALIVE: Duration = Duration::from_secs(30);
/// 数据报线路一秒能来几万个包，系统默认的收包缓冲太小，会丢。
pub(crate) const UDP_BUFFER: usize = 2 << 20;

pub struct Dialer {
    now: Arc<Now>,
    exit: Arc<Exit>,
}

impl Dialer {
    pub(crate) fn new(now: Arc<Now>, exit: Arc<Exit>) -> Self {
        Self { now, exit }
    }

    fn socket(&self, to: SocketAddr, kind: Type, protocol: Protocol) -> io::Result<Socket> {
        let domain = if to.is_ipv4() { Domain::IPV4 } else { Domain::IPV6 };
        let socket = Socket::new(domain, kind, Some(protocol))?;
        socket.set_nonblocking(true)?;
        self.exit.bind(&socket, to.ip())?;
        Ok(socket)
    }

    async fn connect(&self, to: SocketAddr) -> io::Result<TcpStream> {
        let socket = self.socket(to, Type::STREAM, Protocol::TCP)?;
        TcpSocket::from_std_stream(socket.into()).connect(to).await
    }
}

impl Dial for Dialer {
    fn sparing(&self) -> bool {
        self.exit.phone.is_some()
    }

    fn tcp<'a>(&'a self, to: &'a Dest) -> BoxFuture<'a, io::Result<TcpStream>> {
        Box::pin(async move {
            let ip = self.resolve(&to.host).await?;
            let connecting = self.exit.redo(|| self.connect(SocketAddr::new(ip, to.port)));
            let connecting = async {
                let late = |_| io::Error::from(io::ErrorKind::TimedOut);
                timeout(CONNECT, connecting).await.map_err(late)?
            };
            let stream = steps::time(Step::Connect, connecting).await?;
            steps::at(ip);
            if self.sparing() {
                // 定时探一探要叫醒天线，很费电。断没断，界面会说，用的时候也看得出来。
                stream.set_nodelay(true)?;
            } else {
                tune(&stream)?;
            }
            Ok(stream)
        })
    }

    fn resolve<'a>(&'a self, host: &'a Host) -> BoxFuture<'a, io::Result<IpAddr>> {
        Box::pin(async move {
            let Host::Name(name) = host else {
                return host.ip().ok_or_else(|| io::ErrorKind::InvalidInput.into());
            };
            // 写了解析服务器就只问它们，不然接管全机以后会绕回自己。
            if let Some(resolver) = self.now.get().as_deref().and_then(|s| s.resolver.as_ref()) {
                let found = resolver.find(name, Whose::Line).await.map_err(io::Error::other)?;
                return found.first().copied().ok_or_else(|| io::ErrorKind::NotFound.into());
            }
            // 手机上系统的解析函数会绕回隧道，或者把域名漏给运营商。
            if self.exit.phone.is_some() {
                return Err(io::ErrorKind::NotFound.into());
            }
            let asked = Instant::now();
            let found: Vec<IpAddr> =
                tokio::net::lookup_host((&**name, 0)).await?.map(|a| a.ip()).collect();
            steps::named(asked, None);
            // IPv6 默认不用：很多网络的 IPv6 是坏的，等它超时要很久。只有它时才用。
            let best = found.iter().find(|ip| ip.is_ipv4()).or(found.first());
            best.copied().ok_or_else(|| io::ErrorKind::NotFound.into())
        })
    }

    fn sealing<'a>(
        &'a self,
        name: &'a str,
        secret: bool,
    ) -> BoxFuture<'a, io::Result<Option<Vec<u8>>>> {
        Box::pin(async move {
            let setup = self.now.get();
            let resolver = setup.as_deref().and_then(|s| s.resolver.as_ref());
            let why = "要查隐藏网站名用的公钥，可是没有写解析服务器";
            resolver
                .ok_or_else(|| io::Error::other(why))?
                .sealing(name, secret)
                .await
                .map_err(io::Error::other)
        })
    }

    fn udp(&self, to: SocketAddr) -> io::Result<UdpSocket> {
        let any: IpAddr =
            if to.is_ipv4() { Ipv4Addr::UNSPECIFIED.into() } else { Ipv6Addr::UNSPECIFIED.into() };
        let socket = self.socket(to, Type::DGRAM, Protocol::UDP)?;
        // 系统有上限，设不到这么大也没关系。
        let _ = socket.set_recv_buffer_size(UDP_BUFFER);
        let _ = socket.set_send_buffer_size(UDP_BUFFER);
        socket.bind(&SocketAddr::new(any, 0).into())?;
        steps::at(to.ip());
        UdpSocket::from_std(socket.into())
    }

    fn ping<'a>(&'a self, to: IpAddr, ask: &'a Ask) -> BoxFuture<'a, io::Result<Pong>> {
        #[cfg(unix)]
        return Box::pin(async move {
            let kind = if to.is_ipv4() { Protocol::ICMPV4 } else { Protocol::ICMPV6 };
            let open = |how| {
                let socket = self.socket(SocketAddr::new(to, 0), how, kind);
                // 普通的开不了才来开原始的。这个也不许，就是真的没有权限。
                if let (Type::RAW, Err(e)) = (how, &socket)
                    && e.kind() == io::ErrorKind::PermissionDenied
                {
                    // 只说一次：有人一直 ping 的话，日志就满了。
                    static TOLD: std::sync::Once = std::sync::Once::new();
                    TOLD.call_once(|| {
                        tracing::warn!("直连的 ping 不会有回音：{e}。给程序加上 CAP_NET_RAW 就行");
                    });
                }
                socket
            };
            system::echo::ask(open, to, ask).await
        });
        #[cfg(windows)]
        return Box::pin(async move { system::echo::ask(self.exit.outlet(to)?, to, ask).await });
    }

    fn backlog(&self, tcp: &TcpStream) -> Option<Backlog> {
        system::net::backlog(tcp)
    }
}

/// 在这个本地端口（0 是让系统挑）开一个 UDP 套接字，IPv4、IPv6 都能收发；系统没有 IPv6 就只开 IPv4 的。
/// 组网用：全部数据共用一个端口，别人才找得到。
#[cfg(feature = "server")]
pub(crate) fn open_udp(exit: &Exit, port: u16) -> io::Result<UdpSocket> {
    // 端口的 IPv4 那一半被别的程序占着时，Mac 照样让开，却只收得到 IPv6 的。先试一下；
    // 让系统挑的，也先照 IPv4 的挑好。
    let port = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, port))?.local_addr()?.port();
    let open = |both: bool| {
        let (domain, any): (_, IpAddr) = if both {
            (Domain::IPV6, Ipv6Addr::UNSPECIFIED.into())
        } else {
            (Domain::IPV4, Ipv4Addr::UNSPECIFIED.into())
        };
        let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
        socket.set_nonblocking(true)?;
        if both {
            socket.set_only_v6(false)?;
        }
        exit.bind_any(&socket, both)?;
        let _ = socket.set_recv_buffer_size(UDP_BUFFER);
        let _ = socket.set_send_buffer_size(UDP_BUFFER);
        socket.bind(&SocketAddr::new(any, port).into())?;
        UdpSocket::from_std(socket.into())
    };
    match open(true) {
        // 端口被占、没有网络，换一种地址也没用。
        Err(e)
            if !matches!(
                e.kind(),
                io::ErrorKind::AddrInUse | io::ErrorKind::NetworkUnreachable
            ) =>
        {
            open(false)
        }
        done => done,
    }
}

/// 不攒小包，并且定期探一探对方还在不在。
pub fn tune(stream: &TcpStream) -> io::Result<()> {
    stream.set_nodelay(true)?;
    let probe = TcpKeepalive::new().with_time(KEEPALIVE).with_interval(KEEPALIVE);
    SockRef::from(stream).set_tcp_keepalive(&probe)
}
