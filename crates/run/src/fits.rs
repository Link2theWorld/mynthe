//! 一条线路写得对不对。
//!
//! 管：照它的设置真建一遍，建不起来就说明原因。订阅里坏的那几条靠它跳过，不拖累整份。
//! 不管：连不连得上（见 `probe.rs`）。这里不发任何东西。

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use hello::Hello;
use line::{BoxFuture, Dial, Parts};
use model::{Dest, Host, LineDraft};
use tokio::net::{TcpStream, UdpSocket};

/// 能用就是 `Ok`，不能用就说一句原因，里面没有密码和地址。
pub type Fits = Arc<dyn Fn(&LineDraft) -> Result<(), Box<str>> + Send + Sync>;

pub fn fits(hello: &Arc<Hello>) -> Fits {
    let hello = hello.clone();
    Arc::new(move |line| {
        let host = Host::parse(&line.server).map_err(|_| "服务器地址写得不对")?;
        let parts = Parts {
            kind: line.kind.clone(),
            server: Dest::new(host, line.port),
            settings: line.settings.clone(),
            dial: Arc::new(Nowhere),
            hello: hello.clone(),
        };
        line::build(parts).map(drop).map_err(|e| e.to_string().into())
    })
}

/// 哪里都不去。
struct Nowhere;

fn no<T>() -> io::Result<T> {
    Err(io::ErrorKind::Unsupported.into())
}

impl Dial for Nowhere {
    fn tcp<'a>(&'a self, _: &'a Dest) -> BoxFuture<'a, io::Result<TcpStream>> {
        Box::pin(async { no() })
    }

    fn resolve<'a>(&'a self, _: &'a Host) -> BoxFuture<'a, io::Result<IpAddr>> {
        Box::pin(async { no() })
    }

    fn udp(&self, _: SocketAddr) -> io::Result<UdpSocket> {
        no()
    }
}
