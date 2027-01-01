//! 组网：自己的几台设备互相连通，在分流里当作一条固定的线路。
//!
//! 去组网里的地址，一律走这条线路，不看规则；别的设备来连本机，只放行计划里写明的那些。

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;

use line::{Ask, BoxFuture, Datagrams, Families, Line, LineError, Pong, Stream};
use model::{Dest, LineId, MeshSpec, Names, Net, To};

#[cfg(feature = "server")]
mod open;
#[cfg(not(feature = "server"))]
mod shut;

#[cfg(feature = "server")]
pub(crate) use open::Home;
#[cfg(not(feature = "server"))]
pub(crate) use shut::Home;

/// 组网这条线路的编号，写死。真的线路编号是算出来的，碰不上全是零的。
pub(crate) const ID: LineId = LineId([0; 16]);
pub(crate) const KIND: &str = "mesh";

/// 通往组网的门。门一直在，换设置时换的是门后面的东西。
#[derive(Default)]
pub(crate) struct Gateway(RwLock<Option<Arc<dyn Line>>>);

impl Gateway {
    #[cfg(feature = "server")]
    pub fn set(&self, to: Option<Arc<dyn Line>>) {
        *self.0.write().unwrap_or_else(PoisonError::into_inner) = to;
    }

    fn get(&self) -> Result<Arc<dyn Line>, LineError> {
        self.0.read().unwrap_or_else(PoisonError::into_inner).clone().ok_or(LineError::Closed)
    }
}

impl Line for Gateway {
    fn open<'a>(&'a self, dest: &'a Dest) -> BoxFuture<'a, Result<Stream, LineError>> {
        Box::pin(async move { self.get()?.open(dest).await })
    }

    fn datagrams(&self) -> BoxFuture<'_, Result<Arc<dyn Datagrams>, LineError>> {
        Box::pin(async move { self.get()?.datagrams().await })
    }

    fn carries_datagrams(&self) -> bool {
        true
    }

    fn carries_pings(&self) -> bool {
        true
    }

    fn ping<'a>(&'a self, to: IpAddr, ask: &'a Ask) -> BoxFuture<'a, Result<Pong, LineError>> {
        Box::pin(async move { self.get()?.ping(to, ask).await })
    }

    fn only_addresses(&self) -> Option<Families> {
        Some(Families { v4: true, v6: true })
    }

    fn moved(&self) -> bool {
        self.get().is_ok_and(|line| line.moved())
    }
}

/// 哪些地址在组网里。
pub(crate) struct Inside {
    nets: Box<[Net]>,
    /// 计划里写死在组网地址上的域名。
    names: HashMap<Box<str>, IpAddr>,
}

impl Inside {
    pub fn new(spec: &MeshSpec, names: &Names<To>) -> Self {
        let nets: Box<[Net]> = spec.peer.iter().flat_map(|p| p.address.iter().copied()).collect();
        let named = names.fixed.iter().filter_map(|(name, to)| {
            let ip = to.iter().find_map(|t| t.parse().ok())?;
            nets.iter().any(|n| n.contains(ip)).then(|| (name.to_ascii_lowercase().into(), ip))
        });
        let names = named.collect();
        Self { nets, names }
    }

    pub fn has(&self, ip: IpAddr) -> bool {
        self.nets.iter().any(|n| n.contains(ip))
    }

    pub fn named(&self, name: &str) -> Option<IpAddr> {
        self.names.get(name).copied()
    }
}

/// 一台别的设备现在怎么样，给界面看。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerView {
    pub name: Box<str>,
    /// `down` 没连上，`direct` 直连，`relayed` 请会合点转。
    pub path: &'static str,
    /// 上次收到它的东西是多久以前。
    pub heard: Option<Duration>,
    pub delay: Option<Duration>,
    pub sent: u64,
    pub received: u64,
}
