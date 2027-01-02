//! 域名解析。
//!
//! 管：问解析服务器、缓存、假地址、回答截下来的查询报文。
//! 不管：怎么把问题送到服务器那里（走 `Road`，由 `run` 实现），域名算不算某一类（用传进来的判断）。

mod answer;
mod cache;
mod conn;
mod engine;
mod fake;
mod fixed;
mod quic;
mod seal;
mod server;
#[cfg(test)]
mod tests;
mod watch;
mod wire;

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use bytes::Bytes;
use hello::Hello;
use model::{Dest, Fake, Names, To};
use pool::{BoxFuture, Stream};
use three::Path;
use tokio::sync::{broadcast, watch as tokio_watch};

pub use fake::{Kept, Marks};
pub use watch::{Asked, Who};

/// 乱数据测试的入口：`answer` 报文应答和回答报文解析，收任意字节都不许崩溃。
pub const FUZZ: &[hello::Fuzz] =
    &[("names-answer", fuzz_answer), ("names-reply", wire::fuzz_reply)];

/// 去解析服务器的路。这里不许自己建套接字。
pub trait Road: Send + Sync {
    /// 开一条连到 `to` 的连接。
    fn open<'a>(&'a self, via: To, to: &'a Dest) -> BoxFuture<'a, io::Result<Stream>>;

    /// 用 UDP 问一次、等一个回答。等多久由调用的人管。同一个目标可以同时问很多次。
    /// 实现时每次用不同的本机端口，只收目标发来的包。
    fn ask<'a>(&'a self, via: To, to: &'a Dest, query: Bytes) -> BoxFuture<'a, io::Result<Bytes>>;

    /// 开一个只和 `to` 来回发包的口子，给走 QUIC 的解析用。
    fn packets<'a>(&'a self, _via: To, _to: &'a Dest) -> BoxFuture<'a, io::Result<Path>> {
        Box::pin(async { Err(io::ErrorKind::Unsupported.into()) })
    }

    /// 系统正在用的解析服务器，给写成 `system` 的用。
    fn system(&self) -> Vec<SocketAddr>;
}

pub type NameCheck = Arc<dyn Fn(&str) -> bool + Send + Sync>;
pub type AddressCheck = Arc<dyn Fn(IpAddr) -> bool + Send + Sync>;

/// 设置里那些条件，由 `run` 用 `route` 编译好了传进来。
#[derive(Default, Clone)]
pub struct Checks {
    /// `names.fake.except`。
    pub fake_except: Option<NameCheck>,
    /// 和 `names.only` 一一对应。
    pub only: Vec<NameCheck>,
    pub believe: Option<AddressCheck>,
    pub never: Option<AddressCheck>,
    pub doubt_names: Option<NameCheck>,
    /// 虚拟网卡自己的地址。不当假地址发出去，不然系统会当成是找本机的。
    pub own: Vec<IpAddr>,
    /// 假地址从哪里接着发。没给就从头发。
    pub marks: Option<Arc<dyn Marks>>,
}

/// 替谁查的，决定问哪几台。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Whose {
    /// 分流时要看地址。
    Target,
    /// 目标要直连。
    Direct,
    /// 线路服务器自己。
    Line,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum NameError {
    #[error("没有这个域名")]
    NoSuchName,
    #[error("有这个域名，但没有能用的地址")]
    NoAddress,
    #[error("解析服务器都没有回答")]
    NoAnswer,
    #[error("这个假地址没有对应的域名")]
    UnknownFake,
    #[error("要藏的网站名只能问加密的解析服务器（https://、tls://、quic://），可是一台都没有")]
    NotPrivate,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("第 {at} 台解析服务器：{why}")]
pub struct NamesError {
    pub at: usize,
    pub why: &'static str,
}

pub struct Resolver {
    inner: Arc<engine::Inner>,
    stop: tokio_watch::Sender<bool>,
}

impl Drop for Resolver {
    fn drop(&mut self) {
        let _ = self.stop.send(true);
    }
}

impl Resolver {
    pub fn build(
        spec: Names<To>,
        checks: Checks,
        road: Arc<dyn Road>,
        hello: Arc<Hello>,
        kept: Option<Kept>,
    ) -> Result<Self, NamesError> {
        let (stop, stop_rx) = tokio_watch::channel(false);
        let inner = engine::Inner::build(spec, checks, road, hello, kept, None, stop_rx)?;
        Ok(Self { inner: Arc::new(inner), stop })
    }

    /// 共用外部传入的查询广播通道（供 `run` 换计划时不断开既有订阅）。
    pub fn build_watching(
        spec: Names<To>,
        checks: Checks,
        road: Arc<dyn Road>,
        hello: Arc<Hello>,
        kept: Option<Kept>,
        asked: broadcast::Sender<Arc<Asked>>,
    ) -> Result<Self, NamesError> {
        let (stop, stop_rx) = tokio_watch::channel(false);
        let inner = engine::Inner::build(spec, checks, road, hello, kept, Some(asked), stop_rx)?;
        Ok(Self { inner: Arc::new(inner), stop })
    }

    /// 订阅域名查询结果；没人订阅时解析路径不分配事件内存。
    pub fn watch(&self) -> broadcast::Receiver<Arc<Asked>> {
        self.inner.asked.subscribe()
    }

    /// 查一个域名的真地址。同一个域名同时来问，只真的问一次。
    pub async fn find(&self, name: &str, whose: Whose) -> Result<Arc<[IpAddr]>, NameError> {
        let (ips, _) = self.inner.find_with_ttl(name, whose).await?;
        Ok(ips)
    }

    /// 这个网站公布的隐藏网站名用的公钥（`ECHConfigList`）。没公布是空的。
    /// `secret` 是这个名字本身就是要藏的：只问路上看不见问了什么的。
    pub async fn sealing(&self, name: &str, secret: bool) -> Result<Option<Vec<u8>>, NameError> {
        pool::steps::quiet(self.inner.sealing(name, secret)).await
    }

    /// 回答截下来的一个 UDP 查询报文，超过上限时截断并标 TC。读不懂的返回 `None`。
    pub async fn answer(&self, query: &[u8]) -> Option<Bytes> {
        self.inner.answer_packet(query, true).await
    }

    /// 回答截下来的一个 TCP 查询报文，不做 UDP 截断。读不懂的返回 `None`。
    pub async fn answer_stream(&self, query: &[u8]) -> Option<Bytes> {
        self.inner.answer_packet(query, false).await
    }

    /// 是不是假地址那一段里的。是的话必须用 `real_name` 换回域名，换不回来就拒绝。
    pub fn is_fake(&self, ip: IpAddr) -> bool {
        self.inner.is_fake(ip)
    }

    pub fn real_name(&self, ip: IpAddr) -> Result<Arc<str>, NameError> {
        self.inner.real_name(ip)
    }

    /// 程序最近查这个域名的是第几次查询。没人在看查询时不记。
    pub fn recent(&self, name: &str) -> Option<u64> {
        self.inner.recent.find(name)
    }

    /// 清掉缓存。假地址的对应表不清。
    pub fn clear(&self) {
        self.inner.clear();
    }

    /// 网卡后来才有的：它自己的地址从此不当假地址发，发过的收回来。
    pub fn avoid(&self, own: &[IpAddr]) {
        if let Some(fake) = &self.inner.fake {
            fake.avoid(own);
        }
    }

    pub fn keep(&self) -> Kept {
        self.inner.keep()
    }

    #[cfg(test)]
    pub(crate) fn fake_v4_memory_bytes(&self) -> usize {
        self.inner.fake_v4_memory_bytes()
    }

    #[cfg(test)]
    pub(crate) fn cache_len(&self) -> usize {
        self.inner.cache_len()
    }
}

/// 问一台服务器最多等多久。
pub const PATIENCE: Duration = Duration::from_secs(5);

struct DummyRoad;

impl Road for DummyRoad {
    fn open<'a>(&'a self, _via: To, _to: &'a Dest) -> BoxFuture<'a, io::Result<Stream>> {
        Box::pin(async { Err(io::Error::other("fuzz")) })
    }

    fn ask<'a>(
        &'a self,
        _via: To,
        _to: &'a Dest,
        _query: Bytes,
    ) -> BoxFuture<'a, io::Result<Bytes>> {
        Box::pin(async { Err(io::Error::other("fuzz")) })
    }

    fn system(&self) -> Vec<SocketAddr> {
        Vec::new()
    }
}

fn fuzz_answer(data: &[u8]) {
    static HARNESS: OnceLock<Option<(tokio::runtime::Runtime, Resolver)>> = OnceLock::new();
    let Some((rt, resolver)) = HARNESS.get_or_init(|| {
        let rt = tokio::runtime::Builder::new_current_thread().enable_time().build().ok()?;
        let hello = Arc::new(Hello::load(None).ok()?);
        let spec = Names {
            ipv6: true,
            fake: Some(Fake {
                v4: "198.18.0.0/15".into(),
                v6: Some("fc00::/18".into()),
                except: Vec::new(),
                only_these: false,
            }),
            ..Names::empty()
        };
        let resolver =
            Resolver::build(spec, Checks::default(), Arc::new(DummyRoad), hello, None).ok()?;
        Some((rt, resolver))
    }) else {
        return;
    };
    let _ = rt.block_on(resolver.answer(data));
    let _ = rt.block_on(resolver.answer_stream(data));
}
