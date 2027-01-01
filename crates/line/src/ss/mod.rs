//! Shadowsocks 线路：支持 2022 版（SIP022 / SIP023）与旧版 AEAD，支持 TCP、UDP、simple-obfs 与 v2ray 插件。
//!
//! 管：读取并校验配置、按配置拨号并组装加密流或数据报通道、托管 v2ray 插件的多路复用池、
//! 以及统一的时钟与盐防重放表。
//! 不管：路由选择、底层套接字创建（走 `Dial`）、TLS/WebSocket/HTTPUpgrade 实现本身（复用 `carry`）。
//!
//! 报文读写（`crypto`、`frame`、`packet`、`obfs`、`mux_wire`）与客户端流程（`stream`、`udp`、`mux`、`mod`）分开，
//! 方便以后做服务端时直接复用同一套报文编解码。

pub mod addr;
pub mod crypto;
pub mod frame;
mod mux;
mod mux_stream;
mod mux_wire;
mod obfs;
pub mod packet;
mod stream;
mod udp;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod units;

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use model::{Dest, Host, Secret};
use serde::Deserialize;

use self::crypto::{Keys, Method, SaltFilter};
use self::mux::{MuxPool, MuxTiming};
use self::obfs::{ObfsConfig, ObfsMode, ObfsStream};
use self::stream::SsStream;
use self::udp::SsDatagrams;
use crate::carry::Carry;
use crate::{BoxFuture, BuildError, Datagrams, Dial, Duplex, Kind, Line, LineError, Parts, Stream};

pub const KIND: Kind = Kind {
    name: "ss",
    build,
    fuzz: &[
        ("ss-tcp", frame::fuzz),
        ("ss-udp", packet::fuzz),
        ("ss-obfs", obfs::fuzz),
        ("ss-mux", mux_wire::fuzz),
    ],
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    method: Box<str>,
    password: Secret,
    #[serde(default)]
    plugin: Option<PluginSettings>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
enum PluginSettings {
    #[serde(rename = "obfs")]
    Obfs(ObfsSettings),
    #[serde(rename = "v2ray")]
    V2ray(V2raySettings),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ObfsSettings {
    mode: Box<str>,
    #[serde(default)]
    host: Option<Box<str>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct V2raySettings {
    #[serde(default)]
    host: Option<Box<str>>,
    #[serde(default)]
    path: Option<Box<str>>,
    #[serde(default)]
    tls: Option<toml::Table>,
    #[serde(default)]
    headers: BTreeMap<Box<str>, Box<str>>,
    #[serde(default = "default_true")]
    mux: bool,
    #[serde(default)]
    upgrade: bool,
}

fn default_true() -> bool {
    true
}

/// 挂钟时间（秒）：正式运行读系统挂钟，避免电脑休眠后时间戳落后；测试里可注入可控时钟。
#[derive(Clone)]
pub struct Clock {
    #[cfg(test)]
    manual: Option<Arc<std::sync::atomic::AtomicU64>>,
}

impl Clock {
    pub fn system() -> Self {
        Self {
            #[cfg(test)]
            manual: None,
        }
    }

    #[cfg(test)]
    pub fn manual(unix_secs: u64) -> (Self, Arc<std::sync::atomic::AtomicU64>) {
        let cell = Arc::new(std::sync::atomic::AtomicU64::new(unix_secs));
        (Self { manual: Some(cell.clone()) }, cell)
    }

    pub fn now(&self) -> u64 {
        #[cfg(test)]
        if let Some(cell) = &self.manual {
            return cell.load(std::sync::atomic::Ordering::Relaxed);
        }
        SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
    }
}

enum Plugin {
    None,
    Obfs(ObfsConfig),
    V2rayPlain(Arc<Carry>),
    V2rayMux { carry: Arc<Carry>, pool: Arc<MuxPool> },
}

struct Ss {
    server: Dest,
    keys: Arc<Keys>,
    salts: Arc<SaltFilter>,
    plugin: Plugin,
    dial: Arc<dyn Dial>,
    clock: Clock,
}

fn build(parts: Parts) -> Result<Arc<dyn Line>, BuildError> {
    Ok(Arc::new(make(parts, Clock::system())?))
}

fn make(parts: Parts, clock: Clock) -> Result<Ss, BuildError> {
    let s: Settings = parts.settings.clone().try_into().map_err(|_| BuildError::Settings)?;
    let method = Method::parse(&s.method)?;
    let plugin = parse_plugin(s.plugin, &parts, method)?;
    let keys = Arc::new(Keys::parse(method, s.password.reveal())?);
    Ok(Ss {
        server: parts.server,
        keys,
        salts: Arc::new(SaltFilter::default()),
        plugin,
        dial: parts.dial,
        clock,
    })
}

fn parse_plugin(
    plugin: Option<PluginSettings>,
    parts: &Parts,
    method: Method,
) -> Result<Plugin, BuildError> {
    let Some(plugin) = plugin else {
        return if method.is_plain() { Err(BuildError::Field("method")) } else { Ok(Plugin::None) };
    };
    match plugin {
        PluginSettings::Obfs(cfg) => parse_obfs(cfg, &parts.server, method),
        PluginSettings::V2ray(v) => parse_v2ray(v, parts, method),
    }
}

fn parse_obfs(cfg: ObfsSettings, server: &Dest, method: Method) -> Result<Plugin, BuildError> {
    // simple-obfs 只是明文伪装，不算加密插件，不许配 none/plain。
    if method.is_plain() {
        return Err(BuildError::Field("method"));
    }
    let mode = match &*cfg.mode {
        "http" => ObfsMode::Http,
        "tls" => ObfsMode::Tls,
        _ => return Err(BuildError::Field("plugin")),
    };
    let host = match cfg.host {
        Some(h) => {
            // 校验域名/IP 合法性，防止把换行或非法字符带进 HTTP/TLS 伪装头。
            Host::parse(&h).map_err(|_| BuildError::Field("plugin"))?;
            h
        }
        None => server.host.to_string().into_boxed_str(),
    };
    Ok(Plugin::Obfs(ObfsConfig { mode, host }))
}

fn parse_v2ray(v: V2raySettings, parts: &Parts, method: Method) -> Result<Plugin, BuildError> {
    // 复用 `carry` 现成的 TLS、WebSocket 与 HTTPUpgrade，不另写一份。
    let mut carry_settings = toml::Table::new();
    if let Some(tls_table) = v.tls {
        let mut sec = toml::Table::new();
        sec.insert("tls".into(), toml::Value::Table(tls_table));
        carry_settings.insert("secure".into(), toml::Value::Table(sec));
    }
    let mut transport = toml::Table::new();
    if let Some(path) = v.path {
        transport.insert("path".into(), toml::Value::String(path.into_string()));
    }
    if let Some(host) = v.host {
        transport.insert("host".into(), toml::Value::String(host.into_string()));
    }
    if !v.headers.is_empty() {
        let mut hdrs = toml::Table::new();
        for (k, val) in v.headers {
            hdrs.insert(k.into_string(), toml::Value::String(val.into_string()));
        }
        transport.insert("headers".into(), toml::Value::Table(hdrs));
    }
    let mut carry_tbl = toml::Table::new();
    let kind_key = if v.upgrade { "http_upgrade" } else { "ws" };
    carry_tbl.insert(kind_key.into(), toml::Value::Table(transport));
    carry_settings.insert("carry".into(), toml::Value::Table(carry_tbl));

    let mut sub = Parts {
        kind: parts.kind.clone(),
        server: parts.server.clone(),
        settings: carry_settings,
        dial: parts.dial.clone(),
        hello: parts.hello.clone(),
    };
    let carry = Carry::take(&mut sub)?;
    if method.is_plain() && !carry.is_secure() {
        return Err(BuildError::Field("method"));
    }
    let carry = Arc::new(carry);
    if v.mux {
        let c = carry.clone();
        let connect = Arc::new(move || {
            let c = c.clone();
            Box::pin(async move { c.connect().await })
                as BoxFuture<'static, Result<Stream, LineError>>
        });
        let pool = MuxPool::new(connect, MuxTiming::default());
        Ok(Plugin::V2rayMux { carry, pool })
    } else {
        Ok(Plugin::V2rayPlain(carry))
    }
}

impl Line for Ss {
    fn open<'a>(&'a self, dest: &'a Dest) -> BoxFuture<'a, Result<Stream, LineError>> {
        Box::pin(async move {
            let stream: Box<dyn Duplex> = match &self.plugin {
                Plugin::None => {
                    let tcp = self.dial.tcp(&self.server).await.map_err(LineError::dial)?;
                    Box::new(
                        SsStream::new(
                            tcp,
                            self.keys.clone(),
                            self.salts.clone(),
                            dest.clone(),
                            self.clock.clone(),
                        )
                        .map_err(LineError::Protocol)?,
                    )
                }
                Plugin::Obfs(cfg) => {
                    let tcp = self.dial.tcp(&self.server).await.map_err(LineError::dial)?;
                    let wrapped = ObfsStream::new(tcp, cfg, self.clock.clone());
                    Box::new(
                        SsStream::new(
                            wrapped,
                            self.keys.clone(),
                            self.salts.clone(),
                            dest.clone(),
                            self.clock.clone(),
                        )
                        .map_err(LineError::Protocol)?,
                    )
                }
                Plugin::V2rayPlain(carry) => {
                    let io = carry.connect().await?;
                    Box::new(
                        SsStream::new(
                            io,
                            self.keys.clone(),
                            self.salts.clone(),
                            dest.clone(),
                            self.clock.clone(),
                        )
                        .map_err(LineError::Protocol)?,
                    )
                }
                Plugin::V2rayMux { pool, .. } => {
                    let io = pool.open().await?;
                    Box::new(
                        SsStream::new(
                            io,
                            self.keys.clone(),
                            self.salts.clone(),
                            dest.clone(),
                            self.clock.clone(),
                        )
                        .map_err(LineError::Protocol)?,
                    )
                }
            };
            Ok(stream)
        })
    }

    fn datagrams(&self) -> BoxFuture<'_, Result<Arc<dyn Datagrams>, LineError>> {
        // UDP 不经过插件，照原来的直接走底层 UDP 套接字。
        Box::pin(async move {
            let ip = self.dial.resolve(&self.server.host).await.map_err(LineError::dial)?;
            let addr = SocketAddr::new(ip, self.server.port);
            let socket = self.dial.udp(addr).map_err(LineError::dial)?;
            let channel = SsDatagrams::new(
                socket,
                addr,
                self.keys.clone(),
                self.salts.clone(),
                self.clock.clone(),
            )?;
            Ok(Arc::new(channel) as Arc<dyn Datagrams>)
        })
    }

    fn tells_end(&self) -> bool {
        match &self.plugin {
            Plugin::None | Plugin::Obfs(_) => true,
            Plugin::V2rayPlain(carry) => carry.tells_end(),
            Plugin::V2rayMux { .. } => false,
        }
    }

    fn carries_datagrams(&self) -> bool {
        true
    }

    fn moved(&self) -> bool {
        match &self.plugin {
            Plugin::V2rayPlain(carry) => carry.moved(),
            Plugin::V2rayMux { carry, pool } => {
                pool.leave();
                carry.moved();
            }
            Plugin::None | Plugin::Obfs(_) => {}
        }
        false
    }

    fn close(&self) {
        match &self.plugin {
            Plugin::V2rayPlain(carry) => carry.close(),
            Plugin::V2rayMux { carry, pool } => {
                pool.close();
                carry.close();
            }
            Plugin::None | Plugin::Obfs(_) => {}
        }
    }
}
