//! 传输层（`secure` + `carry`）：把从 TCP 到可用字节流的这一段统一起来给各协议用。
//!
//! 管：从 `Parts` 里取走 `secure` 和 `carry` 两项设置，建好加密（无、TLS、REALITY）和
//! 传输（无、ws、http_upgrade、grpc、h2、http、xhttp），以及关闭复用着的底层 HTTP/2 连接。
//! 不管：各代理协议本身的报文（vless / trojan / vmess 自己读剩下的设置并收发）。

mod grpc;
mod h2;
mod hide;
mod http;
mod secure;
mod upgrade;
mod ws;
mod ws_frame;
mod xhttp;
mod xhttp_h1;
mod xhttp_up;

#[cfg(test)]
mod units;

use std::sync::Arc;

use model::Dest;
use serde::Deserialize;

use self::grpc::{GrpcSpec, GrpcTransport};
use self::h2::{H2Spec, H2Transport};
use self::http::{HttpConfig, HttpSpec};
use self::secure::{Secure, SecureSpec};
use self::upgrade::{UpgradeConfig, UpgradeSpec};
use self::ws::{WsConfig, WsSpec};
use self::xhttp::{XhttpSpec, XhttpTransport};
use crate::h2pool::{Pool, Timing, user_agent, user_agent_string};
use crate::{BuildError, Dial, Fuzz, LineError, Parts, Stream};

pub use self::secure::RawTls;
#[cfg(test)]
pub use self::secure::decode_base64url;

/// 传输层乱数据测试入口：WebSocket 收帧、gRPC 收帧、HTTP 回应头与 chunked 解码。
pub use self::grpc::fuzz as fuzz_grpc;
pub use self::http::fuzz as fuzz_http;
pub use self::http::{check_headers, parse_response};
pub use self::ws_frame::fuzz as fuzz_ws;
pub const FUZZ: &[Fuzz] =
    &[("carry-ws", fuzz_ws), ("carry-grpc", fuzz_grpc), ("carry-http", fuzz_http)];

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum CarrySpec {
    Ws(WsSpec),
    HttpUpgrade(UpgradeSpec),
    Grpc(GrpcSpec),
    H2(H2Spec),
    Http(HttpSpec),
    Xhttp(XhttpSpec),
}

enum Transport {
    None,
    Ws(WsConfig),
    HttpUpgrade(UpgradeConfig),
    Grpc(GrpcTransport),
    H2(H2Transport),
    Http(HttpConfig),
    Xhttp(XhttpTransport),
}

/// 从一条线路的设置里取走 `secure` 和 `carry` 两项，建好从 TCP 到可用字节流的这一段。
pub struct Carry {
    server: Dest,
    dial: Arc<dyn Dial>,
    hello: Arc<hello::Hello>,
    secure: Arc<Secure>,
    transport: Transport,
}

impl Carry {
    /// WebSocket 没有“只关一半”。
    pub fn tells_end(&self) -> bool {
        !matches!(self.transport, Transport::Ws(_))
    }

    /// 取走 `secure` 和 `carry` 两项，剩下的设置留给协议自己读。
    pub fn take(parts: &mut Parts) -> Result<Self, BuildError> {
        let secure_val = parts.settings.remove("secure");
        let carry_val = parts.settings.remove("carry");
        let secure_spec: Option<SecureSpec> = match secure_val {
            Some(v) => Some(v.try_into().map_err(|_| BuildError::Field("secure"))?),
            None => None,
        };
        let carry_spec: Option<CarrySpec> = match carry_val {
            Some(v) => Some(v.try_into().map_err(|_| BuildError::Field("carry"))?),
            None => None,
        };
        let force_http1 = matches!(carry_spec, Some(CarrySpec::Ws(_) | CarrySpec::HttpUpgrade(_)));
        let secure = Arc::new(Secure::parse(secure_spec, force_http1)?);
        let default_host =
            secure.sni().map_or_else(|| parts.server.host.to_string(), str::to_owned);
        let ua_str = user_agent_string(&parts.hello.shape.version).ok_or(BuildError::Settings)?;
        let ua_val = user_agent(&parts.hello.shape.version).ok_or(BuildError::Settings)?;
        let make_pool = || {
            let connector =
                secure.h2_connector(parts.dial.clone(), parts.hello.clone(), parts.server.clone());
            Pool::new(connector, Timing::on(&*parts.dial))
        };
        let transport = match carry_spec {
            None => Transport::None,
            Some(CarrySpec::Ws(s)) => {
                Transport::Ws(WsConfig::parse(s, &default_host, &ua_str, secure.is_secure())?)
            }
            Some(CarrySpec::HttpUpgrade(s)) => {
                Transport::HttpUpgrade(UpgradeConfig::parse(s, &default_host, &ua_str)?)
            }
            Some(CarrySpec::Grpc(s)) => Transport::Grpc(GrpcTransport::new(
                s,
                make_pool(),
                secure.is_secure(),
                &default_host,
                ua_val,
            )?),
            Some(CarrySpec::H2(s)) => Transport::H2(H2Transport::new(
                s,
                make_pool(),
                secure.is_secure(),
                &default_host,
                ua_val,
            )?),
            Some(CarrySpec::Http(s)) => {
                Transport::Http(HttpConfig::parse(s, &default_host, &ua_str)?)
            }
            Some(CarrySpec::Xhttp(s)) => {
                let pool = (!secure.http1_only()).then(make_pool);
                Transport::Xhttp(XhttpTransport::new(
                    s,
                    secure.clone(),
                    parts,
                    &default_host,
                    &ua_str,
                    pool,
                )?)
            }
        };
        Ok(Self {
            server: parts.server.clone(),
            dial: parts.dial.clone(),
            hello: parts.hello.clone(),
            secure,
            transport,
        })
    }

    pub fn is_secure(&self) -> bool {
        self.secure.is_secure()
    }

    pub fn has_transport(&self) -> bool {
        !matches!(self.transport, Transport::None)
    }

    pub async fn connect(&self) -> Result<Stream, LineError> {
        match &self.transport {
            Transport::None => self.secure.connect(&*self.dial, &self.hello, &self.server).await,
            Transport::Ws(cfg) => {
                let io = self.secure.connect(&*self.dial, &self.hello, &self.server).await?;
                cfg.connect(io).await
            }
            Transport::HttpUpgrade(cfg) => {
                let io = self.secure.connect(&*self.dial, &self.hello, &self.server).await?;
                Ok(Box::new(cfg.wrap(io)) as Stream)
            }
            Transport::Grpc(t) => t.connect().await,
            Transport::H2(t) => t.connect().await,
            Transport::Http(cfg) => {
                let io = self.secure.connect(&*self.dial, &self.hello, &self.server).await?;
                Ok(Box::new(cfg.wrap(io)?) as Stream)
            }
            Transport::Xhttp(t) => t.connect().await,
        }
    }

    /// 专供 `vless` + `xtls-rprx-vision` 使用：直接拿到底层 TLS / REALITY 连接以便脱壳。
    pub async fn connect_raw_tls(&self) -> Result<RawTls, LineError> {
        self.secure.connect_raw_tls(&*self.dial, &self.hello, &self.server).await
    }

    /// 网络换了：复用着的底层连接不再放新的流。
    pub fn moved(&self) {
        match &self.transport {
            Transport::Grpc(t) => t.moved(),
            Transport::H2(t) => t.moved(),
            Transport::Xhttp(t) => t.moved(),
            Transport::None | Transport::Ws(_) | Transport::HttpUpgrade(_) | Transport::Http(_) => {
            }
        }
    }

    /// 断开留着复用的底层连接。
    pub fn close(&self) {
        match &self.transport {
            Transport::Grpc(t) => t.close(),
            Transport::H2(t) => t.close(),
            Transport::Xhttp(t) => t.close(),
            Transport::None | Transport::Ws(_) | Transport::HttpUpgrade(_) | Transport::Http(_) => {
            }
        }
    }
}
