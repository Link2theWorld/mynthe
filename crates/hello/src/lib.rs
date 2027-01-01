//! 浏览器握手。
//!
//! 管：读握手数据、按数据握手（两套：boring 发的，和 REALITY 用的自己拼的）、核对证书。
//! 不管：握手之后传什么。
//!
//! 和 Chrome 版本有关的内容只在仓库根目录的 `hello/` 文件夹里，见 `docs/follow-chrome_zh.md`。

mod algorithms;
pub mod browser;
mod compose;
mod error;
pub mod normal;
pub mod reality;
pub mod shape;
pub mod template;
#[cfg(test)]
mod tests;
pub mod tls13;
pub mod trust;
pub mod wire;

use std::sync::{Arc, OnceLock};

pub use error::{CertError, HelloError};

use browser::Browser;
use shape::Shape;
use trust::Trust;

mod data {
    include!(concat!(env!("OUT_DIR"), "/data.rs"));
}

/// 整个程序共用一份。证书名单等到第一次要核对时才读，只用 REALITY 的人不为它占内存。
pub struct Hello {
    pub shape: Shape,
    extra_root: Option<Vec<u8>>,
    trust: OnceLock<Result<Arc<Trust>, CertError>>,
    browser: OnceLock<Option<Browser>>,
}

impl Hello {
    /// `extra_root` 是额外信任的根证书（PEM），平时不用。
    pub fn load(extra_root: Option<Vec<u8>>) -> Result<Self, HelloError> {
        let shape = Shape::parse(data::SHAPE).map_err(|_| HelloError::Shape("数据文件读不懂"))?;
        Ok(Self { shape, extra_root, trust: OnceLock::new(), browser: OnceLock::new() })
    }

    pub fn trust(&self) -> Result<Arc<Trust>, CertError> {
        let load = || {
            let mut trust = Trust::load(data::CERTS)?;
            if let Some(pem) = &self.extra_root {
                trust.add_pem(pem)?;
            }
            Ok(Arc::new(trust))
        };
        self.trust.get_or_init(load).clone()
    }

    pub fn browser(&self) -> Result<&Browser, HelloError> {
        let trust = self.trust()?;
        let browser = self.browser.get_or_init(|| Browser::new(&self.shape, trust).ok());
        browser.as_ref().ok_or(HelloError::Shape("加密组件做不到数据文件里的样子"))
    }

    /// 拼一份 ClientHello 报文出来看看，给检查工具和测试用。
    pub fn sample(&self, server_name: &str) -> Result<Vec<u8>, HelloError> {
        let shares = tls13::share::Shares::generate()?;
        let mut nonce = [0; 32];
        random(&mut nonce)?;
        let share = |group| shares.public(group);
        compose::client_hello(
            &self.shape,
            &compose::Fresh { random: nonce, server_name, share: &share },
        )
    }
}

pub fn random(out: &mut [u8]) -> Result<(), HelloError> {
    boring::rand::rand_bytes(out).map_err(HelloError::from)
}

/// 乱数据测试的入口：名字，和一个收任意字节、不许崩溃的函数。
pub type Fuzz = (&'static str, fn(&[u8]));
pub const FUZZ: &[Fuzz] = &[("tls13", tls13::handshake::fuzz), ("certificate", trust::fuzz)];
