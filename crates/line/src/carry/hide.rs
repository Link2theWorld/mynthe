//! 隐藏网站名（TLS 的加密客户端问候，RFC 9849）要用的公钥。
//!
//! 管：公钥从设置里来，还是去查网站自己公布的；服务器说旧了就换成它给的新的。
//! 不管：真的加密和握手（在 `hello`），域名怎么查（在 `Dial`）。
//!
//! 规矩：拿不到能用的公钥就不连，绝不退回把网站名明着写出去。

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use model::Host;
use serde::Deserialize;
use tokio::time::Instant;

use super::secure::decode_base64;
use crate::{BuildError, Dial, LineError};

/// 查来的用多久就再查一次。网站隔几个小时换一把，旧的还会留一阵子。
const KEEP: Duration = Duration::from_secs(3600);

#[derive(Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum HideSpec {
    /// 直接给了公钥：一份 `ECHConfigList`，base64。
    Config(Box<str>),
    /// 去查这个域名公布的。
    Ask(Box<str>),
}

pub struct Hide {
    /// 去哪里查。设置里直接给了公钥的没有。
    ask: Option<Box<str>>,
    /// 去查的就是要藏的那个名字。
    secret: bool,
    now: Mutex<Option<(Arc<[u8]>, Instant)>>,
}

impl Hide {
    /// `hidden` 是要藏的那个名字。
    pub fn parse(spec: HideSpec, hidden: &str) -> Result<Self, BuildError> {
        let (ask, now) = match spec {
            HideSpec::Config(text) => {
                let list = decode_base64(&text).filter(|l| is_list(l));
                (None, Some(list.ok_or(BuildError::Field("ech"))?))
            }
            HideSpec::Ask(name) => match Host::parse(&name) {
                Ok(Host::Name(name)) => (Some((*name).into()), None),
                _ => return Err(BuildError::Field("ech")),
            },
        };
        let now = Mutex::new(now.map(|list| (list.into(), Instant::now())));
        let same = |ask: &str| {
            ask.trim_end_matches('.').eq_ignore_ascii_case(hidden.trim_end_matches('.'))
        };
        Ok(Self { secret: ask.as_deref().is_some_and(same), ask, now })
    }

    /// 现在该用的公钥。
    pub async fn list(&self, dial: &dyn Dial) -> Result<Arc<[u8]>, LineError> {
        let kept = self.now.lock().unwrap_or_else(PoisonError::into_inner).clone();
        let Some(name) = &self.ask else {
            return kept.map(|(list, _)| list).ok_or(LineError::Protocol("没有隐藏网站名的公钥"));
        };
        if let Some((list, since)) = kept
            && since.elapsed() < KEEP
        {
            return Ok(list);
        }
        let list = dial.sealing(name, self.secret).await.map_err(LineError::dial)?;
        let list = list
            .filter(|l| is_list(l))
            .ok_or(LineError::Protocol("这个网站没有公布隐藏网站名要用的公钥，所以没有连"))?;
        let list: Arc<[u8]> = list.into();
        self.keep(list.clone());
        Ok(list)
    }

    /// 服务器不认 `old`。有新的可以换，就值得马上再连一次。
    pub fn replace(&self, old: &[u8], fresh: Option<Arc<[u8]>>) -> bool {
        match fresh.filter(|l| is_list(l) && **l != *old) {
            Some(fresh) => {
                self.keep(fresh);
                true
            }
            None if self.ask.is_some() => {
                *self.now.lock().unwrap_or_else(PoisonError::into_inner) = None;
                true
            }
            None => false,
        }
    }

    fn keep(&self, list: Arc<[u8]>) {
        let mut now = self.now.lock().unwrap_or_else(PoisonError::into_inner);
        *now = Some((list, Instant::now()));
    }
}

/// 看着像不像一份公钥名单：开头两个字节是后面一共多长，里面不能是空的（RFC 9849 第 4 节）。
fn is_list(list: &[u8]) -> bool {
    let Some((len, rest)) = list.split_first_chunk::<2>() else { return false };
    usize::from(u16::from_be_bytes(*len)) == rest.len() && rest.len() > 4
}

#[cfg(test)]
mod tests;
