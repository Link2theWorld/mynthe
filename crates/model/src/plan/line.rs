//! 计划里的线路。

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

use super::Aim;
use crate::{Dest, Host, LineId};

/// 写在文件里的样子。
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LineDraft {
    pub name: Box<str>,
    pub kind: Box<str>,
    pub server: Box<str>,
    pub port: u16,
    /// 先走另一条线路（或者一个组里现在用的那条），再从那里去这条的服务器。不写就是自己直接去。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via: Option<Aim>,
    /// 这条线路不能传数据报时，改由哪一条传。写线路的名字。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp_via: Option<Box<str>>,
    /// 拒绝用它传数据报，就算它会。
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub no_udp: bool,
    #[serde(default)]
    pub settings: toml::Table,
}

/// 查过的线路。
pub struct LineSpec {
    pub id: LineId,
    pub name: Box<str>,
    pub kind: Box<str>,
    pub server: Dest,
    /// 用名字记着：换了计划，组的编号会变，线路却可能接着用。
    pub via: Option<Aim>,
    pub udp_via: Option<LineId>,
    pub no_udp: bool,
    pub settings: toml::Table,
}

/// 线路内容不许出现在调试输出里。
impl std::fmt::Debug for LineSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LineSpec").field("id", &self.id).field("kind", &self.kind).finish()
    }
}

impl std::fmt::Debug for LineDraft {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LineDraft").field("kind", &self.kind).finish()
    }
}

impl LineDraft {
    /// 去掉名字以后算出编号。一份计划里内容一样的有好几条时，第二条起还要算上名字（`also`）。
    pub fn id(&self) -> Option<LineId> {
        let server = Dest::new(Host::parse(&self.server).ok()?, self.port);
        Some(line_id(&self.kind, &server, self.via.as_ref(), &self.settings))
    }
}

/// 内容和别的线路一样，只有名字不同的那一条的编号。
pub(super) fn also(id: LineId, name: &str) -> LineId {
    first_half(Sha256::new().chain_update(id.0).chain_update(name.as_bytes()))
}

fn first_half(hash: Sha256) -> LineId {
    let mut id = [0; 16];
    id.iter_mut().zip(hash.finalize()).for_each(|(to, from)| *to = from);
    LineId(id)
}

pub(super) fn line_id(
    kind: &str,
    server: &Dest,
    via: Option<&Aim>,
    settings: &toml::Table,
) -> LineId {
    let mut hash = Sha256::new();
    hash.update(kind.as_bytes());
    hash.update([0]);
    hash.update(server.to_string().as_bytes());
    hash.update([0]);
    // 表里的键是排好序的，同样的内容写出来一定一样。
    let mut text = settings.to_string();
    hash.update(text.as_bytes());
    text.zeroize();
    if let Some(via) = via {
        let (what, name) = match via {
            Aim::Direct => ("direct", ""),
            Aim::Refuse => ("refuse", ""),
            Aim::Line(name) => ("line", &**name),
            Aim::Group(name) => ("group", &**name),
        };
        [what, name].iter().for_each(|part| {
            hash.update([0]);
            hash.update(part.as_bytes());
        });
    }
    first_half(hash)
}

/// 线路建好以后，把设置里的文字从内存里抹掉。
pub fn wipe(settings: &mut toml::Table) {
    fn value(v: &mut toml::Value) {
        match v {
            toml::Value::String(s) => s.zeroize(),
            toml::Value::Array(a) => a.iter_mut().for_each(value),
            toml::Value::Table(t) => wipe(t),
            _ => {}
        }
    }
    settings.iter_mut().for_each(|(_, v)| value(v));
}
