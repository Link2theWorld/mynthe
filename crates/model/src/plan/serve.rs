//! 当服务器用：开给别人连的口子。只有独立版认这一节。

use std::net::SocketAddr;

use serde::{Deserialize, Serialize};

use crate::User;

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServeSpec {
    /// 规则里用它认是从哪个口子进来的。
    pub name: Box<str>,
    /// `vless`、`hy2`、`naive`、`ss`、`vmess`、`trojan`、`2simple`、`wireguard`。
    pub kind: Box<str>,
    pub address: SocketAddr,
    /// 谁能连。密码的写法看协议：`vless` 是 UUID，`ss` 2022 版是 base64 的密钥，
    /// `wireguard` 是他的公钥，别的随便定。
    pub users: Vec<User>,
    /// 每个访客同时最多开多少条连接。
    #[serde(default = "connections")]
    pub connections: usize,
    /// 许访客连服务器自己和它内网的地址。默认不许，就算规则说可以直连。
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub allow_private: bool,
    #[serde(default)]
    pub settings: toml::Table,
}

impl ServeSpec {
    /// 占不占 TCP、占不占 UDP。
    fn takes(&self) -> [bool; 2] {
        match &*self.kind {
            "hy2" | "wireguard" => [false, true],
            "ss" => [true, true],
            _ => [true, false],
        }
    }

    /// 两个不能同时开着：地址一样，而且都要 TCP 或者都要 UDP。
    /// VLESS 和 HY2 都开在 443 是很平常的事。
    pub fn clashes(&self, other: &Self) -> bool {
        let both = self.takes().into_iter().zip(other.takes()).any(|(a, b)| a && b);
        self.address == other.address && both
    }
}

const fn connections() -> usize {
    1024
}

/// 设置里有密钥，不许出现在调试输出里。
impl std::fmt::Debug for ServeSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServeSpec").field("kind", &self.kind).finish()
    }
}
