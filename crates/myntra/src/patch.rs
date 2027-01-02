//! 界面盖在配置文件上面的几项，和反过来给界面看的几项。

use std::net::{Ipv4Addr, SocketAddr};

use import::own::Logins;
use model::{Draft, Listen, Secret, User, WebSpec};
use serde::Deserialize;

/// 界面临时改的几项，盖在配置文件上面，换一份配置就作废。
///
/// 界面每次都把所有的发来，哪怕只改了一项。没变的不能动，这靠引擎自己比：计划一样就什么都不做。
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Patch {
    pub mixed_port: Option<u16>,
    pub allow_lan: Option<bool>,
    pub bind_address: Option<Box<str>>,
    pub log_level: Option<Box<str>>,
    pub ipv6: Option<bool>,
    pub external_controller: Option<Box<str>>,
    pub secret: Option<Secret>,
    pub authentication: Option<Vec<Secret>>,
}

/// 给 `config.general` 看的几项。
#[derive(Debug, Clone, Default)]
pub struct Look {
    pub port: u16,
    pub open: bool,
    /// 没设密码，别的设备其实连不上。
    pub needs_login: bool,
    pub bind: String,
    pub ipv6: bool,
    pub tun: Option<String>,
}

impl Look {
    pub fn new(draft: &Draft) -> Self {
        let first = draft.listen.first();
        Self {
            port: first.map_or(0, |l| l.address.port()),
            open: draft.listen.iter().any(|l| l.open),
            needs_login: draft.listen.iter().any(Listen::needs_login),
            bind: first.map_or_else(|| "127.0.0.1".into(), |l| l.address.ip().to_string()),
            ipv6: draft.names.ipv6,
            tun: draft.tun.as_ref().map(|t| t.name.to_string()),
        }
    }
}

/// 界面设置里的那个口子叫什么。
const MIXED: &str = "DEFAULT-MIXED";

impl Patch {
    /// 盖在上一次的上面：没发的不变。`ipv6` 例外，没发是说照配置文件里的。
    pub fn over(self, before: &Self) -> Self {
        fn or<T: Clone>(new: Option<T>, old: &Option<T>) -> Option<T> {
            new.or_else(|| old.clone())
        }
        Self {
            mixed_port: or(self.mixed_port, &before.mixed_port),
            allow_lan: or(self.allow_lan, &before.allow_lan),
            bind_address: or(self.bind_address, &before.bind_address),
            log_level: or(self.log_level, &before.log_level),
            ipv6: self.ipv6,
            external_controller: or(self.external_controller, &before.external_controller),
            secret: or(self.secret, &before.secret),
            authentication: or(self.authentication, &before.authentication),
        }
    }

    pub fn put(&self, draft: &mut Draft, logins: &Logins) {
        if let Some(ipv6) = self.ipv6 {
            draft.names.ipv6 &= ipv6;
        }
        self.put_port(draft, logins);
        if let Some(users) = &self.authentication {
            let user = |text: &Secret| {
                let (name, password) = text.reveal().split_once(':')?;
                Some(User { name: name.into(), password: Secret::new(password.into()) })
            };
            let users: Vec<_> = users.iter().filter_map(user).collect();
            let shared = draft.listen.iter_mut().filter(|l| !logins.own.contains(&l.address));
            shared.for_each(|l| l.users.clone_from(&users));
        }
        if let Some(at) = &self.external_controller {
            let token = self.secret.as_ref().filter(|s| !s.reveal().is_empty());
            // 没有口令就不开。
            draft.web = at.parse().ok().zip(token).map(|(address, token)| {
                let address: SocketAddr = address;
                let old = draft.web.take();
                let (pages, folder) = old.map(|w| (w.pages, w.folder)).unwrap_or_default();
                let open = !address.ip().is_loopback();
                WebSpec { address, token: token.clone(), open, pages, folder }
            });
        }
    }

    fn put_port(&self, draft: &mut Draft, logins: &Logins) {
        let at = draft.listen.iter().position(|l| *l.name == *MIXED);
        if let Some(port) = self.mixed_port {
            match at.and_then(|at| draft.listen.get_mut(at)) {
                _ if port == 0 => draft.listen.retain(|l| *l.name != *MIXED),
                Some(listen) => listen.address.set_port(port),
                None => draft.listen.insert(
                    0,
                    Listen {
                        name: MIXED.into(),
                        address: ([127, 0, 0, 1], port).into(),
                        open: false,
                        users: logins.shared.clone(),
                        to: None,
                    },
                ),
            }
        }
        let Some(open) = self.allow_lan else { return };
        let all = || Ipv4Addr::UNSPECIFIED.into();
        let bind = self.bind_address.as_deref().filter(|b| *b != "*");
        for listen in draft.listen.iter_mut().filter(|l| *l.name == *MIXED) {
            let ip = if open {
                bind.and_then(|b| b.parse().ok()).unwrap_or_else(all)
            } else {
                Ipv4Addr::LOCALHOST.into()
            };
            listen.open = open;
            listen.address.set_ip(ip);
        }
    }
}
