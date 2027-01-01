//! Mac：让普通程序查域名都来问虚拟网卡，不去问家里的路由器。
//!
//! 管：在系统的动态设置里加一条补充的解析设置，排在最前。原来网卡上的那条不碰。
//! 不管：查询进来以后怎么回答（在 `run`）。
//!
//! 强杀安全说明（SIGKILL）：加的是临时的，跟着本程序和系统的会话走。程序一没，不管是退出、崩溃
//! 还是被强行结束，系统都会自己删掉它，马上恢复原样。

use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::net::Ipv4Addr;

use crate::mac_store::Store;
use crate::tun::TunError;

/// 系统里的那条设置。丢掉就撤。
pub(crate) struct Names {
    store: Store,
    title: String,
    key: String,
    value: String,
}

/// 范围是空的，意思是所有域名；次序是一，排在各个网卡自己的前面。
fn settings(server: Ipv4Addr) -> String {
    format!(
        "<plist version=\"1.0\"><dict>\
         <key>ServerAddresses</key><array><string>{server}</string></array>\
         <key>SupplementalMatchDomains</key><array><string></string></array>\
         <key>SupplementalMatchOrders</key><array><integer>1</integer></array>\
         </dict></plist>"
    )
}

/// 这一条的名字。本机每个程序都看得到，所以写成系统自己给网络服务编号的样子，不写是谁加的。
fn title(tun: &str) -> String {
    let part = || RandomState::new().hash_one((std::process::id(), tun));
    let (a, b) = (part(), part());
    // 第 4 版的随机编号（RFC 9562 第 5.4 节）。
    format!(
        "{:08X}-{:04X}-4{:03X}-{:04X}-{:012X}",
        a >> 32,
        a >> 16 & 0xffff,
        a & 0xfff,
        b >> 48 & 0x3fff | 0x8000,
        b & 0xffff_ffff_ffff,
    )
}

fn failed(what: &'static str) -> TunError {
    TunError::System(what, std::io::ErrorKind::Other.into())
}

impl Names {
    /// 让系统查域名都去问 `server`。它要在指着虚拟网卡的路由里。
    pub(crate) fn take(tun: &str, server: Ipv4Addr) -> Result<Self, TunError> {
        let title = title(tun);
        let (key, value) = (format!("State:/Network/Service/{title}/DNS"), settings(server));
        Store::open(&title)
            .filter(|store| store.add(&key, &value))
            .map(|store| Self { store, title, key, value })
            .ok_or_else(|| failed("接管 Mac 的域名查询失败"))
    }

    /// 还在不在。被删了，或者系统的那个服务重启过，就再加一次。
    pub(crate) fn renew(&mut self) -> Result<(), TunError> {
        if self.store.read(&self.key).is_some() || self.store.add(&self.key, &self.value) {
            return Ok(());
        }
        let again = Store::open(&self.title).filter(|store| store.add(&self.key, &self.value));
        self.store = again.ok_or_else(|| failed("恢复 Mac 的域名查询接管失败"))?;
        Ok(())
    }
}

impl Drop for Names {
    fn drop(&mut self) {
        self.store.remove(&self.key);
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_title_says_nothing_about_us() {
        let (one, two) = (super::title("utun7"), super::title("utun7"));
        assert_ne!(one, two);
        let lengths: Vec<usize> = one.split('-').map(str::len).collect();
        assert_eq!(lengths, [8, 4, 4, 4, 12], "{one}");
        assert!(one.bytes().all(|b| b == b'-' || b.is_ascii_hexdigit()), "{one}");
        assert!(one.split('-').nth(2).unwrap().starts_with('4'));
    }
}
