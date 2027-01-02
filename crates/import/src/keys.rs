//! 键名写得不标准，还认不认。
//!
//! 管：大小写不对、横线和下划线混用的，换回标准的写法；要藏、要绕的那几个，差一两个字也换回来；
//! 认不出、又像是要藏要绕的，挑出来说。
//! 不管：每个键的内容是什么意思。
//!
//! 规矩：悄悄丢掉一个不认识的键，可能就是直接去连了，或者把网站名明着发出去了。

use crate::yaml::Val;
use crate::{Level, Note, Place};

/// 一种条目里会写哪些键。
pub(crate) struct Keys {
    /// 标准的写法。只是我们用不上的也写在这里，免得当成认不出的。
    known: &'static [&'static str],
    /// 看漏了会直接去连、明着发、多放线路进来的，写错一两个字也要认出来。
    guarded: &'static [&'static str],
}

/// 一条线路，连它里面的几节。
pub(crate) const LINE: Keys = Keys {
    known: &[
        "name",
        "type",
        "server",
        "port",
        "ports",
        "udp",
        "dialer-proxy",
        "interface-name",
        "routing-mark",
        "ip-version",
        "tfo",
        "mptcp",
        "tls",
        "sni",
        "servername",
        "fingerprint",
        "alpn",
        "skip-cert-verify",
        "client-fingerprint",
        "certificate",
        "private-key",
        "ech-opts",
        "enable",
        "enabled",
        "config",
        "query-server-name",
        "reality-opts",
        "public-key",
        "short-id",
        "support-x25519mlkem768",
        "network",
        "ws-opts",
        "ws-path",
        "ws-headers",
        "path",
        "headers",
        "host",
        "max-early-data",
        "early-data-header-name",
        "v2ray-http-upgrade",
        "v2ray-http-upgrade-fast-open",
        "httpupgrade-opts",
        "h2-opts",
        "http-opts",
        "method",
        "grpc-opts",
        "grpc-service-name",
        "service-name",
        "serviceName",
        "grpc-user-agent",
        "ping-interval",
        "xhttp-opts",
        "splithttp-opts",
        "mode",
        "download-settings",
        "reuse-settings",
        "smux",
        "ss-opts",
        "password",
        "username",
        "uuid",
        "alterId",
        "alter-id",
        "aid",
        "cipher",
        "security",
        "global-padding",
        "authenticated-length",
        "packet-encoding",
        "packet-addr",
        "xudp",
        "flow",
        "encryption",
        "plugin",
        "plugin-opts",
        "mux",
        "version",
        "psk",
        "udp-over-tcp",
        "udp-over-tcp-version",
        "udp-relay-mode",
        "auth",
        "auth-str",
        "obfs",
        "obfs-password",
        "obfs-opts",
        "obfs-param",
        "protocol-param",
        "hop-interval",
        "up",
        "down",
        "proto",
        "protocol",
        "quic",
        "ip",
        "ipv6",
        "address",
        "addresses",
        "allowed-ips",
        "allowed",
        "peers",
        "pre-shared-key",
        "preshared-key",
        "reserved",
        "persistent-keepalive",
        "keepalive",
        "mtu",
        "workers",
        "dns",
        "remote-dns-resolve",
        "amnezia-wg-option",
    ],
    guarded: &[
        "dialer-proxy",
        "interface-name",
        "routing-mark",
        "ech-opts",
        "query-server-name",
        "servername",
        "reality-opts",
        "plugin-opts",
        "obfs-password",
        "remote-dns-resolve",
    ],
};

/// 一份线路名单，连它里面改写线路和测速的两节。
pub(crate) const LIST: Keys = Keys {
    known: &[
        "type",
        "url",
        "path",
        "interval",
        "proxy",
        "header",
        "size-limit",
        "payload",
        "filter",
        "exclude-filter",
        "exclude-type",
        "health-check",
        "enable",
        "timeout",
        "lazy",
        "expected-status",
        "override",
        "dialer-proxy",
        "interface-name",
        "routing-mark",
        "additional-prefix",
        "additional-suffix",
        "proxy-name",
        "pattern",
        "target",
        "udp",
        "udp-over-tcp",
        "up",
        "down",
        "skip-cert-verify",
        "ip-version",
        "tfo",
        "mptcp",
    ],
    guarded: &[
        "dialer-proxy",
        "interface-name",
        "routing-mark",
        "override",
        "filter",
        "exclude-filter",
        "exclude-type",
    ],
};

/// 一份规则集。
pub(crate) const SET: Keys = Keys {
    known: &[
        "type",
        "behavior",
        "format",
        "url",
        "path",
        "interval",
        "proxy",
        "header",
        "size-limit",
        "payload",
    ],
    guarded: &["behavior"],
};

pub(crate) const GROUP: Keys = Keys {
    known: &[
        "name",
        "type",
        "proxies",
        "use",
        "url",
        "interval",
        "lazy",
        "timeout",
        "max-failed-times",
        "tolerance",
        "strategy",
        "expected-status",
        "disable-udp",
        "interface-name",
        "routing-mark",
        "include-all",
        "include-all-proxies",
        "include-all-providers",
        "filter",
        "exclude-filter",
        "exclude-type",
        "hidden",
        "icon",
        "empty-fallback",
    ],
    guarded: &["interface-name", "routing-mark", "filter", "exclude-filter", "exclude-type"],
};

pub(crate) const DNS: Keys = Keys {
    known: &[
        "enable",
        "listen",
        "ipv6",
        "ipv6-timeout",
        "prefer-h3",
        "use-hosts",
        "use-system-hosts",
        "respect-rules",
        "enhanced-mode",
        "fake-ip-range",
        "fake-ip-range6",
        "fake-ip-filter",
        "fake-ip-filter-mode",
        "fake-ip-ttl",
        "cache-algorithm",
        "cache-max-size",
        "default-nameserver",
        "nameserver",
        "fallback",
        "fallback-filter",
        "nameserver-policy",
        "proxy-server-nameserver",
        "proxy-server-nameserver-policy",
        "direct-nameserver",
        "direct-nameserver-follow-policy",
        "geoip",
        "geoip-code",
        "geosite",
        "ipcidr",
        "domain",
    ],
    guarded: &[
        "respect-rules",
        "enhanced-mode",
        "nameserver-policy",
        "proxy-server-nameserver",
        "proxy-server-nameserver-policy",
        "direct-nameserver",
    ],
};

/// 里面的键是用户自己起的：请求头、域名、线路的内容，一概不动。不认识的那几节也不动。
const FREE: &[&str] = &[
    "headers",
    "header",
    "ws-headers",
    "payload",
    "nameserver-policy",
    "proxy-server-nameserver-policy",
];

/// 名字里带着这几个字的，多半是要先走别的路，或者从别的网卡出去。
const INSIDE: &[&str] = &["dialer", "detour", "proxy", "interface", "fwmark", "sendthrough"];
/// 这几个太短，得是单独的一个词才算。
const WORDS: &[&str] = &["ech", "esni", "sni", "via", "chain", "outbound", "underlying", "bind"];

impl Keys {
    /// 键名都换成标准写法。本来就标准的回 `None`，不另抄一份。
    /// 认不出、又像是要藏要绕的，回它的名字。
    pub(crate) fn tidy(&self, val: &Val) -> Result<Option<Val>, Box<str>> {
        match val {
            Val::Map(entries) => self.tidy_map(entries),
            Val::Seq(items) => {
                let mut out: Option<Vec<Val>> = None;
                for (at, item) in items.iter().enumerate() {
                    if let Some(new) = self.tidy(item)?
                        && let Some(slot) = out.get_or_insert_with(|| items.clone()).get_mut(at)
                    {
                        *slot = new;
                    }
                }
                Ok(out.map(Val::Seq))
            }
            _ => Ok(None),
        }
    }

    fn tidy_map(&self, entries: &[(Box<str>, Val)]) -> Result<Option<Val>, Box<str>> {
        let mut changed = false;
        let mut out: Vec<(Box<str>, Option<Val>)> = Vec::with_capacity(entries.len());
        for (key, val) in entries {
            let name = self.standard(key);
            if name.is_none() && is_written(val) && looks_like_a_way(key) {
                return Err(key.clone());
            }
            changed |= name.is_some_and(|name| *name != **key);
            let free = name.is_none_or(|name| FREE.contains(&name));
            let inner = if free { None } else { self.tidy(val)? };
            changed |= inner.is_some();
            out.push((name.map_or_else(|| key.clone(), Into::into), inner));
        }
        if !changed {
            return Ok(None);
        }
        let mut all: Vec<(Box<str>, Val)> = Vec::with_capacity(entries.len());
        for ((name, inner), (key, val)) in out.into_iter().zip(entries) {
            let val = inner.unwrap_or_else(|| val.clone());
            let Some((_, old)) = all.iter_mut().find(|(n, _)| *n == name) else {
                all.push((name, val));
                continue;
            };
            // 两种写法都写了。空的那个不算；都有内容又要紧的，不替用户挑。
            match (is_written(old), is_written(&val)) {
                (_, false) => {}
                (false, true) => *old = val,
                _ if self.guarded.contains(&&*name) => return Err(key.clone()),
                // 标准的写法为准。
                _ if name == *key => *old = val,
                _ => {}
            }
        }
        Ok(Some(Val::Map(all)))
    }

    /// 这个键标准的写法。
    fn standard(&self, key: &str) -> Option<&'static str> {
        if let Some(same) = self.known.iter().find(|k| **k == key) {
            return Some(same);
        }
        let bare = fold(key);
        let same = self.known.iter().find(|k| fold(k) == bare);
        same.or_else(|| self.guarded.iter().find(|k| is_slip(&fold(k), &bare))).copied()
    }
}

/// 认不出的键，用户该看到的话。
pub(crate) fn odd_note(place: Place, name: &str, key: &str) -> Note {
    let why = match crate::text::safe_tag(key) {
        Some(key) => format!("不认识 {key} 这一项，它像是要改走法或者隐藏网站名，已跳过"),
        None => "有一项不认识，它像是要改走法或者隐藏网站名，已跳过".into(),
    };
    Note { place, name: name.into(), level: Level::Dropped, why: why.into() }
}

/// 写明了要从哪张网卡出去。我们做不到，不照办的话就从别的网卡出去了。
pub(crate) fn names_a_card(val: &Val) -> bool {
    ["interface-name", "routing-mark"].iter().any(|k| val.get(k).is_some_and(is_written))
}

/// 不分大小写，不看横线、下划线和空格。
pub(crate) fn fold(key: &str) -> String {
    let plain = |c: &char| !matches!(c, '-' | '_' | ' ' | '.');
    key.chars().filter(plain).map(|c| c.to_ascii_lowercase()).collect()
}

/// 不认识的键，像不像是要先走别的路、从别的网卡出去、隐藏网站名。
pub(crate) fn looks_like_a_way(key: &str) -> bool {
    let bare = fold(key);
    names_ech(&bare)
        || INSIDE.iter().any(|part| bare.contains(part))
        || words(key).iter().any(|word| WORDS.contains(&&**word))
}

/// 隐藏网站名那一项的各种叫法，要先 `fold`。
pub(crate) fn names_ech(bare: &str) -> bool {
    bare.starts_with("ech") && !bare.starts_with("echo")
}

/// 拆成一个个词：`dialVia`、`dial_via`、`dial-via` 都是两个。
fn words(key: &str) -> Vec<String> {
    let mut out = vec![String::new()];
    let mut low = false;
    for c in key.chars() {
        if !c.is_alphanumeric() || (low && c.is_ascii_uppercase()) {
            out.push(String::new());
        }
        low = c.is_ascii_lowercase();
        if c.is_alphanumeric()
            && let Some(last) = out.last_mut()
        {
            last.push(c.to_ascii_lowercase());
        }
    }
    out
}

/// 写了东西，不是空着、关着。
pub(crate) fn is_written(val: &Val) -> bool {
    match val {
        Val::Null | Val::Bool(false) | Val::Int(0) | Val::UInt(0) => false,
        Val::Str(text) => {
            !matches!(&*text.trim().to_ascii_lowercase(), "" | "0" | "false" | "no" | "off")
        }
        Val::Float(number) => *number != 0.0,
        Val::Seq(items) => items.iter().any(is_written),
        Val::Map(entries) => !entries.is_empty(),
        _ => true,
    }
}

/// 是不是手误：短的差一个字，长的差两个。相邻两个字写反了算一个。
fn is_slip(right: &str, wrote: &str) -> bool {
    let most = if right.len() < 10 { 1 } else { 2 };
    right.len().abs_diff(wrote.len()) <= most
        && distance(right.as_bytes(), wrote.as_bytes()) <= most
}

fn distance(a: &[u8], b: &[u8]) -> usize {
    let at = |row: &[usize], i: usize| row.get(i).copied().unwrap_or(usize::MAX / 2);
    let (mut older, mut last) = (Vec::new(), (0..=b.len()).collect::<Vec<_>>());
    for (i, x) in a.iter().enumerate() {
        let mut row = vec![i + 1];
        for (j, y) in b.iter().enumerate() {
            let swap = at(&last, j) + usize::from(x != y);
            let mut best = swap.min(at(&last, j + 1) + 1).min(at(&row, j) + 1);
            let turned = i > 0 && j > 0 && a.get(i - 1) == Some(y) && b.get(j - 1) == Some(x);
            if turned {
                best = best.min(at(&older, j - 1) + 1);
            }
            row.push(best);
        }
        older = std::mem::replace(&mut last, row);
    }
    at(&last, b.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_are_understood_or_pointed_out() {
        for (wrote, right) in [
            ("dialer-proxy", "dialer-proxy"),
            ("dialer_proxy", "dialer-proxy"),
            ("DialerProxy", "dialer-proxy"),
            ("dailer-proxy", "dialer-proxy"),
            ("dialer-prxy", "dialer-proxy"),
            ("ech_opts", "ech-opts"),
            ("ech-opt", "ech-opts"),
            ("alterid", "alterId"),
            ("server-name", "servername"),
        ] {
            assert_eq!(LINE.standard(wrote), Some(right), "{wrote}");
        }
        for odd in ["detour", "underlying-proxy", "via", "frontProxy", "ech-config", "disable-sni"]
        {
            assert!(LINE.standard(odd).is_none() && looks_like_a_way(odd), "{odd}");
        }
        for plain in ["remarks", "_subName", "speech", "trivial", "group-id", "country"] {
            assert!(LINE.standard(plain).is_none() && !looks_like_a_way(plain), "{plain}");
        }
        for keys in [LINE, LIST, SET, GROUP, DNS] {
            // 不许把一个标准的键认成另一个。
            for key in keys.known {
                assert_eq!(keys.standard(key), Some(*key));
            }
            assert!(keys.guarded.iter().all(|k| keys.known.contains(k)));
        }
    }
}
