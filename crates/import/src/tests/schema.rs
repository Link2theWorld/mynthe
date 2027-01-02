//! 严格按各协议收的设置，用 `deny_unknown_fields` 校验结构。
//!
//! 管：在测试里校验 `import` 产出的每一条 `LineDraft.settings` 都能原样被协议模块读出来，
//! 没有任何拼错、漏掉或多出来的字段。

use std::collections::BTreeMap;

use model::{LineDraft, Secret};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
#[allow(dead_code)]
enum Secure {
    Tls {
        sni: Box<str>,
        #[serde(default)]
        alpn: Vec<Box<str>>,
        pin_sha256: Option<Box<str>>,
    },
    Reality {
        sni: Box<str>,
        public_key: Box<str>,
        #[serde(default)]
        short_id: Box<str>,
    },
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
#[allow(dead_code)]
enum Carry {
    Ws {
        #[serde(default)]
        path: Box<str>,
        host: Option<Box<str>>,
        #[serde(default)]
        headers: BTreeMap<Box<str>, Box<str>>,
        #[serde(default)]
        early: u32,
        early_header: Option<Box<str>>,
    },
    HttpUpgrade {
        #[serde(default)]
        path: Box<str>,
        host: Option<Box<str>>,
        #[serde(default)]
        headers: BTreeMap<Box<str>, Box<str>>,
    },
    Grpc {
        service: Box<str>,
    },
    H2 {
        #[serde(default)]
        path: Box<str>,
        #[serde(default)]
        host: Vec<Box<str>>,
    },
    Http {
        #[serde(default)]
        method: Box<str>,
        #[serde(default)]
        path: Vec<Box<str>>,
        #[serde(default)]
        host: Vec<Box<str>>,
        #[serde(default)]
        headers: BTreeMap<Box<str>, Box<str>>,
    },
    Xhttp {
        #[serde(default)]
        path: Box<str>,
        host: Option<Box<str>>,
        #[serde(default)]
        mode: Box<str>,
        #[serde(default)]
        headers: BTreeMap<Box<str>, Box<str>>,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct VlessSettings {
    uuid: Secret,
    #[serde(default)]
    flow: Box<str>,
    secure: Option<Secure>,
    carry: Option<Carry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct VmessSettings {
    uuid: Secret,
    #[serde(default)]
    cipher: Box<str>,
    #[serde(default)]
    padding: bool,
    #[serde(default)]
    authenticated_length: bool,
    secure: Option<Secure>,
    carry: Option<Carry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct TrojanSettings {
    password: Secret,
    secure: Secure,
    carry: Option<Carry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct TlsSpec {
    sni: Box<str>,
    #[serde(default)]
    alpn: Vec<Box<str>>,
    pin_sha256: Option<Box<str>>,
    ech: Option<Ech>,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
#[allow(dead_code)]
enum Ech {
    Config(Box<str>),
    Ask(Box<str>),
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
#[allow(dead_code)]
enum SsPlugin {
    Obfs {
        mode: Box<str>,
        host: Option<Box<str>>,
    },
    V2ray {
        #[serde(default)]
        path: Box<str>,
        host: Option<Box<str>>,
        tls: Option<TlsSpec>,
        #[serde(default)]
        headers: BTreeMap<Box<str>, Box<str>>,
        #[serde(default = "default_true")]
        mux: bool,
        #[serde(default)]
        upgrade: bool,
    },
}

fn default_true() -> bool {
    true
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct SsSettings {
    method: Box<str>,
    password: Secret,
    plugin: Option<SsPlugin>,
}

/// 与 `crates/line/src/hy2/mod.rs` 中的 `Settings` 一字不差。
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct Hy2Settings {
    password: Secret,
    sni: Box<str>,
    obfs_password: Option<Secret>,
    ports: Option<Box<str>>,
    #[serde(default = "thirty")]
    hop_seconds: u32,
    #[serde(default)]
    up_mbps: u32,
    #[serde(default)]
    down_mbps: u32,
    pin_sha256: Option<Box<str>>,
}

fn thirty() -> u32 {
    30
}

/// 与 `crates/line/src/naive/mod.rs` 中的 `Settings` 一字不差。
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct NaiveSettings {
    username: Secret,
    password: Secret,
    sni: Box<str>,
    pin_sha256: Option<Box<str>>,
    #[serde(default)]
    quic: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct WgPeer {
    public_key: Box<str>,
    shared_key: Option<Secret>,
    allowed: Vec<Box<str>>,
    server: Option<Box<str>>,
    port: Option<u16>,
    keepalive: Option<u16>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct WireGuardSettings {
    private_key: Secret,
    addresses: Vec<Box<str>>,
    mtu: Option<u32>,
    reserved: Option<[u8; 3]>,
    peers: Vec<WgPeer>,
}

/// 严格检查一条 `LineDraft` 的 `settings` 完全符合《线路设置》。
pub(super) fn assert_line_settings_schema(line: &LineDraft) {
    let tbl = line.settings.clone();
    match &*line.kind {
        "vless" => {
            let s: VlessSettings =
                tbl.try_into().unwrap_or_else(|e| panic!("vless settings 不合规范: {e}"));
            if !s.flow.is_empty() {
                assert!(s.carry.is_none(), "vless 使用 flow 时不能有 carry");
            }
        }
        "vmess" => {
            let _: VmessSettings =
                tbl.try_into().unwrap_or_else(|e| panic!("vmess settings 不合规范: {e}"));
        }
        "trojan" => {
            let _: TrojanSettings =
                tbl.try_into().unwrap_or_else(|e| panic!("trojan settings 不合规范: {e}"));
        }
        "ss" => {
            let _: SsSettings =
                tbl.try_into().unwrap_or_else(|e| panic!("ss settings 不合规范: {e}"));
        }
        "hy2" => {
            let s: Hy2Settings =
                tbl.try_into().unwrap_or_else(|e| panic!("hy2 settings 不合规范: {e}"));
            assert!(s.hop_seconds > 0);
        }
        "naive" => {
            let _: NaiveSettings =
                tbl.try_into().unwrap_or_else(|e| panic!("naive settings 不合规范: {e}"));
        }
        "wireguard" => {
            let s: WireGuardSettings =
                tbl.try_into().unwrap_or_else(|e| panic!("wireguard settings 不合规范: {e}"));
            assert!(!s.addresses.is_empty());
            assert!(!s.peers.is_empty());
        }
        other => panic!("未知协议类型: {other}"),
    }
}
