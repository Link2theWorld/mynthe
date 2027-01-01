//! 一个浏览器版本的握手长什么样。从 `hello/` 里的数据文件读出来，程序里不写死任何版本。

use serde::{Deserialize, Deserializer, de::Error as _};

use crate::template::{BadTemplate, Part, Slot, Template};
use crate::wire::{Reader, is_grease};

/// 这里用到的扩展编号，出自 IANA 的 TLS ExtensionType 登记表；`ALPS` 和 `TRUST_ANCHORS`
/// 出自各自的草案（draft-vvv-tls-alps、draft-ietf-tls-trust-anchor-ids）。
pub mod ext {
    pub const NAMES: u16 = 0;
    pub const STATUS: u16 = 5;
    pub const GROUPS: u16 = 10;
    pub const SIGNATURES: u16 = 13;
    pub const ALPN: u16 = 16;
    pub const SCT: u16 = 18;
    pub const CERT_COMPRESSION: u16 = 27;
    pub const TICKET: u16 = 35;
    pub const VERSIONS: u16 = 43;
    pub const KEY_SHARE: u16 = 51;
    pub const ALPS: u16 = 17613;
    pub const TRUST_ANCHORS: u16 = 0xca34;
    pub const ECH: u16 = 0xfe0d;
}

/// 认识的扩展。录到名单以外的就停下来说明，不悄悄跳过。
pub const KNOWN: &[(u16, &str)] = &[
    (ext::NAMES, "server_name"),
    (ext::STATUS, "status_request"),
    (ext::GROUPS, "supported_groups"),
    (11, "ec_point_formats"),
    (ext::SIGNATURES, "signature_algorithms"),
    (ext::ALPN, "application_layer_protocol_negotiation"),
    (ext::SCT, "signed_certificate_timestamp"),
    (23, "extended_master_secret"),
    (ext::CERT_COMPRESSION, "compress_certificate"),
    (ext::TICKET, "session_ticket"),
    (ext::VERSIONS, "supported_versions"),
    (45, "psk_key_exchange_modes"),
    (ext::KEY_SHARE, "key_share"),
    (ext::ALPS, "application_settings"),
    (ext::TRUST_ANCHORS, "trust_anchors"),
    (ext::ECH, "encrypted_client_hello"),
    (0xff01, "renegotiation_info"),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExtId {
    Known(u16),
    Grease(Slot),
}

impl ExtId {
    pub fn name(self) -> &'static str {
        match self {
            Self::Known(id) => KNOWN.iter().find(|(k, _)| *k == id).map_or("", |(_, n)| n),
            Self::Grease(Slot::First) => "grease-first",
            Self::Grease(_) => "grease-last",
        }
    }
}

impl<'de> Deserialize<'de> for ExtId {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let name = String::deserialize(d)?;
        [Self::Grease(Slot::First), Self::Grease(Slot::Last)]
            .into_iter()
            .chain(KNOWN.iter().map(|(id, _)| Self::Known(*id)))
            .find(|id| id.name() == name)
            .ok_or_else(|| D::Error::custom("不认识的扩展"))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Extension {
    pub name: ExtId,
    pub body: Template,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Shape {
    pub browser: String,
    pub version: String,
    pub recorded: String,
    /// 扩展的顺序每次随机打乱。头尾两个随机编号的位置不变。
    pub shuffle: bool,
    pub ciphers: Template,
    #[serde(rename = "extension")]
    pub extensions: Vec<Extension>,
}

impl Shape {
    pub fn parse(text: &str) -> Result<Self, BadTemplate> {
        let shape: Self = toml::from_str(text).map_err(|e| BadTemplate(e.to_string()))?;
        let known = shape.extensions.iter().map(|e| e.name);
        let mut seen = std::collections::HashSet::new();
        if let Some(twice) = known.into_iter().find(|id| !seen.insert(*id)) {
            return Err(BadTemplate(format!("扩展写了两次：{}", twice.name())));
        }
        Ok(shape)
    }

    pub fn body(&self, id: u16) -> Option<&Template> {
        self.extensions.iter().find(|e| e.name == ExtId::Known(id)).map(|e| &e.body)
    }

    /// 某个扩展里的一串编号，去掉随机编号。`skip` 是前面长度字段占的字节数。
    pub fn codes(&self, id: u16, skip: usize) -> Vec<u16> {
        let body = self.body(id).and_then(Template::flat).unwrap_or_default();
        let list = Reader::new(body.get(skip..).unwrap_or(&[])).codes().unwrap_or_default();
        list.into_iter().filter(|c| !is_grease(*c)).collect()
    }

    pub fn cipher_codes(&self) -> Vec<u16> {
        let body = self.ciphers.flat().unwrap_or_default();
        let list = Reader::new(&body).codes().unwrap_or_default();
        list.into_iter().filter(|c| !is_grease(*c)).collect()
    }

    /// 握手里附带了哪几种密钥交换的公钥。
    pub fn shares(&self) -> Vec<u16> {
        let parts = self.body(ext::KEY_SHARE).map_or(&[][..], |t| &t.0);
        let share = |p: &Part| if let Part::Share(g) = p { Some(*g) } else { None };
        parts.iter().filter_map(share).collect()
    }

    /// 一串带 1 字节长度的内容（ALPN、ALPS、信任名单都是这种格式）。
    pub fn strings(&self, id: u16) -> Vec<Vec<u8>> {
        let body = self.body(id).and_then(Template::flat).unwrap_or_default();
        let Some(mut list) = Reader::new(&body).vec16() else { return Vec::new() };
        let mut out = Vec::new();
        while let Some(item) = list.vec8() {
            out.push(item.rest().to_vec());
        }
        out
    }
}
