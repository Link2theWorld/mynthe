//! 乱数据入口：所有读取外部文件内容的地方都在这里登记，保证任意字节进去不崩溃、不爆内存。
//!
//! 管：规则集三种类（域名、地址、混合）与两种可读格式（YAML、文本），以及 geosite.dat、
//! geoip.dat、mmdb 的乱数据测试入口。
//! 不管：规则求值。

use std::net::{IpAddr, Ipv4Addr};

use maxminddb::Reader;
use model::{Geo, SetFormat, SetKind};

use crate::geo::{GeoStore, lookup_country_code};
use crate::geodat::{SiteQuery, load_geoip_bytes, load_geosite_bytes};
use crate::set::parse_set_bytes;

/// 一条乱数据入口：名字和喂入字节的函数。
pub type Fuzz = (&'static str, fn(&[u8]));

/// 供 `乱数据` 目标直接收集的所有乱数据入口。
pub const FUZZ: &[Fuzz] = &[
    ("route-set-names-yaml", fuzz_names_yaml),
    ("route-set-names-text", fuzz_names_text),
    ("route-set-addresses-yaml", fuzz_addresses_yaml),
    ("route-set-addresses-text", fuzz_addresses_text),
    ("route-set-mixed-yaml", fuzz_mixed_yaml),
    ("route-set-mixed-text", fuzz_mixed_text),
    ("route-set-mrs", fuzz_mrs),
    ("route-mrs-open", fuzz_mrs_open),
    ("route-geosite", fuzz_geosite),
    ("route-geoip", fuzz_geoip),
    ("route-mmdb", fuzz_mmdb),
];

fn empty_geo() -> GeoStore {
    GeoStore::open(&Geo::default(), None)
}

fn fuzz_mrs(data: &[u8]) {
    let _ = crate::mrs::read(data);
}

/// 已经解开压缩的样子，不然乱数据大多过不了解压那一关。
fn fuzz_mrs_open(data: &[u8]) {
    let _ = crate::mrs::parse(&[b"MRS\x01", data].concat());
}

fn fuzz_names_yaml(data: &[u8]) {
    let geo = empty_geo();
    let _ = parse_set_bytes(data, SetKind::Names, SetFormat::Yaml, &geo);
}

fn fuzz_names_text(data: &[u8]) {
    let geo = empty_geo();
    let _ = parse_set_bytes(data, SetKind::Names, SetFormat::Text, &geo);
}

fn fuzz_addresses_yaml(data: &[u8]) {
    let geo = empty_geo();
    let _ = parse_set_bytes(data, SetKind::Addresses, SetFormat::Yaml, &geo);
}

fn fuzz_addresses_text(data: &[u8]) {
    let geo = empty_geo();
    let _ = parse_set_bytes(data, SetKind::Addresses, SetFormat::Text, &geo);
}

fn fuzz_mixed_yaml(data: &[u8]) {
    let geo = empty_geo();
    let _ = parse_set_bytes(data, SetKind::Mixed, SetFormat::Yaml, &geo);
}

fn fuzz_mixed_text(data: &[u8]) {
    let geo = empty_geo();
    let _ = parse_set_bytes(data, SetKind::Mixed, SetFormat::Text, &geo);
}

fn fuzz_geosite(data: &[u8]) {
    let mut queries = Vec::new();
    if let Some(q) = SiteQuery::parse("cn") {
        queries.push(q);
    }
    if let Some(q) = SiteQuery::parse("google@cn") {
        queries.push(q);
    }
    let _ = load_geosite_bytes(data, &queries);
}

fn fuzz_geoip(data: &[u8]) {
    let wanted: [Box<str>; 2] = ["cn".into(), "us".into()];
    let _ = load_geoip_bytes(data, &wanted);
}

fn fuzz_mmdb(data: &[u8]) {
    if let Ok(reader) = Reader::from_source(data.to_vec()) {
        let _ = lookup_country_code(&reader, IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
    }
}
