//! 地区数据测试：`LAN` 内网表、`geoip.dat`、`geosite.dat` 以及 MaxMind mmdb（含坏文件与最小合法样本）。
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use model::{Geo, Host, LineId, Rule, To, Transport, When};
use route::{Book, Entry, Facts, Next, Rules};

const LINE_A: To = To::Line(LineId([7; 16]));
static SEQ: AtomicU64 = AtomicU64::new(0);

fn s(text: &str) -> Box<str> {
    text.into()
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("route-geo-{tag}-{}-{id}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn write(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let path = self.0.join(name);
        fs::write(&path, bytes).unwrap();
        path
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn facts(host: &Host) -> Facts<'_> {
    Facts {
        transport: Transport::Tcp,
        host,
        port: 443,
        from: None,
        entry: Entry::default(),
        addresses: None,
        asked_at: None,
        program: None,
    }
}

// --- 最小 protobuf 编码助手（只用于测试拼装 geoip.dat / geosite.dat）---

fn put_varint(out: &mut Vec<u8>, mut val: u64) {
    loop {
        let byte = (val & 0x7f) as u8;
        val >>= 7;
        if val == 0 {
            out.push(byte);
            break;
        }
        out.push(byte | 0x80);
    }
}

fn put_tag(out: &mut Vec<u8>, field: u32, wire: u64) {
    put_varint(out, (u64::from(field) << 3) | wire);
}

fn put_bytes(out: &mut Vec<u8>, field: u32, data: &[u8]) {
    put_tag(out, field, 2);
    put_varint(out, data.len() as u64);
    out.extend_from_slice(data);
}

fn encode_cidr(ip: &[u8], prefix: u32) -> Vec<u8> {
    let mut buf = Vec::new();
    put_bytes(&mut buf, 1, ip);
    if prefix != 0 {
        put_tag(&mut buf, 2, 0);
        put_varint(&mut buf, u64::from(prefix));
    }
    buf
}

fn encode_geoip_entry(code: &str, cidrs: &[(&[u8], u32)]) -> Vec<u8> {
    let mut buf = Vec::new();
    put_bytes(&mut buf, 1, code.as_bytes());
    for (ip, prefix) in cidrs {
        put_bytes(&mut buf, 2, &encode_cidr(ip, *prefix));
    }
    // 加一个未知字段测试跳过逻辑。
    put_tag(&mut buf, 99, 0);
    put_varint(&mut buf, 42);
    buf
}

fn encode_list(entries: &[Vec<u8>]) -> Vec<u8> {
    let mut buf = Vec::new();
    for entry in entries {
        put_bytes(&mut buf, 1, entry);
    }
    buf
}

fn encode_attr(key: &str, val: Option<bool>, int_val: Option<u64>) -> Vec<u8> {
    let mut buf = Vec::new();
    put_bytes(&mut buf, 1, key.as_bytes());
    if let Some(b) = val {
        put_tag(&mut buf, 2, 0);
        put_varint(&mut buf, u64::from(b));
    }
    if let Some(n) = int_val {
        put_tag(&mut buf, 3, 0);
        put_varint(&mut buf, n);
    }
    buf
}

fn encode_domain(kind: u64, value: &str, attrs: &[Vec<u8>]) -> Vec<u8> {
    let mut buf = Vec::new();
    if kind != 0 {
        put_tag(&mut buf, 1, 0);
        put_varint(&mut buf, kind);
    }
    put_bytes(&mut buf, 2, value.as_bytes());
    for attr in attrs {
        put_bytes(&mut buf, 3, attr);
    }
    buf
}

fn encode_geosite_entry(code: &str, domains: &[Vec<u8>]) -> Vec<u8> {
    let mut buf = Vec::new();
    put_bytes(&mut buf, 1, code.as_bytes());
    for d in domains {
        put_bytes(&mut buf, 2, d);
    }
    buf
}

// --- 最小合法 MaxMind DB v2 拼装助手（按 MaxMind DB 公开规范）---

fn mmdb_str(out: &mut Vec<u8>, text: &str) {
    assert!(text.len() < 29);
    out.push((2 << 5) | (text.len() as u8));
    out.extend_from_slice(text.as_bytes());
}

fn mmdb_u16(out: &mut Vec<u8>, val: u16) {
    out.push((5 << 5) | 2);
    out.extend_from_slice(&val.to_be_bytes());
}

fn mmdb_u32(out: &mut Vec<u8>, val: u32) {
    out.push((6 << 5) | 4);
    out.extend_from_slice(&val.to_be_bytes());
}

fn mmdb_u64(out: &mut Vec<u8>, val: u64) {
    // 扩展类型 9（uint64）：控制字节高 3 位为 0，低 5 位为长度，紧跟 (9 - 7 = 2)。
    out.push(8);
    out.push(2);
    out.extend_from_slice(&val.to_be_bytes());
}

fn mmdb_map(out: &mut Vec<u8>, count: u8) {
    assert!(count < 29);
    out.push((7 << 5) | count);
}

fn mmdb_array(out: &mut Vec<u8>, count: u8) {
    assert!(count < 29);
    // 扩展类型 11（array）：控制字节低 5 位为元素个数，紧跟 (11 - 7 = 4)。
    out.push(count);
    out.push(4);
}

fn build_minimal_mmdb(record_bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    // 1 个节点，24 位记录：左右子指针都设为 node_count + 16 = 17，指向数据区偏移 0。
    out.extend_from_slice(&[0, 0, 17, 0, 0, 17]);
    // 16 字节分隔零区。
    out.extend_from_slice(&[0u8; 16]);
    // 数据区。
    out.extend_from_slice(record_bytes);
    // 元数据标记。
    out.extend_from_slice(b"\xab\xcd\xefMaxMind.com");
    // 元数据映射（8 个必需字段）。
    mmdb_map(&mut out, 8);
    mmdb_str(&mut out, "node_count");
    mmdb_u32(&mut out, 1);
    mmdb_str(&mut out, "record_size");
    mmdb_u16(&mut out, 24);
    mmdb_str(&mut out, "ip_version");
    mmdb_u16(&mut out, 6);
    mmdb_str(&mut out, "database_type");
    mmdb_str(&mut out, "route-test");
    mmdb_str(&mut out, "description");
    mmdb_map(&mut out, 0);
    mmdb_str(&mut out, "binary_format_major_version");
    mmdb_u16(&mut out, 2);
    mmdb_str(&mut out, "binary_format_minor_version");
    mmdb_u16(&mut out, 0);
    mmdb_str(&mut out, "build_epoch");
    mmdb_u64(&mut out, 1);
    out
}

/// 前面一条按 `when` 走线路，后面其余的直连：缺了数据时去一个普通地方会怎样。
fn unsure(when: When, book: &Book) -> Next {
    let host = match when {
        When::Site(_) => Host::Name("a.example".into()),
        _ => Host::V4(Ipv4Addr::new(9, 9, 9, 9)),
    };
    let rule = |when, to| Rule { when, to, look_up: false };
    let rules = vec![rule(when, LINE_A), rule(When::Always, To::Direct)];
    Rules::build(rules, book).unwrap().next(&facts(&host), 0)
}

#[test]
fn lan_is_what_other_cores_call_lan() {
    let book = Book::open(&Geo::default(), &[], None).unwrap();
    let check = book.addresses(&[When::Country(vec![s("lan")])]).unwrap();

    let lan = "0.0.0.0 10.0.0.1 127.0.0.1 127.9.9.9 169.254.1.2 172.16.0.1 172.31.255.254 192.168.1.1 224.0.0.251 \
         239.255.255.250 :: ::1 ::ffff:10.0.0.1 fc00::1 fd12:3456::1 fe80::1 ff02::1";
    for ip in lan.split_whitespace() {
        assert!(check(ip.parse().unwrap()), "应当算内网：{ip}");
    }
    let public = "0.1.2.3 1.1.1.1 11.0.0.1 100.64.0.1 172.15.255.255 172.32.0.0 192.0.0.1 192.0.2.1 192.169.0.1 \
         198.18.0.1 203.0.113.1 240.0.0.1 255.255.255.255 2606:4700::1 64:ff9b::1.1.1.1 100::1 2001:db8::1 fec0::1";
    for ip in public.split_whitespace() {
        assert!(!check(ip.parse().unwrap()), "不该算内网：{ip}");
    }
}

#[test]
fn geoip_dat_valid_and_missing_parts_are_noted() {
    let dir = TempDir::new("geoip");
    let v6_bytes: [u8; 16] = "2400:3200::".parse::<Ipv6Addr>().unwrap().octets();
    let dat = encode_list(&[
        encode_geoip_entry("CN", &[(&[1, 2, 3, 0], 24), (&v6_bytes, 32)]),
        encode_geoip_entry("US", &[(&[8, 8, 8, 0], 24)]),
    ]);
    let dat_path = dir.write("geoip.dat", &dat);

    let geo = Geo { addresses: Some(dat_path), ..Geo::default() };
    let book = Book::open(&geo, &[], None).unwrap();
    let rules = Rules::build(
        vec![
            Rule { when: When::Country(vec![s("cn")]), to: To::Direct, look_up: false },
            Rule { when: When::FromCountry(vec![s("US")]), to: LINE_A, look_up: false },
        ],
        &book,
    )
    .unwrap();

    assert_eq!(
        rules.next(&facts(&Host::V4(Ipv4Addr::new(1, 2, 3, 9))), 0),
        Next::To { to: To::Direct, at: 0 }
    );
    assert_eq!(
        rules.next(&facts(&Host::V6("2400:3200::1".parse().unwrap())), 0),
        Next::To { to: To::Direct, at: 0 }
    );
    let other = Host::V4(Ipv4Addr::new(9, 9, 9, 9));
    let mut f = facts(&other);
    f.from = Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 1234));
    assert_eq!(rules.next(&f, 0), Next::To { to: LINE_A, at: 1 });

    // 写明不查地址的、套在别的条件里的，数据也要装进来。
    let known = When::Known(Box::new(When::Country(vec![s("CN")])));
    let when = When::Not(Box::new(When::Either(vec![known, When::Port(vec![])])));
    let nested = Rules::build(vec![Rule { when, to: LINE_A, look_up: true }], &book).unwrap();
    assert!(book.gaps().is_empty());
    let (here, there) = (Host::V4(Ipv4Addr::new(1, 2, 3, 9)), Host::V4(Ipv4Addr::new(9, 9, 9, 9)));
    assert_eq!(nested.next(&facts(&here), 0), Next::Nothing);
    assert_eq!(nested.next(&facts(&there), 0), Next::To { to: LINE_A, at: 0 });

    // 类别不存在：照样能用，记下缺了什么。
    let bad_cat = Rules::build(
        vec![
            Rule { when: When::Always, to: To::Direct, look_up: false },
            Rule { when: When::Country(vec![s("ZZ")]), to: LINE_A, look_up: false },
        ],
        &book,
    );
    assert!(bad_cat.is_ok());
    assert_eq!(book.gaps(), [s("地址分类：ZZ")]);

    // 没写路径、文件不在也一样：本该走线路的那条“还不知道”，后面的直连就不许了。
    for addresses in [None, Some(dir.path("absent.dat"))] {
        let book = Book::open(&Geo { addresses, ..Geo::default() }, &[], None).unwrap();
        assert_eq!(unsure(When::Country(vec![s("CN")]), &book), Next::Unsure { at: 0 });
        assert_eq!(book.gaps().len(), 1);
    }
}

#[test]
fn geoip_dat_truncated_and_absurd_inputs_are_noted() {
    let dir = TempDir::new("geoip-bad");
    let bad_samples: [(&str, Vec<u8>); 6] = [
        ("truncated_varint", vec![0x0a, 0x80]),
        ("absurd_len", vec![0x0a, 0xff, 0xff, 0xff, 0xff, 0x0f, 0x01]),
        ("bad_wire_type", vec![0x0e]),
        ("bad_ip_len", encode_list(&[encode_geoip_entry("CN", &[(&[1, 2, 3], 24)])])),
        ("bad_v4_prefix", encode_list(&[encode_geoip_entry("CN", &[(&[1, 2, 3, 4], 33)])])),
        ("bad_v6_prefix", encode_list(&[encode_geoip_entry("CN", &[(&[0u8; 16], 129)])])),
    ];
    for (name, bytes) in bad_samples {
        let p = dir.write(name, &bytes);
        let book = Book::open(&Geo { addresses: Some(p), ..Geo::default() }, &[], None).unwrap();
        assert_eq!(unsure(When::Country(vec![s("CN")]), &book), Next::Unsure { at: 0 }, "{name}");
        assert_eq!(book.gaps().len(), 1, "{name}");
    }
}

#[test]
fn geosite_dat_four_types_attributes_and_errors() {
    let dir = TempDir::new("geosite");
    let dat = encode_list(&[encode_geosite_entry(
        "GOOGLE",
        &[
            encode_domain(0, "gkw", &[encode_attr("cn", Some(true), None)]),
            encode_domain(1, r"^yt-[0-9]+\.example$", &[encode_attr("ads", None, Some(1))]),
            encode_domain(2, "google.com", &[encode_attr("cn", Some(true), None)]),
            encode_domain(3, "only.exact.test", &[encode_attr("cn", Some(false), None)]),
            encode_domain(2, "youtube.com", &[encode_attr("!cn", Some(true), None)]),
        ],
    )]);
    let p = dir.write("geosite.dat", &dat);
    let book = Book::open(&Geo { sites: Some(p), ..Geo::default() }, &[], None).unwrap();

    let all_g = book.names(&[When::Site(vec![s("google")])]).unwrap();
    assert!(all_g("foo-gkw-bar.org"));
    assert!(all_g("yt-77.example"));
    assert!(all_g("mail.google.com"));
    assert!(all_g("only.exact.test"));
    assert!(!all_g("sub.only.exact.test"));

    let cn_only = book.names(&[When::Site(vec![s("google@CN")])]).unwrap();
    assert!(cn_only("mail.google.com"));
    assert!(cn_only("xxgkwyy.net"));
    // bool_value=false 不算带该属性。
    assert!(!cn_only("only.exact.test"));
    assert!(!cn_only("www.youtube.com"));

    // 有个属性本身就叫“!cn”，不是“没有 cn”的意思。
    let not_cn = book.names(&[When::Site(vec![s("google@!cn")])]).unwrap();
    assert!(not_cn("www.youtube.com"));
    for other in ["only.exact.test", "yt-9.example", "mail.google.com"] {
        assert!(!not_cn(other), "{other}");
    }

    let ads = book.names(&[When::Site(vec![s("google@ads")])]).unwrap();
    assert!(ads("yt-9.example"));
    assert!(!ads("mail.google.com"));

    // 类别不存在：记下来，照样能用；写在一起的别的类别还算数。
    assert_eq!(unsure(When::Site(vec![s("nope")]), &book), Next::Unsure { at: 0 });
    assert_eq!(book.gaps(), [s("域名分类：nope")]);
    let both = book.names(&[When::Site(vec![s("nope"), s("google")])]).unwrap();
    assert!(both("mail.google.com"));
    assert!(!both("a.example"));

    // 损坏与离谱长度报错。
    for (name, bad) in [
        ("trunc", vec![0x0a, 0x10, 0x0a, 0x06]),
        ("huge", vec![0x0a, 0xff, 0xff, 0xff, 0xff, 0x07]),
        ("bad_enum", encode_list(&[encode_geosite_entry("X", &[encode_domain(9, "a.com", &[])])])),
    ] {
        let bp = dir.write(name, &bad);
        let b = Book::open(&Geo { sites: Some(bp), ..Geo::default() }, &[], None).unwrap();
        assert_eq!(unsure(When::Site(vec![s("x")]), &b), Next::Unsure { at: 0 }, "{name}");
    }
}

#[test]
fn mmdb_corrupt_and_missing_fail_cleanly() {
    let dir = TempDir::new("mmdb-bad");
    let corrupt = dir.write("bad.mmdb", b"not a maxmind db at all");
    for (country, asn) in [
        (Some(corrupt.clone()), Some(corrupt)),
        (Some(dir.path("no-country.mmdb")), Some(dir.path("no-asn.mmdb"))),
        (None, None),
    ] {
        let book = Book::open(&Geo { country, asn, ..Geo::default() }, &[], None).unwrap();
        for when in [When::Country(vec![s("CN")]), When::Asn(vec![13335])] {
            assert_eq!(unsure(when, &book), Next::Unsure { at: 0 });
        }
        assert_eq!(book.gaps().len(), 2);
        // 内网不靠这份数据，照样认得。
        let lan = book.addresses(&[When::Country(vec![s("LAN"), s("CN")])]).unwrap();
        assert!(lan("10.0.0.1".parse().unwrap()));
    }
}

#[test]
fn mmdb_valid_country_shapes_asn_and_geoip_priority() {
    let dir = TempDir::new("mmdb-ok");
    let ip = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));

    // 1) 标准 {"country": {"iso_code": "CN"}} + ASN {"autonomous_system_number": 13335}
    let mut rec_obj = Vec::new();
    mmdb_map(&mut rec_obj, 1);
    mmdb_str(&mut rec_obj, "country");
    mmdb_map(&mut rec_obj, 1);
    mmdb_str(&mut rec_obj, "iso_code");
    mmdb_str(&mut rec_obj, "CN");
    let obj_path = dir.write("obj.mmdb", &build_minimal_mmdb(&rec_obj));

    let mut rec_asn = Vec::new();
    mmdb_map(&mut rec_asn, 1);
    mmdb_str(&mut rec_asn, "autonomous_system_number");
    mmdb_u32(&mut rec_asn, 13335);
    let asn_path = dir.write("asn.mmdb", &build_minimal_mmdb(&rec_asn));

    let geo_obj = Geo { country: Some(obj_path), asn: Some(asn_path), ..Geo::default() };
    let b1 = Book::open(&geo_obj, &[], None).unwrap();
    // 换计划复用未变的 mmdb。
    let b2 = Book::open(&geo_obj, &[], Some(&b1)).unwrap();
    assert_eq!(b2.country(ip), Some(*b"CN"));
    assert!((b2.addresses(&[When::Country(vec![s("cn")])]).unwrap())(ip));
    assert!((b2.addresses(&[When::Asn(vec![13335])]).unwrap())(ip));
    assert!(!(b2.addresses(&[When::Asn(vec![64512])]).unwrap())(ip));

    // 2) 整条记录是字符串 "us"
    let mut rec_str = Vec::new();
    mmdb_str(&mut rec_str, "us");
    let str_path = dir.write("str.mmdb", &build_minimal_mmdb(&rec_str));
    let b_str = Book::open(&Geo { country: Some(str_path), ..Geo::default() }, &[], None).unwrap();
    assert_eq!(b_str.country(ip), Some(*b"US"));
    assert!((b_str.addresses(&[When::Country(vec![s("US")])]).unwrap())(ip));

    // 3) 整条记录是字符串数组 ["jp", "CLOUDFLARE"]
    let mut rec_arr = Vec::new();
    mmdb_array(&mut rec_arr, 2);
    mmdb_str(&mut rec_arr, "jp");
    mmdb_str(&mut rec_arr, "CLOUDFLARE");
    let arr_path = dir.write("arr.mmdb", &build_minimal_mmdb(&rec_arr));
    let b_arr = Book::open(&Geo { country: Some(arr_path), ..Geo::default() }, &[], None).unwrap();
    assert_eq!(b_arr.country(ip), Some(*b"JP"));
    assert!((b_arr.addresses(&[When::Country(vec![s("cloudflare")])]).unwrap())(ip));

    // 4) 同时配置 geo.addresses 和 geo.country 时，查国家优先用 geoip.dat。
    let dat_path =
        dir.write("pref.dat", &encode_list(&[encode_geoip_entry("DE", &[(&[1, 1, 1, 0], 24)])]));
    let b_pref = Book::open(
        &Geo {
            country: Some(Path::new(&geo_obj.country.unwrap()).to_path_buf()),
            addresses: Some(dat_path),
            ..Geo::default()
        },
        &[],
        None,
    )
    .unwrap();
    assert!((b_pref.addresses(&[When::Country(vec![s("DE")])]).unwrap())(ip));
}
