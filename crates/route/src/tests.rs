//! 大规模集合的正确性、查找速度与内存占用测试（需访问内部结构度量内存）。

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Instant;

use model::Net;

use crate::address::AddressSetBuilder;
use crate::domain::DomainSetBuilder;

/// 简单确定性伪随机数（xorshift64*），不引入额外测试依赖。
pub(crate) struct Rng(pub(crate) u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    pub(crate) fn range(&mut self, bound: usize) -> usize {
        (self.next() as usize) % bound
    }

    pub(crate) fn label(&mut self, min: usize, max: usize) -> String {
        const ALPHA: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
        let len = min + self.range(max - min + 1);
        let mut s = String::with_capacity(len);
        for _ in 0..len {
            let b = ALPHA[self.range(ALPHA.len())];
            s.push(b as char);
        }
        s
    }
}

fn flip_one_char(s: &str) -> String {
    let mut bytes = s.as_bytes().to_vec();
    if let Some(first) = bytes.first_mut() {
        *first = if *first == b'a' { b'b' } else { b'a' };
    }
    String::from_utf8(bytes).unwrap()
}

/// 朴素参照实现：按最直观的规则逐条/集合查对，用来校验 `DomainSet` 一致性。
struct NaiveDomains {
    full: HashSet<String>,
    suffix: HashSet<String>,
    sub_only: HashSet<String>,
    one_level: HashSet<String>,
}

impl NaiveDomains {
    fn matches(&self, raw: &str) -> bool {
        let domain = raw.strip_suffix('.').unwrap_or(raw).to_ascii_lowercase();
        if self.full.contains(&domain) || self.suffix.contains(&domain) {
            return true;
        }
        let mut rest = domain.as_str();
        let mut depth = 0usize;
        while let Some((label, parent)) = rest.split_once('.') {
            if label.is_empty() || parent.is_empty() {
                break;
            }
            if depth == 0 && self.one_level.contains(parent) {
                return true;
            }
            if self.suffix.contains(parent) || self.sub_only.contains(parent) {
                return true;
            }
            rest = parent;
            depth += 1;
        }
        false
    }
}

fn build_domain_queries(
    rng: &mut Rng,
    sample_full: &[String],
    sample_suffix: &[String],
    sample_sub: &[String],
    sample_one: &[String],
) -> Vec<String> {
    let mut queries = Vec::new();
    for d in sample_full {
        queries.push(d.clone());
        queries.push(d.to_ascii_uppercase());
        queries.push(format!("{d}."));
        queries.push(format!("sub.{d}"));
        queries.push(flip_one_char(d));
    }
    for d in sample_suffix {
        queries.push(d.clone());
        queries.push(format!("a.{d}"));
        queries.push(format!("a.b.{d}"));
        queries.push(format!("x{d}"));
        queries.push(flip_one_char(d));
    }
    for d in sample_sub {
        queries.push(d.clone());
        queries.push(format!("a.{d}"));
        queries.push(format!("a.b.{d}"));
        queries.push(format!("x{d}"));
    }
    for d in sample_one {
        queries.push(d.clone());
        queries.push(format!("a.{d}"));
        queries.push(format!("a.b.{d}"));
        queries.push(format!("x{d}"));
    }
    for i in 0..2000 {
        queries.push(format!("miss{i}.{}.example", rng.label(4, 7)));
    }
    queries
}

fn fill_domains(rng: &mut Rng, per_kind: usize) -> (DomainSetBuilder, NaiveDomains, Vec<String>) {
    let mut builder = DomainSetBuilder::new();
    let mut naive = NaiveDomains {
        full: HashSet::with_capacity(per_kind),
        suffix: HashSet::with_capacity(per_kind),
        sub_only: HashSet::with_capacity(per_kind),
        one_level: HashSet::with_capacity(per_kind),
    };
    let (mut sf, mut ss, mut su, mut so) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    let tlds = ["com", "org", "net", "io", "dev"];
    for i in 0..per_kind {
        let mk = |rng: &mut Rng, tag: &str| {
            format!("{tag}{i}.{}.{}", rng.label(4, 8), tlds[rng.range(tlds.len())])
        };
        let (df, ds, du, do1) = (mk(rng, "f"), mk(rng, "s"), mk(rng, "u"), mk(rng, "o"));
        assert!(builder.add_names_entry(&df));
        assert!(builder.add_names_entry(&format!("+.{ds}")));
        assert!(builder.add_names_entry(&format!(".{du}")));
        assert!(builder.add_names_entry(&format!("*.{do1}")));
        if i < 500 {
            sf.push(df.clone());
            ss.push(ds.clone());
            su.push(du.clone());
            so.push(do1.clone());
        }
        naive.full.insert(df);
        naive.suffix.insert(ds);
        naive.sub_only.insert(du);
        naive.one_level.insert(do1);
    }
    let queries = build_domain_queries(rng, &sf, &ss, &su, &so);
    (builder, naive, queries)
}

#[test]
fn large_domain_set_matches_naive_and_stays_compact() {
    let mut rng = Rng(0x5eed_cafe_1234_5678);
    let per_kind = 50_000usize;
    let total = per_kind * 4;
    let (builder, naive, queries) = fill_domains(&mut rng, per_kind);

    let set = builder.build().unwrap();
    let mem = set.hash_memory_bytes();
    let bytes_per = mem as f64 / total as f64;
    assert!(
        mem <= total * 12 + 4096,
        "域名集合内存超标：{mem} bytes（{bytes_per:.2} B/条，上限 12 B/条 + 固定开销）"
    );

    let mut hits = 0usize;
    for q in &queries {
        let got = set.matches(q);
        let want = naive.matches(q);
        assert_eq!(got, want, "域名 {q:?} 匹配不一致");
        if got {
            hits += 1;
        }
    }
    let bench_start = Instant::now();
    let mut bench_hits = 0usize;
    for q in &queries {
        if set.matches(q) {
            bench_hits += 1;
        }
    }
    let bench_ns = bench_start.elapsed().as_nanos() as f64 / queries.len() as f64;
    assert_eq!(hits, bench_hits);
    println!(
        "[规模测试-域名] 条目={total} 内存={mem}B ({bytes_per:.2} B/条) 查询={} 命中={hits} 单次={bench_ns:.1} ns",
        queries.len(),
    );
}

#[test]
fn large_address_set_v4_matches_naive_and_stays_compact() {
    let mut rng = Rng(0xdead_beef_9876_5432);
    let total = 200_000usize;
    let mut builder = AddressSetBuilder::new();
    let mut raw_ranges: Vec<(u32, u32)> = Vec::with_capacity(total);

    for _ in 0..total {
        let ip = (rng.next() & 0xffff_ffff) as u32;
        let bits = 18 + (rng.range(15) as u8); // /18 ..= /32
        let mask = u32::MAX.wrapping_shl(32 - u32::from(bits));
        let start = ip & mask;
        let end = start | !mask;
        builder.add_net(Net::new(IpAddr::V4(Ipv4Addr::from(ip)), bits).unwrap());
        raw_ranges.push((start, end));
    }

    let set = builder.build();
    let mem = set.memory_bytes();
    let bytes_per = mem as f64 / total as f64;
    assert!(
        mem <= total * 12 + 4096,
        "地址集合内存超标：{mem} bytes（{bytes_per:.2} B/条，上限 12 B/条 + 固定开销）"
    );

    // 用边界值（起点-1、起点、中点、终点、终点+1）和随机 IP 与最笨的逐条线性扫描对照。
    let mut queries = Vec::with_capacity(4000);
    for &(start, end) in raw_ranges.iter().take(400) {
        queries.push(start.saturating_sub(1));
        queries.push(start);
        queries.push(start.midpoint(end));
        queries.push(end);
        queries.push(end.saturating_add(1));
    }
    for _ in 0..1000 {
        queries.push((rng.next() & 0xffff_ffff) as u32);
    }

    let mut hits = 0usize;
    for &ip_u32 in &queries {
        let ip = IpAddr::V4(Ipv4Addr::from(ip_u32));
        let got = set.contains(ip);
        let want = raw_ranges.iter().any(|&(s, e)| ip_u32 >= s && ip_u32 <= e);
        assert_eq!(got, want, "IPv4 {ip} 匹配不一致");
        if got {
            hits += 1;
        }
    }

    let bench_start = Instant::now();
    let mut bench_hits = 0usize;
    for _ in 0..20 {
        for &ip_u32 in &queries {
            if set.contains(IpAddr::V4(Ipv4Addr::from(ip_u32))) {
                bench_hits += 1;
            }
        }
    }
    let bench_ns = bench_start.elapsed().as_nanos() as f64 / (queries.len() * 20) as f64;
    assert_eq!(hits * 20, bench_hits);
    println!(
        "[规模测试-IPv4] 条目={total} 内存={mem}B ({bytes_per:.2} B/条) 查询={} 命中={hits} 单次={bench_ns:.1} ns",
        queries.len()
    );
}

#[test]
fn large_address_set_v6_matches_naive() {
    let mut rng = Rng(0x1122_3344_5566_7788);
    let total = 20_000usize;
    let mut builder = AddressSetBuilder::new();
    let mut raw_ranges: Vec<(u128, u128)> = Vec::with_capacity(total);

    for _ in 0..total {
        let hi = u128::from(rng.next());
        let lo = u128::from(rng.next());
        let ip = (hi << 64) | lo;
        let bits = 32 + (rng.range(97) as u8); // /32 ..= /128
        let mask = u128::MAX.wrapping_shl(128 - u32::from(bits));
        let start = ip & mask;
        let end = start | !mask;
        builder.add_net(Net::new(IpAddr::V6(Ipv6Addr::from(ip)), bits).unwrap());
        raw_ranges.push((start, end));
    }

    let set = builder.build();
    let mut queries = Vec::new();
    for &(start, end) in raw_ranges.iter().take(200) {
        queries.push(start.saturating_sub(1));
        queries.push(start);
        queries.push(end);
        queries.push(end.saturating_add(1));
    }
    for _ in 0..400 {
        queries.push((u128::from(rng.next()) << 64) | u128::from(rng.next()));
    }

    for &ip_u128 in &queries {
        let ip = IpAddr::V6(Ipv6Addr::from(ip_u128));
        let got = set.contains(ip);
        let want = raw_ranges.iter().any(|&(s, e)| ip_u128 >= s && ip_u128 <= e);
        assert_eq!(got, want, "IPv6 {ip} 匹配不一致");
    }
}

#[test]
fn many_keywords_match_naive_single_pass() {
    let mut rng = Rng(0xabcd_ef01_2345_6789);
    let mut builder = DomainSetBuilder::new();
    let mut keywords = Vec::new();
    for i in 0..500 {
        let kw = format!("kw{i}-{}", rng.label(3, 6));
        assert!(builder.add_keyword(&kw));
        keywords.push(kw);
    }
    let set = builder.build().unwrap();
    for i in 0..1000 {
        let domain = if i % 3 == 0 {
            let kw = &keywords[i % keywords.len()];
            format!("pre.{}.post.example", kw.to_ascii_uppercase())
        } else {
            format!("clean{i}.{}.example", rng.label(4, 7))
        };
        let lower = domain.to_ascii_lowercase();
        let want = keywords.iter().any(|k| lower.contains(k));
        assert_eq!(set.matches(&domain), want, "关键词查询 {domain}");
    }
}
