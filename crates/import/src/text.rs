//! 文字清洗、编码解码与常用字段校验。
//!
//! 管：BOM 和控制字符处理、宽松 base64 解码、百分号解码、十六进制指纹校验、
//! 带宽文字解析、SHA-256 摘要，以及不含敏感内容的报错辅助。
//! 不管：YAML/JSON 结构解析、具体协议语义。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use model::{Host, Net};
use sha2::{Digest, Sha256};

/// 去掉开头的 UTF-8 BOM。
pub(crate) fn strip_bom(text: &str) -> &str {
    text.strip_prefix('\u{FEFF}').unwrap_or(text)
}

/// 去掉控制字符，保证名字里不混进换行或不可见字符。
pub(crate) fn clean_name(raw: &str) -> String {
    raw.chars().filter(|c| !c.is_control()).collect::<String>().trim().to_string()
}

/// 宽松解码 base64：同时认标准字母表（+/）和网址字母表（-_），有无补位 `=` 都认，
/// 中间的空格和换行自动跳过。`max_out` 先拦住，防超大内存分配。
pub(crate) fn decode_base64(input: &str, max_out: usize) -> Option<Vec<u8>> {
    let mut digits = Vec::new();
    let mut seen_pad = false;
    for b in input.bytes() {
        if b.is_ascii_whitespace() {
            continue;
        }
        if b == b'=' {
            seen_pad = true;
            continue;
        }
        if seen_pad {
            return None;
        }
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        };
        if digits.len() / 4 * 3 > max_out {
            return None;
        }
        digits.push(val);
    }
    if digits.is_empty() || digits.len() % 4 == 1 {
        return None;
    }
    let out_len = digits.len() / 4 * 3
        + match digits.len() % 4 {
            2 => 1,
            3 => 2,
            _ => 0,
        };
    if out_len > max_out {
        return None;
    }
    let mut out = Vec::with_capacity(out_len);
    let (chunks, rem) = digits.as_chunks::<4>();
    for &[a, b, c, d] in chunks {
        let v = (u32::from(a) << 18) | (u32::from(b) << 12) | (u32::from(c) << 6) | u32::from(d);
        out.push(((v >> 16) & 0xff) as u8);
        out.push(((v >> 8) & 0xff) as u8);
        out.push((v & 0xff) as u8);
    }
    match rem {
        [a, b] => {
            let v = (u32::from(*a) << 18) | (u32::from(*b) << 12);
            out.push(((v >> 16) & 0xff) as u8);
        }
        [a, b, c] => {
            let v = (u32::from(*a) << 18) | (u32::from(*b) << 12) | (u32::from(*c) << 6);
            out.push(((v >> 16) & 0xff) as u8);
            out.push(((v >> 8) & 0xff) as u8);
        }
        _ => {}
    }
    Some(out)
}

/// 编成不带补位的 base64url（RFC 4648 第 5 节），给 REALITY 公钥规整格式用。
pub(crate) fn encode_base64url_nopad(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    let (chunks, rem) = bytes.as_chunks::<3>();
    for &[a, b, c] in chunks {
        let v = (u32::from(a) << 16) | (u32::from(b) << 8) | u32::from(c);
        for shift in [18, 12, 6, 0] {
            if let Some(&ch) = TABLE.get(((v >> shift) & 0x3f) as usize) {
                out.push(char::from(ch));
            }
        }
    }
    match rem {
        [a] => {
            let v = u32::from(*a) << 16;
            for shift in [18, 12] {
                if let Some(&ch) = TABLE.get(((v >> shift) & 0x3f) as usize) {
                    out.push(char::from(ch));
                }
            }
        }
        [a, b] => {
            let v = (u32::from(*a) << 16) | (u32::from(*b) << 8);
            for shift in [18, 12, 6] {
                if let Some(&ch) = TABLE.get(((v >> shift) & 0x3f) as usize) {
                    out.push(char::from(ch));
                }
            }
        }
        _ => {}
    }
    out
}

/// 编成带补位的标准 base64，给 WireGuard 密钥规整格式用。
pub(crate) fn encode_base64_std(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    let (chunks, rem) = bytes.as_chunks::<3>();
    for &[a, b, c] in chunks {
        let v = (u32::from(a) << 16) | (u32::from(b) << 8) | u32::from(c);
        for shift in [18, 12, 6, 0] {
            if let Some(&ch) = TABLE.get(((v >> shift) & 0x3f) as usize) {
                out.push(char::from(ch));
            }
        }
    }
    match rem {
        [a] => {
            let v = u32::from(*a) << 16;
            for shift in [18, 12] {
                if let Some(&ch) = TABLE.get(((v >> shift) & 0x3f) as usize) {
                    out.push(char::from(ch));
                }
            }
            out.push_str("==");
        }
        [a, b] => {
            let v = (u32::from(*a) << 16) | (u32::from(*b) << 8);
            for shift in [18, 12, 6] {
                if let Some(&ch) = TABLE.get(((v >> shift) & 0x3f) as usize) {
                    out.push(char::from(ch));
                }
            }
            out.push('=');
        }
        _ => {}
    }
    out
}

/// 按 RFC 3986 做百分号解码；遇到不合法的 `%` 保留原字节，最后按 UTF-8 宽松恢复。
pub(crate) fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        if b == b'%'
            && let (Some(&hi), Some(&lo)) = (bytes.get(i + 1), bytes.get(i + 2))
            && let (Some(h), Some(l)) = (hex_nibble(hi), hex_nibble(lo))
        {
            out.push((h << 4) | l);
            i += 3;
            continue;
        }
        out.push(b);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// 算 SHA-256 的前 16 位十六进制小写文字（即前 8 字节），用来给规则集缓存文件命名。
pub(crate) fn sha256_hex16(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut out = String::with_capacity(16);
    for b in digest.iter().take(8) {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// 读 64 位十六进制 SHA-256 证书指纹，兼容带冒号和 `sha256/` 前缀的写法。
pub(crate) fn parse_pin_sha256(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let body = trimmed
        .strip_prefix("sha256/")
        .or_else(|| trimmed.strip_prefix("SHA256/"))
        .or_else(|| trimmed.strip_prefix("sha256:"))
        .or_else(|| trimmed.strip_prefix("SHA256:"))
        .unwrap_or(trimmed);
    let cleaned: String = body
        .chars()
        .filter(|c| !matches!(c, ':' | ' ' | '\t'))
        .map(|c| c.to_ascii_lowercase())
        .collect();
    (cleaned.len() == 64 && cleaned.bytes().all(|b| b.is_ascii_hexdigit())).then_some(cleaned)
}

/// 判断是不是常见的浏览器握手指纹名字（不是证书 SHA-256 指纹）。
pub(crate) fn is_utls_name(text: &str) -> bool {
    matches!(
        text.trim().to_ascii_lowercase().as_str(),
        "chrome"
            | "firefox"
            | "safari"
            | "ios"
            | "android"
            | "edge"
            | "360"
            | "qq"
            | "random"
            | "randomized"
            | "none"
    )
}

/// 校验并规整 UUID（支持 8-4-4-4-12 和 32 位无连字符写法）。
pub(crate) fn parse_uuid(raw: &str) -> Option<String> {
    let t = raw.trim();
    let hex_only: String = if t.contains('-') {
        let lens: Vec<usize> = t.split('-').map(str::len).collect();
        if lens != [8, 4, 4, 4, 12] {
            return None;
        }
        t.chars().filter(|c| *c != '-').collect()
    } else {
        t.to_string()
    };
    if hex_only.len() != 32 || !hex_only.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let lower = hex_only.to_ascii_lowercase();
    let mut out = String::with_capacity(36);
    for (idx, ch) in lower.chars().enumerate() {
        if matches!(idx, 8 | 12 | 16 | 20) {
            out.push('-');
        }
        out.push(ch);
    }
    Some(out)
}

/// 校验 32 字节密钥并编成不带补位的 base64url（REALITY 公钥用）。
pub(crate) fn normalize_key32_url(raw: &str) -> Option<String> {
    let bytes = decode_base64(raw.trim(), 64)?;
    (bytes.len() == 32).then(|| encode_base64url_nopad(&bytes))
}

/// 校验 32 字节密钥并编成标准 base64（WireGuard 密钥用）。
pub(crate) fn normalize_key32_std(raw: &str) -> Option<String> {
    let bytes = decode_base64(raw.trim(), 64)?;
    (bytes.len() == 32).then(|| encode_base64_std(&bytes))
}

/// 校验 REALITY `short_id`：最多 16 个十六进制字符（偶数位，奇数位也能被前面补 0 吗？按 Xray 规矩最多 16 位十六进制）。
pub(crate) fn normalize_short_id(raw: &str) -> Option<String> {
    let t = raw.trim();
    if t.is_empty() {
        return Some(String::new());
    }
    if t.len() > 16 || !t.len().is_multiple_of(2) || !t.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some(t.to_ascii_lowercase())
}

/// 把服务器地址规整成 `Host::parse` 一定认得出的样子。
pub(crate) fn normalize_host(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let host = Host::parse(trimmed).ok()?;
    Some(match host {
        Host::Name(name) => name.to_string(),
        Host::V4(ip) => ip.to_string(),
        Host::V6(ip) => ip.to_string(),
    })
}

/// 检查这个主机名是不是可核对证书的域名（而不是裸 IP）。
pub(crate) fn is_domain_host(raw: &str) -> bool {
    matches!(Host::parse(raw.trim()), Ok(Host::Name(_)))
}

/// 读一段 CIDR；如果只写了单个 IP，自动补上 `/32` 或 `/128`。
pub(crate) fn normalize_cidr(raw: &str) -> Option<String> {
    let t = raw.trim();
    if let Ok(net) = Net::parse(t) {
        return Some(net.to_string());
    }
    if let Ok(ip) = t.parse::<Ipv4Addr>() {
        return Some(format!("{ip}/32"));
    }
    if let Ok(ip) = t.parse::<Ipv6Addr>() {
        return Some(format!("{ip}/128"));
    }
    None
}

/// `IP-SUFFIX` 的写法，如 `0.0.0.8/8`：看的是末尾几位，所以地址要原样留着，不能当网段去掉末尾。
pub(crate) fn normalize_tail(raw: &str) -> Option<String> {
    let (ip, bits) = raw.trim().split_once('/')?;
    let ip: IpAddr = ip.parse().ok()?;
    let bits: u8 = bits.parse().ok()?;
    (bits <= if ip.is_ipv4() { 32 } else { 128 }).then(|| format!("{ip}/{bits}"))
}

/// 校验是不是裸 IP 地址（IPv6 可以带方括号）。
pub(crate) fn is_ip_literal(raw: &str) -> bool {
    let t = raw.trim();
    let bare = t.strip_prefix('[').and_then(|s| s.strip_suffix(']')).unwrap_or(t);
    bare.parse::<IpAddr>().is_ok()
}

/// 把 Clash 里带单位的带宽文字（如 `"30 Mbps"`、`"1 Gbps"`、`"500 kbps"`、`"10 MBps"`）换算成整数 Mbps。
pub(crate) fn parse_mbps(raw: &str) -> Option<u32> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    let split = s.find(|c: char| !c.is_ascii_digit() && c != '.').unwrap_or(s.len());
    let (num_part, unit_part) = s.split_at_checked(split)?;
    let value: f64 = num_part.trim().parse().ok()?;
    if !value.is_finite() || value < 0.0 {
        return None;
    }
    let unit = unit_part.trim();
    let mbps = match unit {
        "" | "mbps" | "Mbps" | "MBPS" | "m" | "M" => value,
        "gbps" | "Gbps" | "GBPS" | "g" | "G" => value * 1000.0,
        "kbps" | "Kbps" | "KBPS" | "k" | "K" => value / 1000.0,
        "bps" | "Bps" => value / 1_000_000.0,
        "MBps" | "MB/s" | "mBps" => value * 8.0,
        "GBps" | "GB/s" => value * 8000.0,
        "KBps" | "KB/s" => value * 8.0 / 1000.0,
        _ => return None,
    };
    if mbps > f64::from(u32::MAX) {
        return Some(u32::MAX);
    }
    Some(mbps.round() as u32)
}

/// 规整 Hysteria2 跳端口列表，把 Clash 的 `/` 统一换成 `hy2` 认的 `,`，顺便校验每段都合法。
pub(crate) fn normalize_hy2_ports(raw: &str) -> Option<(String, u16)> {
    let mut parts = Vec::new();
    let mut first_port = None;
    for piece in raw.split([',', '/']) {
        let p = piece.trim();
        if p.is_empty() {
            return None;
        }
        let (from_s, to_s) = p.split_once('-').unwrap_or((p, p));
        let from: u16 = from_s.trim().parse().ok().filter(|n| *n > 0)?;
        let to: u16 = to_s.trim().parse().ok().filter(|n| *n > 0)?;
        if from > to {
            return None;
        }
        if first_port.is_none() {
            first_port = Some(from);
        }
        if from == to {
            parts.push(from.to_string());
        } else {
            parts.push(format!("{from}-{to}"));
        }
    }
    Some((parts.join(","), first_port?))
}

/// 拆分 `主机:端口`，支持 IPv6 带方括号；端口可选。
pub(crate) fn split_host_port(authority: &str) -> Option<(&str, Option<u16>)> {
    let trimmed = authority.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        if after.is_empty() {
            return Some((host, None));
        }
        let port_str = after.strip_prefix(':')?;
        let port = port_str.parse::<u16>().ok().filter(|p| *p > 0)?;
        return Some((host, Some(port)));
    }
    if let Some((host, port_str)) = trimmed.rsplit_once(':')
        && !host.contains(':')
    {
        let port = port_str.parse::<u16>().ok().filter(|p| *p > 0)?;
        return Some((host, Some(port)));
    }
    Some((trimmed, None))
}

/// 拆分 `主机:端口或端口段`（专门给 `hy2://` 用，端口部分可能是 `20000-30000,443`）。
pub(crate) fn split_host_port_raw(authority: &str) -> Option<(&str, Option<&str>)> {
    let trimmed = authority.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        if after.is_empty() {
            return Some((host, None));
        }
        let port_part = after.strip_prefix(':')?;
        return Some((host, Some(port_part)));
    }
    if let Some((host, port_part)) = trimmed.rsplit_once(':')
        && !host.contains(':')
    {
        return Some((host, Some(port_part)));
    }
    Some((trimmed, None))
}

/// 把 URL 的查询串拆成 `(键, 值)` 列表，做百分号解码。
pub(crate) fn parse_query(query: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        out.push((percent_decode(k), percent_decode(v)));
    }
    out
}

/// 清理外部给的短标签（比如未知协议名），避免把恶意长文或地址带进说明。
pub(crate) fn safe_tag(raw: &str) -> Option<String> {
    let t = raw.trim();
    if t.is_empty() || t.len() > 24 {
        return None;
    }
    if t.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'+')) {
        Some(t.to_string())
    } else {
        None
    }
}
