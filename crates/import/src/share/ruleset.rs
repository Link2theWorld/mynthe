//! 规则集展开（`dump_set`）：把 YAML / 纯文本规则集解成逐行文字并识别种类。
//!
//! 管：识别 `mrs` 二进制格式并明确报不支持、手写按行读取 YAML `payload:` 列表和纯文本、
//! 以及在 `kind` 为空时自动判断 `domain` / `ipcidr` / `classical`。
//! 不管：解开 `mrs`（那部分在 `route`，分块方向不允许 `import` 依赖 `route`）。

use std::net::IpAddr;

use model::Net;

use crate::ImportError;
use crate::text::strip_bom;

/// 规则集文件最大 64 MB，与 `route` 的上限一致。
const MAX_SET_BYTES: usize = 64 << 20;
/// Zstandard 帧魔数（RFC 8878 第 3.1.1 节），压缩后的 `.mrs` 文件以此开头。
const ZSTD_MAGIC: [u8; 4] = [0x28, 0xB5, 0x2F, 0xFD];
/// 解压后的 `.mrs` 文件头魔数。
const MRS_MAGIC: &[u8] = b"MRS\x01";

/// 把规则集展开成 `(种类, 逐行文字)`。
pub(crate) fn dump_set(data: &[u8], kind: &str) -> Result<(String, String), ImportError> {
    if data.len() > MAX_SET_BYTES {
        return Err(ImportError::TooBig);
    }
    if data.is_empty() {
        return Err(ImportError::Empty);
    }
    if data.starts_with(&ZSTD_MAGIC) || data.starts_with(MRS_MAGIC) {
        return Err(ImportError::Unsupported("mrs 规则集解包需要由 route 处理"));
    }

    let explicit_kind = match kind.trim().to_ascii_lowercase().as_str() {
        "" => None,
        "domain" => Some("domain"),
        "ipcidr" => Some("ipcidr"),
        "classical" => Some("classical"),
        _ => return Err(ImportError::Unsupported("不支持这种规则集种类")),
    };

    let raw = std::str::from_utf8(data).map_err(|_| ImportError::Unknown)?;
    let text = strip_bom(raw);
    let items = if looks_like_yaml_payload(text) {
        parse_yaml_payload(text)?
    } else {
        parse_text_lines(text)
    };
    if items.is_empty() {
        return Err(ImportError::Empty);
    }

    let resolved_kind = match explicit_kind {
        Some(k) => k,
        None => detect_kind(&items).ok_or(ImportError::Unknown)?,
    };
    Ok((resolved_kind.to_string(), items.join("\n")))
}

/// 看第一条非空非注释行是不是 `payload:` 开头，避免把纯文本规则集误按 YAML 处理。
fn looks_like_yaml_payload(text: &str) -> bool {
    for raw in text.lines() {
        let trimmed = raw.trim_end_matches('\r').trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed == "---" || trimmed == "..." {
            continue;
        }
        return match_payload_header(trimmed).is_some();
    }
    false
}

fn match_payload_header(trimmed: &str) -> Option<&str> {
    let rest = trimmed.strip_prefix("payload")?;
    rest.trim_start().strip_prefix(':')
}

fn parse_text_lines(text: &str) -> Vec<String> {
    let mut items = Vec::new();
    for raw in text.lines() {
        let line = raw.trim_end_matches('\r').trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        items.push(line.to_string());
    }
    items
}

/// 手写按行读 `payload:` 列表：省内存、快，支持单双引号、转义、行内注释和方括号流式列表。
fn parse_yaml_payload(text: &str) -> Result<Vec<String>, ImportError> {
    let mut items = Vec::new();
    let mut in_payload = false;
    let mut found_payload = false;

    for (idx, raw) in text.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw.trim_end_matches('\r');
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed == "---" || trimmed == "..." {
            continue;
        }
        if !in_payload {
            if let Some(after) = match_payload_header(trimmed) {
                found_payload = true;
                let after = strip_unquoted_comment(after).trim();
                if let Some(flow) = after.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
                    parse_flow_list(flow, line_no, &mut items)?;
                    break;
                }
                if !after.is_empty() {
                    return Err(ImportError::Syntax { line: line_no });
                }
                in_payload = true;
            }
            continue;
        }
        let indent = line.bytes().take_while(|b| *b == b' ' || *b == b'\t').count();
        if indent == 0 && !trimmed.starts_with('-') {
            break;
        }
        let Some(rest) = strip_yaml_dash(trimmed) else {
            return Err(ImportError::Syntax { line: line_no });
        };
        if let Some(val) = parse_yaml_scalar(rest)
            && !val.is_empty()
        {
            items.push(val);
        }
    }
    if !found_payload {
        return Err(ImportError::Unknown);
    }
    Ok(items)
}

fn strip_yaml_dash(trimmed: &str) -> Option<&str> {
    let rest = trimmed.strip_prefix('-')?;
    if rest.is_empty() {
        return Some("");
    }
    let first = rest.as_bytes().first().copied()?;
    (first == b' ' || first == b'\t').then(|| rest.trim_start())
}

fn parse_flow_list(flow: &str, line_no: usize, items: &mut Vec<String>) -> Result<(), ImportError> {
    if flow.trim().is_empty() {
        return Ok(());
    }
    for part in split_flow_commas(flow) {
        let piece = part.trim();
        if piece.is_empty() {
            continue;
        }
        let val = parse_yaml_scalar(piece).ok_or(ImportError::Syntax { line: line_no })?;
        if !val.is_empty() {
            items.push(val);
        }
    }
    Ok(())
}

fn split_flow_commas(flow: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut start = 0usize;
    for (idx, ch) in flow.char_indices() {
        match quote {
            Some('"') => {
                if escaped {
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                } else if ch == '"' {
                    quote = None;
                }
            }
            Some('\'') => {
                if ch == '\'' {
                    quote = None;
                }
            }
            _ => match ch {
                '"' | '\'' => quote = Some(ch),
                ',' => {
                    if let Some(piece) = flow.get(start..idx) {
                        out.push(piece);
                    }
                    start = idx + 1;
                }
                _ => {}
            },
        }
    }
    if let Some(piece) = flow.get(start..) {
        out.push(piece);
    }
    out
}

fn parse_yaml_scalar(raw: &str) -> Option<String> {
    let s = raw.trim_start();
    if let Some(rest) = s.strip_prefix('\'') {
        return parse_single_quoted(rest);
    }
    if let Some(rest) = s.strip_prefix('"') {
        return parse_double_quoted(rest);
    }
    let clean = strip_unquoted_comment(s).trim();
    (!clean.is_empty()).then(|| clean.to_string())
}

fn parse_single_quoted(rest: &str) -> Option<String> {
    let mut out = String::new();
    let mut chars = rest.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\'' {
            if chars.peek() == Some(&'\'') {
                chars.next();
                out.push('\'');
            } else {
                let tail: String = chars.collect();
                let tail = tail.trim();
                return (tail.is_empty() || tail.starts_with('#')).then_some(out);
            }
        } else {
            out.push(ch);
        }
    }
    None
}

fn parse_double_quoted(rest: &str) -> Option<String> {
    let mut out = String::new();
    let mut chars = rest.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '"' => {
                let tail = chars.as_str().trim();
                return (tail.is_empty() || tail.starts_with('#')).then_some(out);
            }
            '\\' => match chars.next()? {
                '\\' => out.push('\\'),
                '"' => out.push('"'),
                '/' => out.push('/'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                '0' => out.push('\0'),
                other => out.push(other),
            },
            other => out.push(other),
        }
    }
    None
}

fn strip_unquoted_comment(s: &str) -> &str {
    let mut prev_space = true;
    for (idx, ch) in s.char_indices() {
        if ch == '#' && prev_space {
            return s.get(..idx).unwrap_or("");
        }
        prev_space = ch == ' ' || ch == '\t';
    }
    s
}

/// 根据内容特征猜测规则集种类：`classical` 含逗号规则头，`ipcidr` 是网段或地址，`domain` 是域名写法。
fn detect_kind(items: &[String]) -> Option<&'static str> {
    let mut classical = 0usize;
    let mut ipcidr = 0usize;
    let mut domain = 0usize;

    for item in items {
        if looks_classical(item) {
            classical += 1;
        } else if Net::parse(item).is_ok() || item.parse::<IpAddr>().is_ok() {
            ipcidr += 1;
        } else if looks_domain(item) {
            domain += 1;
        }
    }

    if classical > 0 {
        Some("classical")
    } else if ipcidr > 0 && domain == 0 {
        Some("ipcidr")
    } else if domain > 0 && ipcidr == 0 {
        Some("domain")
    } else if ipcidr > domain {
        Some("ipcidr")
    } else if domain > 0 {
        Some("domain")
    } else {
        None
    }
}

fn looks_classical(item: &str) -> bool {
    let Some((head, tail)) = item.split_once(',') else { return false };
    let h = head.trim();
    !h.is_empty()
        && !tail.trim().is_empty()
        && h.bytes().all(|b| b.is_ascii_alphabetic() || matches!(b, b'-' | b'6'))
}

fn looks_domain(item: &str) -> bool {
    if item.is_empty()
        || item.contains(',')
        || item.contains('/')
        || item.contains(':')
        || item.bytes().any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return false;
    }
    let body = item.strip_prefix("+.").or_else(|| item.strip_prefix('.')).unwrap_or(item);
    !body.is_empty()
        && body.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'*' | b'_'))
}
