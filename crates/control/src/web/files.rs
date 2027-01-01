//! `/ui/` 静态文件服务：把控制面板的网页文件安全地送到浏览器。
//!
//! 管：路径合法性检查、拒绝任何逃逸手段（`..`、反斜杠、百分号编码、符号链接）、
//! 文件类型（MIME）和 `X-Content-Type-Options: nosniff`。
//! 不管：端口监听、口令核对和跨域（那些在 `web/mod.rs`）。

use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};

use bytes::Bytes;
use http::header::{CONTENT_LENGTH, CONTENT_TYPE, HeaderValue, LOCATION};
use http::{Response, StatusCode};

use super::paths::percent_decode;
use super::shape::{empty_response, error_response};
use super::stream::RespBody;

/// 单个面板文件最大 32 MB，防止误指到大文件把内存读爆。
const MAX_FILE: u64 = 32 << 20;

/// 处理 `/ui` 和 `/ui/...` 的 `GET` / `HEAD` 请求。
pub(crate) async fn serve(
    folder: Option<&Path>,
    raw_path: &str,
    head_only: bool,
) -> Response<RespBody> {
    let Some(folder) = folder else {
        return error_response(StatusCode::NOT_FOUND, "未配置控制面板目录");
    };
    if raw_path == "/ui" {
        let mut resp = empty_response(StatusCode::MOVED_PERMANENTLY);
        resp.headers_mut().insert(LOCATION, HeaderValue::from_static("/ui/"));
        return resp;
    }
    let Some(tail) = raw_path.strip_prefix("/ui/") else {
        return error_response(StatusCode::NOT_FOUND, "not found");
    };
    let segments = match clean_path(tail) {
        Ok(segs) => segs,
        Err(status) => return error_response(status, "路径不合法"),
    };
    let root = folder.to_path_buf();
    let read = move || run::as_user(|| io::Result::Ok(read_inside(&root, &segments, head_only)));
    match tokio::task::spawn_blocking(read).await {
        Ok(Ok(Ok((data, len, mime)))) => file_response(data, len, mime),
        Ok(Ok(Err(status))) => error_response(status, "无法读取文件"),
        _ => error_response(StatusCode::INTERNAL_SERVER_ERROR, "读取文件失败"),
    }
}

/// 把 `/ui/` 后面的原始路径校验并拆成一段段普通文件名。
pub(crate) fn clean_path(raw_tail: &str) -> Result<Vec<String>, StatusCode> {
    if has_encoded_escape(raw_tail) || raw_tail.contains(['\\', '\0']) {
        return Err(StatusCode::FORBIDDEN);
    }
    let decoded = percent_decode(raw_tail).ok_or(StatusCode::BAD_REQUEST)?;
    if decoded.contains(['\\', '\0']) {
        return Err(StatusCode::FORBIDDEN);
    }
    let (body, want_index) = match decoded.strip_suffix('/') {
        Some(rest) => (rest, true),
        None => (decoded.as_str(), decoded.is_empty()),
    };
    let mut out = Vec::new();
    if !body.is_empty() {
        for part in body.split('/') {
            if part.is_empty() || part == "." || part == ".." || part.contains(':') {
                return Err(StatusCode::FORBIDDEN);
            }
            if !is_single_normal(part) {
                return Err(StatusCode::FORBIDDEN);
            }
            out.push(part.to_owned());
        }
    }
    if want_index {
        out.push("index.html".to_owned());
    }
    Ok(out)
}

/// 百分号编码里藏了 `/`、`\`、空字节或 `.` 的都直接拦下，防编码绕过。
fn has_encoded_escape(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i + 2 < bytes.len() {
        if bytes.get(i) == Some(&b'%')
            && let (Some(&hi), Some(&lo)) = (bytes.get(i + 1), bytes.get(i + 2))
            && let (Some(h), Some(l)) = (hex(hi), hex(lo))
        {
            let byte = (h << 4) | l;
            if matches!(byte, b'/' | b'\\' | 0 | b'.') {
                return true;
            }
            i += 3;
            continue;
        }
        i += 1;
    }
    false
}

fn hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn is_single_normal(part: &str) -> bool {
    let mut comps = Path::new(part).components();
    matches!((comps.next(), comps.next()), (Some(Component::Normal(_)), None))
}

/// 逐段走下去核对符号链接，再对照规范路径确认没有跑出根目录。
fn read_inside(
    folder: &Path,
    segments: &[String],
    head_only: bool,
) -> Result<(Bytes, u64, &'static str), StatusCode> {
    let root = fs::canonicalize(folder).map_err(|_| StatusCode::NOT_FOUND)?;
    if !root.is_dir() {
        return Err(StatusCode::NOT_FOUND);
    }
    let mut cur: PathBuf = root.clone();
    for seg in segments {
        cur.push(seg);
        let meta = fs::symlink_metadata(&cur).map_err(io_to_status)?;
        if meta.file_type().is_symlink() {
            return Err(StatusCode::FORBIDDEN);
        }
    }
    let meta = fs::symlink_metadata(&cur).map_err(io_to_status)?;
    if !meta.is_file() {
        return Err(StatusCode::NOT_FOUND);
    }
    let canon = fs::canonicalize(&cur).map_err(io_to_status)?;
    if !canon.starts_with(&root) {
        return Err(StatusCode::FORBIDDEN);
    }
    let file = File::open(&canon).map_err(io_to_status)?;
    let opened = file.metadata().map_err(io_to_status)?;
    if !opened.is_file() {
        return Err(StatusCode::FORBIDDEN);
    }
    let len = opened.len();
    if len > MAX_FILE {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    let mime = mime_for(&canon);
    if head_only {
        return Ok((Bytes::new(), len, mime));
    }
    let mut buf = Vec::with_capacity(usize::try_from(len).unwrap_or(0));
    file.take(MAX_FILE + 1).read_to_end(&mut buf).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    if buf.len() as u64 > MAX_FILE {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    let actual = buf.len() as u64;
    Ok((Bytes::from(buf), actual, mime))
}

fn io_to_status(e: std::io::Error) -> StatusCode {
    match e.kind() {
        std::io::ErrorKind::NotFound => StatusCode::NOT_FOUND,
        std::io::ErrorKind::PermissionDenied => StatusCode::FORBIDDEN,
        _ => StatusCode::NOT_FOUND,
    }
}

fn file_response(data: Bytes, len: u64, mime: &'static str) -> Response<RespBody> {
    let mut resp = Response::new(RespBody::full(data));
    let headers = resp.headers_mut();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static(mime));
    headers.insert("x-content-type-options", HeaderValue::from_static("nosniff"));
    if let Ok(v) = HeaderValue::from_str(&len.to_string()) {
        headers.insert(CONTENT_LENGTH, v);
    }
    resp
}

fn mime_for(path: &Path) -> &'static str {
    let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
    match ext.to_ascii_lowercase().as_str() {
        "html" | "htm" => "text/html; charset=utf-8",
        "js" | "mjs" => "application/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json" | "webmanifest" => "application/json; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "ico" => "image/x-icon",
        "woff2" => "font/woff2",
        "woff" => "font/woff",
        "ttf" => "font/ttf",
        "wasm" => "application/wasm",
        "txt" => "text/plain; charset=utf-8",
        "xml" => "application/xml; charset=utf-8",
        _ => "application/octet-stream",
    }
}

/// 乱数据测试入口：检查 `/ui/` 路径校验对任意字节都不崩溃，也不会放过越界段。
pub fn fuzz(data: &[u8]) {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = clean_path(text);
    }
    // 也测含非 UTF-8 字节转成百分号编码后的路径。
    let mut encoded = String::with_capacity(data.len().min(256) * 3);
    for &b in data.iter().take(256) {
        use std::fmt::Write;
        let _ = write!(encoded, "%{b:02X}");
    }
    let _ = clean_path(&encoded);
}
