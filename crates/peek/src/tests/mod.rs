//! 测试公共辅助函数：十六进制解码、前缀单调性检查、样本加载与报文构造。
//!
//! 管：各子测试模块共用的构造器和断言。
//! 不管：具体协议的测试用例（见 `tls_http`、`quic_rfc`、`quic_cases`）。

mod quic_cases;
mod quic_rfc;
mod tls_http;

use std::path::Path;

use hello::wire::Put;
use model::Host;

use crate::{Peek, stream};

pub(super) fn host(name: &str) -> Host {
    Host::parse(name).unwrap()
}

pub(super) fn hex(text: &str) -> Vec<u8> {
    let clean: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    assert!(clean.len().is_multiple_of(2));
    clean
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            let s = std::str::from_utf8(pair).unwrap();
            u8::from_str_radix(s, 16).unwrap()
        })
        .collect()
}

/// 读取 `hello/` 里录下来的真浏览器握手样本（动态找 `*.sample`，不把版本号写进代码）。
pub(super) fn recorded_browser_record() -> Vec<u8> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../hello");
    let path = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|p| p.extension().is_some_and(|e| e == "sample"))
        .expect("hello/ 下应有录下来的浏览器样本");
    std::fs::read(path).unwrap()
}

/// 把一条完整的 ClientHello 握手消息按 `chunk` 字节切成若干条 TLS 记录。
pub(super) fn split_tls_records(message: &[u8], chunk: usize) -> Vec<u8> {
    let mut out = Vec::new();
    for piece in message.chunks(chunk) {
        out.bytes(&[22, 3, 1]);
        out.sized(2, |v| v.bytes(piece));
    }
    out
}

/// 构造一条最小合法的 TLS ClientHello 握手消息（不含 5 字节记录头），可自定义扩展列表。
pub(super) fn make_client_hello(extensions: &[u8]) -> Vec<u8> {
    let mut msg = Vec::new();
    msg.u8(1);
    msg.sized(3, |body| {
        body.u16(0x0303);
        body.bytes(&[0x42; 32]);
        body.sized(1, |_| {});
        body.sized(2, |c| c.u16(0x1301));
        body.sized(1, |c| c.u8(0));
        if !extensions.is_empty() {
            body.sized(2, |e| e.bytes(extensions));
        }
    });
    msg
}

/// 构造一条 SNI 扩展（RFC 6066 第 3 节）。
pub(super) fn sni_ext(names: &[(u8, &[u8])]) -> Vec<u8> {
    let mut ext = Vec::new();
    ext.u16(0);
    ext.sized(2, |body| {
        body.sized(2, |list| {
            for &(kind, value) in names {
                list.u8(kind);
                list.sized(2, |v| v.bytes(value));
            }
        });
    });
    ext
}

/// 把 `data` 的每一个前缀 `0..=data.len()` 逐字节喂给 `stream`，验证单调性：
/// `Name` 之后不能变， `Nothing` 之后绝不能再变成 `Name` 或 `More`。
pub(super) fn assert_prefix_monotonic(data: &[u8], expected: Peek) {
    let mut committed: Option<Peek> = None;
    for len in 0..=data.len() {
        let got = stream(&data[..len]);
        match &committed {
            None => match &got {
                Peek::More => {}
                Peek::Name(_) | Peek::Nothing => committed = Some(got),
            },
            Some(prev) => {
                assert_eq!(
                    &got, prev,
                    "前缀长度 {len} 破坏单调性：之前已确定 {prev:?}，现在变成 {got:?}"
                );
            }
        }
    }
    assert_eq!(stream(data), expected);
}
