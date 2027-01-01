//! 看程序先说的那几句话，认出它要去哪个域名。
//!
//! 有的程序自己带着地址来连，我们只看得到地址。这时从它头几个字节里认域名，好套用写着域名的规则。
//! 管：TLS、HTTP/1、QUIC 三种开场白。
//! 不管：什么时候看、认出来以后怎么用（在 `run`）。认出来的名字是程序自己说的，只能拿来挑规则，
//! 不能当成它真的连到了那里。

mod http;
mod quic;
#[cfg(test)]
mod tests;
mod tls;

pub use hello::Fuzz;
use model::Host;

pub use quic::Datagrams;

/// 乱数据测试入口。
pub const FUZZ: &[Fuzz] = &[
    ("peek_stream", fuzz_stream),
    ("peek_datagrams", quic::fuzz_datagrams),
    ("peek_quic_frames", quic::fuzz_frames),
];

/// 最多看多少字节。再长的一律当认不出来。
pub const ENOUGH: usize = 16 << 10;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Peek {
    /// 认出来了。一定是域名，不会是地址。
    Name(Host),
    /// 像是认得的开场白，还没说完。
    More,
    /// 不认识，或者它没说。不用再看了。
    Nothing,
}

/// TCP 连接上程序先发的内容，从头开始的全部。
pub fn stream(seen: &[u8]) -> Peek {
    let Some(&first) = seen.first() else {
        return Peek::More;
    };
    let window = seen.get(..ENOUGH).unwrap_or(seen);
    let result =
        if first == tls::HANDSHAKE_RECORD { tls::peek(window) } else { http::peek(window) };
    // 超过上限仍然没说完就放弃；之前已经确定的结果不会因为后续字节变长而推翻。
    if matches!(result, Peek::More) && seen.len() >= ENOUGH { Peek::Nothing } else { result }
}

/// 只收合法域名，字面量 IP 一律拒掉。
pub(crate) fn domain(text: &str) -> Option<Host> {
    match Host::parse(text).ok()? {
        host @ Host::Name(_) => Some(host),
        Host::V4(_) | Host::V6(_) => None,
    }
}

fn fuzz_stream(data: &[u8]) {
    let _ = stream(data);
}
