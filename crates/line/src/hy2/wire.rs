//! HY2 自己的报文：一条连接的请求和回应、数据报。
//!
//! 格式见 https://v2.hysteria.network/docs/developers/Protocol/ ，数字都用 QUIC 的变长整数
//!（RFC 9000 第 16 节）。各种长度上限和官方程序一样。

use hello::wire::{Put, Reader};
use model::Dest;

use crate::LineError;

pub use three::wire::{number, put_number, put_sized, sized};

/// 开一条连接的请求，帧编号由协议说明规定。
const CONNECT: u64 = 0x401;
const MAX_ADDRESS: usize = 2048;
const MAX_MESSAGE: usize = 2048;
const MAX_PADDING: usize = 4096;

/// 随机长短的一段字母，让每次的报文不一样长。
pub fn padding(least: u16, below: u16) -> Result<Vec<u8>, LineError> {
    let mut len = [0; 2];
    hello::random(&mut len)?;
    let mut out = vec![0; usize::from(least + u16::from_be_bytes(len) % (below - least))];
    hello::random(&mut out)?;
    out.iter_mut().for_each(|b| *b = b'a' + *b % 26);
    Ok(out)
}

pub fn request(to: &Dest) -> Result<Vec<u8>, LineError> {
    let padding = padding(64, 512)?;
    let mut out = Vec::with_capacity(padding.len() + 300);
    put_number(&mut out, CONNECT);
    put_sized(&mut out, to.to_string().as_bytes());
    put_sized(&mut out, &padding);
    Ok(out)
}

/// 服务器对请求的回应。`size` 是它占了多少字节，后面就是目标发来的内容。
#[derive(Debug, PartialEq)]
pub struct Reply {
    pub ok: bool,
    pub size: usize,
}

/// 还没收全时是 `Ok(None)`。每段的长度都有上限，所以调用的人不会越攒越多。
pub fn reply(data: &[u8]) -> Result<Option<Reply>, LineError> {
    let mut r = Reader::new(data);
    let Some(status) = r.u8() else { return Ok(None) };
    for most in [MAX_MESSAGE, MAX_PADDING] {
        let Some(len) = number(&mut r) else { return Ok(None) };
        let len = usize::try_from(len).ok().filter(|n| *n <= most);
        let len = len.ok_or(LineError::Protocol("回应太长"))?;
        if r.take(len).is_none() {
            return Ok(None);
        }
    }
    Ok(Some(Reply { ok: status == 0, size: data.len() - r.rest().len() }))
}

/// 一个数据报，或者它的一片。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Packet<'a> {
    pub session: u32,
    /// 同一个包的几片编号相同。
    pub id: u16,
    pub part: u8,
    pub parts: u8,
    /// 发的时候是去哪里，收的时候是从哪里来。
    pub address: &'a [u8],
    pub data: &'a [u8],
}

impl<'a> Packet<'a> {
    pub fn read(data: &'a [u8]) -> Option<Self> {
        let mut r = Reader::new(data);
        let session = u32::from_be_bytes(r.array()?);
        let (id, part, parts) = (r.u16()?, r.u8()?, r.u8()?);
        let address = sized(&mut r).filter(|a| a.len() <= MAX_ADDRESS)?;
        Some(Self { session, id, part, parts, address, data: r.rest() })
    }

    pub fn write(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.data.len() + self.address.len() + 12);
        out.bytes(&self.session.to_be_bytes());
        out.u16(self.id);
        out.bytes(&[self.part, self.parts]);
        put_sized(&mut out, self.address);
        out.bytes(self.data);
        out
    }

    /// 除了内容以外占多少字节。
    pub fn overhead(address: &[u8]) -> usize {
        8 + if address.len() < 0x40 { 1 } else { 2 } + address.len()
    }
}
