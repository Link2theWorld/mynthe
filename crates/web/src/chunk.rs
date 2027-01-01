//! HTTP/1.1 分块传输解码器（RFC 9112 第 7.1 节）。
//!
//! 管：按状态机逐段解码 `chunked` 正文、校验大小行与尾头、超限时立刻报 `TooBig`。
//! 不管：从流里读取字节、连接复用。

use crate::WebError;

/// 单个分块大小行最多允许多少字节，防止无限长扩展行耗尽内存。
const MAX_CHUNK_LINE: usize = 4096;
/// 尾头最多允许多少项。
const MAX_TRAILERS: usize = 64;
/// 尾头合计最多 32 KB。
const MAX_TRAILER_BYTES: usize = 32 << 10;

pub(crate) struct ChunkDecoder {
    most: usize,
    state: State,
    trailer_bytes: usize,
    trailer_count: usize,
}

enum State {
    SizeLine,
    Data(usize),
    DataCrLf,
    Trailer,
    Done,
}

impl ChunkDecoder {
    pub(crate) fn new(most: usize) -> Self {
        Self { most, state: State::SizeLine, trailer_bytes: 0, trailer_count: 0 }
    }

    pub(crate) fn is_done(&self) -> bool {
        matches!(self.state, State::Done)
    }

    /// 尽可能多地消费 `input`，把解码出来的正文写进 `out`，返回消费了多少字节。
    pub(crate) fn feed(&mut self, input: &[u8], out: &mut Vec<u8>) -> Result<usize, WebError> {
        let mut at = 0;
        while let Some(rest) = input.get(at..) {
            let Some(step) = self.step(rest, out)? else { break };
            at += step;
        }
        Ok(at)
    }

    fn step(&mut self, rest: &[u8], out: &mut Vec<u8>) -> Result<Option<usize>, WebError> {
        match self.state {
            State::Done => Ok(None),
            State::SizeLine => self.step_size_line(rest, out.len()),
            State::Data(left) => self.step_data(rest, left, out),
            State::DataCrLf => {
                if rest.len() < 2 {
                    return Ok(None);
                }
                if rest.get(..2) != Some(b"\r\n".as_slice()) {
                    return Err(WebError::Protocol("分块结尾缺少换行"));
                }
                self.state = State::SizeLine;
                Ok(Some(2))
            }
            State::Trailer => self.step_trailer(rest),
        }
    }

    fn step_size_line(&mut self, rest: &[u8], have: usize) -> Result<Option<usize>, WebError> {
        let Some(line_len) = find_crlf(rest) else {
            if rest.len() > MAX_CHUNK_LINE {
                return Err(WebError::Protocol("分块大小行太长"));
            }
            return Ok(None);
        };
        if line_len > MAX_CHUNK_LINE {
            return Err(WebError::Protocol("分块大小行太长"));
        }
        let line = rest.get(..line_len).unwrap_or(&[]);
        let size = parse_chunk_size(line)?;
        if size == 0 {
            self.state = State::Trailer;
        } else {
            let total = (have as u64).checked_add(size).ok_or(WebError::TooBig)?;
            if total > self.most as u64 {
                return Err(WebError::TooBig);
            }
            let want = usize::try_from(size).map_err(|_| WebError::TooBig)?;
            self.state = State::Data(want);
        }
        Ok(Some(line_len + 2))
    }

    fn step_data(
        &mut self,
        rest: &[u8],
        left: usize,
        out: &mut Vec<u8>,
    ) -> Result<Option<usize>, WebError> {
        if rest.is_empty() {
            return Ok(None);
        }
        let take = rest.len().min(left);
        if out.len().saturating_add(take) > self.most {
            return Err(WebError::TooBig);
        }
        if let Some(chunk) = rest.get(..take) {
            out.extend_from_slice(chunk);
        }
        self.state = if take == left { State::DataCrLf } else { State::Data(left - take) };
        Ok(Some(take))
    }

    fn step_trailer(&mut self, rest: &[u8]) -> Result<Option<usize>, WebError> {
        let Some(line_len) = find_crlf(rest) else {
            if self.trailer_bytes.saturating_add(rest.len()) > MAX_TRAILER_BYTES {
                return Err(WebError::Protocol("分块尾头太大"));
            }
            return Ok(None);
        };
        self.trailer_bytes = self.trailer_bytes.saturating_add(line_len + 2);
        if self.trailer_bytes > MAX_TRAILER_BYTES {
            return Err(WebError::Protocol("分块尾头太大"));
        }
        if line_len == 0 {
            self.state = State::Done;
        } else {
            let line = rest.get(..line_len).unwrap_or(&[]);
            if !line.contains(&b':') || line.iter().any(|&b| b == b'\r' || b == b'\n' || b == 0) {
                return Err(WebError::Protocol("分块尾头不合规矩"));
            }
            self.trailer_count += 1;
            if self.trailer_count > MAX_TRAILERS {
                return Err(WebError::Protocol("分块尾头太多"));
            }
        }
        Ok(Some(line_len + 2))
    }
}

fn find_crlf(data: &[u8]) -> Option<usize> {
    data.windows(2).position(|w| w == b"\r\n")
}

fn parse_chunk_size(line: &[u8]) -> Result<u64, WebError> {
    let size_part = match line.iter().position(|&b| b == b';') {
        Some(at) => {
            let ext = line.get(at..).unwrap_or(&[]);
            if ext.iter().any(|&b| b == b'\r' || b == b'\n' || b == 0) {
                return Err(WebError::Protocol("分块扩展不合规矩"));
            }
            trim_trailing_ows(line.get(..at).unwrap_or(&[]))
        }
        None => line,
    };
    if size_part.is_empty() || !size_part.iter().all(u8::is_ascii_hexdigit) {
        return Err(WebError::Protocol("分块大小不合规矩"));
    }
    let text =
        std::str::from_utf8(size_part).map_err(|_| WebError::Protocol("分块大小不合规矩"))?;
    u64::from_str_radix(text, 16).map_err(|_| WebError::TooBig)
}

pub(crate) fn trim_ows(mut s: &[u8]) -> &[u8] {
    while let Some((&b, rest)) = s.split_first() {
        if b == b' ' || b == b'\t' { s = rest } else { break }
    }
    trim_trailing_ows(s)
}

pub(crate) fn trim_trailing_ows(mut s: &[u8]) -> &[u8] {
    while let Some((&b, rest)) = s.split_last() {
        if b == b' ' || b == b'\t' { s = rest } else { break }
    }
    s
}

pub(crate) fn fuzz(data: &[u8]) {
    let mut dec = ChunkDecoder::new(4096);
    let mut out = Vec::new();
    let _ = dec.feed(data, &mut out);
    // 也测逐字节喂进去的情况，覆盖跨块边界的切分。
    let mut dec_step = ChunkDecoder::new(4096);
    let mut out_step = Vec::new();
    let mut pending = Vec::new();
    for &b in data.iter().take(512) {
        pending.push(b);
        match dec_step.feed(&pending, &mut out_step) {
            Ok(used) => {
                pending.drain(..used);
                if dec_step.is_done() {
                    break;
                }
            }
            Err(_) => break,
        }
    }
}
