//! HTTP/1.1 分块正文解码器（RFC 9112 第 7.1 节），给 `cover.rs` 逐块解码后备网站回应。
//!
//! 管：按状态机解码 `Transfer-Encoding: chunked` 正文、限制分块大小行和尾头长度。
//! 不管：网络读写、响应头解析。

use crate::cover::CoverError;

/// 分块大小行和尾头的长度上限，防止恶意上游耗尽内存。
const MAX_CHUNK_LINE: usize = 4096;
const MAX_TRAILER_BYTES: usize = 32 << 10;
const MAX_TRAILERS: usize = 64;

pub(crate) struct ChunkDecoder {
    stage: Stage,
    pub(crate) done: bool,
    trailer_bytes: usize,
    trailer_count: usize,
}

enum Stage {
    SizeLine,
    Data(u64),
    DataCrLf,
    Trailer,
}

impl ChunkDecoder {
    pub(crate) fn new() -> Self {
        Self { stage: Stage::SizeLine, done: false, trailer_bytes: 0, trailer_count: 0 }
    }

    pub(crate) fn feed(&mut self, input: &[u8], out: &mut Vec<u8>) -> Result<usize, CoverError> {
        let mut at = 0;
        while let Some(rest) = input.get(at..) {
            let Some(step) = self.step(rest, out)? else { break };
            at += step;
        }
        Ok(at)
    }

    fn step(&mut self, rest: &[u8], out: &mut Vec<u8>) -> Result<Option<usize>, CoverError> {
        if self.done {
            return Ok(None);
        }
        match self.stage {
            Stage::SizeLine => self.step_size(rest),
            Stage::Data(left) => {
                if rest.is_empty() {
                    return Ok(None);
                }
                let take = rest.len().min(usize::try_from(left).unwrap_or(usize::MAX));
                if let Some(chunk) = rest.get(..take) {
                    out.extend_from_slice(chunk);
                }
                self.stage = if take as u64 == left {
                    Stage::DataCrLf
                } else {
                    Stage::Data(left - take as u64)
                };
                Ok(Some(take))
            }
            Stage::DataCrLf => {
                if rest.len() < 2 {
                    return Ok(None);
                }
                if rest.get(..2) != Some(b"\r\n".as_slice()) {
                    return Err(CoverError::BadResponse);
                }
                self.stage = Stage::SizeLine;
                Ok(Some(2))
            }
            Stage::Trailer => self.step_trailer(rest),
        }
    }

    fn step_size(&mut self, rest: &[u8]) -> Result<Option<usize>, CoverError> {
        let Some(pos) = find_crlf(rest) else {
            return if rest.len() > MAX_CHUNK_LINE {
                Err(CoverError::BadResponse)
            } else {
                Ok(None)
            };
        };
        if pos > MAX_CHUNK_LINE {
            return Err(CoverError::BadResponse);
        }
        let line = rest.get(..pos).unwrap_or(&[]);
        let size_part = trim_ows(line.split(|&b| b == b';').next().unwrap_or(&[]));
        if size_part.is_empty() || !size_part.iter().all(u8::is_ascii_hexdigit) {
            return Err(CoverError::BadResponse);
        }
        let size = std::str::from_utf8(size_part)
            .ok()
            .and_then(|s| u64::from_str_radix(s, 16).ok())
            .ok_or(CoverError::BadResponse)?;
        self.stage = if size == 0 { Stage::Trailer } else { Stage::Data(size) };
        Ok(Some(pos + 2))
    }

    fn step_trailer(&mut self, rest: &[u8]) -> Result<Option<usize>, CoverError> {
        let Some(pos) = find_crlf(rest) else {
            return if self.trailer_bytes.saturating_add(rest.len()) > MAX_TRAILER_BYTES {
                Err(CoverError::BadResponse)
            } else {
                Ok(None)
            };
        };
        self.trailer_bytes = self.trailer_bytes.saturating_add(pos + 2);
        if self.trailer_bytes > MAX_TRAILER_BYTES {
            return Err(CoverError::BadResponse);
        }
        if pos == 0 {
            self.done = true;
        } else {
            self.trailer_count += 1;
            if self.trailer_count > MAX_TRAILERS {
                return Err(CoverError::BadResponse);
            }
        }
        Ok(Some(pos + 2))
    }
}

fn find_crlf(data: &[u8]) -> Option<usize> {
    data.windows(2).position(|w| w == b"\r\n")
}

pub(crate) fn trim_ows(mut s: &[u8]) -> &[u8] {
    while let Some((&b, rest)) = s.split_first() {
        if b == b' ' || b == b'\t' { s = rest } else { break }
    }
    while let Some((&b, rest)) = s.split_last() {
        if b == b' ' || b == b'\t' { s = rest } else { break }
    }
    s
}
