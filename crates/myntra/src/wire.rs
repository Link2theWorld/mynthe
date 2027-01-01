//! 通道的最底一层：分界，和互相核对口令。
//!
//! 每条消息前面四个字节是长度（小端）。开头三条核对口令：两边各出一个随机数，各自证明知道口令，
//! 口令本身不上通道。命名管道可能被别的程序抢先占住，直接报口令就等于交给了它。

use std::io;

use model::Secret;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

/// 收进来的一条最长多少。配置写在文件里，不从这里走，平时远远到不了。
pub const MOST_IN: usize = 64 << 20;
/// 发出去的一条最长多少，再长 Myntra 会断开。
pub const MOST_OUT: usize = 16 << 20;
/// 证明里开头的固定文字。
const WORD: &[u8] = b"concord-ipc/1";
const RANDOM: usize = 16;
const PROOF: usize = 32;

#[derive(Debug, thiserror::Error)]
pub enum WireError {
    #[error("和 Myntra 的通道断了：{0}")]
    Broken(#[from] io::Error),
    #[error("Myntra 说的话听不懂")]
    Garbled,
    #[error("那头不知道口令，不是启动核心的那个程序")]
    Stranger,
}

/// 读一条。那头关了就是空的。
pub async fn read(
    from: &mut (impl AsyncRead + Unpin),
    most: usize,
) -> Result<Option<Zeroizing<Vec<u8>>>, WireError> {
    let mut len = [0; 4];
    match from.read_exact(&mut len).await {
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        done => done?,
    };
    let len = usize::try_from(u32::from_le_bytes(len)).unwrap_or(usize::MAX);
    if len == 0 || len > most {
        return Err(WireError::Garbled);
    }
    // 里面可能有密码，用完要抹掉，所以一次要够，不能边读边搬家。
    let mut text = Zeroizing::new(vec![0; len]);
    from.read_exact(&mut text).await?;
    Ok(Some(text))
}

pub async fn write(to: &mut (impl AsyncWrite + Unpin), text: &[u8]) -> io::Result<()> {
    let len = u32::try_from(text.len()).map_err(io::Error::other)?;
    to.write_all(&len.to_le_bytes()).await?;
    to.write_all(text).await?;
    to.flush().await
}

/// 第 `who` 方的证明。口令是钥匙，随机数两边各出一个，录下来重放没有用。
fn proof(token: &Secret, who: u8, a: &[u8], b: &[u8]) -> Result<[u8; PROOF], WireError> {
    let said = [WORD, &[who], a, b].concat();
    boring::hash::hmac_sha256(token.reveal().as_bytes(), &said).map_err(|_| WireError::Garbled)
}

/// 互相核对口令。那头先证明，我们再证明：不认识的连我们的证明也拿不到。
pub async fn prove(
    io: &mut (impl AsyncRead + AsyncWrite + Unpin),
    token: &Secret,
) -> Result<(), WireError> {
    let mut a = [0; RANDOM];
    boring::rand::rand_bytes(&mut a).map_err(|_| WireError::Garbled)?;
    write(io, &a).await?;
    let said = read(io, RANDOM + PROOF).await?.ok_or(io::ErrorKind::UnexpectedEof);
    let said = said.map_err(io::Error::from)?;
    let (b, theirs) = said.split_first_chunk::<RANDOM>().ok_or(WireError::Garbled)?;
    let right = proof(token, 2, &a, b)?;
    // 比的时间和差在第几个字无关。
    if theirs.len() != PROOF || !boring::memcmp::eq(theirs, &right) {
        return Err(WireError::Stranger);
    }
    write(io, &proof(token, 1, &a, b)?).await?;
    Ok(())
}

#[cfg(test)]
pub mod tests {
    use super::*;

    fn token(text: &str) -> Secret {
        Secret::new(text.to_owned())
    }

    /// 扮成 Myntra 那一头，`n` 是它证明里写的是第几方。
    pub async fn front(io: &mut (impl AsyncRead + AsyncWrite + Unpin), word: &str, n: u8) -> bool {
        let a = read(io, 64).await.unwrap().unwrap();
        let b = [7; RANDOM];
        let mut said = b.to_vec();
        said.extend(proof(&token(word), n, &a, &b).unwrap());
        write(io, &said).await.unwrap();
        let Ok(Some(back)) = read(io, 64).await else { return false };
        *back == proof(&token(word), 1, &a, &b).unwrap()
    }

    #[tokio::test]
    async fn both_sides_prove_they_know_the_token() {
        let (mut here, mut there) = tokio::io::duplex(1024);
        let word = token("0123456789abcdef");
        let (ours, theirs) =
            tokio::join!(prove(&mut here, &word), front(&mut there, "0123456789abcdef", 2));
        assert!(ours.is_ok() && theirs);
    }

    /// 口令不对、把我们自己那方的证明拿来用，都不行，也拿不到我们的证明。
    #[tokio::test]
    async fn strangers_get_nothing() {
        for (word, n) in [("别的口令", 2), ("0123456789abcdef", 1)] {
            let (mut here, mut there) = tokio::io::duplex(1024);
            let ours = async {
                let result = prove(&mut here, &token("0123456789abcdef")).await;
                drop(here);
                result
            };
            let (ours, theirs) = tokio::join!(ours, front(&mut there, word, n));
            assert!(matches!(ours, Err(WireError::Stranger)) && !theirs);
        }
    }

    #[tokio::test]
    async fn bad_lengths_are_refused() {
        for bytes in [&[0, 0, 0, 0][..], &[1, 0, 0, 1], &[255, 255, 255, 255]] {
            assert!(matches!(read(&mut &*bytes, 1 << 20).await, Err(WireError::Garbled)));
        }
        assert!(read(&mut &[][..], 10).await.unwrap().is_none());
        assert!(matches!(read(&mut &[5, 0, 0, 0, 1][..], 10).await, Err(WireError::Broken(_))));
    }
}
