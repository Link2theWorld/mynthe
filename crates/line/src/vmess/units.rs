//! VMess 单元测试：CRC32、FNV-1a、SHAKE128 标准向量、回应头核对、分块逐字节解码与乱数据入口。

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{SystemTime, UNIX_EPOCH};

use boring::aead::{AeadCtx, Algorithm};
use boring::symm::{Cipher, Crypter, Mode};
use model::Dest;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::time::{Duration, timeout};

use super::chunk::{ChunkDecoder, ChunkEncoder, DecodedChunk, fuzz};
use super::crypto::{Shake128, cmd_key, crc32, fnv1a32, has_aes_hw, kdf12, kdf16};
use super::header::{CipherKind, Command, ResponseHeaderDecoder, Session, Side, seal_request};
use super::stream::VmessStream;

#[test]
fn crypto_primitives_match_standard_vectors() {
    assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
    // FNV-1a 32-bit 标准向量（draft-eastlake-fnv）。
    assert_eq!(fnv1a32(b""), 0x811c_9dc5);
    assert_eq!(fnv1a32(b"foobar"), 0xbf9c_f968);

    // FIPS 202 SHAKE128 标准向量（与 Python hashlib.shake_128 一致）。
    let check_shake = |seed: &[u8], want_hex: &str| {
        let mut s = Shake128::new(seed);
        let mut out = Vec::new();
        for _ in 0..8 {
            out.extend_from_slice(&s.next_u16().to_be_bytes());
        }
        let hex: String = out.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, want_hex);
    };
    check_shake(b"", "7f9c2ba4e88f827d616045507605853e");
    check_shake(b"abc", "5881092dd818bf5cf8a3ddb793fbcba7");

    // 苹果芯片上应当检测到 AES 硬件指令。
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    assert!(has_aes_hw());
    let _ = has_aes_hw();
}

/// 构造一段合法的 VMess AEAD 回应头密文，用于逐字节与篡改测试。
fn seal_resp_header(session: &Session, v: u8, cmd_len: u8) -> Vec<u8> {
    let mut body = vec![v, 0, 0, cmd_len];
    body.resize(4 + usize::from(cmd_len), 0);
    let len_key = kdf16(&session.resp_key, &[b"AEAD Resp Header Len Key"]);
    let len_iv = kdf12(&session.resp_iv, &[b"AEAD Resp Header Len IV"]);
    let mut len_buf = u16::try_from(body.len()).unwrap().to_be_bytes();
    let mut len_tag = [0u8; 16];
    AeadCtx::new_default_tag(&Algorithm::aes_128_gcm(), &len_key)
        .unwrap()
        .seal_in_place_mut(&len_iv, &mut len_buf, &mut len_tag, &[])
        .unwrap();

    let body_key = kdf16(&session.resp_key, &[b"AEAD Resp Header Key"]);
    let body_iv = kdf12(&session.resp_iv, &[b"AEAD Resp Header IV"]);
    let mut body_tag = [0u8; 16];
    AeadCtx::new_default_tag(&Algorithm::aes_128_gcm(), &body_key)
        .unwrap()
        .seal_in_place_mut(&body_iv, &mut body, &mut body_tag, &[])
        .unwrap();

    [&len_buf[..], &len_tag, &body, &body_tag].concat()
}

#[test]
fn response_header_checks_one_byte_and_rejects_bad() {
    let key = cmd_key(&[0x11; 16]).unwrap();
    let dest = Dest::parse("example.com:443").unwrap();
    let (_req, session) =
        seal_request(&key, &dest, Command::Tcp, CipherKind::Aes128Gcm, false, false).unwrap();

    let good = seal_resp_header(&session, session.resp_v, 0);
    let mut dec = ResponseHeaderDecoder::new(&session);
    for cut in 0..good.len() {
        assert!(dec.parse(&good[..cut]).unwrap().is_none(), "cut={cut}");
    }
    assert_eq!(dec.parse(&good).unwrap(), Some(good.len()));

    // 随机字节 V 对不上必须拒绝。
    let bad_v = seal_resp_header(&session, session.resp_v.wrapping_add(1), 0);
    assert!(ResponseHeaderDecoder::new(&session).parse(&bad_v).is_err());

    // 任意一字节被改都要验签失败。
    let mut tampered = good.clone();
    tampered[5] ^= 1;
    assert!(ResponseHeaderDecoder::new(&session).parse(&tampered).is_err());
}

#[test]
fn chunk_roundtrip_one_byte_across_all_modes() {
    let modes = [
        (CipherKind::Aes128Gcm, false, false),
        (CipherKind::Aes128Gcm, true, false),
        (CipherKind::Aes128Gcm, false, true),
        (CipherKind::ChaCha20Poly1305, false, false),
        (CipherKind::ChaCha20Poly1305, true, false),
        (CipherKind::ChaCha20Poly1305, false, true),
        (CipherKind::ChaCha20Poly1305, true, true),
        (CipherKind::None, false, false),
        (CipherKind::None, true, false),
    ];
    let (client, server) = (Side::Client, Side::Server);
    let all = modes.into_iter().flat_map(|m| [(m, client, server), (m, server, client)]);
    for ((cipher, padding, auth_len), from, to) in all {
        let session = Session {
            req_key: [3; 16],
            req_iv: [4; 16],
            resp_key: [5; 16],
            resp_iv: [6; 16],
            resp_v: 7,
            cipher,
            masked: padding || from == client,
            padding,
            auth_len,
        };
        let mut enc = ChunkEncoder::new(&session, from).unwrap();
        let mut wire = Vec::new();
        let msgs: &[&[u8]] = &[b"a", b"hello world", &[0x5a; 4096]];
        for m in msgs {
            enc.encode(&mut wire, m).unwrap();
        }
        enc.encode(&mut wire, &[]).unwrap(); // EOF 块

        // 每次只喂 1 字节增量解码。
        let mut dec = ChunkDecoder::new(&session, to).unwrap();
        let (mut buf, mut out, mut eof) = (Vec::new(), Vec::new(), false);
        for &b in &wire {
            buf.push(b);
            match dec.decode(&buf).unwrap() {
                DecodedChunk::NeedMore => {}
                DecodedChunk::Data { consumed, plain } => {
                    buf.drain(..consumed);
                    out.extend_from_slice(&plain);
                }
                DecodedChunk::Eof { consumed } => {
                    buf.drain(..consumed);
                    eof = true;
                }
            }
        }
        assert!(eof && buf.is_empty(), "mode=({cipher:?}, {padding}, {auth_len})");
        assert_eq!(out, msgs.concat());

        // AEAD 模式下篡改第一块的密文或校验码必须报错（不能只改末尾未认证的随机填充）。
        if matches!(cipher, CipherKind::Aes128Gcm | CipherKind::ChaCha20Poly1305) {
            let mut bad = wire.clone();
            let pos = if auth_len { 18 } else { 2 };
            bad[pos] ^= 0xff;
            let mut d2 = ChunkDecoder::new(&session, to).unwrap();
            let mut at = 0;
            let mut errored = false;
            while at < bad.len() {
                match d2.decode(&bad[at..]) {
                    Ok(DecodedChunk::Data { consumed, .. } | DecodedChunk::Eof { consumed }) => {
                        at += consumed;
                    }
                    Ok(DecodedChunk::NeedMore) => break,
                    Err(_) => {
                        errored = true;
                        break;
                    }
                }
            }
            assert!(errored, "篡改密文未被发现");
        }
    }
}

#[test]
fn fuzz_vmess_reply_never_panics() {
    for sample in [b"".as_slice(), b"\x00", &[0xff; 64], &[0x12; 1024]] {
        fuzz(sample);
    }
}

struct Trickle<S> {
    inner: S,
    step: usize,
}

impl<S: AsyncRead + Unpin> AsyncRead for Trickle<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let cap = out.remaining().min(self.step);
        let mut temp = vec![0u8; cap];
        let mut sub = ReadBuf::new(&mut temp);
        match Pin::new(&mut self.inner).poll_read(cx, &mut sub) {
            Poll::Ready(Ok(())) => {
                out.put_slice(sub.filled());
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Trickle<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// 解密并核对客户端发来的 VMess AEAD 请求头（含 AuthID 时间戳/CRC32 与正文 FNV-1a），返回 `(明文头, 剩余已读字节)`。
async fn verify_client_aead_head(
    io: &mut tokio::io::DuplexStream,
    key: &[u8; 16],
) -> (Vec<u8>, Vec<u8>) {
    let mut fixed = [0u8; 42]; // auth_id(16) + len(2) + tag(16) + nonce(8)
    io.read_exact(&mut fixed).await.unwrap();
    let (auth_id, len_enc, len_tag, nonce) =
        (&fixed[..16], &fixed[16..18], &fixed[18..34], &fixed[34..42]);

    // 核对 AuthID 的时间戳与 CRC32。
    let auth_key = kdf16(key, &[b"AES Auth ID Encryption"]);
    let mut dec = Crypter::new(Cipher::aes_128_ecb(), Mode::Decrypt, &auth_key, None).unwrap();
    dec.pad(false);
    let mut auth_plain = [0u8; 32];
    let n = dec.update(auth_id, &mut auth_plain).unwrap();
    assert_eq!(n, 16);
    let ts = i64::from_be_bytes(auth_plain[..8].try_into().unwrap());
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64;
    assert!((now - ts).abs() <= 10, "AuthID 时间戳偏差太大");
    assert_eq!(
        u32::from_be_bytes(auth_plain[12..16].try_into().unwrap()),
        crc32(&auth_plain[..12])
    );

    let mut len_b = [len_enc[0], len_enc[1]];
    let lk = kdf16(key, &[b"VMess Header AEAD Key_Length", auth_id, nonce]);
    let liv = kdf12(key, &[b"VMess Header AEAD Nonce_Length", auth_id, nonce]);
    AeadCtx::new_default_tag(&Algorithm::aes_128_gcm(), &lk)
        .unwrap()
        .open_in_place_mut(&liv, &mut len_b, len_tag, auth_id)
        .unwrap();
    let blen = usize::from(u16::from_be_bytes(len_b));
    let mut rest = vec![0u8; blen + 16];
    io.read_exact(&mut rest).await.unwrap();
    let bk = kdf16(key, &[b"VMess Header AEAD Key", auth_id, nonce]);
    let biv = kdf12(key, &[b"VMess Header AEAD Nonce", auth_id, nonce]);
    let (body, tag) = rest.split_at_mut(blen);
    AeadCtx::new_default_tag(&Algorithm::aes_128_gcm(), &bk)
        .unwrap()
        .open_in_place_mut(&biv, body, tag, auth_id)
        .unwrap();
    let got_fnv = u32::from_be_bytes(body[blen - 4..].try_into().unwrap());
    assert_eq!(got_fnv, fnv1a32(&body[..blen - 4]));
    (body.to_vec(), Vec::new())
}

/// 测 `none`（带/不带填充）和 `zero` 整条流在 1 字节到达下的收发。
#[tokio::test]
async fn vmess_stream_none_zero_one_byte() {
    let key = cmd_key(&[0x22; 16]).unwrap();
    let dest = Dest::parse("example.com:443").unwrap();

    for (cipher, padding, want_opt) in [
        (CipherKind::None, false, 0x05u8),
        (CipherKind::None, true, 0x0du8),
        (CipherKind::Zero, false, 0x00u8),
    ] {
        let (client_io, mut server_io) = tokio::io::duplex(8192);
        let (head, session) =
            seal_request(&key, &dest, Command::Tcp, cipher, padding, false).unwrap();
        let mut client = VmessStream::new(
            Box::new(Trickle { inner: client_io, step: 1 }),
            head,
            &session,
            Side::Client,
        )
        .unwrap();
        let srv_session = session.clone();
        let srv = tokio::spawn(async move {
            let (plain, _) = verify_client_aead_head(&mut server_io, &key).await;
            assert_eq!((plain[0], plain[34], plain[35] & 0x0f, plain[37]), (1, want_opt, 0x05, 1));
            let mut body = Vec::new();
            if cipher == CipherKind::Zero {
                server_io.read_to_end(&mut body).await.unwrap();
            } else {
                while !said_all(&srv_session, &body) {
                    assert_ne!(server_io.read_buf(&mut body).await.unwrap(), 0);
                }
                // 说完了也不许先关：这边还没回话呢。
                let more = timeout(Duration::from_millis(20), server_io.read_u8()).await;
                assert!(more.is_err(), "对方还没说完，这边就先关了：{more:?}");
            }
            assert_eq!(decode_server_side(&srv_session, &body), b"hello none/zero");
            let reply = encode_server_reply(&srv_session, b"reply-ok");
            server_io.write_all(&reply).await.unwrap();
            server_io.shutdown().await.unwrap();
        });
        client.write_all(b"hello none/zero").await.unwrap();
        client.shutdown().await.unwrap();
        let mut back = Vec::new();
        client.read_to_end(&mut back).await.unwrap();
        assert_eq!(back, b"reply-ok");
        srv.await.unwrap();
    }
}

/// 结束块（空块）到了没有。
fn said_all(session: &Session, body: &[u8]) -> bool {
    let (mut dec, mut at) = (ChunkDecoder::new(session, Side::Server).unwrap(), 0);
    loop {
        match dec.decode(&body[at..]).unwrap() {
            DecodedChunk::Data { consumed, .. } => at += consumed,
            DecodedChunk::Eof { .. } => return true,
            DecodedChunk::NeedMore => return false,
        }
    }
}

fn decode_server_side(session: &Session, body: &[u8]) -> Vec<u8> {
    if session.cipher == CipherKind::Zero {
        return body.to_vec();
    }
    let mut dec = ChunkDecoder::new(session, Side::Server).unwrap();
    let (mut at, mut out) = (0, Vec::new());
    while at < body.len() {
        match dec.decode(&body[at..]).unwrap() {
            DecodedChunk::Data { consumed, plain } => {
                at += consumed;
                out.extend_from_slice(&plain);
            }
            DecodedChunk::Eof { .. } => break,
            DecodedChunk::NeedMore => panic!("incomplete client chunk"),
        }
    }
    out
}

fn encode_server_reply(session: &Session, payload: &[u8]) -> Vec<u8> {
    let mut reply = seal_resp_header(session, session.resp_v, 0);
    if session.cipher == CipherKind::Zero {
        reply.extend_from_slice(payload);
        return reply;
    }
    let mut enc = ChunkEncoder::new(session, Side::Server).unwrap();
    enc.encode(&mut reply, payload).unwrap();
    enc.encode(&mut reply, &[]).unwrap();
    reply
}

/// 测半截断开（回应头写一半就断）与离谱长度（回应头长度超过上限）都必须拒绝。
#[tokio::test]
async fn vmess_stream_half_cut_and_absurd_len() {
    let key = cmd_key(&[0x22; 16]).unwrap();
    let dest = Dest::parse("example.com:443").unwrap();
    let (head, session) =
        seal_request(&key, &dest, Command::Tcp, CipherKind::Aes128Gcm, false, false).unwrap();
    let (c, mut s) = tokio::io::duplex(1024);
    let mut client = VmessStream::new(Box::new(c), head, &session, Side::Client).unwrap();
    let good_resp = seal_resp_header(&session, session.resp_v, 0);
    s.write_all(&good_resp[..10]).await.unwrap();
    drop(s);
    let mut buf = Vec::new();
    assert!(client.read_to_end(&mut buf).await.is_err());

    let len_key = kdf16(&session.resp_key, &[b"AEAD Resp Header Len Key"]);
    let len_iv = kdf12(&session.resp_iv, &[b"AEAD Resp Header Len IV"]);
    let mut bad_len = 2000u16.to_be_bytes();
    let mut tag = [0u8; 16];
    AeadCtx::new_default_tag(&Algorithm::aes_128_gcm(), &len_key)
        .unwrap()
        .seal_in_place_mut(&len_iv, &mut bad_len, &mut tag, &[])
        .unwrap();
    let bad_wire = [&bad_len[..], &tag].concat();
    assert!(ResponseHeaderDecoder::new(&session).parse(&bad_wire).is_err());
}
