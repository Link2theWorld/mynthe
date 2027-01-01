//! 最小 Shadowsocks 服务端（只在测试时编译），复用 `crypto`、`frame`、`packet`、`obfs` 的报文读写。
//!
//! 管：本地 127.0.0.1 TCP/UDP 服务端，支持旧版 AEAD、2022 版、多级 SIP023 身份头、
//! simple-obfs HTTP/TLS 伪装，以及故障注入（坏时间戳、错请求盐、重复盐、半截断开、逐字节、换会话与重放）。
//! 不管：正式运行代码。

use std::io;
use std::sync::Arc;

use hello::wire::{Put, Reader};
use model::Dest;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

use super::super::Clock;
use super::super::addr::read_addr;
use super::super::crypto::{
    Aead, AesEcb, BLOCK_LEN, CTX_IDENTITY_SUBKEY, Keys, Nonce, TAG_LEN, blake3_subkey,
};
use super::super::frame::{
    HEADER_CLIENT_STREAM, HEADER_SERVER_STREAM, LEN_CHUNK_LEN, MAX_CHUNK_2022, MAX_CHUNK_LEGACY,
    MAX_PADDING, MAX_TIME_DIFF, REQ_FIXED_LEN, seal_chunk_into,
};
use super::super::obfs::ObfsMode;

#[derive(Clone)]
pub enum TcpFault {
    None,
    TimestampOffset(i64),
    WrongRequestSalt,
    FixedServerSalt([u8; 32]),
    EqualClientSalt,
    CutAfter(usize),
    TrickleOneByte,
    CorruptFirstPayload,
    BadLegacyLength(u16),
}

pub struct MockTcpServer {
    pub port: u16,
    task: JoinHandle<()>,
}

impl Drop for MockTcpServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl MockTcpServer {
    pub async fn start(keys: Keys, obfs: Option<ObfsMode>, clock: Clock, fault: TcpFault) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let keys = Arc::new(keys);
        let task = tokio::spawn(async move {
            while let Ok((conn, _)) = listener.accept().await {
                let (k, c, f) = (keys.clone(), clock.clone(), fault.clone());
                tokio::spawn(async move {
                    let _ = handle_tcp(conn, k, obfs, c, f).await;
                });
            }
        });
        Self { port, task }
    }
}

struct ServerConn {
    io: TcpStream,
    obfs: Option<ObfsMode>,
    pending_in: Vec<u8>,
    sent_obfs_head: bool,
    trickle: bool,
    cut_after: Option<usize>,
    sent_total: usize,
}

impl ServerConn {
    async fn accept(
        mut io: TcpStream,
        obfs: Option<ObfsMode>,
        fault: &TcpFault,
    ) -> io::Result<Self> {
        let mut pending_in = Vec::new();
        match obfs {
            Some(ObfsMode::Http) => {
                let (mut buf, mut tmp) = (Vec::new(), [0u8; 1024]);
                loop {
                    let n = io.read(&mut tmp).await?;
                    if n == 0 {
                        return Err(io::ErrorKind::UnexpectedEof.into());
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        assert!(buf[..pos].starts_with(b"GET / HTTP/1.1\r\n"));
                        pending_in.extend_from_slice(&buf[pos + 4..]);
                        break;
                    }
                }
            }
            Some(ObfsMode::Tls) => {
                let mut hdr = [0u8; 5];
                io.read_exact(&mut hdr).await?;
                assert_eq!(hdr[0], 0x16);
                let len = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
                let mut body = vec![0u8; len];
                io.read_exact(&mut body).await?;
                pending_in.extend_from_slice(&extract_tls_ticket(&body).expect("缺少 ticket"));
            }
            None => {}
        }
        let trickle = matches!(fault, TcpFault::TrickleOneByte);
        let cut_after = match fault {
            TcpFault::CutAfter(n) => Some(*n),
            _ => None,
        };
        Ok(Self { io, obfs, pending_in, sent_obfs_head: false, trickle, cut_after, sent_total: 0 })
    }

    async fn read_exact_inner(&mut self, dst: &mut [u8]) -> io::Result<()> {
        let mut got = 0;
        while got < dst.len() {
            if !self.pending_in.is_empty() {
                let take = self.pending_in.len().min(dst.len() - got);
                dst[got..got + take].copy_from_slice(&self.pending_in[..take]);
                self.pending_in.drain(..take);
                got += take;
                continue;
            }
            if self.obfs == Some(ObfsMode::Tls) {
                let mut hdr = [0u8; 5];
                self.io.read_exact(&mut hdr).await?;
                assert_eq!(hdr[0], 0x17);
                let len = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
                let mut body = vec![0u8; len];
                self.io.read_exact(&mut body).await?;
                self.pending_in.extend_from_slice(&body);
            } else {
                let n = self.io.read(&mut dst[got..]).await?;
                if n == 0 {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
                got += n;
            }
        }
        Ok(())
    }

    async fn write_raw_framed(&mut self, data: &[u8]) -> io::Result<()> {
        let mut wire = Vec::new();
        match self.obfs {
            Some(ObfsMode::Http) => {
                if !self.sent_obfs_head {
                    wire.extend_from_slice(
                        b"HTTP/1.1 101 Switching Protocols\r\nServer: mock\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
                    );
                    self.sent_obfs_head = true;
                }
                wire.extend_from_slice(data);
            }
            Some(ObfsMode::Tls) => {
                if !self.sent_obfs_head {
                    wire.extend_from_slice(&[0x16, 0x03, 0x03, 0x00, 0x04, 0x02, 0x00, 0x00, 0x00]);
                    wire.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
                    self.sent_obfs_head = true;
                }
                for chunk in data.chunks(16_384) {
                    wire.extend_from_slice(&[0x17, 0x03, 0x03]);
                    wire.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
                    wire.extend_from_slice(chunk);
                }
            }
            None => wire.extend_from_slice(data),
        }
        self.write_wire(&wire).await
    }

    async fn write_wire(&mut self, mut wire: &[u8]) -> io::Result<()> {
        if let Some(limit) = self.cut_after {
            wire = &wire[..limit.saturating_sub(self.sent_total).min(wire.len())];
        }
        if self.trickle {
            for b in wire {
                self.io.write_all(&[*b]).await?;
                self.io.flush().await?;
                tokio::task::yield_now().await;
            }
        } else if !wire.is_empty() {
            self.io.write_all(wire).await?;
            self.io.flush().await?;
        }
        self.sent_total += wire.len();
        if self.cut_after.is_some_and(|limit| self.sent_total >= limit) {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        Ok(())
    }
}

fn extract_tls_ticket(body: &[u8]) -> Option<Vec<u8>> {
    let mut r = Reader::new(body);
    assert_eq!(r.u8()?, 0x01);
    let mut hello = r.vec24()?;
    let _ = (hello.u16()?, hello.take(32)?, hello.vec8()?, hello.vec16()?, hello.vec8()?);
    let mut exts = hello.vec16()?;
    while !exts.is_empty() {
        let (kind, val) = (exts.u16()?, exts.vec16()?);
        if kind == 0x0023 {
            return Some(val.rest().to_vec());
        }
    }
    None
}

fn as_tag(slice: &[u8]) -> &[u8; TAG_LEN] {
    slice.try_into().unwrap()
}

struct ServerResp {
    keys: Arc<Keys>,
    server_salt: Vec<u8>,
    client_salt: Vec<u8>,
    enc: Aead,
    nonce: Nonce,
    sent_head: bool,
    fault: TcpFault,
}

impl ServerResp {
    fn encode(&mut self, data: &[u8], now: u64) -> Vec<u8> {
        let (mut wire, mut rest) = (Vec::new(), data);
        if !self.sent_head {
            self.sent_head = true;
            wire.extend_from_slice(&self.server_salt);
            if self.keys.method.is_2022() {
                let take = rest.len().min(MAX_CHUNK_2022);
                let ts = match self.fault {
                    TcpFault::TimestampOffset(off) => now.wrapping_add_signed(off),
                    _ => now,
                };
                let mut req_salt = self.client_salt.clone();
                if matches!(self.fault, TcpFault::WrongRequestSalt) {
                    req_salt[0] ^= 0xff;
                }
                let mut fixed = Vec::with_capacity(1 + 8 + req_salt.len() + 2);
                fixed.u8(HEADER_SERVER_STREAM);
                fixed.bytes(&ts.to_be_bytes());
                fixed.bytes(&req_salt);
                fixed.u16(take as u16);
                let mut tag = [0u8; TAG_LEN];
                self.enc.seal_in_place(&self.nonce.take().unwrap(), &mut fixed, &mut tag).unwrap();
                wire.extend_from_slice(&fixed);
                wire.extend_from_slice(&tag);

                let mut body = rest[..take].to_vec();
                let mut btag = [0u8; TAG_LEN];
                self.enc.seal_in_place(&self.nonce.take().unwrap(), &mut body, &mut btag).unwrap();
                if matches!(self.fault, TcpFault::CorruptFirstPayload) {
                    body[0] ^= 0x01;
                }
                wire.extend_from_slice(&body);
                wire.extend_from_slice(&btag);
                rest = &rest[take..];
            } else if let TcpFault::BadLegacyLength(bad_len) = self.fault {
                let mut lb = bad_len.to_be_bytes();
                let mut ltag = [0u8; TAG_LEN];
                self.enc.seal_in_place(&self.nonce.take().unwrap(), &mut lb, &mut ltag).unwrap();
                wire.extend_from_slice(&lb);
                wire.extend_from_slice(&ltag);
                return wire;
            }
        }
        let max_chunk = if self.keys.method.is_2022() { MAX_CHUNK_2022 } else { MAX_CHUNK_LEGACY };
        for chunk in rest.chunks(max_chunk) {
            let mut frame = vec![0u8; LEN_CHUNK_LEN + chunk.len() + TAG_LEN];
            let n = seal_chunk_into(&mut self.enc, &mut self.nonce, chunk, &mut frame).unwrap();
            if matches!(self.fault, TcpFault::CorruptFirstPayload) && !self.keys.method.is_2022() {
                frame[LEN_CHUNK_LEN] ^= 0x01;
            }
            wire.extend_from_slice(&frame[..n]);
        }
        wire
    }
}

async fn handle_tcp(
    tcp: TcpStream,
    keys: Arc<Keys>,
    obfs: Option<ObfsMode>,
    clock: Clock,
    fault: TcpFault,
) -> io::Result<()> {
    let mut conn = ServerConn::accept(tcp, obfs, &fault).await?;
    let salt_len = keys.method.salt_len();
    let mut client_salt = vec![0u8; salt_len];
    conn.read_exact_inner(&mut client_salt).await?;

    for (ipsk, expected_hash) in keys.identity_keys.iter().zip(&keys.next_key_hashes) {
        let mut block = [0u8; BLOCK_LEN];
        conn.read_exact_inner(&mut block).await?;
        let id_subkey = blake3_subkey(
            CTX_IDENTITY_SUBKEY,
            ipsk.as_slice(),
            &client_salt,
            keys.method.key_len(),
        )
        .unwrap();
        let mut ecb = AesEcb::decryptor(keys.method, id_subkey.as_slice()).unwrap();
        if &ecb.process(&block).unwrap() != expected_hash {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "身份头不对"));
        }
    }

    let (mut dec, mut dec_nonce) = (keys.tcp_aead(&client_salt).unwrap(), Nonce::default());
    let (dest, initial) = if keys.method.is_2022() {
        read_2022_request(&mut conn, &mut dec, &mut dec_nonce, clock.now()).await?
    } else {
        let first = read_client_chunk(&mut conn, &mut dec, &mut dec_nonce, false)
            .await?
            .ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof))?;
        let mut r = Reader::new(&first);
        (read_addr(&mut r).unwrap(), r.rest().to_vec())
    };

    let mut target = TcpStream::connect((dest.host.ip().unwrap(), dest.port)).await?;
    if !initial.is_empty() {
        target.write_all(&initial).await?;
    }

    let server_salt = match &fault {
        TcpFault::FixedServerSalt(s) => s[..salt_len].to_vec(),
        TcpFault::EqualClientSalt => client_salt.clone(),
        _ => {
            let mut s = vec![0u8; salt_len];
            hello::random(&mut s).unwrap();
            s
        }
    };
    let enc = keys.tcp_aead(&server_salt).unwrap();
    let mut resp = ServerResp {
        keys: keys.clone(),
        server_salt,
        client_salt,
        enc,
        nonce: Nonce::default(),
        sent_head: false,
        fault,
    };
    let (mut target_buf, mut client_closed) = (vec![0u8; 32 * 1024], false);
    loop {
        tokio::select! {
            res = target.read(&mut target_buf) => {
                let n = res?;
                if n == 0 {
                    break;
                }
                let wire = resp.encode(&target_buf[..n], clock.now());
                conn.write_raw_framed(&wire).await?;
            }
            res = read_client_chunk(&mut conn, &mut dec, &mut dec_nonce, keys.method.is_2022()), if !client_closed => {
                match res {
                    Ok(Some(chunk)) => target.write_all(&chunk).await?,
                    Ok(None) => {
                        client_closed = true;
                        let _ = target.shutdown().await;
                    }
                    Err(_) => break,
                }
            }
        }
    }
    let _ = conn.io.shutdown().await;
    Ok(())
}

async fn read_2022_request(
    conn: &mut ServerConn,
    dec: &mut Aead,
    nonce: &mut Nonce,
    now: u64,
) -> io::Result<(Dest, Vec<u8>)> {
    let mut fixed = [0u8; REQ_FIXED_LEN + TAG_LEN];
    conn.read_exact_inner(&mut fixed).await?;
    let (body, tag) = fixed.split_at_mut(REQ_FIXED_LEN);
    dec.open_in_place(&nonce.take().unwrap(), body, as_tag(tag))
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let mut r = Reader::new(body);
    assert_eq!(r.u8().unwrap(), HEADER_CLIENT_STREAM);
    assert!(now.abs_diff(u64::from_be_bytes(r.array::<8>().unwrap())) <= MAX_TIME_DIFF);
    let var_len = usize::from(r.u16().unwrap());

    let mut var = vec![0u8; var_len + TAG_LEN];
    conn.read_exact_inner(&mut var).await?;
    let (vbody, vtag) = var.split_at_mut(var_len);
    dec.open_in_place(&nonce.take().unwrap(), vbody, as_tag(vtag))
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let mut vr = Reader::new(vbody);
    let dest = read_addr(&mut vr).unwrap();
    let pad_len = usize::from(vr.u16().unwrap());
    assert!(pad_len <= MAX_PADDING);
    let _ = vr.take(pad_len).unwrap();
    let initial = vr.rest().to_vec();
    assert!(!(pad_len == 0 && initial.is_empty()), "SIP022 要求无首批数据时填充必须非零");
    Ok((dest, initial))
}

async fn read_client_chunk(
    conn: &mut ServerConn,
    dec: &mut Aead,
    nonce: &mut Nonce,
    is_2022: bool,
) -> io::Result<Option<Vec<u8>>> {
    let mut lbuf = [0u8; LEN_CHUNK_LEN];
    if let Err(e) = conn.read_exact_inner(&mut lbuf).await {
        return if e.kind() == io::ErrorKind::UnexpectedEof { Ok(None) } else { Err(e) };
    }
    let (lbody, ltag) = lbuf.split_at_mut(2);
    dec.open_in_place(&nonce.take().unwrap(), lbody, as_tag(ltag))
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let len = usize::from(u16::from_be_bytes([lbody[0], lbody[1]]));
    let max_len = if is_2022 { MAX_CHUNK_2022 } else { MAX_CHUNK_LEGACY };
    assert!(len > 0 && len <= max_len);
    let mut pbuf = vec![0u8; len + TAG_LEN];
    conn.read_exact_inner(&mut pbuf).await?;
    let (pbody, ptag) = pbuf.split_at_mut(len);
    dec.open_in_place(&nonce.take().unwrap(), pbody, as_tag(ptag))
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    Ok(Some(pbody.to_vec()))
}
