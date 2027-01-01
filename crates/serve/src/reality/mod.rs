//! REALITY 服务端握手：区分自己人与外人，外人原样转发给 `cover`，自己人照 `cover` 外形完成 TLS 1.3 握手。
//!
//! 管：读设置、校验 ClientHello 与防重放、向 `cover` 探路并按其套件/记录长度/CCS/票据长度编排握手、
//! 产出可脱壳的 `hello::tls13::TlsStream`。
//! 不管：上层 VLESS 报文和未登录限流门卫的外围管理（门卫由调用方传入）。

mod cert;
mod hello;
mod probe;
mod replay;
#[cfg(test)]
mod tests;

use std::time::{SystemTime, UNIX_EPOCH};

use ::hello::HelloError;
use ::hello::shape::ext;
use ::hello::template::hex;
use ::hello::tls13::TlsStream;
use ::hello::tls13::handshake::same;
use ::hello::tls13::keys::{Keys, MAX_PLAIN, Schedule, TAG, kind, sealed_len_padded};
use ::hello::tls13::records;
use ::hello::tls13::share::{X25519Key, respond};
use ::hello::wire::{Put, Reader, unbase64};
use line::Dial;
use model::{Dest, Host, Secret};
use pool::Held;
use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use zeroize::Zeroizing;

use self::cert::{ED25519_SCHEME, EphemeralCert};
use self::hello::{ClientHello, Initial, read_initial, verify_auth};
use self::probe::{CoverProbe, RETRY_RANDOM, collect_tickets, probe_cover};
use self::replay::Replay;
use crate::ServeError;
use crate::gate::Gate;

const SERVER_HELLO: u8 = 2;
const NEW_TICKET: u8 = 4;
const ENCRYPTED_EXTENSIONS: u8 = 8;
const CERTIFICATE: u8 = 11;
const CERTIFICATE_VERIFY: u8 = 15;
const FINISHED: u8 = 20;
const DEFAULT_SKEW: u64 = 60;
const MAX_SKEW: u64 = 86_400;

/// 配置文件里的 `secure.reality` 一节。
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealitySpec {
    pub cover: Box<str>,
    pub names: Vec<Box<str>>,
    pub key: Secret,
    #[serde(default = "default_ids")]
    pub ids: Vec<Box<str>>,
    #[serde(default = "default_skew")]
    pub skew_s: u64,
}

fn default_ids() -> Vec<Box<str>> {
    vec![Box::from("")]
}

const fn default_skew() -> u64 {
    DEFAULT_SKEW
}

/// 建好的 REALITY 服务端。
pub struct RealityServer {
    cover: Dest,
    names: Vec<Box<str>>,
    key: X25519Key,
    short_ids: Vec<[u8; 8]>,
    skew_s: u64,
    replay: Replay,
}

/// 一次接连接的结果。
pub enum Outcome {
    /// 自己人，握手已经完成。
    Ours(Box<TlsStream>),
    /// 不是自己人：连好了 `cover`，把已收字节原样转过去后两边对接。
    Fallback { client: TcpStream, cover: TcpStream, first: Vec<u8> },
    /// `cover` 连不上，或者握手超时/出错：直接断开。
    Closed,
}

impl RealityServer {
    pub fn build(spec: RealitySpec) -> Result<Self, ServeError> {
        let cover = Dest::parse(&spec.cover)
            .ok()
            .filter(|d| d.port != 0)
            .ok_or(ServeError::Field("cover"))?;
        if spec.names.is_empty() || spec.skew_s > MAX_SKEW {
            return Err(ServeError::Field("secure"));
        }
        let mut names = Vec::with_capacity(spec.names.len());
        for raw in &spec.names {
            if raw.is_empty() {
                names.push(Box::from(""));
                continue;
            }
            let check = raw.strip_prefix("*.").unwrap_or(raw);
            if Host::parse(check).is_err() {
                return Err(ServeError::Field("names"));
            }
            names.push(raw.to_ascii_lowercase().into_boxed_str());
        }
        let raw_key = Zeroizing::new(unbase64(spec.key.reveal()).ok_or(ServeError::Field("key"))?);
        let key_arr: Zeroizing<[u8; 32]> =
            Zeroizing::new((*raw_key).clone().try_into().map_err(|_| ServeError::Field("key"))?);
        let key = X25519Key::from_raw(&key_arr).map_err(|_| ServeError::Field("key"))?;
        let short_ids = parse_short_ids(&spec.ids)?;
        Ok(Self {
            cover,
            names,
            key,
            short_ids,
            skew_s: spec.skew_s,
            replay: Replay::new(spec.skew_s),
        })
    }

    /// 接一条入站 TCP 连接。等对方说话、握手与拨 `cover` 各受门卫超时保护。
    pub async fn accept(&self, mut conn: TcpStream, dial: &dyn Dial, gate: &Gate) -> Outcome {
        // 无论是不是自己人都要连 `cover`，所以一边等他开口一边就去连，省一个来回。
        // 连不上时两边表现一致。
        let opening = gate.within(dial.tcp(&self.cover));
        let (initial, cover) = tokio::join!(read_initial(&mut conn, gate.timeout()), opening);
        let (Ok(initial), Some(Ok(cover))) = (initial, cover) else { return Outcome::Closed };
        gate.within(self.answer(conn, cover, initial)).await.unwrap_or(Outcome::Closed)
    }

    async fn answer(&self, conn: TcpStream, cover: TcpStream, initial: Initial) -> Outcome {
        match initial {
            Initial::Passthrough(raw) => Outcome::Fallback { client: conn, cover, first: raw },
            Initial::Hello { raw, hello, extra } => {
                let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
                let auth =
                    verify_auth(&hello, &self.key, &self.names, &self.short_ids, self.skew_s, now)
                        .filter(|_| self.replay.check_and_insert(hello.random));

                let Some(auth_key) = auth else {
                    return Outcome::Fallback { client: conn, cover, first: raw };
                };
                match run_ours(conn, cover, hello, &extra, &auth_key).await {
                    Ok(tls) => Outcome::Ours(Box::new(tls)),
                    Err(_) => Outcome::Closed,
                }
            }
        }
    }
}

/// 自己人握手主流程：探 `cover` -> 照它的样子回 ServerHello+加密握手 -> 收 Finished 并仿发票据。
async fn run_ours(
    mut conn: TcpStream,
    cover: TcpStream,
    client_hello: ClientHello,
    extra: &[u8],
    auth_key: &[u8; 32],
) -> Result<TlsStream, HelloError> {
    // 先把问 `cover` 的话发出去，等它回的时候做临时证书。
    let (probe, cert) = tokio::join!(probe_cover(cover, &client_hello), async {
        EphemeralCert::generate(auth_key)
    });
    let (mut probe, cert) = (probe?, cert?);

    let client_share =
        client_hello.share(probe.group).ok_or(HelloError::Peer("缺少密钥交换公钥"))?;
    let (server_share, shared) = respond(probe.group, client_share)?;
    let sh = build_server_hello(&probe, &client_hello.session_id, &server_share)?;

    let mut log = client_hello.message.clone();
    log.extend_from_slice(&sh);
    let schedule = Schedule::new(probe.suite, &shared)?;
    let hs_hash = probe.suite.hash(&log)?;
    let c_hs = schedule.traffic("c hs traffic", &hs_hash)?;
    let s_hs = schedule.traffic("s hs traffic", &hs_hash)?;
    let mut hs_seal = Keys::new(probe.suite, s_hs.clone())?;

    let flight = build_flight(&probe, &client_hello, &cert, &mut log, &s_hs)?;
    let wire = pack_server_flight(&sh, probe.ccs, &flight, &probe.flight_lens, &mut hs_seal)?;
    conn.write_all(&wire).await?;

    let done = probe.suite.hash(&log)?;
    let master = schedule.into_master()?;
    let expected_fin = probe.suite.finished(&c_hs, &done)?;
    let mut hs_open = Keys::new(probe.suite, c_hs)?;
    let mut client_raw = Held::default();
    if !extra.is_empty() {
        let room = client_raw.room();
        let n = extra.len().min(room.len());
        if let Some(dst) = room.get_mut(..n) {
            dst.copy_from_slice(extra.get(..n).unwrap_or(&[]));
            client_raw.fill(n);
        }
    }

    let suite = probe.suite;
    // 等访客 Finished 的同时收 `cover` 的会话票据，几乎不增加握手延迟。
    let (fin_res, ticket_lens) = tokio::join!(
        read_client_finished(&mut conn, &mut client_raw, &mut hs_open, &expected_fin),
        collect_tickets(&mut probe),
    );
    fin_res?;
    drop(probe);

    let ap_open = Keys::new(suite, master.traffic("c ap traffic", &done)?)?;
    let mut ap_seal = Keys::new(suite, master.traffic("s ap traffic", &done)?)?;
    send_mirror_tickets(&mut conn, &mut ap_seal, &ticket_lens).await?;
    Ok(TlsStream::new(conn.into(), client_raw, ap_open, ap_seal))
}

fn build_server_hello(
    probe: &CoverProbe,
    session_id: &[u8; 32],
    server_share: &[u8],
) -> Result<Vec<u8>, HelloError> {
    let mut random = [0u8; 32];
    loop {
        ::hello::random(&mut random)?;
        if random != RETRY_RANDOM {
            break;
        }
    }
    let mut out = Vec::with_capacity(128 + server_share.len());
    out.u8(SERVER_HELLO);
    out.sized(3, |v| {
        v.u16(0x0303);
        v.bytes(&random);
        v.sized(1, |v| v.bytes(session_id));
        v.u16(probe.suite.code);
        v.u8(0);
        v.sized(2, |v| {
            let write_ver = |v: &mut Vec<u8>| {
                v.u16(ext::VERSIONS);
                v.sized(2, |v| v.bytes(&[3, 4]));
            };
            let write_ks = |v: &mut Vec<u8>| {
                v.u16(ext::KEY_SHARE);
                v.sized(2, |v| {
                    v.u16(probe.group);
                    v.sized(2, |v| v.bytes(server_share));
                });
            };
            if probe.versions_first {
                write_ver(v);
                write_ks(v);
            } else {
                write_ks(v);
                write_ver(v);
            }
        });
    });
    Ok(out)
}

fn build_flight(
    probe: &CoverProbe,
    client: &ClientHello,
    cert: &EphemeralCert,
    log: &mut Vec<u8>,
    s_hs: &[u8],
) -> Result<Vec<u8>, HelloError> {
    let mut flight = Vec::with_capacity(512);
    // 1. EncryptedExtensions（如果 cover 选了 ALPN 且客户端报了 ALPN，就带上同样的 ALPN）
    let mut ee = vec![ENCRYPTED_EXTENSIONS];
    ee.sized(3, |v| {
        v.sized(2, |v| {
            if client.alpn_offered
                && let Some(alpn) = &probe.alpn
            {
                v.u16(ext::ALPN);
                v.sized(2, |v| v.bytes(alpn));
            }
        });
    });
    log.extend_from_slice(&ee);
    flight.extend_from_slice(&ee);

    // 2. Certificate（单张 Ed25519 临时证书）
    let mut cert_msg = vec![CERTIFICATE];
    cert_msg.sized(3, |v| {
        v.u8(0); // certificate_request_context
        v.sized(3, |v| {
            v.sized(3, |v| v.bytes(&cert.der));
            v.u16(0); // extensions
        });
    });
    log.extend_from_slice(&cert_msg);
    flight.extend_from_slice(&cert_msg);

    // 3. CertificateVerify（Ed25519 签名）
    let sig = cert.sign_verify(&probe.suite.hash(log)?)?;
    let mut cv = vec![CERTIFICATE_VERIFY];
    cv.sized(3, |v| {
        v.u16(ED25519_SCHEME);
        v.sized(2, |v| v.bytes(&sig));
    });
    log.extend_from_slice(&cv);
    flight.extend_from_slice(&cv);

    // 4. Finished
    let mac = probe.suite.finished(s_hs, &probe.suite.hash(log)?)?;
    let mut fin = vec![FINISHED];
    fin.sized(3, |v| v.bytes(&mac));
    log.extend_from_slice(&fin);
    flight.extend_from_slice(&fin);

    Ok(flight)
}

/// 按 `cover` 每条加密握手记录的长度拆分并零填充我们的握手报文。
fn pack_server_flight(
    sh: &[u8],
    ccs: bool,
    flight: &[u8],
    target_lens: &[usize],
    hs_seal: &mut Keys,
) -> Result<Vec<u8>, HelloError> {
    let mut wire = Vec::with_capacity(sh.len() + flight.len() + 2048);
    wire.bytes(&[kind::HANDSHAKE, 3, 3]);
    wire.sized(2, |v| v.bytes(sh));
    if ccs {
        wire.bytes(&[kind::CHANGE_CIPHER, 3, 3, 0, 1, 1]);
    }
    let targets = if target_lens.is_empty() { &[flight.len() + 1 + TAG][..] } else { target_lens };
    let mut pos = 0usize;
    for (idx, &wire_len) in targets.iter().enumerate() {
        let after = targets.len() - 1 - idx;
        let cap = wire_len.saturating_sub(1 + TAG).clamp(1, MAX_PLAIN);
        let rem = flight.len().saturating_sub(pos);
        if after > 0 {
            let take = cap.min(rem.saturating_sub(after)).max(usize::from(rem > 0));
            let chunk = flight.get(pos..pos + take).unwrap_or(&[]);
            let pad = cap.saturating_sub(chunk.len());
            append_sealed(&mut wire, hs_seal, kind::HANDSHAKE, chunk, pad)?;
            pos += chunk.len();
        } else {
            // 最后一条：如果恰好放得下就补零对齐精确长度；放不下就按最大记录切分。
            let rest = flight.get(pos..).unwrap_or(&[]);
            if rest.len() <= cap {
                append_sealed(&mut wire, hs_seal, kind::HANDSHAKE, rest, cap - rest.len())?;
            } else {
                for piece in rest.chunks(MAX_PLAIN) {
                    append_sealed(&mut wire, hs_seal, kind::HANDSHAKE, piece, 0)?;
                }
            }
        }
    }
    Ok(wire)
}

fn append_sealed(
    wire: &mut Vec<u8>,
    keys: &mut Keys,
    inner_kind: u8,
    plain: &[u8],
    pad: usize,
) -> Result<(), HelloError> {
    let at = wire.len();
    wire.resize(at + sealed_len_padded(plain.len(), pad), 0);
    keys.seal_padded(inner_kind, plain, pad, wire.get_mut(at..).unwrap_or(&mut []))?;
    Ok(())
}

async fn read_client_finished(
    conn: &mut TcpStream,
    raw: &mut Held,
    hs_open: &mut Keys,
    expected: &[u8],
) -> Result<(), HelloError> {
    let mut pending = Vec::new();
    loop {
        if let Some(rec) = records::next(raw, Some(hs_open))? {
            let body = raw.data().get(..rec.len).unwrap_or(&[]);
            match rec.kind {
                kind::CHANGE_CIPHER if body == [1] => {}
                kind::HANDSHAKE => {
                    pending.extend_from_slice(body);
                    if pending.len() > 256 {
                        return Err(HelloError::Peer("Finished 报文过长"));
                    }
                }
                kind::ALERT => return Err(HelloError::Alert(records::alert(body))),
                _ => return Err(HelloError::Peer("等 Finished 时收到别的记录")),
            }
            raw.eat(rec.len + rec.tail);
            let mut r = Reader::new(&pending);
            if let Some(t) = r.u8() {
                if t != FINISHED {
                    return Err(HelloError::Peer("客户端未发 Finished"));
                }
                if let Some(mac) = r.vec24() {
                    if !r.is_empty() || !same(mac.rest(), expected) {
                        return Err(HelloError::Peer("客户端 Finished 校验失败"));
                    }
                    return Ok(());
                }
            }
            continue;
        }
        raw.compact();
        let n = conn.read(raw.room()).await?;
        raw.fill(n);
        raw.release_if_empty();
        if n == 0 {
            return Err(HelloError::Peer("等 Finished 时断开"));
        }
    }
}

/// 照 `cover` 的会话票据个数与密文长度发出合法的占位 `NewSessionTicket`。
async fn send_mirror_tickets(
    conn: &mut TcpStream,
    ap_seal: &mut Keys,
    ticket_lens: &[usize],
) -> Result<(), HelloError> {
    if ticket_lens.is_empty() {
        return Ok(());
    }
    let mut wire = Vec::new();
    for &target_len in ticket_lens {
        let cap = target_len.saturating_sub(1 + TAG).clamp(19, MAX_PLAIN);
        // 4 头 + 4 有效期 + 4 age_add + 2 nonce + 2 ticket长 + N ticket + 2 扩展 = 18 + N
        let ticket_len = (cap - 18).max(1);
        let pad = cap.saturating_sub(18 + ticket_len);
        let mut msg = Vec::with_capacity(18 + ticket_len);
        let mut age_add = [0u8; 4];
        let mut nonce = [0u8; 1];
        let mut ticket = vec![0u8; ticket_len];
        ::hello::random(&mut age_add)?;
        ::hello::random(&mut nonce)?;
        ::hello::random(&mut ticket)?;
        msg.u8(NEW_TICKET);
        msg.sized(3, |v| {
            v.bytes(&86_400u32.to_be_bytes());
            v.bytes(&age_add);
            v.sized(1, |v| v.bytes(&nonce));
            v.sized(2, |v| v.bytes(&ticket));
            v.u16(0); // extensions
        });
        append_sealed(&mut wire, ap_seal, kind::HANDSHAKE, &msg, pad)?;
    }
    conn.write_all(&wire).await?;
    Ok(())
}

fn parse_short_ids(ids: &[Box<str>]) -> Result<Vec<[u8; 8]>, ServeError> {
    if ids.is_empty() {
        return Err(ServeError::Field("ids"));
    }
    let mut out = Vec::with_capacity(ids.len());
    for raw in ids {
        let bytes = hex(raw).filter(|b| b.len() <= 8).ok_or(ServeError::Field("ids"))?;
        let mut sid = [0u8; 8];
        sid.iter_mut().zip(bytes).for_each(|(to, from)| *to = from);
        out.push(sid);
    }
    Ok(out)
}

/// 乱数据测试入口。
pub fn fuzz(data: &[u8]) {
    hello::fuzz(data);
}
