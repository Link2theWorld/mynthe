//! 向后备网站（`cover`）探路：跑一次真的 TLS 1.3 握手，记下它的全部外形特征。
//!
//! 管：选中的加密套件、密钥交换组、ServerHello 扩展顺序、有没有 ChangeCipherSpec、
//! ALPN、每条加密握手记录的精确密文长度，以及握手后发出的 NewSessionTicket 记录长度。
//! 不管：给访客回包（那些在 `reality::mod`）。

use std::time::Duration;

use hello::HelloError;
use hello::shape::ext;
use hello::tls13::handshake::same;
use hello::tls13::keys::{Keys, Schedule, Suite, kind, sealed_len};
use hello::tls13::records;
use hello::tls13::share::{Shares, X25519, X25519_MLKEM768};
use hello::wire::{Put, Reader};
use pool::Held;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

use super::hello::{ClientHello, build_probe_hello};

const SERVER_HELLO: u8 = 2;
const NEW_TICKET: u8 = 4;
const ENCRYPTED_EXTENSIONS: u8 = 8;
const FINISHED: u8 = 20;
const MAX_FLIGHT: usize = 1 << 17;
const MAX_TICKETS: usize = 4;
const FIRST_TICKET_WAIT: Duration = Duration::from_millis(35);
const NEXT_TICKET_WAIT: Duration = Duration::from_millis(5);

/// RFC 8446 第 4.1.3 节：HelloRetryRequest 的固定随机数。
pub const RETRY_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

/// 从真后备网站测出来的外形，用来照着编我们的握手。
pub struct CoverProbe {
    pub suite: Suite,
    pub group: u16,
    pub versions_first: bool,
    pub ccs: bool,
    /// `cover` 在 EncryptedExtensions 里选的 ALPN 扩展体（如果选了）。
    pub alpn: Option<Vec<u8>>,
    /// `cover` 发回来的每条加密握手记录在网线上的密文长度。
    pub flight_lens: Vec<usize>,
    conn: TcpStream,
    raw: Held,
    s_ap: Keys,
}

/// 拿一份替换过随机值和公钥的 ClientHello 去连 `cover`，记下外形并顺手把 probe Finished 发出去。
pub async fn probe_cover(
    mut conn: TcpStream,
    client_hello: &ClientHello,
) -> Result<CoverProbe, HelloError> {
    let shares = Shares::generate()?;
    let probe_msg = build_probe_hello(client_hello, &shares)?;
    let mut wire = Vec::with_capacity(probe_msg.len() + 5);
    wire.bytes(&[kind::HANDSHAKE, 3, 1]);
    wire.sized(2, |v| v.bytes(&probe_msg));
    conn.write_all(&wire).await?;

    let mut raw = Held::default();
    let mut pending = Vec::new();
    let mut total = 0usize;
    let mut ccs = false;

    let sh_msg = read_server_hello(&mut conn, &mut raw, &mut pending, &mut total).await?;
    if !pending.is_empty() {
        return Err(HelloError::Peer("后备网站加密前多出了内容"));
    }
    let sh = parse_server_hello(&sh_msg, client_hello)?;
    let shared = shares.agree(sh.group, &sh.share)?;
    let mut log = probe_msg;
    log.extend_from_slice(&sh_msg);

    let schedule = Schedule::new(sh.suite, &shared)?;
    let so_far = sh.suite.hash(&log)?;
    let c_hs = schedule.traffic("c hs traffic", &so_far)?;
    let s_hs = schedule.traffic("s hs traffic", &so_far)?;
    let mut open = Keys::new(sh.suite, s_hs.clone())?;

    let (alpn, flight_lens) = read_flight(&mut FlightReader {
        conn: &mut conn,
        raw: &mut raw,
        open: &mut open,
        log: &mut log,
        suite: sh.suite,
        s_hs: &s_hs,
        ccs: &mut ccs,
        total: &mut total,
    })
    .await?;

    let done = sh.suite.hash(&log)?;
    let master = schedule.into_master()?;
    send_probe_finished(&mut conn, sh.suite, c_hs, &done, ccs).await?;
    let s_ap = Keys::new(sh.suite, master.traffic("s ap traffic", &done)?)?;

    Ok(CoverProbe {
        suite: sh.suite,
        group: sh.group,
        versions_first: sh.versions_first,
        ccs,
        alpn,
        flight_lens,
        conn,
        raw,
        s_ap,
    })
}

/// 等 `cover` 握手后发出的 `NewSessionTicket` 记录，记下每条记录的密文长度。
pub async fn collect_tickets(probe: &mut CoverProbe) -> Vec<usize> {
    let mut lens = Vec::new();
    while lens.len() < MAX_TICKETS {
        let wait = if lens.is_empty() { FIRST_TICKET_WAIT } else { NEXT_TICKET_WAIT };
        let got =
            timeout(wait, next_record(&mut probe.conn, &mut probe.raw, Some(&mut probe.s_ap)))
                .await;
        let Ok(Ok(Some(rec))) = got else { break };
        let wire_len = rec.len + rec.tail;
        let is_ticket =
            rec.kind == kind::HANDSHAKE && probe.raw.data().first() == Some(&NEW_TICKET);
        let is_alert = rec.kind == kind::ALERT;
        probe.raw.eat(wire_len);
        if is_ticket {
            lens.push(wire_len);
        } else if is_alert {
            break;
        }
    }
    lens
}

struct ParsedServerHello {
    suite: Suite,
    group: u16,
    share: Vec<u8>,
    versions_first: bool,
}

fn parse_server_hello(msg: &[u8], client: &ClientHello) -> Result<ParsedServerHello, HelloError> {
    let bad = || HelloError::Peer("后备网站 ServerHello 读不懂");
    let mut r = Reader::new(msg);
    r.take(4).ok_or_else(bad)?;
    let version = r.u16().ok_or_else(bad)?;
    let random = r.array::<32>().ok_or_else(bad)?;
    let _echo = r.vec8().ok_or_else(bad)?;
    let cipher = r.u16().ok_or_else(bad)?;
    let compression = r.u8().ok_or_else(bad)?;
    if version != 0x0303 || random == RETRY_RANDOM || compression != 0 {
        return Err(HelloError::Peer("后备网站不支持 TLS 1.3"));
    }
    let suite = Suite::find(cipher)
        .filter(|_| client.ciphers.contains(&cipher))
        .ok_or(HelloError::Peer("后备网站选了不支持的套件"))?;

    let mut list = r.vec16().ok_or_else(bad)?;
    let (mut tls13, mut share, mut versions_first) = (false, None, true);
    let mut first = true;
    while !list.is_empty() {
        let id = list.u16().ok_or_else(bad)?;
        let mut body = list.vec16().ok_or_else(bad)?;
        if first {
            versions_first = id == ext::VERSIONS;
            first = false;
        }
        match id {
            ext::VERSIONS => tls13 = body.rest() == [3, 4],
            ext::KEY_SHARE => {
                let group = body.u16().ok_or_else(bad)?;
                let key = body.vec16().ok_or_else(bad)?.rest().to_vec();
                share = Some((group, key));
            }
            _ => {}
        }
    }
    let (group, share) = share.filter(|_| tls13).ok_or(HelloError::Peer("后备网站不是 TLS 1.3"))?;
    if !matches!(group, X25519 | X25519_MLKEM768) || client.share(group).is_none() {
        return Err(HelloError::Peer("后备网站选了不支持的密钥交换"));
    }
    Ok(ParsedServerHello { suite, group, share, versions_first })
}

async fn read_server_hello(
    conn: &mut TcpStream,
    raw: &mut Held,
    pending: &mut Vec<u8>,
    total: &mut usize,
) -> Result<Vec<u8>, HelloError> {
    loop {
        let mut r = Reader::new(pending);
        if let Some(t) = r.u8()
            && t != SERVER_HELLO
        {
            return Err(HelloError::Peer("后备网站首条不是 ServerHello"));
        }
        if r.vec24().is_some() {
            let len = pending.len() - r.rest().len();
            let rest = pending.split_off(len);
            return Ok(std::mem::replace(pending, rest));
        }
        let Some(rec) = next_record(conn, raw, None).await? else {
            return Err(HelloError::Peer("后备网站提前断开"));
        };
        *total += rec.len;
        if *total > MAX_FLIGHT || rec.kind != kind::HANDSHAKE {
            return Err(HelloError::Peer("后备网站握手异常"));
        }
        pending.extend_from_slice(raw.data().get(..rec.len).unwrap_or(&[]));
        raw.eat(rec.len + rec.tail);
    }
}

struct FlightReader<'a> {
    conn: &'a mut TcpStream,
    raw: &'a mut Held,
    open: &'a mut Keys,
    log: &'a mut Vec<u8>,
    suite: Suite,
    s_hs: &'a [u8],
    ccs: &'a mut bool,
    total: &'a mut usize,
}

async fn read_flight(
    ctx: &mut FlightReader<'_>,
) -> Result<(Option<Vec<u8>>, Vec<usize>), HelloError> {
    let mut pending = Vec::new();
    let mut flight_lens = Vec::new();
    let mut alpn = None;
    loop {
        while let Some((msg_type, msg)) = take_message(&mut pending) {
            if msg_type == ENCRYPTED_EXTENSIONS {
                alpn = extract_alpn(&msg);
            }
            if msg_type == FINISHED {
                let expected = ctx.suite.finished(ctx.s_hs, &ctx.suite.hash(ctx.log)?)?;
                if !same(msg.get(4..).unwrap_or(&[]), &expected) {
                    return Err(HelloError::Peer("后备网站 Finished 校验失败"));
                }
                ctx.log.extend_from_slice(&msg);
                return Ok((alpn, flight_lens));
            }
            ctx.log.extend_from_slice(&msg);
        }
        let Some(rec) = next_record(ctx.conn, ctx.raw, Some(ctx.open)).await? else {
            return Err(HelloError::Peer("后备网站握手未完成即断开"));
        };
        *ctx.total += rec.len;
        if *ctx.total > MAX_FLIGHT {
            return Err(HelloError::Peer("后备网站握手过长"));
        }
        match rec.kind {
            kind::CHANGE_CIPHER if ctx.raw.data().get(..rec.len) == Some(&[1]) => *ctx.ccs = true,
            kind::HANDSHAKE => {
                flight_lens.push(rec.len + rec.tail);
                pending.extend_from_slice(ctx.raw.data().get(..rec.len).unwrap_or(&[]));
            }
            kind::ALERT => return Err(HelloError::Alert(records::alert(ctx.raw.data()))),
            _ => return Err(HelloError::Peer("后备网站握手里混进别的记录")),
        }
        ctx.raw.eat(rec.len + rec.tail);
    }
}

async fn send_probe_finished(
    conn: &mut TcpStream,
    suite: Suite,
    c_hs: hello::tls13::keys::SecretBytes,
    done: &[u8],
    ccs: bool,
) -> Result<(), HelloError> {
    let mut seal = Keys::new(suite, c_hs.clone())?;
    let mut fin = vec![FINISHED];
    let mac = suite.finished(&c_hs, done)?;
    fin.sized(3, |v| v.bytes(&mac));
    let mut out = if ccs { vec![kind::CHANGE_CIPHER, 3, 3, 0, 1, 1] } else { Vec::new() };
    let at = out.len();
    out.resize(at + sealed_len(fin.len()), 0);
    seal.seal(kind::HANDSHAKE, &fin, out.get_mut(at..).unwrap_or(&mut []))?;
    conn.write_all(&out).await?;
    Ok(())
}

async fn next_record(
    conn: &mut TcpStream,
    raw: &mut Held,
    mut keys: Option<&mut Keys>,
) -> Result<Option<records::Record>, HelloError> {
    loop {
        if let Some(rec) = records::next(raw, keys.as_deref_mut())? {
            return Ok(Some(rec));
        }
        raw.compact();
        let n = conn.read(raw.room()).await?;
        raw.fill(n);
        raw.release_if_empty();
        if n == 0 {
            return Ok(None);
        }
    }
}

fn take_message(pending: &mut Vec<u8>) -> Option<(u8, Vec<u8>)> {
    let mut r = Reader::new(pending);
    let kind = r.u8()?;
    r.vec24()?;
    let len = pending.len() - r.rest().len();
    let rest = pending.split_off(len);
    Some((kind, std::mem::replace(pending, rest)))
}

fn extract_alpn(ee_msg: &[u8]) -> Option<Vec<u8>> {
    let mut r = Reader::new(ee_msg);
    r.take(4)?;
    let mut list = r.vec16()?;
    while !list.is_empty() {
        let id = list.u16()?;
        let body = list.vec16()?.rest();
        if id == ext::ALPN {
            return Some(body.to_vec());
        }
    }
    None
}
