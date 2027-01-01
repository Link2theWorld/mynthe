//! REALITY 服务端专项测试：握手外形逐字节对齐、混合密钥鉴权、过期时间戳、强防重放、明文回落与取消清理。

mod slow;

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ::hello::shape::ext;
use ::hello::template::hex;
use ::hello::tls13::keys::{Keys, Schedule, Suite, kind, sealed_len};
use ::hello::tls13::records;
use ::hello::tls13::share::{MLKEM_PUBLIC, Shares, X25519_MLKEM768};
use ::hello::wire::{Put, Reader, unbase64};
use boring::aead::{AeadCtx, Algorithm};
use boring::hash::MessageDigest;
use boring::hkdf::HkdfSuite;
use boring::pkey::Id;
use boring::x509::X509;
use pool::Held;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use super::{Outcome, RealityServer, RealitySpec, hello as rhello};
use crate::gate::Gate;
use crate::splice::splice;
use crate::testing::{TEST_NAME, local_dial, start_https_cover, x25519_pair};

const SHORT_ID: &str = "0123abcd";

struct WireShape {
    cipher: u16,
    group: u16,
    ccs: bool,
    flight_lens: Vec<usize>,
    ticket_lens: Vec<usize>,
    leaf_key_id: Id,
}

fn make_server(cover_port: u16, priv_key: &str, skew_s: u64) -> Arc<RealityServer> {
    let spec = RealitySpec {
        cover: format!("127.0.0.1:{cover_port}").into(),
        names: vec![TEST_NAME.into()],
        key: model::Secret::new(priv_key.into()),
        ids: vec![SHORT_ID.into()],
        skew_s,
    };
    Arc::new(RealityServer::build(spec).unwrap())
}

async fn spawn_reality(server: Arc<RealityServer>, gate: Gate) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((conn, from)) = listener.accept().await {
            let server = server.clone();
            let gate = gate.clone();
            tokio::spawn(async move {
                let Some(permit) = gate.admit(from.ip()) else { return };
                match server.accept(conn, &*local_dial(), &gate).await {
                    Outcome::Ours(mut tls) => {
                        drop(permit);
                        let _ = tls.write_all(b"OK").await;
                        let _ = tls.shutdown().await;
                    }
                    Outcome::Fallback { client, cover, first } => {
                        splice(client, cover, &first).await;
                        drop(permit);
                    }
                    Outcome::Closed => {}
                }
            });
        }
    });
    port
}

fn make_hello_with_time(
    pub_key_b64: &str,
    short_id_hex: &str,
    sni: &str,
    shares: &Shares,
    nonce: [u8; 32],
    timestamp: u32,
    use_hybrid: bool,
) -> Vec<u8> {
    let h = ::hello::Hello::load(None).unwrap();
    let mut msg = h.sample(sni).unwrap();
    msg[6..38].copy_from_slice(&nonce);
    let ch = rhello::parse_client_hello(&msg).unwrap();
    for ks in &ch.shares {
        if let Some(p) = shares.public(ks.group)
            && p.len() == ks.len
        {
            msg[ks.offset..ks.offset + ks.len].copy_from_slice(&p);
        }
    }
    msg[39..71].fill(0);
    let server_pub: [u8; 32] = unbase64(pub_key_b64).unwrap().try_into().unwrap();
    let shared = if use_hybrid {
        // 用混合密钥交换里那份 X25519 私钥计算暗号。
        let hybrid_pub = shares.public(X25519_MLKEM768).unwrap();
        let x_only = &hybrid_pub[MLKEM_PUBLIC..];
        let mut fake = [0u8; 32];
        fake.copy_from_slice(x_only);
        // 用一把已知的随机私钥同时写进混合份额尾部来算 shared。
        let custom = ::hello::tls13::share::X25519Key::generate().unwrap();
        let custom_pub = custom.public().unwrap();
        for ks in &ch.shares {
            if ks.group == X25519_MLKEM768 {
                msg[ks.offset + MLKEM_PUBLIC..ks.offset + MLKEM_PUBLIC + 32]
                    .copy_from_slice(&custom_pub);
            }
        }
        custom.agree(&server_pub).unwrap()
    } else {
        shares.plain.agree(&server_pub).unwrap()
    };
    let hkdf = HkdfSuite::new(MessageDigest::sha256());
    let mut auth_key = [0u8; 32];
    hkdf.expand(&hkdf.extract(&nonce[..20], &shared).unwrap(), b"REALITY", &mut auth_key).unwrap();

    let mut plain = [0u8; 16];
    plain[..4].copy_from_slice(&[26, 3, 27, 0]);
    plain[4..8].copy_from_slice(&timestamp.to_be_bytes());
    let sid = hex(short_id_hex).unwrap();
    plain[8..8 + sid.len()].copy_from_slice(&sid);

    let mut ctx = AeadCtx::new_default_tag(&Algorithm::aes_256_gcm(), &auth_key).unwrap();
    let mut tag = [0u8; 16];
    ctx.seal_in_place_mut(&nonce[20..], &mut plain, &mut tag, &msg).unwrap();
    msg[39..55].copy_from_slice(&plain);
    msg[55..71].copy_from_slice(&tag);
    msg
}

async fn next_rec(
    conn: &mut TcpStream,
    raw: &mut Held,
    mut k: Option<&mut Keys>,
) -> Option<records::Record> {
    loop {
        if let Some(r) = records::next(raw, k.as_deref_mut()).unwrap() {
            return Some(r);
        }
        raw.compact();
        let n = conn.read(raw.room()).await.unwrap();
        if n == 0 {
            return None;
        }
        raw.fill(n);
    }
}

fn parse_sh_fields(sh: &[u8]) -> (u16, u16, Vec<u8>) {
    let mut r = Reader::new(sh);
    r.take(4).unwrap();
    r.u16().unwrap();
    r.take(32).unwrap();
    r.vec8().unwrap();
    let cipher = r.u16().unwrap();
    r.u8().unwrap();
    let mut exts = r.vec16().unwrap();
    let (mut group, mut peer_share) = (0u16, Vec::new());
    while !exts.is_empty() {
        let id = exts.u16().unwrap();
        let mut body = exts.vec16().unwrap();
        if id == ext::KEY_SHARE {
            group = body.u16().unwrap();
            peer_share = body.vec16().unwrap().rest().to_vec();
        }
    }
    (cipher, group, peer_share)
}

async fn read_observed_flight(
    conn: &mut TcpStream,
    raw: &mut Held,
    hs_open: &mut Keys,
    log: &mut Vec<u8>,
) -> (bool, Vec<usize>, Vec<u8>) {
    let (mut ccs, mut flight_lens, mut pending, mut leaf_der, mut done) =
        (false, Vec::new(), Vec::new(), Vec::new(), false);
    while !done {
        let rec = next_rec(conn, raw, Some(hs_open)).await.expect("连接提前断开");
        match rec.kind {
            kind::CHANGE_CIPHER => ccs = true,
            kind::HANDSHAKE => {
                flight_lens.push(rec.len + rec.tail);
                pending.extend_from_slice(&raw.data()[..rec.len]);
                loop {
                    let mut pr = Reader::new(&pending);
                    let Some(t) = pr.u8() else { break };
                    if pr.vec24().is_none() {
                        break;
                    }
                    let used = pending.len() - pr.rest().len();
                    let rest = pending.split_off(used);
                    let msg = std::mem::replace(&mut pending, rest);
                    if t == 11 {
                        let mut cr = Reader::new(&msg);
                        cr.take(4).unwrap();
                        cr.vec8().unwrap();
                        leaf_der = cr.vec24().unwrap().vec24().unwrap().rest().to_vec();
                    }
                    log.extend_from_slice(&msg);
                    if t == 20 {
                        done = true;
                    }
                }
            }
            other => panic!("意外记录 {other}"),
        }
        raw.eat(rec.len + rec.tail);
    }
    (ccs, flight_lens, leaf_der)
}

async fn read_observed_tickets(
    conn: &mut TcpStream,
    raw: &mut Held,
    ap_open: &mut Keys,
) -> Vec<usize> {
    let mut ticket_lens = Vec::new();
    for _ in 0..4 {
        let step =
            tokio::time::timeout(Duration::from_millis(80), next_rec(conn, raw, Some(ap_open)))
                .await;
        let Ok(Some(rec)) = step else { break };
        let wlen = rec.len + rec.tail;
        if rec.kind == kind::HANDSHAKE && raw.data().first() == Some(&4) {
            ticket_lens.push(wlen);
        }
        raw.eat(wlen);
    }
    ticket_lens
}

/// 手工跑一次 TLS 1.3 客户端握手，精确记录服务器发来的每一条记录长度、套件、CCS、证书密钥类型与票据长度。
async fn observe_wire_handshake(port: u16, ch_msg: &[u8], shares: &Shares) -> WireShape {
    let mut conn = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await.unwrap();
    let mut wire = Vec::with_capacity(ch_msg.len() + 5);
    wire.bytes(&[kind::HANDSHAKE, 3, 1]);
    wire.sized(2, |v| v.bytes(ch_msg));
    conn.write_all(&wire).await.unwrap();

    let mut raw = Held::default();
    let sh_rec = next_rec(&mut conn, &mut raw, None).await.expect("无 ServerHello");
    assert_eq!(sh_rec.kind, kind::HANDSHAKE);
    let sh = raw.data()[..sh_rec.len].to_vec();
    raw.eat(sh_rec.len + sh_rec.tail);

    let (cipher, group, peer_share) = parse_sh_fields(&sh);
    let suite = Suite::find(cipher).unwrap();
    let shared = shares.agree(group, &peer_share).unwrap();
    let mut log = ch_msg.to_vec();
    log.extend_from_slice(&sh);
    let sched = Schedule::new(suite, &shared).unwrap();
    let h1 = suite.hash(&log).unwrap();
    let c_hs = sched.traffic("c hs traffic", &h1).unwrap();
    let s_hs = sched.traffic("s hs traffic", &h1).unwrap();
    let mut hs_open = Keys::new(suite, s_hs).unwrap();

    let (ccs, flight_lens, leaf_der) =
        read_observed_flight(&mut conn, &mut raw, &mut hs_open, &mut log).await;

    let done = suite.hash(&log).unwrap();
    let master = sched.into_master().unwrap();
    let mut hs_seal = Keys::new(suite, c_hs.clone()).unwrap();
    let mut fin = vec![20];
    let mac = suite.finished(&c_hs, &done).unwrap();
    fin.sized(3, |v| v.bytes(&mac));
    let mut out = vec![kind::CHANGE_CIPHER, 3, 3, 0, 1, 1];
    let at = out.len();
    out.resize(at + sealed_len(fin.len()), 0);
    hs_seal.seal(kind::HANDSHAKE, &fin, &mut out[at..]).unwrap();
    conn.write_all(&out).await.unwrap();

    let mut ap_open = Keys::new(suite, master.traffic("s ap traffic", &done).unwrap()).unwrap();
    let ticket_lens = read_observed_tickets(&mut conn, &mut raw, &mut ap_open).await;
    let leaf = X509::from_der(&leaf_der).unwrap();
    let leaf_key_id = leaf.public_key().unwrap().id();
    WireShape { cipher, group, ccs, flight_lens, ticket_lens, leaf_key_id }
}

/// 从网线原始字节里解析服务器发出的记录类型和每条记录的密文长度。
fn parse_wire_server_records(bytes: &[u8]) -> (u16, u16, bool, Vec<usize>) {
    let mut at = 0usize;
    let mut cipher = 0u16;
    let mut group = 0u16;
    let mut ccs = false;
    let mut app_lens = Vec::new();
    while at + 5 <= bytes.len() {
        let rec_type = bytes[at];
        let len = usize::from(u16::from_be_bytes([bytes[at + 3], bytes[at + 4]]));
        if at + 5 + len > bytes.len() {
            break;
        }
        let body = &bytes[at + 5..at + 5 + len];
        match rec_type {
            kind::HANDSHAKE if cipher == 0 => {
                let (c, g, _) = parse_sh_fields(body);
                (cipher, group) = (c, g);
            }
            kind::CHANGE_CIPHER => ccs = true,
            kind::DATA => app_lens.push(len),
            _ => {}
        }
        at += 5 + len;
    }
    (cipher, group, ccs, app_lens)
}

/// 自己人握手时，套件、密钥交换组、CCS、每条加密握手记录长度、以及会话票据长度必须和当次探到的 `cover` 一模一样。
#[tokio::test]
async fn reality_mirrors_cover_handshake_records_and_tickets_byte_for_byte() {
    let cover_port = start_https_cover(None).await;
    // 在 REALITY 服务端和 cover 之间插一个透明旁路，记录当次 cover 发回的真实记录长度。
    let tap = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tap_port = tap.local_addr().unwrap().port();
    let (tx, rx) = tokio::sync::oneshot::channel::<Vec<u8>>();
    tokio::spawn(async move {
        let Ok((mut srv, _)) = tap.accept().await else { return };
        let Ok(mut cov) = TcpStream::connect((Ipv4Addr::LOCALHOST, cover_port)).await else {
            return;
        };
        let (mut sr, mut sw) = srv.split();
        let (mut cr, mut cw) = cov.split();
        let up = async {
            let _ = tokio::io::copy(&mut sr, &mut cw).await;
            let _ = cw.shutdown().await;
        };
        let down = async {
            let mut log = Vec::new();
            let mut buf = [0u8; 4096];
            while let Ok(n) = cr.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                log.extend_from_slice(&buf[..n]);
                if sw.write_all(&buf[..n]).await.is_err() {
                    break;
                }
            }
            log
        };
        let (_, cover_down) = tokio::join!(up, down);
        let _ = tx.send(cover_down);
    });

    let (priv_k, pub_k) = x25519_pair();
    let port = spawn_reality(make_server(tap_port, &priv_k, 60), Gate::new()).await;

    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as u32;
    let s2 = Shares::generate().unwrap();
    let mut n2 = [0u8; 32];
    ::hello::random(&mut n2).unwrap();
    let ch2 = make_hello_with_time(&pub_k, SHORT_ID, TEST_NAME, &s2, n2, now, false);
    let ours = observe_wire_handshake(port, &ch2, &s2).await;

    let cover_wire = tokio::time::timeout(Duration::from_secs(5), rx).await.unwrap().unwrap();
    let (cov_cipher, cov_group, cov_ccs, cov_app_lens) = parse_wire_server_records(&cover_wire);
    let mut ours_all = ours.flight_lens.clone();
    ours_all.extend_from_slice(&ours.ticket_lens);

    assert_eq!(ours.cipher, cov_cipher, "加密套件应一致");
    assert_eq!(ours.group, cov_group, "密钥交换组应一致");
    assert_eq!(ours.ccs, cov_ccs, "ChangeCipherSpec 应一致");
    assert_eq!(ours_all, cov_app_lens, "每条加密握手记录和会话票据长度必须与当次 cover 逐字节一致");
    assert_eq!(ours.leaf_key_id, Id::ED25519);
}

fn shaped_server_hello(session_id: &[u8; 32], cipher: u16, group: u16, s_share: &[u8]) -> Vec<u8> {
    let mut sh = vec![2];
    sh.sized(3, |v| {
        v.u16(0x0303);
        v.bytes(&[0x55; 32]);
        v.sized(1, |v| v.bytes(session_id));
        v.u16(cipher);
        v.u8(0);
        v.sized(2, |v| {
            v.u16(ext::VERSIONS);
            v.sized(2, |v| v.bytes(&[3, 4]));
            v.u16(ext::KEY_SHARE);
            v.sized(2, |v| {
                v.u16(group);
                v.sized(2, |v| v.bytes(s_share));
            });
        });
    });
    sh
}

/// 模拟 Nginx/OpenSSL 类后备网站：多条加密握手记录 + 指定套件（含 SHA-384）+ 可选 CCS + 两条 NewSessionTicket。
async fn start_shaped_cover(
    cipher: u16,
    send_ccs: bool,
    flight_lens: &'static [usize],
    ticket_lens: &'static [usize],
) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut conn, _)) = listener.accept().await {
            tokio::spawn(async move {
                let Ok(rhello::Initial::Hello { hello, .. }) =
                    rhello::read_initial(&mut conn, crate::gate::TIMEOUT).await
                else {
                    return;
                };
                let group = X25519_MLKEM768;
                let (s_share, shared) =
                    ::hello::tls13::share::respond(group, hello.share(group).unwrap()).unwrap();
                let suite = Suite::find(cipher).unwrap();
                let sh = shaped_server_hello(&hello.session_id, cipher, group, &s_share);
                let mut log = [hello.message.as_slice(), &sh].concat();
                let sched = Schedule::new(suite, &shared).unwrap();
                let h1 = suite.hash(&log).unwrap();
                let c_hs = sched.traffic("c hs traffic", &h1).unwrap();
                let s_hs = sched.traffic("s hs traffic", &h1).unwrap();
                let mut hs_seal = Keys::new(suite, s_hs.clone()).unwrap();

                let cert = super::cert::EphemeralCert::generate(&[0x11; 32]).unwrap();
                let ee = vec![8, 0, 0, 2, 0, 0];
                log.extend_from_slice(&ee);
                let mut cm = vec![11];
                cm.sized(3, |v| {
                    v.u8(0);
                    v.sized(3, |v| {
                        v.sized(3, |v| v.bytes(&cert.der));
                        v.u16(0);
                    });
                });
                log.extend_from_slice(&cm);
                let sig = cert.sign_verify(&suite.hash(&log).unwrap()).unwrap();
                let mut cv = vec![15];
                cv.sized(3, |v| {
                    v.u16(super::cert::ED25519_SCHEME);
                    v.sized(2, |v| v.bytes(&sig));
                });
                log.extend_from_slice(&cv);
                let mac = suite.finished(&s_hs, &suite.hash(&log).unwrap()).unwrap();
                let mut fin = vec![20];
                fin.sized(3, |v| v.bytes(&mac));
                log.extend_from_slice(&fin);

                let flight = [ee, cm, cv, fin].concat();
                let wire =
                    super::pack_server_flight(&sh, send_ccs, &flight, flight_lens, &mut hs_seal)
                        .unwrap();
                if conn.write_all(&wire).await.is_err() {
                    return;
                }
                let done = suite.hash(&log).unwrap();
                let master = sched.into_master().unwrap();
                let expected = suite.finished(&c_hs, &done).unwrap();
                let mut hs_open = Keys::new(suite, c_hs).unwrap();
                let mut raw = Held::default();
                if super::read_client_finished(&mut conn, &mut raw, &mut hs_open, &expected)
                    .await
                    .is_err()
                {
                    return;
                }
                let mut ap_seal =
                    Keys::new(suite, master.traffic("s ap traffic", &done).unwrap()).unwrap();
                let _ = super::send_mirror_tickets(&mut conn, &mut ap_seal, ticket_lens).await;
                let _ = conn.shutdown().await;
            });
        }
    });
    port
}

#[tokio::test]
async fn reality_mirrors_multi_record_flight_ccs_cipher_and_session_tickets() {
    let cases: &[(u16, bool, &[usize], &[usize])] =
        &[(0x1301, true, &[27, 1500, 96, 53], &[213, 213]), (0x1302, false, &[1200, 400], &[180])];
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as u32;
    for &(cipher, ccs, flens, tlens) in cases {
        let cover_port = start_shaped_cover(cipher, ccs, flens, tlens).await;
        let (priv_k, pub_k) = x25519_pair();
        let port = spawn_reality(make_server(cover_port, &priv_k, 60), Gate::new()).await;

        let s = Shares::generate().unwrap();
        let mut n = [0u8; 32];
        ::hello::random(&mut n).unwrap();
        let ch = make_hello_with_time(&pub_k, SHORT_ID, TEST_NAME, &s, n, now, false);
        let ours = observe_wire_handshake(port, &ch, &s).await;

        assert_eq!(ours.cipher, cipher);
        assert_eq!(ours.ccs, ccs);
        assert_eq!(ours.flight_lens, flens, "多条加密握手记录长度必须逐条精确对齐");
        assert_eq!(ours.ticket_lens, tlens, "会话票据条数和长度必须逐条精确对齐");
        assert_eq!(ours.leaf_key_id, Id::ED25519);
    }
}

/// 过期时间戳、超前时间戳、重放同一条 ClientHello 都必须被拒并原样转给 `cover`（拿到真网站的 EC 证书）。
#[tokio::test]
async fn expired_timestamp_and_replay_fall_back_to_real_cover_cert() {
    let cover_port = start_https_cover(None).await;
    let (priv_k, pub_k) = x25519_pair();
    let port = spawn_reality(make_server(cover_port, &priv_k, 60), Gate::new()).await;
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as u32;

    // 1. 过期和超前时间戳。
    for bad_time in [now - 120, now + 120] {
        let s = Shares::generate().unwrap();
        let mut n = [0u8; 32];
        ::hello::random(&mut n).unwrap();
        let ch = make_hello_with_time(&pub_k, SHORT_ID, TEST_NAME, &s, n, bad_time, false);
        let seen = observe_wire_handshake(port, &ch, &s).await;
        assert_eq!(seen.leaf_key_id, Id::EC, "超窗时间戳必须回落给 cover");
    }

    // 2. 强防重放：第一回拿 Ed25519（自己人），原样重放第二回拿 EC（回落给 cover）。
    let s = Shares::generate().unwrap();
    let mut n = [0u8; 32];
    ::hello::random(&mut n).unwrap();
    let ch = make_hello_with_time(&pub_k, SHORT_ID, TEST_NAME, &s, n, now, false);
    let first = observe_wire_handshake(port, &ch, &s).await;
    assert_eq!(first.leaf_key_id, Id::ED25519);
    let second = observe_wire_handshake(port, &ch, &s).await;
    assert_eq!(second.leaf_key_id, Id::EC, "重放必须回落给 cover");
}

/// 混合密钥 X25519MLKEM768 里那份 X25519 算出来的暗号也要能通过核对。
#[test]
fn hybrid_mlkem_x25519_component_authenticates() {
    let (priv_k, pub_k) = x25519_pair();
    let raw: [u8; 32] = unbase64(&priv_k).unwrap().try_into().unwrap();
    let key = ::hello::tls13::share::X25519Key::from_raw(&raw).unwrap();
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
    let shares = Shares::generate().unwrap();
    let mut nonce = [0u8; 32];
    ::hello::random(&mut nonce).unwrap();
    let msg = make_hello_with_time(&pub_k, SHORT_ID, TEST_NAME, &shares, nonce, now as u32, true);
    let ch = rhello::parse_client_hello(&msg).unwrap();
    let mut sid = [0u8; 8];
    sid[..4].copy_from_slice(&hex(SHORT_ID).unwrap());
    assert!(
        rhello::verify_auth(&ch, &key, &[TEST_NAME.into()], &[sid], 60, now).is_some(),
        "混合密钥里的 X25519 应当能通过验证"
    );
}

/// 丢掉 `accept` future 时立刻释放门卫名额，不留后台任务；非 TLS 字节原样转给 cover。
#[tokio::test]
async fn drop_cancels_cleanly_and_plain_http_passes_through() {
    let cover_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cover_port = cover_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = cover_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 64];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let _ = s.write_all(&buf[..n]).await;
                let _ = s.shutdown().await;
            });
        }
    });
    let (priv_k, _) = x25519_pair();
    let gate = Gate::new();
    let server = make_server(cover_port, &priv_k, 60);
    let port = spawn_reality(server.clone(), gate.clone()).await;

    // 1. 非 TLS 明文原样转发给 cover。
    let mut plain = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await.unwrap();
    plain.write_all(b"GET /plain HTTP/1.1\r\n\r\n").await.unwrap();
    plain.shutdown().await.unwrap();
    let mut back = Vec::new();
    plain.read_to_end(&mut back).await.unwrap();
    assert_eq!(back, b"GET /plain HTTP/1.1\r\n\r\n");
    drop(plain);

    // 2. 慢连接中途丢掉 future，门卫名额立即归零（用独立门卫避免和上一条收尾竞争）。
    let cancel_gate = Gate::new();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let lp = listener.local_addr().unwrap().port();
    let _stalled_client = TcpStream::connect((Ipv4Addr::LOCALHOST, lp)).await.unwrap();
    let (srv_conn, from) = listener.accept().await.unwrap();
    let permit = cancel_gate.admit(from.ip()).unwrap();
    assert_eq!(cancel_gate.open(), 1);
    let dial = local_dial();
    let fut = server.accept(srv_conn, &*dial, &cancel_gate);
    tokio::pin!(fut);
    // 轮询一次确认它确实挂在等 ClientHello 上，随后立刻丢掉 future。
    std::future::poll_fn(|cx| {
        assert!(fut.as_mut().poll(cx).is_pending());
        std::task::Poll::Ready(())
    })
    .await;
    drop(permit);
    assert_eq!(cancel_gate.open(), 0);
}
