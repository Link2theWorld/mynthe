//! 最小 Shadowsocks UDP 服务端（只在测试时编译），复用 `crypto`、`addr`、`packet` 的报文读写。
//!
//! 管：本地 127.0.0.1 UDP 回显服务端及故障注入（重放、坏时间戳、错会话编号、换会话加旧包晚到、乱序突发）。
//! 不管：正式运行代码。

use std::io;

use hello::wire::{Put, Reader};
use model::Dest;
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;

use super::super::Clock;
use super::super::addr::{read_addr, write_addr};
use super::super::crypto::{AesEcb, BLOCK_LEN, Keys, NONCE_LEN, TAG_LEN, XCHACHA_NONCE_LEN};
use super::super::frame::{MAX_PADDING, MAX_TIME_DIFF};
use super::super::packet::{HEADER_CLIENT_PACKET, HEADER_SERVER_PACKET, SEPARATE_HEADER_LEN};

#[derive(Clone)]
pub enum UdpFault {
    None,
    ReplayOnce,
    BadTimestamp(i64),
    WrongClientSession,
    SwitchSessionWithLateOld,
    OutOfOrderBurst,
}

pub struct MockUdpServer {
    pub port: u16,
    task: JoinHandle<()>,
}

impl Drop for MockUdpServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl MockUdpServer {
    pub async fn start(keys: Keys, clock: Clock, fault: UdpFault) -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = socket.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            let _ = run_udp_server(socket, keys, clock, fault).await;
        });
        Self { port, task }
    }
}

fn as_tag(slice: &[u8]) -> &[u8; TAG_LEN] {
    slice.try_into().unwrap()
}

async fn run_udp_server(
    socket: UdpSocket,
    keys: Keys,
    clock: Clock,
    fault: UdpFault,
) -> io::Result<()> {
    let mut buf = vec![0u8; 65_536];
    let (mut server_sid, mut server_pid, mut count) = ([0x11u8; 8], 0u64, 0u64);
    let (mut old_sid, mut old_pid) = (None, 0u64);
    loop {
        let (n, peer) = socket.recv_from(&mut buf).await?;
        let (client_sid, dest, payload) = decode_udp_client(&keys, &mut buf[..n], clock.now());
        count += 1;
        let ts = match fault {
            UdpFault::BadTimestamp(off) => clock.now().wrapping_add_signed(off),
            _ => clock.now(),
        };
        let echo_sid = if matches!(fault, UdpFault::WrongClientSession) {
            [client_sid[0] ^ 0xff, 2, 3, 4, 5, 6, 7, 8]
        } else {
            client_sid
        };
        if matches!(fault, UdpFault::SwitchSessionWithLateOld) && count == 2 {
            old_sid = Some(server_sid);
            old_pid = server_pid;
            server_sid = [0x22u8; 8];
            server_pid = 0;
        }
        if matches!(fault, UdpFault::OutOfOrderBurst) {
            for pid in [5u64, 3, 4, 2, 0, 3] {
                let pkt =
                    encode_udp_server(&keys, server_sid, pid, echo_sid, ts, &dest, &[pid as u8]);
                socket.send_to(&pkt, peer).await?;
            }
            continue;
        }
        let pkt = encode_udp_server(&keys, server_sid, server_pid, echo_sid, ts, &dest, &payload);
        server_pid += 1;
        socket.send_to(&pkt, peer).await?;
        if matches!(fault, UdpFault::BadTimestamp(_) | UdpFault::WrongClientSession) {
            // 紧跟着发一个合法哨兵包，证明上面的坏包是真的被收下并丢弃，而不是超时碰运气。
            let good = encode_udp_server(
                &keys,
                server_sid,
                server_pid,
                client_sid,
                clock.now(),
                &dest,
                b"sentinel-ok",
            );
            server_pid += 1;
            socket.send_to(&good, peer).await?;
        }
        if matches!(fault, UdpFault::ReplayOnce) {
            socket.send_to(&pkt, peer).await?;
        }
        if matches!(fault, UdpFault::SwitchSessionWithLateOld)
            && count == 2
            && let Some(prev) = old_sid
        {
            let late = encode_udp_server(&keys, prev, old_pid, echo_sid, ts, &dest, b"late-old");
            socket.send_to(&late, peer).await?;
        }
    }
}

fn decode_udp_client(keys: &Keys, pkt: &mut [u8], now: u64) -> ([u8; 8], Dest, Vec<u8>) {
    if !keys.method.is_2022() {
        let (salt, rest) = pkt.split_at_mut(keys.method.salt_len());
        let bl = rest.len() - TAG_LEN;
        let (body, tag) = rest.split_at_mut(bl);
        keys.udp_aead(salt).unwrap().open_in_place(&[0; NONCE_LEN], body, as_tag(tag)).unwrap();
        let mut r = Reader::new(body);
        return ([0; 8], read_addr(&mut r).unwrap(), r.rest().to_vec());
    }
    if keys.method.is_xchacha_udp() {
        let (nonce, rest) = pkt.split_at_mut(XCHACHA_NONCE_LEN);
        let bl = rest.len() - TAG_LEN;
        let (body, tag) = rest.split_at_mut(bl);
        keys.udp_aead(&[]).unwrap().open_in_place(nonce, body, as_tag(tag)).unwrap();
        let mut r = Reader::new(body);
        let (sid, _pid) = (r.array::<8>().unwrap(), r.array::<8>().unwrap());
        let (dest, payload) = parse_2022_client_inner(&mut r, now);
        return (sid, dest, payload);
    }
    let mut ecb0 = AesEcb::decryptor(keys.method, keys.udp_separate_key().as_slice()).unwrap();
    let sep = ecb0.process(pkt[..SEPARATE_HEADER_LEN].try_into().unwrap()).unwrap();
    let mut at = SEPARATE_HEADER_LEN;
    for (ipsk, expected_hash) in keys.identity_keys.iter().zip(&keys.next_key_hashes) {
        let mut ecb = AesEcb::decryptor(keys.method, ipsk.as_slice()).unwrap();
        let mut plain = ecb.process(pkt[at..at + BLOCK_LEN].try_into().unwrap()).unwrap();
        plain.iter_mut().zip(&sep).for_each(|(p, s)| *p ^= *s);
        assert_eq!(&plain, expected_hash, "UDP SIP023 身份头不对");
        at += BLOCK_LEN;
    }
    let sid: [u8; 8] = sep[..8].try_into().unwrap();
    let rest = &mut pkt[at..];
    let bl = rest.len() - TAG_LEN;
    let (body, tag) = rest.split_at_mut(bl);
    keys.udp_aead(&sid).unwrap().open_in_place(&sep[4..16], body, as_tag(tag)).unwrap();
    let (dest, payload) = parse_2022_client_inner(&mut Reader::new(body), now);
    (sid, dest, payload)
}

fn parse_2022_client_inner(r: &mut Reader<'_>, now: u64) -> (Dest, Vec<u8>) {
    assert_eq!(r.u8().unwrap(), HEADER_CLIENT_PACKET);
    assert!(now.abs_diff(u64::from_be_bytes(r.array::<8>().unwrap())) <= MAX_TIME_DIFF);
    let pad = usize::from(r.u16().unwrap());
    assert!(pad <= MAX_PADDING);
    let _ = r.take(pad).unwrap();
    (read_addr(r).unwrap(), r.rest().to_vec())
}

fn encode_udp_server(
    keys: &Keys,
    server_sid: [u8; 8],
    server_pid: u64,
    client_sid: [u8; 8],
    now: u64,
    from: &Dest,
    payload: &[u8],
) -> Vec<u8> {
    if !keys.method.is_2022() {
        let mut salt = vec![0u8; keys.method.salt_len()];
        hello::random(&mut salt).unwrap();
        let mut body = Vec::new();
        write_addr(&mut body, from).unwrap();
        body.extend_from_slice(payload);
        let mut tag = [0u8; TAG_LEN];
        keys.udp_aead(&salt).unwrap().seal_in_place(&[0; NONCE_LEN], &mut body, &mut tag).unwrap();
        return [salt, body, tag.to_vec()].concat();
    }
    let mut body = Vec::new();
    if keys.method.is_xchacha_udp() {
        body.extend_from_slice(&server_sid);
        body.extend_from_slice(&server_pid.to_be_bytes());
    }
    body.u8(HEADER_SERVER_PACKET);
    body.bytes(&now.to_be_bytes());
    body.bytes(&client_sid);
    body.u16(0);
    write_addr(&mut body, from).unwrap();
    body.bytes(payload);
    if keys.method.is_xchacha_udp() {
        let mut nonce = [0u8; XCHACHA_NONCE_LEN];
        hello::random(&mut nonce).unwrap();
        let mut tag = [0u8; TAG_LEN];
        keys.udp_aead(&[]).unwrap().seal_in_place(&nonce, &mut body, &mut tag).unwrap();
        return [nonce.to_vec(), body, tag.to_vec()].concat();
    }
    let mut sep = [0u8; SEPARATE_HEADER_LEN];
    sep[..8].copy_from_slice(&server_sid);
    sep[8..16].copy_from_slice(&server_pid.to_be_bytes());
    let enc_sep =
        AesEcb::encryptor(keys.method, keys.main_key.as_slice()).unwrap().process(&sep).unwrap();
    let mut tag = [0u8; TAG_LEN];
    keys.udp_aead(&server_sid).unwrap().seal_in_place(&sep[4..16], &mut body, &mut tag).unwrap();
    [enc_sep.to_vec(), body, tag.to_vec()].concat()
}
