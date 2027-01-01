//! 乱数据入口：覆盖 WireGuard 握手与解包、以及“建立会话后再喂乱数据”的深层状态机测试。
//!
//! 管：为 `FUZZ` 提供纯同步、绝不崩溃的测试入口（含已握手会话状态下的 WireGuard、会合、探路、中转）。
//! 不管：正常网络运行路径。

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use boringtun::noise::handshake::parse_handshake_anon;
use boringtun::noise::rate_limiter::RateLimiter;
use boringtun::noise::{Packet, Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use tokio::time::Instant;

use crate::engine::{HANDSHAKE_RATE_LIMIT, WG_OVERHEAD};
use crate::meet_wire::{decode_msg, parse_meet_udp};
use crate::packets::{decrement_hop, ip_src_dst};
use crate::probe::{ProbePacket, ProbePeer};
use crate::probe_wire::ProbeKey;
use crate::relay::{parse_relay, rewrite_relay_id};

/// 乱数据入口：任意字节作为标准 WireGuard 报文喂给限速器、匿名握手解析和解包器。
pub fn fuzz_wg_dispatch(data: &[u8]) {
    let priv_a = StaticSecret::from([7u8; 32]);
    let pub_a = PublicKey::from(&priv_a);
    let priv_b = StaticSecret::from([9u8; 32]);
    let pub_b = PublicKey::from(&priv_b);
    let rl = Arc::new(RateLimiter::new(&pub_a, HANDSHAKE_RATE_LIMIT));
    let mut cookie = [0u8; 64];
    if let Ok(Packet::HandshakeInit(init)) =
        rl.verify_packet(Some(IpAddr::V4(Ipv4Addr::LOCALHOST)), data, &mut cookie)
    {
        let _ = parse_handshake_anon(&priv_a, &pub_a, &init);
    }
    let mut tunn = Tunn::new(priv_a, pub_b, None, None, 1, Some(rl));
    let mut out = vec![0u8; data.len().max(256) + WG_OVERHEAD];
    let _ = tunn.decapsulate(None, data, &mut out);
}

/// 乱数据入口：先完成真实双向 WireGuard 握手并派生探路密钥，再把任意字节喂给各条已连好的路径。
pub fn fuzz_established(data: &[u8]) {
    let raw_a = [3u8; 32];
    let raw_b = [5u8; 32];
    let pub_a = PublicKey::from(&StaticSecret::from(raw_a)).to_bytes();
    let pub_b = PublicKey::from(&StaticSecret::from(raw_b)).to_bytes();

    let mut tunn_a =
        Tunn::new(StaticSecret::from(raw_a), PublicKey::from(pub_b), None, None, 1, None);
    let mut tunn_b =
        Tunn::new(StaticSecret::from(raw_b), PublicKey::from(pub_a), None, None, 2, None);

    let mut buf = vec![0u8; data.len().max(256) + WG_OVERHEAD];
    // 1. 完成一次真实三次报文 WireGuard 握手。
    let init = match tunn_a.format_handshake_initiation(&mut buf, false) {
        TunnResult::WriteToNetwork(p) => p.to_vec(),
        _ => return,
    };
    let resp = match tunn_b.decapsulate(None, &init, &mut buf) {
        TunnResult::WriteToNetwork(p) => p.to_vec(),
        _ => return,
    };
    let keep = match tunn_a.decapsulate(None, &resp, &mut buf) {
        TunnResult::WriteToNetwork(p) => p.to_vec(),
        _ => return,
    };
    let _ = tunn_b.decapsulate(None, &keep, &mut buf);

    // 2. 把任意字节直接喂给已建立会话的 WireGuard 解包。
    let _ = tunn_b.decapsulate(None, data, &mut buf);
    // 3. 把任意字节伪装成合法加密隧道内 IP 报文（由 A 加密后交给 B 解密再走内层路由与会合解析）。
    if data.len() <= 1400
        && let TunnResult::WriteToNetwork(enc) = tunn_a.encapsulate(data, &mut buf)
    {
        let wire = enc.to_vec();
        let mut dec = vec![0u8; wire.len() + WG_OVERHEAD];
        if let TunnResult::WriteToTunnelV4(ip, _) | TunnResult::WriteToTunnelV6(ip, _) =
            tunn_b.decapsulate(None, &wire, &mut dec)
        {
            let _ = ip_src_dst(ip);
            let own = [IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))];
            if let Some(payload) = parse_meet_udp(ip, &own) {
                let _ = decode_msg(payload);
            }
            let _ = decrement_hop(ip);
        }
    }
    // 4. 已派生的探路密钥与探路状态机喂入任意字节与合法加密探路包。
    if let Some(mut key) = ProbeKey::derive(&raw_b, &pub_b, &pub_a, None) {
        let mut probe_peer = ProbePeer::new();
        let mut cur = None;
        let from = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9999);
        let now = Instant::now();
        if let Some((nonce, msg)) = key.open(data) {
            let pkt_in = ProbePacket { from, nonce, msg };
            let _ = probe_peer.on_incoming(pkt_in, &mut key, &mut cur, now);
        }
    }
    // 5. 中转报文头解析与原地改写。
    let _ = parse_relay(data);
    let mut copy = data.to_vec();
    let _ = rewrite_relay_id(&mut copy, 1);
}
