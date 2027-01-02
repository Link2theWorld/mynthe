//! `ping`：交出去、回得对、真的送出去问、问得太多也不挡别人。

use super::*;
use crate::packet::{Frag, IpHead, set_hops};
use crate::ping::Echo;
use crate::reassemble::Reassembler;
use crate::{Arrivals, Ask, Pong, asked, message, reply};

const US: [&str; 2] = ["10.0.0.1", "fd00::1"];
const THEM: [&str; 2] = ["10.0.0.9", "fd00::9"];
const FAR: [&str; 2] = ["8.8.8.8", "2001:4860:4860::8888"];

fn ask(hops: u8, seq: u16, data: &[u8]) -> Ask {
    Ask { hops, seq, data: Bytes::copy_from_slice(data) }
}

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

/// 一台收下所有连接的栈，和插在它上面的网线。
fn server() -> (Stack, Arrivals, Arc<WireHalf>) {
    let (near, far) = wire_pair(WireConfig::default());
    let (stack, arrivals) = Stack::start(shape_server(1500), near);
    (stack, arrivals, far)
}

async fn say(wire: &WireHalf, from: &str, to: &str, hops: u8, echo: &Echo<'_>) {
    let mut pkts = Vec::new();
    assert!(echo.build(ip(from), ip(to), 1500, 77, &mut pkts));
    assert!(pkts.iter().all(|p| p.len() <= 1500));
    pkts.iter_mut().for_each(|p| set_hops(p, hops));
    wire.send(&mut pkts).await.unwrap();
}

/// 收一个完整的回音：从哪里来、还能过几个路由器、是什么。
async fn hear(wire: &WireHalf) -> Option<(IpHead, u16, u16, Vec<u8>)> {
    let (mut pieces, now) = (Reassembler::default(), Instant::now());
    loop {
        let mut got = Vec::new();
        timeout(Duration::from_millis(300), wire.recv(&mut got)).await.ok()?.unwrap();
        for pkt in got {
            let (head, body) = match parse_ip(&pkt).unwrap() {
                ParsedIp::Complete(h) => (h, pkt[h.header_len..h.total_len].to_vec()),
                ParsedIp::Fragment(f) => {
                    let part = &pkt[f.header_len..f.total_len];
                    let Some(body) = pieces.insert(f, part, now) else { continue };
                    let Frag { src, dst, proto, hops, .. } = f;
                    let (header_len, total_len) = (0, body.len());
                    (IpHead { src, dst, proto, hops, header_len, total_len }, body)
                }
            };
            let echo = Echo::parse(&head, &body).unwrap();
            assert!(!echo.asks);
            return Some((head, echo.id, echo.seq, echo.data.to_vec()));
        }
    }
}

/// 问别人的交出去，照收的人说的回；编号、序号、内容和来的一样，大包和 IPv6 也对。
#[tokio::test]
async fn pings_to_others_are_handed_out() {
    let (_stack, mut arrivals, wire) = server();
    for (from, to) in THEM.into_iter().zip(FAR) {
        for size in [0, 56, 1452, 1473, 4000, 65_400] {
            let data: Vec<u8> = (0..size).map(|i| (i * 31 + 7) as u8).collect();
            let echo = Echo { asks: true, id: 0xbeef, seq: size as u16, data: &data };
            say(&wire, from, to, 9, &echo).await;
            let Some(Arrival::Ping(ping)) = arrivals.next().await else { panic!("没交出来") };
            assert_eq!((ping.from, ping.to, ping.ask.hops), (ip(from), ip(to), 9));
            assert_eq!((ping.ask.seq, &ping.ask.data[..]), (size as u16, &data[..]));
            ping.answer(&Pong { hops: Some(51), data: ping.ask.data.clone() });
            let (head, id, seq, back) = hear(&wire).await.unwrap();
            assert_eq!((head.src, head.dst, head.hops), (ip(to), ip(from), 51));
            assert_eq!((id, seq, &back[..]), (0xbeef, size as u16, &data[..]), "{to} {size}");
        }
        // 丢掉就是不回。
        say(&wire, from, to, 64, &Echo { asks: true, id: 1, seq: 1, data: b"x" }).await;
        drop(arrivals.next().await);
        assert!(hear(&wire).await.is_none());
    }
}

/// 问我们自己的当场回，不用别人管，跳数剩得再少也回。
#[tokio::test]
async fn our_own_address_answers_at_once() {
    let (_stack, _arrivals, wire) = server();
    for (from, to) in THEM.into_iter().zip(US) {
        say(&wire, from, to, 1, &Echo { asks: true, id: 5, seq: 6, data: b"hi" }).await;
        let (head, id, seq, back) = hear(&wire).await.unwrap();
        assert_eq!((head.src, head.hops), (ip(to), 64));
        assert_eq!((id, seq, &back[..]), (5, 6, &b"hi"[..]));
    }
}

/// 坏的、不是问的都不理。
#[tokio::test]
async fn broken_ones_are_ignored() {
    let (_stack, _arrivals, wire) = server();
    for (from, to) in THEM.into_iter().zip(US) {
        let mut pkts = Vec::new();
        for asks in [true, false] {
            let echo = Echo { asks, id: 5, seq: 6, data: b"hi" };
            assert!(echo.build(ip(from), ip(to), 1500, 1, &mut pkts));
        }
        *pkts[0].last_mut().unwrap() ^= 1;
        wire.send(&mut pkts).await.unwrap();
        assert!(hear(&wire).await.is_none());
    }
}

/// 真的送出去问，把对方的回音带回来。对方没回、栈停了，都不会一直占着位子。
#[tokio::test]
async fn asks_through_the_tunnel() {
    let (near, far) = wire_pair(WireConfig::default());
    let (us, _) = Stack::start(shape_client(1500), near);
    let (_them, mut arrivals) = Stack::start(shape_server(1500), far);
    let big = vec![7; 3000];
    for (own, other) in US.into_iter().zip(FAR) {
        let pong = us.ping(ip(own), &ask(64, 3, &big)).await.unwrap();
        assert_eq!((pong.hops, &pong.data[..]), (Some(64), &big[..]));
        let asking = async { us.ping(ip(other), &ask(30, 4, b"abc")).await.unwrap() };
        let answering = async {
            let Some(Arrival::Ping(ping)) = arrivals.next().await else { panic!() };
            assert_eq!((ping.ask.hops, ping.ask.seq, &ping.ask.data[..]), (30, 4, &b"abc"[..]));
            ping.answer(&Pong { hops: Some(44), data: ping.ask.data.clone() });
        };
        let (pong, ()) = tokio::join!(asking, answering);
        assert_eq!(pong.hops, Some(44));
        let again = ask(30, 5, b"abc");
        let silent = us.ping(ip(other), &again);
        assert!(timeout(Duration::from_millis(50), silent).await.is_err());
        drop(arrivals.next().await);
    }
    assert_eq!(us.inner.udp.pings.len(), 0);
}

/// ping 得再多也不占满，新来的连接还有位子。
#[tokio::test]
async fn a_flood_leaves_room_for_connections() {
    let (_stack, arrivals, wire) = server();
    for seq in 0..2000 {
        say(&wire, THEM[0], FAR[0], 64, &Echo { asks: true, id: 1, seq, data: b"" }).await;
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!((1..=512).contains(&arrivals.rx.len()), "{}", arrivals.rx.len());
}

/// 系统交来的问认得出来，拼给系统的答对方也认得。
#[test]
fn speaks_through_the_system() {
    let (from, to): (IpAddr, IpAddr) = ("10.0.0.2".parse().unwrap(), "1.1.1.1".parse().unwrap());
    let ask = Ask { hops: 9, seq: 7, data: Bytes::from_static(b"hello") };
    let body = message(false, 0x1234, &ask);
    let (id, heard) = asked(from, to, 9, &body).unwrap();
    assert_eq!((id, heard.hops, heard.seq, &heard.data[..]), (0x1234, 9, 7, &b"hello"[..]));

    let answer = reply(false, 0x1234, 7, b"hello");
    assert_eq!((answer[0], &answer[4..]), (0, &body[4..]), "种类是答，别的一样");
    assert!(asked(to, from, 9, &answer).is_none(), "答不是问");
    // 短了、坏了的都不认。
    for cut in 0..body.len() {
        assert!(asked(from, to, 9, &body[..cut]).is_none(), "{cut}");
        let mut bad = body.clone();
        bad[cut] ^= 1;
        assert!(asked(from, to, 9, &bad).is_none(), "{cut}");
    }
}
