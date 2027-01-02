//! 旧版三种加密：认不出来的、重放的、把我们的回答送回来的，都一声不吭；几个人共用一个口子。

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use line::parts::ss::crypto::{Keys, Method, Nonce, legacy_aead};
use line::parts::ss::frame::seal_chunk_into;
use line::parts::ss::packet::UdpSend;
use model::Dest;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio::time::timeout;

use super::rig::{encode_req, make_parts};
use crate::tests::exercise::{ProbeOutcome, run_probe};
use crate::{Arrival, Door, ServeError};

const METHODS: [(&str, Method); 3] = [
    ("aes-128-gcm", Method::Aes128Gcm),
    ("aes-256-gcm", Method::Aes256Gcm),
    ("chacha20-ietf-poly1305", Method::ChaCha20IetfPoly1305),
];

fn door(method: &str) -> Arc<dyn Door> {
    let users = vec![("甲", "first password"), ("乙", "第二个密码")];
    crate::build(make_parts(users, 8, &format!("method = \"{method}\"\n"))).unwrap()
}

async fn open(door: Arc<dyn Door>) -> (SocketAddr, mpsc::Receiver<Arrival>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = mpsc::channel(64);
    tokio::spawn(async move {
        while let Ok((conn, from)) = listener.accept().await {
            let (door, tx) = (door.clone(), tx.clone());
            tokio::spawn(async move { door.tcp(conn, from, tx).await });
        }
    });
    (addr, rx)
}

fn dest() -> Dest {
    Dest::parse("198.51.100.9:443").unwrap()
}

#[test]
fn settings_are_checked() {
    let build = |users: &[(&str, &str)], settings: &str| {
        crate::build(make_parts(users.to_vec(), 8, settings)).map(drop)
    };
    for (name, _) in METHODS {
        let method = format!("method = \"{name}\"\n");
        build(&[("甲", "a"), ("乙", "b")], &method).unwrap();
        for (users, more) in [
            (&[("甲", "a"), ("乙", "a")][..], ""),
            (&[("甲", "")][..], ""),
            (&[("甲", "a")][..], "key = \"b\"\n"),
        ] {
            let error = build(users, &format!("{method}{more}")).unwrap_err();
            assert!(matches!(error, ServeError::Field(_)), "{error}");
        }
    }
}

/// 认不出来的只看得到一个不说话、到点就断的端口，和 2022 版一模一样。
#[tokio::test(start_paused = true)]
async fn strangers_get_only_silence() {
    for (name, method) in METHODS {
        let (addr, mut rx) = open(door(name)).await;
        let good = encode_req(method, "first password", 7, &dest(), b"hi", 0);
        let mut friend = TcpStream::connect(addr).await.unwrap();
        friend.write_all(&good).await.unwrap();
        let Some(Arrival::Stream { mut stream, seat, to, .. }) = rx.recv().await else { panic!() };
        assert_eq!((seat.name(), to), ("甲", dest()));
        stream.write_all(b"an answer long enough to hold an address").await.unwrap();
        stream.flush().await.unwrap();
        let mut answer = vec![0; 128];
        let got = friend.read(&mut answer).await.unwrap();

        let wrong = encode_req(method, "wrong", 8, &dest(), b"hi", 0);
        let mut broken = encode_req(method, "first password", 9, &dest(), b"hi", 0);
        *broken.last_mut().unwrap() ^= 1;
        let port = encode_req(method, "first password", 10, &Dest::new(dest().host, 0), b"", 0);
        for (what, said) in [
            ("什么都不说", &[][..]),
            ("说一半", &good[..20]),
            ("密码不对", &wrong),
            ("内容改过", &broken),
            ("端口是零", &port),
            ("重放", &good),
            ("把我们的回答送回来", &answer[..got]),
        ] {
            let seen = run_probe(addr, &[said], false).await;
            let want = ProbeOutcome { bytes: 0, eof_clean: true, elapsed_secs: 60 };
            assert_eq!(seen, want, "{name} {what}");
        }
        assert!(rx.try_recv().is_err(), "{name}");
    }
}

/// 一个字节一个字节地来、地址分在好几块里，都要认得。
#[tokio::test]
async fn slow_and_chopped_openings_are_understood() {
    for (name, method) in METHODS {
        let (addr, mut rx) = open(door(name)).await;
        let keys = Keys::parse(method, "第二个密码").unwrap();
        let salt = vec![3; method.salt_len()];
        let mut aead = legacy_aead(method, &keys.main_key, &salt).unwrap();
        let (mut nonce, mut wire) = (Nonce::default(), salt);
        let said = b"\x03\x09a.example\x01\xbbhello";
        for piece in [&said[..1], &said[1..6], &said[6..]] {
            let mut sealed = vec![0; 128];
            let n = seal_chunk_into(&mut aead, &mut nonce, piece, &mut sealed).unwrap();
            wire.extend_from_slice(&sealed[..n]);
        }
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.set_nodelay(true).unwrap();
        for byte in wire {
            s.write_all(&[byte]).await.unwrap();
            tokio::task::yield_now().await;
        }
        let Some(Arrival::Stream { mut stream, seat, to, .. }) = rx.recv().await else { panic!() };
        assert_eq!((seat.name(), to), ("乙", Dest::parse("a.example:443").unwrap()));
        let mut got = [0; 5];
        stream.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"hello");
    }
}

/// UDP：谁发的回给谁；重放的、送回来的不转，也不回。
#[tokio::test]
async fn datagrams_find_their_owner_and_replays_go_nowhere() {
    for (name, method) in METHODS {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let at = socket.local_addr().unwrap();
        let (tx, mut rx) = mpsc::channel(16);
        let door = door(name);
        tokio::spawn(async move { door.udp(socket, tx).await });
        let mut answers = Vec::new();
        let mut asked = Vec::new();
        for (who, password) in [("甲", "first password"), ("乙", "第二个密码")] {
            let mut send = UdpSend::new(Arc::new(Keys::parse(method, password).unwrap())).unwrap();
            let here = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let mut buf = vec![0; 2048];
            let n = send.encode(&dest(), b"first", 0, &mut buf).unwrap();
            asked.push(buf[..n].to_vec());
            here.send_to(&buf[..n], at).await.unwrap();
            let Some(Arrival::Datagrams { seat, channel, .. }) = rx.recv().await else { panic!() };
            assert_eq!(seat.name(), who);
            assert_eq!(channel.recv().await.unwrap(), (dest(), b"first"[..].into()));
            // 同一个地址再来的，还是同一条。
            let n = send.encode(&dest(), b"second", 0, &mut buf).unwrap();
            here.send_to(&buf[..n], at).await.unwrap();
            assert_eq!(channel.recv().await.unwrap(), (dest(), b"second"[..].into()));
            channel.send(&dest(), b"back"[..].into()).await.unwrap();
            let n = here.recv(&mut buf).await.unwrap();
            answers.push((buf[..n].to_vec(), channel, seat));
        }
        let stranger = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let wrong = Keys::parse(method, "wrong").unwrap();
        let mut buf = vec![0; 2048];
        let n = UdpSend::new(Arc::new(wrong)).unwrap();
        let n = { n }.encode(&dest(), b"hi", 0, &mut buf).unwrap();
        stranger.send_to(&buf[..n], at).await.unwrap();
        for packet in asked.iter().chain(answers.iter().map(|(answer, ..)| answer)) {
            stranger.send_to(packet, at).await.unwrap();
        }
        let quiet = Duration::from_millis(200);
        assert!(timeout(quiet, rx.recv()).await.is_err(), "{name}");
        assert!(timeout(quiet, stranger.recv(&mut buf)).await.is_err(), "{name}");
    }
}
