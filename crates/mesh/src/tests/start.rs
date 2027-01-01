//! 开机时不顺利的情况：没有网络、域名查不到、只有一种地址；以及伪造的回执。

use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use line::{BoxFuture, Dial, Line};
use model::{Dest, Host, MeshSpec};
use socket2::{Domain, Socket, Type};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::{sleep, timeout};

use super::{
    LocalDial, echo_bytes, free_port, keypair, make_peer, make_spec, parts_local, spawn_tcp_echo,
    start_echo_node, wait_peer_path, within,
};
use crate::{Mesh, Path};

/// 一开始什么都做不了，`ready` 以后才好。
struct LateDial(Arc<AtomicBool>);

impl Dial for LateDial {
    fn tcp<'a>(&'a self, to: &'a Dest) -> BoxFuture<'a, io::Result<TcpStream>> {
        LocalDial.tcp(to)
    }

    fn resolve<'a>(&'a self, _: &'a Host) -> BoxFuture<'a, io::Result<IpAddr>> {
        Box::pin(async {
            let ready = self.0.load(Ordering::Acquire);
            ready.then_some([127, 0, 0, 1].into()).ok_or_else(|| io::ErrorKind::NotFound.into())
        })
    }

    fn udp(&self, to: SocketAddr) -> io::Result<UdpSocket> {
        LocalDial.udp(to)
    }
}

fn pair(seed: u8, endpoint: &str, port: u16) -> (MeshSpec, MeshSpec) {
    let (h_priv, h_pub, _, _) = keypair(seed);
    let (a_priv, a_pub, _, _) = keypair(seed + 1);
    let to_host = make_peer("host", &h_pub, &["10.60.0.1/32"], Some(endpoint.into()), true);
    let to_a = make_peer("a", &a_pub, &["10.60.0.2/32"], None, false);
    (
        make_spec("host", &h_priv, &["10.60.0.1"], port, true, vec![to_a]),
        make_spec("a", &a_priv, &["10.60.0.2"], 0, false, vec![to_host]),
    )
}

#[tokio::test]
async fn starts_without_network_and_connects_when_it_comes() {
    let port = free_port();
    let (host, a) = pair(120, &format!("host.test:{port}"), port);
    let (host, _echo) = start_echo_node(host, vec![]).await;
    let ready = Arc::new(AtomicBool::new(false));
    let mut parts = parts_local(a, vec![]);
    parts.dial = Arc::new(LateDial(ready.clone()));
    let (bind, has_network) = (parts.bind.clone(), ready.clone());
    parts.bind = Arc::new(move |port| match has_network.load(Ordering::Acquire) {
        true => bind(port),
        false => Err(io::ErrorKind::NetworkUnreachable.into()),
    });
    let (a, _arrivals) = within(Mesh::start(parts)).await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(a.local_addr(), None);
    // 没有人来用它，也没有人告诉它网络好了，它自己会连上。
    ready.store(true, Ordering::Release);
    wait_peer_path(&a, "host", Path::Direct).await;
    within(async {
        while host.peers()[0].heard.is_none() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
}

/// 两种地址都能收发的口子，和 `run` 给的一样。
fn both(port: u16) -> io::Result<UdpSocket> {
    let socket = Socket::new(Domain::IPV6, Type::DGRAM, None)?;
    socket.set_only_v6(false)?;
    socket.set_nonblocking(true)?;
    socket.bind(&SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), port).into())?;
    UdpSocket::from_std(socket.into())
}

#[tokio::test]
async fn one_socket_serves_both_kinds_of_address() {
    for (seed, endpoint) in [(124, "127.0.0.1"), (126, "[::1]")] {
        let port = free_port();
        let (host, a) = pair(seed, &format!("{endpoint}:{port}"), port);
        let [mut host, mut a] = [host, a].map(|spec| parts_local(spec, vec![]));
        host.bind = Arc::new(both);
        a.bind = Arc::new(both);
        let (host, arrivals) = Mesh::start(host).await.unwrap();
        let echo = spawn_tcp_echo(arrivals);
        let (a, _arrivals) = Mesh::start(a).await.unwrap();
        echo_bytes(&a, "10.60.0.1:80", 50_000).await;
        assert!(host.core.peers[0].lock_state().authenticated_addr.unwrap().ip().is_loopback());
        echo.abort();
    }
}

/// 路上的人知道双方公钥，看得到握手，就能造出“请带上凭据再来”的回执。不能因此把对方的地址改掉。
#[tokio::test]
async fn forged_cookie_replies_do_not_move_the_peer() {
    let port = free_port();
    let (host, a) = pair(128, &format!("127.0.0.1:{port}"), port);
    let (_, h_pub, _, h_raw) = keypair(128);
    drop((host, h_pub));
    // 假的会合点：只收，不答。
    let wire = UdpSocket::bind(("127.0.0.1", port)).await.unwrap();
    let (a, _arrivals) = Mesh::start(parts_local(a, vec![])).await.unwrap();
    let mut init = [0; 200];
    let (n, from) = within(wire.recv_from(&mut init)).await.unwrap();
    assert_eq!(n, 148);

    let limiter = boringtun::noise::rate_limiter::RateLimiter::new(&PublicKey::from(h_raw), 0);
    let mut out = [0; 200];
    let forged = match limiter.verify_packet(Some(from.ip()), &init[..n], &mut out) {
        Err(TunnResult::WriteToNetwork(reply)) => reply.to_vec(),
        _ => panic!("没造出回执"),
    };
    let attacker = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    attacker.send_to(&forged, from).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let state = a.core.peers[0].lock_state();
    assert_eq!(state.authenticated_addr, None);
    assert_eq!(state.last_heard, None);
    drop(state);
    a.close();
}

/// 上面那个造回执的办法要真的管用，不然测试什么也没查。
#[test]
fn the_forged_reply_is_one_wireguard_accepts() {
    let (_, _, _, h_pub) = keypair(128);
    let (_, _, a_priv, _) = keypair(129);
    let mut tunn =
        Tunn::new(StaticSecret::from(a_priv), PublicKey::from(h_pub), None, None, 1, None);
    let (mut init, mut out, mut plain) = ([0; 200], [0; 200], [0; 200]);
    let TunnResult::WriteToNetwork(init) = tunn.format_handshake_initiation(&mut init, true) else {
        panic!()
    };
    let limiter = boringtun::noise::rate_limiter::RateLimiter::new(&PublicKey::from(h_pub), 0);
    let Err(TunnResult::WriteToNetwork(reply)) =
        limiter.verify_packet(Some([127, 0, 0, 1].into()), init, &mut out)
    else {
        panic!()
    };
    assert!(matches!(tunn.decapsulate(None, reply, &mut plain), TunnResult::Done));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "量速度用，不判对错"]
async fn how_fast() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let port = free_port();
    let (host, a) = pair(140, &format!("127.0.0.1:{port}"), port);
    let [mut host, mut a] = [host, a].map(|spec| parts_local(spec, vec![]));
    let big = |port: u16| {
        let socket = both(port)?;
        let sock = socket2::SockRef::from(&socket);
        let _ = sock.set_recv_buffer_size(2 << 20);
        let _ = sock.set_send_buffer_size(2 << 20);
        Ok(socket)
    };
    host.bind = Arc::new(big);
    a.bind = Arc::new(big);
    let (_host, mut arrivals) = Mesh::start(host).await.unwrap();
    let (a, _arrivals) = Mesh::start(a).await.unwrap();
    tokio::spawn(async move {
        while let Some(crate::Arrival::Tcp(knock)) = arrivals.next().await {
            let mut s = knock.accept().await.unwrap();
            tokio::spawn(async move {
                let mut buf = vec![0; 65536];
                let mut all = 0;
                while let Ok(n @ 1..) = s.read(&mut buf).await {
                    all += n as u64;
                }
                s.write_u64(all).await.unwrap();
                s.shutdown().await.unwrap();
            });
        }
    });
    for _ in 0..6 {
        let mut s = a.open(&Dest::parse("10.60.0.1:80").unwrap()).await.unwrap();
        let start = std::time::Instant::now();
        let chunk = vec![7; 65536];
        for _ in 0..1600 {
            s.write_all(&chunk).await.unwrap();
        }
        s.shutdown().await.unwrap();
        assert_eq!(s.read_u64().await.unwrap(), 65536 * 1600);
        eprintln!("{:.0} MB/s", 104.8 / start.elapsed().as_secs_f64());
    }
}

/// 一台重启了，别的设备手里的旧会话就作废了。接着用要很快恢复，不管是谁先开口。
#[tokio::test]
async fn a_restarted_device_is_reached_again_soon() {
    for its_first in [false, true] {
        let (pa, pb) = (free_port(), free_port());
        let (a_priv, a_pub, _, _) = keypair(130);
        let (b_priv, b_pub, _, _) = keypair(131);
        let at = |port| Some(format!("127.0.0.1:{port}"));
        let to_a = make_peer("a", &a_pub, &["10.60.0.1/32"], at(pa), false);
        let to_b = make_peer("b", &b_pub, &["10.60.0.2/32"], at(pb), false);
        let a = make_spec("a", &a_priv, &["10.60.0.1"], pa, false, vec![to_b]);
        let b = make_spec("b", &b_priv, &["10.60.0.2"], pb, false, vec![to_a]);
        let (a, _echo_a) = start_echo_node(a, vec![]).await;
        let (old, echo) = start_echo_node(b.clone(), vec![]).await;
        echo_bytes(&a, "10.60.0.2:80", 1000).await;
        echo.abort();
        old.stop().await;
        let (b, _echo) = start_echo_node(b, vec![]).await;
        let begun = std::time::Instant::now();
        match its_first {
            true => echo_bytes(&b, "10.60.0.1:80", 1000).await,
            false => echo_bytes(&a, "10.60.0.2:80", 1000).await,
        }
        let took = begun.elapsed();
        eprintln!("重启后 {took:?} 接上");
        assert!(took < Duration::from_secs(2), "重启后 {took:?} 才接上");
    }
}

/// 端口由系统挑的那台马上重启，端口就变了。别的设备不该还往旧端口发。
#[tokio::test]
async fn a_restarted_device_is_followed_to_its_new_port() {
    let pa = free_port();
    let (a_priv, a_pub, _, _) = keypair(134);
    let (b_priv, b_pub, _, _) = keypair(135);
    let at = Some(format!("127.0.0.1:{pa}"));
    let to_a = make_peer("a", &a_pub, &["10.60.0.1/32"], at, false);
    let to_b = make_peer("b", &b_pub, &["10.60.0.2/32"], None, false);
    let a = make_spec("a", &a_priv, &["10.60.0.1"], pa, false, vec![to_b]);
    let b = make_spec("b", &b_priv, &["10.60.0.2"], 0, false, vec![to_a]);
    let (a, _echo_a) = start_echo_node(a, vec![]).await;
    let (old, echo) = start_echo_node(b.clone(), vec![]).await;
    echo_bytes(&old, "10.60.0.1:80", 1000).await;
    let verified = |a: &Mesh| a.core.peers[0].lock_state().verified_direct.map(|d| d.addr.port());
    let was = old.local_addr().unwrap().port();
    within(async {
        while verified(&a) != Some(was) {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    echo.abort();
    // 占着旧端口，系统就不会又挑中它。
    old.stop().await;
    let _squat = std::net::UdpSocket::bind(("127.0.0.1", was)).unwrap();
    let (b, _echo) = start_echo_node(b, vec![]).await;
    let begun = std::time::Instant::now();
    echo_bytes(&b, "10.60.0.1:80", 1000).await;
    echo_bytes(&a, "10.60.0.2:80", 1000).await;
    let took = begun.elapsed();
    eprintln!("换了端口以后 {took:?} 接上");
    assert!(took < Duration::from_millis(900), "换了端口以后 {took:?} 才接上");
}

/// 一台断了一阵、重启过，别的设备手里跟它的老连接马上就知道断了，不会一直挂着。
/// 不管重启以后谁先开口。
#[tokio::test]
async fn old_connections_to_a_restarted_device_end_soon() {
    for its_first in [false, true] {
        let (pa, pb) = (free_port(), free_port());
        let (a_priv, a_pub, _, _) = keypair(132);
        let (b_priv, b_pub, _, _) = keypair(133);
        let at = |port| Some(format!("127.0.0.1:{port}"));
        let to_a = make_peer("a", &a_pub, &["10.60.0.1/32"], at(pa), false);
        let to_b = make_peer("b", &b_pub, &["10.60.0.2/32"], at(pb), false);
        let a = make_spec("a", &a_priv, &["10.60.0.1"], pa, false, vec![to_b]);
        let b = make_spec("b", &b_priv, &["10.60.0.2"], pb, false, vec![to_a]);
        let (a, _echo_a) = start_echo_node(a, vec![]).await;
        let (old, echo) = start_echo_node(b.clone(), vec![]).await;
        let mut conn = a.open(&Dest::parse("10.60.0.2:80").unwrap()).await.unwrap();
        let mut got = [0; 4];
        conn.write_all(b"ping").await.unwrap();
        conn.read_exact(&mut got).await.unwrap();
        echo.abort();
        old.stop().await;
        conn.write_all(b"lost").await.unwrap();
        // 停在两次重发中间，下一次重发还要好几秒。
        sleep(Duration::from_millis(7200)).await;
        let (b, _echo) = start_echo_node(b, vec![]).await;
        let begun = std::time::Instant::now();
        if its_first {
            echo_bytes(&b, "10.60.0.1:80", 1000).await;
        }
        let said = timeout(Duration::from_secs(3), conn.read(&mut got)).await;
        eprintln!("重启后 {:?} 知道断了：{said:?}", begun.elapsed());
        assert!(said.expect("老连接一直挂着").is_err());
    }
}
