//! WireGuard 服务端：自己的客户端和官方 `xray` 都连得上；认不出来的一声不吭。

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use line::{Ask, Line, LineError};
use model::{Dest, Host};
use socket2::{Domain, Socket, Type};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::task::{AbortHandle, JoinSet};
use tokio::time::timeout;

use crate::testing::{Proc, free_port, relay, start_tcp_target, start_udp_echo, wait_tcp};
use crate::tests::build_door;
use crate::tests::exercise::{
    exercise_datagrams, exercise_line, exercise_socks, line_to, socks5_udp_echo_to, within,
};
use crate::{Door, Needs, ServeError};

/// 第 `n` 把钥匙：私钥和公钥。
fn key(n: u8) -> (String, String) {
    let secret = StaticSecret::from([n; 32]);
    (base64(secret.as_bytes()), base64(PublicKey::from(&secret).as_bytes()))
}

fn base64(raw: &[u8]) -> String {
    boring::base64::encode_block(raw)
}

/// 服务器是 1 号，甲是 2 号，乙是 3 号。
fn try_door(
    users: &[(&str, &str)],
    connections: usize,
    settings: &str,
) -> Result<Arc<dyn Door>, ServeError> {
    build_door("wireguard", users.to_vec(), connections, settings)
}

struct Inn {
    port: u16,
    door: AbortHandle,
}

impl Drop for Inn {
    fn drop(&mut self) {
        self.door.abort();
    }
}

/// 和 `run` 给的一样：写 `::` 就是两种地址都收。
fn listen(at: SocketAddr) -> UdpSocket {
    let socket = Socket::new(Domain::for_address(at), Type::DGRAM, None).unwrap();
    if at.is_ipv6() {
        socket.set_only_v6(false).unwrap();
    }
    socket.set_nonblocking(true).unwrap();
    socket.bind(&at.into()).unwrap();
    UdpSocket::from_std(socket.into()).unwrap()
}

async fn start(address: &str, connections: usize, more: &str) -> Inn {
    let users = [("甲", &*key(2).1), ("乙", &*key(3).1)];
    let settings = format!("private_key = \"{}\"\n{more}", key(1).0);
    let door = try_door(&users, connections, &settings).unwrap();
    assert_eq!(door.needs(), Needs { tcp: false, udp: true });
    let socket = listen(address.parse().unwrap());
    let port = socket.local_addr().unwrap().port();
    let inbox = relay();
    let door = tokio::spawn(async move { door.udp(socket, inbox).await }).abort_handle();
    Inn { port, door }
}

/// 第 `n` 号客户端。几个人里面的地址故意写成一样。
fn client(port: u16, n: u8, more: &str) -> Arc<dyn Line> {
    let settings = format!(
        "private_key = \"{}\"\naddresses = [\"10.0.0.2/32\", \"fd00::2/128\"]\n\
         [[peers]]\npublic_key = \"{}\"\nallowed = [\"0.0.0.0/0\", \"::/0\"]\n{more}",
        key(n).0,
        key(1).1
    );
    line_to("wireguard", port, &settings)
}

#[test]
fn settings_are_checked() {
    let (server, one, two) = (key(1), key(2), key(3));
    let good = format!("private_key = \"{}\"\n", server.0);
    let users = [("甲", &*one.1), ("乙", &*two.1)];
    try_door(&users, 8, &format!("{good}mtu = 1280\n[shared_keys]\n\"乙\" = \"{}\"", one.0))
        .unwrap();
    for (users, settings) in [
        (&users[..], String::new()),
        (&users[..], "private_key = \"abc\"\n".into()),
        (&users[..], format!("{good}mtu = 1000\n")),
        (&users[..], format!("{good}mtu = 9000\n")),
        (&users[..], format!("{good}extra = 1\n")),
        (&users[..], format!("{good}[shared_keys]\n\"丙\" = \"{}\"", one.0)),
        (&users[..], format!("{good}[shared_keys]\n\"甲\" = \"短\"")),
        (&[("甲", "not a key")][..], good.clone()),
        (&[("甲", &*one.1), ("乙", &*one.1)][..], good.clone()),
        // 填成了服务器自己的公钥。
        (&[("甲", &*server.1)][..], good.clone()),
    ] {
        let error = try_door(users, 8, &settings).err().unwrap();
        assert!(matches!(error, ServeError::Field(_)), "{error}");
    }
}

/// 两个访客里面的地址写成一样，也各走各的。两种地址都收的口子一样能用。
#[tokio::test(flavor = "multi_thread")]
async fn our_clients_do_everything() {
    for address in ["127.0.0.1:0", "[::]:0"] {
        let inn = start(address, 1024, "").await;
        let mut both = JoinSet::new();
        for n in [2, 3] {
            let line = client(inn.port, n, "");
            both.spawn(async move {
                exercise_line(&*line).await;
                exercise_datagrams(&*line).await;
                line.close();
            });
        }
        while let Some(done) = both.join_next().await {
            done.unwrap();
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn success_and_failure_are_told_as_they_are() {
    let inn = start("127.0.0.1:0", 2, "").await;
    let line = client(inn.port, 2, "");
    // 没人听的端口，马上看到“拒绝”。
    let nobody = Dest::parse(&format!("127.0.0.1:{}", free_port())).unwrap();
    assert!(matches!(within(line.open(&nobody)).await.err().unwrap(), LineError::Target));
    let ask = Ask { hops: 64, seq: 7, data: b"ping"[..].into() };
    let pong = within(line.ping(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), &ask)).await.unwrap();
    assert_eq!(pong.data, ask.data);

    // 一个人同时只许两条，走了一条就又有位子。
    let target = start_tcp_target().await;
    // 位子有时要等一下。上面那条的“拒绝”和客人重发的请求在路上错过了，服务端会当成新来的，
    // 占着位子再连一回。Windows 连没人听的端口要试两秒，正好赶上重发。
    let sit = async || loop {
        match line.open(&target).await {
            Ok(conn) => return conn,
            Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
        }
    };
    let mut held = Vec::new();
    for _ in 0..2 {
        held.push(within(sit()).await);
    }
    assert!(within(line.open(&target)).await.is_err());
    held.clear();
    within(sit()).await;
}

/// 另外约好的钥匙对不上，就连不上。
#[tokio::test(flavor = "multi_thread")]
async fn the_shared_key_counts() {
    let inn = start("127.0.0.1:0", 8, &format!("[shared_keys]\n\"甲\" = \"{}\"", key(9).0)).await;
    let target = start_tcp_target().await;
    let right = client(inn.port, 2, &format!("shared_key = \"{}\"\n", key(9).0));
    within(right.open(&target)).await.unwrap();
    for more in [String::new(), format!("shared_key = \"{}\"\n", key(8).0)] {
        let wrong = client(inn.port, 2, &more);
        assert!(timeout(Duration::from_secs(2), wrong.open(&target)).await.is_err());
    }
}

/// 换了网络，来源地址变了，正在传的接着传。
#[tokio::test(flavor = "multi_thread")]
async fn a_moving_guest_keeps_the_connection() {
    let inn = start("127.0.0.1:0", 8, "").await;
    let line = client(inn.port, 2, "");
    let mut s = within(line.open(&start_tcp_target().await)).await.unwrap();
    s.write_all(b"E").await.unwrap();
    for word in [b"one", b"two"] {
        s.write_all(word).await.unwrap();
        let mut back = [0; 3];
        within(s.read_exact(&mut back)).await.unwrap();
        assert_eq!(&back, word);
        assert!(line.moved());
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// 不认识的公钥、乱写的、别人的会话编号，都等不到一个字节。
#[tokio::test(flavor = "multi_thread")]
async fn strangers_hear_nothing() {
    let inn = start("127.0.0.1:0", 8, "").await;
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket.connect(SocketAddr::from((Ipv4Addr::LOCALHOST, inn.port))).await.unwrap();
    let server = PublicKey::from(&StaticSecret::from([1; 32]));
    let mut greeting = [0; 256];
    let greet = |who: u8, out: &mut [u8]| {
        let mut tunn = Tunn::new(StaticSecret::from([who; 32]), server, None, None, 5, None);
        match tunn.format_handshake_initiation(out, false) {
            TunnResult::WriteToNetwork(packet) => packet.len(),
            _ => panic!(),
        }
    };
    let n = greet(77, &mut greeting);
    let mut data = vec![4, 0, 0, 0];
    data.extend([0; 60]);
    for packet in [&greeting[..n], &data, &[1; 148], &[0; 1], b"GET / HTTP/1.1\r\n\r\n"] {
        socket.send(packet).await.unwrap();
    }
    let mut buf = [0; 256];
    assert!(timeout(Duration::from_millis(500), socket.recv(&mut buf)).await.is_err());
    // 认识的才回。
    let n = greet(2, &mut greeting);
    socket.send(&greeting[..n]).await.unwrap();
    assert_eq!(within(socket.recv(&mut buf)).await.unwrap(), 92);
}

/// 官方 `xray` 当客户端。
#[tokio::test(flavor = "multi_thread")]
async fn official_xray_gets_through() {
    let inn = start("127.0.0.1:0", 1024, "").await;
    let (socks, server, private, public) = (free_port(), inn.port, key(2).0, key(1).1);
    let _xray = Proc::start_xray(&format!(
        r#"{{"log":{{"loglevel":"warning"}},
        "inbounds":[{{"listen":"127.0.0.1","port":{socks},"protocol":"socks",
          "settings":{{"udp":true,"ip":"127.0.0.1"}}}}],
        "outbounds":[{{"protocol":"wireguard","settings":{{"secretKey":"{private}",
          "address":["10.0.0.2/32"],"mtu":1420,"noKernelTun":true,
          "peers":[{{"publicKey":"{public}","endpoint":"127.0.0.1:{server}"}}]}}}}]}}"#
    ));
    wait_tcp(socks).await;
    // 它里面的网络栈不收发给 127.0.0.1 的包，换个地址。测试里都接到本机。
    let far = |target: Dest| Dest::new(Host::V4(Ipv4Addr::new(198, 18, 0, 1)), target.port);
    exercise_socks(socks, &far(start_tcp_target().await)).await;
    socks5_udp_echo_to(socks, &far(start_udp_echo().await)).await;
}
