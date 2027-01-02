//! 2Simple 服务端：自己的客户端和官方客户端都连得上，大流量时几条连接一起搬；外人只看得到一个普通网站。

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use h2::client::SendRequest;
use http::{Request, Response, StatusCode};
use line::parts::two_simple::head::{TUNNEL_PATH, compute_token};
use line::parts::two_simple::rhythm::{FRAME_ASK, FRAME_PAD, rhythms};
use line::parts::two_simple::wire::Hello;
use line::{Line, LineError};
use model::{Dest, Secret};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{Instant, sleep, timeout};

use super::{Shape, build_with};
use crate::testing::{
    Proc, TEST_NAME, certs, free_port, pattern, start_door_relay, start_tcp_target, wait_tcp,
};
use crate::tests::exercise::{exercise_line, exercise_socks, line_to, tls_to, within};
use crate::tests::{build_door, door_parts};
use crate::{Door, ServeError};

const FIRST: &str = "first password 16";
const SECOND: &str = "第二个密码，够长";
const USERS: [(&str, &str); 2] = [("甲", FIRST), ("乙", SECOND)];

fn settings(more: &str) -> String {
    let (cert, key) = (certs().good_cert.display(), certs().good_key.display());
    format!("name = \"{TEST_NAME}\"\ncert = \"{cert}\"\nkey = \"{key}\"\n{more}")
}

/// 认得测试用的那个机构，别的和正式的一样。
fn try_door(
    users: &[(&str, &str)],
    connections: usize,
    settings: &str,
) -> Result<Arc<dyn Door>, ServeError> {
    let shape = Shape::load(Some(certs().ca_pem.clone())).unwrap();
    let parts = door_parts("2simple", users.to_vec(), connections, settings);
    Ok(Arc::new(build_with(parts, shape)?))
}

async fn start(connections: usize, more: &str) -> u16 {
    start_door_relay(try_door(&USERS, connections, &settings(more)).unwrap()).await
}

fn client(port: u16, password: &str) -> Arc<dyn Line> {
    let settings = format!("password = \"{password}\"\nname = \"{TEST_NAME}\"\n");
    line_to("2simple", port, &settings)
}

#[test]
fn settings_are_checked() {
    let good = settings("");
    try_door(&USERS, 8, &good).unwrap();
    let another_name = |name: &str| good.replace(TEST_NAME, name);
    for (users, settings) in [
        (&USERS[..], settings("extra = 1\n")),
        (&USERS[..], settings("cover = \"ftp://a.example\"\n")),
        (&USERS[..], another_name("localhost")),
        (&USERS[..], another_name("127.0.0.1")),
        (&[("甲", "fifteen letters")][..], good.clone()),
        (&[("甲", FIRST), ("乙", FIRST)][..], good.clone()),
    ] {
        let error = try_door(users, 8, &settings).err().unwrap();
        assert!(matches!(error, ServeError::Field(_)), "{error}");
    }
    // 证书不是给这个域名的，或者不是大家都信的机构签发的。
    for result in [
        try_door(&USERS, 8, &another_name("other.example")),
        build_door("2simple", USERS.to_vec(), 8, &good),
    ] {
        assert!(matches!(result.err().unwrap(), ServeError::Cert(_)));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn our_client_does_everything() {
    let port = start(1024, "").await;
    for (_, password) in USERS {
        let line = client(port, password);
        exercise_line(&*line).await;
        // 目标那边没人听，要说得清楚是目标的事。
        let nobody = Dest::parse(&format!("127.0.0.1:{}", free_port())).unwrap();
        let mut s = within(line.open(&nobody)).await.unwrap();
        s.write_all(b"E").await.unwrap();
        assert!(matches!(reason(&mut s).await, LineError::Target));
        line.close();
    }
}

async fn reason(s: &mut (impl AsyncRead + Unpin)) -> LineError {
    let error = within(s.read_u8()).await.unwrap_err();
    *error.into_inner().unwrap().downcast::<LineError>().unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn the_official_client_gets_through() {
    let port = start(1024, "").await;
    let target = start_tcp_target().await;
    for (_, password) in USERS {
        let socks = free_port();
        let _client = Proc::start_2simple_client(port, socks, password);
        wait_tcp(socks).await;
        exercise_socks(socks, &target).await;
    }
}

/// 中间夹一段远路：每个方向都晚到这么久。
async fn far_road(to: u16, late: Duration) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((near, _)) = listener.accept().await {
            let far = TcpStream::connect((Ipv4Addr::LOCALHOST, to)).await.unwrap();
            let (near_read, near_write) = near.into_split();
            let (far_read, far_write) = far.into_split();
            for (mut from, mut to) in [(near_read, far_write), (far_read, near_write)] {
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 64 << 10];
                    while let Ok(n @ 1..) = from.read(&mut buf).await {
                        sleep(late).await;
                        if to.write_all(&buf[..n]).await.is_err() {
                            return;
                        }
                    }
                });
            }
        }
    });
    port
}

/// 中间夹一段慢线路：每条连接每个方向最多这么快。返回新的端口和走过几条连接。
async fn slow_road(to: u16, rate: usize) -> (u16, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let passed = Arc::new(AtomicUsize::new(0));
    let count = passed.clone();
    tokio::spawn(async move {
        while let Ok((near, _)) = listener.accept().await {
            count.fetch_add(1, Ordering::SeqCst);
            let far = TcpStream::connect((Ipv4Addr::LOCALHOST, to)).await.unwrap();
            let (near_read, near_write) = near.into_split();
            let (far_read, far_write) = far.into_split();
            tokio::spawn(pace(near_read, far_write, rate));
            tokio::spawn(pace(far_read, near_write, rate));
        }
    });
    (port, passed)
}

async fn pace(mut from: impl AsyncRead + Unpin, mut to: impl AsyncWrite + Unpin, rate: usize) {
    let (mut buf, mut total, since) = (vec![0u8; 16 << 10], 0, Instant::now());
    while let Ok(n) = from.read(&mut buf).await {
        if n == 0 {
            let _ = to.shutdown().await;
            return;
        }
        total += n;
        let due = Duration::from_secs_f64(total as f64 / rate as f64);
        sleep(due.saturating_sub(since.elapsed())).await;
        if to.write_all(&buf[..n]).await.is_err() {
            return;
        }
    }
}

/// 下载这么多，核对每一个字节。
async fn download(s: &mut (impl AsyncRead + AsyncWrite + Unpin), total: usize) {
    s.write_all(b"D").await.unwrap();
    s.write_u64(total as u64).await.unwrap();
    s.flush().await.unwrap();
    let mut back = Vec::new();
    timeout(Duration::from_secs(40), s.read_to_end(&mut back)).await.unwrap().unwrap();
    assert_eq!(back.len(), total);
    assert!(back.iter().enumerate().all(|(i, &b)| b == pattern(i)), "内容不对");
}

/// 上传这么多，那边核对过才回一个 `!`。
async fn upload(s: &mut (impl AsyncRead + AsyncWrite + Unpin), total: usize) {
    s.write_all(b"U").await.unwrap();
    s.write_u64(total as u64).await.unwrap();
    let data: Vec<u8> = (0..total).map(pattern).collect();
    timeout(Duration::from_secs(40), s.write_all(&data)).await.unwrap().unwrap();
    s.flush().await.unwrap();
    assert_eq!(within(s.read_u8()).await.unwrap(), b'!');
}

/// 单独一条连接很慢的时候，上传、下载都改成几条一起搬，一个字节也不错。
#[tokio::test(flavor = "multi_thread")]
async fn slow_connections_work_together() {
    const RATE: usize = 1_500_000;
    const SIZE: usize = 12 << 20;
    let port = start(1024, "").await;
    let target = start_tcp_target().await;

    for up in [false, true] {
        let (road, passed) = slow_road(port, RATE).await;
        let line = client(road, FIRST);
        let mut s = within(line.open(&target)).await.unwrap();
        let since = Instant::now();
        if up {
            upload(&mut s, SIZE).await;
        } else {
            download(&mut s, SIZE).await;
        }
        let (took, alone) = (since.elapsed(), Duration::from_secs_f64(SIZE as f64 / RATE as f64));
        let passed = passed.load(Ordering::SeqCst);
        assert!(passed >= 4, "只用了 {passed} 条连接");
        // 测试机忙的时候几条一起也快不了多少，只要比一条快。
        assert!(took < alone, "没有快起来：{took:?}，一条连接要 {alone:?}");
        line.close();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_official_client_splits_too() {
    let port = start(1024, "").await;
    let target = start_tcp_target().await;
    let (road, passed) = slow_road(port, 1_500_000).await;
    let socks = free_port();
    let _client = Proc::start_2simple_client(road, socks, SECOND);
    wait_tcp(socks).await;
    let mut s = crate::tests::exercise::socks5_tcp(socks, target.port).await;
    download(&mut s, 12 << 20).await;
    let down = passed.load(Ordering::SeqCst);
    let mut s = crate::tests::exercise::socks5_tcp(socks, target.port).await;
    upload(&mut s, 12 << 20).await;
    assert!(down >= 3, "下载只用了 {down} 条连接");
}

async fn browse(port: u16) -> SendRequest<Bytes> {
    let hello = hello::Hello::load(Some(certs().ca_pem.clone())).unwrap();
    let tcp = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await.unwrap();
    let tls = within(hello.browser().unwrap().connect(TEST_NAME, tcp)).await.unwrap();
    let (send, driver) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(driver);
    send
}

/// 远处的访客上传快不快，看一次能发多少不用等回音。登录以后要放开，没登录的不给。
#[tokio::test(flavor = "multi_thread")]
async fn guests_may_send_more_at_once() {
    const MUCH: usize = 6 << 20;
    let port = start(1024, "").await;
    let target = start_tcp_target().await;
    let hello = hello::Hello::load(Some(certs().ca_pem.clone())).unwrap();
    // 请求会比“设置收到了”先到：那时候还放不开，要记得过后再放。
    let road = far_road(port, Duration::from_millis(50)).await;
    let tcp = TcpStream::connect((Ipv4Addr::LOCALHOST, road)).await.unwrap();
    let tls = within(hello.browser().unwrap().connect(TEST_NAME, tcp)).await.unwrap();
    let mut builder = h2::client::Builder::new();
    let (h2, driver) = builder.max_send_buffer_size(MUCH).handshake(tls).await.unwrap();
    tokio::spawn(driver);
    let hello = Hello { target: target.to_string(), id: [5; 8], up: false, room: 0 };
    let (who, cookie) = (bearer(FIRST), format!("s={}", hello.encode().unwrap()));
    let headers = [("authorization", &*who), ("cookie", &*cookie)];
    let (mut body, answer) = ask(&h2, TUNNEL_PATH, &headers).await;
    assert_eq!(answer.status(), StatusCode::OK);
    body.reserve_capacity(MUCH);
    let since = Instant::now();
    while body.capacity() < MUCH {
        assert!(since.elapsed() < Duration::from_secs(5), "只放开到 {}", body.capacity());
        sleep(Duration::from_millis(20)).await;
    }
}

/// 发一个不会说完的请求，返回回答。
async fn ask(
    h2: &SendRequest<Bytes>,
    path: &str,
    headers: &[(&str, &str)],
) -> (h2::SendStream<Bytes>, Response<h2::RecvStream>) {
    let mut request = Request::post(format!("https://{TEST_NAME}{path}"));
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let mut h2 = within(h2.clone().ready()).await.unwrap();
    let (answer, body) = h2.send_request(request.body(()).unwrap(), false).unwrap();
    (body, within(answer).await.unwrap())
}

fn bearer(password: &str) -> String {
    format!("Bearer {}", compute_token(&Secret::new(password.into())).unwrap().reveal())
}

/// 凭证不对、地方不对，看到的都和别的网页一样；登录了才分得出写错了什么。
#[tokio::test(flavor = "multi_thread")]
async fn strangers_see_an_ordinary_site() {
    let port = start(1024, "").await;
    let h2 = browse(port).await;
    let (right, wrong) = (bearer(FIRST), bearer("some other password"));
    let hello = Hello { target: "127.0.0.1:1".into(), id: [1; 8], up: false, room: 16 };
    let cookie = format!("s={}", hello.encode().unwrap());
    for (path, headers) in [
        ("/", &[][..]),
        (TUNNEL_PATH, &[]),
        (TUNNEL_PATH, &[("cookie", &*cookie)]),
        (TUNNEL_PATH, &[("authorization", &*wrong), ("cookie", &*cookie)]),
        (TUNNEL_PATH, &[("authorization", "Bearer "), ("cookie", &*cookie)]),
        ("/other", &[("authorization", &*right), ("cookie", &*cookie)]),
    ] {
        let (_, answer) = ask(&h2, path, headers).await;
        assert_eq!((answer.status(), answer.headers().len()), (StatusCode::NOT_FOUND, 0), "{path}");
    }
    let (_, answer) = ask(&h2, TUNNEL_PATH, &[("authorization", &right)]).await;
    assert_eq!(answer.status(), StatusCode::BAD_REQUEST);
    let (_, answer) =
        ask(&h2, TUNNEL_PATH, &[("authorization", &right), ("cookie", &cookie)]).await;
    assert_eq!(answer.status(), StatusCode::BAD_GATEWAY);

    // 密码写错的人，自己的客户端要说得出是密码不对。
    let line = client(port, "some other password");
    let mut s = within(line.open(&start_tcp_target().await)).await.unwrap();
    s.write_all(b"Ehi").await.unwrap();
    assert!(matches!(reason(&mut s).await, LineError::Auth));
}

/// 配了后备网站：没有凭证的请求都交给它，不管是哪一版 HTTP。
#[tokio::test(flavor = "multi_thread")]
async fn the_cover_answers_strangers() {
    let cover = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cover_port = cover.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut conn, _)) = cover.accept().await {
            let mut head = vec![0u8; 4096];
            let _ = conn.read(&mut head).await;
            let _ = conn.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\npage").await;
        }
    });
    let port = start(1024, &format!("cover = \"http://127.0.0.1:{cover_port}\"\n")).await;
    let h2 = browse(port).await;
    let (_, mut answer) = ask(&h2, TUNNEL_PATH, &[("authorization", "Bearer no")]).await;
    assert_eq!(answer.status(), StatusCode::OK);
    assert_eq!(&within(answer.body_mut().data()).await.unwrap().unwrap()[..], b"page");

    let mut tls = tls_to(port).await;
    tls.write_all(b"GET / HTTP/1.1\r\nHost: test.example\r\n\r\n").await.unwrap();
    let mut page = vec![0u8; 42];
    within(tls.read_exact(&mut page)).await.unwrap();
    assert!(page.ends_with(b"page"), "{:?}", String::from_utf8_lossy(&page));
}

/// 编号是访客自己定的。别人拿着同一个编号，也碰不到我的隧道。
#[tokio::test(flavor = "multi_thread")]
async fn guests_cannot_reach_each_others_tunnels() {
    let port = start(1024, "").await;
    let h2 = browse(port).await;
    let target = start_tcp_target().await;
    let mut hello = Hello { target: target.to_string(), id: [7; 8], up: false, room: 16 };
    let open = format!("s={}", hello.encode().unwrap());
    (hello.target, hello.up, hello.room) = (String::new(), true, 0);
    let join = format!("s={}", hello.encode().unwrap());
    let (mine, other) = (bearer(FIRST), bearer(SECOND));
    let headers = |who: &str, cookie: &str| {
        vec![("authorization".to_owned(), who.to_owned()), ("cookie".into(), cookie.to_owned())]
    };
    let go = async |list: Vec<(String, String)>| {
        let list: Vec<_> = list.iter().map(|(a, b)| (&**a, &**b)).collect();
        ask(&h2, TUNNEL_PATH, &list).await
    };
    let tunnel = go(headers(&mine, &open)).await;
    assert_eq!(tunnel.1.status(), StatusCode::OK);
    assert_eq!(go(headers(&other, &join)).await.1.status(), StatusCode::BAD_REQUEST);
    let helper = go(headers(&mine, &join)).await;
    assert_eq!(helper.1.status(), StatusCode::OK);
    drop((helper, tunnel));
    // 隧道没了，编号也就没用了。
    let since = Instant::now();
    while go(headers(&mine, &join)).await.1.status() == StatusCode::OK {
        assert!(since.elapsed() < Duration::from_secs(5), "隧道结束以后编号还在");
        sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn each_guest_has_a_limit() {
    let port = start(2, "").await;
    let target = start_tcp_target().await;
    let line = client(port, FIRST);
    let mut held = Vec::new();
    for _ in 0..2 {
        let mut s = within(line.open(&target)).await.unwrap();
        s.write_all(b"Ex").await.unwrap();
        assert_eq!(within(s.read_u8()).await.unwrap(), b'x');
        held.push(s);
    }
    let mut third = within(line.open(&target)).await.unwrap();
    third.write_all(b"Ex").await.unwrap();
    assert!(within(third.read_u8()).await.is_err());
    // 走了一个，位子就空出来了。
    held.pop();
    let since = Instant::now();
    loop {
        let mut s = within(line.open(&target)).await.unwrap();
        s.write_all(b"Ex").await.unwrap();
        if matches!(within(s.read_u8()).await, Ok(b'x')) {
            break;
        }
        assert!(since.elapsed() < Duration::from_secs(5), "位子没有还回来");
        sleep(Duration::from_millis(20)).await;
    }
}

/// 直接写帧：登录之前说“请回应”没人理；登录以后按节奏表补，长短正好。
#[tokio::test(flavor = "multi_thread")]
async fn padding_comes_only_after_login() {
    const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    let frame = |kind: u8, flags: u8, stream: u32, body: &[u8]| {
        let mut out = (body.len() as u32).to_be_bytes()[1..].to_vec();
        out.extend([kind, flags]);
        out.extend(stream.to_be_bytes());
        out.extend(body);
        out
    };
    let (rhythm, beat) = rhythms()
        .iter()
        .enumerate()
        .find_map(|(i, r)| Some((i, r.beats.iter().position(|b| b.size > 1000)?)))
        .unwrap();
    let want = rhythms()[rhythm].beats[beat].down.clone();
    let asking = frame(FRAME_ASK, 0, 0, &[rhythm as u8, beat as u8]);

    let port = start(1024, "").await;
    let target = start_tcp_target().await;
    for login in [false, true] {
        let hello = hello::Hello::load(Some(certs().ca_pem.clone())).unwrap();
        let tcp = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await.unwrap();
        let mut tls = within(hello.browser().unwrap().connect(TEST_NAME, tcp)).await.unwrap();
        let hello = Hello { target: target.to_string(), id: [3; 8], up: false, room: 0 };
        let cookie = format!("s={}", hello.encode().unwrap());
        let token = if login { bearer(FIRST) } else { bearer("some other password") };
        let mut head = Vec::new();
        for (name, value) in [
            (":method", "POST"),
            (":scheme", "https"),
            (":authority", TEST_NAME),
            (":path", TUNNEL_PATH),
            ("authorization", &token),
            ("cookie", &cookie),
        ] {
            plain(&mut head, name, value);
        }
        let opening = [PREFACE, &frame(4, 0, 0, &[]), &frame(1, 4, 1, &head), &asking].concat();
        tls.write_all(&opening).await.unwrap();
        tls.flush().await.unwrap();

        let (mut pads, mut raw) = (Vec::new(), BytesMut::new());
        let _ = timeout(Duration::from_millis(600), async {
            while tls.read_buf(&mut raw).await.unwrap() > 0 {
                while let Some(&[a, b, c, kind]) = raw.first_chunk::<4>() {
                    let len = u32::from_be_bytes([0, a, b, c]) as usize + 9;
                    if raw.len() < len {
                        break;
                    }
                    let _ = raw.split_to(len);
                    if kind == FRAME_PAD {
                        pads.push(len + 17);
                    }
                }
            }
        })
        .await;
        let expect: Vec<usize> = if login {
            want.iter().copied().filter(|&size| size >= 26).collect()
        } else {
            Vec::new()
        };
        assert_eq!(pads, expect, "登录：{login}");
    }
}

/// 不压缩的一行请求头（RFC 7541 第 6.2.2 节）。
fn plain(out: &mut Vec<u8>, name: &str, value: &str) {
    out.push(0);
    for text in [name, value] {
        let mut left = text.len();
        if left < 127 {
            out.push(left as u8);
        } else {
            out.push(127);
            left -= 127;
            while left >= 128 {
                out.push(128 | (left % 128) as u8);
                left /= 128;
            }
            out.push(left as u8);
        }
        out.extend(text.as_bytes());
    }
}
