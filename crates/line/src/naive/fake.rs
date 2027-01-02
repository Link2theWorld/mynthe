//! 自己扮服务端，查官方服务端不会告诉我们的事：线上的参数、流量控制、连接什么时候关。

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use boring::ssl::{AlpnError, SslAcceptor, SslFiletype, SslMethod};
use bytes::Bytes;
use h2::server::{Builder, Connection, SendResponse};
use h2::{Reason, RecvStream};
use http::{Request, Response, StatusCode};
use model::Dest;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;
use tokio::time::{Instant, sleep, timeout};
use tokio_boring::SslStream;

use super::{Naive, make};
use crate::h2pool::{CONNECTION_WINDOW, STREAM_WINDOW, Timing};
use crate::testing::{NAME, cert, open, parts, within};
use crate::{Line, LineError};

type Asked = (Request<RecvStream>, SendResponse<Bytes>);
type Served = Connection<SslStream<TcpStream>, Bytes>;

struct Fake {
    listener: TcpListener,
    tls: SslAcceptor,
}

impl Fake {
    async fn new(protocol: &'static [u8]) -> Self {
        let mut tls = SslAcceptor::mozilla_modern(SslMethod::tls()).unwrap();
        tls.set_certificate_chain_file(cert("good.pem")).unwrap();
        tls.set_private_key_file(cert("good.key"), SslFiletype::PEM).unwrap();
        tls.set_alpn_select_callback(move |_, offered| {
            boring::ssl::select_next_proto(protocol, offered).ok_or(AlpnError::NOACK)
        });
        Self { listener: TcpListener::bind("127.0.0.1:0").await.unwrap(), tls: tls.build() }
    }

    fn line(&self, timing: Timing) -> Naive {
        let port = self.listener.local_addr().unwrap().port();
        let settings = format!("username = \"u\"\npassword = \"p\"\nsni = \"{NAME}\"");
        make(parts("naive", port, &settings), timing).unwrap()
    }

    async fn accept(&self) -> SslStream<TcpStream> {
        let (tcp, _) = self.listener.accept().await.unwrap();
        tokio_boring::accept(&self.tls, tcp).await.unwrap()
    }

    async fn serve(&self) -> Served {
        h2::server::handshake(self.accept().await).await.unwrap()
    }
}

/// 等下一条流，同时让连接继续转。
async fn next(connection: &mut Served) -> Asked {
    within(connection.accept()).await.expect("连接没了").unwrap()
}

/// 让连接在后台转，直到它断开。
fn keep(mut connection: Served) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move { while let Some(Ok(_)) = connection.accept().await {} })
}

/// 不带填充头地答应。
fn agree(answer: &mut SendResponse<Bytes>) -> h2::SendStream<Bytes> {
    answer.send_response(Response::new(()), false).unwrap()
}

static DEST: LazyLock<Dest> = LazyLock::new(|| Dest::parse("example.com:443").unwrap());

const H2: &[u8] = b"\x02h2";

#[tokio::test]
async fn settings_on_the_wire() {
    let fake = Fake::new(H2).await;
    let line = fake.line(Timing::default());
    let server = async {
        let mut tls = fake.accept().await;
        let mut start = [0; 24 + 9 + 24 + 9 + 4];
        tls.read_exact(&mut start).await.unwrap();
        start
    };
    let (start, opened) = tokio::join!(within(server), within(line.open(&DEST)));
    opened.unwrap();
    // 和 Chrome 一样的四项设置，一样的顺序，后面跟着放大整条连接的窗口。
    let mut want = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x18\x04\x00\x00\x00\x00\x00".to_vec();
    for (id, value) in [(1u16, 65536u32), (2, 0), (4, STREAM_WINDOW), (6, 262_144)] {
        want.extend(id.to_be_bytes());
        want.extend(value.to_be_bytes());
    }
    want.extend(b"\x00\x00\x04\x08\x00\x00\x00\x00\x00");
    want.extend((CONNECTION_WINDOW - 65535).to_be_bytes());
    assert_eq!(start[..], want);
}

#[tokio::test]
async fn a_server_without_http2_is_refused() {
    let fake = Fake::new(b"\x08http/1.1").await;
    let line = fake.line(Timing::default());
    let ((), result) = tokio::join!(async { drop(fake.accept().await) }, line.open(&DEST));
    assert!(matches!(result, Err(LineError::Protocol(_))));
}

/// 头一条流等到回应才发内容；问出来以后，后面的不等。拒绝的回应不算数。
#[tokio::test]
async fn data_goes_first_once_padding_is_known() {
    let fake = Fake::new(H2).await;
    let line = fake.line(Timing::default());
    let mut server = {
        let (server, mut s) = tokio::join!(fake.serve(), open(&line, &DEST));
        let mut server = server;
        let (_, mut answer) = next(&mut server).await;
        let no = Response::builder().status(StatusCode::BAD_GATEWAY).body(()).unwrap();
        answer.send_response(no, true).unwrap();
        let (read, _) =
            tokio::join!(s.read_u8(), timeout(Duration::from_millis(50), server.accept()));
        assert!(read.is_err());
        server
    };

    let mut s = open(&line, &DEST).await;
    assert!(timeout(Duration::from_millis(50), s.write_all(b"early")).await.is_err());
    let (mut request, mut answer) = next(&mut server).await;
    let mut send = agree(&mut answer);
    let running = tokio::spawn(async move {
        let next = next(&mut server).await;
        (next, server)
    });
    within(s.write_all(b"half")).await.unwrap();
    within(s.shutdown()).await.unwrap();
    assert_eq!(within(request.body_mut().data()).await.unwrap().unwrap(), "half");
    // 我们说完了，对方还可以接着说。
    send.send_data("tail".into(), true).unwrap();
    let mut back = String::new();
    within(s.read_to_string(&mut back)).await.unwrap();
    assert_eq!(back, "tail");

    let mut s = open(&line, &DEST).await;
    s.write_all(b"fast").await.unwrap();
    let ((mut request, mut answer), server) = within(running).await.unwrap();
    let _server = keep(server);
    assert_eq!(within(request.body_mut().data()).await.unwrap().unwrap(), "fast");
    // 服务器忽然改口说要填充：这条流已经发错了，要报错，不能把错的内容交出去。
    let padded = Response::builder().header("padding-type-reply", "1").body(()).unwrap();
    answer.send_response(padded, false).unwrap();
    assert!(within(s.read_u8()).await.is_err());
}

/// 服务器说要走了：旧的流继续，新的流另开连接。
/// 服务器说完“密码不对”就不收了。程序先写的那一下也要说密码不对，不能说成断了。
#[tokio::test]
async fn a_refused_write_says_why() {
    let fake = Fake::new(H2).await;
    let line = fake.line(Timing::default());
    let (mut server, mut first) = tokio::join!(fake.serve(), open(&line, &DEST));
    let (_, mut answer) = next(&mut server).await;
    let _first = agree(&mut answer);
    let a_while = Duration::from_millis(50);
    let (wrote, _) = tokio::join!(first.write_all(b"x"), timeout(a_while, server.accept()));
    wrote.unwrap();

    // 会不会填充已经知道了，这一条不等回应就写。
    let mut second = open(&line, &DEST).await;
    let (_, mut answer) = next(&mut server).await;
    let no =
        Response::builder().status(StatusCode::PROXY_AUTHENTICATION_REQUIRED).body(()).unwrap();
    answer.send_response(no, true).unwrap();
    // 先让回应发出去：马上作废会连它一起扔掉。
    let _ = timeout(a_while, server.accept()).await;
    answer.send_reset(Reason::NO_ERROR);
    let _ = timeout(a_while, server.accept()).await;
    let error = second.write_all(b"hello").await.unwrap_err();
    let error = error.into_inner().unwrap().downcast::<LineError>().unwrap();
    assert!(matches!(*error, LineError::Auth), "{error}");
}

#[tokio::test]
async fn a_leaving_server_gets_no_new_streams() {
    let fake = Fake::new(H2).await;
    let line = fake.line(Timing::default());
    let (mut server, mut old) = tokio::join!(fake.serve(), open(&line, &DEST));
    let (_, mut answer) = next(&mut server).await;
    let mut send = agree(&mut answer);
    server.graceful_shutdown();
    let _first = keep(server);
    sleep(Duration::from_millis(50)).await;
    let (_second, _new) = within(async { tokio::join!(fake.serve(), open(&line, &DEST)) }).await;
    assert_eq!(line.pool().count(), 1);
    send.send_data("still here".into(), true).unwrap();
    let mut back = String::new();
    within(old.read_to_string(&mut back)).await.unwrap();
    assert_eq!(back, "still here");
}

#[tokio::test]
async fn nothing_is_left_behind() {
    let fake = Fake::new(H2).await;
    let quick = Timing { idle: Duration::from_millis(80), ..Timing::default() };
    for how in ["空闲", "丢掉线路", "关闭线路"] {
        let line = fake.line(if how == "空闲" { quick } else { Timing::default() });
        let (mut server, s) = tokio::join!(fake.serve(), open(&line, &DEST));
        let (request, mut answer) = next(&mut server).await;
        let mut send = agree(&mut answer);
        let gone = keep(server);
        drop(s);
        // 没说完就丢掉的流，要告诉服务器别再传了。
        let reset = within(std::future::poll_fn(|cx| send.poll_reset(cx))).await.unwrap();
        assert_eq!(reset, Reason::CANCEL);
        drop((request, answer, send));
        match how {
            "丢掉线路" => drop(line),
            "关闭线路" => line.close(),
            _ => {
                within(gone).await.unwrap();
                assert_eq!(line.pool().count(), 0);
                continue;
            }
        }
        within(gone).await.unwrap();
    }
}

/// 没人取走时，对方最多只能发一个窗口那么多。
#[tokio::test]
async fn unread_data_stops_the_server() {
    let fake = Fake::new(H2).await;
    let line = fake.line(Timing::default());
    let (mut server, mut s) = tokio::join!(fake.serve(), open(&line, &DEST));
    let (_, mut answer) = next(&mut server).await;
    let mut send = agree(&mut answer);
    let _server = keep(server);
    let window = STREAM_WINDOW as usize;
    send.send_data(vec![7; window].into(), false).unwrap();
    send.reserve_capacity(1);
    let mut more = Box::pin(std::future::poll_fn(|cx| send.poll_capacity(cx)));
    assert!(timeout(Duration::from_millis(100), &mut more).await.is_err());
    let mut back = vec![0; window];
    let (read, more) = tokio::join!(s.read_exact(&mut back), within(more));
    assert!(read.is_ok() && more.is_some());
}

/// 对方不收时，我们这边也要停下来，不能一直往内存里攒。
#[tokio::test]
async fn a_slow_server_stops_us() {
    let fake = Fake::new(H2).await;
    let line = fake.line(Timing::default());
    let slow = async {
        let tls = fake.accept().await;
        Builder::new().initial_window_size(8192).handshake(tls).await.unwrap()
    };
    let (mut server, mut s) = tokio::join!(slow, open(&line, &DEST));
    let (mut request, mut answer) = next(&mut server).await;
    let _send = agree(&mut answer);
    let _server = keep(server);
    let mut written = 0;
    while let Ok(n) = timeout(Duration::from_millis(100), s.write(&[7; 5000])).await {
        written += n.unwrap();
    }
    assert_eq!(written, 8192);
    let body = request.body_mut();
    let mut got = 0;
    while got < written {
        got += within(body.data()).await.unwrap().unwrap().len();
    }
    body.flow_control().release_capacity(got).unwrap();
    assert!(within(s.write(b"more")).await.is_ok());
}

/// 一条连接放满了才开下一条，同时来很多也不会一人开一条。
#[tokio::test]
async fn streams_share_connections() {
    let fake = Fake::new(H2).await;
    let line = Arc::new(fake.line(Timing::default()));
    let made = Arc::new(AtomicUsize::new(0));
    let count = made.clone();
    tokio::spawn(async move {
        loop {
            let tls = fake.accept().await;
            count.fetch_add(1, Ordering::SeqCst);
            let mut server =
                Builder::new().max_concurrent_streams(4).handshake::<_, Bytes>(tls).await.unwrap();
            tokio::spawn(async move {
                let mut held = Vec::new();
                while let Some(Ok((request, mut answer))) = server.accept().await {
                    held.push((agree(&mut answer), request));
                }
            });
        }
    });
    let first = open(&*line, &DEST).await;
    sleep(Duration::from_millis(50)).await; // 等它说一条连接最多放四条流
    let many = (0..10).map(|_| {
        let line = line.clone();
        tokio::spawn(async move { open(&*line, &DEST).await })
    });
    let mut held = vec![first];
    for one in many.collect::<Vec<_>>() {
        held.push(within(one).await.unwrap());
    }
    // 第一条连接再放三条，剩下七条另开；新连接还没说上限时可以先多放。
    let made = made.load(Ordering::SeqCst);
    assert!((2..=3).contains(&made), "开了 {made} 条连接");
}

/// 换了网络、睡过一觉以后，旧连接收不到任何回音。要自己发现，不能让新的流一直等。
#[tokio::test]
async fn a_silent_connection_is_dropped() {
    let fake = Fake::new(H2).await;
    let quick = Duration::from_millis(100);
    let line = fake.line(Timing { stale: quick, patience: quick, ..Timing::default() });
    let (mut server, mut old) = tokio::join!(fake.serve(), open(&line, &DEST));
    let (_, mut answer) = next(&mut server).await;
    let _send = agree(&mut answer);
    // 有回音的连接，问过以后照常用。
    let quiet = Arc::new(Notify::new());
    let heard = quiet.clone();
    let _server = tokio::spawn(async move {
        tokio::select! {
            () = async { while server.accept().await.is_some() {} } => {}
            () = heard.notified() => std::future::pending().await,
        }
    });
    sleep(quick * 2).await;
    let _second = open(&line, &DEST).await;
    sleep(quick * 2).await;
    assert_eq!(line.pool().count(), 1);
    // 服务端不再处理任何东西，但也不断开。
    quiet.notify_one();
    sleep(quick * 2).await;
    let _third = open(&line, &DEST).await;
    let error = within(old.read_u8()).await;
    assert!(error.is_err());
    assert_eq!(line.pool().count(), 0);
}

/// 只有一个网页在等，没有别的新网页来：没回音也要自己去问，不能一直等。
#[tokio::test]
async fn an_unanswered_stream_is_not_left_waiting() {
    let fake = Fake::new(H2).await;
    let quick = Duration::from_millis(300);
    let line = fake.line(Timing { stale: quick, patience: quick, ..Timing::default() });
    let (server, mut s) = tokio::join!(fake.serve(), open(&line, &DEST));
    // 服务端不再处理任何东西，但也不断开。
    let _server = server;
    let wait = async {
        s.write_all(b"hello").await?;
        s.flush().await?;
        s.read_u8().await
    };
    assert!(within(wait).await.is_err());
    assert_eq!(line.pool().count(), 0);
}

/// 电脑睡了一觉：程序自己的计时没走，也要知道隔了很久，来新的流时先问一声。
#[tokio::test]
async fn waking_up_asks_first() {
    let fake = Fake::new(H2).await;
    let quick = Duration::from_millis(300);
    let line = fake.line(Timing { patience: quick, ..Timing::default() });
    let (server, mut old) = tokio::join!(fake.serve(), open(&line, &DEST));
    let _server = server;
    let asleep = Duration::from_secs(3600);
    let conn = line.pool().conns.lock().unwrap()[0].clone();
    // 路上可能还有晚到的包，会把“睡着”冲掉，那就再来一次。
    while conn.pulse.silence() < asleep {
        conn.pulse.rewind(asleep);
        sleep(Duration::from_millis(50)).await;
    }
    let _new = open(&line, &DEST).await;
    let start = Instant::now();
    assert!(within(old.read_u8()).await.is_err());
    assert!(start.elapsed() < Duration::from_secs(5), "等了 {:?}", start.elapsed());
}

/// 发出去的一直没有确认，这条路多半断了：新的流开在新连接上，旧的接着等；新的连不上就还回到旧的。
#[tokio::test]
async fn new_streams_avoid_a_broken_road() {
    let fake = Fake::new(H2).await;
    let line = fake.line(Timing::default());
    let (first, _old) = tokio::join!(fake.serve(), open(&line, &DEST));
    let _first = keep(first);
    let road = |left: usize| {
        let pulse = line.pool().conns.lock().unwrap()[0].pulse.clone();
        pulse.follow(Some(Box::new(move || Some(left))));
        pulse.rewind(Duration::from_secs(3));
    };
    road(0);
    let _second = open(&line, &DEST).await;
    assert_eq!(line.pool().count(), 1, "都确认过，只是安静");
    road(1 << 30);
    let (second, _third) = within(async { tokio::join!(fake.serve(), open(&line, &DEST)) }).await;
    assert_eq!(line.pool().count(), 2);
    drop(keep(second));

    let broken = fake.line(Timing::default());
    let (only, _old) = tokio::join!(fake.serve(), open(&broken, &DEST));
    let _only = keep(only);
    drop(fake);
    let pulse = broken.pool().conns.lock().unwrap()[0].pulse.clone();
    pulse.follow(Some(Box::new(|| Some(1 << 30))));
    pulse.rewind(Duration::from_secs(3));
    let _waits = within(open(&broken, &DEST)).await;
    assert_eq!(broken.pool().count(), 1);
}

/// 只有旧的流在等，没有新的来：路断了要先连好新的，再让它报错；整个断网时新的也连不上，它接着等。
#[tokio::test]
async fn a_broken_road_is_left_once_there_is_another() {
    let (fake, gone) = (Fake::new(H2).await, Fake::new(H2).await);
    let (line, cut) = (fake.line(Timing::default()), gone.line(Timing::default()));
    let (mut first, mut old) = tokio::join!(fake.serve(), open(&line, &DEST));
    let (mut only, mut waits) = tokio::join!(gone.serve(), open(&cut, &DEST));
    let ((_, mut one), (_, mut two)) = (next(&mut first).await, next(&mut only).await);
    let _sends = (agree(&mut one), agree(&mut two));
    let (_first, _only) = (keep(first), keep(only));
    drop(gone);
    // 四秒从下面这几行算起，所以先按下表。那边只记到毫秒，会差一点点。
    let start = tokio::time::Instant::now();
    for line in [&line, &cut] {
        let pulse = line.pool().conns.lock().unwrap()[0].pulse.clone();
        pulse.follow(Some(Box::new(|| Some(1 << 30))));
    }
    let (second, told) = within(async { tokio::join!(fake.serve(), old.read_u8()) }).await;
    let took = start.elapsed();
    let fair = Duration::from_millis(3950)..Duration::from_secs(10);
    assert!(told.is_err() && fair.contains(&took), "{took:?}");
    assert_eq!(line.pool().count(), 1, "报错的时候新的已经能用了");
    drop(keep(second));
    assert!(timeout(Duration::from_secs(3), waits.read_u8()).await.is_err(), "断网时不该报错");
}
