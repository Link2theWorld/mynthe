//! 断网、对方停着不收，什么时候算断线，路通了多快接上。

use super::*;

async fn pair(cfg: WireConfig) -> (crate::Stream, crate::Stream, [Stack; 2]) {
    let (wa, wb) = wire_pair(cfg);
    let (client, _ca) = Stack::start(shape_client(1400), wa);
    let (server, mut arrivals) = Stack::start(shape_server(1400), wb);
    let accept = async {
        let Arrival::Tcp(k) = arrivals.next().await.unwrap() else { panic!() };
        k.accept().await.unwrap()
    };
    let (c, s) = tokio::join!(client.connect("10.0.0.1:9101".parse().unwrap()), accept);
    (c.unwrap(), s, [client, server])
}

/// 程序停下来不收了（视频缓冲满了、下载暂停了），多久都不算断线，接着收一个字节都不少。
#[tokio::test(start_paused = true)]
async fn a_program_that_stops_reading_keeps_its_connection() {
    const BULK: usize = 8 << 20;
    let (mut c, mut s, _stacks) = pair(WireConfig::default()).await;
    let sent = tokio::spawn(async move {
        c.write_all(&vec![7; BULK]).await.unwrap();
        c
    });
    sleep(Duration::from_secs(20 * 60)).await;
    let mut got = vec![0u8; BULK];
    s.read_exact(&mut got).await.unwrap();
    assert!(got.iter().all(|b| *b == 7));
    sent.await.unwrap();
}

/// 断了 40 秒又通了：连接还在，还没送到的马上接着送，不等下一次重发。
#[tokio::test(start_paused = true)]
async fn a_road_that_comes_back_is_used_at_once() {
    let blackhole = Arc::new(AtomicBool::new(false));
    let cfg = WireConfig { blackhole: blackhole.clone(), ..WireConfig::default() };
    let (mut c, mut s, [client, server]) = pair(cfg).await;
    for _ in 0..3 {
        blackhole.store(true, Ordering::Release);
        c.write_all(b"ping").await.unwrap();
        sleep(Duration::from_secs(40)).await;
        blackhole.store(false, Ordering::Release);
        let begun = Instant::now();
        // 不相干的地址不动。
        client.hurry(|ip| ip != IpAddr::from([10, 0, 0, 1]));
        server.hurry(|_| true);
        let mut got = [0; 4];
        let early = timeout(Duration::from_secs(1), s.read_exact(&mut got)).await;
        assert!(early.is_err(), "没叫它重发，它自己发了");
        client.hurry(|ip| ip == IpAddr::from([10, 0, 0, 1]));
        s.read_exact(&mut got).await.unwrap();
        s.write_all(b"pong").await.unwrap();
        c.read_exact(&mut got).await.unwrap();
        assert!(begun.elapsed() < Duration::from_millis(1100), "等了 {:?}", begun.elapsed());
    }
    // 拨快过的钟不影响后面：照样能等，照样能认出断线。
    sleep(Duration::from_secs(1000)).await;
    c.write_all(b"ping").await.unwrap();
    let mut got = [0; 4];
    s.read_exact(&mut got).await.unwrap();
    blackhole.store(true, Ordering::Release);
    let begun = Instant::now();
    c.write_all(b"lost").await.unwrap();
    assert_eq!(c.read(&mut got).await.unwrap_err().kind(), io::ErrorKind::TimedOut);
    assert!((59..62).contains(&begun.elapsed().as_secs()), "{:?}", begun.elapsed());
}

/// 连的时候路正好断着，一通就连上。
#[tokio::test(start_paused = true)]
async fn a_connection_being_opened_hurries_too() {
    let blackhole = Arc::new(AtomicBool::new(true));
    let cfg = WireConfig { blackhole: blackhole.clone(), ..WireConfig::default() };
    let (wa, wb) = wire_pair(cfg);
    let (client, _ca) = Stack::start(shape_client(1400), wa);
    let (_server, mut arrivals) = Stack::start(shape_server(1400), wb);
    let srv = tokio::spawn(async move {
        let Arrival::Tcp(k) = arrivals.next().await.unwrap() else { panic!() };
        k.accept().await.unwrap()
    });
    let opening = {
        let client = client.clone();
        tokio::spawn(async move { client.connect("10.0.0.1:9101".parse().unwrap()).await })
    };
    sleep(Duration::from_millis(7200)).await;
    blackhole.store(false, Ordering::Release);
    let begun = Instant::now();
    client.hurry(|_| true);
    opening.await.unwrap().unwrap();
    srv.await.unwrap();
    assert!(begun.elapsed() < Duration::from_millis(50), "等了 {:?}", begun.elapsed());
}
