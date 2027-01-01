//! 手工跑的性能与内存量测（默认 `#[ignore]`，不拖慢常规测试）：
//! 1. 一万条空闲 VLESS+REALITY 连接的内存占用与缓冲借出量；
//! 2. 单条连接吞吐（MB/s），与官方 `xray` 服务端在同一台电脑上对比。

#[cfg(test)]
mod tests {
    use std::io;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::process::{Child, Command, Stdio};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use boring::asn1::{Asn1Integer, Asn1Time};
    use boring::bn::BigNum;
    use boring::ec::{EcGroup, EcKey};
    use boring::hash::MessageDigest;
    use boring::nid::Nid;
    use boring::pkey::PKey;
    use boring::ssl::{SslAcceptor, SslMethod, SslVersion};
    use boring::x509::extension::{
        BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAlternativeName,
    };
    use boring::x509::{X509, X509NameBuilder};
    use line::{BoxFuture, Dial, Line};
    use model::{Dest, Host, Secret, ServeSpec, User};
    use serve::{Arrival, Door, Parts};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream, UdpSocket};
    use tokio::sync::mpsc;

    const USER_ID: &str = "0d6c1a52-3b9e-4a57-8f2c-5b1f1d0c9a77";
    const SHORT_ID: &str = "0123abcd";
    const NAME: &str = "test.example";

    struct LocalDial;
    impl Dial for LocalDial {
        fn tcp<'a>(&'a self, to: &'a Dest) -> BoxFuture<'a, io::Result<TcpStream>> {
            Box::pin(async move {
                let s = TcpStream::connect((Ipv4Addr::LOCALHOST, to.port)).await?;
                s.set_nodelay(true)?;
                Ok(s)
            })
        }
        fn resolve<'a>(&'a self, _host: &'a Host) -> BoxFuture<'a, io::Result<IpAddr>> {
            Box::pin(async { Ok(IpAddr::V4(Ipv4Addr::LOCALHOST)) })
        }
        fn udp(&self, _to: SocketAddr) -> io::Result<UdpSocket> {
            let s = std::net::UdpSocket::bind("127.0.0.1:0")?;
            s.set_nonblocking(true)?;
            UdpSocket::from_std(s)
        }
    }

    /// 提前起一个极轻量的子进程查本进程 RSS，避免打开两万个套接字后再 `posix_spawn` 碰到 macOS 限制。
    struct RssMeter {
        child: Child,
    }

    impl RssMeter {
        fn start() -> Self {
            let pid = std::process::id();
            let script = format!(
                "import subprocess,sys\nfor _ in sys.stdin:\n out=subprocess.check_output(['ps','-o','rss=','-p','{pid}'])\n sys.stdout.write(out.decode().strip()+'\\n')\n sys.stdout.flush()\n"
            );
            let child = Command::new("python3")
                .args(["-u", "-c", &script])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            Self { child }
        }

        fn rss_kib(&mut self) -> usize {
            use std::io::{BufRead, BufReader, Write};
            let stdin = self.child.stdin.as_mut().unwrap();
            stdin.write_all(b"\n").unwrap();
            stdin.flush().unwrap();
            let mut line = String::new();
            let mut reader = BufReader::new(self.child.stdout.as_mut().unwrap());
            reader.read_line(&mut line).unwrap();
            line.trim().parse().unwrap_or(0)
        }
    }

    impl Drop for RssMeter {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    fn b64url(bytes: &[u8]) -> String {
        const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::new();
        for c in bytes.chunks(3) {
            let n = (usize::from(c[0]) << 16)
                | (usize::from(*c.get(1).unwrap_or(&0)) << 8)
                | usize::from(*c.get(2).unwrap_or(&0));
            out.push(T[(n >> 18) & 63] as char);
            out.push(T[(n >> 12) & 63] as char);
            if c.len() > 1 {
                out.push(T[(n >> 6) & 63] as char);
            }
            if c.len() > 2 {
                out.push(T[n & 63] as char);
            }
        }
        out
    }

    fn x25519_pair() -> (String, String) {
        let mut priv_raw = [0u8; 32];
        hello::random(&mut priv_raw).unwrap();
        let key = hello::tls13::share::X25519Key::from_raw(&priv_raw).unwrap();
        (b64url(&priv_raw), b64url(&key.public().unwrap()))
    }

    async fn start_cover() -> (u16, Vec<u8>) {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
        let mut b = X509::builder().unwrap();
        b.set_version(2).unwrap();
        let ser: Asn1Integer = BigNum::from_u32(1).unwrap().to_asn1_integer().unwrap();
        b.set_serial_number(&ser).unwrap();
        let mut nb = X509NameBuilder::new().unwrap();
        nb.append_entry_by_text("CN", NAME).unwrap();
        let name = nb.build();
        b.set_subject_name(&name).unwrap();
        b.set_issuer_name(&name).unwrap();
        b.set_pubkey(&key).unwrap();
        b.set_not_before(&Asn1Time::from_unix(1_700_000_000).unwrap()).unwrap();
        b.set_not_after(&Asn1Time::from_unix(2_100_000_000).unwrap()).unwrap();
        b.append_extension(&BasicConstraints::new().build().unwrap()).unwrap();
        b.append_extension(&KeyUsage::new().digital_signature().build().unwrap()).unwrap();
        b.append_extension(&ExtendedKeyUsage::new().server_auth().build().unwrap()).unwrap();
        let san = {
            let ctx = b.x509v3_context(None, None);
            SubjectAlternativeName::new().dns(NAME).build(&ctx).unwrap()
        };
        b.append_extension(&san).unwrap();
        b.sign(&key, MessageDigest::sha256()).unwrap();
        let cert = b.build();
        let ca_pem = cert.to_pem().unwrap();

        let mut acc = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
        acc.set_min_proto_version(Some(SslVersion::TLS1_3)).unwrap();
        acc.set_certificate(&cert).unwrap();
        acc.set_private_key(&key).unwrap();
        let acc = Arc::new(acc.build());

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((conn, _)) = listener.accept().await {
                let acc = acc.clone();
                tokio::spawn(async move {
                    let Ok(mut tls) = tokio_boring::accept(&acc, conn).await else { return };
                    let mut buf = [0u8; 256];
                    let _ = tls.read(&mut buf).await;
                    let _ = tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
                    let _ = tls.shutdown().await;
                });
            }
        });
        (port, ca_pem)
    }

    fn make_line(port: u16, pub_k: &str, ca_pem: Vec<u8>) -> Arc<dyn Line> {
        let settings = format!(
            "uuid = \"{USER_ID}\"\nflow = \"xtls-rprx-vision\"\nsni = \"{NAME}\"\npublic_key = \"{pub_k}\"\nshort_id = \"{SHORT_ID}\"\n"
        );
        line::build(line::Parts {
            kind: "vless".into(),
            server: Dest::new(Host::V4(Ipv4Addr::LOCALHOST), port),
            settings: toml::from_str(&settings).unwrap(),
            dial: Arc::new(LocalDial),
            hello: Arc::new(hello::Hello::load(Some(ca_pem)).unwrap()),
        })
        .unwrap()
    }

    fn build_door(cover_port: u16, priv_k: &str, max_conns: usize) -> Arc<dyn Door> {
        let settings = format!(
            "flow = true\n[secure.reality]\ncover = \"127.0.0.1:{cover_port}\"\nnames = [\"{NAME}\"]\nkey = \"{priv_k}\"\nids = [\"{SHORT_ID}\"]\nskew_s = 60\n"
        );
        let spec = ServeSpec {
            name: "b".into(),
            kind: "vless".into(),
            address: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            users: vec![User { name: "u".into(), password: Secret::new(USER_ID.into()) }],
            connections: max_conns,
            allow_private: true,
            settings: toml::from_str(&settings).unwrap(),
        };
        serve::build(Parts { spec, dial: Arc::new(LocalDial) }).unwrap()
    }

    struct XrayGuard(Child, std::path::PathBuf);
    impl Drop for XrayGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
            let _ = std::fs::remove_dir_all(&self.1);
        }
    }

    async fn start_xray_server(cover_port: u16, priv_k: &str) -> (u16, XrayGuard) {
        let xray_port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let dir = std::env::temp_dir().join(format!("mynthe-bench-xray-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg = format!(
            r#"{{"log":{{"loglevel":"warning"}},
            "inbounds":[{{"listen":"127.0.0.1","port":{xray_port},"protocol":"vless",
              "settings":{{"clients":[{{"id":"{USER_ID}","flow":"xtls-rprx-vision"}}],"decryption":"none"}},
              "streamSettings":{{"network":"raw","security":"reality","realitySettings":{{
                "target":"127.0.0.1:{cover_port}","serverNames":["{NAME}"],
                "privateKey":"{priv_k}","shortIds":["{SHORT_ID}"]}}}}}}],
            "outbounds":[{{"sendThrough":"127.0.0.1","protocol":"freedom","settings":{{"finalRules":[{{"action":"allow"}}]}}}}]}}"#
        );
        let cfg_path = dir.join("config.json");
        std::fs::write(&cfg_path, cfg).unwrap();
        let child = Command::new("xray")
            .args(["run", "-c", cfg_path.to_str().unwrap()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let guard = XrayGuard(child, dir);
        let start = Instant::now();
        while TcpStream::connect((Ipv4Addr::LOCALHOST, xray_port)).await.is_err() {
            assert!(start.elapsed() < Duration::from_secs(5));
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        (xray_port, guard)
    }

    async fn start_sink_source(total: usize) -> Dest {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let block = Arc::new(vec![0x5au8; 1 << 16]);
            while let Ok((mut conn, _)) = listener.accept().await {
                let block = block.clone();
                tokio::spawn(async move {
                    let _ = conn.set_nodelay(true);
                    let _ = conn.read_u8().await;
                    let mut left = total;
                    while left > 0 {
                        let n = left.min(block.len());
                        if conn.write_all(&block[..n]).await.is_err() {
                            break;
                        }
                        left -= n;
                    }
                    let _ = conn.shutdown().await;
                });
            }
        });
        Dest::new(Host::V4(Ipv4Addr::LOCALHOST), port)
    }

    /// 测一万条空闲已登录 VLESS+REALITY 连接的内存占用与缓冲借出量。
    #[tokio::test]
    #[ignore]
    async fn bench_10k_idle_connections_memory() {
        let (cover_port, ca_pem) = start_cover().await;
        let (priv_k, pub_k) = x25519_pair();
        let door = build_door(cover_port, &priv_k, 12_000);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, mut rx) = mpsc::channel::<Arrival>(12_000);
        tokio::spawn(async move {
            while let Ok((conn, from)) = listener.accept().await {
                let door = door.clone();
                let tx = tx.clone();
                tokio::spawn(async move { door.tcp(conn, from, tx).await });
            }
        });

        let mut meter = RssMeter::start();
        let client = make_line(port, &pub_k, ca_pem);
        let dummy = Dest::parse("127.0.0.1:9").unwrap();
        let base_rss = meter.rss_kib();
        let mut client_streams = Vec::with_capacity(10_000);
        let mut server_arrivals = Vec::with_capacity(10_000);

        // 门卫限制单来源地址同时最多 64 条未登录连接，所以每批 32 条建连并完成登录。
        for batch_size in std::iter::repeat_n(32usize, 312).chain(std::iter::once(16)) {
            let mut batch = Vec::with_capacity(batch_size);
            for _ in 0..batch_size {
                let c = client.clone();
                let d = dummy.clone();
                batch.push(tokio::spawn(async move {
                    let mut s = c.open(&d).await.unwrap();
                    s.flush().await.unwrap();
                    s
                }));
            }
            for j in batch {
                client_streams.push(j.await.unwrap());
            }
            for _ in 0..batch_size {
                server_arrivals.push(rx.recv().await.unwrap());
            }
        }
        let _ = pool::trim();
        let after_rss = meter.rss_kib();
        let lent = pool::lent();
        let delta_kib = after_rss.saturating_sub(base_rss);
        eprintln!(
            "[10k idle] base={base_rss} KiB, after={after_rss} KiB, both_sides_delta={delta_kib} KiB (~{:.2} KiB/pair, server ~{:.2} KiB/conn), pool::lent={lent} B",
            delta_kib as f64 / 10_000.0,
            delta_kib as f64 / 20_000.0,
        );
        drop((client_streams, server_arrivals));
    }

    /// 测单条连接下载 256 MB 的吞吐（MB/s），与官方 `xray` 服务端在同一台电脑对比。
    #[tokio::test]
    #[ignore]
    async fn bench_single_connection_throughput_vs_xray() {
        let (cover_port, ca_pem) = start_cover().await;
        let (priv_k, pub_k) = x25519_pair();
        let total: usize = 256 << 20;
        let target = start_sink_source(total).await;

        let door = build_door(cover_port, &priv_k, 16);
        let srv_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_port = srv_listener.local_addr().unwrap().port();
        let (tx, mut rx) = mpsc::channel::<Arrival>(16);
        tokio::spawn(async move {
            while let Ok((conn, from)) = srv_listener.accept().await {
                let door = door.clone();
                let tx = tx.clone();
                tokio::spawn(async move { door.tcp(conn, from, tx).await });
            }
        });
        tokio::spawn(async move {
            while let Some(Arrival::Stream { seat, to, mut stream, .. }) = rx.recv().await {
                tokio::spawn(async move {
                    let _seat = seat;
                    if let Ok(mut dst) = TcpStream::connect((Ipv4Addr::LOCALHOST, to.port)).await {
                        let _ = dst.set_nodelay(true);
                        let _ = tokio::io::copy_bidirectional_with_sizes(
                            &mut stream,
                            &mut dst,
                            65_536,
                            65_536,
                        )
                        .await;
                    }
                });
            }
        });

        let ours_mbps =
            measure_download(&*make_line(srv_port, &pub_k, ca_pem.clone()), &target, total).await;
        eprintln!("[throughput 256 MiB] ours={ours_mbps:.1} MB/s");
        let (xray_port, _guard) = start_xray_server(cover_port, &priv_k).await;
        let xray_mbps =
            measure_download(&*make_line(xray_port, &pub_k, ca_pem), &target, total).await;

        eprintln!("[throughput 256 MiB] ours={ours_mbps:.1} MB/s, xray={xray_mbps:.1} MB/s");
    }

    async fn measure_download(client: &dyn Line, target: &Dest, total: usize) -> f64 {
        let mut s = client.open(target).await.unwrap();
        s.write_all(b"x").await.unwrap();
        s.flush().await.unwrap();
        let start = Instant::now();
        let mut got = 0usize;
        let mut buf = vec![0u8; 1 << 16];
        while got < total {
            let n = s.read(&mut buf).await.unwrap();
            assert!(n > 0);
            got += n;
        }
        let secs = start.elapsed().as_secs_f64();
        (total as f64 / (1024.0 * 1024.0)) / secs
    }
}
