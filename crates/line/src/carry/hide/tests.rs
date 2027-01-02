//! 隐藏网站名，和官方服务端真的连。中间录下发出去的每个字节：真的网站名一次也不许出现。

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};

use boring::hpke::HpkeKey;
use boring::ssl::{NameType, SniError, SslAcceptor, SslEchKeys, SslFiletype, SslMethod};
use model::{Dest, Host};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::process::Command;

use super::HideSpec;
use crate::carry::secure::{Secure, SecureSpec, TlsSpec, decode_base64};
use crate::testing::{self, NAME, Server, exercise, free_port, target, wait_tcp, within};
use crate::{BoxFuture, Dial, Line, LineError, Parts};
use hello::HelloError;

const USER: &str = "0d6c1a52-3b9e-4a57-8f2c-5b1f1d0c9a77";
/// 明着写出去的那个名字。
const PUBLIC: &str = "other.example";

struct Keys {
    list: String,
    server: String,
}

async fn keys() -> Keys {
    let mut make = Command::new(testing::tool("xray"));
    let out = make.args(["tls", "ech", "--serverName", PUBLIC]).output().await.unwrap().stdout;
    let text = String::from_utf8(out).unwrap();
    let after = |head: &str| {
        let mut lines = text.lines().skip_while(|l| !l.starts_with(head));
        lines.nth(1).unwrap().trim().to_owned()
    };
    Keys { list: after("ECH config list"), server: after("ECH server keys") }
}

/// 录下来的。一条连接一份。
type Tape = Arc<Mutex<Vec<Vec<u8>>>>;

/// 官方服务端，前面夹一段录音。`certs` 是它有哪几张证书。
async fn server(keys: &Keys, certs: &[&str], flow: &str) -> (Server, u16, Tape) {
    let port = free_port();
    let certs: Vec<_> = certs
        .iter()
        .map(|c| {
            let (pem, key) =
                (testing::cert(&format!("{c}.pem")), testing::cert(&format!("{c}.key")));
            format!(r#"{{"certificateFile":"{pem}","keyFile":"{key}"}}"#)
        })
        .collect();
    let (certs, secret) = (certs.join(","), &keys.server);
    let config = format!(
        r#"{{"log":{{"loglevel":"warning"}},
        "inbounds":[{{"listen":"127.0.0.1","port":{port},"protocol":"vless",
          "settings":{{"clients":[{{"id":"{USER}","flow":"{flow}"}}],"decryption":"none"}},
          "streamSettings":{{"network":"raw","security":"tls","tlsSettings":{{
            "echServerKeys":"{secret}","certificates":[{certs}]}}}}}}],
        "outbounds":[{{"sendThrough":"127.0.0.1","protocol":"freedom","settings":{{"finalRules":[{{"action":"allow"}}]}}}}]}}"#
    );
    let xray = Server::start("xray", &config, "json", &["run", "-c", "{}"]);
    wait_tcp(port).await;
    let (front, tape) = record(port).await;
    (xray, front, tape)
}

async fn record(port: u16) -> (u16, Tape) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (front, tape) = (listener.local_addr().unwrap().port(), Tape::default());
    let all = tape.clone();
    tokio::spawn(async move {
        while let Ok((near, _)) = listener.accept().await {
            let at = {
                let mut all = all.lock().unwrap();
                all.push(Vec::new());
                all.len() - 1
            };
            let all = all.clone();
            tokio::spawn(async move {
                let far = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
                let ((mut from, mut back), (mut answer, mut to)) =
                    (near.into_split(), far.into_split());
                tokio::spawn(async move { tokio::io::copy(&mut answer, &mut back).await });
                let mut room = vec![0; 16384];
                while let Ok(n @ 1..) = from.read(&mut room).await {
                    // 只要开头，后面的都是密文。
                    let keep = |tape: &mut Vec<u8>| {
                        if tape.len() < 1 << 16 {
                            tape.extend_from_slice(&room[..n]);
                        }
                    };
                    keep(&mut all.lock().unwrap()[at]);
                    if to.write_all(&room[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    (front, tape)
}

fn has(tape: &[u8], name: &str) -> bool {
    tape.windows(name.len()).any(|w| w == name.as_bytes())
}

/// 录到了几条连接。每一条都只许露出公用的那个名字。
fn sealed(tape: &Tape) -> usize {
    let tape = tape.lock().unwrap();
    for conn in &*tape {
        assert!(has(conn, PUBLIC) && !has(conn, NAME));
    }
    tape.len()
}

fn settings(ech: &str, flow: &str) -> String {
    let flow = if flow.is_empty() { String::new() } else { format!("flow = \"{flow}\"\n") };
    format!(
        "uuid = \"{USER}\"\n{flow}secure = {{ tls = {{ sni = \"{NAME}\", ech = {{ {ech} }} }} }}\n"
    )
}

/// 网站公布的公钥，一次一份，最后一份一直用。
struct Published(Mutex<Vec<Option<String>>>, Arc<dyn Dial>);

impl Dial for Published {
    fn tcp<'a>(&'a self, to: &'a Dest) -> BoxFuture<'a, io::Result<TcpStream>> {
        self.1.tcp(to)
    }
    fn resolve<'a>(&'a self, host: &'a Host) -> BoxFuture<'a, io::Result<IpAddr>> {
        self.1.resolve(host)
    }
    fn udp(&self, to: SocketAddr) -> io::Result<UdpSocket> {
        self.1.udp(to)
    }
    fn sealing<'a>(
        &'a self,
        name: &'a str,
        secret: bool,
    ) -> BoxFuture<'a, io::Result<Option<Vec<u8>>>> {
        assert_eq!((name, secret), ("keys.example", false));
        let mut left = self.0.lock().unwrap();
        let now = if left.len() > 1 { left.remove(0) } else { left[0].clone() };
        let now = now.map(|text| decode_base64(&text).unwrap());
        Box::pin(async move { Ok(now) })
    }
}

fn asking(port: u16, answers: Vec<Option<String>>) -> Arc<dyn Line> {
    let parts = testing::parts("vless", port, &settings("ask = \"keys.example\"", ""));
    let dial = Arc::new(Published(Mutex::new(answers), parts.dial.clone()));
    crate::build(Parts { dial, ..parts }).unwrap()
}

#[tokio::test]
async fn the_name_is_never_sent_in_the_clear() {
    let keys = keys().await;
    for flow in ["", "xtls-rprx-vision"] {
        let (_xray, port, tape) = server(&keys, &["good", "other"], flow).await;
        let text = settings(&format!("config = \"{}\"", keys.list), flow);
        exercise(&*testing::line("vless", port, &text)).await;
        assert!(sealed(&tape) > 0);
    }
}

/// 换成只列一种加密法的：这里当服务端的组件，不收列了它不会的。
fn with_one_cipher(config: &[u8]) -> Vec<u8> {
    // 版本、长度各两字节，编号一字节，密钥交换的种类和公钥长度各两字节，公钥；接着才是加密法。
    let suites = 4 + 1 + 2 + 2 + 32;
    let after = suites + 2 + usize::from(u16::from_be_bytes([config[suites], config[suites + 1]]));
    let body = [&config[4..suites], &[0, 4, 0, 1, 0, 1], &config[after..]].concat();
    let len = u16::try_from(body.len()).unwrap().to_be_bytes();
    [&config[..2], &len, &body].concat()
}

/// 自己起的服务端：只握手，握好以后不说话。官方服务端不会把新公钥告诉对方，它会。
async fn telling(keys: &Keys) -> u16 {
    // 官方工具给的是：两字节长度、私钥，两字节长度、公钥。
    let both = decode_base64(&keys.server).unwrap();
    let (key, config) = (&both[2..34], with_one_cipher(&both[36..]));
    let mut list = SslEchKeys::builder().unwrap();
    list.add_key(true, &config, HpkeKey::dhkem_p256_sha256(key).unwrap()).unwrap();
    let context = |cert: &str| {
        let mut make = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
        make.set_certificate_chain_file(testing::cert(&format!("{cert}.pem"))).unwrap();
        let key = testing::cert(&format!("{cert}.key"));
        make.set_private_key_file(key, SslFiletype::PEM).unwrap();
        make
    };
    let good = context("good").build().into_context();
    let mut other = context("other");
    other.set_ech_keys(&list.build()).unwrap();
    other.set_servername_callback(move |ssl, _| {
        if ssl.servername(NameType::HOST_NAME) == Some(NAME) {
            ssl.set_ssl_context(&good).map_err(|_| SniError::ALERT_FATAL)?;
        }
        Ok(())
    });
    let other = other.build();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((conn, _)) = listener.accept().await {
            let other = other.clone();
            tokio::spawn(async move {
                if let Ok(mut tls) = tokio_boring::accept(&other, conn).await {
                    let _ = tls.read_u8().await;
                }
            });
        }
    });
    port
}

/// 公钥旧了：服务器证明得了自己是公用的那个名字，就用它给的新的再来一次。
#[tokio::test]
async fn an_old_key_is_replaced_by_what_the_server_says() {
    let (now, old) = (keys().await, keys().await);
    let (port, tape) = record(telling(&now).await).await;
    let spec = SecureSpec::Tls(TlsSpec {
        sni: NAME.into(),
        alpn: None,
        pin_sha256: None,
        ech: Some(HideSpec::Config(old.list.into())),
    });
    let secure = Secure::parse(Some(spec), false).unwrap();
    let Parts { dial, hello, server, .. } = testing::parts("vless", port, "");
    within(secure.connect(&*dial, &hello, &server)).await.unwrap();
    assert_eq!(sealed(&tape), 2);
    within(secure.connect(&*dial, &hello, &server)).await.unwrap();
    assert_eq!(sealed(&tape), 3, "换过一次以后就一直用新的");
}

/// 服务器证明不了自己：给什么都不信，也不改成明着写。
#[tokio::test]
async fn a_server_that_cannot_prove_itself_changes_nothing() {
    let (now, old) = (keys().await, keys().await);
    let (_xray, port, tape) = server(&now, &["good"], "").await;
    let to = target().await;
    let text = settings(&format!("config = \"{}\"", old.list), "");
    let hidden = |e| matches!(e, LineError::Hello(HelloError::Hidden(None)));
    let error = within(testing::line("vless", port, &text).open(&to)).await.err().unwrap();
    assert!(hidden(error));
    assert_eq!(sealed(&tape), 1);

    // 是查来的，就再查一次：可能是刚好换了一把。
    let line = asking(port, vec![Some(old.list.clone()), Some(now.list.clone())]);
    within(line.open(&to)).await.unwrap();
    assert_eq!(sealed(&tape), 3);
    let line = asking(port, vec![Some(old.list)]);
    assert!(hidden(within(line.open(&to)).await.err().unwrap()));
    assert_eq!(sealed(&tape), 5);
}

/// 网站没公布公钥：一个字节都不发。
#[tokio::test]
async fn no_key_means_no_connection() {
    let (port, tape) = record(free_port()).await;
    let line = asking(port, vec![None]);
    let error = within(line.open(&target().await)).await.err().unwrap();
    assert!(matches!(error, LineError::Protocol(_)), "{error}");
    assert_eq!(sealed(&tape), 0);
    for bad in ["config = \"AAAA\"", "config = \"不是\"", "ask = \"192.0.2.1\"", "what = \"a\""] {
        assert!(testing::try_line("vless", port, &settings(bad, "")).is_err(), "{bad}");
    }
}
