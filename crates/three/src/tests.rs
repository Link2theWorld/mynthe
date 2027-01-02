//! 对着一个照标准写的假服务器收发。

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use quinn::crypto::rustls::QuicServerConfig;
use quinn::{Endpoint, TransportConfig};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::time::timeout;

use crate::qpack::{pack, unpack};
use crate::wire::{put_number, put_sized};
use crate::{Client, Door, Path, Refusal, ThreeError, config, connect, data_head};

const NAME: &str = "test.example";

fn cert(file: &str) -> String {
    format!("{}/../../e2e/certs/{file}", env!("CARGO_MANIFEST_DIR"))
}

fn frame(kind: u64, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    put_number(&mut out, kind);
    put_sized(&mut out, body);
    out
}

/// 每来一个请求，就把 `answer` 一小截一小截地发回去。收到的请求原样交出来。
async fn server(answer: Vec<u8>, step: usize) -> (u16, mpsc::UnboundedReceiver<Bytes>) {
    let chain = CertificateDer::pem_file_iter(cert("good.pem")).unwrap();
    let chain = chain.collect::<Result<_, _>>().unwrap();
    let key = PrivateKeyDer::from_pem_file(cert("good.key")).unwrap();
    #[expect(deprecated, reason = "测试用不着抗量子的密钥交换")]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let tls = rustls::ServerConfig::builder_with_provider(provider);
    let tls = tls.with_protocol_versions(&[&rustls::version::TLS13]).unwrap();
    let mut tls = tls.with_no_client_auth().with_single_cert(chain, key).unwrap();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let tls = QuicServerConfig::try_from(tls).unwrap();
    let config = quinn::ServerConfig::with_crypto(Arc::new(tls));
    let door = Endpoint::server(config, "127.0.0.1:0".parse().unwrap()).unwrap();
    let port = door.local_addr().unwrap().port();
    let (tell, asked) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Some(caller) = door.accept().await {
            let Ok(quic) = caller.await else { continue };
            let (answer, tell) = (answer.clone(), tell.clone());
            tokio::spawn(async move {
                let mut control = quic.open_uni().await.unwrap();
                control.write_all(&[0, 4, 0]).await.unwrap();
                while let Ok((mut send, mut recv)) = quic.accept_bi().await {
                    let _ = tell.send(recv.read_to_end(1 << 20).await.unwrap_or_default().into());
                    for part in answer.chunks(step) {
                        let _ = send.write_all(part).await;
                        tokio::time::sleep(Duration::from_millis(1)).await;
                    }
                    let _ = send.finish();
                    // 说完第一个就说要走了。
                    let _ = control.write_all(&frame(7, &[0])).await;
                }
            });
        }
    });
    (port, asked)
}

async fn client(port: u16) -> Client {
    let root = std::fs::read(cert("root.pem")).unwrap();
    let trust = hello::Hello::load(Some(root)).unwrap().trust().unwrap();
    let to = ([127, 0, 0, 1], port).into();
    let path = Path::own(UdpSocket::bind("127.0.0.1:0").await.unwrap(), to).unwrap();
    let (door, refusal) = (Door::new(path, port), Refusal::default());
    let crypto = config(trust, None, b"h3", refusal.clone()).unwrap();
    let at = door.at();
    let quic = connect(door, at, NAME, (crypto, &refusal), TransportConfig::default());
    Client::start(quic.await.unwrap()).await.unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn asks_and_reads_the_answer() {
    let answer = [
        frame(0x40, b"??"),
        frame(1, &pack(&[(":status", b"103")])),
        frame(1, &pack(&[(":status", b"200"), ("x", b"y")])),
        frame(0, b"hello "),
        frame(0x21, &[7; 5000]),
        frame(0, b""),
        frame(0, b"world"),
        frame(1, &pack(&[("trailer", b"1")])),
    ]
    .concat();
    for step in [3, 4000] {
        let (port, mut asked) = server(answer.clone(), step).await;
        let client = client(port).await;
        let head: [(&str, &[u8]); 2] = [(":method", b"POST"), (":path", b"/x")];
        let (mut send, mut frames) = client.call(&head).await.unwrap();
        send.write_all(&[&data_head(3)[..], b"abc"].concat()).await.unwrap();
        send.finish().unwrap();
        let (status, fields) = frames.head().await.unwrap();
        assert_eq!((status, &*fields[1].1), (200, &b"y"[..]));
        assert_eq!(frames.rest(100).await.unwrap(), b"hello world");

        let got = asked.recv().await.unwrap();
        let block = &got[2..got.len() - 5];
        assert_eq!(unpack(block).unwrap().len(), 2);
        assert!(got.ends_with(&[0, 3, b'a', b'b', b'c']));
        // 服务器说了要走，就不该再往这条上放新的。
        let left = async {
            while client.open() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        timeout(Duration::from_secs(5), left).await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn says_what_is_wrong_with_an_answer() {
    let good = frame(1, &pack(&[(":status", b"200")]));
    for (answer, want) in [
        (frame(0, b"x"), "还没有回应头"),
        (frame(1, &[1, 0]), "读不懂"),
        ([&good[..], &frame(4, b"")].concat(), "放错了地方"),
        ([&good[..], &frame(0, &[0; 200])].concat(), "太大"),
        ([&good[..], &[0, 9, 1]].concat(), "断了"),
        (good[..good.len() - 1].to_vec(), "断了"),
    ] {
        let (port, _asked) = server(answer, 4000).await;
        let client = client(port).await;
        let (mut send, mut frames) = client.call(&[(":method", b"GET")]).await.unwrap();
        send.finish().unwrap();
        let read = async {
            frames.head().await?;
            frames.rest(100).await
        };
        let why: ThreeError = timeout(Duration::from_secs(5), read).await.unwrap().unwrap_err();
        assert!(why.to_string().contains(want), "{why} {want}");
    }
}
