//! 证书核对和密钥推导。握手的样子对不对，由 `tools/hello-check` 拿真 Chrome 比。

use std::path::Path;
use std::process::Command;
use std::time::Duration;

use crate::normal::{Seen, differences};
use crate::tls13::keys::{Keys, Schedule, Suite, kind};
use crate::trust::{Trust, unix, verify_pinned};
use crate::{CertError, Hello, data};

fn pem(name: &str) -> Vec<u8> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../e2e");
    let file = root.join("certs").join(name);
    if !file.exists() {
        let made = Command::new("bash").arg(root.join("make_certs.sh")).status().unwrap();
        assert!(made.success(), "做不出测试证书");
    }
    std::fs::read(file).unwrap()
}

fn chain(name: &str) -> Vec<Vec<u8>> {
    let certs = boring::x509::X509::stack_from_pem(&pem(name)).unwrap();
    certs.iter().map(|c| c.to_der().unwrap()).collect()
}

fn trust(ours: bool) -> Trust {
    let mut trust = Trust::load(data::CERTS).unwrap();
    if ours {
        trust.add_pem(&pem("root.pem")).unwrap();
    }
    trust
}

const NAME: &str = "test.example";

#[test]
fn only_good_certificates_pass() {
    let t = trust(true);
    assert_eq!(t.verify(&chain("good.pem"), NAME), Ok(()));
    assert_eq!(t.verify(&chain("good.pem"), "other.example"), Err(CertError::WrongName));
    assert_eq!(t.verify(&chain("other.pem"), NAME), Err(CertError::WrongName));
    assert_eq!(t.verify(&chain("expired.pem"), NAME), Err(CertError::Expired));
    assert_eq!(t.verify(&chain("self.pem"), NAME), Err(CertError::Untrusted));
    assert_eq!(t.verify(&[], NAME), Err(CertError::Broken));
    assert_eq!(trust(false).verify(&chain("good.pem"), NAME), Err(CertError::Untrusted));
    // 有效期还没开始。
    let early = Duration::from_secs(1_500_000_000);
    assert_eq!(t.verify_at(&chain("good.pem"), NAME, early), Err(CertError::Expired));
}

/// 指纹对上才认；对上了也照样核对过期和域名。
#[test]
fn pins_do_not_excuse_other_faults() {
    let pin = |name: &str| boring::sha::sha256(&chain(name)[0]);
    let check = |name: &str, pin: [u8; 32]| verify_pinned(&chain(name)[0], &pin, NAME);
    assert_eq!(check("self.pem", pin("self.pem")), Ok(()));
    assert_eq!(check("self.pem", pin("good.pem")), Err(CertError::WrongPin));
    assert_eq!(check("expired.pem", pin("expired.pem")), Err(CertError::Expired));
    assert_eq!(check("other.pem", pin("other.pem")), Err(CertError::WrongName));
}

/// 对方只有地址、没有域名时，证书上要写着这个地址。
#[tokio::test]
async fn addresses_are_checked_like_names() {
    let (t, one) = (trust(true), chain("address.pem"));
    let pin = boring::sha::sha256(&one[0]);
    for good in ["192.0.2.7", "2001:db8::7", "2001:db8:0::7"] {
        assert_eq!(t.verify(&one, good), Ok(()), "{good}");
        assert_eq!(verify_pinned(&one[0], &pin, good), Ok(()), "{good}");
    }
    for bad in ["192.0.2.8", "2001:db8::8", NAME, ""] {
        assert_eq!(t.verify(&one, bad), Err(CertError::WrongName), "{bad}");
        assert_eq!(verify_pinned(&one[0], &pin, bad), Err(CertError::WrongName), "{bad}");
    }
    // 只写着域名的证书，不能拿来冒充地址。
    assert_eq!(t.verify(&chain("good.pem"), "192.0.2.7"), Err(CertError::WrongName));
}

/// 自带的中间证书快到期时提前两个月报出来，照《docs/follow-chrome_zh.md》更新。
#[test]
fn built_in_certificates_are_not_about_to_expire() {
    let t = trust(false);
    assert!(t.root_count() > 50, "信任的根证书太少");
    let soon = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap();
    let soon = soon.as_secs() + 60 * 86_400;
    for der in t.helpers() {
        let cert = boring::x509::X509::from_der(der).unwrap();
        assert!(unix(cert.not_after()).unwrap() > soon, "有自带的中间证书 60 天内到期");
    }
}

/// 我们发的和数据文件附带的真 Chrome 录像，除了随机数以外一样。
#[test]
fn our_hello_matches_the_recording() {
    let hello = Hello::load(None).unwrap();
    let real = Seen::from_record(data::SAMPLE).unwrap();
    assert_eq!(differences(&real, &hello.shape), [""; 0], "数据文件和录像对不上");
    for _ in 0..50 {
        let ours = Seen::from_message(&hello.sample("www.example.com").unwrap()).unwrap();
        assert_eq!(differences(&ours, &hello.shape), [""; 0]);
    }
}

fn hex(text: &str) -> Vec<u8> {
    crate::template::hex(&text.replace([' ', '\n'], "")).unwrap()
}

/// RFC 8448 第 3 节的例子。
#[test]
fn key_schedule_matches_rfc_8448() {
    let suite = Suite::find(0x1301).unwrap();
    let shared = hex("8bd4054fb55b9d63fdfbacf9f04b9f0d35e6d63f537563efd46272900f89492d");
    let hellos = hex("860c06edc07858ee8e78f0e7428c58edd6b43f2ca3e6e95f02ed063cf0e1cad8");
    let schedule = Schedule::new(suite, &shared).unwrap();
    let server = schedule.traffic("s hs traffic", &hellos).unwrap();
    assert_eq!(*server, hex("b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38"));
    let client = schedule.traffic("c hs traffic", &hellos).unwrap();
    assert_eq!(*client, hex("b3eddb126e067f35a780b3abf45e2d8f3b1a950738f52e9600746a0e27a55a21"));
    let key = suite.expand(&server, "key", &[], 16).unwrap();
    assert_eq!(*key, hex("3fce516009c21727d0f2e4e86ee403bc"));
    let iv = suite.expand(&server, "iv", &[], 12).unwrap();
    assert_eq!(*iv, hex("5d313eb2671276ee13000b30"));
}

#[test]
fn sealed_records_open_once_and_only_whole() {
    for code in [0x1301, 0x1302, 0x1303] {
        let suite = Suite::find(code).unwrap();
        let secret = zeroize::Zeroizing::new(vec![1; suite.hash_len()]);
        let mut a = Keys::new(suite, secret.clone()).unwrap();
        let mut b = Keys::new(suite, secret).unwrap();
        for text in [&b"x"[..], &[7; 16384]] {
            let mut out = vec![0; text.len() + 64];
            let n = a.seal(kind::DATA, text, &mut out).unwrap();
            let (found, len) = b.open(&mut out[5..n]).unwrap();
            assert_eq!((found, &out[5..5 + len]), (kind::DATA, text));
        }
        // 换密钥要两边一起换。
        a.next().unwrap();
        b.next().unwrap();
        let mut out = [0; 64];
        let n = a.seal(kind::HANDSHAKE, b"key", &mut out).unwrap();
        out[7] ^= 1;
        assert!(b.open(&mut out[5..n]).is_err(), "改过一个比特就不能解开");
    }
}

/// 浏览器式握手：不指定指纹时看签发者，指定了就只认那一张；上层协议照要求的说。
#[tokio::test]
async fn browser_checks_pins_and_protocols() {
    use crate::HelloError::Cert;
    use crate::browser::{Alpn, Want};
    use boring::ssl::{NameType, SslAcceptor, SslMethod};

    let hello = Hello::load(Some(pem("root.pem"))).unwrap();
    let talk = async |cert: &str, pin: Option<[u8; 32]>, alpn: Alpn<'static>, name: &str| {
        let mut tls = SslAcceptor::mozilla_modern(SslMethod::tls()).unwrap();
        let (own, chain) = (pem(cert), boring::x509::X509::stack_from_pem(&pem(cert)).unwrap());
        tls.set_certificate(&boring::x509::X509::from_pem(&own).unwrap()).unwrap();
        for more in chain.into_iter().skip(1) {
            tls.add_extra_chain_cert(more).unwrap();
        }
        let key =
            boring::pkey::PKey::private_key_from_pem(&pem(&cert.replace("pem", "key"))).unwrap();
        tls.set_private_key(&key).unwrap();
        tls.set_alpn_select_callback(|_, offered| {
            // 把对方说的头一种原样选上，测试就知道它说了什么。
            Ok(&offered[1..1 + usize::from(offered[0])])
        });
        let tls = tls.build();
        let (near, far) = tokio::io::duplex(1 << 16);
        let want = Want { name, alpn, pin: pin.as_ref(), ech: None };
        let browser = hello.browser().unwrap();
        let (ours, theirs) =
            tokio::join!(browser.connect_as(&want, near), tokio_boring::accept(&tls, far));
        if let Ok(theirs) = theirs {
            let told = theirs.ssl().servername(NameType::HOST_NAME);
            assert_eq!(told, Some(name).filter(|n| *n == NAME), "只有域名才写进握手");
        }
        ours.map(|s| s.ssl().selected_alpn_protocol().map(<[u8]>::to_vec))
    };
    let try_it = async |cert: &str, pin, alpn| talk(cert, pin, alpn, NAME).await;
    let print = |name: &str| Some(boring::sha::sha256(&chain(name)[0]));
    let chrome = Alpn::Chrome;
    assert_eq!(try_it("good.pem", None, chrome).await.unwrap(), Some(b"h2".to_vec()));
    let old = try_it("good.pem", None, Alpn::Only(&[b"http/1.1"])).await.unwrap();
    assert_eq!(old, Some(b"http/1.1".to_vec()));
    assert!(matches!(try_it("self.pem", None, chrome).await, Err(Cert(CertError::Untrusted))));
    assert!(try_it("self.pem", print("self.pem"), chrome).await.is_ok());
    // 对方是地址时，握手里不写名字。
    assert!(talk("address.pem", None, chrome, "192.0.2.7").await.is_ok());
    let other = talk("address.pem", None, chrome, "192.0.2.8").await;
    assert!(matches!(other, Err(Cert(CertError::WrongName))));
    // 签发者可信也不行：指定了指纹就只认那一张。
    let wrong = try_it("good.pem", print("self.pem"), chrome).await;
    assert!(matches!(wrong, Err(Cert(CertError::WrongPin))));
    let expired = try_it("expired.pem", print("expired.pem"), chrome).await;
    assert!(matches!(expired, Err(Cert(CertError::Expired))));
}
