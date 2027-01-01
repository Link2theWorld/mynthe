//! 服务器证书：读取、校验、私钥抹除、每分钟自动热换。
//!
//! 管：从文件读证书链和私钥、启动时拦截过期/域名不符/密钥不匹配、按分钟间隔检测文件更新并安全替换。
//! 不管：具体协议怎么用这张证书（TLS 用 `SslAcceptor`，QUIC 可从 `Loaded` 取 DER 自行组装）。
//!
//! 不起后台任务，改为按时间间隔在取用时触发检查，所以口子丢掉后不会留下没人管的定时器。

use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use boring::pkey::{PKey, Private};
use boring::sha::sha256;
use boring::ssl::{AlpnError, AlpnProtocolList, SslAcceptor, SslMethod, SslMode, SslVersion};
use boring::x509::X509;
use model::Host;
use tokio::time::Instant;
use zeroize::Zeroizing;

use crate::ServeError;

/// 多久看一次证书文件有没有换。
pub const CHECK_INTERVAL: Duration = Duration::from_secs(60);
/// 单个证书或私钥文件最多读这么多，防止写错路径读进超大文件占爆内存。
const MAX_FILE: u64 = 1 << 20;

/// 已经读好、校验通过的一套证书和私钥。
pub struct Loaded {
    pub leaf: X509,
    pub chain: Vec<X509>,
    pub key: PKey<Private>,
}

impl Loaded {
    /// 从文件读证书链和私钥并校验有效期、域名、公私钥匹配。私钥原文读完立刻抹掉。
    #[cfg(test)]
    pub fn load(cert: &Path, key: &Path, name: &str) -> Result<Self, ServeError> {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
        let (loaded, _) = load_with_hash(cert, key, name, now)?;
        Ok(loaded)
    }

    #[cfg(test)]
    pub fn load_at(cert: &Path, key: &Path, name: &str, now: u64) -> Result<Self, ServeError> {
        let (loaded, _) = load_with_hash(cert, key, name, now)?;
        Ok(loaded)
    }

    /// 导出 DER 编码的完整证书链（头一张是服务器证书）。
    pub fn chain_der(&self) -> Result<Vec<Vec<u8>>, ServeError> {
        let mut out = Vec::with_capacity(1 + self.chain.len());
        out.push(self.leaf.to_der().map_err(|_| ServeError::Cert("证书编码失败"))?);
        for extra in &self.chain {
            out.push(extra.to_der().map_err(|_| ServeError::Cert("中间证书编码失败"))?);
        }
        Ok(out)
    }

    /// 导出 PKCS#8 DER 编码的私钥，丢掉时自动抹除内存。
    pub fn key_der_pkcs8(&self) -> Result<Zeroizing<Vec<u8>>, ServeError> {
        let der =
            self.key.private_key_to_der_pkcs8().map_err(|_| ServeError::Cert("私钥编码失败"))?;
        Ok(Zeroizing::new(der))
    }

    /// 建一个 boring 服务端 TLS 接收器：只许 TLS 1.2 及以上，空闲时释放内部缓冲，按给定列表选 ALPN。
    pub fn acceptor(&self, alpn: &[&[u8]]) -> Result<SslAcceptor, ServeError> {
        let mut ctx = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls())
            .map_err(|_| ServeError::Cert("建不了 TLS 环境"))?;
        ctx.set_min_proto_version(Some(SslVersion::TLS1_2))
            .map_err(|_| ServeError::Cert("设不了最低版本"))?;
        // 抗量子的排头一个，和现在的浏览器、大网站一样。
        ctx.set_curves_list("X25519MLKEM768:X25519:P-256:P-384")
            .map_err(|_| ServeError::Cert("设不了密钥交换"))?;
        // 空闲连接释放 boring 内部读写缓冲（每条可省约 34 KB）。
        ctx.set_mode(SslMode::RELEASE_BUFFERS);
        ctx.set_certificate(&self.leaf).map_err(|_| ServeError::Cert("装不上证书"))?;
        for extra in &self.chain {
            ctx.add_extra_chain_cert(extra.clone())
                .map_err(|_| ServeError::Cert("装不上中间证书"))?;
        }
        ctx.set_private_key(&self.key).map_err(|_| ServeError::Cert("装不上私钥"))?;
        ctx.check_private_key().map_err(|_| ServeError::Cert("私钥和证书对不上"))?;
        if !alpn.is_empty() {
            let list =
                AlpnProtocolList::new(alpn).map_err(|_| ServeError::Cert("ALPN 写得不对"))?;
            ctx.set_alpn_protocol_list_callback(move |_, offered| {
                list.select_list_preferred(offered).ok_or(AlpnError::NOACK)
            });
        }
        Ok(ctx.build())
    }
}

type Builder<T> = Box<dyn Fn(&Loaded) -> Result<T, ServeError> + Send + Sync>;
type Digest = ([u8; 32], [u8; 32]);

/// 按分钟检查文件变动并热换证书的容器。
pub struct CertWatch<T> {
    cert: PathBuf,
    key: PathBuf,
    name: Box<str>,
    build: Builder<T>,
    state: Mutex<WatchState<T>>,
}

struct WatchState<T> {
    current: Arc<T>,
    digest: Digest,
    next_check: Instant,
    reloading: bool,
}

pub type TlsCerts = CertWatch<SslAcceptor>;

impl TlsCerts {
    /// 给 boring TLS 服务端用的热换证书。
    pub fn tls(
        cert: PathBuf,
        key: PathBuf,
        name: impl Into<Box<str>>,
        alpn: &[&[u8]],
    ) -> Result<Self, ServeError> {
        let protos: Vec<Vec<u8>> = alpn.iter().map(|p| p.to_vec()).collect();
        Self::load(cert, key, name, move |loaded| {
            let refs: Vec<&[u8]> = protos.iter().map(Vec::as_slice).collect();
            loaded.acceptor(&refs)
        })
    }
}

impl<T: Send + Sync + 'static> CertWatch<T> {
    /// 启动时读取并校验一次；有任何问题立刻报错。
    pub fn load(
        cert: PathBuf,
        key: PathBuf,
        name: impl Into<Box<str>>,
        build: impl Fn(&Loaded) -> Result<T, ServeError> + Send + Sync + 'static,
    ) -> Result<Self, ServeError> {
        let name: Box<str> = name.into();
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
        let (loaded, digest) = load_with_hash(&cert, &key, &name, now)?;
        let built = Arc::new(build(&loaded)?);
        let state = WatchState {
            current: built,
            digest,
            next_check: Instant::now() + CHECK_INTERVAL,
            reloading: false,
        };
        Ok(Self { cert, key, name, build: Box::new(build), state: Mutex::new(state) })
    }

    /// 取出当前有效的证书；到了一分钟检查点就顺手看一次文件有没有换。
    pub fn current(&self) -> Arc<T> {
        let now = Instant::now();
        let (current, should_check, prev_digest) = {
            let mut state = lock(&self.state);
            if now >= state.next_check && !state.reloading {
                state.reloading = true;
                (state.current.clone(), true, state.digest)
            } else {
                return state.current.clone();
            }
        };
        if should_check {
            return self.reload(now, prev_digest, current);
        }
        current
    }

    fn reload(&self, now: Instant, prev_digest: Digest, fallback: Arc<T>) -> Arc<T> {
        let updated = try_reload(&self.cert, &self.key, &self.name, prev_digest, &*self.build);
        let mut state = lock(&self.state);
        state.reloading = false;
        state.next_check = now + CHECK_INTERVAL;
        if let Some((fresh, digest)) = updated {
            let fresh = Arc::new(fresh);
            state.current = fresh.clone();
            state.digest = digest;
            return fresh;
        }
        fallback
    }
}

fn try_reload<T>(
    cert: &Path,
    key: &Path,
    name: &str,
    prev_digest: Digest,
    build: &(dyn Fn(&Loaded) -> Result<T, ServeError> + Send + Sync),
) -> Option<(T, Digest)> {
    let cert_raw = read_limited(cert).ok()?;
    let key_raw = Zeroizing::new(read_limited(key).ok()?);
    let digest = (sha256(&cert_raw), sha256(&key_raw));
    if digest == prev_digest {
        return None;
    }
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let loaded = parse_and_check(&cert_raw, &key_raw, name, now).ok()?;
    // 读完解析就立刻把私钥原文丢掉抹除，不等后面的构建完成。
    drop(key_raw);
    let built = build(&loaded).ok()?;
    Some((built, digest))
}

fn load_with_hash(
    cert: &Path,
    key: &Path,
    name: &str,
    now: u64,
) -> Result<(Loaded, Digest), ServeError> {
    let cert_raw = read_limited(cert).map_err(|_| ServeError::Cert("读不了证书文件"))?;
    let key_raw =
        Zeroizing::new(read_limited(key).map_err(|_| ServeError::Cert("读不了私钥文件"))?);
    let digest = (sha256(&cert_raw), sha256(&key_raw));
    let loaded = parse_and_check(&cert_raw, &key_raw, name, now)?;
    drop(key_raw);
    Ok((loaded, digest))
}

fn parse_and_check(
    cert_raw: &[u8],
    key_raw: &[u8],
    name: &str,
    now: u64,
) -> Result<Loaded, ServeError> {
    let mut stack = X509::stack_from_pem(cert_raw).map_err(|_| ServeError::Cert("证书格式不对"))?;
    if stack.is_empty() {
        return Err(ServeError::Cert("文件里没有证书"));
    }
    let leaf = stack.remove(0);
    let key = PKey::private_key_from_pem(key_raw).map_err(|_| ServeError::Cert("私钥格式不对"))?;
    let not_before =
        hello::trust::unix(leaf.not_before()).ok_or(ServeError::Cert("证书生效时间读不懂"))?;
    let not_after =
        hello::trust::unix(leaf.not_after()).ok_or(ServeError::Cert("证书到期时间读不懂"))?;
    if now < not_before || now > not_after {
        return Err(ServeError::Cert("证书已过期或尚未生效"));
    }
    if !matches_name(&leaf, name)? {
        return Err(ServeError::Cert("证书和域名对不上"));
    }
    let pub_key = leaf.public_key().map_err(|_| ServeError::Cert("证书公钥读不懂"))?;
    if !pub_key.public_eq(&key) {
        return Err(ServeError::Cert("私钥和证书对不上"));
    }
    Ok(Loaded { leaf, chain: stack, key })
}

fn matches_name(leaf: &X509, name: &str) -> Result<bool, ServeError> {
    let host = Host::parse(name).map_err(|_| ServeError::Cert("域名写得不对"))?;
    let ok = match host {
        Host::Name(domain) => leaf.check_host(&domain).unwrap_or(false),
        Host::V4(ip) => leaf.check_ip_asc(&ip.to_string()).unwrap_or(false),
        Host::V6(ip) => leaf.check_ip_asc(&ip.to_string()).unwrap_or(false),
    };
    Ok(ok)
}

fn read_limited(path: &Path) -> std::io::Result<Vec<u8>> {
    let file = File::open(path)?;
    let mut out = Vec::new();
    file.take(MAX_FILE + 1).read_to_end(&mut out)?;
    if out.len() as u64 > MAX_FILE {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "文件太大"));
    }
    Ok(out)
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{TEST_NAME, certs};

    #[test]
    fn startup_rejects_expired_wrong_name_and_mismatched_key() {
        let c = certs();
        assert!(Loaded::load(&c.good_cert, &c.good_key, TEST_NAME).is_ok());
        assert!(matches!(
            Loaded::load(&c.expired_cert, &c.expired_key, TEST_NAME),
            Err(ServeError::Cert(_))
        ));
        assert!(matches!(
            Loaded::load(&c.other_cert, &c.other_key, TEST_NAME),
            Err(ServeError::Cert(_))
        ));
        assert!(matches!(
            Loaded::load(&c.good_cert, &c.self_key, TEST_NAME),
            Err(ServeError::Cert(_))
        ));
        // 还没到生效时间也要拒。
        assert!(matches!(
            Loaded::load_at(&c.good_cert, &c.good_key, TEST_NAME, 1_500_000_000),
            Err(ServeError::Cert(_))
        ));
    }

    #[tokio::test]
    async fn reloads_after_one_minute_and_keeps_old_on_bad_file() {
        tokio::time::pause();
        let c = certs();
        let tmp = std::env::temp_dir().join(format!("mynthe-cert-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let cert_path = tmp.join("s.pem");
        let key_path = tmp.join("s.key");
        std::fs::copy(&c.good_cert, &cert_path).unwrap();
        std::fs::copy(&c.good_key, &key_path).unwrap();

        let watch = CertWatch::load(cert_path.clone(), key_path.clone(), TEST_NAME, |l| {
            Ok(l.leaf.to_der().unwrap())
        })
        .unwrap();
        let first = watch.current();

        // 换一张新的有效证书。
        std::fs::copy(&c.alt_cert, &cert_path).unwrap();
        std::fs::copy(&c.alt_key, &key_path).unwrap();
        // 不到一分钟不重读。
        tokio::time::advance(Duration::from_secs(30)).await;
        assert_eq!(watch.current(), first);

        // 过了一分钟自动换上新的。
        tokio::time::advance(Duration::from_secs(31)).await;
        let second = watch.current();
        assert_ne!(second, first);

        // 写成坏文件或过期证书：接着用旧的，不崩溃也不报错。
        std::fs::write(&cert_path, b"not a pem").unwrap();
        tokio::time::advance(Duration::from_secs(61)).await;
        assert_eq!(watch.current(), second);

        std::fs::copy(&c.expired_cert, &cert_path).unwrap();
        std::fs::copy(&c.expired_key, &key_path).unwrap();
        tokio::time::advance(Duration::from_secs(61)).await;
        assert_eq!(watch.current(), second);

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn tls_acceptor_enforces_tls12_and_alpn() {
        let c = certs();
        let watch =
            TlsCerts::tls(c.good_cert.clone(), c.good_key.clone(), TEST_NAME, &[b"http/1.1"])
                .unwrap();
        let acceptor = watch.current();
        let hello = hello::Hello::load(Some(c.ca_pem.clone())).unwrap();
        let (a, b) = tokio::io::duplex(1 << 16);
        let (client, server) = tokio::join!(
            hello.browser().unwrap().connect(TEST_NAME, a),
            tokio_boring::accept(&acceptor, b)
        );
        let client = client.unwrap();
        let _server = server.unwrap();
        assert_eq!(client.ssl().selected_alpn_protocol(), Some(&b"http/1.1"[..]));

        // TLS 1.1 必须被拒绝。
        let mut old = boring::ssl::SslConnector::builder(SslMethod::tls()).unwrap();
        old.set_max_proto_version(Some(SslVersion::TLS1_1)).unwrap();
        let old = old.build().configure().unwrap().verify_hostname(false);
        let (a, b) = tokio::io::duplex(1 << 16);
        let server = tokio::spawn({
            let acceptor = acceptor.clone();
            async move { tokio_boring::accept(&acceptor, b).await.is_ok() }
        });
        let client_ok = tokio_boring::connect(old, TEST_NAME, a).await.is_ok();
        let server_ok = server.await.unwrap();
        assert!(!client_ok && !server_ok);
    }
}
