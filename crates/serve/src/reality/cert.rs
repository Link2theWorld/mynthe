//! REALITY 临时证书：按公开说明用 Ed25519 公钥组装最小 X.509 v3 证书，签名位填入 HMAC-SHA512。
//!
//! 管：生成一次性 Ed25519 密钥对、拼出合规 DER 证书、以及对握手记录做 CertificateVerify 签名。
//! 不管：整条握手流程。

use std::time::{SystemTime, UNIX_EPOCH};

use boring::hash::hmac_sha512;
use boring::pkey::{Id, PKey, Private};
use boring::sign::Signer;
use hello::HelloError;

/// Ed25519 在 TLS 1.3 `SignatureScheme` 里的编号（RFC 8446 第 4.2.3 节）。
pub const ED25519_SCHEME: u16 = 0x0807;
/// AlgorithmIdentifier SEQUENCE { OID 1.3.101.112 (id-Ed25519) }（RFC 8410 第 3 节）。
const ED25519_ALG_ID: &[u8] = &[0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70];

/// 一张签好的一次性临时证书和它对应的 Ed25519 私钥。
pub struct EphemeralCert {
    pub der: Vec<u8>,
    key: PKey<Private>,
}

impl EphemeralCert {
    /// 生成临时 Ed25519 密钥对，并把 `HMAC-SHA512(auth_key, ed25519_pub)` 写进证书签名位。
    pub fn generate(auth_key: &[u8; 32]) -> Result<Self, HelloError> {
        let key = PKey::generate(Id::ED25519)?;
        let mut pub_raw = [0u8; 32];
        if key.raw_public_key(&mut pub_raw)?.len() != 32 {
            return Err(HelloError::Crypto);
        }
        let hmac_sig = hmac_sha512(auth_key, &pub_raw)?;
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
        let der = encode_x509(&pub_raw, &hmac_sig, now)?;
        Ok(Self { der, key })
    }

    /// 用临时 Ed25519 私钥签署 TLS 1.3 `CertificateVerify` 内容（RFC 8446 第 4.4.3 节）。
    pub fn sign_verify(&self, transcript_hash: &[u8]) -> Result<Vec<u8>, HelloError> {
        let mut msg = Vec::with_capacity(64 + 34 + transcript_hash.len());
        msg.resize(64, b' ');
        msg.extend_from_slice(b"TLS 1.3, server CertificateVerify\0");
        msg.extend_from_slice(transcript_hash);
        let mut signer = Signer::new_without_digest(&self.key)?;
        Ok(signer.sign_oneshot_to_vec(&msg)?)
    }
}

/// 手工编码最小合规 X.509 v3 DER 证书（RFC 5280 第 4.1 节）。
fn encode_x509(ed_pub: &[u8; 32], sig: &[u8; 64], now: u64) -> Result<Vec<u8>, HelloError> {
    let mut serial = [0u8; 16];
    hello::random(&mut serial)?;
    // 保证正数且最高字节非零，DER 编码无需补前导零。
    if let Some(first) = serial.first_mut() {
        *first = (*first & 0x7f) | 0x01;
    }

    let mut validity = Vec::with_capacity(32);
    push_time(&mut validity, now.saturating_sub(86_400));
    push_time(&mut validity, now.saturating_add(86_400));

    let mut spki_body = Vec::with_capacity(42);
    spki_body.extend_from_slice(ED25519_ALG_ID);
    push_bit_string(&mut spki_body, ed_pub);

    let mut tbs_body = Vec::with_capacity(140);
    // version [0] EXPLICIT INTEGER 2 (v3)
    tbs_body.extend_from_slice(&[0xa0, 0x03, 0x02, 0x01, 0x02]);
    push_tlv(&mut tbs_body, 0x02, &serial);
    tbs_body.extend_from_slice(ED25519_ALG_ID);
    tbs_body.extend_from_slice(&[0x30, 0x00]); // issuer: 空 Name
    push_tlv(&mut tbs_body, 0x30, &validity);
    tbs_body.extend_from_slice(&[0x30, 0x00]); // subject: 空 Name
    push_tlv(&mut tbs_body, 0x30, &spki_body);

    let mut cert_body = Vec::with_capacity(tbs_body.len() + 80);
    push_tlv(&mut cert_body, 0x30, &tbs_body);
    cert_body.extend_from_slice(ED25519_ALG_ID);
    push_bit_string(&mut cert_body, sig);

    let mut out = Vec::with_capacity(cert_body.len() + 4);
    push_tlv(&mut out, 0x30, &cert_body);
    Ok(out)
}

fn push_bit_string(out: &mut Vec<u8>, bytes: &[u8]) {
    let mut body = Vec::with_capacity(bytes.len() + 1);
    body.push(0); // 0 个未用比特位
    body.extend_from_slice(bytes);
    push_tlv(out, 0x03, &body);
}

fn push_tlv(out: &mut Vec<u8>, tag: u8, body: &[u8]) {
    out.push(tag);
    let len = body.len();
    if len < 128 {
        out.push(len as u8);
    } else if len < 256 {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push((len & 0xff) as u8);
    }
    out.extend_from_slice(body);
}

/// RFC 5280 第 4.1.2.5 节：2050 年前用 UTCTime，之后用 GeneralizedTime。
fn push_time(out: &mut Vec<u8>, unix: u64) {
    let (year, month, day, hour, min, sec) = civil_from_unix(unix);
    if (1950..2050).contains(&year) {
        let text = format!("{:02}{month:02}{day:02}{hour:02}{min:02}{sec:02}Z", year % 100);
        push_tlv(out, 0x17, text.as_bytes());
    } else {
        let text = format!("{year:04}{month:02}{day:02}{hour:02}{min:02}{sec:02}Z");
        push_tlv(out, 0x18, text.as_bytes());
    }
}

/// Howard Hinnant 的公历换算算法：Unix 秒 -> UTC 年月日时分秒。
fn civil_from_unix(unix: u64) -> (i64, u32, u32, u32, u32, u32) {
    let days = (unix / 86_400) as i64;
    let rem = (unix % 86_400) as u32;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;

    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    (year, m as u32, d as u32, hour, min, sec)
}

#[cfg(test)]
mod tests {
    use boring::sign::Verifier;
    use boring::x509::X509;

    use super::*;

    #[test]
    fn ephemeral_cert_passes_boring_parse_hmac_and_signature_verify() {
        let auth_key = [0x42u8; 32];
        let cert = EphemeralCert::generate(&auth_key).unwrap();
        // 体积要足够小，才装得进任何真网站的 Certificate 记录长度里。
        assert!(cert.der.len() < 260, "der len = {}", cert.der.len());

        let parsed = X509::from_der(&cert.der).unwrap();
        let pub_key = parsed.public_key().unwrap();
        assert_eq!(pub_key.id(), Id::ED25519);
        let mut raw = [0u8; 32];
        pub_key.raw_public_key(&mut raw).unwrap();
        let expected = hmac_sha512(&auth_key, &raw).unwrap();
        assert_eq!(parsed.signature().as_slice(), &expected[..]);

        let hash = [9u8; 32];
        let sig = cert.sign_verify(&hash).unwrap();
        let mut signed = vec![b' '; 64];
        signed.extend_from_slice(b"TLS 1.3, server CertificateVerify\0");
        signed.extend_from_slice(&hash);
        let mut verifier = Verifier::new_without_digest(&pub_key).unwrap();
        assert!(verifier.verify_oneshot(&sig, &signed).unwrap());
    }
}
