//! Shadowsocks 纯内存单元测试：配置校验、公开密码测试向量、防重放窗口、乱数据入口与单线程吞吐基准。

use std::sync::Arc;
use std::time::Instant;

use model::Dest;
use pool::Held;

use super::KIND;
use super::addr::{read_addr, write_addr};
use super::crypto::{
    Aead, AesEcb, CTX_IDENTITY_SUBKEY, CTX_SESSION_SUBKEY, Keys, Method, Nonce, SaltFilter,
    TAG_LEN, blake3_subkey, decode_base64, encode_base64, evp_bytes_to_key, legacy_subkey, wipe,
};
use super::frame::{HEADER_SERVER_STREAM, MAX_CHUNK_2022, TcpDecoder, TcpEncoder, seal_chunk_into};
use super::packet::{ReplayWindow, UdpRecv, UdpSend};
use super::tests::try_ss_line;
use crate::BuildError;

const K16_A: &str = "AAAAAAAAAAAAAAAAAAAAAA==";
const K16_B: &str = "AQEBAQEBAQEBAQEBAQEBAQ==";
const K16_C: &str = "AgICAgICAgICAgICAgICAg==";
const K32_A: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
const K32_B: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";

fn hex_bytes(s: &str) -> Vec<u8> {
    let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    hello::template::hex(&clean).unwrap()
}

#[test]
fn settings_validation_is_strict() {
    for (m, p) in [
        ("2022-blake3-aes-128-gcm", K16_A),
        ("2022-blake3-aes-256-gcm", K32_A),
        ("2022-blake3-chacha20-poly1305", K32_A),
        ("aes-128-gcm", "secret"),
        ("aes-256-gcm", "secret"),
        ("chacha20-ietf-poly1305", "secret"),
    ] {
        let cfg = format!("method = \"{m}\"\npassword = \"{p}\"\n");
        assert!(try_ss_line(1, &cfg).is_ok(), "{m}");
    }
    assert!(
        try_ss_line(
            1,
            &format!(
                "method = \"2022-blake3-aes-128-gcm\"\npassword = \"{K16_A}:{K16_B}:{K16_C}\"\n"
            ),
        )
        .is_ok()
    );
    assert!(matches!(
        try_ss_line(
            1,
            &format!(
                "method = \"2022-blake3-chacha20-poly1305\"\npassword = \"{K32_A}:{K32_B}\"\n"
            ),
        ),
        Err(BuildError::Field("password"))
    ));
    for bad in ["", "not-base64!", K32_A, "AAAA", "AAAAAAAAAAAAAAAAAAAAAA=", "AA==:AA=="] {
        let cfg = format!("method = \"2022-blake3-aes-128-gcm\"\npassword = \"{bad}\"\n");
        assert!(matches!(try_ss_line(1, &cfg), Err(BuildError::Field("password"))), "{bad}");
    }
}

#[test]
fn unsupported_methods_and_plugins_are_rejected() {
    for bad_method in ["aes-256-cfb", "rc4-md5", "chacha20-ietf", "table", "unknown"] {
        let cfg = format!("method = \"{bad_method}\"\npassword = \"p\"\n");
        assert!(matches!(try_ss_line(1, &cfg), Err(BuildError::Field("method"))), "{bad_method}");
    }
    for m in ["none", "plain"] {
        let plain = format!("method = \"{m}\"\npassword = \"p\"\n");
        let with_obfs = format!(
            "method = \"{m}\"\npassword = \"p\"\nplugin = {{ obfs = {{ mode = \"tls\", host = \"a.example\" }} }}\n"
        );
        assert!(matches!(try_ss_line(1, &plain), Err(BuildError::Field("method"))));
        assert!(matches!(try_ss_line(1, &with_obfs), Err(BuildError::Field("method"))));
    }
    let v2ray_plain_ok = format!(
        "method = \"2022-blake3-aes-128-gcm\"\npassword = \"{K16_A}\"\n\
         plugin = {{ v2ray = {{ path = \"/ws\", host = \"a.example\", headers = {{ X-Test = \"1\" }}, mux = false }} }}\n"
    );
    let v2ray_tls_ok = "method = \"none\"\npassword = \"\"\n\
         plugin = { v2ray = { path = \"/ws\", host = \"a.example\", tls = { sni = \"a.example\" }, upgrade = true } }\n";
    let v2ray_none_no_tls = "method = \"none\"\npassword = \"\"\n\
         plugin = { v2ray = { path = \"/ws\", host = \"a.example\" } }\n";
    let v2ray_bad_path = format!(
        "method = \"2022-blake3-aes-128-gcm\"\npassword = \"{K16_A}\"\n\
         plugin = {{ v2ray = {{ path = \"no-slash\" }} }}\n"
    );
    let v2ray_bad_sni = format!(
        "method = \"2022-blake3-aes-128-gcm\"\npassword = \"{K16_A}\"\n\
         plugin = {{ v2ray = {{ tls = {{ sni = \"a_b..c\" }} }} }}\n"
    );
    let v2ray_bad_hdr = format!(
        "method = \"2022-blake3-aes-128-gcm\"\npassword = \"{K16_A}\"\n\
         plugin = {{ v2ray = {{ headers = {{ X-Bad = \"a\\r\\nb\" }} }} }}\n"
    );
    assert!(try_ss_line(1, &v2ray_plain_ok).is_ok());
    assert!(try_ss_line(1, v2ray_tls_ok).is_ok());
    assert!(matches!(try_ss_line(1, v2ray_none_no_tls), Err(BuildError::Field("method"))));
    assert!(matches!(try_ss_line(1, &v2ray_bad_path), Err(BuildError::Field("path"))));
    assert!(matches!(try_ss_line(1, &v2ray_bad_sni), Err(BuildError::Field("sni"))));
    assert!(matches!(try_ss_line(1, &v2ray_bad_hdr), Err(BuildError::Field("headers"))));
    let bad_mode = "method = \"aes-128-gcm\"\npassword = \"p\"\n\
                    plugin = { obfs = { mode = \"bad\", host = \"a.example\" } }\n";
    let bad_host = "method = \"aes-128-gcm\"\npassword = \"p\"\n\
                    plugin = { obfs = { mode = \"http\", host = \"a.example\\r\\nEvil: 1\" } }\n";
    assert!(matches!(try_ss_line(1, bad_mode), Err(BuildError::Field("plugin"))));
    assert!(matches!(try_ss_line(1, bad_host), Err(BuildError::Field("plugin"))));
    assert!(matches!(
        try_ss_line(1, "method = \"aes-128-gcm\"\npassword = \"p\"\nextra = 1\n"),
        Err(BuildError::Settings)
    ));
}

#[test]
fn public_crypto_test_vectors() {
    // 1. OpenSSL EVP_BytesToKey(MD5) 向量
    let k16 = evp_bytes_to_key(b"foobar", 16).unwrap();
    assert_eq!(k16.as_slice(), &hex_bytes("3858f62230ac3c915f300c664312c63f"));
    let k32 = evp_bytes_to_key(b"foobar", 32).unwrap();
    assert_eq!(
        k32.as_slice(),
        &hex_bytes("3858f62230ac3c915f300c664312c63f568378529614d22ddb49237d2f60bfdf")
    );

    // 2. NIST FIPS 197 附录 C.1（AES-128）和 C.3（AES-256）单块测试向量
    let aes128_k = hex_bytes("000102030405060708090a0b0c0d0e0f");
    let aes128_pt: [u8; 16] = hex_bytes("00112233445566778899aabbccddeeff").try_into().unwrap();
    let aes128_ct: [u8; 16] = hex_bytes("69c4e0d86a7b0430d8cdb78070b4c55a").try_into().unwrap();
    let mut e128 = AesEcb::encryptor(Method::Blake3Aes128Gcm, &aes128_k).unwrap();
    let mut d128 = AesEcb::decryptor(Method::Blake3Aes128Gcm, &aes128_k).unwrap();
    assert_eq!(e128.process(&aes128_pt).unwrap(), aes128_ct);
    assert_eq!(d128.process(&aes128_ct).unwrap(), aes128_pt);

    let aes256_k = hex_bytes("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    let aes256_ct: [u8; 16] = hex_bytes("8ea2b7ca516745bfeafc49904b496089").try_into().unwrap();
    let mut e256 = AesEcb::encryptor(Method::Blake3Aes256Gcm, &aes256_k).unwrap();
    let mut d256 = AesEcb::decryptor(Method::Blake3Aes256Gcm, &aes256_k).unwrap();
    assert_eq!(e256.process(&aes128_pt).unwrap(), aes256_ct);
    assert_eq!(d256.process(&aes256_ct).unwrap(), aes128_pt);

    // 3. IETF draft-irtf-cfrg-xchacha 第 A.3.1 节 XChaCha20-Poly1305 测试向量
    let xk = hex_bytes("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
    let xn = hex_bytes("404142434445464748494a4b4c4d4e4f5051525354555657");
    let aad = hex_bytes("50515253c0c1c2c3c4c5c6c7");
    let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    let want_ct = hex_bytes(
        "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb\
         731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452\
         2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9\
         21f9664c97637da9768812f615c68b13b52e",
    );
    let want_tag = hex_bytes("c0875924c1c7987947deafd8780acf49");
    let mut ctx =
        boring::aead::AeadCtx::new_default_tag(&boring::aead::Algorithm::xchacha20_poly1305(), &xk)
            .unwrap();
    let mut buf = pt.to_vec();
    let mut tag = [0u8; 16];
    ctx.seal_in_place_mut(&xn, &mut buf, &mut tag, &aad).unwrap();
    assert_eq!(buf, want_ct);
    assert_eq!(&tag[..], &want_tag[..]);
    ctx.open_in_place_mut(&xn, &mut buf, &tag, &aad).unwrap();
    assert_eq!(&buf[..], &pt[..]);

    // 4. HKDF-SHA1 ("ss-subkey") 独立向量与 BLAKE3 (SIP022/SIP023) 子密钥
    let sub1 = legacy_subkey(k16.as_slice(), &[0x42; 16], 16).unwrap();
    assert_eq!(sub1.as_slice(), &hex_bytes("4f434e7a52c3718c7b62aee2afec723d"));
    let b3_sess = blake3_subkey(CTX_SESSION_SUBKEY, &aes128_k, &[0x11; 16], 16).unwrap();
    let b3_id = blake3_subkey(CTX_IDENTITY_SUBKEY, &aes128_k, &[0x11; 16], 16).unwrap();
    assert_ne!(b3_sess.as_slice(), b3_id.as_slice());

    // 5. Base64、wipe 与 Plain 模式编解码
    assert_eq!(decode_base64(&encode_base64(&aes128_k)).unwrap(), aes128_k);
    let mut secret = [9u8; 32];
    wipe(&mut secret);
    assert_eq!(secret, [0u8; 32]);
    let pkeys = Arc::new(Keys::parse(Method::Plain, "").unwrap());
    let dest = Dest::parse("127.0.0.1:443").unwrap();
    let mut ubuf = [0u8; 128];
    let n = UdpSend::new(pkeys.clone()).unwrap().encode(&dest, b"raw", 0, &mut ubuf).unwrap();
    let (from, range) = UdpRecv::new(pkeys, Arc::new(SaltFilter::default()))
        .unwrap()
        .decode([0; 8], 0, &mut ubuf[..n])
        .unwrap();
    assert_eq!((from, &ubuf[range]), (dest, &b"raw"[..]));
}

#[test]
fn replay_window_and_salt_filter() {
    let mut w = ReplayWindow::default();
    assert!(w.would_accept(0) && w.accept(0));
    assert!(!w.would_accept(0) && !w.accept(0));
    for id in [100u64, 50, 1, 99] {
        assert!(w.would_accept(id) && w.accept(id), "{id}");
        assert!(!w.accept(id), "dup {id}");
    }
    assert!(w.accept(2048));
    assert!(!w.would_accept(0) && !w.accept(0));
    assert!(w.accept(2));
    assert!(w.accept(5000));
    assert!(!w.accept(2048));
    assert!(w.accept(u64::MAX));
    assert!(!w.accept(u64::MAX));

    let salts = SaltFilter::default();
    assert!(!salts.seen(&[7; 16]));
    assert!(salts.check_and_insert(&[7; 16]));
    assert!(salts.seen(&[7; 16]));
    assert!(!salts.check_and_insert(&[7; 16]));
}

#[test]
fn address_round_trip_and_fuzz_entries() {
    for text in ["1.2.3.4:443", "example.com:80", "[2001:db8::1]:8443"] {
        let d = Dest::parse(text).unwrap();
        let mut wire = Vec::new();
        write_addr(&mut wire, &d).unwrap();
        let mut r = hello::wire::Reader::new(&wire);
        assert_eq!(read_addr(&mut r).unwrap(), d);
        assert!(r.is_empty());
    }
    let mut rng_buf = vec![0u8; 512];
    for (i, b) in rng_buf.iter_mut().enumerate() {
        *b = (i.wrapping_mul(131) ^ (i >> 3)) as u8;
    }
    let samples: &[&[u8]] = &[
        b"",
        b"\x00",
        b"\x03\x00\x00\x50",
        b"HTTP/1.1 101 OK\r\n\r\n",
        b"\x16\x03\x03\x00\x05hello\x14\x03\x03\x00\x01\x01\x17\x03\x03\x00\x02hi",
        &rng_buf,
    ];
    for &(_name, func) in KIND.fuzz {
        for sample in samples {
            func(sample);
        }
    }
    // HTTP 回应头后面紧跟超过 8 KB 载荷时要正常切出头，但超过 8 KB 仍无头尾分隔要报错
    let mut big = b"HTTP/1.1 101 Switching Protocols\r\n\r\n".to_vec();
    big.extend(std::iter::repeat_n(0xab, 16_000));
    assert_eq!(super::obfs::parse_http_response(&big), Ok(Some(36)));
    let mut endless = b"HTTP/1.1 101 Switching Protocols\r\nX-Pad: ".to_vec();
    endless.extend(std::iter::repeat_n(b'a', 9000));
    assert!(super::obfs::parse_http_response(&endless).is_err());
}

#[test]
fn throughput_single_thread_report() {
    let total_bytes = 64usize << 20;
    let plain = vec![0x5au8; 32 * 1024];
    let mut wire = vec![0u8; pool::LARGE];
    let dest = Dest::parse("127.0.0.1:443").unwrap();
    let now = 1_700_000_000u64;

    for (label, method, pass) in [
        ("2022-blake3-aes-128-gcm", Method::Blake3Aes128Gcm, K16_A),
        ("2022-blake3-aes-256-gcm", Method::Blake3Aes256Gcm, K32_A),
        ("2022-blake3-chacha20-poly1305", Method::Blake3ChaCha20Poly1305, K32_A),
    ] {
        let keys = Arc::new(Keys::parse(method, pass).unwrap());
        let c_salt = [0x12u8; 32];
        let s_salt = [0x34u8; 32];
        let sl = method.salt_len();
        let (mut enc, _, _) =
            TcpEncoder::start_request(&keys, &c_salt[..sl], &dest, b"x", now, &mut wire).unwrap();
        let start = Instant::now();
        let mut done = 0usize;
        while done < total_bytes {
            let (w, u) = enc.encode_chunks(&plain, &mut wire).unwrap();
            assert!(w > 0 && u == plain.len());
            done += u;
        }
        let enc_mb = (done as f64 / (1024.0 * 1024.0)) / start.elapsed().as_secs_f64().max(1e-9);

        let mut s_aead = keys.tcp_aead(&s_salt[..sl]).unwrap();
        let mut s_nonce = Nonce::default();
        let mut head = Vec::with_capacity(sl + 1 + 8 + sl + 2 + TAG_LEN + 1 + TAG_LEN);
        head.extend_from_slice(&s_salt[..sl]);
        let mut fh = vec![HEADER_SERVER_STREAM];
        fh.extend_from_slice(&now.to_be_bytes());
        fh.extend_from_slice(&c_salt[..sl]);
        fh.extend_from_slice(&1u16.to_be_bytes());
        let mut ftag = [0u8; TAG_LEN];
        s_aead.seal_in_place(&s_nonce.take().unwrap(), &mut fh, &mut ftag).unwrap();
        head.extend_from_slice(&fh);
        head.extend_from_slice(&ftag);
        let mut p1 = *b"z";
        let mut ptag = [0u8; TAG_LEN];
        s_aead.seal_in_place(&s_nonce.take().unwrap(), &mut p1, &mut ptag).unwrap();
        head.extend_from_slice(&p1);
        head.extend_from_slice(&ptag);

        let mut dec = TcpDecoder::new(keys.clone(), Arc::new(SaltFilter::default()), c_salt);
        let mut held = Held::default();
        held.room()[..head.len()].copy_from_slice(&head);
        held.fill(head.len());
        let c = dec.step(&mut held, now).unwrap().unwrap();
        held.eat(c.plain + c.tail);

        let mut dec_time = std::time::Duration::ZERO;
        let mut dec_done = 0usize;
        while dec_done < total_bytes {
            let n = seal_chunk_into(&mut s_aead, &mut s_nonce, &plain, held.room()).unwrap();
            held.fill(n);
            let t0 = Instant::now();
            let c = dec.step(&mut held, now).unwrap().unwrap();
            dec_time += t0.elapsed();
            held.eat(c.plain + c.tail);
            dec_done += c.plain;
        }
        let dec_mb = (dec_done as f64 / (1024.0 * 1024.0)) / dec_time.as_secs_f64().max(1e-9);
        println!(
            "[ss throughput] {label}: seal {enc_mb:.1} MB/s, open {dec_mb:.1} MB/s (single-thread, 64 MiB)"
        );
        assert!(enc_mb > 10.0 && dec_mb > 10.0);
    }
    let mut aead = Aead::new(boring::aead::Algorithm::aes_128_gcm(), &[0; 16]).unwrap();
    let mut nonce = Nonce::default();
    let max_plain = vec![0u8; MAX_CHUNK_2022];
    let n = seal_chunk_into(&mut aead, &mut nonce, &max_plain, &mut wire).unwrap();
    assert_eq!(n, 2 + TAG_LEN + MAX_CHUNK_2022 + TAG_LEN);
}
