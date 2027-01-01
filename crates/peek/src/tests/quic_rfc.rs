//! RFC 9001 附录 A 与 RFC 9369 附录 A 的逐字节官方向量测试。
//!
//! 管：核验 QUIC v1 与 v2 的 Initial 密钥推导、完整 1200 字节 Client Initial 包解密与域名提取，
//! 以及 Retry 和短包头被正确拒绝。
//! 不管：分包乱序与 `quinn-proto` 集成测试（见 `quic_cases`）。

use super::{hex, host};
use crate::quic::frames::seal_initial;
use crate::quic::keys::{InitialKeys, Version};
use crate::{Datagrams, Peek};

/// RFC 9001 附录 A.2 与 RFC 9369 附录 A.2 共用的 Client Initial 明文 CRYPTO 帧（后续补 0 至 1162 字节）。
const RFC_CLIENT_CRYPTO_FRAME: &str = "\
060040f1010000ed0303ebf8fa56f129 39b9584a3896472ec40bb863cfd3e868
04fe3a47f06a2b69484c000004130113 02010000c000000010000e00000b6578
616d706c652e636f6dff01000100000a 00080006001d00170018001000070005
04616c706e0005000501000000000033 00260024001d00209370b2c9caa47fba
baf4559fedba753de171fa71f50f1ce1 5d43e994ec74d748002b000302030400
0d0010000e0403050306030203080408 050806002d00020101001c0002400100
3900320408ffffffffffffffff050480 00ffff07048000ffff08011001048000
75300901100f088394c8f03e51570806 048000ffff";

/// RFC 9001 附录 A.2 的完整 1200 字节加密后 Client Initial 包（一个字节不差）。
const RFC9001_A2_PACKET: &str = include_str!("rfc9001-a2.hex");

/// RFC 9369 附录 A.2 的完整 1200 字节加密后 Client Initial 包（一个字节不差）。
const RFC9369_A2_PACKET: &str = "\
d76b3343cf088394c8f03e5157080000 449ea0c95e82ffe67b6abcdb4298b485
dd04de806071bf03dceebfa162e75d6c 96058bdbfb127cdfcbf903388e99ad04
9f9a3dd4425ae4d0992cfff18ecf0fdb 5a842d09747052f17ac2053d21f57c5d
250f2c4f0e0202b70785b7946e992e58 a59ac52dea6774d4f03b55545243cf1a
12834e3f249a78d395e0d18f4d766004 f1a2674802a747eaa901c3f10cda5500
cb9122faa9f1df66c392079a1b40f0de 1c6054196a11cbea40afb6ef5253cd68
18f6625efce3b6def6ba7e4b37a40f77 32e093daa7d52190935b8da58976ff33
12ae50b187c1433c0f028edcc4c2838b 6a9bfc226ca4b4530e7a4ccee1bfa2a3
d396ae5a3fb512384b2fdd851f784a65 e03f2c4fbe11a53c7777c023462239dd
6f7521a3f6c7d5dd3ec9b3f233773d4b 46d23cc375eb198c63301c21801f6520
bcfb7966fc49b393f0061d974a2706df 8c4a9449f11d7f3d2dcbb90c6b877045
636e7c0c0fe4eb0f697545460c806910 d2c355f1d253bc9d2452aaa549e27a1f
ac7cf4ed77f322e8fa894b6a83810a34 b361901751a6f5eb65a0326e07de7c12
16ccce2d0193f958bb3850a833f7ae43 2b65bc5a53975c155aa4bcb4f7b2c4e5
4df16efaf6ddea94e2c50b4cd1dfe060 17e0e9d02900cffe1935e0491d77ffb4
fdf85290fdd893d577b1131a610ef6a5 c32b2ee0293617a37cbb08b847741c3b
8017c25ca9052ca1079d8b78aebd4787 6d330a30f6a8c6d61dd1ab5589329de7
14d19d61370f8149748c72f132f0fc99 f34d766c6938597040d8f9e2bb522ff9
9c63a344d6a2ae8aa8e51b7b90a4a806 105fcbca31506c446151adfeceb51b91
abfe43960977c87471cf9ad4074d30e1 0d6a7f03c63bd5d4317f68ff325ba3bd
80bf4dc8b52a0ba031758022eb025cdd 770b44d6d6cf0670f4e990b22347a7db
848265e3e5eb72dfe8299ad7481a4083 22cac55786e52f633b2fb6b614eaed18
d703dd84045a274ae8bfa73379661388 d6991fe39b0d93debb41700b41f90a15
c4d526250235ddcd6776fc77bc97e7a4 17ebcb31600d01e57f32162a8560cacc
7e27a096d37a1a86952ec71bd89a3e9a 30a2a26162984d7740f81193e8238e61
f6b5b984d4d3dfa033c1bb7e4f0037fe bf406d91c0dccf32acf423cfa1e70710
10d3f270121b493ce85054ef58bada42 310138fe081adb04e2bd901f2f13458b
3d6758158197107c14ebb193230cd115 7380aa79cae1374a7c1e5bbcb80ee23e
06ebfde206bfb0fcbc0edc4ebec30966 1bdd908d532eb0c6adc38b7ca7331dce
8dfce39ab71e7c32d318d136b6100671 a1ae6a6600e3899f31f0eed19e3417d1
34b90c9058f8632c798d4490da498730 7cba922d61c39805d072b589bd52fdf1
e86215c2d54e6670e07383a27bbffb5a ddf47d66aa85a0c6f9f32e59d85a44dd
5d3b22dc2be80919b490437ae4f36a0a e55edf1d0b5cb4e9a3ecabee93dfc6e3
8d209d0fa6536d27a5d6fbb17641cde2 7525d61093f1b28072d111b2b4ae5f89
d5974ee12e5cf7d5da4d6a31123041f3 3e61407e76cffcdcfd7e19ba58cf4b53
6f4c4938ae79324dc402894b44faf8af bab35282ab659d13c93f70412e85cb19
9a37ddec600545473cfb5a05e08d0b20 9973b2172b4d21fb69745a262ccde96b
a18b2faa745b6fe189cf772a9f84cbfc";

#[test]
fn rfc9001_appendix_a_exact_keys_and_packet() {
    let dcid = hex("8394c8f03e515708");
    let raw = InitialKeys::derive_raw(Version::V1, &dcid).unwrap();
    assert_eq!(
        raw.initial_secret[..],
        hex("7db5df06e7a69e432496adedb0085192 3595221596ae2ae9fb8115c1e9ed0a44")[..]
    );
    assert_eq!(
        raw.client_secret[..],
        hex("c00cf151ca5be075ed0ebfb5c80323c4 2d6b7db67881289af4008f1f6c357aea")[..]
    );
    assert_eq!(raw.key[..], hex("1f369613dd76d5467730efcbe3b1a22d")[..]);
    assert_eq!(raw.iv[..], hex("fa044b2f42a3fd3b46fb255c")[..]);
    assert_eq!(raw.hp[..], hex("9f50449e04a0e810283a1e9933adedd2")[..]);

    let pkt = hex(RFC9001_A2_PACKET);
    assert_eq!(pkt.len(), 1200);
    let mut d = Datagrams::default();
    assert_eq!(d.push(&pkt), Peek::Name(host("example.com")));
    // 认出来以后再次推入仍返回同一个名字。
    assert_eq!(d.push(&pkt), Peek::Name(host("example.com")));

    // 反向核对：用我们的打包器也能一字节不差地还原出 RFC 9001 附录 A.2 的 1200 字节包。
    let mut plain = hex(RFC_CLIENT_CRYPTO_FRAME);
    plain.resize(1162, 0);
    let rebuilt = seal_initial(Version::V1, &dcid, &[], &[], 2, &plain).unwrap();
    assert_eq!(rebuilt, pkt);

    // 附录 A.3 Server Initial、A.4 Retry 与 A.5 短包头都应返回 Nothing。
    let server_init = hex("\
        cf000000010008f067a5502a4262b500 4075c0d95a482cd0991cd25b0aac406a
        5816b6394100f37a1c69797554780bb3 8cc5a99f5ede4cf73c3ec2493a1839b3
        dbcba3f6ea46c5b7684df3548e7ddeb9 c3bf9c73cc3f3bded74b562bfb19fb84
        022f8ef4cdd93795d77d06edbb7aaf2f 58891850abbdca3d20398c276456cbc4
        2158407dd074ee");
    assert_eq!(Datagrams::default().push(&server_init), Peek::Nothing);
    let retry = hex("ff000000010008f067a5502a4262b574 6f6b656e04a265ba2eff4d829058fb3f 0f2496ba");
    assert_eq!(Datagrams::default().push(&retry), Peek::Nothing);
    let short = hex("4cfe4189655e5cd55c41f69080575d7999c25a5bfb");
    assert_eq!(Datagrams::default().push(&short), Peek::Nothing);
}

#[test]
fn rfc9369_appendix_a_exact_keys_and_packet() {
    let dcid = hex("8394c8f03e515708");
    let raw = InitialKeys::derive_raw(Version::V2, &dcid).unwrap();
    assert_eq!(
        raw.initial_secret[..],
        hex("2062e8b3cd8d52092614b8071d0aa1fb 7c2e3ac193f78b280e72d8f5751f6aba")[..]
    );
    assert_eq!(
        raw.client_secret[..],
        hex("14ec9d6eb9fd7af83bf5a668bc17a7e2 83766aade7ecd0891f70f9ff7f4bf47b")[..]
    );
    assert_eq!(raw.key[..], hex("8b1a0bc121284290a29e0971b5cd045d")[..]);
    assert_eq!(raw.iv[..], hex("91f73e2351d8fa91660e909f")[..]);
    assert_eq!(raw.hp[..], hex("45b95e15235d6f45a6b19cbcb0294ba9")[..]);

    let pkt = hex(RFC9369_A2_PACKET);
    assert_eq!(pkt.len(), 1200);
    assert_eq!(Datagrams::default().push(&pkt), Peek::Name(host("example.com")));

    // 反向核对：一字节不差地还原出 RFC 9369 附录 A.2 的 1200 字节包。
    let mut plain = hex(RFC_CLIENT_CRYPTO_FRAME);
    plain.resize(1162, 0);
    let rebuilt = seal_initial(Version::V2, &dcid, &[], &[], 2, &plain).unwrap();
    assert_eq!(rebuilt, pkt);

    // 附录 A.3 Server Initial、A.4 Retry 与 A.5 短包头都应返回 Nothing。
    let server_init = hex("\
        dc6b3343cf0008f067a5502a4262b500 4075d92faaf16f05d8a4398c47089698
        baeea26b91eb761d9b89237bbf872630 17915358230035f7fd3945d88965cf17
        f9af6e16886c61bfc703106fbaf3cb4c fa52382dd16a393e42757507698075b2
        c984c707f0a0812d8cd5a6881eaf21ce da98f4bd23f6fe1a3e2c43edd9ce7ca8
        4bed8521e2e140");
    assert_eq!(Datagrams::default().push(&server_init), Peek::Nothing);
    let retry = hex("cf6b3343cf0008f067a5502a4262b574 6f6b656ec8646ce8bfe33952d9555436 65dcc7b6");
    assert_eq!(Datagrams::default().push(&retry), Peek::Nothing);
    let short = hex("5558b1c60ae7b6b932bc27d786f4bc2bb20f2162ba");
    assert_eq!(Datagrams::default().push(&short), Peek::Nothing);
}
