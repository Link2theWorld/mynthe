//! 三个系统的字节与文本解析单元测试（在所有目标平台上都能跑）。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::linux_parse::{
    ACTIVE_TCP_STATES, AF_INET, AF_INET6, ALL_UDP_STATES, DiagOutcome, IPPROTO_TCP, IPPROTO_UDP,
    NLMSG_DONE, NLMSG_ERROR, SOCK_DIAG_BY_FAMILY, build_exact_req, build_plain_dump_req,
    build_port_dump_req, parse_diag_reply, parse_proc_net, parse_proc_stat_start,
    parse_socket_inode,
};
use super::mac_parse::{parse_pcblist_n, parse_socket_fdinfo};
use super::windows_parse::{parse_tcp4, parse_tcp6, parse_udp4, parse_udp6};

#[test]
fn parse_mac_socket_fdinfo_tcp_and_udp() {
    let mut udp = vec![0u8; 792];
    udp[180..184].copy_from_slice(&17i32.to_ne_bytes()); // IPPROTO_UDP
    udp[256..260].copy_from_slice(&1i32.to_ne_bytes()); // SOCKINFO_IN
    udp[268..272].copy_from_slice(&u32::from(5353u16.to_be()).to_ne_bytes());
    udp[288] = 0x01; // INI_IPV4
    udp[324..328].copy_from_slice(&[127, 0, 0, 1]);
    assert_eq!(parse_socket_fdinfo(&udp, false), Some((IpAddr::V4(Ipv4Addr::LOCALHOST), 5353)));
    assert_eq!(parse_socket_fdinfo(&udp, true), None);

    let mut tcp = vec![0u8; 792];
    tcp[180..184].copy_from_slice(&6i32.to_ne_bytes()); // IPPROTO_TCP
    tcp[256..260].copy_from_slice(&2i32.to_ne_bytes()); // SOCKINFO_TCP
    tcp[268..272].copy_from_slice(&u32::from(443u16.to_be()).to_ne_bytes());
    tcp[288] = 0x02; // INI_IPV6
    tcp[312..328].copy_from_slice(&Ipv6Addr::LOCALHOST.octets());
    tcp[344..348].copy_from_slice(&4i32.to_ne_bytes()); // TCPS_ESTABLISHED
    assert_eq!(parse_socket_fdinfo(&tcp, true), Some((IpAddr::V6(Ipv6Addr::LOCALHOST), 443)));

    tcp[344..348].copy_from_slice(&1i32.to_ne_bytes()); // TCPS_LISTEN 过滤
    assert_eq!(parse_socket_fdinfo(&tcp, true), None);
}

#[test]
fn parse_mac_pcblist_n_v4_v6_and_states() {
    let mut buf = Vec::new();
    // 开头 xinpgen (24B)
    buf.extend_from_slice(&24u32.to_ne_bytes());
    buf.extend_from_slice(&3u32.to_ne_bytes());
    buf.extend_from_slice(&0u64.to_ne_bytes());
    buf.extend_from_slice(&0u64.to_ne_bytes());

    let push_socket = |dst: &mut Vec<u8>, state: u16, uid: u32, last_pid: i32, e_pid: i32| {
        let mut rec = vec![0u8; 80];
        rec[0..4].copy_from_slice(&80u32.to_ne_bytes());
        rec[4..8].copy_from_slice(&0x001u32.to_ne_bytes()); // XSO_SOCKET
        rec[26..28].copy_from_slice(&state.to_ne_bytes());
        rec[64..68].copy_from_slice(&uid.to_ne_bytes());
        rec[68..72].copy_from_slice(&last_pid.to_ne_bytes());
        rec[72..76].copy_from_slice(&e_pid.to_ne_bytes());
        dst.extend_from_slice(&rec);
    };
    let push_inpcb = |dst: &mut Vec<u8>, port: u16, vflag: u8, addr: [u8; 16]| {
        let mut rec = vec![0u8; 88];
        rec[0..4].copy_from_slice(&88u32.to_ne_bytes());
        rec[4..8].copy_from_slice(&0x010u32.to_ne_bytes()); // XSO_INPCB
        rec[18..20].copy_from_slice(&port.to_be_bytes());
        rec[44] = vflag;
        rec[64..80].copy_from_slice(&addr);
        dst.extend_from_slice(&rec);
    };
    let push_tcpcb = |dst: &mut Vec<u8>, t_state: i32| {
        let mut rec = vec![0u8; 48];
        rec[0..4].copy_from_slice(&48u32.to_ne_bytes());
        rec[4..8].copy_from_slice(&0x020u32.to_ne_bytes()); // XSO_TCPCB
        rec[36..40].copy_from_slice(&t_state.to_ne_bytes());
        dst.extend_from_slice(&rec);
    };

    // 按真实 macOS 顺序：XSO_INPCB -> XSO_SOCKET -> XSO_TCPCB
    let mut v4_slot = [0u8; 16];
    v4_slot[12..16].copy_from_slice(&[127, 0, 0, 1]);
    push_inpcb(&mut buf, 12345, 0x01, v4_slot);
    push_socket(&mut buf, 0, 501, 100, 200);
    push_tcpcb(&mut buf, 4); // TCPS_ESTABLISHED

    // 记录 2：带 KAME 范围编号的链路本地 IPv6
    let mut v6_ll = [0u8; 16];
    v6_ll[0] = 0xfe;
    v6_ll[1] = 0x80;
    v6_ll[2] = 0x00;
    v6_ll[3] = 0x0c; // 嵌入的接口号应被清零
    v6_ll[15] = 1;
    push_inpcb(&mut buf, 54321, 0x02, v6_ll);
    push_socket(&mut buf, 0, 502, 300, 0);
    push_tcpcb(&mut buf, 4);

    // 记录 3：TIME_WAIT，应被过滤
    push_inpcb(&mut buf, 22222, 0x01, v4_slot);
    push_socket(&mut buf, 0, 503, 400, 0);
    push_tcpcb(&mut buf, 10); // TCPS_TIME_WAIT

    // 尾部 xinpgen
    buf.extend_from_slice(&24u32.to_ne_bytes());
    buf.extend_from_slice(&3u32.to_ne_bytes());
    buf.extend_from_slice(&0u64.to_ne_bytes());
    buf.extend_from_slice(&0u64.to_ne_bytes());

    let mut out = Vec::new();
    let stats = parse_pcblist_n(&buf, true, &mut out, 64);
    assert_eq!(stats.declared, 3);
    assert_eq!(stats.seen_sockets, 3);
    assert_eq!(out.len(), 2);
    assert_eq!(out[0].pid, 200);
    assert_eq!(out[0].uid, 501);
    assert_eq!(out[0].local_ip, IpAddr::V4(Ipv4Addr::LOCALHOST));
    assert_eq!(out[0].local_port, 12345);
    assert_eq!(out[1].pid, 300);
    assert_eq!(out[1].local_ip, IpAddr::V6("fe80::1".parse().unwrap()));
    assert_eq!(out[1].local_port, 54321);
}

#[test]
fn parse_linux_diag_and_proc_formats() {
    let exact = build_exact_req(AF_INET, IPPROTO_UDP, Ipv4Addr::LOCALHOST.into(), 5353, 7);
    assert_eq!(u32::from_ne_bytes(exact[0..4].try_into().unwrap()), 72);
    assert_eq!(u16::from_ne_bytes(exact[4..6].try_into().unwrap()), SOCK_DIAG_BY_FAMILY);
    assert_eq!(u16::from_be_bytes(exact[24..26].try_into().unwrap()), 5353);

    let bc = build_port_dump_req(AF_INET, IPPROTO_TCP, ACTIVE_TCP_STATES, 443, 8);
    assert_eq!(u32::from_ne_bytes(bc[0..4].try_into().unwrap()), 92);
    assert_eq!(u16::from_ne_bytes(bc[82..84].try_into().unwrap()), 443);
    assert_eq!(u16::from_ne_bytes(bc[90..92].try_into().unwrap()), 443);

    let plain = build_plain_dump_req(AF_INET6, IPPROTO_UDP, ALL_UDP_STATES, 9);
    assert_eq!(u32::from_ne_bytes(plain[0..4].try_into().unwrap()), 72);

    // 造一帧 SOCK_DIAG_BY_FAMILY + NLMSG_DONE 回包
    let mut reply = vec![0u8; 16 + 72 + 16];
    reply[0..4].copy_from_slice(&88u32.to_ne_bytes());
    reply[4..6].copy_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
    reply[16] = AF_INET6;
    reply[17] = 1; // TCP_ESTABLISHED
    reply[20..22].copy_from_slice(&40000u16.to_be_bytes());
    reply[24..40].copy_from_slice(&Ipv4Addr::LOCALHOST.to_ipv6_mapped().octets());
    reply[80..84].copy_from_slice(&1000u32.to_ne_bytes());
    reply[84..88].copy_from_slice(&98765u32.to_ne_bytes());
    reply[88..92].copy_from_slice(&16u32.to_ne_bytes());
    reply[92..94].copy_from_slice(&NLMSG_DONE.to_ne_bytes());

    let mut out = Vec::new();
    assert_eq!(parse_diag_reply(&reply, true, &mut out, 16), DiagOutcome::Done);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].local_ip, IpAddr::V4(Ipv4Addr::LOCALHOST));
    assert_eq!(out[0].local_port, 40000);
    assert_eq!(out[0].uid, 1000);
    assert_eq!(out[0].inode, 98765);

    let mut err_pkt = vec![0u8; 20];
    err_pkt[0..4].copy_from_slice(&20u32.to_ne_bytes());
    err_pkt[4..6].copy_from_slice(&NLMSG_ERROR.to_ne_bytes());
    err_pkt[16..20].copy_from_slice(&(-2i32).to_ne_bytes());
    assert_eq!(parse_diag_reply(&err_pkt, false, &mut out, 16), DiagOutcome::Error(-2));

    let lo_hex = format!("{:08X}", u32::from_ne_bytes([127, 0, 0, 1]));
    let text = format!(
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
           0: {lo_hex}:1F90 00000000:0000 01 00000000:00000000 00:00000000 00000000  1000        0 55555\n\
           1: {lo_hex}:1F91 00000000:0000 06 00000000:00000000 00:00000000 00000000  1000        0 55556\n"
    );
    out.clear();
    parse_proc_net(&text, false, true, &mut out, 16);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].local_ip, IpAddr::V4(Ipv4Addr::LOCALHOST));
    assert_eq!(out[0].local_port, 0x1F90);
    assert_eq!(out[0].inode, 55555);

    let stat = "42 (my (app) name) S 1 42 42 0 -1 4194304 1 0 0 0 0 0 0 0 20 0 1 0 778899 0";
    assert_eq!(parse_proc_stat_start(stat), Some(778899));
    assert_eq!(parse_socket_inode("socket:[123456]"), Some(123456));
    assert_eq!(parse_socket_inode("pipe:[123456]"), None);
}

#[test]
fn parse_windows_tables_and_port_byte_order() {
    let mut tcp4 = Vec::new();
    tcp4.extend_from_slice(&2u32.to_ne_bytes());
    tcp4.extend_from_slice(&5u32.to_ne_bytes()); // ESTABLISHED
    tcp4.extend_from_slice(&[127, 0, 0, 1]);
    tcp4.extend_from_slice(&u32::from(8080u16.to_be()).to_ne_bytes());
    tcp4.extend_from_slice(&[0u8; 8]);
    tcp4.extend_from_slice(&777u32.to_ne_bytes());
    tcp4.extend_from_slice(&11u32.to_ne_bytes()); // TIME_WAIT
    tcp4.extend_from_slice(&[127, 0, 0, 1]);
    tcp4.extend_from_slice(&u32::from(8081u16.to_be()).to_ne_bytes());
    tcp4.extend_from_slice(&[0u8; 8]);
    tcp4.extend_from_slice(&778u32.to_ne_bytes());

    let mut out = Vec::new();
    parse_tcp4(&tcp4, &mut out, 16);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].local_ip, IpAddr::V4(Ipv4Addr::LOCALHOST));
    assert_eq!(out[0].local_port, 8080);
    assert_eq!(out[0].pid, 777);

    let mut tcp6 = Vec::new();
    tcp6.extend_from_slice(&1u32.to_ne_bytes());
    tcp6.extend_from_slice(&Ipv4Addr::LOCALHOST.to_ipv6_mapped().octets());
    tcp6.extend_from_slice(&0u32.to_ne_bytes());
    tcp6.extend_from_slice(&u32::from(9090u16.to_be()).to_ne_bytes());
    tcp6.extend_from_slice(&[0u8; 24]);
    tcp6.extend_from_slice(&5u32.to_ne_bytes());
    tcp6.extend_from_slice(&888u32.to_ne_bytes());
    out.clear();
    parse_tcp6(&tcp6, &mut out, 16);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].local_ip, IpAddr::V4(Ipv4Addr::LOCALHOST));
    assert_eq!(out[0].local_port, 9090);
    assert_eq!(out[0].pid, 888);

    let mut udp4 = Vec::new();
    udp4.extend_from_slice(&9999u32.to_ne_bytes());
    udp4.extend_from_slice(&[0, 0, 0, 0]);
    udp4.extend_from_slice(&u32::from(53u16.to_be()).to_ne_bytes());
    udp4.extend_from_slice(&321u32.to_ne_bytes());
    out.clear();
    parse_udp4(&udp4, &mut out, 16);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].local_port, 53);
    assert_eq!(out[0].pid, 321);

    let mut udp6 = Vec::new();
    udp6.extend_from_slice(&1u32.to_ne_bytes());
    udp6.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
    udp6.extend_from_slice(&0u32.to_ne_bytes());
    udp6.extend_from_slice(&u32::from(5353u16.to_be()).to_ne_bytes());
    udp6.extend_from_slice(&654u32.to_ne_bytes());
    out.clear();
    parse_udp6(&udp6, &mut out, 16);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].local_ip, IpAddr::V6(Ipv6Addr::LOCALHOST));
    assert_eq!(out[0].local_port, 5353);
    assert_eq!(out[0].pid, 654);
}
