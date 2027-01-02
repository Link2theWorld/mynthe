//! 上表每一行的正反测试：端口、绑定与局域网、口令、listeners、tun、sniffer、web、ipv6、dns.listen、不支持项与 mode。

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use model::{Aim, LineDraft, Net, Own as TunOwn, PeekSpec, Ports, Routes, Send};

use super::{assert_no_secrets, given, has_note, read_checked, read_ok};
use crate::own::read;
use crate::{Level, Place};

#[test]
fn ports_bind_allow_lan_and_auth() {
    // allow-lan 为假时，就算 bind-address 写了 "*" 也一律听 127.0.0.1，open 为假。
    let local = read_checked(
        "\
mixed-port: 7890
port: 7891
socks-port: 7892
allow-lan: false
bind-address: '*'
authentication:
  - 'alice:pw1'
  - 'bob:p:w:2'
skip-auth-prefixes:
  - 127.0.0.1/8
rules:
  - MATCH,REJECT
",
    );
    assert_eq!(local.draft.listen.len(), 3);
    assert_eq!(&*local.draft.listen[0].name, "DEFAULT-MIXED");
    assert_eq!(local.draft.listen[0].address, "127.0.0.1:7890".parse::<SocketAddr>().unwrap());
    assert!(!local.draft.listen[0].open);
    assert_eq!(local.draft.listen[0].users.len(), 2);
    assert_eq!(&*local.draft.listen[0].users[1].name, "bob");
    assert_eq!(local.draft.listen[0].users[1].password.reveal(), "p:w:2");
    assert_eq!(&*local.draft.listen[1].name, "DEFAULT-HTTP");
    assert_eq!(&*local.draft.listen[2].name, "DEFAULT-SOCKS");
    assert_eq!(local.draft.listen[2].users.len(), 2);
    assert!(local.notes.iter().any(|n| n.place == Place::Other
        && &*n.name == "skip-auth-prefixes"
        && n.level == Level::Changed));

    // allow-lan 为真，bind-address 为 '*' -> 0.0.0.0 且 open=true；端口 0 不开；空 skip-auth 不告警。
    let lan = read_checked(
        "\
mixed-port: 17890
port: 0
socks-port: 0
allow-lan: true
bind-address: '*'
skip-auth-prefixes: []
rules:
  - MATCH,REJECT
",
    );
    assert_eq!(lan.draft.listen.len(), 1);
    assert_eq!(lan.draft.listen[0].address, "0.0.0.0:17890".parse::<SocketAddr>().unwrap());
    assert!(lan.draft.listen[0].open);
    assert!(!lan.notes.iter().any(|n| &*n.name == "skip-auth-prefixes"));

    // allow-lan 为真且指定具体地址（含 IPv6）。
    let v6_lan = read_checked(
        "\
mixed-port: 8890
allow-lan: true
bind-address: '::'
rules:
  - MATCH,REJECT
",
    );
    assert_eq!(v6_lan.draft.listen[0].address, "[::]:8890".parse::<SocketAddr>().unwrap());
    assert!(v6_lan.draft.listen[0].open);
}

#[test]
fn ports_bind_and_auth_invalid_inputs() {
    // 坏端口、重复端口、坏 allow-lan、坏 bind-address、坏口令（但有一条合法）。
    let bad = read_checked(
        "\
mixed-port: 7890
port: 7890
socks-port: 70000
allow-lan: maybe
bind-address: 'not-an-ip'
authentication:
  - 'no-colon-secret'
  - ':empty-user'
  - 'empty-pass:'
  - 'good:pass-ok'
rules:
  - MATCH,REJECT
",
    );
    assert_eq!(bad.draft.listen.len(), 1);
    assert_eq!(bad.draft.listen[0].address, "127.0.0.1:7890".parse::<SocketAddr>().unwrap());
    assert!(!bad.draft.listen[0].open);
    assert_eq!(bad.draft.listen[0].users.len(), 1);
    assert!(has_note(&bad.notes, Level::Dropped, "端口写得不对"));
    assert!(has_note(&bad.notes, Level::Dropped, "地址重复"));
    assert!(has_note(&bad.notes, Level::Changed, "allow-lan"));
    assert_no_secrets(&bad.notes, &["no-colon-secret", "pass-ok", "not-an-ip"]);

    // allow-lan 为真但 bind-address 写错时，退回仅听本机。
    let bad_bind = read_checked(
        "\
mixed-port: 7890
allow-lan: true
bind-address: 'bad.host.example'
rules:
  - MATCH,REJECT
",
    );
    assert_eq!(bad_bind.draft.listen[0].address, "127.0.0.1:7890".parse::<SocketAddr>().unwrap());
    assert!(!bad_bind.draft.listen[0].open);
    assert!(has_note(&bad_bind.notes, Level::Changed, "bind-address"));
    assert_no_secrets(&bad_bind.notes, &["bad.host.example"]);

    // 声明了 authentication 但全部不合法时，绝不无口令开放默认口子。
    let all_bad_auth = read_checked(
        "\
mixed-port: 7890
authentication:
  - 'broken-only'
rules:
  - MATCH,REJECT
",
    );
    assert!(all_bad_auth.draft.listen.is_empty());
    assert!(has_note(&all_bad_auth.notes, Level::Dropped, "无口令开放"));
    assert_no_secrets(&all_bad_auth.notes, &["broken-only"]);
}

#[test]
fn listeners_supported_unsupported_and_invalid() {
    let own = read_checked(
        "\
mixed-port: 7890
listeners:
  - name: in-mixed
    type: mixed
    port: 1080
    listen: 127.0.0.1
    users:
      - username: u1
        password: secret-u1
  - name: in-http
    type: http
    port: 1081
    listen: 0.0.0.0
  - name: in-socks
    type: socks
    port: 1082
    authentication: ['s1:secret-s1']
  - name: in-redir
    type: redir
    port: 1083
  - name: in-tunnel
    type: tunnel
    port: 1084
  - name: dup-port
    type: mixed
    port: 7890
    listen: 127.0.0.1
  - name: bad-port
    type: http
    port: 0
  - name: bad-ip
    type: socks
    port: 1085
    listen: 'not-ip'
  - name: bad-auth-only
    type: mixed
    port: 1086
    users:
      - username: ''
        password: 'x'
  - 'not-a-map'
rules:
  - MATCH,REJECT
",
    );
    // 1 个默认口子 + 3 个合法额外口子。
    assert_eq!(own.draft.listen.len(), 4);
    assert_eq!(&*own.draft.listen[1].name, "in-mixed");
    assert!(!own.draft.listen[1].open);
    assert_eq!(own.draft.listen[1].users.len(), 1);
    assert_eq!(&*own.draft.listen[2].name, "in-http");
    assert_eq!(own.draft.listen[2].address, "0.0.0.0:1081".parse::<SocketAddr>().unwrap());
    assert!(own.draft.listen[2].open);
    // 未写 listen 默认只听本机。
    assert_eq!(&*own.draft.listen[3].name, "in-socks");
    assert_eq!(own.draft.listen[3].address, "127.0.0.1:1082".parse::<SocketAddr>().unwrap());
    assert!(!own.draft.listen[3].open);
    assert_eq!(own.draft.listen[3].users.len(), 1);

    assert!(has_note(&own.notes, Level::Dropped, "redir"));
    assert!(has_note(&own.notes, Level::Dropped, "tunnel"));
    assert!(has_note(&own.notes, Level::Dropped, "地址重复"));
    assert!(has_note(&own.notes, Level::Dropped, "入口端口"));
    assert!(has_note(&own.notes, Level::Dropped, "入口监听地址"));
    assert!(has_note(&own.notes, Level::Dropped, "无口令开放"));
    assert_no_secrets(&own.notes, &["secret-u1", "secret-s1", "not-ip"]);
}

#[test]
fn tun_full_defaults_ipv6_routes_and_filters() {
    // 完整 tun，带 ipv6 默认地址、route-address、route-exclude-address、dns-hijack，
    // 并且 stack/strict-route/auto-detect-interface/disable-icmp-forwarding 不产生多余说明。
    let own = read_checked(
        "\
ipv6: true
dns:
  enable: true
  nameserver: [223.5.5.5]
tun:
  enable: true
  device: utun99
  mtu: 1500
  stack: system
  strict-route: true
  auto-detect-interface: true
  disable-icmp-forwarding: true
  route-address:
    - 10.0.0.0/8
    - 192.168.0.0/16
  route-exclude-address:
    - 10.1.0.0/16
  dns-hijack:
    - udp://any:53
rules:
  - MATCH,REJECT
",
    );
    let tun = own.draft.tun.as_ref().expect("应启用 tun");
    assert_eq!(&*tun.name, "utun99");
    assert_eq!(tun.mtu, 1500);
    assert_eq!(
        tun.address,
        vec![
            TunOwn { ip: "198.18.0.1".parse().unwrap(), bits: 30 },
            TunOwn { ip: "fdfe:dcba:9876::1".parse().unwrap(), bits: 126 },
        ]
    );
    assert_eq!(
        tun.routes,
        Routes::Only(vec![
            Net::parse("10.0.0.0/8").unwrap(),
            Net::parse("192.168.0.0/16").unwrap()
        ])
    );
    assert_eq!(tun.except, vec![Net::parse("10.1.0.0/16").unwrap()]);
    assert!(tun.take_names);
    assert!(own.notes.is_empty(), "不应为已原生严格实现的 tun 开关写多余说明: {:?}", own.notes);

    // auto-route: false -> Routes::Outside；无 53 端口 -> take_names = false；include-/exclude- 写说明。
    let outside = read_checked(
        "\
dns:
  enable: true
  nameserver: [223.5.5.5]
tun:
  enable: true
  auto-route: false
  inet4-address: 172.19.0.1/30
  dns-hijack:
    - any:5353
    - fe80::53
  include-interface: [en0]
  exclude-package: [com.example.app]
rules:
  - MATCH,REJECT
",
    );
    let t2 = outside.draft.tun.as_ref().unwrap();
    assert_eq!(t2.routes, Routes::Outside);
    assert!(!t2.take_names);
    assert_eq!(t2.address, vec![TunOwn { ip: "172.19.0.1".parse().unwrap(), bits: 30 }]);
    assert!(
        outside.notes.iter().any(|n| &*n.name == "include-interface" && n.level == Level::Changed)
    );
    assert!(
        outside.notes.iter().any(|n| &*n.name == "exclude-package" && n.level == Level::Changed)
    );

    // tun.enable: false -> None。
    let off = read_checked("tun:\n  enable: false\nrules:\n  - MATCH,REJECT\n");
    assert!(off.draft.tun.is_none());
}

#[test]
fn tun_fake_ip_collision_and_bad_tun_fields() {
    // 默认 tun 地址 198.18.0.1/30 与 fake-ip-range 198.18.0.1/16 重叠，必须挪开网卡地址且保留假地址段。
    let collide = read_checked(
        "\
ipv6: true
dns:
  enable: true
  ipv6: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  fake-ip-range6: fdfe:dcba:9876::1/64
  nameserver: [223.5.5.5]
tun:
  enable: true
  dns-hijack: ['tcp://[::1]:53']
rules:
  - MATCH,REJECT
",
    );
    let fake = collide.draft.names.fake.as_ref().unwrap();
    assert_eq!(&*fake.v4, "198.18.0.0/16");
    assert_eq!(fake.v6.as_deref(), Some("fdfe:dcba:9876::/64"));
    let tun = collide.draft.tun.as_ref().unwrap();
    assert!(tun.take_names);
    let f4 = Net::parse(&fake.v4).unwrap();
    let f6 = Net::parse(fake.v6.as_deref().unwrap()).unwrap();
    for own in &tun.address {
        let net = own.net().unwrap();
        if own.ip.is_ipv4() {
            assert!(!f4.contains(net.base) && !net.contains(f4.base), "IPv4 网卡仍与假地址重叠");
        } else {
            assert!(!f6.contains(net.base) && !net.contains(f6.base), "IPv6 网卡仍与假地址重叠");
        }
    }
    assert!(has_note(&collide.notes, Level::Changed, "假地址段重叠"));

    // 坏 tun 字段：非法网卡名、过小 MTU、坏地址与坏 CIDR，仍产出可通过校验的计划。
    let bad = read_checked(
        "\
dns:
  enable: true
  nameserver: [223.5.5.5]
tun:
  enable: true
  device: 'bad/name\n!'
  mtu: 100
  inet4-address: ['not-cidr', '::1/128']
  route-exclude-address: ['bad-net']
  dns-hijack: { bad: true }
rules:
  - MATCH,REJECT
",
    );
    let bt = bad.draft.tun.as_ref().unwrap();
    assert!(bt.name.is_empty());
    assert_eq!(bt.mtu, 9000);
    assert_eq!(bt.address, vec![TunOwn { ip: "198.18.0.1".parse().unwrap(), bits: 30 }]);
    assert!(!bt.take_names);
    assert!(has_note(&bad.notes, Level::Changed, "虚拟网卡名字"));
    assert!(has_note(&bad.notes, Level::Changed, "MTU"));
    assert!(has_note(&bad.notes, Level::Dropped, "虚拟网卡地址格式不对"));
    assert!(has_note(&bad.notes, Level::Dropped, "排除网段格式不对"));
    assert!(has_note(&bad.notes, Level::Changed, "dns-hijack"));
}

#[test]
fn sniffer_ports_defaults_and_errors() {
    let custom = read_checked(
        "\
sniffer:
  enable: true
  sniff:
    HTTP:
      ports: [80, '8080-8880']
    TLS:
      ports: [443, 8443]
    QUIC:
      ports: [443, 'bad-port', 0]
rules:
  - MATCH,REJECT
",
    );
    let peek = custom.draft.peek.as_ref().unwrap();
    assert_eq!(
        peek.ports,
        vec![
            Ports { from: 80, to: 80 },
            Ports { from: 8080, to: 8880 },
            Ports { from: 443, to: 443 },
            Ports { from: 8443, to: 8443 },
        ]
    );
    assert!(has_note(&custom.notes, Level::Dropped, "嗅探端口格式不对"));

    let def = read_checked("sniffer:\n  enable: true\nrules:\n  - MATCH,REJECT\n");
    assert_eq!(def.draft.peek, Some(PeekSpec::default()));

    let off = read_checked("sniffer:\n  enable: false\nrules:\n  - MATCH,REJECT\n");
    assert!(off.draft.peek.is_none());

    let bad = read_checked("sniffer: 'not-a-map'\nrules:\n  - MATCH,REJECT\n");
    assert!(bad.draft.peek.is_none());
    assert!(has_note(&bad.notes, Level::Dropped, "sniffer"));
}

#[test]
fn web_controller_secret_ui_and_cors() {
    // 没写口令 -> 不开并说明。
    let no_secret = read_checked("external-controller: 127.0.0.1:9090\nrules:\n  - MATCH,REJECT\n");
    assert!(no_secret.draft.web.is_none());
    assert!(has_note(&no_secret.notes, Level::Dropped, "没有设置口令"));

    // 本机地址 -> open = false；相对 ui 路径合法；CORS 跳过 '*' 与非法来源。
    let local = read_checked(
        "\
external-controller: 127.0.0.1:9090
secret: 'web-secret-token'
external-ui: './ui/panel'
external-controller-cors:
  allow-origins:
    - '*'
    - 'https://panel.example.com/'
    - 'ftp://bad.example'
rules:
  - MATCH,REJECT
",
    );
    let w = local.draft.web.as_ref().unwrap();
    assert_eq!(w.address, "127.0.0.1:9090".parse::<SocketAddr>().unwrap());
    assert!(!w.open);
    assert_eq!(w.token.reveal(), "web-secret-token");
    assert_eq!(w.folder, Some(PathBuf::from("sets/ui/panel")));
    assert_eq!(w.pages, vec![Box::<str>::from("https://panel.example.com")]);
    assert!(has_note(&local.notes, Level::Changed, "通配来源"));
    assert!(has_note(&local.notes, Level::Dropped, "跨域允许来源"));
    assert_no_secrets(&local.notes, &["web-secret-token"]);

    // 非本机地址 -> open = true；危险 external-ui 路径被拒。
    let remote = read_checked(
        "\
external-controller: ':9091'
secret: 'token-2'
external-ui: '../escape'
rules:
  - MATCH,REJECT
",
    );
    let w2 = remote.draft.web.as_ref().unwrap();
    assert_eq!(w2.address, "0.0.0.0:9091".parse::<SocketAddr>().unwrap());
    assert!(w2.open);
    assert!(w2.folder.is_none());
    assert!(has_note(&remote.notes, Level::Dropped, "控制面板的路径不在工作文件夹里"));

    // 写错控制地址 -> 不开并说明。
    let bad =
        read_checked("external-controller: 'bad-addr'\nsecret: 'tok'\nrules:\n  - MATCH,REJECT\n");
    assert!(bad.draft.web.is_none());
    assert!(has_note(&bad.notes, Level::Dropped, "网页控制接口地址"));
}

#[test]
fn ipv6_dns_listen_unsupported_sections_and_modes() {
    // 外层 ipv6 为假，dns.ipv6 为真 -> draft.names.ipv6 为假；dns.listen / tunnels / mesh / mitm 均有说明。
    let own = read_checked(
        "\
ipv6: false
dns:
  enable: true
  ipv6: true
  listen: 127.0.0.1:1053
  nameserver: [223.5.5.5]
hosts:
  'local.example': 127.0.0.1
tunnels:
  - tcp/127.0.0.1:6553/192.0.2.1:80
mesh:
  enable: true
  name: my-mesh
mitm:
  enable: true
mode: direct
",
    );
    assert!(!own.draft.names.ipv6);
    assert_eq!(own.draft.send, Send::All(Aim::Direct));
    assert!(own.draft.names.fixed.contains_key("local.example"));
    assert!(own.notes.iter().any(|n| n.place == Place::Names && &*n.name == "listen"));
    assert!(own.notes.iter().any(|n| &*n.name == "tunnels" && n.level == Level::Dropped));
    assert!(own.notes.iter().any(|n| &*n.name == "mesh" && n.level == Level::Dropped));
    assert!(own.notes.iter().any(|n| &*n.name == "mitm" && n.level == Level::Dropped));

    // 关闭状态的不支持段（enable: false / 空列表）不告警；写错的 ipv6 和 mode 有说明。
    let quiet = read_ok(
        "\
ipv6: 'not-a-bool'
mode: mystery
tunnels: []
mesh:
  enable: false
mitm:
  enable: false
rules:
  - MATCH,REJECT
",
    );
    assert!(!quiet.notes.iter().any(|n| matches!(&*n.name, "tunnels" | "mesh" | "mitm")));
    assert!(has_note(&quiet.notes, Level::Changed, "ipv6"));
    assert!(has_note(&quiet.notes, Level::Changed, "分流模式"));
    assert_eq!(quiet.draft.send, Send::Rules);
}

/// 有一条线路写坏了：只跳过它，组里跟着去掉，别的照用。
#[test]
fn only_the_bad_line_is_skipped() {
    let yaml = "
proxies:
  - {name: 好, type: socks5, server: a.example, port: 1, username: u, password: p}
  - {name: 行, type: ss, server: a.example, port: 1, cipher: aes-128-gcm, password: x}
  - {name: 坏, type: ss, server: b.example, port: 2, cipher: aes-128-gcm, password: x}
proxy-groups:
  - {name: 组, type: select, proxies: [坏, 行]}
  - {name: 全坏, type: select, proxies: [坏]}
rules: ['DOMAIN,x.example,坏', 'MATCH,组']
";
    let mut given = given();
    given.fits = Some(Arc::new(|line: &LineDraft| {
        (*line.server != *"b.example").then_some(()).ok_or_else(|| "原因在这里".into())
    }));
    let own = read(yaml.as_bytes(), &given).unwrap();
    assert!(own.draft.line.iter().all(|l| *l.server != *"b.example"));
    assert!(own.lines.iter().all(|l| &*l.name != "坏"));
    assert!(own.notes.iter().any(|n| &*n.name == "坏" && n.why.contains("原因在这里")));
    let plan = own.draft.clone().check().unwrap();
    assert!(!plan.lines.is_empty());
    let members = |name: &str| {
        let group = own.draft.group.iter().find(|g| &*g.name == name).unwrap();
        (group.picked.clone(), group.members.clone())
    };
    let one = Aim::Line("行".into());
    assert_eq!(members("组"), (Some(one.clone()), vec![one]));
    assert_eq!(own.draft.rule[0].to, Aim::Refuse, "指着坏线路的规则还在，变成拒绝");
    assert_eq!(members("全坏").1, vec![], "空着就是谁来都拒绝，不许变成直连");
}

/// 配置里设了总的账号密码，另外开的入口也要；它自己写了别的，就照它自己的，写空的也算。
#[test]
fn extra_doors_ask_for_the_shared_login() {
    let own = read_ok(
        "
authentication: ['总:密码']
mixed-port: 1000
listeners:
  - {name: 没写, type: mixed, port: 1001, listen: 0.0.0.0}
  - {name: 自己的, type: socks, port: 1002, users: [{username: 甲, password: 乙}]}
  - {name: 不要, type: http, port: 1003, users: []}
rules: ['MATCH,DIRECT']
",
    );
    let names =
        |at: usize| -> Vec<&str> { own.draft.listen[at].users.iter().map(|u| &*u.name).collect() };
    assert_eq!(names(0), ["总"]);
    assert_eq!(names(1), ["总"]);
    assert_eq!(names(2), ["甲"]);
    assert!(names(3).is_empty());
}
