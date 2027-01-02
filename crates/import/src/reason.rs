//! 每条说明为什么，给程序认的代码。
//!
//! 管：把 `Note::why` 那句话对到一个不变的代码。界面照代码写自己的话、别的语言。
//! 不管：出了哪种事（丢了一条线路、改了一个组……），那在 `code.rs`。
//!
//! 代码定了就不改。话可以改，两边一起改：漏了的，测试会指出来。

/// 代码，和归它管的几句话。`{}` 是话里会变的部分。
const REASONS: &[(&str, &[&str])] = &[
    // 线路。
    (
        "entry_malformed",
        &[
            "线路条目不是键值表，已跳过",
            "SIP008 节点条目不是对象",
            "线路配置不对",
            "线路配置嵌套过深",
        ],
    ),
    ("protocol_missing", &["线路缺少协议类型，已跳过"]),
    ("protocol_unsupported", &["不支持 {} 协议", "不支持该线路协议", "不支持旧版 {} 协议"]),
    ("server_missing", &["缺少服务器地址", "Hysteria2 缺少服务器"]),
    ("server_invalid", &["服务器地址格式不对"]),
    ("port_invalid", &["端口不对", "Hysteria2 缺少端口", "Hysteria2 的端口范围格式不对"]),
    ("id_missing", &["VLESS 缺少 uuid", "VMess 缺少 uuid"]),
    ("id_invalid", &["VLESS 的 uuid 格式不对", "VMess 的 uuid 格式不对"]),
    (
        "password_missing",
        &[
            "Trojan 缺少密码",
            "Hysteria2 缺少密码",
            "Naive 缺少密码",
            "2Simple 缺少密码",
            "SS 缺少密码",
        ],
    ),
    ("username_missing", &["Naive 缺少用户名"]),
    ("cipher_missing", &["SS 缺少加密方式", "缺少加密方式"]),
    (
        "cipher_unsupported",
        &[
            "不支持该 VMess 加密方式",
            "不支持已淘汰或不安全的 Shadowsocks 加密方式",
            "Shadowsocks 不允许在没有外层 TLS 插件时关闭加密",
        ],
    ),
    ("vless_encryption_unsupported", &["不支持非空的 VLESS 加密参数"]),
    ("vmess_legacy", &["VMess 的 alterId 不为 0，属于已经淘汰、不安全的旧写法"]),
    (
        "flow_unsupported",
        &[
            "不支持该 VLESS 流控方式（只支持 xtls-rprx-vision）",
            "xtls-rprx-vision 不能与额外的传输方式同时使用",
        ],
    ),
    ("flow_rewritten", &["flow 里的 -udp443 后缀已改写为标准 xtls-rprx-vision"]),
    (
        "transport_unsupported",
        &["不支持这种传输方式", "不支持这种伪装头类型", "请求头的内容读不懂"],
    ),
    ("tls_required", &["Trojan 必须启用加密"]),
    ("tls_unsupported", &["不支持这种加密层类型"]),
    ("tls_invalid", &["tls 写得读不懂，已跳过"]),
    ("trojan_inner_cipher_unsupported", &["暂不支持 Trojan-Go 内层 Shadowsocks 加密"]),
    ("certificate_pin_invalid", &["证书指纹格式不对"]),
    (
        "certificate_unverifiable",
        &[
            "缺少可核对的服务器域名",
            "订阅要求不核对证书，又没有提供可核对的域名或证书指纹，已跳过",
            "2Simple 只能用正式证书，不能跳过核对，也不能写证书指纹",
        ],
    ),
    ("sni_missing", &["2Simple 需要写证书上的域名（sni）"]),
    ("sni_invalid", &["网站名（sni）写得不对，已跳过"]),
    (
        "reality_key_invalid",
        &[
            "REALITY 缺少 public-key",
            "REALITY 的 public-key 格式不对",
            "REALITY 的 short-id 格式不对",
            "reality-opts 写得读不懂，已跳过",
        ],
    ),
    ("ech_unsupported", &["要求隐藏网站名（ech），这种线路还做不到，已跳过"]),
    ("ech_invalid", &["隐藏网站名（ech-opts）写得读不懂，已跳过"]),
    ("ech_key_invalid", &["隐藏网站名用的公钥（ech）读不懂"]),
    ("ech_name_missing", &["要求隐藏网站名（ech），可是没有网站名可查，已跳过"]),
    (
        "obfs_invalid",
        &["Hysteria2 只支持 salamander 混淆", "Hysteria2 启用了 salamander 混淆但缺少混淆密码"],
    ),
    (
        "ss_plugin_unsupported",
        &[
            "不支持这种 Shadowsocks 插件",
            "obfs 插件只支持 http 或 tls 模式",
            "v2ray-plugin 只支持 websocket 模式",
        ],
    ),
    (
        "ss_plugin_invalid",
        &[
            "Shadowsocks 插件参数不对",
            "v2ray-plugin 的 {} 必须是键值表",
            "v2ray-plugin 的 {} 必须是布尔值",
            "v2ray-plugin 的 {} 参数不对",
            "v2ray-plugin 的 {} 格式不对",
            "v2ray-plugin 的升级开关必须是布尔值",
            "v2ray-plugin 的升级开关参数不对",
        ],
    ),
    (
        "wireguard_key_invalid",
        &[
            "WireGuard 缺少私钥",
            "WireGuard 私钥格式不对",
            "WireGuard 缺少对端公钥",
            "WireGuard 对端公钥格式不对",
            "WireGuard 预共享密钥格式不对",
        ],
    ),
    ("wireguard_peer_missing", &["WireGuard 缺少对端信息", "WireGuard 至少需要一个对端"]),
    (
        "wireguard_address_invalid",
        &[
            "WireGuard 本机隧道地址格式不对",
            "WireGuard 缺少本机隧道地址",
            "WireGuard allowed-ips 格式不对",
            "WireGuard 对端地址格式不对",
        ],
    ),
    (
        "wireguard_reserved_invalid",
        &[
            "WireGuard reserved 数值不对",
            "WireGuard reserved 必须是 3 个字节",
            "WireGuard reserved 编码不对",
        ],
    ),
    (
        "direct_option_unsupported",
        &[
            "直连线路指定了网卡（interface-name、routing-mark），暂不支持",
            "直连线路不能再先走别的线路（dialer-proxy）",
        ],
    ),
    ("direct_udp_ignored", &["直连线路写的 udp: false 不起作用，和普通直连一样"]),
    ("via_missing", &["要先走的线路（dialer-proxy）不存在，这条用不了"]),
    ("via_invalid", &["先走哪条线路（dialer-proxy）写得读不懂，已跳过"]),
    ("interface_unsupported", &["{}指定了网卡（interface-name、routing-mark），暂不支持，已跳过"]),
    (
        "key_unknown",
        &[
            "不认识 {} 这一项，它像是要改走法或者隐藏网站名，已跳过",
            "有一项不认识，它像是要改走法或者隐藏网站名，已跳过",
            "链接里有一项像是要改走法，可是不认识，已跳过",
        ],
    ),
    ("settings_invalid", &["写得不对，已跳过：{}"]),
    ("fingerprint_fixed", &["握手固定模拟 Chrome，已忽略{}浏览器指纹{}"]),
    ("udp_paired", &["Naive 线路不能传数据报，已自动改用同服务器的 Hysteria2 线路传数据报"]),
    ("link_too_long", &["单条分享链接过长，已跳过"]),
    ("link_invalid", &["分享链接格式不对或缺少必要字段，已跳过"]),
    ("link_unknown", &["认不出这条分享链接的格式，已跳过"]),
    // 线路组。
    ("group_malformed", &["线路组条目不是键值表，已跳过", "线路组缺少名字，已跳过"]),
    (
        "group_type_unsupported",
        &["暂不支持链式线路组（relay），已跳过", "不支持该线路组类型，已跳过"],
    ),
    ("group_only_direct", &["里面的线路都用不了，只剩直连；为了不漏出真实地址，改成了拒绝"]),
    ("group_renamed", &["线路组名字重复，已自动加上序号"]),
    ("group_strategy_unsupported", &["不认识的负载均衡策略，已改用按网站固定分配"]),
    ("group_list_missing", &["引用了不存在的线路提供者，已忽略"]),
    ("group_member_unsupported", &["去掉了不支持的内置成员（PASS/COMPATIBLE）"]),
    ("group_member_missing", &[crate::MEMBER_LOST]),
    ("group_cycle", &["线路组互相引用形成了环，已去掉造成环的成员"]),
    ("group_too_deep", &["线路组嵌套超过上限，已去掉过深的成员"]),
    ("group_fallback_fixed", &["组空了时我们一律拒绝，已忽略配置里写的兜底方式，改为 REJECT"]),
    // 规则。
    (
        "rule_malformed",
        &[
            "{}不是有效文字，已跳过{}",
            "{}规则为空，已跳过{}",
            "{}规则字段不全，已跳过{}",
            "{}缺少去处，已跳过{}",
            "{}SUB-RULE 写法不完整，已跳过{}",
        ],
    ),
    ("rule_too_deep", &["{}子规则嵌套过深，已跳过{}"]),
    ("sub_rule_missing", &["{}SUB-RULE 指向的子规则集不存在，已跳过{}"]),
    ("rule_pass", &["{}写着跳过（PASS），接着看后面的"]),
    ("rule_target_missing", &["{}指向的线路或线路组用不了，改成了拒绝"]),
    ("rule_unknown_ignored", &["{}的类型或内容认不出来：当作没有这一条"]),
    (
        "rule_unknown_guarded",
        &["{}的类型或内容认不出来：它可能管到的连接，后面的规则要是说直连，会改成拒绝"],
    ),
    (
        "no_final_rule",
        &[
            "订阅里没有兜底规则（MATCH），没写到的流量会被拒绝",
            "配置里没有兜底规则（MATCH），没写到的流量会被拒绝",
        ],
    ),
    (
        "mode_unsupported",
        &[
            "不支持这种分流模式，已改为按规则走",
            "订阅设为全局模式但没有名叫 GLOBAL 的线路组，已改为按规则走",
        ],
    ),
    // 规则集和线路名单。
    (
        "set_malformed",
        &[
            "规则集名字为空或重复，已跳过",
            "规则集条目不是键值表，已跳过",
            "inline 规则集缺少 payload，已跳过",
        ],
    ),
    (
        "set_type_unsupported",
        &[
            "规则集的 behavior 缺失或不支持，已跳过",
            "不支持的规则集文件格式，已跳过",
            "不支持的规则集类型，已跳过",
            "不支持这种规则集种类",
        ],
    ),
    ("set_way_missing", &[crate::code::SET_WAY]),
    (
        "list_malformed",
        &[
            "线路名单配置不是键值表，已跳过",
            "线路提供者配置不是键值表，已跳过",
            "线路名单的 override 不是键值表，已跳过",
        ],
    ),
    ("list_type_unsupported", &["不支持的线路名单类型，已跳过", "不支持的线路提供者类型，已跳过"]),
    ("list_way_missing", &[crate::code::LIST_WAY]),
    (
        "list_header_invalid",
        &[
            "线路名单的 header 不是键值表，已跳过",
            "线路名单请求头名字不合法，已跳过",
            "线路名单请求头的值格式不对，已跳过",
            "线路名单请求头包含控制字符，已跳过",
        ],
    ),
    (
        "list_content_invalid",
        &["线路提供者内容超过 32 MB 上限，已跳过", "线路提供者内容不是合法 UTF-8，已跳过"],
    ),
    ("list_local_file", &["本模块不直接读磁盘上的本地线路文件，该提供者暂为空"]),
    (
        "filter_invalid",
        &[
            "filter 读不懂，这里一条线路都不放",
            "exclude-filter 读不懂，这里一条线路都不放",
            "筛选表达式语法不对",
        ],
    ),
    ("filter_too_complex", &["筛选表达式过长", "筛选表达式太复杂，超过大小上限"]),
    ("filter_lookaround_unsupported", &["筛选表达式包含不支持的环视写法"]),
    (
        "url_invalid",
        &[
            "http 规则集缺少网址，已跳过",
            "http 规则集网址协议不对，已跳过",
            "http 类型线路名单缺少网址，已跳过",
            "线路名单的网址不是 http/https，已跳过",
            "线路提供者的网址不是 http/https，已跳过",
            "http 类型线路提供者缺少网址，已跳过",
        ],
    ),
    (
        "path_not_allowed",
        &[
            "file 规则集缺少路径，已跳过",
            "file 类型线路名单缺少路径，已跳过",
            "{}的路径不在工作文件夹里，或者写了 ..，已跳过",
            "控制面板路径格式不对，已跳过",
        ],
    ),
    // 查域名。
    ("resolver_certificate_checked", &[crate::code::RESOLVER_CERTIFICATE]),
    ("resolver_way_missing", &[crate::code::RESOLVER_WAY]),
    ("resolver_unsupported", &["暂不支持 rcode 类型的解析服务器，已跳过"]),
    (
        "prefer_http3_ignored",
        &["prefer-h3 只是优先用 HTTP/3，已忽略，照样用 HTTP/2 去问；一定要用的话写成 h3://"],
    ),
    (
        "resolver_invalid",
        &[
            "default-nameserver 只允许填写 IP 地址，已跳过非 IP 或格式不对的服务器",
            "解析服务器地址格式不对或协议暂不支持，已跳过",
        ],
    ),
    (
        "resolver_key_unknown",
        &["dns 里不认识 {} 这一项，没有照它做", "dns 里有一项不认识，没有照它做"],
    ),
    ("resolver_none_left", &["去掉不支持或无效的解析服务器后，该项已经没有可用服务器"]),
    ("resolver_set_missing", &["解析分流引用了不存在的规则集，已跳过该项"]),
    ("fake_ip_filter_partial", &["暂不完整支持 rule 模式的假地址过滤，已按黑名单模式尽量转换"]),
    (
        "hosts_invalid",
        &["hosts 条目值不是有效地址或域名，已跳过", "hosts 条目里没有合法的地址或域名，已跳过"],
    ),
    (
        "dns_listen_ignored",
        &["不支持单独开 DNS 监听端口（dns.listen），我们截下所有域名查询，不需要另开口子"],
    ),
    // 本机口子和网卡。
    ("managed_by_app", &["本机端口、tun、sniffer、控制接口和密码等设置由软件自行管理，已忽略"]),
    ("lan_needs_login", &[crate::own::LAN_NEEDS_LOGIN]),
    ("skip_auth_ignored", &["不支持免口令网段（skip-auth-prefixes），所有连接照样需要口令"]),
    (
        "port_or_address_invalid",
        &[
            "端口写得不对，已跳过",
            "入口端口缺失或不对，已跳过",
            "入口监听地址写得不对，已跳过",
            "allow-lan 写得不对，已按仅限本机处理",
            "bind-address 写得不对，已改回仅听本机地址",
            "网页控制接口地址写得不对，已跳过",
        ],
    ),
    ("door_duplicate", &["和前面的本机口子地址重复，已跳过"]),
    (
        "login_invalid",
        &[
            "authentication 格式不对，为避免无口令开放已跳过默认口子",
            "登录口令全部写得不对，为避免无口令开放已跳过默认口子",
            "登录口令格式不对（需要 名字:口令），已跳过",
            "登录口令的名字或密码为空，已跳过",
            "总的登录口令全部写得不对，为避免无口令开放已跳过该入口",
            "入口 users 格式不对，已跳过该入口",
            "入口 users 里有缺少用户名或口令的项，已跳过",
            "入口口令格式不对，已跳过该入口",
            "入口声明了登录口令但全部无效，为避免无口令开放已跳过该入口",
        ],
    ),
    ("door_malformed", &["listeners 不是列表，已跳过", "额外入口条目不是键值表，已跳过"]),
    ("door_type_unsupported", &["不支持 {} 类型的入口，已跳过", "入口类型缺失或不支持，已跳过"]),
    (
        "door_name_needed",
        &[
            "和前面指定了子规则的入口同名，分不清是从哪个进来的，已跳过",
            "入口指定了子规则，就得有一个不重复的名字，已跳过",
        ],
    ),
    ("door_way_unsupported", &["入口单独指定了出口或子规则，这样转换带不过去，已跳过"]),
    (
        "door_way_missing",
        &[
            "入口指定的线路或线路组用不了，从这里进来的都会拒绝",
            "入口指定的子规则不存在，从这里进来的都会拒绝",
        ],
    ),
    (
        "sniffer_invalid",
        &[
            "sniffer 配置不是键值表，已跳过",
            "sniff 不是键值表，已改用默认端口",
            "嗅探端口列表格式不对，已跳过",
            "嗅探端口格式不对，已跳过",
        ],
    ),
    (
        "card_filter_unsupported",
        &["暂不支持虚拟网卡按程序或按网卡筛选（include-/exclude-），已忽略"],
    ),
    (
        "card_name_invalid",
        &[
            "虚拟网卡名字格式不对，已改由系统自动命名",
            "虚拟网卡名字包含不支持的字符或过长，已改由系统自动命名",
        ],
    ),
    (
        "card_address_moved",
        &["虚拟网卡地址与假地址段重叠，已改用不重叠的网卡地址以免首条假地址撞上本机网卡地址"],
    ),
    (
        "card_setting_invalid",
        &[
            "tun 配置不是键值表，已跳过",
            "虚拟网卡{}格式不对，已跳过",
            "虚拟网卡 MTU 不合规或过小，已改用默认值",
            "auto-route 写得不对，已按自动设路由处理",
            "dns-hijack 格式不对，已关闭 53 端口劫持",
        ],
    ),
    ("controller_needs_secret", &["网页控制接口没有设置口令，出于安全已关闭"]),
    (
        "controller_origin_invalid",
        &[
            "跨域配置不是键值表，已跳过",
            "allow-origins 格式不对，已跳过",
            "出于安全不允许通配来源（*），已跳过；请填写具体网页地址",
            "跨域允许来源格式不对，已跳过",
        ],
    ),
    (
        "feature_unsupported",
        &[
            "暂不支持隧道转发（tunnels），已跳过",
            "暂不支持这种写法的组网配置（mesh），已跳过",
            "暂不支持中间人抓包（mitm），已跳过",
        ],
    ),
    ("ipv6_invalid", &["ipv6 写得不对，已按关闭处理"]),
];

/// 这句话是不是这个样子。`{}` 可以是任何字，也可以没有。
fn fits(text: &str, like: &str) -> bool {
    let Some((head, mut like)) = like.split_once("{}") else { return text == like };
    let Some(mut rest) = text.strip_prefix(head) else { return false };
    while let Some((part, more)) = like.split_once("{}") {
        let Some((_, after)) = rest.split_once(part) else { return false };
        (rest, like) = (after, more);
    }
    rest.ends_with(like)
}

/// 为什么，固定的代码。
pub fn reason(why: &str) -> &'static str {
    find(why).unwrap_or("other")
}

/// 找不到的回 `None`：说明哪里多了一句话，这张表没跟上。
fn find(why: &str) -> Option<&'static str> {
    REASONS.iter().find(|(_, texts)| texts.iter().any(|t| fits(why, t))).map(|(code, _)| *code)
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    #[test]
    fn changing_parts_do_not_matter() {
        for (text, code) in [
            ("不支持 snell 协议", "protocol_unsupported"),
            ("v2ray-plugin 的 mux 参数不对", "ss_plugin_invalid"),
            (
                "第 3 条规则规则为空，已跳过；本来要走线路的流量可能会按后面的规则走",
                "rule_malformed",
            ),
            ("入口 家 的子规则里有一条指向的线路或线路组用不了，改成了拒绝", "rule_target_missing"),
        ] {
            assert_eq!(find(text), Some(code), "{text}");
        }
        assert_eq!((find("没有这句"), reason("没有这句")), (None, "other"));
    }

    #[test]
    fn a_code_is_written_once() {
        let mut codes: Vec<_> = REASONS.iter().map(|(code, _)| *code).collect();
        codes.sort_unstable();
        let all = codes.len();
        codes.dedup();
        assert_eq!(codes.len(), all);
    }

    /// 源码里每一句说明都要有代码，新加一句忘了写进表里，这里就不过。
    #[test]
    fn every_sentence_has_a_code() {
        /// 不是说明的：起名字用的、拼成一句话的零件、别处另有代码的出错。
        const OTHERS: &[&str] = &[
            "未命名",
            "线路",
            "标量键",
            "YAML 或 JSON 值",
            "第 {at} 条规则",
            "入口 {name} 的子规则里有一条",
            "当作没有这一条",
            "它可能管到的连接，后面的规则要是说直连，会改成拒绝",
            "内容太大",
            "认不出这是哪种订阅",
            "读不懂，出错位置：第 {line} 行",
            "里面一条能用的线路都没有",
            "不支持：{0}",
            "第 ",
            " 条规则",
            "{at}的类型或内容认不出来：{then}",
            "{at}{reason}，已跳过；本来要走线路的流量可能会按后面的规则走",
            "{at}{reason}，已跳过",
            "mrs 规则集解包需要由 route 处理",
        ];
        let mut bare = Vec::new();
        let mut folders = vec![Path::new(env!("CARGO_MANIFEST_DIR")).join("src")];
        while let Some(folder) = folders.pop() {
            for entry in std::fs::read_dir(folder).unwrap() {
                let at = entry.unwrap().path();
                let name = at.file_name().unwrap().to_string_lossy().into_owned();
                if at.is_dir() && name != "tests" {
                    folders.push(at);
                } else if name.ends_with(".rs") && !matches!(&*name, "tests.rs" | "reason.rs") {
                    sentences(&std::fs::read_to_string(&at).unwrap(), &mut bare);
                }
            }
        }
        assert!(bare.len() > 200, "{}", bare.len());
        bare.retain(|text| {
            // 规则的那几句外面还要包一层。
            let wrapped = format!("{text}，已跳过");
            !OTHERS.contains(&&**text) && find(text).or_else(|| find(&wrapped)).is_none()
        });
        assert!(bare.is_empty(), "{bare:#?}");
    }

    /// 一份源码里引号中有汉字的那些，不算注释和测试。
    fn sentences(source: &str, out: &mut Vec<String>) {
        let source = source.split("#[cfg(test)]\nmod ").next().unwrap();
        for line in source.lines().filter(|l| !l.trim_start().starts_with("//")) {
            let quoted = line.split('"').skip(1).step_by(2);
            let chinese = |t: &&str| t.chars().any(|c| ('一'..='龥').contains(&c));
            out.extend(quoted.filter(chinese).map(str::to_owned));
        }
    }
}
