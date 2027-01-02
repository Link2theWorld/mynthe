# Mynthe

[English](README.md) | **普通话**

[![自动检查](https://github.com/Link2theWorld/mynthe/actions/workflows/check.yml/badge.svg)](https://github.com/Link2theWorld/mynthe/actions/workflows/check.yml) [![版本](https://img.shields.io/github/v/release/Link2theWorld/mynthe)](https://github.com/Link2theWorld/mynthe/releases) [![许可：MINTNC-1.0](https://img.shields.io/badge/License-MINTNC--1.0-10b981.svg)](./LICENSE)

Mynthe 是用 Rust 写的网络代理核心。每条连接去哪里，照你写的规则走；没写到的，一律拒绝。一个程序就能当客户端、服务器、家里的软路由，也能用 WireGuard 组网。现有的 Clash 配置可以直接转过来用。

[介绍网页](https://link2theworld.github.io/mynthe/zh/) | [下载](https://github.com/Link2theWorld/mynthe/releases) | [讨论区](https://github.com/Link2theWorld/mynthe/discussions)

## 和 Concord、mihomo 对比

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/compare-zh-dark.svg">
  <img src="docs/compare-zh-light.svg" alt="九格柱状图，依次是 Mynthe、Concord、mihomo。刚启动时的内存（兆，VLESS）：11.7、21.8、47.1。一千条空闲连接的内存（兆，VLESS）：23.6、38.4、157。八个同时下载的最高内存（兆，VLESS）：14.3、26.1、50.4。八个同时下载的处理器（处理器用时，秒，VLESS）：0.23、0.50、0.27。八个同时下载的处理器（处理器用时，秒，Hysteria 2）：8.8、9.5、10.5。五百个小请求的处理器（处理器用时，秒，VLESS）：0.24、0.21、0.43。八个同时下载的用时（秒，VLESS）：1.85、1.98、1.84。线路忽然断了，多久恢复（秒，Hysteria 2）：2.5、30.0、30.0。丢包 3% 时上传 5 兆的用时（秒，WireGuard）：2.6、15.0、80.7。">
</picture>

刚启动时，Mynthe 占的内存约是 Concord 的一半、mihomo 的四分之一。Hysteria 2 的线路忽然断掉又没有通知时，Mynthe 2.5 秒就能打开新网页，另外两个要 30 秒。下载用时三个差不多。小请求很多时，Concord 用的处理器略少一点。

<details>
<summary><b>怎么量的</b></summary>

三个核心在同一台机器上轮流连同样的官方服务端，每一轮先后对调。机器是一台三核、8 GB 内存的虚拟服务器，系统是 Linux，量的时候还跑着平常的服务。处理器只算核心自己用的。

- **都在一台机器里量，不等于上网的速度。** 看的是每个核心要干多少活。
- **断线那一格**也是在容器里量的：防火墙把已经开着的连接的包全部丢掉，再每秒开一个新网页。走 VLESS 时三个都不用等，因为每个网页各开一条连接。
- **丢包那一格**是在来回 150 毫秒的容器里量的。同样的路上，下载 5 兆三个差不多：97、100、93 秒。
- **NaiveProxy** 没画进去，因为 mihomo 只认公开签发的证书，连不上测试用的服务端。

[全部数字](e2e/results/2027-01-01.json)和[重做一遍的办法](e2e/README.md#端到端测试)都在仓库里。

</details>

## 快速开始

1. [下载](https://github.com/Link2theWorld/mynthe/releases)你的系统用的文件，解压。Mac 版还没有签名，要在那个文件夹里再运行一句 `xattr -d com.apple.quarantine mynthe`。
2. 把 Clash 配置转成 Mynthe 的计划，要用的规则集会一起存好。

   ```bash
   ./mynthe convert config.yaml plan
   ```

3. 运行。

   ```bash
   ./mynthe run plan/plan.toml
   ```

不支持的线路和规则会跳过，转换时会说明是哪几条。

计划是一份不长的 TOML 文件。下面这份的意思是：一个网站走你的服务器，家里的网络直接连，别的都拒绝。

```toml
format = 2

[[listen]]
name = "本机"
address = "127.0.0.1:7890"

[[rule]]
when = { address = ["192.168.0.0/16"] }
to = "direct"

[[rule]]
when = { suffix = ["example.com"] }
to = { line = "服务器" }

[[line]]
name = "服务器"
kind = "hy2"
server = "vpn.example.com"
port = 443
[line.settings]
password = "你的密码"
sni = "vpn.example.com"
```

## 支持哪些协议

| 协议 | 连出去 | 给别人连 |
|---|---|---|
| VLESS（带 REALITY） | 支持 | 支持 |
| Hysteria 2 | 支持 | 支持 |
| NaiveProxy | 支持 | 支持 |
| Shadowsocks 2022 | 支持 | 支持 |
| Shadowsocks 旧的加密方式 | 支持 | 不支持 |
| VMess、Trojan、WireGuard、[2Simple](https://github.com/Link2theWorld/2simple) | 支持 | 不支持 |
| HTTP、SOCKS5 | 支持 | 自己的电脑和局域网可以连 |

软件可以走 HTTP、SOCKS5、虚拟网卡进来，Linux 上还能当透明代理。一条线路可以先经过另一条线路再连出去。规则可以按域名、地址、国家、程序、端口和规则集来写。yacd、zashboard 这类 Clash 面板可以直接连上。

## 更多

<details>
<summary><b>当服务器、软路由，或者组网</b></summary>

Linux 版的下载包里有现成的例子：`server.toml`、`router.toml`、`mesh-hub.toml` 和 `mesh-home.toml`。[使用说明](standalone/GUIDE_zh.md)一步步讲怎么用，在 Debian 13 上测过。

- **当服务器。** 不特别允许，访客碰不到服务器自己和它的内网。
- **当软路由。** 手机、电视不用装软件。Mynthe 停了，它们只会断网，不会变成直接连。
- **组网。** 设备之间能直接连就直接连，不能的由你自己的服务器转，服务器看不到内容。

</details>

<details>
<summary><b>自己编译</b></summary>

要有 Rust 1.99、CMake 和 libclang，Windows 上还要 NASM 和 rustfmt。

```bash
cargo build --release --locked -p mynthe --features standalone
```

不要当服务器和组网的部分，就去掉 `--features standalone`，程序更小。

</details>

<details>
<summary><b>目前的不足</b></summary>

- 还没有外面的人做过安全审计。
- 用虚拟网卡接管整台电脑，在 Linux、Windows Server 2025 和 macOS 26 上都测过。程序自己指定网卡时，没有防火墙拦着，仍能绕过去；在 Mac 上，直接问路由器的域名查询也能绕过去。
- 当软路由时不传 `ping`。
- 不支持 TUIC、AnyTLS、SSR、Snell、shadow-tls 插件和解密 HTTPS。

</details>

## 求助和反馈

不会用、想要新功能，到[讨论区](https://github.com/Link2theWorld/mynthe/discussions)说。出错了填[反馈表](https://github.com/Link2theWorld/mynthe/issues/new?template=bug_report.yml)，发现漏洞请[私下报告](https://github.com/Link2theWorld/mynthe/security/advisories/new)。

## 许可

Mynthe 用 [MINTNC-1.0](LICENSE) 发布。源码是公开的，但这不是开源许可：个人和符合条件的公司可以使用、修改、出售，许可里列出的政府机构和公司不能用。[许可说明](https://link2theworld.github.io/mintnc/)

里面用到的零件各有自己的许可，列在 [THIRD-PARTY-LICENSES.txt](THIRD-PARTY-LICENSES.txt)。
