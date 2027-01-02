# Mynthe

[English](README.md) | **普通话**

[![自动检查](https://github.com/Link2theWorld/mynthe/actions/workflows/check.yml/badge.svg)](https://github.com/Link2theWorld/mynthe/actions/workflows/check.yml) [![版本](https://img.shields.io/github/v/release/Link2theWorld/mynthe)](https://github.com/Link2theWorld/mynthe/releases) [![许可：MINTNC-1.0](https://img.shields.io/badge/License-MINTNC--1.0-10b981.svg)](./LICENSE)

Mynthe 是用 Rust 写的网络代理核心。占内存少，断线恢复快，走 TCP 时的握手和 Chrome 159 一致。

手上有 Clash 配置，转一下就能用。它可以在电脑上当客户端，在服务器上给自己的设备连，在家里当软路由，也能用 WireGuard 把几台设备连成一个网。

[介绍网页](https://link2theworld.github.io/mynthe/zh/) | [下载](https://github.com/Link2theWorld/mynthe/releases) | [讨论区](https://github.com/Link2theWorld/mynthe/discussions)

## 和 Concord、mihomo 对比

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/compare-zh-dark.svg">
  <img src="docs/compare-zh-light.svg" alt="九格柱状图，依次是 Mynthe、Concord、mihomo。刚启动时的内存（兆，VLESS）：11.7、21.8、47.1。一千条空闲连接的内存（兆，VLESS）：23.6、38.4、157。八个同时下载的最高内存（兆，VLESS）：14.3、26.1、50.4。八个同时下载的处理器（处理器用时，秒，VLESS）：0.23、0.50、0.27。八个同时下载的处理器（处理器用时，秒，Hysteria 2）：8.8、9.5、10.5。五百个小请求的处理器（处理器用时，秒，VLESS）：0.24、0.21、0.43。八个同时下载的用时（秒，VLESS）：1.85、1.98、1.84。线路忽然断了，多久恢复（秒，Hysteria 2）：2.5、30.0、30.0。丢包 3% 时上传 5 兆的用时（秒，WireGuard）：2.6、15.0、80.7。">
</picture>

开一千条连接，Mynthe 占 24 MB 内存，Concord 占 38 MB，mihomo 占 157 MB。Hysteria 2 线路突然断了，Mynthe 2.5 秒恢复，另外两个要 30 秒。丢包 3% 时用 WireGuard 上传 5 MB，Mynthe 用 2.6 秒，Concord 用 15 秒，mihomo 用 81 秒。

<details>
<summary><b>测试方法</b></summary>

三个核心在同一台 Linux 服务器（三核、8 GB 内存）上轮流连同样的官方服务端，每轮对调先后，取中位数。断线和丢包在容器里模拟，丢包那格的来回延迟是 150 毫秒。

[全部数字](e2e/results/2027-01-01.json) | [自己测一遍](e2e/README.md#端到端测试)

</details>

## 快速开始

1. [下载](https://github.com/Link2theWorld/mynthe/releases)你的系统用的文件，解压。Mac 上再运行一句 `xattr -d com.apple.quarantine mynthe`，系统才会放行。
2. 把 Clash 配置转过来，它会告诉你本机端口是哪个：

   ```bash
   ./mynthe convert config.yaml plan
   ```

3. 启动，让软件连这个端口：

   ```bash
   ./mynthe run plan/plan.toml
   ```

转出来的是一份 TOML 文件，也可以自己写。下面这份让一个网站走你的服务器，家里的网络直接连，其余的全部拒绝：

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

## 支持的协议

| 协议 | 客户端 | 服务端 |
|---|:---:|:---:|
| VLESS REALITY | ✓ | ✓ |
| Hysteria 2 | ✓ | ✓ |
| NaiveProxy | ✓ | ✓ |
| Shadowsocks 2022 | ✓ | ✓ |
| HTTP、SOCKS5 | ✓ | 本机和局域网 |
| Shadowsocks（旧加密方式） | ✓ | ✓ |
| VMess | ✓ | ✓ |
| Trojan | ✓ | ✓ |
| WireGuard | ✓ | ✓ |
| [2Simple](https://github.com/Link2theWorld/2simple) | ✓ | ✓ |

可以开虚拟网卡接管整台电脑，Linux 上还能做透明代理。线路可以一条套一条。规则能按域名、地址、国家、程序、端口和规则集来写。yacd、zashboard 这些 Clash 面板直接就能连。

## 更多用法

<details>
<summary><b>服务器、软路由、组网</b></summary>

Linux 版的下载包里有写好的例子：`server.toml`、`router.toml`、`mesh-hub.toml` 和 `mesh-home.toml`。系统推荐 Debian 13，照着[使用说明](standalone/GUIDE_zh.md)一步步来就行。

- **服务器：** 给自己的设备连。访客碰不到服务器本身和它的内网，除非你允许。
- **软路由：** 手机、电视什么都不用装。Mynthe 停了就断网，不会偷偷直连。
- **组网：** 设备之间能直连就直连，连不上的由你自己的服务器转，服务器看不到内容。

</details>

<details>
<summary><b>自己编译</b></summary>

需要 Rust 1.99、CMake 和 libclang，Windows 上还要 NASM 和 rustfmt。

```bash
cargo build --release --locked -p mynthe --features standalone
```

只当客户端用，去掉 `--features standalone`，程序更小。

</details>

## 反馈

有问题、有想法，来[讨论区](https://github.com/Link2theWorld/mynthe/discussions)聊。出错了填[反馈表](https://github.com/Link2theWorld/mynthe/issues/new?template=bug_report.yml)，安全漏洞走[私下报告](https://github.com/Link2theWorld/mynthe/security/advisories/new)。

## 许可

源码公开，许可是 [MINTNC-1.0](LICENSE)：个人和符合条件的公司可以使用、修改、出售，许可里列出的政府机构和公司不能用。[许可说明](https://link2theworld.github.io/mintnc/)

用到的第三方代码和它们的许可，见 [THIRD-PARTY-LICENSES.txt](THIRD-PARTY-LICENSES.txt)。
