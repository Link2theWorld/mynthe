The first public release of Mynthe, a network proxy core written in Rust.

- Connects with VLESS REALITY, Hysteria 2, NaiveProxy, Shadowsocks, VMess, Trojan, WireGuard and 2Simple
- Works as a server, a home router and a WireGuard mesh on Linux
- Turns an existing Clash configuration into a plan
- Refuses every connection that no rule covers

Nobody outside the project has audited it yet. Taking over all traffic with the virtual network card is tested on Linux only.

**Which file:** `windows-x64` for Windows, `macos-arm64` for Macs with Apple silicon, `linux-x64` for most servers and PCs, `linux-arm64` for ARM machines. The Linux files need glibc 2.34 or newer, such as Debian 12 or Ubuntu 22.04.

**On a Mac,** the program is not signed with an Apple developer certificate. Run `xattr -d com.apple.quarantine mynthe` once in the unpacked folder before you start it.

---

Mynthe 的第一个公开版本，用 Rust 写的网络代理核心。

- 能连 VLESS REALITY、Hysteria 2、NaiveProxy、Shadowsocks、VMess、Trojan、WireGuard 和 2Simple
- 在 Linux 上能当服务器、家里的软路由，也能用 WireGuard 组网
- 现有的 Clash 配置可以直接转成计划
- 没写规则的连接一律拒绝

还没有外面的人做过安全审计。用虚拟网卡接管整台电脑，只在 Linux 上测过。

**下哪个：** Windows 用 `windows-x64`，苹果芯片的 Mac 用 `macos-arm64`，一般的服务器和电脑用 `linux-x64`，ARM 机器用 `linux-arm64`。Linux 版要 glibc 2.34 以上，比如 Debian 12 或 Ubuntu 22.04 起。

**在 Mac 上，**程序没有用苹果开发者证书签名。解压后先在那个文件夹里运行一次 `xattr -d com.apple.quarantine mynthe`，再启动。
