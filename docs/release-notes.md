Please update if you share the proxy port with other devices: a port opened to your network without a password now only answers this computer. If you run Mynthe as a router, also replace `mynthe.service` and `router.sh`, so that home devices can `ping`.

**Fixed**

- **Shared ports need a password.** A port open to other devices without a user and password could be used by anyone on the same network. It now accepts only this computer, and Mynthe says why. Add `users` to let other devices in.
- **A change that fails keeps the old configuration.** If a new port is taken or the virtual network card cannot be opened, the old configuration keeps running and open connections stay open.
- **Fake addresses** no longer include the address of the virtual network card, so the first site you open works even when both use the same range.
- **Ports written as `[::]`** accept IPv4 and IPv6 on every system. On Windows they took only IPv6, and elsewhere SOCKS5 UDP failed for programs that connected over IPv4.
- An encrypted subscription that cannot be read is now reported as an error.

**New**

- **Five more server entries:** WireGuard for the ordinary WireGuard apps, Trojan, VMess, 2Simple, and Shadowsocks with `aes-128-gcm`, `aes-256-gcm` or `chacha20-ietf-poly1305`. `examples/server.toml` shows how to write each kind, and `mynthe keys` says which keys and passwords fit.
- **`ping` from home devices** works through the router. Addresses your rules send direct are really pinged. Over a line, the answer takes as long as a round trip on that line.
- **NaiveProxy over QUIC:** write `quic = true`, or use a `naive+quic://` link.
- **Encrypted name lookups over QUIC:** `h3://` and `quic://` servers.
- HTTP and SOCKS5 lines can be imported from share links.
- **Automatic groups** test their lines at start, and one line can be fixed from the dashboard or with `picked`.
- Subscriptions encrypted with age can be opened with a key or a passphrase.
- The connection list shows traffic per line while a connection is open, and how long each step took.
- Line lists show how much data is left and when they expire.
- `mynthe --version`.

**Changed**

- Every error has a fixed code, so other programs can show it in their own words.

**Which file:** `windows-x64` for Windows, `macos-arm64` for Macs with Apple silicon, `linux-x64` for most servers and PCs, `linux-arm64` for ARM machines. The Linux files need glibc 2.34 or newer, such as Debian 12 or Ubuntu 22.04.

**On a Mac,** run `xattr -d com.apple.quarantine mynthe` once in the unpacked folder so that the system lets it start.

---

把代理端口开给别的设备用的，请更新：没设密码的端口，现在只有这台电脑自己能连。当软路由用的，把 `mynthe.service` 和 `router.sh` 也一起换成新的，家里设备才能 `ping` 外面。

**修好的**

- **共享端口要有密码。** 以前开给别的设备用、又没写账号密码的端口，同一个网络里谁都能用。现在只有本机能连，并说明原因。写上 `users`，别的设备就能连了。
- **换配置没换成，旧的接着用。** 新端口被占着、虚拟网卡开不了的时候，旧配置照常跑，正在用的连接不断。
- **假地址** 不再用到虚拟网卡自己的地址。两边写成同一段时，打开的第一个网站也正常了。
- **写成 `[::]` 的端口**，在哪个系统上都是 IPv4、IPv6 两种都收。以前在 Windows 上只收 IPv6；在别的系统上，用 IPv4 连上来的程序走不了 SOCKS5 的 UDP。
- 加密的订阅解不开时，会当成错误报出来。

**新增**

- **服务端多了五种：** WireGuard（手机、电脑用现成的 WireGuard 就能连）、Trojan、VMess、2Simple，还有用 `aes-128-gcm`、`aes-256-gcm`、`chacha20-ietf-poly1305` 加密的 Shadowsocks。每种怎么写看 `examples/server.toml`，哪把钥匙、哪个密码给谁用，`mynthe keys` 会说明。
- **软路由后面的设备能 `ping` 了：** 规则让直连的真的去 ping；走线路的，回音的快慢就是这条线路来回一趟的时间。
- **NaiveProxy 走 QUIC：** 写 `quic = true`，或者用 `naive+quic://` 链接。
- **走 QUIC 的加密域名查询：** `h3://` 和 `quic://` 两种服务器。
- HTTP、SOCKS5 线路的分享链接能导入。
- **自动挑线路的组** 一启动就测一遍；能在面板里或者用 `picked` 固定用其中一条。
- 用 age 加密的订阅，给钥匙或口令就能打开。
- 连接还开着时，就能看到每条线路用了多少流量、每一步花了多久。
- 线路名单会说明还剩多少流量、什么时候到期。
- `mynthe --version`。

**有变化的**

- 每种出错都有固定的代码，别的程序可以换成自己的话来说。

**下哪个：** Windows 用 `windows-x64`，苹果芯片的 Mac 用 `macos-arm64`，一般的服务器和电脑用 `linux-x64`，ARM 机器用 `linux-arm64`。Linux 版要 glibc 2.34 以上，比如 Debian 12 或 Ubuntu 22.04 起。

**在 Mac 上，** 解压后先在那个文件夹里运行一次 `xattr -d com.apple.quarantine mynthe`，系统才会放行。
