This release closes several ways in which Mynthe could reveal what you asked it to hide. Please update, especially if you use a converted Clash configuration.

**Fixed leaks**

- **Hidden site names (ECH):** a line that asked for this was used without it, and nothing told you. The site name is now encrypted. Lines that cannot do it are skipped, and `convert` says so.
- **Rule sets** without a download line were downloaded directly. They now follow your rules. If the line named for the download does not exist, nothing is downloaded.
- **Name lookups:** if none of the DNS servers in your configuration could be used, for example because their line does not exist, Mynthe asked the system's DNS servers instead, where your network can see the names. Those lookups now fail.

**New**

- A line can go through another line first (`dialer-proxy` in Clash configurations).
- HTTP, SOCKS5 and direct lines.
- **Ping:** with the virtual network card on, a ping now gets a real answer. Before, every address answered at once. Destinations that go direct are really pinged. Through most lines, the answer takes as long as a real round trip on that line. Refused and impossible addresses do not answer.

**Better**

- One rule that Mynthe does not know no longer makes the whole configuration unusable.
- Rules for program names ignore upper and lower case.
- Lines with the same settings and different names are all kept.
- **Linux:** if another program removes the virtual network card, Mynthe notices and opens a new one. Before, it kept waiting.
- **macOS:** a virtual network card without an IPv6 address now works, and IPv6 is refused at once.
- **Windows:** with IPv6 off, programs switch to IPv4 at once instead of waiting a few seconds.
- **Windows:** if the system gives the card another name than the plan asks for, Mynthe stops and says so.

**Changed**

- Lists and rule sets that are links, or that sit in a linked folder inside the working folder, are no longer updated. Nothing outside the working folder gets written.
- Line lists with a path outside the working folder are skipped, and `convert` says so.

Taking over all traffic with the virtual network card is tested on Linux, Windows Server 2025 and macOS 26. A program that picks a network card itself can still go around it unless a firewall stops it. On a Mac, so can a name lookup sent straight to the router. Nobody outside the project has audited Mynthe yet.

**Which file:** `windows-x64` for Windows, `macos-arm64` for Macs with Apple silicon, `linux-x64` for most servers and PCs, `linux-arm64` for ARM machines. The Linux files need glibc 2.34 or newer, such as Debian 12 or Ubuntu 22.04.

**On a Mac,** the program is not signed with an Apple developer certificate. Run `xattr -d com.apple.quarantine mynthe` once in the unpacked folder before you start it.

---

这一版堵上了几处漏洞：你让 Mynthe 藏起来的东西，以前可能会露出去。请更新，用 Clash 配置转过来的更要更新。

**堵上的漏洞**

- **隐藏网站名（ECH）：** 线路写了要隐藏，以前没有照做，也不告诉你。现在网站名会加密。做不到的线路会跳过，`convert` 会说明。
- **规则集：** 没写从哪条线路下载的，以前直接去下载，现在照你的规则走。写明的线路不存在，就不下载。
- **查域名：** 配置里写的域名服务器一台都用不了时（比如指定的线路不存在），以前会换成系统自带的去查，你的网络就看得到你查了什么。现在这样的查询会失败。

**新增**

- 一条线路可以先经过另一条线路再连出去（Clash 配置里的 `dialer-proxy`）。
- HTTP、SOCKS5 和直连这三种线路。
- **ping：** 开着虚拟网卡时，`ping` 现在给真的结果，以前是哪里都立刻有回音。直连的地方真的去 ping；走线路的，大多按这条线路真的来回一趟要多久来回；规则拒绝的和不存在的地址不回。

**改进**

- 有一条认不出来的规则，不再让整份配置都用不了。
- 按程序名分流不分大小写。
- 设置一样、名字不同的线路都会留下。
- **Linux：** 虚拟网卡被别的程序删掉时，会发现并重新开一张，以前会一直等下去。
- **macOS：** 虚拟网卡没有 IPv6 地址也能用，去 IPv6 的连接立刻拒绝。
- **Windows：** 系统关掉 IPv6 时，程序会马上改走 IPv4，不用干等几秒。
- **Windows：** 系统给网卡起的名字和计划里写的不一样时，会停下并说明。

**有变化的**

- 工作文件夹里的名单、规则集，自己是链接或者放在链接文件夹里的，不再更新，免得写到外面去。
- 线路名单的路径在工作文件夹外面的会跳过，`convert` 会说明。

用虚拟网卡接管整台电脑，在 Linux、Windows Server 2025 和 macOS 26 上都测过。程序自己指定网卡时，没有防火墙拦着，仍能绕过去；在 Mac 上，直接问路由器的域名查询也能绕过去。还没有外面的人做过安全审计。

**下哪个：** Windows 用 `windows-x64`，苹果芯片的 Mac 用 `macos-arm64`，一般的服务器和电脑用 `linux-x64`，ARM 机器用 `linux-arm64`。Linux 版要 glibc 2.34 以上，比如 Debian 12 或 Ubuntu 22.04 起。

**在 Mac 上，** 程序没有用苹果开发者证书签名。解压后先在那个文件夹里运行一次 `xattr -d com.apple.quarantine mynthe`，再启动。
