This release fixes taking over all traffic with the virtual network card on Windows and macOS. If you use it on either, please update.

- **macOS:** Mynthe can reach the internet again while the card is on. Before, its own connections failed with "Network is unreachable".
- **Windows:** Mynthe starts again after it was killed. Before, it said that the name of the card was taken.
- **Windows:** programs look up names only through Mynthe while the card is on. Before, Windows also asked the DNS server of the real network card. A program that asks the router on your local network directly now gets no answer.
- **Windows:** changing the card's settings while it is on no longer leaves you without a card.
- **Windows:** the computer's name, which Windows announces on every card, is no longer passed on.
- **All systems:** a card without a name in the plan is now called `tun0` on Linux and `Ethernet 2` on Windows, or the next free number. If a script of yours looks for a card called `mynthe`, write that name under `[tun]`.

Taking over all traffic with the virtual network card is tested on Linux, Windows Server 2025 and macOS 26. A program that picks a network card itself can still go around it unless a firewall stops it. On a Mac, so can a name lookup sent straight to the router. Nobody outside the project has audited Mynthe yet.

**Which file:** `windows-x64` for Windows, `macos-arm64` for Macs with Apple silicon, `linux-x64` for most servers and PCs, `linux-arm64` for ARM machines. The Linux files need glibc 2.34 or newer, such as Debian 12 or Ubuntu 22.04.

**On a Mac,** the program is not signed with an Apple developer certificate. Run `xattr -d com.apple.quarantine mynthe` once in the unpacked folder before you start it.

---

这一版修好了在 Windows 和 macOS 上用虚拟网卡接管整台电脑的毛病。在这两个系统上用它的，请更新。

- **macOS：** 开着网卡时，Mynthe 自己又能连上外面了。以前它往外连都会失败，报 “Network is unreachable”。
- **Windows：** 被强行结束以后能再启动。以前会说网卡的名字已经有人用了。
- **Windows：** 开着网卡时，程序查域名只问 Mynthe。以前 Windows 还会同时去问真网卡的域名服务器。程序直接去问局域网里的路由器，现在得不到回答。
- **Windows：** 开着网卡时改它的设置，新网卡不会再开不起来。
- **Windows：** 系统会往每张网卡上广播电脑的名字，现在不再转出去。
- **所有系统：** 计划里没写网卡名字的，现在 Linux 上叫 `tun0`，Windows 上叫 `Ethernet 2`，有人用了就往后数。你的脚本要是认 `mynthe` 这个名字，请在 `[tun]` 里写明。

用虚拟网卡接管整台电脑，在 Linux、Windows Server 2025 和 macOS 26 上都测过。程序自己指定网卡时，没有防火墙拦着，仍能绕过去；在 Mac 上，直接问路由器的域名查询也能绕过去。还没有外面的人做过安全审计。

**下哪个：** Windows 用 `windows-x64`，苹果芯片的 Mac 用 `macos-arm64`，一般的服务器和电脑用 `linux-x64`，ARM 机器用 `linux-arm64`。Linux 版要 glibc 2.34 以上，比如 Debian 12 或 Ubuntu 22.04 起。

**在 Mac 上，** 程序没有用苹果开发者证书签名。解压后先在那个文件夹里运行一次 `xattr -d com.apple.quarantine mynthe`，再启动。
