Please update if your configuration hides site names or sends one line through another: a setting written in an unusual way could be skipped without a word.

**Fixed**

- **Settings that hide a name or choose a way out** are no longer skipped. Loose spellings such as `yes`, `on` and `1.0` are understood, and so are key names with the wrong case or a letter off. If a setting still cannot be read, that line, list or DNS server is not used, and Mynthe says why.
- **Hidden site names (ECH):** the key is asked for only through an encrypted DNS server or through a line.
- **DNS servers** with a group name that contains `=` now go through that group. If the servers named for a domain cannot be used, lookups for it fail.
- **Filters** that cannot be read leave the group empty. Before, they let every line in.
- Lines and lists tied to a network card are not used, as Mynthe cannot tie them to one.
- **NaiveProxy:** a wrong password is always reported as a wrong password.

**Better**

- Large configurations need far less memory to load: about a third for 3,000 lines and 200,000 rules.
- Starting and stopping is faster, and applying the configuration that is already in use interrupts nothing.
- After a restart, a program that still holds an old fake address is refused at once and looks the name up again.

**For developers**

- `lib/` builds for Android and iPhone. `lib/mynthe.h` is the whole interface.

**Which file:** `windows-x64` for Windows, `macos-arm64` for Macs with Apple silicon, `linux-x64` for most servers and PCs, `linux-arm64` for ARM machines. The Linux files need glibc 2.34 or newer, such as Debian 12 or Ubuntu 22.04.

**On a Mac,** run `xattr -d com.apple.quarantine mynthe` once in the unpacked folder so that the system lets it start.

---

配置里要隐藏网站名，或者要一条线路先走另一条的，请更新：以前写法不标准时，这些设置可能会被跳过，也不提醒。

**修好的**

- **要隐藏网站名、要选走哪条路的设置，** 不再跳过。`yes`、`on`、`1.0` 这类写法认得了，键名大小写不对、错一个字母也认得。还是读不懂的，那条线路、那份名单或那台域名服务器就不用，并说明原因。
- **隐藏网站名（ECH）：** 要用的公钥只向加密的域名服务器问，或者从线路里去问。
- **域名服务器** 后面跟的组名带 `=` 的，现在会走那个组。给某个域名指定的服务器都用不了时，这个域名的查询会失败。
- **筛选条件** 读不懂时，这一组一条线路都不放。以前会全放进来。
- 指定了网卡的线路和名单不再使用，因为 Mynthe 没法让它们只走那张网卡。
- **NaiveProxy：** 密码不对时，都会说密码不对。

**改进**

- 装很大的配置省内存：三千条线路加二十万条规则，只要原来的三分之一左右。
- 开始和停止更快；把正在用的配置再套用一遍，连接不会断。
- 重启以后，还拿着旧假地址的程序会马上被拒绝，自己重新查一次就好。

**给开发者**

- `lib/` 能编出安卓和 iPhone 用的库，接口都在 `lib/mynthe.h`。

**下哪个：** Windows 用 `windows-x64`，苹果芯片的 Mac 用 `macos-arm64`，一般的服务器和电脑用 `linux-x64`，ARM 机器用 `linux-arm64`。Linux 版要 glibc 2.34 以上，比如 Debian 12 或 Ubuntu 22.04 起。

**在 Mac 上，** 解压后先在那个文件夹里运行一次 `xattr -d com.apple.quarantine mynthe`，系统才会放行。
