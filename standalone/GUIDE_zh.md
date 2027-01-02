# 独立版使用说明

一个程序，能做三件事：在服务器上**给自己的设备连**，在家里**当软路由**，把几台设备**组成一个内网**。
三件事写在同一份“计划”里，可以只用一样，也可以一起用。

下面的例子都在 `examples/` 文件夹里，每一份都自动测过，照抄、换掉钥匙和地址就能用。

**先记住一条**：没写明能去的地方，一律拒绝，绝不会自己改成直连。上不了网时先看是不是哪里没写。

## 装上

Debian 13，64 位。

```bash
install -m 755 mynthe /usr/local/bin/mynthe
mkdir -p /etc/mynthe
install -m 644 mynthe.service /etc/systemd/system/
```

核心不用管理员身份跑，给它建一个自己的用户。计划、证书放在 `/etc/mynthe/`，里面有密码和私钥，只给它看：

```bash
useradd --system --no-create-home --shell /usr/sbin/nologin mynthe
chown -R root:mynthe /etc/mynthe && chmod -R u=rwX,g=rX,o= /etc/mynthe
systemctl daemon-reload
systemctl enable --now mynthe
```

## 常用命令

| 命令 | 做什么 |
|---|---|
| `mynthe check plan.toml` | 只检查写得对不对，不启动 |
| `mynthe run plan.toml` | 跑起来 |
| `mynthe keys` | 生成各种钥匙，写在屏幕上，不存 |
| `mynthe convert 订阅.yaml 文件夹` | 把订阅转成计划，里面写的本机端口、网页面板一起带过来；没写端口就用 `127.0.0.1:7890` |
| `journalctl -u mynthe -n 50` | 看最近的日志。里面不写网址和地址 |

改了计划以后 `systemctl restart mynthe`，约一秒。启动前会先检查，写错了不会启动，日志里说明哪里错。

## 一、当服务器

照 `examples/server.toml`。八种口子各有用处，用不着的整段删掉：

| 协议 | 什么时候用 | 要准备什么 |
|---|---|---|
| VLESS + REALITY | 平时上网，最稳 | 找一个支持 TLS 1.3 的网站当握手目标，不用自己的域名和证书 |
| HY2 | 线路丢包多 | 域名和正式证书；UDP 端口要放行 |
| Naive | 网络只让走网页那种连接的时候 | 域名和正式证书 |
| Shadowsocks | 两台服务器之间转发，或者客户端只会这一种 | 什么都不用 |
| WireGuard | 手机、电脑用现成的 WireGuard 连 | 两边各一对钥匙；UDP 端口要放行 |
| Trojan、VMess | 客户端只会这两种 | 域名和正式证书 |
| 2Simple | 用 2Simple 的客户端 | 域名和正式证书，不能用自己签的 |

- 用证书或 REALITY 的口子，没登录的人来访问，看到的是 `cover` 写的那个网站。没写就只回一句“找不到网页”。Shadowsocks、WireGuard 对认不得的一声不吭。
- VLESS（或 Naive）和 HY2 可以用同一个端口，一个走 TCP，一个走 UDP。
- Shadowsocks 用 `2022-` 开头的加密方式时，密码要用 `mynthe keys` 生成的；几个人共用一个口子，再写一行 `key`，也是同样的钥匙，客户端的密码写成 `key:自己的密码`。旧的三种加密方式不用写 `key`，一人一个密码就行。
- VMess 的客户端把 `alterId` 写成 0，两边的时间别差两分钟以上。没套 TLS 的，客户端的加密方式选 `auto`。
- Trojan、VMess 也可以不用自己的证书，把 `[serve.settings.secure.tls]` 换成 VLESS 那样的 `[serve.settings.secure.reality]`。
- 证书换了不用重启，一分钟内自动用新的。新的读不懂就接着用旧的。
- `users` 里一人一份，以后不想给谁用就删掉那一行。每个人同时最多 1024 条连接，要改写 `connections`。
- 访客默认**不能**去服务器自己和它内网的地址，要放开写 `allow_private = true`。
- `[send] all = "direct"` 是让访客从这台机器直接出去。想分流，就不写它，改写 `[[rule]]`；规则里可以写是谁来的（`entry_user`）、从哪个口子来的（`entry`）。

防火墙记得放行对应的端口。HY2、WireGuard 是 UDP，Shadowsocks 两样都要。

### 用 WireGuard 连

服务器和手机各自要一对钥匙，各跑一次 `mynthe keys` 就有。服务器上写自己的私钥和手机的公钥，手机上这样写：

```ini
[Interface]
PrivateKey = 手机的私钥
Address = 10.7.0.2/32, fd07::2/128
DNS = 1.1.1.1

[Peer]
PublicKey = 服务器的公钥
Endpoint = vpn.example.com:51820
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
```

- `Address` 随便取，几台设备写成一样的也不要紧。`DNS` 写公共的。
- 一台设备一对钥匙，`users` 里一台一行。
- 另外约好了共用钥匙的，在 `[serve.settings]` 里加 `shared_keys = { "手机" = "那把钥匙" }`。

## 二、当软路由

家里的手机、电视不用装东西，连上网就走线路。**核心停了、崩了，家里设备只会断网，不会变成直连。**

1. 拿订阅转一份计划：`mynthe convert 订阅.yaml /etc/mynthe`
2. 照 `examples/router.toml`，把最前面的两段 `[[take]]` 加进去。面板在订阅里写了地址和口令的会自动带过来，没有就自己加 `[web]`。
3. 装防火墙规则：

   ```bash
   install -D -m 755 router.sh /usr/local/lib/mynthe/router.sh
   install -m 644 mynthe-router.service /etc/systemd/system/
   ```

   从旧版换上来的，`mynthe.service` 和 `router.sh` 都换成新的，家里设备才能 `ping` 外面。
   把 `mynthe-router.service` 里的 `LAN=lan0` 换成家里设备接的那张网卡，有好几张用空格隔开。

4. 两个服务都开：`systemctl enable --now mynthe-router mynthe`

规则只动自己的一张表，别的防火墙设置都不碰；`router.sh show` 能看到数目，`router.sh off` 全部撤掉。
这台机器自己的程序（系统更新之类）不经过核心。
家里设备 `ping` 外面：规则让直连的真的去 ping；走线路的，回音的快慢就是这条线路来回一趟的时间；拒绝的没有回音。

## 三、组网

几台设备互相访问，像在同一个局域网。能直连就直连，不能直连的由会合点转，**会合点看不到内容**。

1. 每台设备各自 `mynthe keys`，私钥留在自己那里，公钥给别的设备。
2. 有固定公网地址的那台照 `examples/mesh-hub.toml`，放行它的 UDP 端口。最多两台。
3. 别的设备照 `examples/mesh-home.toml`，会合点那一段写上 `endpoint` 和 `host = true`。

- 每台都要写明认得哪些设备。没写的连不上，会合点也塞不进来新的。
- 别的设备默认**不能**连这台机器，要在 `open` 里写明哪个端口、给谁。
- `share` 把这台身后的局域网也给别的设备用，比如在外面看家里的摄像头。
- 手机和电脑上的界面程序暂时不能加入组网。

## 网页面板

```toml
[web]
address = "127.0.0.1:9090"
token = "换成你自己的口令"
```

写上就有控制接口，现成的 Clash 面板（比如 yacd、zashboard）填这个地址和口令就能用：看连接、换线路、测速、看日志。
口令必须写。要从别的电脑打开，地址换成这台机器的，再加 `open = true`；面板网页开在别的网址上的，把那个网址写进 `pages = ["https://…"]`。

组网里别的设备现在通不通，看 `/mesh` 这个地址。

## 计划里还能写什么

先经过一条线路，再连到另一条。前一条不通，后一条也不通，绝不会改成直连：

```toml
[[line]]
name = "第二跳"
kind = "ss"
server = "vpn.example.com"
port = 8388
via = { line = "第一跳" }
[line.settings]
method = "aes-256-gcm"
password = "你的密码"
```

用 TLS 的 VLESS、VMess、Trojan、HTTP 线路，可以把网站名加密。`ask` 写公钥放在哪个域名的记录里；手里有公钥就改写 `config`：

```toml
[line.settings.secure.tls]
sni = "vpn.example.com"
ech = { ask = "vpn.example.com" }
```

从某个本机端口进来的，全都送到一处，不看规则：

```toml
[[listen]]
name = "只走第二跳"
address = "127.0.0.1:7891"
to = { line = "第二跳" }
```

让别的设备也能用这台电脑的代理。`open` 和 `users` 要一起写，少了 `users` 就只有本机能连：

```toml
[[listen]]
address = "0.0.0.0:7890"
open = true
users = [{ name = "家里", password = "你的密码" }]
```

自动挑最快的一组，平时固定用其中一条。`picked` 那条不通了才自动换，不写就一直自动挑：

```toml
[[group]]
name = "自动"
how = { fastest = {} }
members = [{ line = "第一跳" }, { line = "第二跳" }]
picked = { line = "第二跳" }
```

域名找谁查。加密的有四种写法：`https://`、`tls://`，走 QUIC 的 `h3://`、`quic://`。服务器写的是域名时，`first` 里要有一台写 IP 的，先用它查出服务器在哪里：

```toml
[names]
first = ["引路"]
ask = ["加密"]

[[names.server]]
name = "引路"
address = "udp://1.1.1.1:53"
via = "direct"

[[names.server]]
name = "加密"
address = "h3://cloudflare-dns.com/dns-query"
via = "direct"
```

Naive 线路走 QUIC，服务器开着 HTTP/3 就能用：

```toml
[[line]]
name = "第三跳"
kind = "naive"
server = "vpn.example.com"
port = 443
[line.settings]
username = "你的名字"
password = "你的密码"
sni = "vpn.example.com"
quic = true
```

想让握手和 Chrome 一样，就不写 `quic`，它会走 TCP。

Windows 上有三个环境变量，决定别的程序看到的虚拟网卡是什么样：`MYNTHE_CARD_ID` 是编号，`MYNTHE_CARD_ABOUT` 是描述，`MYNTHE_CARD_LOCK` 是锁的名字，有了锁，两个核心不会抢同一张网卡。

## 常见的问题

- **启动不了**：`mynthe check` 看哪里写错；“端口开不了”是被别的程序占着，或者小于 1024 的端口没给权限（附带的服务文件已经给了）。
- **能连上，去哪里都不通**：计划里没有写能去哪里。当服务器的写 `[send] all = "direct"`。
- **开了虚拟网卡，还有程序绕过去**：它自己指定了网卡。加一条防火墙规则，除了 Mynthe，别的程序都不许直接出网。Mac 上直接问路由器的域名查询也这样拦。
- **HY2、WireGuard 连不上，别的都行**：多半是防火墙没放行 UDP。
- **REALITY 连不上**：两边的时间差不能超过一分钟；`names`、`ids`、公钥和客户端写的要对得上。
- **换了机器的时间以后组网直连不上**：钟往回调过的话，要等它追上来，这期间走会合点，不影响用。
