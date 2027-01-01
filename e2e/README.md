# End-to-end tests

Every script here drives the real program from outside, against the official servers of each protocol.
Nothing leaves the machine: servers, sites and clients all listen on loopback.

## Setup

1. `bash e2e/make_certs.sh` makes throwaway test certificates (needs OpenSSL 3).
2. Put the official servers in `.tools/bin`: `xray`, `hysteria`, and a `caddy` built with the naive branch of forwardproxy.
   Where to get them: `scripts/SETUP_zh.md`.
3. `source scripts/env.sh && cargo build --release -p mynthe`. For Linux x86-64 from a Mac: `scripts/build_linux.sh`.

## Rerun the comparison

On a quiet Linux machine with Python 3, `curl` and the steps above done:

```bash
export MYNTHE=$PWD/target/release/mynthe CONCORD=/path/to/concord MIHOMO=/path/to/mihomo BIG_MB=200
python3 e2e/compare.py vless all 5
python3 e2e/compare.py hy2 all 5
env -u MIHOMO python3 e2e/compare.py naive all 5
```

About a quarter of an hour. The three cores take turns against the same server and the same files. Each line is a median;
`.work/compare/*.json` keeps every run with its minimum and maximum. mihomo sits out Naive because its Naive client only
trusts publicly issued certificates, so it cannot reach the test server.

`e2e/servers.py vless hy2 naive ss` compares mynthe as a server with the official servers, and `e2e/weak_net.sh wireguard`
measures a long, lossy road in a container.

## The rest

| Script | What it does |
|---|---|
| `rig.py walk vless hy2 naive` | pages, big files and uploads through each protocol, checked byte by byte |
| `walkthrough.py <core>` | everything a graphical client does in a day: subscriptions, switching, tests, rules |
| `whole_machine.sh` | takes over a whole machine in a container and watches the wire for leaks; `WHAT=router`, `WHAT=mesh`, `WHAT=switch_net` for the others |
| `routes.sh` | random plans, asks two cores where each destination goes |
| `big_config.py <core>` | 3,000 proxies and 200,000 rules: time and memory |
| `long_run.py <core> <hours> <log>` | keeps everything busy for hours |

---

# 端到端测试

这里的脚本都从外面开着真程序跑，对面是各协议的官方服务端。不联外网：服务端、网站、客户端都只在本机。

## 准备

1. `bash e2e/make_certs.sh` 做一套测试用的证书（要 OpenSSL 3）。
2. 官方服务端放进 `.tools/bin`：`xray`、`hysteria`，和带 forwardproxy naive 分支的 `caddy`。从哪里来见 `scripts/SETUP_zh.md`。
3. `source scripts/env.sh && cargo build --release -p mynthe`。在 Mac 上编 Linux x86-64 版用 `scripts/build_linux.sh`。

## 自己重跑这份对比

找一台空闲的 Linux 机器，装好 Python 3 和 `curl`，做完上面三步：

```bash
export MYNTHE=$PWD/target/release/mynthe CONCORD=/path/to/concord MIHOMO=/path/to/mihomo BIG_MB=200
python3 e2e/compare.py vless all 5
python3 e2e/compare.py hy2 all 5
env -u MIHOMO python3 e2e/compare.py naive all 5
```

大约一刻钟。三个核心轮流连同一个服务端、下同样的文件。屏幕上是中位数，`.work/compare/*.json` 里有每一轮的数和最快、最慢。
mihomo 不参加 Naive 那一项：它的 Naive 只认公开签发的证书，连不上测试用的服务端。

`e2e/servers.py vless hy2 naive ss` 比的是当服务器时和官方服务端；`e2e/weak_net.sh wireguard` 在容器里量又远又丢包的路。

## 其余的

| 脚本 | 做什么 |
|---|---|
| `rig.py walk vless hy2 naive` | 每种协议开网页、下大文件、上传，逐字节核对 |
| `walkthrough.py <核心>` | 界面一天里会做的事走一遍：订阅、切换、测速、规则 |
| `whole_machine.sh` | 在容器里接管一整台电脑，抓包看漏没漏；`WHAT=router`、`WHAT=mesh`、`WHAT=switch_net` 是另外几套 |
| `routes.sh` | 随机出计划，问两个核心每个目标去哪里 |
| `big_config.py <核心>` | 三千条线路、二十万条规则：要多久、占多少内存 |
| `long_run.py <核心> <小时> <日志>` | 一直忙几个小时 |
