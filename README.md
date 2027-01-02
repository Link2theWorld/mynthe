# Mynthe

**English** | [普通话](README_zh.md)

[![Check](https://github.com/Link2theWorld/mynthe/actions/workflows/check.yml/badge.svg)](https://github.com/Link2theWorld/mynthe/actions/workflows/check.yml) [![Release](https://img.shields.io/github/v/release/Link2theWorld/mynthe)](https://github.com/Link2theWorld/mynthe/releases) [![License: MINTNC-1.0](https://img.shields.io/badge/License-MINTNC--1.0-10b981.svg)](./LICENSE)

Mynthe is a network proxy core written in Rust. It sends each connection where your rules say, and refuses whatever no rule covers. One program works as a client, a server, a home router and a WireGuard mesh, and it can start from the Clash configuration you already have.

[Website](https://link2theworld.github.io/mynthe/) | [Download](https://github.com/Link2theWorld/mynthe/releases) | [Discussions](https://github.com/Link2theWorld/mynthe/discussions)

## Compared with Concord and mihomo

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/compare-dark.svg">
  <img src="docs/compare-light.svg" alt="Nine bar charts comparing Mynthe, Concord and mihomo, in that order. Memory at start (MB, VLESS): 11.7, 21.8, 47.1. Memory, 1,000 idle connections (MB, VLESS): 23.6, 38.4, 157. Peak memory, 8 downloads (MB, VLESS): 14.3, 26.1, 50.4. CPU, 8 downloads at once (CPU seconds, VLESS): 0.23, 0.50, 0.27. CPU, 8 downloads at once (CPU seconds, Hysteria 2): 8.8, 9.5, 10.5. CPU, 500 small requests (CPU seconds, VLESS): 0.24, 0.21, 0.43. Time, 8 downloads at once (seconds, VLESS): 1.85, 1.98, 1.84. Time to recover from a dead line (seconds, Hysteria 2): 2.5, 30.0, 30.0. Time, 5 MB upload, 3% packet loss (seconds, WireGuard): 2.6, 15.0, 80.7.">
</picture>

Mynthe used about half the memory of Concord and a quarter of mihomo's at start. When a Hysteria 2 line died without notice, a new page opened after 2.5 seconds with Mynthe and after 30 seconds with the other two. Downloads take about the same time on all three. For many small requests, Concord uses slightly less CPU.

<details>
<summary><b>How this was measured</b></summary>

The three cores took turns against the same official servers on one machine, and the order changed every round. The machine is a 3-core virtual server with 8 GB of memory running Linux. It also ran its usual services during the test. CPU counts only the core itself.

- **Same-machine results are not internet speeds.** They show how much work each core does.
- **Dead line.** In a container, the firewall dropped every packet of the connections that were already open, and a new page was opened every second. With VLESS none of the three has to wait, because every page opens its own connection.
- **Packet loss.** The last chart uses a container with a 150 ms round trip. Downloads on the same road took about as long on all three: 97, 100 and 93 seconds for 5 MB.
- **NaiveProxy** is not in the chart, because mihomo's client only accepts publicly issued certificates and could not reach the test server.

[All results](e2e/results/2027-01-01.json), including the runs behind each median, and [how to repeat the test](e2e/README.md).

</details>

## Quick start

1. [Download](https://github.com/Link2theWorld/mynthe/releases) the file for your system and unpack it. The Mac version is not signed yet, so on a Mac also run `xattr -d com.apple.quarantine mynthe` in that folder.
2. Turn a Clash configuration into a Mynthe plan. The rule sets it needs are saved next to it.

   ```bash
   ./mynthe convert config.yaml plan
   ```

3. Run it.

   ```bash
   ./mynthe run plan/plan.toml
   ```

Lines and rules that Mynthe does not support are skipped, and `convert` names each one.

A plan is a short TOML file. This one sends one site through your server, your home network directly, and refuses everything else:

```toml
format = 2

[[listen]]
name = "local"
address = "127.0.0.1:7890"

[[rule]]
when = { address = ["192.168.0.0/16"] }
to = "direct"

[[rule]]
when = { suffix = ["example.com"] }
to = { line = "server" }

[[line]]
name = "server"
kind = "hy2"
server = "vpn.example.com"
port = 443
[line.settings]
password = "your-password"
sni = "vpn.example.com"
```

## What it speaks

| Protocol | Connects out | Accepts users |
|---|---|---|
| VLESS with REALITY | Yes | Yes |
| Hysteria 2 | Yes | Yes |
| NaiveProxy | Yes | Yes |
| Shadowsocks 2022 | Yes | Yes |
| Shadowsocks with older ciphers | Yes | No |
| VMess, Trojan, WireGuard, [2Simple](https://github.com/Link2theWorld/2simple) | Yes | No |
| HTTP, SOCKS5 | Yes | From your own computer and network |

Programs reach it through HTTP, SOCKS5, a virtual network card or, on Linux, transparent proxy. A line can go through another line first. Rules can match domains, addresses, countries, programs, ports and rule sets. Dashboards made for Clash, such as yacd and zashboard, can connect to it.

## More

<details>
<summary><b>Run it as a server, a router or a mesh</b></summary>

The Linux download contains working examples for each: `server.toml`, `router.toml`, `mesh-hub.toml` and `mesh-home.toml`. The [setup guide](standalone/GUIDE.md) explains them, and Debian 13 is the tested system.

- **Server.** Visitors cannot reach the server itself or its local network unless you allow it.
- **Router.** Phones and TVs need no software. If Mynthe stops, they lose the connection instead of going direct.
- **Mesh.** Devices connect to each other directly when they can. Otherwise your own server relays the traffic and cannot read it.

</details>

<details>
<summary><b>Build it yourself</b></summary>

You need Rust 1.99, CMake and libclang, and on Windows also NASM and rustfmt.

```bash
cargo build --release --locked -p mynthe --features standalone
```

Leave out `--features standalone` for a smaller program without the server and mesh parts.

</details>

<details>
<summary><b>Known limits</b></summary>

- Nobody outside the project has audited it.
- Taking over all traffic with the virtual network card is tested on Linux, Windows Server 2025 and macOS 26. A program that picks a network card itself can still go around it unless a firewall stops it. On a Mac, so can a name lookup sent straight to the router.
- Router mode does not carry `ping`.
- TUIC, AnyTLS, SSR, Snell, the shadow-tls plugin and HTTPS interception are not supported.

</details>

## Help and bugs

Ask questions and suggest features in [Discussions](https://github.com/Link2theWorld/mynthe/discussions). Report errors with the [bug form](https://github.com/Link2theWorld/mynthe/issues/new?template=bug_report.yml) and vulnerabilities [in private](https://github.com/Link2theWorld/mynthe/security/advisories/new).

## License

Mynthe is released under [MINTNC-1.0](LICENSE). The source is public, but this is not an open source license: people and eligible companies may use, change and sell it, and the state bodies and companies listed in the license may not. [About the license](https://link2theworld.github.io/mintnc/)

The parts it is built from keep their own licenses, listed in [THIRD-PARTY-LICENSES.txt](THIRD-PARTY-LICENSES.txt).
