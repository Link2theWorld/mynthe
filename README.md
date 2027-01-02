# Mynthe

**English** | [普通话](README_zh.md)

[![Check](https://github.com/Link2theWorld/mynthe/actions/workflows/check.yml/badge.svg)](https://github.com/Link2theWorld/mynthe/actions/workflows/check.yml) [![Release](https://img.shields.io/github/v/release/Link2theWorld/mynthe)](https://github.com/Link2theWorld/mynthe/releases) [![License: MINTNC-1.0](https://img.shields.io/badge/License-MINTNC--1.0-10b981.svg)](./LICENSE)

Mynthe is a network proxy core written in Rust. It needs little memory, recovers fast when a line drops, and its handshake over TCP matches Chrome 159.

If you have a Clash configuration, convert it and go. Run Mynthe on your computer as a client, on a server for your own devices, at home as a router, or use WireGuard to join your devices into one network.

[Website](https://link2theworld.github.io/mynthe/) | [Download](https://github.com/Link2theWorld/mynthe/releases) | [Discussions](https://github.com/Link2theWorld/mynthe/discussions)

## Compared with Concord and mihomo

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/compare-dark.svg">
  <img src="docs/compare-light.svg" alt="Nine bar charts comparing Mynthe, Concord and mihomo, in that order. Memory at start (MB, VLESS): 11.7, 21.8, 47.1. Memory, 1,000 idle connections (MB, VLESS): 23.6, 38.4, 157. Peak memory, 8 downloads (MB, VLESS): 14.3, 26.1, 50.4. CPU, 8 downloads at once (CPU seconds, VLESS): 0.23, 0.50, 0.27. CPU, 8 downloads at once (CPU seconds, Hysteria 2): 8.8, 9.5, 10.5. CPU, 500 small requests (CPU seconds, VLESS): 0.24, 0.21, 0.43. Time, 8 downloads at once (seconds, VLESS): 1.85, 1.98, 1.84. Time to recover from a dead line (seconds, Hysteria 2): 2.5, 30.0, 30.0. Time, 5 MB upload, 3% packet loss (seconds, WireGuard): 2.6, 15.0, 80.7.">
</picture>

With 1,000 open connections, Mynthe takes 24 MB of memory, Concord 38 MB and mihomo 157 MB. When a Hysteria 2 line drops, Mynthe is back in 2.5 seconds and the other two in 30. Uploading 5 MB over WireGuard with 3% packet loss takes 2.6 seconds on Mynthe, 15 on Concord and 81 on mihomo.

<details>
<summary><b>How it was measured</b></summary>

The three cores took turns on one Linux server (3 cores, 8 GB of memory) against the same official servers. The order changed every round, and the numbers are medians. The dropped line and the packet loss were simulated in a container, the latter with a 150 ms round trip.

[All results](e2e/results/2027-01-01.json) | [Run it yourself](e2e/README.md)

</details>

## Quick start

1. [Download](https://github.com/Link2theWorld/mynthe/releases) the file for your system and unpack it. On a Mac, also run `xattr -d com.apple.quarantine mynthe` so that the system lets it start.
2. Convert your Clash configuration. It prints the local port to use.

   ```bash
   ./mynthe convert config.yaml plan
   ```

3. Start it, and point your programs at that port.

   ```bash
   ./mynthe run plan/plan.toml
   ```

The result is a TOML file, and you can also write one by hand. This one sends one site through your server, connects to your home network directly, and refuses everything else:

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

## Protocols

| Protocol | Client | Server |
|---|:---:|:---:|
| VLESS REALITY | ✓ | ✓ |
| Hysteria 2 | ✓ | ✓ |
| NaiveProxy | ✓ | ✓ |
| Shadowsocks 2022 | ✓ | ✓ |
| HTTP, SOCKS5 | ✓ | Your computer and local network |
| Shadowsocks (older ciphers) | ✓ | ✓ |
| VMess | ✓ | ✓ |
| Trojan | ✓ | ✓ |
| WireGuard | ✓ | ✓ |
| [2Simple](https://github.com/Link2theWorld/2simple) | ✓ | ✓ |

A virtual network card can take over the whole computer, and Linux also has transparent proxy. Lines can be chained. Rules match domains, addresses, countries, programs, ports and rule sets. Clash dashboards such as yacd and zashboard connect as they are.

## More ways to use it

<details>
<summary><b>Server, router, mesh</b></summary>

The Linux download comes with ready examples: `server.toml`, `router.toml`, `mesh-hub.toml` and `mesh-home.toml`. Use Debian 13 and follow the [setup guide](standalone/GUIDE.md).

- **Server:** for your own devices. Visitors cannot reach the server itself or its local network unless you allow it.
- **Router:** phones and TVs need no software. If Mynthe stops, they go offline. They never go direct behind your back.
- **Mesh:** devices connect to each other directly when they can. Otherwise your own server relays the traffic without being able to read it.

</details>

<details>
<summary><b>Build it yourself</b></summary>

You need Rust 1.99, CMake and libclang, and on Windows also NASM and rustfmt.

```bash
cargo build --release --locked -p mynthe --features standalone
```

If you only need the client, leave out `--features standalone` for a smaller program.

</details>

## Feedback

Questions and ideas go to [Discussions](https://github.com/Link2theWorld/mynthe/discussions). For errors, use the [bug form](https://github.com/Link2theWorld/mynthe/issues/new?template=bug_report.yml). Please report vulnerabilities [in private](https://github.com/Link2theWorld/mynthe/security/advisories/new).

## License

The source is public under [MINTNC-1.0](LICENSE). People and eligible companies may use, change and sell it. The state bodies and companies listed in the license may not. [About the license](https://link2theworld.github.io/mintnc/)

Third-party code and its licenses are listed in [THIRD-PARTY-LICENSES.txt](THIRD-PARTY-LICENSES.txt).
