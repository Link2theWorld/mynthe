# Setup guide

**English** | [普通话](GUIDE_zh.md)

One program does three jobs: it accepts connections from your own devices on a server, works as a router at home, and joins several devices into one private network. All three are written in the same plan file. Use one of them or all of them.

The files in `examples/` are tested automatically. Copy one, then replace the keys and addresses.

**Remember one thing:** Mynthe refuses every destination your plan does not mention. It never changes to a direct connection by itself. When something does not connect, first check whether the plan covers it.

## Install

You need 64-bit Debian 13. Run these in the unpacked folder:

```bash
install -m 755 mynthe /usr/local/bin/mynthe
mkdir -p /etc/mynthe
install -m 644 mynthe.service /etc/systemd/system/
```

Mynthe does not run as root. Create a user for it, and let only that user read `/etc/mynthe/`, because the plan and certificates there contain passwords and private keys:

```bash
useradd --system --no-create-home --shell /usr/sbin/nologin mynthe
chown -R root:mynthe /etc/mynthe && chmod -R u=rwX,g=rX,o= /etc/mynthe
```

Save your plan as `/etc/mynthe/plan.toml`, then start it:

```bash
systemctl daemon-reload
systemctl enable --now mynthe
```

## Commands

| Command | What it does |
|---|---|
| `mynthe check plan.toml` | Checks the plan without starting |
| `mynthe run plan.toml` | Runs it |
| `mynthe keys` | Prints new keys of every kind and does not save them |
| `mynthe convert config.yaml folder` | Turns a Clash configuration into a plan |
| `journalctl -u mynthe -n 50` | Shows recent log lines, which never contain sites or addresses |

After you change the plan, run `systemctl restart mynthe`. It takes about a second. The plan is checked first. If it has a mistake, Mynthe does not start and the log says where the mistake is.

## As a server

Start from `examples/server.toml`. It has eight entries. Delete the ones you do not need.

| Protocol | When to use it | What you need |
|---|---|---|
| VLESS with REALITY | Everyday use | A website with TLS 1.3 to stand in front. No domain or certificate |
| Hysteria 2 | Lines that lose packets | A domain, a certificate, and an open UDP port |
| NaiveProxy | Standard HTTP/2 | A domain and a certificate |
| Shadowsocks | Between two servers, or for clients that only speak it | Nothing |
| WireGuard | Phones and computers with the ordinary WireGuard app | A key pair on each side, and an open UDP port |
| Trojan, VMess | Clients that only speak these | A domain and a certificate |
| 2Simple | 2Simple clients | A domain and a certificate from a trusted authority |

- On entries that use a certificate or REALITY, anyone who has not signed in sees the website you wrote in `cover`, or an ordinary "not found" page if you left it out. Shadowsocks and WireGuard stay silent to strangers.
- VLESS or NaiveProxy can share a port number with Hysteria 2, because one uses TCP and the other UDP.
- For the Shadowsocks ciphers that start with `2022-`, use a key from `mynthe keys` as the password. To share one entry between people, add `key`, another key of the same kind; each client then writes `key:own-password`. The three older ciphers need no `key`: one password per person is enough.
- VMess clients set `alterId` to 0, and the clocks on both sides must agree within two minutes. Without TLS around it, clients choose the `auto` cipher.
- Trojan and VMess also work without a certificate of your own: replace `[serve.settings.secure.tls]` with a `[serve.settings.secure.reality]` section like the one for VLESS.
- Renewed certificates are picked up within a minute, without a restart. If the new one cannot be read, the old one stays in use.
- Give each person their own line in `users`. Delete the line to remove them. Each person can have 1,024 connections at a time; change that with `connections`.
- Visitors cannot reach the server itself or its local network. Write `allow_private = true` to allow it.
- `[send] all = "direct"` lets visitors go out from this machine. To split traffic, leave it out and write `[[rule]]` instead. Rules can match the person (`entry_user`) and the entry they used (`entry`).

Open the ports in your firewall: UDP for Hysteria 2 and WireGuard, both TCP and UDP for Shadowsocks.

### Connect with WireGuard

The server and the phone each need a key pair. Run `mynthe keys` once for each. The server's plan holds its own private key and the phone's public key. The phone uses this:

```ini
[Interface]
PrivateKey = the phone's private key
Address = 10.7.0.2/32, fd07::2/128
DNS = 1.1.1.1

[Peer]
PublicKey = the server's public key
Endpoint = vpn.example.com:51820
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
```

- `Address` can be anything, and several devices may use the same one. Write a public server for `DNS`.
- Give each device its own key pair and its own line in `users`.
- If you agreed on a preshared key as well, add `shared_keys = { "phone" = "that key" }` to `[serve.settings]`.

## As a router

Phones and TVs at home need no software. **If Mynthe stops or crashes, they lose the connection. They do not go direct.**

1. Turn your configuration into a plan: `mynthe convert config.yaml /etc/mynthe`
2. Copy the two `[[take]]` sections from the top of `examples/router.toml` into it. Add `[web]` if you want a dashboard.
3. Install the firewall rules:

   ```bash
   install -D -m 755 router.sh /usr/local/lib/mynthe/router.sh
   install -m 644 mynthe-router.service /etc/systemd/system/
   ```

   When you upgrade, replace both `mynthe.service` and `router.sh`, so that home devices can `ping`.
   In `mynthe-router.service`, replace `LAN=lan0` with the network card your home devices use. Separate several with spaces.

4. Start both services: `systemctl enable --now mynthe-router mynthe`

The rules live in a table of their own and change nothing else in your firewall. `router.sh show` prints the counters and `router.sh off` removes everything. Programs on the router itself, such as system updates, do not go through Mynthe.

Home devices can `ping` outside addresses. Where the rules say direct, the address is really pinged. Over a line, the answer takes as long as one round trip on that line. Refused addresses do not answer.

## Mesh

Your devices reach each other as if they were on one local network. They connect directly when they can. Otherwise a meeting point relays the traffic, and **the meeting point cannot read it**.

1. Run `mynthe keys` on each device. Keep the private key there and give the public key to the others.
2. On the device with a fixed public address, start from `examples/mesh-hub.toml` and open its UDP port. You can have up to two of these.
3. On the other devices, start from `examples/mesh-home.toml`. In the section for the meeting point, write its `endpoint` and `host = true`.

- Each device lists the devices it knows. Others cannot connect, and the meeting point cannot add new ones.
- Other devices cannot connect to this one until `open` says which port and for whom.
- `share` lets the others reach the local network behind this device, for example a camera at home.

## Dashboard

```toml
[web]
address = "127.0.0.1:9090"
token = "choose-your-own"
```

This turns on the web interface. Dashboards made for Clash, such as yacd and zashboard, use this address and token to show connections, switch lines, test speed and show the log. The token is required. To open it from another computer, write this machine's address instead and add `open = true`. If the dashboard page is on another site, add that site to `pages = ["https://…"]`.

`/mesh` shows which mesh devices can be reached now.

## More a plan can say

Go through one line to reach another. If the first line does not work, the second does not either; it never connects directly:

```toml
[[line]]
name = "second"
kind = "ss"
server = "vpn.example.com"
port = 8388
via = { line = "first" }
[line.settings]
method = "aes-256-gcm"
password = "your-password"
```

Encrypt the site name of a VLESS, VMess, Trojan or HTTP line that uses TLS. `ask` is the domain whose DNS record holds the key. If you have the key itself, write `config` instead:

```toml
[line.settings.secure.tls]
sni = "vpn.example.com"
ech = { ask = "vpn.example.com" }
```

Send everything that arrives at one local port to one place, whatever the rules say:

```toml
[[listen]]
name = "second only"
address = "127.0.0.1:7891"
to = { line = "second" }
```

Let other devices use the proxy on this computer. Write `open` and `users` together. Without `users`, only this computer can connect:

```toml
[[listen]]
address = "0.0.0.0:7890"
open = true
users = [{ name = "home", password = "your-password" }]
```

Pick the fastest line of a group, but stay on one. The group only switches by itself when the `picked` line stops working. Leave `picked` out to always use the fastest:

```toml
[[group]]
name = "auto"
how = { fastest = {} }
members = [{ line = "first" }, { line = "second" }]
picked = { line = "second" }
```

Choose who answers name lookups. Encrypted servers start with `https://` or `tls://`, or with `h3://` or `quic://` to use QUIC. If a server is written as a domain name, `first` needs one that is written as an IP address, which is used to find it:

```toml
[names]
first = ["guide"]
ask = ["encrypted"]

[[names.server]]
name = "guide"
address = "udp://1.1.1.1:53"
via = "direct"

[[names.server]]
name = "encrypted"
address = "h3://cloudflare-dns.com/dns-query"
via = "direct"
```

Run a Naive line over QUIC. The server needs HTTP/3 turned on:

```toml
[[line]]
name = "third"
kind = "naive"
server = "vpn.example.com"
port = 443
[line.settings]
username = "your-name"
password = "your-password"
sni = "vpn.example.com"
quic = true
```

To keep the same handshake as Chrome, leave out `quic` and the line uses TCP.

On Windows, three environment variables set how the virtual network card appears to other programs: `MYNTHE_CARD_ID` (its GUID), `MYNTHE_CARD_ABOUT` (its description) and `MYNTHE_CARD_LOCK` (the name of the lock that keeps two copies from sharing one card).

## When something is wrong

- **It does not start.** Run `mynthe check`. If a port cannot be opened, another program is using it, or the port is below 1024 and Mynthe has no permission for it. The included service file grants that permission.
- **It connects, but nothing opens.** The plan does not say where connections may go. On a server, write `[send] all = "direct"`.
- **A program goes around the virtual network card.** It picks a network card itself. Add a firewall rule that lets only Mynthe out. On a Mac, the same rule also stops name lookups sent straight to the router.
- **Only Hysteria 2 or WireGuard fails.** The firewall is probably blocking UDP.
- **REALITY fails.** The clocks on both sides must agree within a minute, and `names`, `ids` and the public key must match the client.
- **Mesh devices stopped connecting directly after a clock change.** If a clock was set back, they use the meeting point until it catches up.
