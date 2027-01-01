#!/usr/bin/env python3
"""我们当服务端，和官方服务端比：同一个客户端轮流连两边，量用时、服务端的处理器和内存。

用法：e2e/servers.py [vless|hy2|naive|ss …] ，`ROUNDS` 是轮数（默认 5），`IDLE` 是空闲连接数（默认 1000）
先编好独立版：cargo build --release --features mynthe/standalone，用别处的就写 `MYNTHE`。

客户端都是官方程序。只有 Naive 没有现成的官方客户端，用我们自己的。
"""
import base64, secrets, statistics
import compare
from compare import burst, download, idle, rest, timed
from rig import *

ALLOW = [{"protocol": "freedom", "sendThrough": "127.0.0.1", "settings": {"finalRules": [{"action": "allow"}]}}]


def keys():
    out = subprocess.run([TOOLS / "xray", "x25519"], capture_output=True, text=True, check=True).stdout
    return [line.split()[-1] for line in out.splitlines()[:2]]


class Ours:
    """我们的服务端。"""
    name = "Mynthe"

    def __init__(self, kind, site, given):
        self.port = port(socket.SOCK_DGRAM if kind == "hy2" else socket.SOCK_STREAM)
        users, settings = {
            "vless": (USER, f'flow = true\nsecure = {{ reality = {{ cover = "127.0.0.1:{site.https}", names = ["{NAME}"], '
                            f'key = "{given["private"]}", ids = ["{SHORT_ID}"] }} }}\n'),
            "hy2": ("secret", f'name = "{NAME}"\ncert = "{CERTS}/good.pem"\nkey = "{CERTS}/good.key"\n'),
            "naive": ("pass", f'name = "{NAME}"\ncert = "{CERTS}/good.pem"\nkey = "{CERTS}/good.key"\n'),
            "ss": (given["psk"], 'method = "2022-blake3-aes-128-gcm"\n'),
        }[kind]
        plan = write("serve.toml", f'format = 2\n[send]\nall = "direct"\n[[serve]]\nname = "口子"\nkind = "{kind}"\n'
            f'address = "127.0.0.1:{self.port}"\nconnections = 8192\nallow_private = true\n'
            f'users = [{{ name = "user", password = "{users}" }}]\n[serve.settings]\n{settings}')
        binary = os.environ.get("MYNTHE") or ROOT / "target/release/mynthe"
        self.process = start([binary, "run", plan, "--trust", CERTS / "root.pem"], f"ours-{kind}")
        time.sleep(1)
        if self.process.poll() is not None:
            raise SystemExit(f"{kind} 没开起来：" + open(self.process.log).read())


class Official:
    """官方服务端。"""
    name = "官方"

    def __init__(self, kind, site, given):
        if kind in ("hy2", "naive"):
            server = Server(kind, site, obfs=False)
            self.port, self.process = server.port, server.process
            return
        self.port = port()
        inbound = {"listen": "127.0.0.1", "port": self.port, "protocol": "vless",
            "settings": {"clients": [{"id": USER, "flow": "xtls-rprx-vision"}], "decryption": "none"},
            "streamSettings": {"network": "raw", "security": "reality", "realitySettings": {"target": f"127.0.0.1:{site.https}",
                "serverNames": [NAME], "privateKey": given["private"], "shortIds": [SHORT_ID]}}}
        if kind == "ss":
            inbound = {"listen": "127.0.0.1", "port": self.port, "protocol": "shadowsocks",
                "settings": {"method": "2022-blake3-aes-128-gcm", "password": given["psk"], "network": "tcp,udp"}}
        config = {"log": {"loglevel": "warning"}, "inbounds": [inbound], "outbounds": ALLOW}
        self.process = start([TOOLS / "xray", "run", "-c", write("server.json", json.dumps(config))], f"official-{kind}")
        wait(self.port)


def guest(kind, server, given):
    """连到 `server` 的客户端，在本机开一个代理端口。"""
    if kind == "naive":
        server.kind, server.inside = "naive", "127.0.0.1"
        server.plan = dict(username="user", password="pass", sni=NAME)
        return Mynthe(server)
    at = port()
    if kind == "hy2":
        user = "user:secret" if server.name == "Mynthe" else "secret"
        words = [TOOLS / "hysteria", "client", "--disable-update-check", "-c", write("client.yaml",
            f"server: 127.0.0.1:{server.port}\nauth: {user}\ntls:\n  sni: {NAME}\n  ca: {CERTS}/root.pem\n"
            f"socks5:\n  listen: 127.0.0.1:{at}\n")]
    else:
        out = {"protocol": "vless", "settings": {"address": "127.0.0.1", "port": server.port,
                "id": USER, "flow": "xtls-rprx-vision", "encryption": "none"},
            "streamSettings": {"network": "raw", "security": "reality", "realitySettings": {"fingerprint": "chrome",
                "serverName": NAME, "publicKey": given["public"], "shortId": SHORT_ID}}}
        if kind == "ss":
            out = {"protocol": "shadowsocks", "settings": {"address": "127.0.0.1", "port": server.port,
                "method": "2022-blake3-aes-128-gcm", "password": given["psk"]}}
        config = {"log": {"loglevel": "warning"}, "inbounds": [{"listen": "127.0.0.1", "port": at, "protocol": "socks", "settings": {"udp": True}}], "outbounds": [{"sendThrough": "127.0.0.1", **out}]}
        words = [TOOLS / "xray", "run", "-c", write("client.json", json.dumps(config))]
    client = type("客户端", (), {"name": f"连{server.name}的客户端", "port": at})()
    client.process = start(words, f"client-{kind}")
    try:
        wait(at)
    except SystemExit:
        raise SystemExit(f"{client.name}没开起来：" + open(client.process.log).read()[-1500:] + open(server.process.log).read()[-1500:])
    return client


def measure(kind, rounds):
    site = Site(big=int(os.environ.get("BIG_MB", "200")))
    private, public = keys()
    given = {"private": private, "public": public, "psk": base64.b64encode(secrets.token_bytes(16)).decode()}
    sides = []
    for make in (Ours, Official):
        server = make(kind, site, given)
        fresh = usage(server.process.pid)[1]
        client = guest(kind, server, given)
        time.sleep(1)
        burst(client, site.http)  # 热身
        sides.append((server, client, fresh))
    for what, work in compare.SPEED.items():
        runs = {server.name: [] for server, *_ in sides}
        for turn in range(rounds):
            for server, client, _ in sides if turn % 2 == 0 else reversed(sides):
                # 处理器记的是服务端的。
                runs[server.name].append(timed(server, lambda: work(client, site)))
        print(f"{kind} {what}：" + "；".join(f"{name} {statistics.median(r['用时'] for r in all_runs):.3f} 秒，"
            f"处理器 {statistics.median(r['处理器'] for r in all_runs):.2f} 秒" for name, all_runs in runs.items()), flush=True)
    rest()
    many = int(os.environ.get("IDLE", "1000"))
    told = []
    for server, client, fresh in sides:
        before = usage(server.process.pid)[1]
        asyncio_idle = asyncio.run(idle(client, many, server))
        told.append(f"{server.name} 刚启动 {fresh / 1024:.1f} 兆，满载过后 {before / 1024:.1f} 兆，{many} 条空闲 {asyncio_idle / 1024:.1f} 兆")
    print(f"{kind} 服务端内存：" + "；".join(told), flush=True)
    for server, client, _ in sides:
        stop(client.process)
        stop(server.process)
    stop(site.process)


if __name__ == "__main__":
    import asyncio, resource
    resource.setrlimit(resource.RLIMIT_NOFILE, (8192, resource.getrlimit(resource.RLIMIT_NOFILE)[1]))
    for kind in sys.argv[1:] or ["vless", "hy2", "naive", "ss"]:
        measure(kind, int(os.environ.get("ROUNDS", "5")))
