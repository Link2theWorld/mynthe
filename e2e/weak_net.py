#!/usr/bin/env python3
"""又慢又丢包的网络上，和 Concord、mihomo 比。由 weak_net.sh 在容器里调用。

参数：<协议> [轮数] [哪种网络 …]，网络的名字见 `NETS`。

只有核心和线路服务器之间的来回加了延迟和丢包，本机程序和测试网站两头不受影响。
每一项几个核心交替跑，取中位数。
"""
import statistics, threading
from rig import *

# 名字：来回延迟（毫秒）、丢包（每个方向，百分之几）、带宽（兆）
NETS = {"跨洋": (150, 0, 200), "丢一点": (150, 0.5, 200), "丢很多": (150, 3, 200)}
DOWN_MB = int(os.environ.get("DOWN_MB") or 5)
UP_MB = int(os.environ.get("UP_MB") or 2)


def run(*words):
    subprocess.run([str(w) for w in words], check=True, capture_output=True)


def shape(at, delay, loss, rate):
    """只给来去 `at` 这个端口的包加延迟和丢包。"""
    subprocess.run(["tc", "qdisc", "del", "dev", "lo", "root"], capture_output=True)
    run("tc", "qdisc", "add", "dev", "lo", "root", "handle", "1:", "prio", "bands", "4", "priomap", *["0"] * 16)
    for band, side in ((2, "sport"), (3, "dport")):
        lose = ["loss", f"{loss}%"] if loss else []
        run("tc", "qdisc", "add", "dev", "lo", "parent", f"1:{band}", "netem", "limit", 20000,
            "delay", f"{delay / 2}ms", *lose, "rate", f"{rate}mbit")
        run("tc", "filter", "add", "dev", "lo", "parent", "1:", "protocol", "ip", "u32",
            "match", "ip", side, at, "0xffff", "flowid", f"1:{band}")


def sink():
    """收下约定的字节数，回一个字。量上传用。"""
    server = socket.create_server(("127.0.0.1", 0), backlog=64)

    def serve():
        while True:
            c, _ = server.accept()
            threading.Thread(target=take, args=(c,), daemon=True).start()

    def take(c):
        with c:
            left = UP_MB << 20
            while left > 0 and (data := c.recv(1 << 18)):
                left -= len(data)
            c.sendall(b"!")
    threading.Thread(target=serve, daemon=True).start()
    return server.getsockname()[1]


def dial(core, dest):
    c = socket.create_connection(("127.0.0.1", core.port), 30)
    c.settimeout(120)
    c.sendall(b"\x05\x01\x00\x05\x01\x00\x01" + socket.inet_aton(core.inside) + dest.to_bytes(2, "big"))
    got = b""
    while len(got) < 12:
        got += c.recv(12 - len(got)) or sys.exit(f"{core.name} 断开了")
    return c


def small(core, site, _):
    with dial(core, site.http) as c:
        c.sendall(b"GET /small HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        got = b""
        while not got.endswith(b"hello\n"):
            got += c.recv(4096) or sys.exit(f"{core.name} 断开了")


def down(core, site, _):
    with dial(core, site.http) as c:
        c.sendall(b"GET /big HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        total = 0
        while total < DOWN_MB << 20:
            total += len(c.recv(1 << 18) or sys.exit(f"{core.name} 断开了"))


def up(core, _, dest):
    with dial(core, dest) as c:
        c.sendall(bytes(UP_MB << 20))
        c.recv(1) or sys.exit(f"{core.name} 断开了")


def timed(work, *args):
    start = time.time()
    work(*args)
    return time.time() - start


def main():
    kind, rounds = sys.argv[1], int((sys.argv[2:] or [5])[0])
    # 回环网卡平时一个包有六万多字节，丢一个就丢一大片，和真的网络不像。
    run("ip", "link", "set", "lo", "mtu", 1500)
    run("ethtool", "-K", "lo", "tso", "off", "gso", "off", "gro", "off")
    site, dest = Site(DOWN_MB), sink()
    for name in sys.argv[3:] or NETS:
        delay, loss, rate = NETS[name]
        server = Server(kind, site)
        cores = [Mynthe(server), Concord(server)]
        if "MIHOMO" in os.environ and kind != "naive":
            cores.append(Mihomo(server))
        shape(server.port, delay, loss, rate)
        for core in cores:  # 热身：头一次连接的握手不算
            small(core, site, dest)
        for what, work, times in (("开小网页", small, 4), (f"下载 {DOWN_MB} 兆", down, 1), (f"上传 {UP_MB} 兆", up, 1)):
            if os.environ.get("ONLY", "") not in what:
                continue
            took = {core.name: [] for core in cores}
            for turn in range(rounds):
                for core in cores if turn % 2 == 0 else reversed(cores):
                    took[core.name] += [timed(work, core, site, dest) for _ in range(times)]
            print(f"{kind} {name}（来回 {delay} 毫秒，丢 {loss}%）{what}："
                + "；".join(f"{n} {statistics.median(t):.2f} 秒（最慢 {max(t):.2f}）" for n, t in took.items()), flush=True)
            if os.environ.get("EACH"):
                print(json.dumps(took, ensure_ascii=False), flush=True)
        for core in cores:
            core.stop()
        stop(server.process)


main()
