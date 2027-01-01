#!/usr/bin/env python3
"""换网络时要等多久：旧连接忽然收不到任何东西，新开的正常。新旧两个核心都量。

用法：uv run --with pyyaml e2e/switch_net.py [轮数]

一种是只有一个网页在等，报错了才重开；一种是像浏览器那样，每秒新开一个网页。
量的都是从换网络到头一个网页打开用了几秒，最多等一分钟。

平时靠中间人收了不转，系统会以为对方收到了。设 `CUT=1` 就真的把旧连接的包全丢掉，和真断路一样，
要管理员，只能在没有外网的容器里跑，用 `WHAT=switch_net e2e/whole_machine.sh`。
"""
import asyncio, concurrent.futures, contextlib, os, pathlib, statistics, subprocess, sys, threading, time

from rig import Concord, Mihomo, Mynthe, Server, Site, curl, port

MOST = 60


class Road:
    """站在核心和服务端中间转发。`switch()` 以后，已有的连接不断开，但再也收不到东西。"""

    def __init__(self, server):
        self.to, self.port, self.age = server.port, port(), 0
        self.loop = asyncio.new_event_loop()
        threading.Thread(target=self.loop.run_forever, daemon=True).start()
        asyncio.run_coroutine_threadsafe(self.open(server.kind == "hy2"), self.loop).result()

    def switch(self, _core):
        self.age += 1

    async def open(self, udp):
        if udp:
            await self.loop.create_datagram_endpoint(lambda: Front(self), ("127.0.0.1", self.port))
        else:
            await asyncio.start_server(self.tcp, "127.0.0.1", self.port)

    async def tcp(self, reader, writer):
        born = self.age
        far_reader, far_writer = await asyncio.open_connection("127.0.0.1", self.to)

        async def copy(source, sink):
            while data := await source.read(65536):
                if born == self.age:
                    sink.write(data)
                    await sink.drain()
            if born == self.age:
                sink.close()

        await asyncio.gather(copy(reader, far_writer), copy(far_reader, writer), return_exceptions=True)


class Cut:
    """不站在中间。`switch()` 以后，这个核心已有的连接一个包也过不去，新开的正常。"""

    def __init__(self, server):
        self.port, self.kind = server.port, server.kind
        subprocess.run(["nft", "add table inet cut; add chain inet cut gone { type filter hook input priority 0; }"], check=True)

    def switch(self, core):
        mine, rules = set(), []
        for f in pathlib.Path(f"/proc/{core.process.pid}/fd").iterdir():
            with contextlib.suppress(FileNotFoundError):  # 刚好关掉的
                mine.add(os.readlink(f))
        for what in ("tcp", "tcp6", "udp", "udp6"):
            for line in pathlib.Path(f"/proc/net/{what}").read_text().splitlines()[1:]:
                words = line.split()
                near, far = (int(w.rsplit(":", 1)[1], 16) for w in words[1:3])
                # 程序连代理口子用的那些不算。
                if f"socket:[{words[9]}]" in mine and near != core.port and (what[0] == "u" or far == self.port):
                    rules += [f"add rule inet cut gone {what[:3]} {side} {near} drop" for side in ("sport", "dport")]
        assert rules or self.kind == "vless", f"{core.name} 没找到旧的 {self.kind} 连接"
        if rules:
            subprocess.run(["nft", "; ".join(rules)], check=True)


class Front(asyncio.DatagramProtocol):
    def __init__(self, road):
        self.road, self.backs = road, {}

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, client):
        asyncio.ensure_future(self.forward(data, client))

    async def forward(self, data, client):
        if client not in self.backs:
            made = self.road.loop.create_datagram_endpoint(
                lambda: Back(self, client), remote_addr=("127.0.0.1", self.road.to))
            self.backs[client] = (self.road.age, asyncio.ensure_future(made))
        born, made = self.backs[client]
        back, _ = await made
        if born == self.road.age:
            back.sendto(data)


class Back(asyncio.DatagramProtocol):
    def __init__(self, front, client):
        self.front, self.client = front, client

    def datagram_received(self, data, _):
        if self.front.backs[self.client][0] == self.front.road.age:
            self.front.transport.sendto(data, self.client)


def lonely(core, url):
    """只有一个网页在等，报错了才重开。"""
    start = time.time()
    while (left := MOST - (time.time() - start)) > 0:
        if curl(core, url, seconds=left)["code"] == 200:
            return time.time() - start
        time.sleep(0.2)
    return MOST


def busy(core, url):
    """每秒新开一个网页，不管前面的好了没有。"""
    start, found = time.time(), []

    def one():
        if curl(core, url, seconds=MOST)["code"] == 200:
            found.append(time.time() - start)

    while not found and time.time() - start < MOST:
        threading.Thread(target=one, daemon=True).start()
        time.sleep(1)
    return min(found, default=MOST)


def once(core, road, url, way):
    for _ in range(3):
        assert curl(core, url, seconds=10)["code"] == 200
    road.switch(core)
    took = way(core, url)
    core.stop()
    return took


def main():
    rounds = int(sys.argv[1]) if len(sys.argv) > 1 else 5
    site, url, jobs = Site(1), None, []
    url = site.url("small")
    with concurrent.futures.ThreadPoolExecutor(100) as pool:
        for kind in ("hy2", "naive", "vless"):
            server = Server(kind, site)
            for way in (lonely, busy):
                # mihomo 的 Naive 只认公开签发的证书，连不上测试用的服务端。
                third = [Mihomo] if os.environ.get("MIHOMO") and kind != "naive" else []
                for make in [Mynthe, Concord, *third]:
                    for _ in range(rounds):
                        road = (Cut if os.environ.get("CUT") else Road)(server)
                        near = Server.__new__(Server)
                        near.__dict__ = {**server.__dict__, "port": road.port}
                        jobs.append((kind, way.__doc__, make.name, pool.submit(once, make(near), road, url, way)))
        seen = {}
        for kind, way, name, job in jobs:
            seen.setdefault((kind, way), {}).setdefault(name, []).append(job.result())
    for (kind, way), both in seen.items():
        show = "；".join(f"{n} {statistics.median(v):.1f} 秒（{min(v):.1f} 到 {max(v):.1f}）" for n, v in both.items())
        print(f"{kind} {way.rstrip('。')}：{show}")


main()
