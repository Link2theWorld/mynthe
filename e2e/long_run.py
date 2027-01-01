#!/usr/bin/env python3
"""像 Myntra 那样开着核心连跑很久：四种线路轮着开网页、下文件，定时换配置、选线路、断服务端。

用法：e2e/long_run.py <核心> <小时> <记到哪个文件>。每半小时记一行：内存、线程、失败数、快慢。
很轻：平均每秒三四个小请求。服务端、网站都在本机，不出网。
"""
import asyncio, signal, statistics

from rig import *
from front import Front
from walkthrough import ss_server

KINDS = ("vless", "hy2", "naive", "ss")
OLD = "concord" in sys.argv[1]


class World:
    def __init__(self):
        self.sites = {kind: Site(big=5) for kind in KINDS}
        self.servers = {kind: Server(kind, self.sites[kind]) for kind in KINDS[:3]}
        self.ss = ss_server(self.sites["ss"])
        self.at = port()

    def config(self, turn):
        """每次换的都不一样：一多半只动规则，偶尔动线路。"""
        lines = [dict(name=f"{k}线", server="127.0.0.1", port=s.port, **s.clash)
                 for k, s in self.servers.items()]
        lines.append(dict(name="ss线", type="ss", server="127.0.0.1", port=self.ss, cipher="aes-128-gcm", password="secret", udp=True))
        lines.append(dict(name=f"多的{turn // 3}", type="ss", server="127.0.0.1", port=9, cipher="aes-128-gcm", password=str(turn)))
        groups = [dict(name=k, type="select", proxies=[f"{k}线", "DIRECT"]) for k in KINDS]
        rules = [f"DOMAIN,n{n}.example,REJECT" for n in range(turn % 5 * 100)]
        rules += [f"DST-PORT,{s.http}/{s.https},{k}" for k, s in self.sites.items()] + ["MATCH,REJECT"]
        # 测试证书：Mynthe 从命令行给，Concord 写在配置里。
        trust = {"tls": {"custom-certificates": [(CERTS / "root.pem").read_text()]}} if OLD else {}
        return json.dumps({**trust, "mixed-port": self.at, "mode": "rule", "log-level": "warning", "find-process-mode": "always", "proxies": lines, "proxy-groups": groups, "rules": rules}, ensure_ascii=False)


class Tally:
    def __init__(self):
        self.good, self.bad, self.why, self.took = 0, 0, {}, []

    def add(self, kind, ok, took, calm):
        if ok:
            self.good += 1
            self.took.append(took)
        elif calm:
            self.bad += 1
            self.why[kind] = self.why.get(kind, 0) + 1


async def fetch(at, url, size):
    began = time.monotonic()
    p = await asyncio.create_subprocess_exec("curl", "-s", "-o", "/dev/null", "-m", "30", "-w", "%{http_code} %{size_download}",
        "--cacert", str(CERTS / "root.pem"), "--resolve", f"{NAME}:{url.split(':')[2].split('/')[0]}:127.0.0.1",
        "-x", f"socks5://127.0.0.1:{at}", url, stdout=subprocess.PIPE)
    out, _ = await p.communicate()
    return out == f"200 {size}".encode(), time.monotonic() - began


async def main(binary, hours, log):
    world, tally, turn = World(), Tally(), 0
    log = open(log, "a", buffering=1)
    end, began, told = time.time() + float(hours) * 3600, time.time(), 0
    async with Front(binary, more=() if OLD else ("--trust", CERTS / "root.pem")) as f:
        await f.greet()
        print((await f.apply(world.config(0), {k: f"{k}线" for k in KINDS}))["warnings"] or "没有提醒", file=log)
        await f.ask("engine.start")
        feeds = [await f.watch(w, p) for w, p in [("connection.watch", {"counters": True}), ("traffic.watch", {}), ("proxy.watch", {})]]
        busy_until = 0.0  # 服务端刚断过，这段时间不通不算错

        async def drain(queue):
            while True:
                if (await queue.get()).get("resync"):
                    print("要重新订阅", file=log)
        ears = [asyncio.create_task(drain(q)) for _, q in feeds]
        # 每种线路一条一直开着的连接，隔一阵说句话。
        while time.time() < end and f.core.returncode is None:
            turn += 1
            calm = time.monotonic() > busy_until
            async def one(kind, n):
                site = world.sites[kind]
                big = n == 0 and turn % 4 == 0
                ok, took = await fetch(world.at, site.url("big" if big else "small", n % 2 == 0), 5 << 20 if big else 6)
                tally.add(kind, ok, 0 if big else took, calm)
            await asyncio.gather(*(one(k, n) for k in KINDS for n in range(8)))
            if turn % 40 == 0:
                await f.apply(world.config(turn // 40), {k: f"{k}线" for k in KINDS})
            if turn % 90 == 0:
                for to in ("DIRECT", "hy2线"):
                    await f.ask("proxy.select", {"group": "hy2", "proxy": to})
            if turn % 60 == 0:
                with contextlib.suppress(Exception):
                    await f.ask("delay.test", {"proxy": "vless线", "url": world.sites["vless"].url("small", False), "timeout": 3000})
            if turn % 360 == 0:
                # 服务端重启：口子不变，断十秒。
                kind = KINDS[turn // 360 % 3]
                old = world.servers[kind]
                old.process.send_signal(signal.SIGSTOP)
                await asyncio.sleep(10)
                old.process.send_signal(signal.SIGCONT)
                busy_until = time.monotonic() + 40
            if time.time() - told > 1800:
                told = time.time()
                cpu, memory = usage(f.core.pid)
                threads = len(os.listdir(f"/proc/{f.core.pid}/task")) if os.path.isdir("/proc") else 0
                files = len(os.listdir(f"/proc/{f.core.pid}/fd")) if os.path.isdir("/proc") else 0
                took = sorted(t for t in tally.took if t) or [0]
                print(f"{(told - began) / 3600:.1f} 小时：成 {tally.good}，败 {tally.bad} {tally.why or ''}，一半在 {statistics.median(took) * 1000:.0f} 毫秒内、"
                      f"百分之九十九在 {took[len(took) * 99 // 100] * 1000:.0f} 毫秒内，内存 {memory / 1024:.1f} 兆，处理器共 {cpu:.0f} 秒，线程 {threads}，打开的文件 {files}", file=log)
                tally.took.clear()
            await asyncio.sleep(8)
        print("跑完了" if f.core.returncode is None else f"核心停了：{f.core.returncode}", file=log)
        for e in ears:
            e.cancel()


if __name__ == "__main__":
    asyncio.run(main(*sys.argv[1:4]))
