#!/usr/bin/env python3
"""和Concord比：速度、处理器、内存。两个核心交替跑，每项取中位数。

用法：e2e/compare.py <vless|hy2|naive> [speed|memory|all] [轮数，默认 5]
结果同时写进 .work/比较/<协议>-<机器>.json。
"""
import asyncio, platform, statistics, struct, threading
from rig import *

CORES = [Mynthe, Concord]
if os.environ.get("MIHOMO"):  # 它的程序放在哪里
    CORES.append(Mihomo)
IDLE = 1000
# Concord 走 Naive 时，超过 250 条后面的就卡住，只好少量一些。
IDLE_NAIVE = 200


def median(values):
    return statistics.median(values)


class Watch(threading.Thread):
    """盯着一个进程，记下它占用内存的最高值。"""

    def __init__(self, pid):
        super().__init__(daemon=True)
        self.pid, self.peak, self.going = pid, 0, True

    def run(self):
        while self.going:
            with contextlib.suppress(ValueError):
                self.peak = max(self.peak, usage(self.pid)[1])
            time.sleep(0.05)

    def end(self):
        self.going = False
        self.join()
        return self.peak


def timed(core, work):
    """做一件事，返回 {"用时", "处理器"}。"""
    before, start = usage(core.process.pid)[0], time.time()
    work()
    took = time.time() - start
    time.sleep(0.05)
    return {"用时": took, "处理器": usage(core.process.pid)[0] - before}


def download(core, url, count):
    """同时开 `count` 个 curl 下载，都要成功。"""
    form = "%{http_code} %{size_download}"
    host = url.split("/")[2]
    args = ["curl", "-sS", "--proxy", f"socks5://127.0.0.1:{core.port}", "--connect-to", f"{host}:127.0.0.1:{host.split(':')[1]}",
        "--cacert", str(CERTS / "root.pem"), "--max-time", "120", "-o", "/dev/null", "-w", form, url]
    all_of_them = [subprocess.Popen(args, stdout=subprocess.PIPE, text=True) for _ in range(count)]
    answers = [p.communicate()[0] for p in all_of_them]
    if len(set(answers)) != 1 or not answers[0].startswith("200 "):
        raise SystemExit(f"{core.name} 下载失败：{answers}\n{open(core.process.log).read()[-2000:]}")


async def dial(core, dest):
    r, w = await asyncio.wait_for(asyncio.open_connection("127.0.0.1", core.port), 20)
    w.write(b"\x05\x01\x00\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack(">H", dest))
    head = await asyncio.wait_for(r.readexactly(12), 20)
    if head[3]:
        raise SystemExit(f"{core.name} 拒绝了连接")
    return r, w


def burst(core, dest, count=50, times=1):
    """`count` 个新连接一起来，各取一个小网页。重复 `times` 次。"""
    async def one():
        r, w = await dial(core, dest)
        w.write(b"GET /small HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        # 收到内容就算完，不等断开：Xray 服务端会晚一秒才断，和核心无关。
        await asyncio.wait_for(r.readuntil(b"\r\n\r\nhello\n"), 20)
        w.close()

    async def everyone():
        for _ in range(times):
            await asyncio.gather(*[one() for _ in range(count)])
    asyncio.run(everyone())


SPEED = {
    "单条下载（加密网站）": lambda core, site: download(core, site.url("big"), 1),
    "单条下载（不加密）": lambda core, site: download(core, site.url("big", False), 1),
    "八条同时下载": lambda core, site: download(core, site.url("big"), 8),
    "五十个小连接，连做十遍": lambda core, site: burst(core, site.http, 50, 10),
}


def speed(kind, rounds):
    site = Site(big=int(os.environ.get("BIG_MB", "300")))
    server = Server(kind, site)
    cores = [make(server) for make in CORES]
    for core in cores:  # 先热身，不算数
        burst(core, site.http)
    result = {}
    for what, work in SPEED.items():
        runs = {core.name: [] for core in cores}
        for turn in range(rounds):
            for core in cores if turn % 2 == 0 else reversed(cores):
                runs[core.name].append(timed(core, lambda: work(core, site)))
        result[what] = {name: {k: median([r[k] for r in all_runs]) for k in all_runs[0]}
            for name, all_runs in runs.items()}
        line = "；".join(f"{name} {v['用时']:.3f} 秒，处理器 {v['处理器']:.2f} 秒" for name, v in result[what].items())
        print(f"{kind} {what}：{line}", flush=True)
    for core in cores:
        core.stop()
    return result


async def talker():
    """回声服务，给空闲连接用。"""
    async def serve(r, w):
        with contextlib.suppress(OSError, asyncio.IncompleteReadError):
            while data := await r.read(100):
                w.write(data)
        w.close()
    server = await asyncio.start_server(serve, "127.0.0.1", 0, backlog=1024)
    return server, server.sockets[0].getsockname()[1]


async def idle(core, count, whose=None):
    """开这么多条空闲连接，量 `whose`（不写就是核心自己）占多少内存。"""
    server, dest = await talker()
    held = []
    for _ in range(count // 50):
        held += await asyncio.gather(*[dial(core, dest) for _ in range(50)])
    for r, w in held:  # 每条都真的说过话
        w.write(b"hello")
        await asyncio.wait_for(r.readexactly(5), 20)
    await asyncio.sleep(25)  # 等核心把用不着的还回去
    now = usage((whose or core).process.pid)[1]
    for r, w in held:  # 空闲过后还能用
        w.write(b"again")
        await asyncio.wait_for(r.readexactly(5), 20)
        w.close()
    server.close()
    return now


def rest():
    """前面的小连接用掉的本机端口，要过一会儿系统才还回来（Mac 半分钟，Linux 一分钟）。"""
    time.sleep(35 if sys.platform == "darwin" else 62)


def memory(kind, rounds):
    import resource
    resource.setrlimit(resource.RLIMIT_NOFILE, (8192, resource.getrlimit(resource.RLIMIT_NOFILE)[1]))
    site = Site(big=int(os.environ.get("BIG_MB", "300")))
    server = Server(kind, site)
    runs = {make.name: [] for make in CORES}
    many = IDLE_NAIVE if kind == "naive" else IDLE
    for _ in range(rounds):
        for make in CORES:
            core = make(server)
            time.sleep(2)
            one = {"刚启动": usage(core.process.pid)[1]}
            burst(core, site.http, 1)
            one["一条连接后"] = usage(core.process.pid)[1]
            rest()
            one[f"{many} 条空闲"] = asyncio.run(idle(core, many))
            core.stop()
            core = make(server)
            watch = Watch(core.process.pid)
            watch.start()
            download(core, site.url("big"), 8)
            one["满载最高"] = watch.end()
            core.stop()
            runs[make.name].append(one)
    if many < IDLE:
        core = Mynthe(server)
        print(f"{kind} {IDLE} 条空闲：只有Mynthe做得到，{asyncio.run(idle(core, IDLE)) / 1024:.1f} MB", flush=True)
        core.stop()
    result = {}
    for what in runs[CORES[0].name][0]:
        result[what] = {name: median([r[what] for r in all_runs]) / 1024 for name, all_runs in runs.items()}
        print(f"{kind} {what}：" + "；".join(f"{n} {v:.1f} MB" for n, v in result[what].items()), flush=True)
    return result


if __name__ == "__main__":
    words = sys.argv[1:]
    if not words or words[0] not in {"vless", "hy2", "naive"}:
        raise SystemExit(__doc__)
    what = words[1] if len(words) > 1 else "all"
    rounds = int(words[2]) if len(words) > 2 else 5
    out = {}
    if what in ("speed", "all"):
        out["速度"] = speed(words[0], rounds)
    if what in ("memory", "all"):
        out["内存"] = memory(words[0], min(rounds, 3))
    folder = ROOT / ".work/比较"
    folder.mkdir(parents=True, exist_ok=True)
    with open(folder / f"{words[0]}-{what}-{platform.system()}.json", "w") as f:
        json.dump(out, f, ensure_ascii=False, indent=1)
