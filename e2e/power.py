#!/usr/bin/env python3
"""像平时上网那样零零散散地来连接，界面也开着，看核心一共用掉多少处理器。
用法：e2e/power.py <核心> [<核心> …]。每秒来几条、一共一分钟，然后什么都不做再看半分钟。"""
import asyncio, sys

from rig import *
from front import Front


async def go(binary):
    old = "concord" in binary
    site = Site(big=1)
    servers = {k: Server(k, site) for k in ("vless", "hy2", "naive")}
    at = port()
    lines = [dict(name=k, server="127.0.0.1", port=s.port, **s.clash) for k, s in servers.items()]
    config = {"mixed-port": at, "mode": "rule", "log-level": "warning", "find-process-mode": "always", "proxies": lines,
              "proxy-groups": [{"name": "选", "type": "select", "proxies": list(servers)}], "rules": ["MATCH,选"]}
    if old:
        config["tls"] = {"custom-certificates": [(CERTS / "root.pem").read_text()]}

    async def one():
        r, w = await asyncio.open_connection("127.0.0.1", at)
        w.write(b"CONNECT 127.0.0.1:%d HTTP/1.1\r\nHost: x\r\n\r\n" % site.http)
        await r.readuntil(b"\r\n\r\n")
        w.write(b"GET /small HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        await r.readuntil(b"hello\n")
        w.close()

    async with Front(binary, more=() if old else ("--trust", CERTS / "root.pem")) as f:
        await f.greet()
        await f.apply(json.dumps(config, ensure_ascii=False), {"选": "vless"})
        await f.ask("engine.start")
        for what in ("connection.watch", "traffic.watch", "proxy.watch"):
            _, q = await f.watch(what, {"counters": True} if what == "connection.watch" else {})
            asyncio.create_task(drain(q))
        told = []
        for kind in servers:
            await f.ask("proxy.select", {"group": "选", "proxy": kind})
            await one()
            await asyncio.sleep(1)
            began = usage(f.core.pid)[0]
            for _ in range(40):  # 每半秒来一小把
                await asyncio.gather(*(one() for _ in range(6)))
                await asyncio.sleep(0.5)
            told.append(f"{kind} 每条 {(usage(f.core.pid)[0] - began) / 240 * 1000:.2f} 毫秒")
        await asyncio.sleep(3)
        began = usage(f.core.pid)[0]
        await asyncio.sleep(30)
        told.append(f"闲着每分钟 {(usage(f.core.pid)[0] - began) * 2000:.0f} 毫秒，内存 {usage(f.core.pid)[1] / 1024:.1f} 兆")
    print(("Concord" if old else "Mynthe") + "：" + "；".join(told))
    for s in servers.values():
        stop(s.process)
    stop(site.process)


async def drain(queue):
    while True:
        await queue.get()


for binary in sys.argv[1:]:
    asyncio.run(go(binary))
