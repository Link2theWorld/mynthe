"""Naive 同时开很多条连接，看从第几条起没有回应。用法：many.py <条数> [old]

写 old 是测 Myntra 现在用的核心。先打印和服务器之间有几条底层连接，再列出没回应的编号。
"""
import asyncio, collections, importlib, os, resource, sys
from rig import *
m = importlib.import_module("compare")
resource.setrlimit(resource.RLIMIT_NOFILE, (8192, resource.getrlimit(resource.RLIMIT_NOFILE)[1]))
site = Site(1); server = Server("naive", site); core = (Concord if "old" in sys.argv else Mynthe)(server)
async def go():
    srv, dest = await m.talker(); held=[]; bad=collections.Counter()
    for _ in range(int(sys.argv[1])//50): held += await asyncio.gather(*[m.dial(core, dest) for _ in range(50)])
    async def one(i, r, w):
        w.write(b"hello")
        try: await asyncio.wait_for(r.readexactly(5), 4)
        except Exception as e: bad[type(e).__name__]+=1; return i
    print("坏的", [i for i in await asyncio.gather(*[one(i,r,w) for i,(r,w) in enumerate(held)]) if i is not None][:60], bad)
asyncio.run(go())
os.system(f"lsof -nP -p {core.process.pid} 2>/dev/null | grep -c ':{server.port} (ESTAB'")
