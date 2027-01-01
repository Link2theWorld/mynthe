#!/usr/bin/env python3
"""反复开关很多连接，看内存会不会越用越多。用法：endurance.py <协议> <分钟>

在容器里跑（见 weak_net.sh 的环境），免得把 Mac 的临时端口用光。
每一轮：八百条加密网站的小连接，再半途丢下两百条下载，歇几秒，记一次内存。
"""
import ssl
from concurrent.futures import ThreadPoolExecutor
from rig import *

kind, minutes = sys.argv[1], float(sys.argv[2])
site = Site(1)
server = Server(kind, site)
core = Mynthe(server)
name, port = site.url("big", True).split("/")[2].split(":")
trust = ssl.create_default_context(cafile=str(CERTS / "root.pem"))


def one(whole):
    try:
        with socket.create_connection(("127.0.0.1", core.port), 20) as c:
            c.settimeout(20)
            c.sendall(b"\x05\x01\x00\x05\x01\x00\x01\x7f\0\0\x01" + int(port).to_bytes(2, "big"))
            got = b""
            while len(got) < 12:
                got += c.recv(12 - len(got)) or sys.exit("断了")
            with trust.wrap_socket(c, server_hostname=name) as t:
                t.sendall(f"GET /big HTTP/1.1\r\nHost: {name}\r\nConnection: close\r\n\r\n".encode())
                n = len(t.recv(1000))
                while whole and (data := t.recv(1 << 18)):
                    n += len(data)
                return n > 1 << 20 or not whole
    except Exception:
        return False


end, turn, total, bad = time.time() + minutes * 60, 0, 0, 0
with ThreadPoolExecutor(16) as pool:
    while time.time() < end:
        results = list(pool.map(one, [i % 5 != 4 for i in range(1000)]))
        turn, total, bad = turn + 1, total + 1000, bad + results.count(False)
        time.sleep(4)
        if turn <= 3 or turn % 5 == 0:
            print(f"{kind} 开过 {total} 条，失败 {bad} 条，内存 {usage(core.process.pid)[1] / 1024:.1f} MB", flush=True)
core.stop()
stop(server.process)
