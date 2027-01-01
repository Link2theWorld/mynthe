"""开很多条加密网站的连接，每条下载一兆，数断掉几条。用法：streams.py <协议> <条数> [新|旧]

一次别超过三千条，也别连着跑：Mac 的临时端口只有一万六千个，用完要等半分钟。
"""
from rig import *
import ssl, collections
from concurrent.futures import ThreadPoolExecutor
kind, total = sys.argv[1], int(sys.argv[2])
site = Site(1); server = Server(kind, site)
core = (Concord if sys.argv[3:] == ["旧"] else Mynthe)(server)
url = site.url("big", True); host = url.split("/")[2]; name, port = host.split(":")
ctx = ssl.create_default_context(cafile=str(CERTS/"root.pem"))
def one(_):
    try:
        c = socket.create_connection(("127.0.0.1", core.port), 20); c.settimeout(20)
        c.sendall(b"\x05\x01\x00\x05\x01\x00\x01\x7f\0\0\x01" + int(port).to_bytes(2, "big"))
        got = b""
        while len(got) < 12: got += c.recv(12 - len(got)) or b"!" * 99
        with ctx.wrap_socket(c, server_hostname=name) as t:
            t.sendall(f"GET /big HTTP/1.1\r\nHost: {name}\r\nConnection: close\r\n\r\n".encode())
            n = 0
            while d := t.recv(1 << 18): n += len(d)
            return "好" if n > 1 << 20 else f"短了"
    except Exception as e: return type(e).__name__
start = time.time()
with ThreadPoolExecutor(16) as pool: print(kind, core.name, dict(collections.Counter(pool.map(one, range(total)))), f"{time.time()-start:.0f} 秒")
core.stop(); stop(server.process)
