#!/usr/bin/env python3
"""正下着大文件，出口地址忽然变了（换了网络、路由器重启）：HY2 的连接接不接得上，停顿多久。

用法：uv run --with pyyaml e2e/readdress.py [轮数]

站在核心和官方服务端中间，到点就换一个来源端口，旧端口再也不收。服务端只能靠新来源继续。
下完以后核对大小；另外量最长一次没收到东西的时间。
"""
import asyncio, socket, sys, threading, time

from rig import Mynthe, Concord, Server, Site, port

SPEED = 4 << 20  # 每秒放行这么多，让下载跑得够久
BIG = 30


class Road:
    def __init__(self, to):
        self.to, self.port = to, port(socket.SOCK_DGRAM)
        self.front = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.front.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
        self.front.bind(("127.0.0.1", self.port))
        self.client, self.stopped = None, False
        self.switch()
        threading.Thread(target=self.up, daemon=True).start()

    def switch(self):
        """换一个来源端口。"""
        back = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        back.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
        back.connect(("127.0.0.1", self.to))
        self.back = back
        threading.Thread(target=self.down, args=(back,), daemon=True).start()

    def up(self):
        while True:
            data, self.client = self.front.recvfrom(65536)
            try:
                self.back.send(data)
            except OSError:
                pass

    def down(self, back):
        passed, since = 0, time.time()
        while True:
            try:
                data = back.recv(65536)
            except OSError:
                continue
            if back is not self.back:
                return
            passed += len(data)
            ahead = passed / SPEED - (time.time() - since)
            if ahead > 0.02:
                time.sleep(ahead)
            self.front.sendto(data, self.client)


def once(make, server, site):
    road = Road(server.port)
    near = Server.__new__(Server)
    near.__dict__ = {**server.__dict__, "port": road.port}
    core = make(near)
    try:
        c = socket.create_connection(("127.0.0.1", core.port), 30)
        c.settimeout(40)
        c.sendall(b"\x05\x01\x00\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + site.http.to_bytes(2, "big"))
        got = b""
        while len(got) < 12:
            got += c.recv(12 - len(got)) or sys.exit("断开了")
        c.sendall(b"GET /big HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        threading.Timer(2, road.switch).start()
        total, last, worst = 0, time.time(), 0
        while data := c.recv(1 << 18):
            total += len(data)
            worst, last = max(worst, time.time() - last), time.time()
        return total >= BIG << 20, worst
    except OSError as e:
        return False, str(e)
    finally:
        core.stop()


def main():
    site = Site(BIG)
    server = Server("hy2", site)
    for make in (Mynthe, Concord):
        for _ in range(int(sys.argv[1]) if len(sys.argv) > 1 else 3):
            good, worst = once(make, server, site)
            print(make.name, "下完了" if good else "断了", f"最长停顿 {worst if isinstance(worst, str) else round(worst, 2)}", flush=True)


main()
