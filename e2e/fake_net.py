"""一个只有自己的小网络：任何地址、任何域名都落到本机，回答“我是谁、你从哪条线路来”。

只在没有网络的容器里用。
"""
import asyncio, ipaddress, json, os, socket, struct, subprocess, zlib

LINES = 6
DEAD = 5  # 这一条的服务器是坏的
# 线路的服务端把收到的东西都转给对应的这个口子，口子就知道是哪条线路送来的。
SINK = 20000
# 线路的服务端听在哪里。
DOOR = 21000
PORTS = [22, 80, 443, 5000, 6881, 8080, 8443]
METHOD, PASSWORD = "aes-128-gcm", "test-password"

ADDRESSES = ["1.1.1.1", "8.8.8.8", "8.8.4.4", "10.1.2.3", "192.168.5.5", "114.114.114.114", "114.3.0.9",
    "203.0.113.9", "198.51.100.7", "100.64.1.8", "172.16.9.8", "240e::1", "2001:db8::5", "fd00::1", "2606:4700::9"]
TAILS = ["one.test", "two.test", "cn-site.test", "x.co.test", "deep.sub.three.test", "none.test"]
HEADS = ["", "www.", "api.", "video.", "ads.", "a.b.", "kw-1.", "x1.", "Xn."]


def answers(name):
    """一个域名的地址。`none.test` 下面的都没有地址。有的只有 IPv4，有的两种都有。"""
    name = name.lower().rstrip(".")
    if not name.endswith(".test") or name.endswith("none.test"):
        return [], []
    n = zlib.crc32(name.encode())
    v4 = [a for a in ADDRESSES if ":" not in a]
    v6 = [a for a in ADDRESSES if ":" in a]
    return [v4[n % len(v4)]], [v6[n // 7 % len(v6)]] if n % 3 == 0 else []


def reply(query):
    end = 12
    labels = []
    while query[end]:
        labels.append(query[end + 1:end + 1 + query[end]].decode())
        end += 1 + query[end]
    kind = struct.unpack("!H", query[end + 1:end + 3])[0]
    v4, v6 = answers(".".join(labels))
    found = {1: v4, 28: v6}.get(kind, [])
    code = 0 if v4 or v6 else 3
    body = b"".join(b"\xc0\x0c" + struct.pack("!HHIH", kind, 1, 60, len(a := ipaddress.ip_address(x).packed)) + a
        for x in found)
    return query[:2] + struct.pack("!HHHHH", 0x8180 | code, 1, len(found), 0, 0) + query[12:end + 5] + body


class Names(asyncio.DatagramProtocol):
    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, at):
        self.transport.sendto(reply(data), at)


async def names_over_tcp(reader, writer):
    try:
        while True:
            size = struct.unpack("!H", await reader.readexactly(2))[0]
            out = reply(await reader.readexactly(size))
            writer.write(struct.pack("!H", len(out)) + out)
    except (asyncio.IncompleteReadError, OSError):
        writer.close()


def who(port):
    return f"线路{port - SINK}" if port > SINK else "直连"


async def greet(reader, writer):
    try:
        data = await reader.read(2000)
        if data[:4] in (b"GET ", b"HEAD"):
            writer.write(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
        elif data:
            writer.write(who(writer.get_extra_info("sockname")[1]).encode() + b" " + data)
        await writer.drain()
        await reader.read(1)
    except OSError:
        pass
    writer.close()


def echo_datagrams(v6, port):
    """回答必须从对方找的那个地址发回去。"""
    level, option = (socket.IPPROTO_IPV6, 50) if v6 else (socket.IPPROTO_IP, 8)
    s = socket.socket(socket.AF_INET6 if v6 else socket.AF_INET, socket.SOCK_DGRAM)
    if v6:
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        s.setsockopt(level, 49, 1)
    else:
        s.setsockopt(level, option, 1)
    s.bind(("::" if v6 else "0.0.0.0", port))
    s.setblocking(False)

    def ready():
        data, extra, _, at = s.recvmsg(2000, 200)
        info = extra[0][2]
        back = info[:16] + bytes(4) if v6 else bytes(4) + info[8:12] + bytes(4)
        try:
            s.sendmsg([who(port).encode() + b" " + data], [(level, option, back)], 0, at)
        except OSError:
            pass
    asyncio.get_running_loop().add_reader(s, ready)


def xray(folder):
    """每条线路一个入口，收到的全部转给对应的口子，不管要去哪里。"""
    good = [n for n in range(1, LINES + 1) if n != DEAD]
    config = {"log": {"loglevel": "error"},
        "inbounds": [{"tag": f"in{n}", "listen": "127.0.0.1", "port": DOOR + n, "protocol": "shadowsocks",
            "settings": {"method": METHOD, "password": PASSWORD, "network": "tcp,udp"}} for n in good],
        "outbounds": [{"tag": f"out{n}", "sendThrough": "127.0.0.1", "protocol": "freedom", "settings": {"redirect": f"127.0.0.1:{SINK + n}",
            "finalRules": [{"action": "allow"}]}} for n in good],
        "routing": {"rules": [{"inboundTag": [f"in{n}"], "outboundTag": f"out{n}"} for n in good]}}
    (folder / "xray.json").write_text(json.dumps(config))
    return [os.environ["TOOLS"] + "/xray", "run", "-c", folder / "xray.json"]


async def open_up():
    for words in ["link set lo up", "route add local 0.0.0.0/0 dev lo", "-6 route add local ::/0 dev lo"]:
        subprocess.run(["ip", *words.split()], check=True)
    with open("/etc/resolv.conf", "w") as f:
        f.write("nameserver 127.0.0.1\n")
    loop = asyncio.get_running_loop()
    await loop.create_datagram_endpoint(Names, ("127.0.0.1", 53))
    await asyncio.start_server(names_over_tcp, "127.0.0.1", 53)
    for port in PORTS + [SINK + n for n in range(1, LINES + 1)]:
        for v6 in [False, True]:
            s = socket.socket(socket.AF_INET6 if v6 else socket.AF_INET)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if v6:
                s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            s.bind(("::" if v6 else "0.0.0.0", port))
            await asyncio.start_server(greet, sock=s, backlog=1000)
            echo_datagrams(v6, port)


def wire(host, port):
    """SOCKS5 里的目标写法。"""
    try:
        a = ipaddress.ip_address(host)
        head = (b"\x01" if a.version == 4 else b"\x04") + a.packed
    except ValueError:
        head = b"\x03" + bytes([len(host)]) + host.encode()
    return head + struct.pack("!H", port)


async def _tcp(core, host, port):
    reader, writer = await asyncio.open_connection("127.0.0.1", core)
    try:
        writer.write(b"\x05\x01\x00")
        await reader.readexactly(2)
        writer.write(b"\x05\x01\x00" + wire(host, port))
        head = await reader.readexactly(4)
        if head[1]:
            return "拒绝"
        size = {1: 4, 4: 16}.get(head[3]) or (await reader.readexactly(1))[0]
        await reader.readexactly(size + 2)
        writer.write(b"hello")
        return (await reader.read(200)).decode().split(" ")[0] or "拒绝"
    finally:
        writer.close()


async def _udp(core, host, port):
    reader, writer = await asyncio.open_connection("127.0.0.1", core)
    loop = asyncio.get_running_loop()
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setblocking(False)
    try:
        writer.write(b"\x05\x01\x00")
        await reader.readexactly(2)
        writer.write(b"\x05\x03\x00" + wire("0.0.0.0", 0))
        head = await reader.readexactly(10)
        if head[1]:
            return "拒绝"
        s.connect(("127.0.0.1", struct.unpack("!H", head[8:])[0]))
        for _ in range(3):
            await loop.sock_sendall(s, bytes(3) + wire(host, port) + b"hello")
            try:
                got = await asyncio.wait_for(loop.sock_recv(s, 2000), 1.5)
                size = {1: 4, 4: 16}.get(got[3]) or got[4] + 1
                return got[4 + size + 2:].decode().split(" ")[0]
            except TimeoutError:
                pass
        return "拒绝"
    finally:
        s.close()
        writer.close()


async def ask(core, kind, host, port):
    """经核心去一个地方，回答是哪条线路、直连还是拒绝。"""
    try:
        return await asyncio.wait_for((_tcp if kind == "tcp" else _udp)(core, host, port), 8)
    except (OSError, asyncio.IncompleteReadError):
        return "拒绝"
    except TimeoutError:
        return "没反应"
