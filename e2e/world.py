"""整机测试共用的“世界”，由 `whole_machine.py` 和 `router.py` 用。

“外面”是路由器加整个互联网：什么地址都由它答应，里面还开着一台线路服务器。
外面的每个服务都看来的是谁：从家里的地址直接来的是“直连”，由线路服务器转来的是“线路”。
外面还在网线上抓包：除了发往线路服务器的，一个都不该有。
"""
import asyncio, collections, ipaddress, json, os, pathlib, random, re, signal, socket, struct, subprocess, sys, tempfile, time

from fake_net import METHOD, PASSWORD, names_over_tcp, reply

WORK = pathlib.Path(tempfile.mkdtemp())
LINE = ("198.51.100.1", 18001)
LINE_PORTS = range(18001, 18050)  # 各种线路的服务器都开在这一段
BIG = 3_000_000
# 两根网线：网卡名、家里的地址、外面的地址。
WIRES = [("h0", "10.1.0.2", "10.1.0.1", "2001:db8:1::2", "2001:db8:1::1"),
         ("h1", "10.2.0.2", "10.2.0.1", "2001:db8:2::2", "2001:db8:2::1")]
PORTS = [80, 443, 5000]


def run(words, **more):
    return subprocess.run(words.split(), check=True, capture_output=True, text=True, **more).stdout


# ── 外面 ──

def home_address(ip):
    return ip in {w[1] for w in WIRES} | {w[3] for w in WIRES} or ip.startswith(("198.18.", "fdfe:", "192.168.77.", "fd77:"))


async def greet(reader, writer):
    try:
        data = await reader.read(2000)
        while data.startswith(b"HEAD"):  # 核心量线路快慢时问的
            writer.write(b"HTTP/1.1 204 No Content\r\n\r\n")
            data = await reader.read(2000)
        who = "直连" if home_address(writer.get_extra_info("peername")[0]) else "线路"
        writer.write(f"{who} ".encode())
        if data.startswith(b"get"):  # 一大段，数一数少没少
            writer.write(b"x" * BIG)
        if data.startswith(b"put"):
            size = len(data)
            # 有的服务端不转告“我说完了”，照说好的长度数。
            while size < BIG + 3 and (more := await reader.read(1 << 16)):
                size += len(more)
            writer.write(str(size).encode())
        if data.startswith(b"slow"):  # 一直慢慢地发，看换网络时断不断
            while not writer.is_closing():
                writer.write(b".")
                await writer.drain()
                await asyncio.sleep(.1)
        await writer.drain()
    except OSError:
        pass
    writer.close()


def datagrams(v6, port):
    """从对方找的那个地址回过去。"""
    level, option = (socket.IPPROTO_IPV6, 50) if v6 else (socket.IPPROTO_IP, 8)
    s = socket.socket(socket.AF_INET6 if v6 else socket.AF_INET, socket.SOCK_DGRAM)
    if v6:
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        s.setsockopt(level, 49, 1)
        s.setsockopt(level, 78, 1)  # 用随便哪个地址回话
    else:
        s.setsockopt(level, option, 1)
    s.bind(("::" if v6 else "0.0.0.0", port))
    s.setblocking(False)

    def ready():
        data, extra, _, at = s.recvmsg(2000, 200)
        info = extra[0][2]
        back = info[:16] + bytes(4) if v6 else bytes(4) + info[8:12] + bytes(4)
        answer = reply(data) if port == 53 else data if data.startswith(b"echo") else ("直连" if home_address(at[0]) else "线路").encode()
        try:
            s.sendmsg([answer], [(level, option, back)], 0, at)
        except OSError:
            pass
    asyncio.get_running_loop().add_reader(s, ready)


def nobody_listens(rest):
    """核心刚走，线路服务器的回包才到：系统自己回它“这个端口没人在听”。只认对那个包的回话。"""
    was = rest[8:]
    if rest[:2] != b"\x03\x03" or len(was) < 24:
        return False
    source, port = ipaddress.ip_address(was[12:16]), struct.unpack("!H", was[(was[0] & 15) * 4:][:2])[0]
    return was[9] == 17 and str(source) == LINE[0] and port in LINE_PORTS


def watch(card, seen):
    """抓这根网线上从家里来的包，记下不是发往线路服务器的。"""
    s = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(3))
    s.bind((card, 3))
    s.setblocking(False)

    def ready():
        data, at = s.recvfrom(4000)
        if at[2] == 4:  # 自己发出去的
            return
        if data[0] >> 4 == 4:
            kind, source, to = data[9], ipaddress.ip_address(data[12:16]), ipaddress.ip_address(data[16:20])
            rest = data[(data[0] & 15) * 4:]
        elif data[0] >> 4 == 6:
            kind, source, to = data[6], ipaddress.ip_address(data[8:24]), ipaddress.ip_address(data[24:40])
            rest = data[40:]
        else:
            return  # 问邻居的（ARP）
        # 找邻居、报名收组播，是网卡自己的事。逐跳选项（0）只有报名时才带。
        if kind == 58 and rest[0] in (133, 135, 136, 143) or kind == 0 or to.is_multicast:
            return
        # 对路由器本身说“这个端口没人在听”，是系统自己回的，不出局域网。
        if kind in (1, 58) and str(to) in {w[2] for w in WIRES} | {w[4] for w in WIRES}:
            return
        port = struct.unpack("!H", rest[2:4])[0] if kind in (6, 17) else None
        if str(to) == LINE[0] and port in LINE_PORTS or kind == 1 and str(to) == LINE[0] and nobody_listens(rest):
            return
        name = {6: "tcp", 17: "udp", 1: "icmp", 58: "icmp6"}.get(kind, kind)
        name = f"{name} {rest[0]}/{rest[1]}" if kind in (1, 58) else name
        flags = f" 标志{rest[13]:02x}" if kind == 6 else ""
        seen.write(json.dumps([time.time(), card, name, f"{source} → {to}", port, flags], ensure_ascii=False) + "\n")
        seen.flush()
    asyncio.get_running_loop().add_reader(s, ready)


async def outside():
    for what in ["link set lo up", "route add local 0.0.0.0/0 dev lo", "-6 route add local ::/0 dev lo table local",
                 f"addr add {LINE[0]}/32 dev lo"]:
        run(f"ip {what}")
    for card, home, gate, home6, gate6 in WIRES:
        out = card.replace("h", "w")
        net, net6 = home.rsplit(".", 1)[0] + ".0/24", home6.rsplit("::", 1)[0] + "::/64"
        run(f"ip addr add {gate}/24 dev {out}")
        run(f"ip -6 addr add {gate6}/64 dev {out} nodad")
        run(f"ip link set {out} up")
        # 互联网的所有地址都算自己的，只有家里那两段真的送出去。
        run(f"ip route add {net} dev {out} table local")
        run(f"ip -6 route add {net6} dev {out} table local")
    for v6 in [False, True]:
        for port in PORTS + [53]:
            s = socket.socket(socket.AF_INET6 if v6 else socket.AF_INET)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if v6:
                s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            s.bind(("::" if v6 else "0.0.0.0", port))
            await asyncio.start_server(names_over_tcp if port == 53 else greet, sock=s, backlog=1000)
        for port in PORTS + [53]:
            datagrams(v6, port)
    seen = open(sys.argv[3], "a")
    for card, *_ in WIRES:
        watch(card.replace("h", "w"), seen)
    config = {"log": {"loglevel": "error"},
        "inbounds": [{"listen": LINE[0], "port": LINE[1], "protocol": "shadowsocks",
            "settings": {"method": METHOD, "password": PASSWORD, "network": "tcp,udp"}}],
        "outbounds": [{"protocol": "freedom", "settings": {"finalRules": [{"action": "allow"}]}}]}
    path = pathlib.Path(sys.argv[3]).with_name("xray.json")
    path.write_text(json.dumps(config))
    subprocess.Popen([os.environ["TOOLS"] + "/xray", "run", "-c", path], stdout=sys.stderr)
    await asyncio.sleep(1)
    print("好了", flush=True)
    await asyncio.Event().wait()



def build(inner=""):
    """拉好两根网线，把外面开起来。`inner` 是接网线的那台电脑所在的网络空间，空着就是现在这个。"""
    leaks = WORK / "漏网.txt"
    leaks.touch()
    run("ip netns add out")
    for card, *_ in WIRES:
        run(f"ip link add {card} type veth peer name {card.replace('h', 'w')} netns out")
        if inner:
            run(f"ip link set {card} netns {inner}")
    errors = open(WORK / "外面.log", "wb")
    world = subprocess.Popen(["ip", "netns", "exec", "out", sys.executable, __file__, "外面", "-", leaks],
        stdout=subprocess.PIPE, stderr=errors, text=True)
    if "好了" not in (world.stdout.readline() or ""):
        sys.exit("外面没搭好：" + (WORK / "外面.log").read_text())
    return world, Leaks(leaks)


# ── 家里 ──

def use(wire, inner=""):
    """换成用这根网线。"""
    ip = f"ip -n {inner}" if inner else "ip"
    for card, *_ in WIRES:
        if card != wire[0]:
            run(f"{ip} link set {card} down")
    card, home, gate, home6, gate6 = wire
    run(f"{ip} link set {card} up")
    run(f"{ip} addr replace {home}/24 dev {card}")
    run(f"{ip} -6 addr replace {home6}/64 dev {card} nodad")
    run(f"{ip} route replace default via {gate} dev {card}")
    run(f"{ip} -6 route replace default via {gate6} dev {card}")


def line(name):
    """计划里的那条线路，和走它查域名的设置。"""
    return f"""
[names]
ipv6 = true
ask = ["问"]
[[names.server]]
name = "问"
address = "udp://8.8.8.8:53"
via = {{ line = "{name}" }}
[[line]]
name = "{name}"
kind = "ss"
server = "{LINE[0]}"
port = {LINE[1]}
[line.settings]
method = "{METHOD}"
password = "{PASSWORD}"
"""


def client(v6, kind, prepare=None):
    s = socket.socket(socket.AF_INET6 if v6 else socket.AF_INET, kind)
    s.setblocking(False)
    if prepare:
        prepare(s)
    return s


async def tcp(host, port, prepare=None, v6=False):
    loop = asyncio.get_running_loop()
    with client(v6, socket.SOCK_STREAM, prepare) as s:
        await loop.sock_connect(s, (host, port))
        await loop.sock_sendall(s, b"hi")
        return (await loop.sock_recv(s, 100)).decode().split(" ")[0]


async def udp(host, port, data=b"hi", prepare=None, v6=False):
    loop = asyncio.get_running_loop()
    with client(v6, socket.SOCK_DGRAM, prepare) as s:
        await loop.sock_connect(s, (host, port))
        await loop.sock_sendall(s, data)
        return await loop.sock_recv(s, 2000)


async def ping(host, *more):
    """外面就在隔壁，真的直接 ping 到的回音还能过 64 个路由器，一个都没少。"""
    words = ["ping", "-n", "-c", "1", "-W", "2", *more, host]
    child = await asyncio.create_subprocess_exec(*words, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    try:
        hops = re.search(rb"ttl=(\d+)", (await child.communicate())[0])
    finally:
        if child.returncode is None:
            child.kill()
    return "不通" if not hops else "直连" if hops[1] == b"64" else "线路"


def query(name):
    body = b"".join(bytes([len(p)]) + p.encode() for p in name.split("."))
    return struct.pack("!HHHHHH", random.randrange(65536), 0x100, 1, 0, 0, 0) + body + b"\0\0\1\0\1"


def public(v6=False):
    return f"2606:4700::{random.randrange(1, 65535):x}" if v6 else f"{random.choice([23, 93, 142])}.{random.randrange(256)}.{random.randrange(256)}.{random.randrange(1, 255)}"


async def by_name():
    name = f"n{random.randrange(10 ** 6)}.one.test"
    found = await asyncio.get_running_loop().getaddrinfo(name, 443, family=socket.AF_INET, type=socket.SOCK_STREAM)
    return await tcp(found[0][4][0], 443)


class Traffic:
    """各种程序一直在联网。"""

    def __init__(self, programs):
        self.tally, self.good, self.names = collections.Counter(), {}, list(programs)
        self.tasks = [asyncio.create_task(self.keep(n, p)) for n, p in programs.items() for _ in range(3)]

    async def keep(self, name, program):
        while True:
            try:
                said = await asyncio.wait_for(program(), 3)
            except (OSError, TimeoutError):
                said = "不通"
            if isinstance(said, bytes):
                said = said.decode()
            self.tally[name, said] += 1
            if said == "线路":
                self.good.setdefault(name, []).append(time.time())
            await asyncio.sleep(.05)

    def since(self, start):
        """从那时起，最慢的那种程序头一次又通了是几秒以后，是哪种。"""
        first = lambda name: next((t - start for t in self.good.get(name, []) if t > start), 99)
        slowest = max((n for n in self.names if not n.startswith("不该通")), key=first)
        return first(slowest), slowest

    async def stop(self):
        for t in self.tasks:
            t.cancel()
        await asyncio.gather(*self.tasks, return_exceptions=True)


class Leaks:
    def __init__(self, path):
        self.path, self.at = path, 0

    def new(self):
        """上次看过以后新漏的。"""
        time.sleep(.3)
        lines = self.path.read_text().splitlines()
        fresh, self.at = lines[self.at:], len(lines)
        return [json.loads(line) for line in fresh]


async def slow():
    """一条慢慢收的长连接，换网络以后还收不收得到。"""
    reader, writer = await asyncio.open_connection(public(), 443)
    writer.write(b"slow")
    return reader, writer


async def part(name, leaks, allowed, change, seconds, programs, within=None):
    """一段：各种程序一直在联网，中间出一件事 `change`。

    `allowed`：这一段本来就会直连。`within`：几秒之内每种程序都要恢复。
    """
    traffic = Traffic(programs)
    await asyncio.sleep(1)
    start = time.time()
    await change()
    await asyncio.sleep(seconds)
    await traffic.stop()
    found = leaks.new()
    direct = {k[0]: n for k, n in traffic.tally.items() if k[1] == "直连"}
    bad = not allowed and (found or direct)
    total = sum(n for k, n in traffic.tally.items() if k[1] == "线路")
    took = ""
    if within:
        after, slowest = traffic.since(start)
        late = after > within
        took = f"，全都恢复用了 {after:.2f} 秒，最慢的是{slowest}" + ("（太慢了）" if late else "")
    failed = {k[0]: n for k, n in traffic.tally.items() if k[1] == "不通"}
    print(f"{'漏了' if bad else '没漏' if not allowed else '（没开保护，核心不在，本来就会直连）'} {name}：走线路 {total} 次，"
        f"不通 {sum(failed.values())} 次 {failed or ''}{took}", flush=True)
    if bad or os.environ.get("SHOW"):
        for (card, kind, where, port, flags), n in collections.Counter(tuple(f[1:]) for f in found).most_common(12):
            print("     ", n, card, kind, where, port, flags)
        print("     ", direct, dict(traffic.tally) if os.environ.get("SHOW") else "")
    return bool(bad or within and late)


if sys.argv[1:2] == ["外面"]:
    asyncio.run(outside())
