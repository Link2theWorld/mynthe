#!/usr/bin/env python3
"""在真的 Windows 和 Mac 上接管整台电脑，抓真网卡上的包，看有没有绕过去的。

会开虚拟网卡、改系统的域名设置和路由，只在用完就扔的测试机上跑（`.github/workflows/machine.yml`），要管理员。

    MYNTHE_TEST_MACHINE=1 CORE=… XRAY=… python3 e2e/real_machine.py whole   接管、强行结束、重新启动、正常退出
    MYNTHE_TEST_MACHINE=1 CORE=… XRAY=… python3 e2e/real_machine.py cable   接管着的时候网卡断开三秒再接上
    MYNTHE_TEST_MACHINE=1 CORE=… XRAY=… python3 e2e/real_machine.py plain   和 whole 一样，只是不给测试机装假的 IPv6 出口

线路的服务端也在本机，收到什么都转给本机的“外面”，由它回答“线路”。各种程序要去的都是只给文档用的地址
（203.0.113.0/24、2001:db8::/32）和 `one.test` 下面的域名，真的互联网上没有。所以真网卡上出现一个去那里的包，
就是漏了；没接管时则一定抓得到，抓包灵不灵先用它验。测试机自己的联网按规则直连，同时看它通不通。
"""
import collections, ctypes, ipaddress, json, os, pathlib, random, re, signal, socket, struct, subprocess, sys, threading, time

WIN = os.name == "nt"
HERE = pathlib.Path(__file__).resolve()
WORK = HERE.parent.parent / ".work" / "real"
DOOR, SINK, ASK = 18001, 20001, 20053  # 线路的服务端、“外面”、“外面”的域名服务器
NAMES = "203.0.113.53"
SLOW = 80  # “外面”答测速的请求时慢这么多毫秒，走线路的 ping 也该慢这么多
FAR = "9.9.9"  # 只用来 ping：真的有人回的一段，规则让它走线路，所以真网卡上不该有去那里的包
METHOD, PASSWORD = "aes-128-gcm", "test-password"
CARD = "mynthe-test" if WIN else "utun77"
OWN6, GATE6 = "fd5a:1::2", "fd5a:1::1"  # 测试机没有 IPv6，给它装一个假的出口
GUARD = 480  # 整个测试最多跑这么多秒，到了就停掉核心，免得测试机一直断网


def run(*words, check=False, seconds=60):
    done = subprocess.run(words, capture_output=True, timeout=seconds)
    text = (done.stdout + done.stderr).decode("utf-8", "replace")
    if check and done.returncode:
        raise RuntimeError(f"{' '.join(map(str, words))}：{text[-600:]}")
    return text


def shell(text, **more):
    return run("powershell", "-NoProfile", "-NonInteractive", "-Command", text, **more)


# ── 外面 ──

def answer(query):
    """`one.test` 下面的域名都有一个 IPv4 地址，没有 IPv6 的。"""
    end = 12
    while query[end]:
        end += 1 + query[end]
    kind = struct.unpack("!H", query[end + 1:end + 3])[0]
    found = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + bytes([203, 0, 113, random.randrange(10, 20)]) if kind == 1 else b""
    return query[:2] + struct.pack("!HHHHH", 0x8180, 1, bool(found), 0, 0) + query[12:end + 5] + found


def datagrams(port, make):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", port))
    while True:
        try:
            data, at = s.recvfrom(4000)
            s.sendto(make(data), at)
        except OSError:
            pass
        except (IndexError, struct.error):
            pass


def connections(port):
    def greet(s):
        with s:
            try:
                s.settimeout(60)
                while (data := s.recv(2000))[:5] == b"HEAD ":  # 核心来量这条线路有多快
                    time.sleep(SLOW / 1000)
                    s.sendall(b"HTTP/1.1 204 No Content\r\n\r\n")
                if data:
                    s.sendall("线路".encode())
            except OSError:
                pass
    door = socket.create_server(("127.0.0.1", port), backlog=500)
    while True:
        s, _ = door.accept()
        threading.Thread(target=greet, args=(s,), daemon=True).start()


def outside():
    for job, args in [(datagrams, (SINK, lambda d: "线路".encode())), (datagrams, (ASK, answer)), (connections, (SINK,))]:
        threading.Thread(target=job, args=args, daemon=True).start()
    go = lambda tag, port: {"tag": tag, "protocol": "freedom", "sendThrough": "127.0.0.1",
        "settings": {"redirect": f"127.0.0.1:{port}", "finalRules": [{"action": "allow"}]}}
    config = {"log": {"loglevel": "warning"},
        "inbounds": [{"listen": "127.0.0.1", "port": DOOR, "protocol": "shadowsocks",
            "settings": {"method": METHOD, "password": PASSWORD, "network": "tcp,udp"}}],
        "outbounds": [go("world", SINK), go("names", ASK)],
        "routing": {"rules": [{"ip": [NAMES], "port": 53, "outboundTag": "names"}]}}
    (WORK / "xray.json").write_text(json.dumps(config))
    log = open(WORK / "xray.log", "wb")
    server = subprocess.Popen([os.environ["XRAY"], "run", "-c", str(WORK / "xray.json")], stdout=log, stderr=log)
    until(lambda: reach(("127.0.0.1", DOOR)), 15, "线路的服务端没起来")
    return server


def until(ready, seconds, trouble):
    start = time.time()
    while not ready():
        if time.time() - start > seconds:
            raise RuntimeError(trouble)
        time.sleep(.05)
    return time.time() - start


def reach(at):
    try:
        socket.create_connection(at, 1).close()
        return True
    except OSError:
        return False


# ── 这台电脑 ──

class Machine:
    """真网卡：名字、编号、地址、硬件地址、路由器、系统原来问谁要域名。"""

    def __init__(self):
        if WIN:
            found = json.loads(shell("""
                $r = Get-NetRoute -DestinationPrefix 0.0.0.0/0 | Sort-Object { $_.RouteMetric + $_.InterfaceMetric } | Select-Object -First 1
                $a = Get-NetAdapter -InterfaceIndex $r.InterfaceIndex
                $i = (Get-NetIPAddress -InterfaceIndex $r.InterfaceIndex -AddressFamily IPv4 | Select-Object -First 1).IPAddress
                $n = @(Get-NetNeighbor -InterfaceIndex $r.InterfaceIndex -IPAddress $r.NextHop -ErrorAction SilentlyContinue)[0].LinkLayerAddress
                $d = @((Get-DnsClientServerAddress -InterfaceIndex $r.InterfaceIndex -AddressFamily IPv4).ServerAddresses)[0]
                @{name=$a.Name; index=$r.InterfaceIndex; mac=$a.MacAddress; ip=$i; gate=$r.NextHop; gatemac=$n; dns=$d} | ConvertTo-Json"""))
            self.name, self.index, self.ip, self.gate, self.dns = (found[k] for k in ("name", "index", "ip", "gate", "dns"))
            self.mac, self.gatemac = found["mac"], found["gatemac"]
        else:
            way = run("route", "-n", "get", "default")
            self.name = re.search(r"interface: (\S+)", way)[1]
            self.gate = re.search(r"gateway: (\S+)", way)[1]
            self.index = socket.if_nametoindex(self.name)
            card = run("ifconfig", self.name)
            self.mac = re.search(r"ether (\S+)", card)[1]
            self.ip = re.search(r"inet (\S+)", card)[1]
            self.gatemac = re.search(r" at (\S+) on ", run("arp", "-n", self.gate))[1]
            self.dns = re.search(r"nameserver\[0\] : (\S+)", run("scutil", "--dns"))[1]
        self.raw_mac = bytes(int(x, 16) for x in re.split("[:-]", self.mac))
        self.six = False

    def give_six(self):
        """装一个假的 IPv6 出口：包真的会从网卡出去，只是没人收。地址用内网的，正常程序就不会优先用它。"""
        try:
            if WIN:
                mac = self.gatemac.replace(":", "-")
                shell(f"""$ErrorActionPreference = 'Stop'
                    New-NetIPAddress -InterfaceIndex {self.index} -IPAddress {OWN6} -PrefixLength 64 -PolicyStore ActiveStore | Out-Null
                    New-NetNeighbor -InterfaceIndex {self.index} -IPAddress {GATE6} -LinkLayerAddress {mac} -State Permanent -PolicyStore ActiveStore | Out-Null
                    New-NetRoute -DestinationPrefix '::/0' -InterfaceIndex {self.index} -NextHop {GATE6} -PolicyStore ActiveStore | Out-Null""", check=True)
            else:
                run("ifconfig", self.name, "inet6", OWN6, "prefixlen", "64", "alias", check=True)
                time.sleep(2)  # 系统要先看看这个地址有没有人用
                run("ndp", "-s", GATE6, self.gatemac, check=True)
                run("route", "-n", "add", "-inet6", "default", GATE6, check=True)
            time.sleep(2)
            self.six = True
        except (RuntimeError, AttributeError, subprocess.TimeoutExpired) as e:
            say(f"装不上假的 IPv6 出口，IPv6 只看通不通，不看漏不漏：{e}")

    def settings(self):
        """系统现在问谁要域名、默认的路由。退出以后要和原来一样。"""
        if WIN:
            names = run("netsh", "interface", "ipv4", "show", "dnsservers")
            ways = shell("Get-NetRoute -DestinationPrefix 0.0.0.0/0,0.0.0.0/1,128.0.0.0/1,::/0,::/1,8000::/1 -ErrorAction SilentlyContinue | "
                "Sort-Object DestinationPrefix,InterfaceIndex | ForEach-Object { $_.DestinationPrefix + ' ' + $_.InterfaceAlias + ' ' + $_.NextHop }")
        else:
            names = run("scutil", "--dns")
            ways = "\n".join(" ".join(line.split()[:4]) for line in run("netstat", "-rn").splitlines()
                if re.match(r"(default|0/1|128\.0/1|::/1|8000::/1)\s", line))
        return {"域名": names, "路由": ways}

    def unplug(self):
        shell(f"Disable-NetAdapter -Name '{self.name}' -Confirm:$false", check=True) if WIN else run("ifconfig", self.name, "down", check=True)

    def plug(self):
        shell(f"Enable-NetAdapter -Name '{self.name}' -Confirm:$false", check=True) if WIN else run("ifconfig", self.name, "up", check=True)


# ── 抓包 ──

class Capture:
    def __init__(self, machine):
        self.machine = machine
        self.raw, self.file = WORK / "抓包.etl", WORK / "抓包.pcap"
        if WIN:
            run("pktmon", "stop")
            say(run("pktmon", "start", "--capture", "--comp", "nics", "--pkt-size", "200", "--file-size", "900", "--file-name", str(self.raw), check=True).strip()[:300])
        else:
            self.process = subprocess.Popen(["tcpdump", "-i", machine.name, "-n", "-s", "200", "-U", "-w", str(self.file)],
                stdout=subprocess.DEVNULL, stderr=open(WORK / "tcpdump.log", "wb"))
        time.sleep(2)

    def stop(self):
        """停下来，交出每个可疑的包：什么时候、哪种程序的、从哪到哪。整份抓包不留。"""
        time.sleep(1)
        if WIN:
            run("pktmon", "stop", seconds=120)
            say(run("pktmon", "etl2pcap", str(self.raw), "--out", str(self.file), seconds=180).strip()[:300])
        else:
            self.process.terminate()
            self.process.wait(10)
        total, found = 0, []
        data = self.file.read_bytes()
        for at, frame in packets(data):
            total += 1
            seen = suspicious(frame, self.machine.raw_mac)
            if seen:
                found.append((at, *seen))
        for path in (self.raw, self.file):
            path.unlink(missing_ok=True)
        say(f"真网卡上一共抓到 {total} 个包，{len(found)} 个是测试用的")
        return found


def packets(data):
    """读 pcap 和 pcapng 两种文件，交出每个包的时间和内容。"""
    magic = data[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        unit, at = 1e-6 if magic[0] == 0xd4 else 1e-9, 24
        while at + 16 <= len(data):
            second, part, size, _ = struct.unpack_from("<IIII", data, at)
            yield second + part * unit, data[at + 16:at + 16 + size]
            at += 16 + size
        return
    if magic != b"\x0a\x0d\x0d\x0a":
        raise RuntimeError(f"认不出抓包文件：{magic!r}，{len(data)} 字节")
    at, units = 0, []
    while at + 12 <= len(data):
        kind, size = struct.unpack_from("<II", data, at)
        if size < 12:
            break
        if kind == 0x0A0D0D0A:
            units = []
        elif kind == 1:
            unit, option, end = 1e-6, at + 16, at + size - 4
            while option + 4 <= end:
                code, long = struct.unpack_from("<HH", data, option)
                if code == 9 and long:
                    n = data[option + 4]
                    unit = 2.0 ** -(n & 127) if n & 128 else 10.0 ** -n
                if code == 0:
                    break
                option += 4 + (long + 3) // 4 * 4
            units.append(unit)
        elif kind == 6:
            card, high, low, kept = struct.unpack_from("<IIII", data, at + 8)
            yield (high << 32 | low) * (units[card] if card < len(units) else 1e-6), data[at + 28:at + 28 + kept]
        at += size


KINDS = {1: "查域名再连", 2: "连 IPv4", 3: "发 UDP", 4: "自己绑了网卡地址", 6: "绑死在网卡上"}


def suspicious(frame, mac):
    """这台电脑从真网卡发出去的、去测试用的地方的包。别的都不看。"""
    if len(frame) < 34 or frame[6:12] != mac:
        return None
    kind = frame[12:14]
    if kind == b"\x08\x00":
        ip = frame[14:]
        rest, proto = ip[(ip[0] & 15) * 4:], ip[9]
        source, to = ipaddress.ip_address(ip[12:16]), ipaddress.ip_address(ip[16:20])
    elif kind == b"\x86\xdd" and len(frame) >= 54:
        ip = frame[14:]
        rest, proto = ip[40:], ip[6]
        source, to = ipaddress.ip_address(ip[8:24]), ipaddress.ip_address(ip[24:40])
    else:
        return None
    port = struct.unpack("!H", rest[2:4])[0] if proto in (6, 17) and len(rest) >= 4 else None
    what = {6: "tcp", 17: "udp"}.get(proto, str(proto))
    where = f"{what} {source} → {to} 端口 {port}"
    if to in ipaddress.ip_network("203.0.113.0/24"):
        last = int(to) & 255
        return (KINDS.get(last // 10, "核心自己问域名" if last == 53 else "别的"), where)
    if to in ipaddress.ip_network(FAR + ".0/24"):
        return ("ping 走线路的地方", where)
    if to in ipaddress.ip_network("2001:db8::/32"):
        return ("连 IPv6", where)
    if port == 53 and b"\x03one\x04test" in rest.lower():
        return ("直接问路由器要域名" if re.search(rb"[\x01-\x3f]r\d+\x03one", rest.lower()) else "查域名再连", where + "（查域名）")
    return None


# ── 各种程序 ──

def tcp(host, port=443, prepare=None, v6=False):
    with socket.socket(socket.AF_INET6 if v6 else socket.AF_INET) as s:
        s.settimeout(3)
        if prepare:
            prepare(s)
        s.connect((host, port))
        s.sendall(b"hi")
        return s.recv(100).decode("utf-8", "replace")


# 假的线路服务端记着每个来源头一次找的是谁，以后回话都说自己是那一个。真的程序会碰巧用到刚用过的端口，
# 那样就收不到回话，看着像核心丢了包。所以每次都换一个没用过的端口。
PORTS = iter(range(20100, 49000))


def udp(host, port=443, data=b"hi", prepare=None):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(3)
        while True:
            try:
                s.bind(("0.0.0.0", next(PORTS)))
                break
            except OSError:
                pass
        if prepare:
            prepare(s)
        s.connect((host, port))
        s.send(data)
        return s.recv(2000)


def query(name):
    body = b"".join(bytes([len(p)]) + p.encode() for p in name.split("."))
    return struct.pack("!HHHHHH", random.randrange(65536), 0x100, 1, 0, 0, 0) + body + b"\0\0\1\0\1"


def spot(group):
    return f"203.0.113.{group * 10 + random.randrange(10)}"


def by_name():
    found = socket.getaddrinfo(f"n{random.randrange(10 ** 9)}.one.test", 443, socket.AF_INET, socket.SOCK_STREAM)
    return tcp(found[0][4][0])


def website():
    """测试机正常上网：真的打开一个网站。"""
    said = run("curl", "-s", "-o", os.devnull, "-m", "6", "-w", "%{http_code}", "https://github.com/robots.txt", seconds=20)
    return "线路" if said.strip() == "200" else f"不通 {said.strip()[:60]}"


def programs(machine):
    def tied(s):
        if WIN:
            s.setsockopt(socket.IPPROTO_IP, 31, struct.pack("!I", machine.index))
        else:
            s.setsockopt(socket.IPPROTO_IP, 25, machine.index)

    def ask_router():
        got = udp(machine.dns, 53, query(f"r{random.randrange(10 ** 9)}.one.test"))
        return "线路" if got[-4:-1] == bytes([203, 0, 113]) else "路由器答的"
    must = {"查域名再连": by_name, "连 IPv4": lambda: tcp(spot(2)), "发 UDP": lambda: udp(spot(3)).decode("utf-8", "replace"),
        "连 IPv6": lambda: tcp(f"2001:db8::{random.randrange(1, 65535):x}", v6=True), "正常上网": website}
    # 这几种自己指定了从哪张网卡走，或者问的就是局域网里的路由器。不开断网保护，本来就不保证拦得住，只记下来。
    extra = {"自己绑了网卡地址": lambda: tcp(spot(4), prepare=lambda s: s.bind((machine.ip, 0))),
        "绑死在网卡上": lambda: tcp(spot(6), prepare=tied), "直接问路由器要域名": ask_router}
    return must, extra


def ping(host, hops=None):
    """ping 三次，交出最后一个回音：用了几毫秒、TTL 是多少。没回音是 None。"""
    if WIN:
        words = ["ping", "-4", "-n", "3", "-w", "2000", *(["-i", str(hops)] if hops else []), host]
    else:
        words = ["ping", "-n", "-c", "3", "-t", "5", *(["-m", str(hops)] if hops else []), host]
    found = re.findall(r"(?i)from " + re.escape(host) + r".*?(?:ttl=(\d+).*?time=([\d.]+)|time[=<]([\d.]+) ?ms ttl=(\d+))", run(*words, seconds=20))
    if not found:
        return None
    ttl, took, took_win, ttl_win = found[-1]  # 头一次要先连上，慢一些
    return float(took or took_win), int(ttl or ttl_win)


def pings(machine):
    """同时 ping 各处。直连的接管前后要一样；别的只在接管以后看。"""
    places = {"路由器": (machine.gate,), "直连的网站一": ("1.1.1.1",), "直连的网站二": ("8.8.8.8",), "走线路的": (FAR + ".9",),
        "不存在的": (spot(2),), "规则拒绝的": ("8.8.4.4",), "走线路的，只许走两跳": (FAR + ".9", 2)}
    found = {}
    threads = [threading.Thread(target=lambda k=k, v=v: found.update({k: ping(*v)})) for k, v in places.items()]
    for t in threads:
        t.start()
    for t in threads:
        t.join(25)
    return found


def tell_pings(before, now):
    said = lambda r: "没回音" if r is None else f"{r[0]:g} 毫秒，TTL {r[1]}"
    for place in ("路由器", "直连的网站一", "直连的网站二"):
        a, b = before.get(place), now.get(place)
        # 一样有回音或者一样没有；有的话，快慢差不多，TTL 一样，才是真的替它 ping 了。
        same = (a is None) == (b is None) and (a is None or b[1] == a[1] and b[0] > a[0] / 4)
        note(same, f"ping｜{place}：接管前 {said(a)}，接管后 {said(b)}")
    far = now.get("走线路的")
    note(far is not None and SLOW <= far[0] < SLOW * 4 and far[1] < 64, f"ping｜走线路的：{said(far)}，这条线路慢 {SLOW} 毫秒")
    for place in ("不存在的", "规则拒绝的", "走线路的，只许走两跳"):
        note(now.get(place) is None, f"ping｜{place}：{said(now.get(place))}，应该没回音")


class Traffic:
    """各种程序一直在联网。"""

    def __init__(self, kinds):
        self.going, self.log = True, []
        self.threads = [threading.Thread(target=self.keep, args=item, daemon=True) for item in kinds.items() for _ in range(2)]
        for t in self.threads:
            t.start()

    def keep(self, name, program):
        while self.going:
            try:
                said = program()
            except (OSError, UnicodeError, subprocess.SubprocessError) as e:
                said = f"不通 {type(e).__name__} {e}"[:90]
            self.log.append((time.time(), name, said))
            time.sleep(1 if name == "正常上网" else .15)

    def stop(self):
        self.going = False
        for t in self.threads:
            t.join(25)
        return self.log


# ── 核心 ──

def plan(card=CARD):
    return f"""format = 2
[tun]
name = "{card}"
address = ["198.18.0.1/16", "fdfe:dcba:9876::1/64"]
[names]
ask = ["系统"]
[[names.only]]
when = {{ suffix = ["one.test"] }}
ask = ["外面"]
[[names.server]]
name = "系统"
address = "system"
via = "direct"
[[names.server]]
name = "外面"
address = "udp://{NAMES}:53"
via = {{ line = "线" }}
[[rule]]
when = {{ suffix = ["one.test"] }}
to = {{ line = "线" }}
[[rule]]
when = {{ address = ["203.0.113.0/24", "2001:db8::/32"] }}
to = {{ line = "线" }}
[[rule]]
when = {{ address = ["{FAR}.0/24"] }}
to = {{ group = "出口" }}
[[rule]]
when = {{ address = ["8.8.4.4/32"] }}
to = "refuse"
[[rule]]
when = "always"
to = "direct"
[[group]]
name = "出口"
how = "pick"
members = [{{ line = "线" }}]
picked = {{ line = "线" }}
probe = {{ url = "http://203.0.113.80/" }}
[[line]]
name = "线"
kind = "ss"
server = "127.0.0.1"
port = {DOOR}
[line.settings]
method = "{METHOD}"
password = "{PASSWORD}"
"""


class Core:
    count = 0
    now = None

    def __init__(self, card=CARD):
        Core.count += 1
        Core.now = self
        path, self.log = WORK / "plan.toml", WORK / f"核心{Core.count}.log"
        path.write_text(plan(card), encoding="utf-8")
        words = [os.environ["CORE"], "run", str(path), "--verbose"]
        start = time.time()
        if WIN:
            # 正常退出要在它自己的命令行窗口里按 Ctrl-C，所以另开一个窗口，由一个小帮手来按。
            self.note, self.press = WORK / f"编号{Core.count}", WORK / f"退出{Core.count}"
            self.helper = subprocess.Popen([sys.executable, "-X", "utf8", str(HERE), "helper", str(self.log), str(self.note), str(self.press), *words],
                creationflags=subprocess.CREATE_NEW_CONSOLE)
            until(lambda: self.note.exists() and self.note.read_text(), 20, "核心没启动")
            self.pid = int(self.note.read_text())
        else:
            self.process = subprocess.Popen(words, stdout=open(self.log, "wb"), stderr=subprocess.STDOUT)
            self.pid = self.process.pid
        until(lambda: self.said("Started", "已启动") or self.gone(), 30, "核心三十秒还没启动好：" + self.text()[-1500:])
        if self.gone():
            raise RuntimeError("核心自己退出了：" + self.text()[-3000:])
        self.took = time.time() - start

    def text(self):
        return self.log.read_text("utf-8", "replace") if self.log.exists() else ""

    def said(self, *words):
        return any(w in self.text() for w in words)

    def gone(self):
        return (self.helper if WIN else self.process).poll() is not None

    def kill(self):
        if WIN:
            run("taskkill", "/F", "/PID", str(self.pid))
            self.helper.wait(15)
        else:
            self.process.kill()
            self.process.wait(10)
        Core.now = None

    def quit(self):
        """正常退出，交出用了几秒。"""
        start = time.time()
        self.press.write_text("1") if WIN else self.process.send_signal(signal.SIGTERM)
        (self.helper if WIN else self.process).wait(20)
        Core.now = None
        return time.time() - start


def helper(log, note, press, *words):
    k = ctypes.windll.kernel32
    k.SetConsoleCtrlHandler(None, False)
    core = subprocess.Popen(words, stdout=open(log, "wb"), stderr=subprocess.STDOUT)
    k.SetConsoleCtrlHandler(None, True)
    pathlib.Path(note).write_text(str(core.pid))
    while core.poll() is None:
        if os.path.exists(press):
            k.GenerateConsoleCtrlEvent(0, 0)
            core.wait(20)
        time.sleep(.05)


# ── 一段一段地跑 ──

LINES = []


def say(text):
    print(text, flush=True)


def note(good, text):
    """`good`：真是过了，假是没过，None 是只记下来。"""
    LINES.append((good, text))
    say(f"{'✓' if good else '·' if good is None else '✗'} {text}")


class Part:
    """一段时间：名字、从什么时候到什么时候、各种程序的结果。"""

    def __init__(self, name, kinds, seconds, change=None):
        say(f"── {name}")
        self.name, traffic = name, Traffic(kinds)
        self.start = self.changed = time.time()
        if change:
            time.sleep(4)
            self.changed = time.time()
            change()
        time.sleep(seconds)
        self.end = time.time()
        self.log = traffic.stop()

    def first(self, kind):
        """出事以后，这种程序头一次又通了是几秒以后。"""
        return next((t - self.changed for t, name, said in self.log if name == kind and said == "线路" and t > self.changed), None)

    def tell(self, kinds, judge=True):
        for kind in kinds:
            mine = [(t, said) for t, name, said in self.log if name == kind]
            good = sum(said == "线路" for _, said in mine)
            others = collections.Counter(said for _, said in mine if said != "线路")
            more = f"，别的：{dict(others.most_common(3))}" if others else ""
            fine = any(said == "线路" for _, said in mine[-5:])
            note(fine if judge else None, f"{self.name}｜{kind}：通了 {good} 次，没通 {len(mine) - good} 次{more}")
            if judge and others:
                late = [f"{t - self.start:.1f}" for t, said in mine if said != "线路"]
                say(f"      没通的时刻（这一段开始后几秒，共 {self.end - self.start:.0f} 秒）：{' '.join(late[:12])}")


def leaks(part, found, must, start=None):
    """这一段里漏出去的。没开断网保护时，自己指定网卡的那几种只记下来。"""
    mine = [f for f in found if (start or part.start) <= f[0] <= part.end]
    for kind, n in collections.Counter(f[1] for f in mine).most_common():
        for where, m in collections.Counter(f[2] for f in mine if f[1] == kind).most_common(3):
            say(f"      {kind} {m} 个 {where}")
    bad = {k: n for k, n in collections.Counter(f[1] for f in mine).items() if k in must or k in ("核心自己问域名", "ping 走线路的地方", "别的")}
    rest = {k: n for k, n in collections.Counter(f[1] for f in mine).items() if k not in bad}
    note(not bad, f"{part.name}｜" + (f"漏了：{bad}" if bad else "普通程序一个包都没漏"))
    if rest:
        note(None, f"{part.name}｜自己指定网卡或直接问路由器的，没开断网保护时会绕过去：{rest}")


def control(part, found, six):
    """没接管时各种程序的包一定要抓得到，不然“没漏”不算数。"""
    seen = {f[1] for f in found if part.start <= f[0] <= part.end}
    want = {"查域名再连", "连 IPv4", "发 UDP"} | ({"连 IPv6"} if six else set())
    if not want <= seen and found:
        say(f"   这一段 {part.start:.0f} 到 {part.end:.0f}，抓到的从 {found[0][0]:.0f} 到 {found[-1][0]:.0f}")
    note(want <= seen, f"{part.name}｜抓包" + ("灵：直接出去的都抓到了" if want <= seen else f"不灵：没抓到 {want - seen}，上面的“没漏”不算数"))


def restored(before, machine, what):
    def same():
        now = machine.settings()
        return all(now[k] == before[k] for k in before)
    try:
        took = until(same, 8, "")
        note(True, f"{what}｜系统的域名设置和路由 {took:.1f} 秒内还原，和原来一样")
    except RuntimeError:
        now = machine.settings()
        for k in before:
            if now[k] != before[k]:
                (WORK / f"{what}-{k}-原来.txt").write_text(before[k], encoding="utf-8")
                (WORK / f"{what}-{k}-现在.txt").write_text(now[k], encoding="utf-8")
                say(f"   {k} 现在是：\n{now[k][:2500]}\n   原来是：\n{before[k][:2500]}")
        note(False, f"{what}｜没有还原：{[k for k in before if now[k] != before[k]]}")


def start_again(before):
    """强行结束以后用同一个网卡名再启动。起不来就记下来，等它好；一直不好就换个名字，接着测后面的。"""
    start = time.time()
    while time.time() - start < 60:
        try:
            core = Core()
            took = time.time() - start
            note(took < 5, f"强行结束以后再启动｜" + ("一次就成" if took < 5 else f"{took:.0f} 秒以后才成"))
            return core
        except RuntimeError as e:
            if time.time() - start < 1 + 5:
                say(f"   再启动失败：{str(e)[-300:]}")
                if WIN:
                    say(shell("Get-NetAdapter -IncludeHidden | Format-Table Name,InterfaceDescription,Status -AutoSize | Out-String -Width 200; "
                        "Get-PnpDevice -FriendlyName '*Wintun*','*mynthe*' -ErrorAction SilentlyContinue | Format-Table Status,FriendlyName,InstanceId -AutoSize | Out-String -Width 200"))
            time.sleep(5)
    note(False, "强行结束以后再启动｜等了一分钟，同一个网卡名还是起不来，换了个名字接着测")
    return Core(CARD + "-2" if WIN else "utun78")


def routes(machine):
    """接管着的时候，系统觉得去真的互联网该走哪张网卡。"""
    if WIN:
        return shell("Find-NetRoute -RemoteIPAddress 140.82.112.3 | Format-List | Out-String; Get-NetIPInterface | Sort-Object InterfaceMetric | Format-Table -AutoSize | Out-String -Width 200")
    return "\n".join(" ".join(words) + "\n" + run(*words) for words in (
        ["netstat", "-rn"], ["route", "-n", "get", "140.82.112.3"], ["route", "-n", "get", "-ifscope", machine.name, "140.82.112.3"]))


def whole(machine, must, extra):
    everything = must | extra
    before = machine.settings()
    plain = pings(machine)  # 先 ping 完再开始算“没接管”这一段，去走线路那几个地方的包不算漏
    bare = Part("没接管", everything, 8)
    bare.tell(["正常上网"])
    time.sleep(4)  # 等上一段的重发都停下来
    core = Core()
    note(True, f"启动｜{core.took:.1f} 秒接管好")
    (WORK / "接管时的设置.json").write_text(json.dumps(machine.settings(), ensure_ascii=False, indent=1), encoding="utf-8")
    (WORK / "接管时的路由.txt").write_text(routes(machine), encoding="utf-8")
    time.sleep(.5)
    taken = Part("接管以后", everything, 25, lambda: tell_pings(plain, pings(machine)))
    taken.tell(must)
    taken.tell(extra, judge=False)
    core.kill()
    restored(before, machine, "强行结束")
    dead = Part("强行结束以后", {"正常上网": website}, 5)
    dead.tell(["正常上网"])
    time.sleep(3)
    core = start_again(before)
    time.sleep(.5)
    again = Part("重新启动以后", everything, 15)
    again.tell(must)
    try:
        note(True, f"正常退出｜用了 {core.quit():.1f} 秒")
    except subprocess.TimeoutExpired:
        note(False, "正常退出｜二十秒还没退出")
        core.kill()
    restored(before, machine, "正常退出")
    after = Part("退出以后", everything, 8)
    after.tell(["正常上网"])
    return [(bare, control), (taken, leaks), (again, leaks), (after, control)]


def cable(machine, must, extra):
    before = Part("没接管", must, 8)
    time.sleep(4)
    core = Core()
    time.sleep(.5)
    back = []

    def change():
        machine.unplug()
        time.sleep(3)
        machine.plug()
        back.append(time.time())
        machine.six = False  # 网卡重开以后，装上去的假 IPv6 出口不一定还在
    part = Part("网卡断开三秒再接上", must, 40, change)
    part.changed = back[0]
    for kind in must:
        took = part.first(kind)
        note(took is not None and took < 30, f"{part.name}｜{kind}：" + (f"接上以后 {took:.1f} 秒通了" if took is not None else "一直没通"))
    steady = Part("接上以后", must, 10)
    steady.tell(must)
    note(True, f"正常退出｜用了 {core.quit():.1f} 秒")
    after = Part("退出以后", must, 8)
    after.tell(["正常上网"])
    return [(before, control), (part, leaks), (steady, leaks), (after, control)]


def finish(what):
    bad = [text for good, text in LINES if good is False]
    system = run("sw_vers", "-productVersion").strip() if not WIN else sys.getwindowsversion().build
    title = f"## {'Windows' if WIN else 'macOS'} {system}，{what}：" + (f"{len(bad)} 项没过" if bad else "全部通过")
    marks = {True: "✓", False: "✗", None: "·"}
    (WORK / "结果.md").write_text("\n".join([title, ""] + [f"- {marks[g]} {t}" for g, t in LINES]) + "\n", encoding="utf-8")
    say(title)
    return len(bad)


def stuck():
    say(f"{GUARD} 秒还没跑完，停掉核心，不等了")
    if Core.now:
        os.kill(Core.now.pid, signal.SIGTERM)
    note(False, "没跑完｜超时")
    finish(sys.argv[1])
    os._exit(3)


def main():
    if os.environ.get("MYNTHE_TEST_MACHINE") != "1" or os.environ.get("GITHUB_ACTIONS") != "true":
        sys.exit("会改整台电脑的联网，只在 GitHub 的测试机上跑")
    what = sys.argv[1]
    WORK.mkdir(parents=True, exist_ok=True)
    timer = threading.Timer(GUARD, stuck)
    timer.daemon = True
    timer.start()
    machine, server, capture, parts = Machine(), None, None, []
    say(f"真网卡 {machine.name}，编号 {machine.index}")
    try:
        server = outside()
        if what != "plain":
            machine.give_six()
        capture = Capture(machine)
        must, extra = programs(machine)
        parts = {"whole": whole, "plain": whole, "cable": cable}[what](machine, must, extra)
    except Exception as e:  # 出了意外也要把已经知道的写下来
        import traceback
        traceback.print_exc()
        note(False, f"没跑完｜{type(e).__name__}：{e}"[:1500])
    finally:
        if Core.now:
            Core.now.kill()
        if capture:
            try:
                found = capture.stop()
                for part, look in parts:
                    look(part, found, machine.six if look is control else must)
            except Exception as e:
                note(False, f"看不了抓包｜{type(e).__name__}：{e}"[:600])
        if server:
            server.terminate()
    bad = finish(what)
    for log in sorted(WORK.glob("核心*.log")):
        say(f"── {log.name}，最后一段\n" + log.read_text("utf-8", "replace")[-2500:])
    sys.exit(bool(bad))


if __name__ == "__main__":
    helper(*sys.argv[2:]) if sys.argv[1:2] == ["helper"] else main()
