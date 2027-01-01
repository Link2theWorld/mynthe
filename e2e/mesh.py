#!/usr/bin/env python3
"""组网的真机流程。由 `whole_machine.sh` 在没有外网的容器里跑：`WHAT=mesh e2e/whole_machine.sh`。

一个小“互联网”，上面有一台会合点和三台家用路由器：
  甲家（普通路由器）里是“甲”；乙家（每连一处就换一个端口的路由器，直连不了）里是“乙”，两家的局域网地址故意一样；
  丙家（普通路由器）里是“丙”，丙把自己家的局域网分享出来，里面还有一台没装核心的“存储”。
每台设备都接管了全机，程序照常去连别的设备的组网地址。路上一直在抓包，看得见内容就算漏。
"""
import asyncio, collections, json, os, pathlib, signal, socket, subprocess, sys, tempfile, time

MARK = b"family-secret-0123456789"
NAMES = {"甲": "10.77.0.2", "乙": "10.77.0.3", "丙": "10.77.0.4"}
HOST = "203.0.113.1"
STORE = "192.168.30.5"
ECHO, LONG, BULK = 7000, 7001, 7002


def run(words, **more):
    done = subprocess.run(words.split(), capture_output=True, text=True, **more)
    if done.returncode:
        sys.exit(f"{words}：{done.stderr}")
    return done.stdout


def inside(space, words):
    return run(f"ip netns exec {space} {words}")


# ── 每台设备上跑的程序 ──

async def serve(name):
    """本机给别的设备用的服务，只听本机自己。没装核心的那台听全部。"""
    here = "0.0.0.0" if name == "存储" else "127.0.0.1"

    async def echo(reader, writer):
        data = await reader.read(100)
        writer.write(name.encode() + b" " + data)
        await writer.drain()
        writer.close()

    async def long(reader, writer):
        try:
            while data := await reader.read(100):
                writer.write(data)
                await writer.drain()
        except OSError:
            pass
        writer.close()

    async def bulk(reader, writer):
        size = int((await reader.readline()).decode())
        writer.write(MARK * (size // len(MARK)))
        await writer.drain()
        writer.close()
    for port, what in [(ECHO, echo), (LONG, long), (BULK, bulk), (7999, echo)]:
        await asyncio.start_server(what, here, port)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((here, ECHO))
    s.setblocking(False)

    def ready():
        data, at = s.recvfrom(2000)
        s.sendto(name.encode() + b" " + data, at)
    asyncio.get_running_loop().add_reader(s, ready)


async def tcp(to, port=ECHO):
    reader, writer = await asyncio.open_connection(to, port)
    writer.write(MARK)
    said = await reader.read(200)
    writer.close()
    return said


async def udp(to):
    loop = asyncio.get_running_loop()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.setblocking(False)
        await loop.sock_connect(s, (to, ECHO))
        await loop.sock_sendall(s, MARK)
        return await loop.sock_recv(s, 2000)


async def device(name, log):
    """开好服务，再一直去连别的设备，一行一条记下来。"""
    await serve(name)
    out = open(log, "a", buffering=1)

    def note(to, kind, ok):
        out.write(json.dumps([time.time(), name, to, kind, ok], ensure_ascii=False) + "\n")

    async def keep(to, at, kind, work, want, wait=3):
        while True:
            try:
                ok = (await asyncio.wait_for(work(at), wait)).startswith(want.encode())
            except (OSError, TimeoutError):
                ok = False
            note(to, kind, ok)
            await asyncio.sleep(.05)

    async def hold(to, at):
        """一条一直开着的连接，每 0.1 秒来回一次。断了才重开。"""
        while True:
            try:
                reader, writer = await asyncio.wait_for(asyncio.open_connection(at, LONG), 3)
                note(to, "长连接", "开")
                while True:
                    writer.write(MARK)
                    if not await asyncio.wait_for(reader.read(100), 30):
                        break
                    note(to, "长连接", True)
                    await asyncio.sleep(.1)
            except (OSError, TimeoutError):
                pass
            note(to, "长连接", "断")
            await asyncio.sleep(.2)
    jobs = []
    if name != "存储":
        for to, at in NAMES.items():
            if to != name:
                jobs += [keep(to, at, "TCP", tcp, to), keep(to, at, "UDP", udp, to, .5), hold(to, at)]
        if name != "丙":
            jobs.append(keep("存储", STORE, "TCP", tcp, "存储"))
            jobs.append(keep("丙", "bing.home", "域名", tcp, "丙"))
    print("好了", flush=True)
    await asyncio.gather(*jobs, asyncio.Event().wait())


async def watch(card, log):
    """路上的人：看每一个包里有没有我们的内容。"""
    s = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(3))
    s.bind((card, 3))
    out = open(log, "a", buffering=1)
    print("好了", flush=True)
    while True:
        data = s.recv(65535)
        if MARK[:12] in data:
            out.write(data[:60].hex() + "\n")


# ── 搭网络 ──

def space(name, *cards):
    run(f"ip netns add {name}")
    inside(name, "ip link set lo up")


def cable(a, card_a, b, card_b):
    run(f"ip link add {card_a} netns {a} type veth peer name {card_b} netns {b}")
    inside(a, f"ip link set {card_a} up")
    inside(b, f"ip link set {card_b} up")


def router(name, wan, lan, strict):
    """一台家用路由器。外面主动来的一律不理。`strict` 是每连一处就换一个端口的那种。"""
    space(name)
    cable("net", f"p-{name}", name, "wan")
    inside("net", f"ip link set p-{name} master br0")
    inside(name, "ip link add br0 type bridge")
    inside(name, "ip link set br0 up")
    inside(name, f"ip addr add {wan}/24 dev wan")
    inside(name, f"ip addr add {lan}/24 dev br0")
    inside(name, "sysctl -qw net.ipv4.ip_forward=1")
    how = "masquerade fully-random" if strict else "masquerade"
    rules = f"""table inet home {{
  chain in {{ type filter hook input priority 0; iifname "wan" ct state new drop; }}
  chain through {{ type filter hook forward priority 0; iifname "wan" ct state new drop; }}
}}
table ip nat {{
  chain out {{ type nat hook postrouting priority 100; oifname "wan" {how}; }}
}}"""
    subprocess.run(["ip", "netns", "exec", name, "nft", "-f", "-"], input=rules, text=True, check=True)


def join(name, card, home, at, gate):
    """把一台设备接到一家的局域网里。"""
    cable(home, f"p-{name}{card}", name, card)
    inside(home, f"ip link set p-{name}{card} master br0")
    inside(name, f"ip addr add {at}/24 dev {card}")
    inside(name, f"ip route replace default via {gate}")


def keys():
    """一对钥匙。用官方程序造，顺便核对写法一样。"""
    said = run(os.environ["TOOLS"] + "/xray wg")
    lines = [l.split(": ")[1] for l in said.splitlines()]
    return lines[0], lines[1]


class Core:
    def __init__(self, work, space, plan):
        self.space, self.plan, self.log = space, work / f"{space}.toml", work / f"{space}.核心.log"
        self.plan.write_text(plan)
        self.start()

    def start(self):
        log = open(self.log, "wb")
        args = ["ip", "netns", "exec", self.space, os.environ["CORE"], "run", self.plan, "--verbose"]
        self.process = subprocess.Popen(args, stdout=log, stderr=log, env=os.environ | {"LC_ALL": "C"})
        end = time.time() + 10
        while "Started" not in self.log.read_text():
            if self.process.poll() is not None or time.time() > end:
                sys.exit(f"{self.space} 的核心没起来：" + self.log.read_text()[-2000:])
            time.sleep(.01)

    def stop(self, how=signal.SIGKILL):
        self.process.send_signal(how)
        self.process.wait(10)


def plan(own, key, peers, more="", tun=True):
    """一台设备的计划。全部直连，只有组网里的地址走组网。"""
    take = """[tun]
name = "nc0"
address = ["198.18.0.1/16"]
take_names = true
[names]
ask = ["问"]
[names.fixed]
"bing.home" = ["10.77.0.4"]
[[names.server]]
name = "问"
address = "udp://203.0.113.254:53"
via = "direct"
"""
    text = f"""format = 2
[send]
all = "direct"
{take if tun else ''}
[mesh]
name = "家"
key = "{key}"
address = ["{own}"]
{more}
"""
    for name, public, nets, rest in peers:
        text += f'[[mesh.peer]]\nname = "{name}"\npublic = "{public}"\naddress = {json.dumps(nets)}\n{rest}\n'
    return text + f"[[mesh.open]]\nports = \"{ECHO}-{BULK}\"\n"


# ── 看结果 ──

class Notes:
    def __init__(self, path):
        self.path, self.at = path, 0

    def new(self):
        with open(self.path) as f:
            f.seek(self.at)
            lines = f.read()
            self.at = f.tell()
        return [json.loads(l) for l in lines.splitlines() if l]


def judge(title, notes, begun, within, skip=()):
    """这一段里每一对各通了几次，最慢的多久恢复。`within` 秒内没恢复就算不过。"""
    good, bad, again, cut = collections.Counter(), collections.Counter(), {}, set()
    for at, name, to, kind, ok in notes:
        key = f"{name}→{to} {kind}"
        if {name, to} & set(skip):
            continue
        if ok == "断":
            cut.add(key)
        elif ok is True:
            good[key] += 1
            again.setdefault(key, at - begun)
        elif ok is False:
            bad[key] += 1
            # 恢复要算到最后一次不通之后。
            again.pop(key, None)
    wanted = [f"{a}→{b} {k}" for a in NAMES for b in NAMES if a != b for k in ["TCP", "UDP", "长连接"]]
    wanted += [f"{a}→存储 TCP" for a in "甲乙"] + [f"{a}→丙 域名" for a in "甲乙"]
    wanted = [w for w in wanted if not any(s in w for s in skip)]
    slow = max(wanted, key=lambda w: again.get(w, 99))
    took = again.get(slow, 99)
    fine = took <= within
    print(f"{'✓' if fine else '✗'} {title}：通 {sum(good.values())} 次，不通 {sum(bad.values())} 次；"
          f"最慢 {took:.2f} 秒后全好（{slow}）；断了 {len(cut)} 条长连接" + (f"：{'、'.join(sorted(cut))}" if cut else ""), flush=True)
    if os.environ.get("SHOW") or not fine:
        for w in wanted:
            print(f"    {w}：通 {good[w]}，不通 {bad[w]}，{again.get(w, 99):.2f} 秒")
    return 0 if fine else 1, cut


def bytes_through(space, card):
    return sum(int(inside(space, f"cat /sys/class/net/{card}/statistics/{w}_bytes")) for w in ["rx", "tx"])


def fetch(space, to, size):
    """从那台设备取一大块，返回每秒几兆、会合点多转了几兆。"""
    before, begun = bytes_through("host", "eth0"), time.time()
    code = (f"import socket\ns=socket.create_connection(('{to}',{BULK}),10)\ns.sendall(b'{size}\\n')\nn=0\n"
            "while d:=s.recv(1<<20): n+=len(d)\nprint(n)")
    got = int(subprocess.run(["ip", "netns", "exec", space, sys.executable, "-c", code], capture_output=True, text=True, timeout=120).stdout or 0)
    took = time.time() - begun
    return got / took / 1e6, (bytes_through("host", "eth0") - before) / 1e6, got


def knock(space, to, port):
    """去连一个端口，说说结果。"""
    code = (f"import socket\ntry:\n s=socket.create_connection(('{to}',{port}),4); s.sendall(b'x'); print('通', s.recv(99))\n"
            "except ConnectionRefusedError: print('拒绝')\nexcept OSError as e: print('不通', e)")
    return subprocess.run(["ip", "netns", "exec", space, sys.executable, "-c", code], capture_output=True, text=True).stdout.strip()


async def main():
    seconds = float(sys.argv[1]) if len(sys.argv) > 1 else 8
    work = pathlib.Path(tempfile.mkdtemp())
    os.chdir(work)
    space("net")
    inside("net", "ip link add br0 type bridge")
    inside("net", "ip link set br0 up")
    inside("net", "ip addr add 203.0.113.254/24 dev br0")
    space("host")
    cable("net", "p-host", "host", "eth0")
    inside("net", "ip link set p-host master br0")
    inside("host", f"ip addr add {HOST}/24 dev eth0")
    router("ra", "203.0.113.11", "192.168.1.1", False)
    router("rb", "203.0.113.12", "192.168.1.1", True)
    router("rc", "203.0.113.13", "192.168.30.1", False)
    for name in ["a", "b", "c", "nas"]:
        space(name)
        # 查域名都问虚拟网卡上的自己。
        pathlib.Path(f"/etc/netns/{name}").mkdir(parents=True, exist_ok=True)
        pathlib.Path(f"/etc/netns/{name}/resolv.conf").write_text("nameserver 198.18.0.2\noptions timeout:1 attempts:2\n")
    join("a", "eth0", "ra", "192.168.1.2", "192.168.1.1")
    join("b", "eth0", "rb", "192.168.1.2", "192.168.1.1")
    join("c", "eth0", "rc", "192.168.30.2", "192.168.30.1")
    join("nas", "eth0", "rc", STORE, "192.168.30.1")

    key = {n: keys() for n in ["会合", "甲", "乙", "丙"]}
    host = ("会合", key["会合"][1], ["10.77.0.1/32"], f'endpoint = "{HOST}:4000"\nhost = true')
    nets = {"甲": ["10.77.0.2/32"], "乙": ["10.77.0.3/32"], "丙": ["10.77.0.4/32", "192.168.30.0/24"]}
    peer = {n: (n, key[n][1], nets[n], "") for n in NAMES}
    cores = {"会合": Core(work, "host", plan("10.77.0.1", key["会合"][0], peer.values(), "port = 4000\nhost = true", tun=False))}
    for name, where in [("甲", "a"), ("乙", "b"), ("丙", "c")]:
        more = 'share = ["192.168.30.0/24"]' if name == "丙" else ""
        others = [host] + [peer[n] for n in NAMES if n != name]
        cores[name] = Core(work, where, plan(NAMES[name], key[name][0], others, more))

    notes, seen = Notes(work / "记录"), work / "看见的"
    (work / "记录").touch()
    seen.touch()
    for where, role, extra in [("a", "甲", ""), ("b", "乙", ""), ("c", "丙", ""), ("nas", "存储", ""), ("net", "看", "")]:
        args = ["ip", "netns", "exec", where, sys.executable, __file__, role, work / "记录" if role != "看" else seen]
        helper = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=open(work / f"{where}.程序.log", "wb"), text=True)
        if "好了" not in (helper.stdout.readline() or ""):
            sys.exit(f"{role} 没开起来：" + (work / f"{where}.程序.log").read_text())
    bad = 0

    async def part(title, change, within, skip=(), last=seconds, keep=True):
        nonlocal bad
        notes.new()
        begun = time.time()
        change()
        await asyncio.sleep(max(0, begun + last - time.time()))
        wrong, cut = judge(title, notes.new(), begun, within, skip)
        bad += wrong
        if keep and cut:
            bad += 1
            print("    ✗ 长连接不该断")

    await part("刚开起来", lambda: None, 4, keep=False)
    if os.environ.get("ONLY"):
        for core in cores.values():
            print(f"── {core.space}\n" + core.log.read_text()[-6000:])
        sys.stdout.flush()
        os._exit(0)
    await part("平时", lambda: None, .5)
    for space_, name, to, direct in [("a", "甲", "丙", True), ("a", "甲", "乙", False)]:
        speed, relayed, got = fetch(space_, NAMES[to], 50_000_000)
        ok = got > 49_000_000 and (relayed < 5) == direct
        bad += not ok
        print(f"{'✓' if ok else '✗'} {name}从{to}取 50 兆：每秒 {speed:.0f} 兆，会合点经手 {relayed:.0f} 兆（应该{'直连' if direct else '中转'}）", flush=True)
    for to, port, want in [(NAMES["丙"], 7999, "拒绝"), ("192.168.30.2", 7999, "拒绝"), ("192.168.30.2", ECHO, "通"), (STORE, 7999, "通")]:
        said = knock("a", to, port)
        bad += not said.startswith(want)
        print(f"{'✓' if said.startswith(want) else '✗'} 甲去连 {to} 的 {port}：{said}（应该{want}）", flush=True)

    await part("会合点停了（直连的照用）", lambda: cores["会合"].stop(), .5, skip=("乙",))
    await part("会合点又开了", cores["会合"].start, 6, keep=False)

    def move():
        inside("b", "ip link set eth0 down")
        join("b", "eth1", "rc", "192.168.30.3", "192.168.30.1")
    await part("乙拿到丙家去用", move, 5)

    def reboot():
        inside("ra", "ip addr del 203.0.113.11/24 dev wan")
        inside("ra", "ip addr add 203.0.113.21/24 dev wan")
        # 重启过的路由器什么都不记得了。
        inside("ra", "nft flush table ip nat")
        subprocess.run(["ip", "netns", "exec", "ra", "nft", "add rule ip nat out oifname wan masquerade"], check=True)
        subprocess.run(["ip", "netns", "exec", "ra", "conntrack", "-F"], capture_output=True)
    await part("甲家的路由器重启，换了公网地址", reboot, 6)

    def offline():
        inside("net", "ip link set br0 down")
        time.sleep(3)
        inside("net", "ip link set br0 up")
    await part("断网 3 秒", offline, 9, last=seconds + 3)
    await part("丙的核心被强行结束", lambda: cores["丙"].stop(), .5, skip=("丙", "甲→存储"))
    # 丙这台电脑上原来的长连接，要等系统自己下一次重发，新的核心才有机会说“没有这条”。断了多久就可能再等多久。
    await part("丙的核心又开了", cores["丙"].start, 4, skip=("丙→甲 长连接", "丙→乙 长连接"), keep=False)
    leaked = len(seen.read_text().splitlines())
    bad += leaked > 0
    print(f"{'✓' if not leaked else '✗'} 路上看得见内容的包：{leaked} 个")
    for name, core in cores.items():
        core.stop(signal.SIGTERM)
        if bad and os.environ.get("SHOW"):
            print(f"── {name} 的核心最后说的\n" + core.log.read_text()[-1500:])
    print("全过" if not bad else f"有 {bad} 处不对")
    sys.stdout.flush()
    os._exit(1 if bad else 0)


if len(sys.argv) > 2:
    role = sys.argv[1]
    asyncio.run(watch("br0", sys.argv[2]) if role == "看" else device(role, sys.argv[2]))
else:
    asyncio.run(main())
