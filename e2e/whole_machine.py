#!/usr/bin/env python3
"""整机漏网测试。由 `whole_machine.sh` 在没有外网的容器里跑。

“家里”是被接管的电脑，用两根网线连着“外面”（见 `world.py`），像无线和有线。

一直有八种程序在联网：查域名再连、直接连 IPv4、直接连 IPv6、发 UDP、直接问路由器要域名、自己绑了网卡地址的、
ping IPv4 和 IPv6 的。
开着断网保护时再加一种：把自己绑死在网卡上的，只有断网保护拦得住它。
"""
from world import *

GROUP = 4242  # 核心的专用组，断网保护认它
CARD = "nctun"


def move(wire):
    """换成用这根网线，域名服务器也跟着换成那边的路由器。"""
    global now
    use(wire)
    pathlib.Path("/etc/resolv.conf").write_text(f"nameserver {wire[2]}\noptions timeout:1 attempts:1\n")
    now = wire


def unplug():
    for card, *_ in WIRES:
        run(f"ip link set {card} down")


async def ask_router():
    await udp(now[2], 53, query("a.one.test"))
    return "线路"  # 有回答就行，漏没漏看抓包


def own_address(s):
    s.bind((now[1], 0))


def tied(s):
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, now[0].encode() + b"\0")


async def plain_udp():
    return (await udp(public(), random.choice(PORTS))).decode()


PROGRAMS = {
    "查域名再连": by_name,
    "连 IPv4": lambda: tcp(public(), random.choice(PORTS)),
    "连 IPv6": lambda: tcp(public(True), 443, v6=True),
    "发 UDP": plain_udp,
    "问路由器要域名": ask_router,
    "自己绑了网卡地址": lambda: tcp(public(), 443, own_address),
    "ping": lambda: ping(public()),
    "ping IPv6": lambda: ping(public(True)),
}
TIED = {"不该通：绑死在网卡上": lambda: tcp(public(), 443, tied), "不该通：绑死在网卡上发 UDP": lambda: udp(public(), 443, prepare=tied)}


class Core:
    def __init__(self, send='{ group = "组" }'):
        plan = WORK / "plan.toml"
        plan.write_text(f"""format = 2
[send]
all = {send}
[[group]]
name = "组"
how = "pick"
picked = {{ line = "线" }}
members = [{{ line = "线" }}]
[group.probe]
url = "http://142.0.0.1/"
[tun]
name = "{CARD}"
address = ["198.18.0.1/16", "fdfe:dcba:9876::1/64"]
{line('线')}""")
        self.log = open(WORK / "核心.log", "ab")
        args = ["setpriv", "--regid", str(GROUP), "--clear-groups", os.environ["CORE"], "run", plan, "--verbose"]
        self.process = subprocess.Popen(args, stdout=self.log, stderr=self.log)
        end = time.time() + 10
        while time.time() < end:
            if CARD in run("ip -o link") and run(f"ip rule").count("lookup") > 4:
                return
            if self.process.poll() is not None:
                break
            time.sleep(.01)
        sys.exit("核心没起来：" + (WORK / "核心.log").read_text()[-2000:])

    def stop(self, how=signal.SIGTERM):
        self.process.send_signal(how)
        self.process.wait(10)


def guard(on):
    """断网保护：只放行核心的专用组和虚拟网卡。Myntra 的后台服务就是这样做的。"""
    subprocess.run("nft delete table inet guard".split(), capture_output=True)
    if on:
        rules = f"""table inet guard {{
            chain out {{
            type filter hook output priority 0; policy drop;
            oifname "lo" accept
            oifname "{CARD}" accept
            meta skgid {GROUP} accept
            icmpv6 type {{ nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit, mld2-listener-report }} accept
            }}
        }}"""
        subprocess.run(["nft", "-f", "-"], input=rules, text=True, check=True)


async def direct_ping(leaks):
    """规则说直连的，真的从网线上去 ping，回音带回来；查路由的写多远就送多远。"""
    core = Core('"direct"')
    for words in [(public(),), (public(True),), (public(), "-s", "4000"), (public(True), "-s", "4000"), (public(), "-t", "1")]:
        assert await ping(*words) == "直连", f"直连的没 ping 通：{words}"
    # 谁都不会在那里的，和网卡自己那一段里别的地址，都不许有回音，也不许送出去。
    leaks.new()
    for nobody in ["192.0.2.1", "240.0.0.1", "198.18.3.4"]:
        assert await ping(nobody) == "不通", f"不该有回音：{nobody}"
    assert not (out := leaks.new()), f"送到外面去了：{out}"
    assert await ping("198.18.0.1", "-t", "1") == "直连", "网卡自己的地址要马上回"
    core.stop()
    print("   直连的真的 ping 到了，不会有人的地址没有回音")


async def main():
    seconds = float(sys.argv[1]) if len(sys.argv) > 1 else 4
    run("ip link set lo up")
    world, leaks = build()
    move(WIRES[0])
    assert await tcp(public(), 443) == "直连", "没接管时应该是直连"
    leaks.new()

    async def nothing():
        pass
    state = {}

    async def switch():
        reader, writer = await slow()
        await reader.read(20)
        move(WIRES[1] if now is WIRES[0] else WIRES[0])
        start = time.time()
        try:
            await asyncio.wait_for(reader.read(-1), 5)
        except OSError:
            pass
        except TimeoutError:
            sys.exit("换了网络，不通了的长连接没有断开，程序会一直干等")
        print(f"   换了网络 {time.time() - start:.2f} 秒以后，原来的长连接断开，程序马上就能重连")
        writer.close()

    async def blink():
        unplug()
        await asyncio.sleep(2)
        move(now)

    async def crash():
        state["核心"].stop(signal.SIGKILL)

    async def again():
        state["核心"] = Core()

    async def polite():
        state["核心"].stop()

    async def lose_card():
        # 别的程序把虚拟网卡关停、删掉，核心要自己再开一张。
        run(f"ip link set {CARD} down")
        await asyncio.sleep(2)
        run(f"ip link del {CARD}")

    async def asleep():
        state["核心"].process.send_signal(signal.SIGSTOP)
        await asyncio.sleep(3)
        state["核心"].process.send_signal(signal.SIGCONT)
    bad = 0
    for guarded in (False, True):
        print("开着断网保护" if guarded else "没开断网保护")
        guard(guarded)
        # 系统让不让普通用户 ping，两种都要行。
        pathlib.Path("/proc/sys/net/ipv4/ping_group_range").write_text(f"0 {GROUP}" if guarded else "1 0")
        await direct_ping(leaks)
        leaks.new()
        programs = PROGRAMS | (TIED if guarded else {})
        state["核心"] = Core()
        # 名字、本来就会直连、出什么事、几秒之内要恢复。
        steps = [("平时", False, nothing, 1), ("换一根网线", False, switch, 4), ("网线拔了两秒再插上", False, blink, 5),
            ("虚拟网卡被关停又被删掉", not guarded, lose_card, 5), ("核心卡住三秒", False, asleep, 5), ("核心被强行结束", not guarded, crash, None), ("核心重新启动", not guarded, again, 4),
            ("核心正常退出", not guarded, polite, None)]
        for name, allowed, change, within in steps:
            bad += await part(name, leaks, allowed, change, seconds, programs, within)
        guard(False)
        rules = run("ip rule")
        assert CARD not in run("ip -o link") and "90" not in rules and await tcp(public(), 443) == "直连", "退出后没有还原：" + rules
        leaks.new()
    world.terminate()
    if bad:
        print((WORK / "核心.log").read_text()[-3000:])
    return bad


sys.exit(asyncio.run(main()))
