#!/usr/bin/env python3
"""软路由的真机流程。由 `whole_machine.sh` 在没有外网的容器里跑：`WHAT=router e2e/whole_machine.sh`。

“手机”（就是现在这个网络空间）接在“路由”上，路由接着“外面”（见 `world.py`）。
路由上用的是随程序附带的 `standalone/router.sh`。核心停了、崩了、规则重开时，手机都只许断网，不许直连。
"""
import shutil

from world import *

INNER = "router"
HERE, GATE, GATE6 = "192.168.77.2", "192.168.77.1", "fd77::1"
SCRIPT = pathlib.Path(__file__).parent.parent / "standalone/router.sh"


def inside(words):
    """在路由上做。"""
    return run(f"ip netns exec {INNER} {words}", env=os.environ | {"LAN": "lan0"})


class Core:
    def __init__(self):
        plan = WORK / "plan.toml"
        plan.write_text(f"""format = 2
[send]
all = {{ line = "线" }}
[[take]]
kind = "tproxy"
address = "127.0.0.1:7895"
[[take]]
kind = "tproxy"
address = "[::1]:7895"
{line('线')}""")
        log = open(WORK / "核心.log", "ab")
        # 和附带的开机服务一样：不是管理员，只有两样权限。
        caps = "+net_admin,+net_bind_service"
        args = ["ip", "netns", "exec", INNER, "setpriv", "--reuid", "65534", "--regid", "65534", "--clear-groups",
            "--inh-caps", caps, "--ambient-caps", caps, "--bounding-set", "-all," + caps, "--no-new-privs", CORE, "run", plan, "--verbose"]
        self.process = subprocess.Popen(args, stdout=log, stderr=log, env=os.environ | {"LC_ALL": "C"})
        end = time.time() + 10
        while "Started" not in (WORK / "核心.log").read_text()[-300:]:
            if self.process.poll() is not None or time.time() > end:
                sys.exit("核心没起来：" + (WORK / "核心.log").read_text()[-2000:])
            time.sleep(.01)

    def stop(self, how=signal.SIGTERM):
        self.process.send_signal(how)
        self.process.wait(10)
        (WORK / "核心.log").write_text("")


async def ask(server):
    await udp(server, 53, query("a.one.test"))
    return "线路"  # 有回答就行，漏没漏看抓包


async def ping():
    """核心传不了的东西：不通才对。"""
    loop = asyncio.get_running_loop()
    with socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP) as s:
        s.setblocking(False)
        body = struct.pack("!BBHHH", 8, 0, 0, 7, 1)
        total = sum(struct.unpack("!4H", body))
        body = body[:2] + struct.pack("!H", ~((total & 0xFFFF) + (total >> 16)) & 0xFFFF) + body[4:]
        to = public()
        await loop.sock_sendto(s, body, (to, 0))
        while True:
            data, at = await loop.sock_recvfrom(s, 100)
            if at[0] == to and data[20] == 0:
                return "直连"


async def plain_udp():
    return (await udp(public(), random.choice(PORTS))).decode()


PROGRAMS = {
    "查域名再连": by_name,
    "连 IPv4": lambda: tcp(public(), random.choice(PORTS)),
    "连 IPv6": lambda: tcp(public(True), 443, v6=True),
    "发 UDP": plain_udp,
    "发 IPv6 的 UDP": lambda: udp(public(True), 443, v6=True),
    "问路由器要域名": lambda: ask(GATE),
    "问别家要域名": lambda: ask("9.9.9.9"),
    "不该通：ping": ping,
}


async def own_page():
    """路由器自己的网页照样打得开；核心的口子不许直接连。"""
    page = subprocess.Popen(["ip", "netns", "exec", INNER, sys.executable, "-c",
        "import socket\ns=socket.create_server(('0.0.0.0',8080))\nwhile 1: s.accept()[0].sendall(b'mine x')"])
    await asyncio.sleep(.5)
    said = await asyncio.wait_for(tcp(GATE, 8080), 3)
    page.terminate()
    assert said == "mine", said
    try:
        await asyncio.wait_for(tcp(GATE, 7895), 3)
    except ConnectionRefusedError:
        return
    sys.exit("核心的口子可以直接连")


async def main():
    global CORE
    seconds = float(sys.argv[1]) if len(sys.argv) > 1 else 4
    # 换了身份就读不到挂进来的文件夹，抄一份出来。
    CORE = shutil.copy(os.environ["CORE"], WORK / "mynthe")
    WORK.chmod(0o755)
    run("ip link set lo up")
    run(f"ip netns add {INNER}")
    world, leaks = build(INNER)
    use(WIRES[0], INNER)
    for what in ["ip link set lo up", "ip link add lan0 type veth peer name phone0", f"ip link set phone0 netns {os.getpid()}",
                 f"ip addr add {GATE}/24 dev lan0", f"ip -6 addr add {GATE6}/64 dev lan0 nodad", "ip link set lan0 up"]:
        inside(what)
    for what in [f"addr add {HERE}/24 dev phone0", "-6 addr add fd77::2/64 dev phone0 nodad", "link set phone0 up",
                 f"route add default via {GATE}", f"-6 route add default via {GATE6}"]:
        run(f"ip {what}")
    pathlib.Path("/etc/resolv.conf").write_text(f"nameserver {GATE}\noptions timeout:1 attempts:1\n")
    # 最坏的情况：这台机器还开着转发。
    for name in ["ipv4/ip_forward", "ipv6/conf/all/forwarding"]:
        inside(f"sh -c echo\t1>/proc/sys/net/{name}".replace("\t", "${IFS}"))
    inside(f"ip -6 route replace default via {WIRES[0][4]} dev h0")
    inside(f"bash {SCRIPT} on")
    state = {"核心": Core()}

    async def nothing():
        pass

    async def crash():
        state["核心"].stop(signal.SIGKILL)

    async def again():
        state["核心"] = Core()

    async def polite():
        state["核心"].stop()

    async def rules():
        for _ in range(20):
            inside(f"bash {SCRIPT} on")
            await asyncio.sleep(.05)

    async def wire():
        use(WIRES[1], INNER)
    bad = 0
    steps = [("平时", nothing, 1), ("反复重开规则", rules, 3), ("核心被强行结束", crash, None), ("核心重新启动", again, 4),
        ("路由换一根网线", wire, 4), ("核心正常退出", polite, None), ("核心又启动", again, 4)]
    for name, change, within in steps:
        bad += await part(name, leaks, False, change, seconds, PROGRAMS, within)
    await own_page()
    inside(f"bash {SCRIPT} off")
    left = inside("nft list ruleset") + inside("ip rule") + inside("ip -6 rule")
    assert "mynthe" not in left and "0x6e63" not in left, "规则没撤干净：" + left
    print("路由器自己的网页能开，核心的口子不能直接连，规则撤得干净")
    world.terminate()
    if bad:
        print((WORK / "核心.log").read_text()[-3000:])
    return bad


sys.exit(asyncio.run(main()))
