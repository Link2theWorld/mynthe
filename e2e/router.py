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


# 量线路快慢时问哪里，要在这个假的外面里也有人答。
PROBE = """
[[group]]
name = "组"
how = "pick"
picked = { line = "线" }
members = [{ line = "线" }]
[group.probe]
url = "http://142.0.0.1/"
"""
RULES = PROBE + """
[[rule]]
when = { address = ["9.9.9.0/24", "2606:4700:4700::/48"] }
to = "direct"
[[rule]]
when = { address = ["9.9.8.0/24"] }
to = "refuse"
[[rule]]
when = "always"
to = { group = "组" }
"""


class Core:
    """路由上的核心。`way` 是线路和怎么分流。"""

    def __init__(self, way=RULES + line("线"), *more):
        plan = WORK / "plan.toml"
        plan.write_text(f"""format = 2
[[take]]
kind = "tproxy"
address = "127.0.0.1:7895"
[[take]]
kind = "tproxy"
address = "[::1]:7895"
{way}""")
        log = open(WORK / "核心.log", "ab")
        # 和附带的开机服务一样：不是管理员，只有三样权限。
        caps = "+net_admin,+net_bind_service,+net_raw"
        args = ["ip", "netns", "exec", INNER, "setpriv", "--reuid", "65534", "--regid", "65534", "--clear-groups",
            "--inh-caps", caps, "--ambient-caps", caps, "--bounding-set", "-all," + caps, "--no-new-privs", CORE, "run", plan, "--verbose", *more]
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


async def ping(host, *more):
    """走线路的像从远处来。64 是路由器的系统自己抢着回的，63 是从外面真的转了一道，都不该有。"""
    words = ["ping", "-n", "-c", "1", "-W", "2", *more, host]
    child = await asyncio.create_subprocess_exec(*words, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    try:
        said = (await child.communicate())[0].decode()
    finally:
        if child.returncode is None:
            child.kill()
    hops = re.findall(r"ttl=(\d+)", said)
    assert len(hops) < 2 and "DUP" not in said, f"回了好几遍：{said}"
    return {"64": "抢答", "63": "直连"}.get(hops[0], "线路") if hops else "不通"


async def far_ping(host):
    """该走线路的，别的回法都算漏。"""
    return {"抢答": "直连"}.get(said := await ping(host), said)


async def pings(leaks):
    """直连的真的去 ping，拒绝的和不会有人的没有回音；路由器自己的地址照旧由它自己回。"""
    near = ["9.9.9.9", "2606:4700:4700::1111"]
    for words in [[host, *more] for host in near for more in ([], ["-s", "4000"], ["-t", "2"])]:
        assert await ping(*words) == "直连", f"直连的没 ping 通：{words}"
    leaks.new()
    for words in [["9.9.8.8"], ["192.0.2.1"], ["9.9.9.9", "-t", "1"], [public(), "-t", "3"]]:
        assert await ping(*words) == "不通", f"不该有回音：{words}"
    for host in [GATE, GATE6]:
        assert await ping(host) == "抢答", f"路由器自己的地址没有回音：{host}"
    assert not (out := leaks.new()), f"送到外面去了：{out}"
    print("直连的真的 ping 到了，拒绝的没有回音，路由器自己的照旧")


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
    "ping": lambda: far_ping(public()),
    "ping IPv6": lambda: far_ping(public(True)),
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


def home():
    """手机、路由、外面都接好，路由上的规则也开好。"""
    global CORE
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
    return world, leaks


async def main():
    seconds = float(sys.argv[1]) if len(sys.argv) > 1 else 4
    world, leaks = home()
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
    await pings(leaks)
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


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
