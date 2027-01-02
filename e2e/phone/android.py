#!/usr/bin/env python3
"""安卓模拟器上真的跑一遍：`e2e/phone/android.py [只跑哪几段]`。

模拟器里装一个只有开关的 VPN（`Tunnel.java`），线路的官方服务端开在这台电脑上，只听本机。
里面的程序要去的都是留给文档用的地址（203.0.113.0/24），谁也不在那里：漏出去也到不了任何人，
可抓包看得到。连得通，就一定是线路那头转来的。

先要有：.work/phone/test.apk（`build_app.sh`）、.tools/bin/xray 和 hysteria、e2e/certs。
要写明 ANDROID_HOME，和用哪个系统 IMAGE（默认 system-images/android-34/google_apis/x86_64）。
"""
import asyncio, base64, json, os, pathlib, queue, re, shutil, signal, socket, subprocess, sys, tempfile, threading, time

sys.path.insert(0, str(pathlib.Path(__file__).parent.parent))
from rig import CERTS, NAME, ROOT, TOOLS, port

SDK = pathlib.Path(os.environ["ANDROID_HOME"])
IMAGE = os.environ.get("IMAGE", "system-images/android-34/google_apis/x86_64")
APP, HOST = "test.mynthe", "10.0.2.2"
SITE, ECHO = 18080, 18081
FAR = "203.0.113"
GET = 'printf "GET / HTTP/1.1\\r\\n\\r\\n"'  # 系统里没有 curl
WORK = pathlib.Path(tempfile.mkdtemp(prefix="mynthe-android-"))
STARTED = []
BAD = []


def start(name, words, **more):
    log = open(WORK / f"{name}.log", "wb")
    child = subprocess.Popen([str(w) for w in words], stdout=log, stderr=log, stdin=subprocess.DEVNULL, **more)
    STARTED.append(child)
    return child


# ── 模拟器 ──

class Phone:
    def __init__(self):
        if os.environ.get("PHONE"):  # 用已经开着的那个，改测试时省得每次都等它开机
            self.name = os.environ["PHONE"]
            return
        self.port = next(p for p in range(5584, 5680, 2) if free(p) and free(p + 1))
        self.name = f"emulator-{self.port}"
        home = WORK / "avd"
        (home / "t.avd").mkdir(parents=True)
        (home / "t.ini").write_text(f"avd.ini.encoding=UTF-8\npath={home}/t.avd\ntarget=android-34\n")
        arch = IMAGE.rstrip("/").split("/")[-1]
        (home / "t.avd/config.ini").write_text("\n".join([
            f"abi.type={arch}", f"hw.cpu.arch={'arm64' if arch.startswith('arm') else 'x86_64'}", f"image.sysdir.1={IMAGE}/",
            "tag.id=google_apis", "hw.ramSize=2048", "hw.cpu.ncore=3", "disk.dataPartition.size=4G", "hw.gpu.enabled=yes",
            "hw.gpu.mode=swiftshader_indirect", "hw.lcd.width=320", "hw.lcd.height=640", "hw.lcd.density=160", "hw.keyboard=yes", ""]))
        env = os.environ | {"ANDROID_AVD_HOME": str(home), "ANDROID_SDK_ROOT": str(SDK)}
        # 域名服务器写一个没有人在的地址：里面的系统程序也查不到任何名字，不会真的上网。
        self.process = start("模拟器", [SDK / "emulator/emulator", "-avd", "t", "-port", self.port, "-no-window", "-no-audio",
            "-no-boot-anim", "-no-snapshot", "-no-metrics", "-dns-server", f"{FAR}.53"], env=env)
        self.adb("wait-for-device", timeout=180)
        end = time.time() + 300
        while self.sh("getprop sys.boot_completed").strip() != "1":
            if time.time() > end or self.process.poll() is not None:
                raise SystemExit("模拟器没开起来：" + (WORK / "模拟器.log").read_text()[-3000:])
            time.sleep(1)
        self.adb("root")
        time.sleep(2)
        self.adb("wait-for-device", timeout=60)

    def adb(self, *words, timeout=60, check=True):
        done = subprocess.run([SDK / "platform-tools/adb", "-s", self.name, *map(str, words)],
            capture_output=True, text=True, timeout=timeout, errors="replace")
        if check and done.returncode:
            raise RuntimeError(f"{words}：{done.stdout}{done.stderr}")
        return done.stdout

    def sh(self, text, timeout=60):
        return self.adb("shell", text, timeout=timeout, check=False)

    def user(self, text, timeout=60):
        """以普通用户的身份做，和别的应用一样被 VPN 收进去。"""
        return self.sh(f"su shell sh -c '{text}'", timeout)


def free(at):
    with socket.socket() as s:
        return s.connect_ex(("127.0.0.1", at)) != 0


class Wire:
    """抓模拟器真网卡上出去的包。"""

    def __init__(self, phone):
        self.lines, log = [], open(WORK / "抓包.log", "w")
        self.child = subprocess.Popen([SDK / "platform-tools/adb", "-s", phone.name, "exec-out",
            "tcpdump -i any -n -l -Q out not port 5555 2>/dev/null"], stdout=subprocess.PIPE, text=True, errors="replace")
        STARTED.append(self.child)

        def read():
            for line in self.child.stdout:
                if not re.search(r" (tun\d+|lo) +Out ", line):
                    self.lines.append(line.strip())
                    log.write(line)
                    log.flush()
        threading.Thread(target=read, daemon=True).start()

    def mark(self):
        time.sleep(.5)
        return len(self.lines)

    def since(self, mark, text):
        time.sleep(.5)
        return [line for line in self.lines[mark:] if text in line]

    def leaks(self, mark):
        """去文档地址的、带着我们的域名去查的，一个都不该有。"""
        return self.since(mark, f"> {FAR}.") and [l for l in self.since(mark, f"> {FAR}.") if f"> {FAR}.53.53" not in l] \
            or self.since(mark, ".leak.test")


# ── 小应用 ──

def whole(config):
    return {"source": {"whole": {"document": config}}}


class App:
    def __init__(self, phone):
        self.phone, self.next, self.heard, self.events = phone, 0, queue.Queue(), []

    def begin(self):
        self.phone.sh(f"am broadcast --include-stopped-packages -n {APP}/.Tunnel\\$Start -a {APP}.START")
        self.join()

    def join(self):
        at = port()
        self.phone.adb("forward", f"tcp:{at}", "localabstract:mynthe-test")
        end = time.time() + 20
        while True:
            try:
                self.line = socket.create_connection(("127.0.0.1", at))
                self.line.sendall(b"count\n")
                self.line.settimeout(3)
                first = self.line.recv(100)
                if first.startswith(b"="):
                    break
            except OSError:
                pass
            if time.time() > end:
                raise RuntimeError("连不上小应用：" + self.phone.sh("logcat -d AndroidRuntime:E DEBUG:F *:S | tail -30"))
            time.sleep(.3)
        self.line.settimeout(None)
        self.heard = queue.Queue()
        threading.Thread(target=self.read, args=(self.line, self.heard), daemon=True).start()

    def read(self, line, heard):
        for text in line.makefile(encoding="utf-8", errors="replace"):
            heard.put(text.rstrip("\n"))

    def own(self, text, most=20):
        """小应用自己的命令。"""
        self.line.sendall((text + "\n").encode())
        return self.until(lambda said: said.startswith("="), most)[1:]

    def until(self, right, most):
        end = time.time() + most
        while True:
            said = self.heard.get(timeout=max(.01, end - time.time()))
            if right(said):
                return said
            self.events.append(said)

    def ask(self, method, params=None, most=20):
        self.next += 1
        request = {"jsonrpc": "2.0", "id": self.next, "method": method, "params": params or {}}
        self.line.sendall((json.dumps(request) + "\n").encode())
        answer = json.loads(self.until(lambda said: said.startswith("{") and json.loads(said).get("id") == self.next, most))
        if "error" in answer:
            raise RuntimeError(f"{method}：{answer['error']}")
        return answer.get("result")

    def up(self, config, v6=False, card=True):
        """和 Myntra 的先后一样：先装好、开好，最后交网卡。"""
        assert self.own("open") == "ok"
        self.ask("core.hello", {"protocol": {"min": 1, "max": 1}})
        self.ask("core.init", {"home": "$HOME/core"})
        self.own("net")
        self.apply(config)
        self.ask("engine.start")
        if card:
            self.attach(v6)

    def apply(self, config):
        self.ask("config.apply", whole(config))

    def attach(self, v6=False, shell=False):
        fd = int(self.own("vpn" + " 6" * v6 + " shell" * shell))
        assert fd >= 0, f"建不了网卡：{fd}"
        addresses = ["10.117.0.1/30"] + (["fdfe:dcba:9876::1/126"] if v6 else [])
        self.ask("card.attach", {"fd": fd, "close": True, "mtu": 9000, "addresses": addresses, "dns": ["10.117.0.2"]})

    def detach(self):
        """收掉网卡，等系统也收拾完。不等的话，马上再开一张同名的，
        系统会把“旧的没了”安到新的头上，别的软件就绕开 VPN 了。"""
        self.ask("card.detach")
        end = time.time() + 5
        while "tun" in self.phone.sh("ip rule") and time.time() < end:
            time.sleep(.05)

    def down(self):
        self.own("close")

    def count(self):
        return [int(n) for n in self.own("count").split()]


# ── 电脑这头 ──

def site():
    """线路那头的网站。数据报原样送回。"""
    async def web(reader, writer):
        try:
            head = await reader.readuntil(b"\r\n\r\n")
            if b"/slow" in head:  # 一直开着、很久才说一句的
                writer.write(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n")
                for n in range(600):
                    writer.write(f"{n}\n".encode())
                    await writer.drain()
                    await asyncio.sleep(1)
            else:
                writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nline")
            await writer.drain()
        except (OSError, asyncio.IncompleteReadError):
            pass
        writer.close()

    class Echo(asyncio.DatagramProtocol):
        def connection_made(self, transport):
            self.transport = transport

        def datagram_received(self, data, at):
            self.transport.sendto(b"line " + data, at)

    async def run():
        await asyncio.start_server(web, "127.0.0.1", SITE)
        await asyncio.get_running_loop().create_datagram_endpoint(Echo, ("127.0.0.1", ECHO))
        await asyncio.Event().wait()
    threading.Thread(target=lambda: asyncio.run(run()), daemon=True).start()


class Lines:
    """两条线路的服务端。不管要去哪里，都转到这台电脑上的网站。"""

    def __init__(self):
        self.ss, self.hy2 = port(), port(socket.SOCK_DGRAM)
        config = {"log": {"loglevel": "warning"},
            "inbounds": [{"listen": "127.0.0.1", "port": self.ss, "protocol": "shadowsocks",
                "settings": {"method": "aes-128-gcm", "password": "secret", "network": "tcp,udp"}}],
            "outbounds": [{"protocol": "freedom", "sendThrough": "127.0.0.1",
                "settings": {"redirect": "127.0.0.1:0", "finalRules": [{"action": "allow"}]}}]}
        (WORK / "xray.json").write_text(json.dumps(config))
        (WORK / "hy2.yaml").write_text(f"listen: 127.0.0.1:{self.hy2}\ntls:\n  cert: {CERTS}/good.pem\n  key: {CERTS}/good.key\n"
            "auth:\n  type: password\n  password: secret\nacl:\n  inline:\n    - direct(all, *, 127.0.0.1)\n")
        start("xray", [TOOLS / "xray", "run", "-c", WORK / "xray.json"])
        start("hysteria", [TOOLS / "hysteria", "server", "--disable-update-check", "-c", WORK / "hy2.yaml"])

    def config(self, rules=("MATCH,PICK",), line="ss", more=""):
        pin = subprocess.run(["openssl", "x509", "-in", f"{CERTS}/good.pem", "-noout", "-fingerprint", "-sha256"],
            capture_output=True, text=True, check=True).stdout.split("=")[1].strip()
        lines = {"ss": dict(name="ss", type="ss", server=HOST, port=self.ss, cipher="aes-128-gcm", password="secret", udp=True),
            "hy2": dict(name="hy2", type="hysteria2", server=HOST, port=self.hy2, password="secret", sni=NAME, fingerprint=pin)}
        return ("mode: rule\nlog-level: info\nipv6: false\n"
            "dns: {enable: true, enhanced-mode: fake-ip, fake-ip-range: 10.117.0.1/16, nameserver: ['tcp://203.0.113.53#PICK']}\n"
            f"proxies:\n  - {json.dumps(lines['ss'])}\n  - {json.dumps(lines['hy2'])}\n"
            f"proxy-groups:\n  - {{name: PICK, type: select, proxies: [{line}, {'hy2' if line == 'ss' else 'ss'}]}}\n"
            f"rules: {json.dumps(list(rules))}\n{more}")


def check(what, ok, detail=""):
    print(f"{'✓' if ok else '✗'} {what}" + ("" if ok else f"：{str(detail)[:600]}"), flush=True)
    if not ok:
        BAD.append(what)


class World:
    def __init__(self):
        site()
        self.lines, self.phone = Lines(), Phone()
        self.phone.sh(f"dpm remove-active-admin {APP}/.Tunnel\\$Admin")
        self.phone.adb("uninstall", APP, check=False)
        self.phone.adb("install", "-t", "-g", ROOT / ".work/phone/test.apk", timeout=120)
        self.phone.sh(f"appops set {APP} ACTIVATE_VPN allow")
        self.app, self.wire = App(self.phone), Wire(self.phone)
        self.app.begin()

    def web(self, host=f"{FAR}.10", most=8):
        said = self.phone.user(f"{GET} | timeout {most} nc -w {most} {host} {SITE}")
        return said.endswith("line")

    def soon(self, most=10):
        """过了几秒才通。系统换网卡的那一瞬间，程序的头一次连接可能落空，再试就是。"""
        begun = time.time()
        while time.time() - begun < most:
            if self.web(most=2):
                return time.time() - begun
        return 99

    def udp(self, host=f"{FAR}.11"):
        said = self.phone.user(f"echo hi | nc -u -w 2 -q 2 {host} {ECHO}")
        return "line hi" in said

    def ping(self, host=f"{FAR}.12"):
        return " 0% packet loss" in self.phone.user(f"ping -c 1 -W 5 {host}")


# ── 一段一段 ──

def again(w):
    """造了收、收了造，一样都不许多出来。"""
    w.app.own("open"), w.app.own("close")
    before = w.app.count()
    for _ in range(100):
        w.app.own("open"), w.app.own("close")
    after = w.app.count()
    check("开关一百次，描述符和线程回到原样", after[0] <= before[0] + 2 and after[1] <= before[1] + 2, (before, after))


def carry(w):
    """网页、域名、UDP 都经过线路，网线上只有去线路服务器的。"""
    mark = w.wire.mark()
    w.app.up(w.lines.config())
    check("打开网页", w.web())
    check("用域名打开网页", w.web("www.leak.test"))
    check("UDP", w.udp())
    leaks = w.wire.leaks(mark)
    check("没有绕过去的", not leaks, leaks)
    check("真的抓到了去线路的包", w.wire.since(mark, f"> {HOST}.{w.lines.ss}"))
    w.app.down()


def guard(w):
    """保护不了的套接字，一个包都不许出去。"""
    w.app.own("guard 2")
    w.app.up(w.lines.config())
    mark = w.wire.mark()
    check("保护不了就连不上", not w.web(most=4))
    w.udp()
    out = w.wire.since(mark, f"> {HOST}.")
    check("一个包都没出去", not out, out)
    w.app.own("guard real")
    check("保护得了马上就通", w.web())
    w.app.down()


def hysteria(w):
    """先有长连接、后开 VPN，不许自己连自己。"""
    w.app.up(w.lines.config(line="hy2"), card=False)
    w.app.ask("delay.test", {"proxy": "hy2", "url": f"http://{FAR}.10:{SITE}/", "timeoutMs": 5000})
    for turn in ("头一次", "关掉再开"):
        w.app.attach()
        took = w.soon()
        check(f"{turn}开 VPN，三秒内能用", took < 3, took)
        if turn == "头一次":
            w.app.detach()
    # 不收旧的，先开新的再交过来换。平常换网卡该这样。
    w.app.attach()
    took = w.soon()
    check("直接换一张新网卡，三秒内能用", took < 3, took)
    w.app.detach()
    w.app.down()


def owner(w):
    """认得出是哪个软件，规则跟着走；认不出的不直连。"""
    rules = ["PROCESS-NAME,com.android.shell,REJECT", "MATCH,PICK"]
    w.app.up(w.lines.config(rules))
    check("按包名拦得住", not w.web(most=4))
    w.app.apply(w.lines.config(["PROCESS-NAME,com.nobody,REJECT", "MATCH,PICK"]))
    check("别的包名不拦", w.web())
    w.app.down()


def refuse(w):
    """配置装不上：全部拒绝，没有直连的包。"""
    w.app.own("open")
    w.app.ask("core.hello", {"protocol": {"min": 1, "max": 1}})
    w.app.ask("core.init", {"home": "$HOME/other"})
    w.app.own("net")
    try:
        w.app.apply("proxies: {")
        check("坏配置报错", False)
    except RuntimeError:
        check("坏配置报错", True)
    mark = w.wire.mark()
    w.app.attach()
    check("什么都打不开", not w.web(most=4) and not w.web("www.leak.test", most=4))
    leaks = w.wire.leaks(mark)
    check("没有直连的包", not leaks, leaks)
    w.app.down()


def network(w):
    """换网络：新连接马上能用，没网时不折腾。"""
    w.app.up(w.lines.config())
    check("换之前", w.web())
    w.phone.sh("svc wifi disable")
    time.sleep(3)
    took = w.soon()
    check("无线网换成移动网络", took < 2, took)
    w.phone.sh("svc data disable")
    time.sleep(3)
    mark = w.wire.mark()
    check("没有网时马上报不通", not w.web(most=5))
    w.phone.sh("svc wifi enable; svc data enable")
    for _ in range(20):
        time.sleep(1)
        if "Active default network: none" not in w.phone.sh("dumpsys connectivity | grep -m1 default"):
            break
    time.sleep(3)
    check("有网了又通", w.soon() < 5)
    leaks = w.wire.leaks(mark)
    check("没有绕过去的", not leaks, leaks)
    w.app.down()


def quiet(w):
    """没有流量时不醒；深度睡眠醒来，长连接还在。"""
    w.app.up(w.lines.config())
    w.web()
    slow = subprocess.Popen([SDK / "platform-tools/adb", "-s", w.phone.name, "shell",
        f"su shell sh -c '(printf \"GET /slow HTTP/1.1\\r\\n\\r\\n\"; sleep 300) | nc {FAR}.10 {SITE}'"], stdout=subprocess.PIPE, text=True)
    STARTED.append(slow)
    lines = []
    threading.Thread(target=lambda: lines.extend(iter(slow.stdout.readline, "")), daemon=True).start()
    time.sleep(3)
    w.phone.sh("dumpsys battery unplug; input keyevent 223; dumpsys deviceidle force-idle")
    time.sleep(45)
    w.phone.sh("dumpsys deviceidle unforce; dumpsys battery reset; input keyevent 224")
    had = len(lines)
    # 深度睡眠时系统会不让后台软件上网，那边重发的间隔越拉越长，醒来以后要等它下一次重发。
    begun = time.time()
    while len(lines) < had + 3 and slow.poll() is None and time.time() < begun + 30:
        time.sleep(.1)
    took = time.time() - begun
    check(f"睡了一会儿，长连接还在，{took:.0f} 秒后接着来", len(lines) >= had + 3, (had, len(lines)))
    slow.kill()
    w.phone.sh("pkill nc; pkill sleep")
    w.app.detach()
    w.app.attach(shell=True)
    w.soon()
    time.sleep(45)
    counts = []  # 前面的连接收尾时还会醒几次，那就再数一分钟
    while len(counts) < 3 and (not counts or counts[-1] > 2):
        begun = wakes(w)
        time.sleep(60)
        counts.append(sum(n - begun.get(t, 0) for t, n in wakes(w).items()))
    check(f"没有流量时一分钟醒 {counts[-1]} 次", counts[-1] <= 2, counts)
    w.app.down()


def wakes(w):
    """核心自己的每条线程各睡过几次。"""
    pid = w.phone.sh(f"pidof {APP}").strip()
    text = w.phone.sh(f"cd /proc/{pid}/task && for t in *; do read n < $t/comm; case $n in mynthe*) echo $t $(grep ^voluntary $t/status);; esac; done")
    return {t: int(n) for t, n in re.findall(r"(\d+) voluntary_ctxt_switches: (\d+)", text)}


def alone(w):
    """界面没开、由系统拉起，和程序被杀掉。开着锁定的，外面抓不到一个直连的包。"""
    orders = [{"method": "core.hello", "params": {"protocol": {"min": 1, "max": 1}}}, {"method": "core.init", "params": {"home": "$HOME/core"}},
        {"method": "config.apply", "params": whole(w.lines.config())}, {"method": "engine.start"}]
    saved = ["open"] + [json.dumps({"jsonrpc": "2.0", "id": 700000 + n, **o}) for n, o in enumerate(orders)] + ["net", "attach"]
    w.app.own("alone " + "\t".join(saved))
    w.phone.sh(f"dpm set-device-owner {APP}/.Tunnel\\$Admin")
    check("打开锁定", w.app.own("always on") == "ok")
    check("系统拉起的，自己就能上网", w.soon(30) < 30)
    mark = w.wire.mark()
    w.phone.sh(f"kill -9 $(pidof {APP})")
    took = w.soon(60)
    check("杀掉以后自己恢复", took < 60, took)
    leaks = w.wire.leaks(mark)
    check("这中间没有直连的包", not leaks, leaks)
    w.app.join()
    w.app.own("always off")
    w.phone.sh(f"dpm remove-active-admin {APP}/.Tunnel\\$Admin")


PARTS = {"开关": again, "上网": carry, "保护": guard, "HY2": hysteria, "认软件": owner, "坏配置": refuse,
    "换网络": network, "省电": quiet, "拉起": alone}


def main():
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))
    try:
        w = World()
        for name in sys.argv[1:] or PARTS:
            print(f"── {name}", flush=True)
            try:
                PARTS[name](w)
            except (RuntimeError, AssertionError, queue.Empty, OSError, subprocess.TimeoutExpired) as e:
                check(name, False, f"{type(e).__name__} {e}\n{w.app.events[-5:]}\n" + w.phone.sh("logcat -d -t 60 AndroidRuntime:E DEBUG:F libc:F *:S"))
                w.phone.sh(f"am force-stop {APP}")
                w.app.begin()
    finally:
        for child in reversed(STARTED):
            if child.poll() is None:
                child.terminate()
        for child in STARTED:
            try:
                child.wait(15)
            except subprocess.TimeoutExpired:
                child.kill()
        if os.environ.get("KEEP"):
            print(WORK)
        else:
            shutil.rmtree(WORK, ignore_errors=True)
    print("全过" if not BAD else f"不对的有 {len(BAD)} 件：{BAD}")
    return bool(BAD)


if __name__ == "__main__":
    sys.exit(main())
