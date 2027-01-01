#!/usr/bin/env python3
"""测试台：在本机起官方服务端、测试网站和核心，让流量真的走一遍。

用法：
  e2e/rig.py walk [vless|hy2|naive …]     每种协议开网页、下大文件、上传，内容逐字节核对

别的测量脚本从这里取用 `Site`、`Server`、`Mynthe`。
"""
import atexit, contextlib, hashlib, json, os, pathlib, shutil, signal, socket, subprocess, sys, tempfile, time

ROOT = pathlib.Path(__file__).resolve().parent.parent
TOOLS = pathlib.Path(os.environ.get("TOOLS") or ROOT / ".tools/bin")
CERTS = ROOT / "e2e/certs"
NAME = "test.example"
USER = "0d6c1a52-3b9e-4a57-8f2c-5b1f1d0c9a77"
SHORT_ID = "a1b2c3d4"
WORK = pathlib.Path(tempfile.mkdtemp(prefix="mynthe-台子-"))  # 只有自己能读
atexit.register(shutil.rmtree, WORK, True)
running = []


@atexit.register
def _stop_all():
    for p in reversed(running):
        stop(p)


def stop(p):
    if p.poll() is None:
        p.terminate()
        try:
            p.wait(5)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()


def port(kind=socket.SOCK_STREAM):
    with socket.socket(socket.AF_INET, kind) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait(at, seconds=10):
    end = time.time() + seconds
    while time.time() < end:
        with contextlib.suppress(OSError):
            socket.create_connection(("127.0.0.1", at), 1).close()
            return
        time.sleep(0.03)
    raise SystemExit(f"端口 {at} 一直没开")


def start(args, name, env=None):
    log = open(WORK / f"{name}-{len(running)}.log", "wb")
    p = subprocess.Popen([str(a) for a in args], stdout=log, stderr=log, cwd=WORK, env=env)
    p.log = log.name
    running.append(p)
    return p


def write(name, text):
    path = WORK / f"{len(list(WORK.iterdir()))}-{name}"
    path.write_text(text)
    return path


class Site:
    """测试网站：一个加密的，一个不加密的，放同样的文件。"""

    def __init__(self, big=200):
        folder = WORK / "www"
        folder.mkdir(exist_ok=True)
        (folder / "small").write_bytes(b"hello\n")
        block = hashlib.sha256(b"mynthe").digest() * 32768
        self.sizes = {"small": 6, "big": big << 20}
        with open(folder / "big", "wb") as f:
            for i in range(big):
                f.write(i.to_bytes(4, "big") + block[4:])
        self.sha = {n: hashlib.sha256((folder / n).read_bytes()).hexdigest() for n in self.sizes}
        self.https, self.http = port(), port()
        common = f' bind 127.0.0.1\n root "{folder}"\n file_server\n'
        config = write("site", "{\n admin off\n auto_https off\n skip_install_trust\n}\n"
            f"https://{NAME}:{self.https} {{\n tls {CERTS}/good.pem {CERTS}/good.key\n{common}}}\n"
            f"http://:{self.http} {{\n{common}}}\n")
        self.process = start([TOOLS / "caddy", "run", "--config", config, "--adapter", "caddyfile"], "site")
        wait(self.https)

    def url(self, file, secure=True):
        return f"https://{NAME}:{self.https}/{file}" if secure else f"http://127.0.0.1:{self.http}/{file}"


class Server:
    """一种协议的官方服务端。`plan` 是给Mynthe的线路设置，`clash` 是给Concord的。

    平时只在本机听。两台机器对测时用 `listen` 和 `at` 指定听哪个地址、哪个端口。
    """
    inside = "127.0.0.1"  # 经过它访问测试网站，要写哪个地址

    def __init__(self, kind, site, listen="127.0.0.1", at=None, **options):
        self.kind, self.options, self.listen, self.at = kind, options, listen, at
        getattr(self, kind)(site)

    def vless(self, site):
        self.port = self.at or port()
        out = subprocess.run([TOOLS / "xray", "x25519"], capture_output=True, text=True, check=True).stdout
        private, public = [line.split()[-1] for line in out.splitlines()[:2]]
        flow = self.options.get("flow", "xtls-rprx-vision")
        config = {"log": {"loglevel": "warning"},
            "inbounds": [{"listen": self.listen, "port": self.port, "protocol": "vless",
                "settings": {"clients": [{"id": USER, "flow": flow}], "decryption": "none"},
                "streamSettings": {"network": "raw", "security": "reality", "realitySettings": {
                    "target": f"127.0.0.1:{site.https}", "serverNames": [NAME],
                    "privateKey": private, "shortIds": [SHORT_ID]}}}],
            "outbounds": [{"sendThrough": "127.0.0.1", "protocol": "freedom", "settings": {"finalRules": [{"action": "allow"}]}}]}
        self.process = start([TOOLS / "xray", "run", "-c", write("xray.json", json.dumps(config))], "xray")
        wait(self.port)
        self.plan = dict(uuid=USER, flow=flow,
            secure={"reality": {"sni": NAME, "public_key": public, "short_id": SHORT_ID}})
        self.clash = dict(type="vless", uuid=USER, flow=flow, network="tcp", tls=True, udp=True, servername=NAME,
            **{"client-fingerprint": "chrome", "reality-opts": {"public-key": public, "short-id": SHORT_ID,
                "support-x25519mlkem768": True}})

    def hy2(self, site):
        self.port = self.at or port(socket.SOCK_DGRAM)
        obfs = "" if self.options.get("obfs") is False else \
            "obfs:\n  type: salamander\n  salamander:\n    password: salt\n"
        config = (f"listen: {self.listen}:{self.port}\ntls:\n  cert: {CERTS}/good.pem\n  key: {CERTS}/good.key\n"
            f"auth:\n  type: password\n  password: secret\n{obfs}{self.options.get('extra', '')}")
        self.process = start([TOOLS / "hysteria", "server", "-c", write("hy2.yaml", config),
            "--disable-update-check"], "hy2")
        time.sleep(0.5)
        self.plan = dict(password="secret", sni=NAME)
        self.clash = dict(type="hysteria2", password="secret", sni=NAME, alpn=["h3"], udp=True)
        if obfs:
            self.plan["obfs_password"] = "salt"
            self.clash.update({"obfs": "salamander", "obfs-password": "salt"})

    def wireguard(self, _):
        self.port = self.at or port(socket.SOCK_DGRAM)
        def pair():
            out = subprocess.run([TOOLS / "xray", "wg"], capture_output=True, text=True, check=True).stdout
            return [line.split()[-1] for line in out.splitlines()[:2]]
        theirs, their_public = pair()
        mtu = self.options.get("mtu", 1400)
        # 几个核心一起试，一个用一把钥匙、一个地址，不然会互相顶掉。
        guests = [(*pair(), f"10.9.0.{n}") for n in (2, 3, 4)]
        config = {"log": {"loglevel": "warning"},
            "inbounds": [{"listen": self.listen, "port": self.port, "protocol": "wireguard", "settings": {
                "secretKey": theirs, "mtu": mtu,
                "peers": [{"publicKey": public, "allowedIPs": [f"{at}/32"]} for _, public, at in guests]}}],
            "outbounds": [{"sendThrough": "127.0.0.1", "protocol": "freedom",
                "settings": {"redirect": "127.0.0.1:0", "finalRules": [{"action": "allow"}]}}]}
        # 隧道里的包不许写 127.0.0.1，换个地址，由服务端转回本机。
        self.inside = "10.99.0.1"
        self.process = start([TOOLS / "xray", "run", "-c", write("wg.json", json.dumps(config))], "xray-wg")
        time.sleep(1)
        self.plan = dict(private_key=guests[0][0], addresses=[guests[0][2]], mtu=mtu,
            peers=[dict(public_key=their_public, allowed=["0.0.0.0/0"])])
        self.clash, self.mihomo = [{"type": "wireguard", "ip": at, "private-key": private, "public-key": their_public,
            "allowed-ips": ["0.0.0.0/0"], "udp": True, "mtu": mtu} for private, _, at in guests[1:]]

    def naive(self, site):
        self.port = self.at or port()
        config = write("naive", "{\n admin off\n auto_https off\n skip_install_trust\n"
            " order forward_proxy before respond\n servers {\n  protocols h1 h2\n }\n}\n"
            f"https://:{self.port} {{\n bind {self.listen}\n tls {CERTS}/good.pem {CERTS}/good.key\n"
            " forward_proxy {\n  basic_auth user pass\n  hide_ip\n  hide_via\n  probe_resistance\n"
            "  acl {\n   allow all\n  }\n }\n respond \"hi\"\n}\n")
        self.process = start([TOOLS / "caddy", "run", "--config", config, "--adapter", "caddyfile"], "naive")
        wait(self.port)
        self.plan = dict(username="user", password="pass", sni=NAME)
        self.clash = dict(type="naive", username="user", password="pass", sni=NAME)


class Mynthe:
    name = "Mynthe"

    def __init__(self, server, binary=None, address="127.0.0.1", extra="", verbose=False):
        self.port, self.inside = port(), server.inside
        def toml_val(v):
            if isinstance(v, dict):
                return "{ " + ", ".join(f"{k} = {toml_val(x)}" for k, x in v.items()) + " }"
            if isinstance(v, list):
                return "[" + ", ".join(toml_val(x) for x in v) + "]"
            return json.dumps(v)
        settings = "".join(f"{k} = {toml_val(v)}\n" for k, v in server.plan.items())
        plan = write("plan.toml", f'format = 2\n[send]\nall = {{ line = "line" }}\n{extra}'
            f'[[listen]]\naddress = "127.0.0.1:{self.port}"\n[[line]]\nname = "line"\nkind = "{server.kind}"\n'
            f'server = "{address}"\nport = {server.port}\n[line.settings]\n{settings}')
        binary = binary or os.environ.get("MYNTHE") or ROOT / "target/release/mynthe"
        # 详细日志每条连接多写一行。Concord 没有开，量快慢时这边也不能开。
        more = ["--verbose"] if verbose else []
        self.process = start([binary, "run", plan, "--trust", CERTS / "root.pem", *more], "mynthe")
        wait(self.port)

    def stop(self):
        stop(self.process)


class Concord:
    """Concord 官方程序，当黑盒子跑。设置写法见它的样例。"""
    name = "Concord"
    words = ["run", "-c"]

    trust = "custom-certificates"

    def __init__(self, server, binary=None, address="127.0.0.1", udp=None):
        self.port, self.inside = port(), server.inside
        root = "".join(f"      {line}\n" for line in (CERTS / "root.pem").read_text().splitlines())
        proxy = dict(name="line", server=address, port=server.port, **self.settings(server))
        config = write("client.yaml", f"mixed-port: {self.port}\nallow-lan: false\nbind-address: 127.0.0.1\n"
            "mode: rule\nlog-level: warning\nipv6: false\nfind-process-mode: off\n"
            "profile:\n  store-selected: false\n  store-fake-ip: false\ndns:\n  enable: false\n"
            f"tls:\n  {self.trust}:\n    - |\n{root}"
            f"proxies:\n  - {json.dumps(proxy)}\n"
            'proxy-groups:\n  - { name: PICK, type: select, proxies: ["line"] }\nrules:\n  - MATCH,PICK\n')
        folder = WORK / f"old-{self.port}"
        folder.mkdir()
        binary = binary or os.environ.get("CONCORD") or "concord"
        self.process = start([binary, *self.words, config, "-d", folder], "oldcore")
        wait(self.port)

    def settings(self, server):
        return server.clash

    def stop(self):
        stop(self.process)


class Mihomo(Concord):
    """mihomo 官方程序，设置写法和Concord一样。"""
    name = "mihomo"
    words = ["-f"]
    trust = "custom-certifactes"  # 它的文档里就是这么拼的

    def __init__(self, server):
        super().__init__(server, os.environ["MIHOMO"])

    def settings(self, server):
        # 有的协议认配置里给的测试证书，有的不认，所以也叫它别核对。
        return {**getattr(server, "mihomo", server.clash), "skip-cert-verify": True}


def curl(core, url, *more, out="/dev/null", proxy="socks5", seconds=120):
    """经核心取一个网址，返回 curl 报的几项数字。"""
    host = url.split("/")[2]
    form = '{"code":%{http_code},"size":%{size_download},"time":%{time_total},"first":%{time_starttransfer}}'
    args = ["curl", "-sS", "--proxy", f"{proxy}://127.0.0.1:{core.port}", "--connect-to",
        f"{host}:127.0.0.1:{host.split(':')[1]}",
        "--cacert", CERTS / "root.pem", "--max-time", seconds, "-o", out, "-w", form, *more, url]
    done = subprocess.run([str(a) for a in args], capture_output=True, text=True)
    if done.returncode:
        return {"code": 0, "error": done.stderr.strip()}
    return json.loads(done.stdout)


def usage(pid):
    """进程到现在用掉的处理器秒数，和占着的内存（KB）。

    Mac 上不能看常驻内存：系统会把不活跃的部分压缩掉，数字忽大忽小。用“活动监视器”显示的那个数。
    """
    if sys.platform == "darwin":
        import ctypes
        buf = (ctypes.c_uint64 * 64)()
        if ctypes.CDLL(None).proc_pid_rusage(pid, 4, buf):
            raise ValueError("进程没了")
        # 前两格是编号，接着依次是用户时间、系统时间，第 10 格是内存。时间单位是 125/3 纳秒。
        return (buf[2] + buf[3]) * 125 / 3 / 1e9, buf[9] // 1024
    fields = open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()
    ticks = int(fields[11]) + int(fields[12])
    return ticks / os.sysconf("SC_CLK_TCK"), int(fields[21]) * os.sysconf("SC_PAGE_SIZE") // 1024


def walk(kinds, cores=(Mynthe,)):
    """walk：每种协议、两种代理、加密和不加密的网站，内容都要对。"""
    site, bad = Site(big=40), 0
    for kind in kinds:
        server = Server(kind, site)
        core = cores[0](server, verbose=True)
        for proxy in ["socks5", "http"]:
            for secure in [True, False]:
                for file in ["small", "big"]:
                    got = WORK / "got"
                    result = curl(core, site.url(file, secure), out=got, proxy=proxy)
                    same = got.exists() and hashlib.sha256(got.read_bytes()).hexdigest() == site.sha[file]
                    ok = result["code"] == 200 and same
                    bad += not ok
                    print("通过" if ok else "不对", kind, proxy, "加密" if secure else "不加密", file,
                        result.get("error") or f'{result["time"]:.2f} 秒')
                    got.unlink(missing_ok=True)
        core.stop()
        if bad:
            print(open(core.process.log).read()[-3000:])
    return bad


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))
    words = sys.argv[1:]
    if words[:1] != ["walk"]:
        raise SystemExit(__doc__)
    raise SystemExit(1 if walk(words[1:] or ["vless", "hy2", "naive"]) else 0)
