#!/usr/bin/env python3
"""软路由下每一种线路都走一遍：`WHAT=takes e2e/whole_machine.sh`。

“手机”经过“路由”上网（见 `router.py`），路由上的核心轮流用每一种线路，那头都是官方的服务端。
每一种都试 TCP、UDP、域名、ping，IPv4 和 IPv6 各一遍，再各传一大段数一数少没少。
`ONLY=hy2,naive` 只试这几种。
"""
import router
from router import *
from world import BIG

TOOLS, CERTS = pathlib.Path(os.environ["TOOLS"]), pathlib.Path(__file__).parent / "certs"
NAME, USER, LONG = "test.example", "b831381d-6324-4d53-ad4f-8cda48b30811", "0123456789abcdef"
AT = LINE[0]


def words(tool, what):
    out = subprocess.run([TOOLS / "xray", tool], capture_output=True, text=True, check=True).stdout
    return [line.split()[-1] for line in out.splitlines()[:2]]


def lines():
    """每一种线路：给核心的设置，和官方服务端的设置。"""
    private, public = words("x25519", "")
    (theirs, their_public), (ours, our_public) = words("wg", ""), words("wg", "")
    tls = {"security": "tls", "tlsSettings": {"certificates": [{"certificateFile": f"{CERTS}/good.pem", "keyFile": f"{CERTS}/good.key"}]}}
    reality = {"security": "reality", "realitySettings": {"target": f"{AT}:18008", "serverNames": [NAME],
        "privateKey": private, "shortIds": ["ab"]}}
    secure = f'secure = {{ tls = {{ sni = "{NAME}" }} }}\n'
    new = "2022-blake3-aes-128-gcm", "AAAAAAAAAAAAAAAAAAAAAA=="
    vless = {"clients": [{"id": USER}], "decryption": "none"}
    return {
        "ss": ("ss", 18002, 'method = "aes-256-gcm"\npassword = "a"\n',
            ("shadowsocks", {"method": "aes-256-gcm", "password": "a", "network": "tcp,udp"}, {})),
        "ss 2022": ("ss", 18003, f'method = "{new[0]}"\npassword = "{new[1]}"\n',
            ("shadowsocks", {"method": new[0], "password": new[1], "network": "tcp,udp"}, {})),
        "trojan": ("trojan", 18004, f'password = "a"\n{secure}', ("trojan", {"clients": [{"password": "a"}]}, tls)),
        "vmess": ("vmess", 18005, f'uuid = "{USER}"\n', ("vmess", {"clients": [{"id": USER}]}, {})),
        "vless reality": ("vless", 18006, f'uuid = "{USER}"\nflow = "xtls-rprx-vision"\n'
            f'secure = {{ reality = {{ sni = "{NAME}", public_key = "{public}", short_id = "ab" }} }}\n',
            ("vless", {"clients": [{"id": USER, "flow": "xtls-rprx-vision"}], "decryption": "none"}, reality)),
        "vless ws": ("vless", 18007, f'uuid = "{USER}"\n{secure}carry = {{ ws = {{ path = "/a" }} }}\n',
            ("vless", vless, {**tls, "network": "ws", "wsSettings": {"path": "/a"}})),
        "vless grpc": ("vless", 18013, f'uuid = "{USER}"\n{secure}carry = {{ grpc = {{ service = "a" }} }}\n',
            ("vless", vless, {**tls, "network": "grpc", "grpcSettings": {"serviceName": "a"}})),
        "naive": ("naive", 18008, f'username = "user"\npassword = "pass"\nsni = "{NAME}"\n', None),
        "hy2": ("hy2", 18009, f'password = "a"\nsni = "{NAME}"\n', None),
        "2simple": ("2simple", 18010, f'password = "{LONG}"\nname = "{NAME}"\n', None),
        "wireguard": ("wireguard", 18011, f'private_key = "{ours}"\naddresses = ["10.9.0.2", "fd09::2"]\n'
            f'peers = [{{ public_key = "{their_public}", allowed = ["0.0.0.0/0", "::/0"] }}]\n',
            ("wireguard", {"secretKey": theirs, "peers": [{"publicKey": our_public, "allowedIPs": ["10.9.0.2/32", "fd09::2/128"]}]}, {})),
        "http": ("http", 18012, 'username = "a"\npassword = "b"\n', ("http", {"accounts": [{"user": "a", "pass": "b"}]}, {})),
        "socks5": ("socks5", 18014, 'username = "a"\npassword = "b"\n', ("socks",
            {"auth": "password", "accounts": [{"user": "a", "pass": "b"}], "udp": True, "ip": AT}, {})),
    }


def servers(all_lines):
    """官方的服务端，开在外面。"""
    inbounds = [{"listen": AT, "port": at, "protocol": its[0], "settings": its[1], **({"streamSettings": its[2]} if its[2] else {})}
        for _, at, _, its in all_lines.values() if its]
    config = {"log": {"loglevel": "warning"}, "inbounds": inbounds,
        "outbounds": [{"protocol": "freedom", "settings": {"finalRules": [{"action": "allow"}]}}]}
    (WORK / "x.json").write_text(json.dumps(config))
    (WORK / "hy2.yaml").write_text(f"listen: {AT}:18009\ntls:\n  cert: {CERTS}/good.pem\n  key: {CERTS}/good.key\n"
        "auth:\n  type: password\n  password: a\n")
    (WORK / "naive").write_text("{\n admin off\n auto_https off\n skip_install_trust\n order forward_proxy before respond\n"
        f" servers {{\n  protocols h1 h2\n }}\n}}\nhttps://:18008 {{\n bind {AT}\n tls {CERTS}/good.pem {CERTS}/good.key\n"
        " forward_proxy {\n  basic_auth user pass\n  hide_ip\n  hide_via\n  probe_resistance\n }\n respond \"hello\"\n}\n")
    subprocess.run(["openssl", "x509", "-in", f"{CERTS}/root.pem", "-outform", "DER", "-out", WORK / "root.der"], check=True)
    started = []
    for name, *command in [
        ("xray", TOOLS / "xray", "run", "-c", WORK / "x.json"),
        ("hysteria", TOOLS / "hysteria", "server", "--disable-update-check", "-c", WORK / "hy2.yaml"),
        ("caddy", TOOLS / "caddy", "run", "--adapter", "caddyfile", "--config", WORK / "naive"),
        ("2simple", "/src/.work/linux/2simple-arm64", "server", "-listen", f"{AT}:18010", "-name", NAME,
            "-cert", f"{CERTS}/good.pem", "-key", f"{CERTS}/good.key", "-udp=false", "-allow", "*"),
    ]:
        log = open(WORK / f"{name}.log", "wb")
        env = os.environ | {"TS_PASSWORD": LONG, "TS_TEST_CA": str(WORK / "root.der"), "HOME": str(WORK)}
        started.append((name, subprocess.Popen(["ip", "netns", "exec", "out", *command], stdout=log, stderr=log, env=env)))
    time.sleep(3)
    for name, process in started:
        if process.poll() is not None:
            sys.exit(f"{name} 没开起来：" + (WORK / f"{name}.log").read_text()[-2000:])


async def much(v6, up):
    """一大段，一个字节也不许少。"""
    reader, writer = await asyncio.open_connection(public(v6), 443)
    writer.write(b"put" + b"x" * BIG if up else b"get")
    who = (await reader.readexactly(7)).decode().strip()
    right = str(BIG + 3).encode() if up else b"x" * BIG
    got = await reader.readexactly(len(right))
    writer.close()
    return who if got == right else f"不对：{got[:30]}"


async def echo(v6):
    """有的线路真的把 ping 送过去，回来时像隔壁一样近。漏没漏看抓包。"""
    said = await ping(public(v6))
    return "线路" if said == "直连" else said


async def letters(v6):
    """一个口子连着发二十个大包，个个都要回来。再跟别的地方说话，也不许串。"""
    loop, back = asyncio.get_running_loop(), set()
    with client(v6, socket.SOCK_DGRAM) as s:
        places = [(public(v6), 443), (public(v6), 5000)]
        for n in range(20):
            await loop.sock_sendto(s, b"echo%02d" % n + bytes(1200), places[n % 2])
            await asyncio.sleep(.01)
        try:
            async with asyncio.timeout(2):
                while len(back) < 20:
                    data, at = await loop.sock_recvfrom(s, 2000)
                    n = int(data[4:6])
                    assert at[:2] == places[n % 2] and len(data) == 1206, (at, places)
                    back.add(n)
        except TimeoutError:
            pass
    return "线路" if len(back) == 20 else "不通" if not back else f"只回来 {len(back)} 个"


TRIES = {
    "域名": by_name,
    "TCP": lambda: tcp(public(), 443), "TCP6": lambda: tcp(public(True), 443, v6=True),
    "收一大段": lambda: much(False, False), "收6": lambda: much(True, False),
    "发一大段": lambda: much(False, True), "发6": lambda: much(True, True),
    "UDP": lambda: letters(False), "UDP6": lambda: letters(True),
    "ping": lambda: echo(False), "ping6": lambda: echo(True),
}
# 这几种协议本来就不带 UDP。
NO_UDP = {"naive", "http", "2simple"}


async def main():
    world, leaks = home()
    all_lines, bad = lines(), 0
    servers(all_lines)
    shutil.copy(CERTS / "root.pem", WORK / "root.pem")
    only = os.environ.get("ONLY", "").split(",") if os.environ.get("ONLY") else all_lines
    for name in only:
        kind, at, settings, _ = all_lines[name]
        way = PROBE.replace('"线"', f'"{name}"') + f"""
[send]
all = {{ group = "组" }}
[names]
ipv6 = true
ask = ["问"]
[[names.server]]
name = "问"
address = "tcp://8.8.8.8:53"
via = {{ line = "{name}" }}
[[line]]
name = "{name}"
kind = "{kind}"
server = "{AT}"
port = {at}
[line.settings]
{settings}"""
        core, told = Core(way, "--trust", WORK / "root.pem"), []
        for what, work in TRIES.items():
            try:
                said = await asyncio.wait_for(work(), 15)
            except (OSError, TimeoutError, EOFError) as e:
                said = f"不通 {type(e).__name__}"
            expected = said.startswith("不通") if what.startswith("UDP") and name in NO_UDP else said == "线路"
            bad += not expected
            told.append(f"{what} {'✓' if said == '线路' else '不带' if expected else '✗ ' + said}")
        # 有的线路传数据报，用的是服务器临时说的口子。
        out = [leak for leak in leaks.new() if not leak[3].endswith(f"→ {AT}")]
        bad += bool(out)
        print(f"{name}：" + "，".join(told) + (f"；漏了 {out[:3]}" if out else ""), flush=True)
        if os.environ.get("SHOW"):
            print((WORK / "核心.log").read_text()[-3000:])
        core.stop()
    world.terminate()
    return bool(bad)


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
