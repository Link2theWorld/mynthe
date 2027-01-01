#!/usr/bin/env python3
"""对去向：随机造订阅（按号码，能重来），同一批目标问三个核心，比它们把连接送到哪里。

由 `routes.sh` 在没有网络的容器里跑。`SHOW=1` 时不一样的每一条都列出来，并打印那份订阅的规则。
"""
import asyncio, collections, ipaddress, json, os, pathlib, random, re, shutil, struct, subprocess, sys, tempfile, time

import fake_net
from fake_net import ADDRESSES, DEAD, DOOR, HEADS, LINES, METHOD, PASSWORD, PORTS, TAILS, ask

LINUX = pathlib.Path(os.environ["LINUX"])
WORK = pathlib.Path(tempfile.mkdtemp())
SHOW = bool(os.environ.get("SHOW"))


def field(number, data):
    """protobuf 里的一段内容。"""
    size, out = len(data), b""
    while size > 127:
        out += bytes([size & 127 | 128])
        size >>= 7
    return bytes([number << 3 | 2]) + out + bytes([size]) + data


def geo_files(folder):
    """造两份很小的地区数据，格式和 v2ray 的一样。"""
    def site(kind, text, *marks):
        extra = b"".join(field(3, field(1, m.encode()) + b"\x10\x01") for m in marks)
        return field(2, bytes([8, kind]) + field(2, text.encode()) + extra)
    sites = {"CN": [site(2, "cn-site.test"), site(3, "www.one.test", "cn")],
        "ADS": [site(0, "ads"), site(1, r"^video\..*\.test$"), site(2, "x.co.test", "ads")]}
    places = {"CN": ["114.0.0.0/8", "240e::/16", "203.0.113.0/24"], "US": ["8.8.0.0/16", "2606::/16"],
        "PRIVATE": ["10.0.0.0/8", "192.168.0.0/16", "172.16.0.0/12", "fc00::/7"]}

    def block(text):
        net = ipaddress.ip_network(text)
        return field(2, field(1, net.network_address.packed) + bytes([16, net.prefixlen]))
    join = lambda table, make: b"".join(field(1, field(1, n.encode()) + b"".join(map(make, v))) for n, v in table.items())
    (folder / "GeoSite.dat").write_bytes(join(sites, lambda s: s))
    (folder / "GeoIP.dat").write_bytes(join(places, block))
    for name in ["Country.mmdb", "geoip.metadb"]:
        country_file(folder / name)


def country_file(path):
    """造一份很小的国家数据，照 MaxMind 公开的格式（MaxMind DB File Format 2.0）写。有的核心没有它就不肯起来。"""
    places = {"CN": ["114.0.0.0/8", "240e::/16", "203.0.113.0/24"], "US": ["8.8.0.0/16", "2606::/16"]}
    text = lambda s: bytes([2 << 5 | len(s)]) + s.encode()
    table = lambda items: bytes([7 << 5 | len(items)]) + b"".join(text(k) + v for k, v in items)
    number = lambda kind, n, size: (bytes([kind << 5 | size]) if kind < 8 else bytes([size, kind - 7])) + n.to_bytes(size, "big")
    data, where = b"", {}
    for code in places:
        where[code] = len(data)
        data += table([("country", table([("iso_code", text(code))]))])
    nodes = [[None, None]]
    for code, nets in places.items():
        for net in map(ipaddress.ip_network, nets):
            # IPv4 放在 ::/96 下面。
            bits = bin(int(net.network_address) | 1 << 128)[3:][:net.prefixlen + (96 if net.version == 4 else 0)]
            at = 0
            for bit in bits[:-1]:
                if nodes[at][int(bit)] is None:
                    nodes.append([None, None])
                    nodes[at][int(bit)] = len(nodes) - 1
                at = nodes[at][int(bit)]
            nodes[at][int(bits[-1])] = (code,)
    value = lambda v: len(nodes) if v is None else v if isinstance(v, int) else len(nodes) + 16 + where[v[0]]
    tree = b"".join(value(side).to_bytes(4, "big") for node in nodes for side in node)
    about = table([("binary_format_major_version", number(5, 2, 1)), ("binary_format_minor_version", number(5, 0, 1)),
        ("build_epoch", number(9, 1, 4)), ("database_type", text("GeoLite2-Country")),
        ("description", table([("en", text("test"))])), ("ip_version", number(5, 6, 1)),
        ("languages", bytes([1, 4]) + text("en")), ("node_count", number(6, len(nodes), 4)), ("record_size", number(5, 32, 1))])
    path.write_bytes(tree + bytes(16) + data + b"\xab\xcd\xefMaxMind.com" + about)


class Maker:
    """造一份订阅。"""

    def __init__(self, seed):
        self.r = random.Random(seed)
        self.sets, self.branches = {}, {}

    def name(self):
        return self.r.choice(HEADS) + self.r.choice(TAILS)

    def net(self, wide=False):
        a = ipaddress.ip_address(self.r.choice(ADDRESSES))
        bits = self.r.choice([8, 16, 24, 32] if a.version == 4 else [16, 32, 64, 128])
        return str(ipaddress.ip_network(f"{a}/{bits}", strict=False))

    def ports(self):
        r = self.r
        one = lambda: str(r.choice(PORTS)) if r.random() < .6 else f"{r.choice([1, 80, 400])}-{r.choice([500, 6000, 65535])}"
        return "/".join(one() for _ in range(r.randint(1, 3)))

    def simple(self, resolve=True):
        """一个条件，和它要不要 no-resolve。"""
        r = self.r
        kind = r.choice(["DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-WILDCARD", "DOMAIN-REGEX",
            "GEOSITE", "IP-CIDR", "IP-CIDR", "IP-SUFFIX", "GEOIP", "SRC-IP-CIDR", "DST-PORT", "NETWORK", "RULE-SET"])
        flip = lambda s: s.upper() if r.random() < .15 else s
        if kind in ("DOMAIN", "DOMAIN-SUFFIX"):
            text = self.name() if kind == "DOMAIN" or r.random() < .4 else r.choice(TAILS + ["test", "co.test", "b.two.test"])
            return f"{kind},{flip(text)}", False
        if kind == "DOMAIN-KEYWORD":
            return f"{kind},{flip(r.choice(['ads', 'kw-', 'one', 'cn-', 'test', 'video.']))}", False
        if kind == "DOMAIN-WILDCARD":
            return f"{kind},{r.choice(['*.one.test', 'a?i.*', '*.test', 'www.*.test', '*kw*', '??.two.test', 'x1.two.tes?'])}", False
        if kind == "DOMAIN-REGEX":
            return f"{kind},{r.choice(['^api[.]', '(one|two)[.]test$', '^[a-z]+[.]two', 'KW-[0-9]', '^video[.].*test$'])}", False
        if kind == "GEOSITE":
            return f"{kind},{r.choice(['cn', 'CN', 'ads', 'cn@cn', 'ads@ads'])}", False
        if kind == "IP-CIDR":
            net = self.net()
            return f"{'IP-CIDR6' if ':' in net else kind},{net}", True
        if kind == "IP-SUFFIX":
            return f"{kind},{r.choice(['0.0.0.8/8', '0.0.8.8/16', '0.0.0.9/4', '::5/16'])}", True
        if kind == "GEOIP":
            return f"{kind},{r.choice(['CN', 'cn', 'US', 'LAN', 'lan', 'private'])}", True
        if kind == "SRC-IP-CIDR":
            return f"{kind},{r.choice(['127.0.0.0/8', '127.0.0.1/32', '10.0.0.0/8'])}", False
        if kind == "DST-PORT":
            return f"{kind},{self.ports()}", False
        if kind == "NETWORK":
            return f"{kind},{r.choice(['tcp', 'udp', 'TCP', 'UDP'])}", False
        name = f"set{len(self.sets)}"
        what = r.choice(["domain", "ipcidr", "classical"])
        self.sets[name] = dict(type="inline", behavior=what, payload=[self.entry(what) for _ in range(r.randint(1, 6))])
        return f"{kind},{name}", what != "domain"

    def entry(self, what):
        r = self.r
        if what == "ipcidr":
            return self.net()
        if what == "domain":
            tail = r.choice(TAILS)
            return r.choice([self.name(), "+." + tail, "*." + tail, "." + tail, "*.*." + tail, "www.*.test",
                "x?." + tail, "w*." + tail, "*." + tail.replace("test", "*"), "+.*.test", ".*.test", "+.*.co.test"])
        while True:
            text, _ = self.simple_plain()
            return text

    def simple_plain(self):
        while True:
            text, looks = self.simple()
            if not text.startswith(("RULE-SET", "GEOSITE", "GEOIP")):
                return text, looks
            self.sets.pop(text.split(",")[1], None)

    def logic(self, deep=0):
        r = self.r
        kind = r.choice(["AND", "OR", "NOT"])
        part = lambda: self.logic(deep + 1) if deep < 2 and r.random() < .25 else self.part()
        return f"{kind},({','.join('(' + part() + ')' for _ in range(1 if kind == 'NOT' else r.randint(2, 3)))})"

    def part(self):
        text, looks = self.simple()
        return text + ",no-resolve" * (looks and self.r.random() < .4)

    def target(self):
        return self.r.choice(["选一", "选二", "选三", "自动", "套着", "L1", "L2", "DIRECT", "DIRECT", "REJECT"])

    def rule(self):
        r = self.r
        if r.random() < .25:
            return f"{self.logic()},{self.target()}"
        if r.random() < .08 and len(self.branches) < 3:
            name = f"branch{len(self.branches)}"
            self.branches[name] = []
            self.branches[name] = [self.rule() for _ in range(r.randint(1, 4))]
            return f"SUB-RULE,({self.part()}),{name}"
        text, looks = self.simple()
        return f"{text},{self.target()}" + ",no-resolve" * (looks and r.random() < .4)

    def clash(self):
        rules = [self.rule() for _ in range(self.r.randint(3, 25))]
        # 有的订阅没有写“其余的都走哪里”。
        rules += [f"MATCH,{self.target()}"] * (self.r.random() < .9)
        line = lambda n: dict(name=f"L{n}", type="ss", server="127.0.0.1", port=DOOR + n, cipher=METHOD,
            password=PASSWORD, udp=True)
        pick = lambda name, *of: dict(name=name, type="select", proxies=list(of))
        check = dict(url="http://8.8.8.8/check", interval=300, lazy=False)
        return {"mode": "rule", "log-level": "warning", "ipv6": True, "geodata-mode": True, "geo-auto-update": False,
            "find-process-mode": "off", "profile": {"store-selected": False, "store-fake-ip": False},
            "dns": {"enable": True, "ipv6": True, "nameserver": ["127.0.0.1"], "default-nameserver": ["127.0.0.1"],
                "enhanced-mode": "redir-host"},
            "proxies": [line(n) for n in range(1, LINES + 1)],
            "proxy-groups": [pick("选一", "L1", "DIRECT"), pick("选二", "DIRECT", "L2"), pick("选三", "REJECT", "L3"),
                dict(name="自动", type="fallback", proxies=[f"L{DEAD}", "L3", "L4"], **check), pick("套着", "自动", "L6")],
            "rule-providers": self.sets, "sub-rules": self.branches, "rules": rules}

    def goals(self, count):
        """目标：一半是规则里提到过的，一半随便挑。"""
        r = self.r
        for _ in range(count):
            host = self.name() if r.random() < .65 else r.choice(ADDRESSES)
            yield ("udp" if r.random() < .25 else "tcp", host, r.choice(PORTS))


class Core:
    """跑着的一个核心，口子在 `port`。"""

    def __init__(self, name, port):
        self.name, self.port, self.folder = name, port, WORK / name
        self.process, self.tries = None, 0

    def start(self, clash, seed):
        folder = WORK / f"{self.name}-{seed}"
        folder.mkdir()
        geo_files(folder)
        log = open(folder / "log", "wb")
        self.log = folder / "log"
        if self.name == "Mynthe":
            source = folder / "sub.json"
            source.write_text(json.dumps(clash, ensure_ascii=False))
            done = subprocess.run([LINUX / "mynthe", "convert", source, folder], capture_output=True, text=True)
            self.said = done.stdout + done.stderr
            plan = folder / "plan.toml"
            text = plan.read_text().replace("listen = []", f'listen = [{{ address = "127.0.0.1:{self.port}" }}]', 1)
            plan.write_text(text.replace("[geo]", f'[geo]\naddresses = "{folder}/GeoIP.dat"\nsites = "{folder}/GeoSite.dat"', 1))
            args = [LINUX / "mynthe", "run", plan, "--verbose"]
        else:
            source = folder / "config.yaml"
            source.write_text(json.dumps({"mixed-port": self.port, "allow-lan": False, **clash}, ensure_ascii=False))
            args = [LINUX / "concord", "run", "-c", source, "-d", folder] if self.name == "现在的" else \
                [LINUX / "mihomo", "-d", folder, "-f", source]
        self.process = subprocess.Popen(args, stdout=log, stderr=log)

    async def ready(self):
        for _ in range(300):
            try:
                _, w = await asyncio.open_connection("127.0.0.1", self.port)
                w.close()
                return True
            except OSError:
                if self.process.poll() is not None:
                    return False
                await asyncio.sleep(.05)
        return False

    def stop(self):
        self.process.kill()
        self.process.wait()


async def one(seed, count, tally):
    maker = Maker(seed)
    clash = maker.clash()
    goals = list(dict.fromkeys(maker.goals(count)))
    cores = [Core(n, 30000 + seed % 1000 * 4 + i) for i, n in enumerate(["Mynthe", "现在的", "mihomo"])]
    for core in cores:
        core.start(clash, seed)
    alive = [await c.ready() for c in cores]
    if not all(alive):
        broken = [c for c, a in zip(cores, alive) if not a]
        for c in broken:
            tally[f"{c.name}起不来"] += 1
            print(f"第 {seed} 份，{c.name}起不来：", c.log.read_text()[-400:].strip(), getattr(c, "said", ""))
        for c in cores:
            c.stop()
        return
    await asyncio.sleep(1.5)  # 等自动挑线路的头一轮检查做完
    gate = asyncio.Semaphore(24)

    async def go(core, goal):
        async with gate:
            return await ask(core.port, *goal)
    table = await asyncio.gather(*(asyncio.gather(*(go(c, g) for c in cores)) for g in goals))
    for c in cores:
        c.stop()
    shown = False
    if SHOW:
        print("── Mynthe 自己说：", *cores[0].log.read_text()[-3000:].splitlines()[:40], sep="\n    ")
        print(re.sub(r"(?s)\[\[line\]\].*", "", (cores[0].folder.parent / f"Mynthe-{seed}" / "plan.toml").read_text())[:int(os.environ["SHOW"]) * 1000])
    for goal, (new, now, other) in zip(goals, table):
        tally["一共"] += 1
        if new == now == other:
            tally["三家一样"] += 1
            tally[f"　都去{new}"] += 1
            continue
        which = "只有Mynthe不同" if now == other else "和现在的一样，mihomo 不同" if new == now else \
            "和 mihomo 一样，现在的不同" if new == other else "三家各不相同"
        tally[which] += 1
        if which in ("只有Mynthe不同", "三家各不相同") or SHOW:
            if not shown:
                print(f"── 第 {seed} 份")
                if SHOW:
                    for n, rule in enumerate(clash["rules"]):
                        print("   ", n, rule)
                    print("   ", json.dumps({"sets": clash["rule-providers"], "branches": clash["sub-rules"]}, ensure_ascii=False))
                    print("   ", cores[0].said)
                shown = True
            print("  ", which, goal, fake_net.answers(goal[1]) if goal[1].endswith("test") else "",
                f"新={new} 现在={now} mihomo={other}", flush=True)


async def main(many=30, first=1, count=60):
    await fake_net.open_up()
    log = open(WORK / "xray.log", "wb")
    server = subprocess.Popen([str(a) for a in fake_net.xray(WORK)], stdout=log, stderr=log)
    await asyncio.sleep(1)
    tally = collections.Counter()
    for seed in range(first, first + many):
        await one(seed, count, tally)
    server.kill()
    print()
    for key, n in tally.items():
        print(f"{key}：{n}")
    shutil.rmtree(WORK, True)
    bad = tally["只有Mynthe不同"] + tally["三家各不相同"] + tally["Mynthe起不来"]
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main(*map(int, sys.argv[1:]))))
