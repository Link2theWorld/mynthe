#!/usr/bin/env python3
"""把 Myntra 平时会做的事对着核心做一遍，每一件都核对。

  e2e/walkthrough.py <核心> [--旧]

同一套也能对Concord跑（加 `--旧`）：那时只核对两边都该有的，用来证明这套测试没写错。
全在本机，用假数据，不开虚拟网卡，不改系统设置。
"""
import asyncio, json, os, pathlib, socket, subprocess, sys, time
sys.path.insert(0, str(pathlib.Path(__file__).parent))
from front import Front, Refused
from rig import Site, port, start, wait, write, ROOT

OLD = "--旧" in sys.argv
CORE = sys.argv[1]
TOLD, BAD = [], []


def check(what, ok, detail=""):
    TOLD.append(what)
    if not ok:
        BAD.append(what)
        print(f"✗ {what}：{json.dumps(detail, ensure_ascii=False, default=str)[:700]}", flush=True)


async def refused(ask, kind, what):
    try:
        check(what, False, await ask)
    except Refused as e:
        check(what, e.kind == kind, e.error)
        return e.error
    return {}


async def drain(queue, quiet=0.6, until=None, most=6):
    """收到安静下来为止；给了 `until` 就收到它满意为止。回所有的事。"""
    got, end = [], time.monotonic() + most
    while time.monotonic() < end:
        try:
            got += (await asyncio.wait_for(queue.get(), quiet if until is None else 0.3))["data"]
        except asyncio.TimeoutError:
            if until is None:
                break
        if until and until(got):
            break
    return got


async def curl(at, url, *more):
    args = ["curl", "-sS", "-m", "5", "-o", "/dev/null", "-w", "%{http_code}", "-x", f"http://127.0.0.1:{at}", url, *more]
    p = await asyncio.create_subprocess_exec(*args, stdout=-1, stderr=-1)
    return (await p.communicate())[0].decode()


def ss_server(site):
    at = port()
    rules = {"rules": [{"action": "allow"}]}
    conf = {"log": {"loglevel": "warning"},
            "inbounds": [{"listen": "127.0.0.1", "port": at, "protocol": "shadowsocks",
                          "settings": {"method": "aes-128-gcm", "password": "secret", "network": "tcp,udp"}}],
            "outbounds": [{"protocol": "freedom", "sendThrough": "127.0.0.1", "settings": {"finalRules": rules["rules"]}}]}
    start([ROOT / ".tools/bin/xray", "run", "-c", write("走一遍-ss.json", json.dumps(conf))], "走一遍-ss")
    wait(at)
    return at


class World:
    """一份配置要用到的东西。"""

    def __init__(self):
        self.site = Site(big=40)
        self.ss, self.at, self.dead = ss_server(self.site), port(), port()
        self.small = f"http://127.0.0.1:{self.site.http}/small"
        self.big = f"http://127.0.0.1:{self.site.http}/big"

    def config(self, more="", at=None, rules=""):
        return f"""
mixed-port: {self.at if at is None else at}
mode: rule
ipv6: false
log-level: warning
find-process-mode: always
dns: {{enable: true, listen: '', enhanced-mode: fake-ip, nameserver: ['udp://127.0.0.1:{self.dead}'], default-nameserver: ['127.0.0.1']}}
hosts: {{'here.example': 127.0.0.1}}
proxies:
  - {{name: 好线, type: ss, server: 127.0.0.1, port: {self.ss}, cipher: aes-128-gcm, password: secret, udp: true}}
  - {{name: 坏线, type: ss, server: 127.0.0.1, port: {self.dead}, cipher: aes-128-gcm, password: secret, udp: true}}
  - {{name: 怪线, type: 没有这种, server: 127.0.0.1, port: 1}}
proxy-groups:
  - {{name: 选择, type: select, proxies: [好线, 坏线, 自动, DIRECT]}}
  - {{name: 自动, type: url-test, proxies: [坏线, 好线], url: '{self.small}', interval: 300, hidden: true, icon: 'x.png'}}
  - {{name: 空组, type: select, use: [外面], filter: 没有, empty-fallback: REJECT}}
proxy-providers:
  外面: {{type: file, path: ./nodes.yaml, health-check: {{enable: false}}}}
rule-providers:
  名单: {{type: file, behavior: domain, format: text, path: ./rules.txt}}
rules:
{rules}  - DOMAIN,reject.example,REJECT
  - DOMAIN,empty.example,空组
  - RULE-SET,名单,DIRECT
  - DST-PORT,{self.site.http},选择
  - AND,((NETWORK,tcp),(DST-PORT,1)),坏线
  - MATCH,选择
{more}"""


async def before_config(f):
    hello, able = await f.greet()
    check("打招呼", hello["protocol"] == 1 and hello["limits"]["maxMessage"] >= 1 << 20 and isinstance(hello["methods"], list), hello)
    check("能力表的样子", all(isinstance(able[k], list) for k in ("proxyTypes", "transports", "ssPlugins", "congestionControllers")) and isinstance(able["features"], dict), able)
    check("认得这几种协议", {"ss", "vmess", "vless", "trojan", "hysteria2", "naive", "wireguard"} <= set(able["proxyTypes"]), able["proxyTypes"])
    check("刚准备好", (await f.watch("engine.state"))[0] == {"state": "initialized"})
    e = await refused(f.ask("config.general"), "conflict", "没配置时问设置")
    check("写明状态", e.get("data", {}).get("state") == "initialized", e)
    check("没配置时没有组", (await f.ask("proxy.groups"))["groups"] == [])
    await refused(f.ask("没有.这种"), "unsupported", "不认得的请求")
    await refused(f.ask("proxy.select", {"group": 1}), "invalid_params", "参数不对")


async def put_on(f, w):
    (f.work / "rules.txt").write_text("direct.example\n+.b.example\n")
    (f.work / "nodes.yaml").write_text(f"proxies:\n  - {{name: 名单线, type: ss, server: 127.0.0.1, port: 9, cipher: aes-128-gcm, password: y}}\n")
    state, states = await f.watch("engine.state")
    check("状态的快照", state["state"] == "initialized", state)
    got = await f.apply(w.config(), {"选择": "好线"})
    warn = [x for x in got["warnings"] if x["level"] == "warning"]
    check("跳过认不出的线路并说明", [(x["code"], x["path"], x["subject"]["name"]) for x in warn] == [("proxy_quarantined", "proxies.怪线", "怪线")], got)
    check("有指纹", len(got["digest"]) == 64, got)
    general = await f.ask("config.general")
    check("设置", (general["mixedPort"], general["mode"], general["ipv6"], general["selections"].get("选择")) == (w.at, "rule", False, "好线"), general)
    check("日志级别照配置文件", general["logLevel"] == "warning", general)
    groups = await f.ask("proxy.groups")
    check("组的次序", [n for n in groups["order"] if n != "GLOBAL"] == ["选择", "自动", "空组"], groups["order"])
    by = {g["name"]: g for g in groups["groups"]}
    check("手选的组", (by["选择"]["type"], by["选择"]["now"], by["选择"]["all"]) == ("Selector", "好线", ["好线", "坏线", "自动", "DIRECT"]), by["选择"])
    check("自动的组", (by["自动"]["type"], by["自动"]["testUrl"], by["自动"]["hidden"], by["自动"]["icon"]) == ("URLTest", w.small, True, "x.png"), by["自动"])
    check("空组是拒绝", (by["空组"]["now"], by["空组"]["all"]) == ("REJECT", ["REJECT"]), by["空组"])
    nodes = {n["name"]: n for n in groups["nodes"]}
    check("线路的种类", nodes["好线"]["type"] == "Shadowsocks" and nodes["名单线"].get("provider") == "外面" and "怪线" not in nodes, nodes)
    check("没开始时口子不开", await curl(w.at, w.small) == "000")
    await f.ask("engine.start")
    got = await drain(states, until=lambda d: d and d[-1]["state"] == "running")
    check("开始了", got and got[-1]["state"] == "running" and not got[-1].get("faults"), got)
    return states


async def lists(f, w):
    rules = (await f.ask("rule.list"))["rules"]
    want = [("Domain", "reject.example", "REJECT"), ("Domain", "empty.example", "空组"), ("RuleSet", "名单", "DIRECT"), ("DstPort", str(w.site.http), "选择"),
            ("AND", "((Network,tcp) && (DstPort,1))" if OLD else "((NETWORK,tcp),(DST-PORT,1))", "坏线"), ("Match", "", "选择")]
    check("规则照原样", [(r["type"], r["payload"], r["target"]) for r in rules] == want, rules)
    found = {p["name"]: p for p in (await f.ask("provider.list"))["providers"]}
    check("规则集", [found["名单"][k] for k in ("type", "vehicleType", "count", "behavior")] == ["rule", "File", 2, "domain"], found["名单"])
    check("线路名单", [found["外面"][k] for k in ("type", "vehicleType", "count")] == ["proxy", "File", 1], found["外面"])
    line = (await f.ask("proxy.definition", {"name": "好线"}))["proxy"]
    check("线路的原样", line["server"] == "127.0.0.1" and line["password"] == "secret" and line["type"] == "ss", line)
    e = await refused(f.ask("proxy.definition", {"name": "选择"}), "not_found", "组没有线路的原样")
    check("写明找什么", e.get("data", {}).get("entity") == "proxy", e)
    states = {p["name"]: p for p in (await f.ask("proxy.states"))["proxies"]}
    check("线路的状态", all(k in states["好线"] for k in ("udp", "alive", "history", "extra")), states.get("好线"))
    await refused(f.ask("provider.get", {"name": "没有"}), "not_found", "没有的名单")
    check("更新本机文件", await f.ask("provider.update", {"name": "名单"}) == {})
    await f.ask("provider.sideLoad", {"name": "名单", "data": "x.example\ny.example\nz.example\n"})
    got = await f.ask("provider.get", {"name": "名单"})
    check("手动换规则集", got["count"] == 3 and (f.work / "rules.txt").read_text().startswith("x.example"), got)


def connection(got, want):
    """从收到的事里找一条连接：开的那次，和走的那次。"""
    opened = [c for d in got for c in d.get("opened", []) if want(c)]
    ids = {c["id"] for c in opened}
    ended = {e["id"]: e for d in got for e in d.get("ended", []) if e["id"] in ids}
    counted = {c["id"]: c for d in got for c in d.get("counters", []) if c["id"] in ids}
    return (opened[0], ended.get(opened[0]["id"]), counted.get(opened[0]["id"])) if opened else (None, None, None)


async def connections(f, w, feed):
    here = lambda c: c["destinationPort"] == w.site.http
    check("通了", await curl(w.at, w.small) == "200")
    got = await drain(feed, until=lambda g: connection(g, here)[1])
    one, end, count = connection(got, here)
    check("看得到连接", one and end, got)
    if one and end:
        check("去哪里", (one["network"], one["sourceIp"], one["destinationIp"], one["inboundType"], one["inboundName"]) == ("tcp", "127.0.0.1", "127.0.0.1", "HTTP", "DEFAULT-MIXED"), one)
        check("出口在前", one["chains"] == ["好线", "选择"], one)
        check("哪条规则", (one["rule"], one["rulePayload"], one["ruleIndex"]) == ("DstPort", str(w.site.http), 3), one)
        check("哪个程序", one["process"] == "curl" and one["processPath"].endswith("/curl"), one)
        t = one["timing"]
        check("时间", abs(t["accepted"] / 1000 - time.time()) < 30 and 0 <= t["routed"] <= t["dialStart"] <= t["dialEnd"], t)
        check("连上用了多久", t["dialStart"] <= t["connectStart"] <= t["connected"] <= t["dialEnd"], t)
        check("没加密就不说握手，没查域名就不编编号", not {"tlsStart", "tlsEnd", "dnsStart"} & set(t) and "dnsId" not in one, one)
        check("实际连的服务器", one["remoteDestination"] == "127.0.0.1", one)
        check("怎么结束的", end["reason"] in ("local", "remote", "finished") and count["upload"] > 50 and count["download"] > 100, (end, count))
    for what, name, kind in [("http://reject.example/", "规则拒绝", "rejected"), ("http://empty.example/", "空组拒绝", "rejected")]:
        check(f"{name}：不通", await curl(w.at, what) in ("502", "403", "503", "000"))
        host = what.split("/")[2]
        got = await drain(feed, until=lambda g: connection(g, lambda c: c.get("host") == host)[0])
        one = connection(got, lambda c: c.get("host") == host)[0]
        check(f"{name}：看得到", bool(one) and (OLD or (one.get("failure") or {}).get("kind") == kind), got)
    check("坏线不通", await curl(w.at, "http://127.0.0.1:1/") in ("502", "503", "504", "000"))
    got = await drain(feed, until=lambda g: (connection(g, lambda c: c["destinationPort"] == 1)[0] or {}).get("failure"))
    one = connection(got, lambda c: c["destinationPort"] == 1)[0]
    check("连不上也要报", one and one["failure"]["kind"] and one["failure"]["message"], got)
    check("连不上的原因有代码", OLD or one["failure"]["code"] in ("connection_refused", "connection_closed"), one)


async def crowd(f, w):
    """一下子来很多连接：一条不漏，也不用重新订阅。"""
    _, feed = await f.watch("connection.watch")
    async def one():
        r, out = await asyncio.open_connection("127.0.0.1", w.at)
        out.write(b"CONNECT reject.example:443 HTTP/1.1\r\nHost: x\r\n\r\n")
        await r.read(200)
        out.close()
    for _ in range(30):  # 一次一百条：Mac 的门口最多排一百二十八个，再多是系统不让进
        await asyncio.gather(*(one() for _ in range(100)))
    opened, ended, again = set(), set(), False
    while len(ended) < 3000 and not again:
        try:
            said = await asyncio.wait_for(feed.get(), 3)
        except asyncio.TimeoutError:
            break
        again = said.get("resync", False)
        for d in said["data"]:
            opened |= {c["id"] for c in d.get("opened", []) if c.get("host") == "reject.example"}
            ended |= {c["id"] for c in d.get("ended", [])} & opened
    check("三千条连接一条不漏", (len(opened), len(ended), again) == (3000, 3000, False), (len(opened), len(ended), again))


async def names(f):
    """很短的连接也要认得出是哪个程序。"""
    async def web(r, out):
        await r.readuntil(b"\r\n\r\n")
        out.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
        out.close()
    site = await asyncio.start_server(web, "127.0.0.1", 0)
    at, here = port(), site.sockets[0].getsockname()[1]
    await f.apply(f"mixed-port: {at}\nmode: rule\nfind-process-mode: always\nrules:\n  - MATCH,DIRECT\n")
    _, feed = await f.watch("connection.watch")
    for _ in range(10):
        await curl(at, f"http://127.0.0.1:{here}/")
    got = await drain(feed, 1)
    seen = [c["process"] for d in got for c in d.get("opened", []) if c["destinationPort"] == here]
    check("很短的连接也认得出程序", seen == ["curl"] * 10, seen)
    site.close()


async def details(f, w):
    """连接详情对得上域名查询；“信息”级别的日志每条连接说一句，调低了就不说。"""
    at, here = port(), w.site.http
    conf = lambda level: f"mixed-port: {at}\nmode: rule\nlog-level: {level}\ndns: {{enable: true, listen: '', nameserver: ['udp://127.0.0.1:{w.dead}'], default-nameserver: ['127.0.0.1']}}\nhosts: {{'here.example': 127.0.0.1}}\nrules:\n  - DST-PORT,{here},DIRECT\n  - MATCH,REJECT\n"
    await f.apply(conf("info"))
    _, feed = await f.watch("connection.watch")
    _, asked = await f.watch("dns.watch")
    _, logs = await f.watch("log.watch", {"level": "info", "ignoreLogLevel": False})
    check("直连通了", await curl(at, f"http://here.example:{here}/small") == "200")
    await curl(at, "http://no.example/")
    got = await drain(feed)
    one = connection(got, lambda c: c["destinationPort"] == here)[0]
    looked = [a["id"] for a in await drain(asked) if a["domain"] == "here.example"]
    check("对得上是哪次域名查询", one and one.get("dnsId") in looked, (one, looked))
    t = one["timing"]
    check("查域名用了多久", t["dnsStart"] <= t["dnsEnd"] <= t["connectStart"] <= t["connected"], t)
    told = [x["text"] for x in await drain(logs) if x["level"] == "info"]
    check("每条连接说一句", f"TCP here.example:{here}，规则 DstPort {here}，走 DIRECT" in told, told)
    check("没连上的写明原因", any(x.startswith("TCP no.example:80，规则 Match，走 REJECT，没连上：") for x in told), told)
    await f.ask("config.patch", {"logLevel": "warning"})
    await drain(logs)
    await curl(at, f"http://here.example:{here}/small")
    check("调低了就不说", await drain(logs) == [])


async def holding(f):
    """自动挑的组：一开起来就有结果；能固定一条，也能取消。"""
    async def auto():
        return next(g for g in (await f.ask("proxy.groups"))["groups"] if g["name"] == "自动")
    one = await auto()
    check("自动的组不用等人来用就挑好了", (one["now"], one["fixed"]) == ("好线", ""), one)
    got = await f.ask("proxy.select", {"group": "自动", "proxy": "好线"})
    check("固定一条", got["changed"] is True and (await auto())["fixed"] == "好线", got)
    check("记住固定的那条", (await f.ask("config.general"))["selections"].get("自动") == "好线")
    got = await f.ask("proxy.select", {"group": "自动", "proxy": ""})
    check("不固定了", got["changed"] is True and (await auto())["fixed"] == "", got)
    check("再取消一次也没事", (await f.ask("proxy.select", {"group": "自动", "proxy": ""}))["changed"] is False)


async def picking(f, w, events, lines, ways):
    epoch = (await drain(ways, 0.5))[-1:] or [{"epoch": 0, "version": 0}]
    await drain(events)
    await drain(lines)
    got = await f.ask("proxy.select", {"group": "选择", "proxy": "坏线"})
    check("换线路", got["changed"] is True, got)
    told = await drain(events)
    check("换了要说", any(e["type"] == "stateChanged" and e["change"] == {"type": "selected", "group": "选择", "proxy": "坏线"} and e["seq"] == got["seq"] for e in told), told)
    told = await drain(lines)
    check("组变了要说", any(g["name"] == "选择" and g["now"] == "坏线" for d in told for g in d.get("groups", [])), told)
    told = await drain(ways)
    check("出口变了要说", told and told[-1]["version"] > epoch[-1]["version"] and told[-1]["running"] is True, (epoch, told))
    check("换了就不通了", await curl(w.at, w.small) != "200")
    if not OLD:
        await holding(f)
    check("再选同一条", (await f.ask("proxy.select", {"group": "选择", "proxy": "坏线"}))["changed"] is False)
    e = await refused(f.ask("proxy.select", {"group": "选择", "proxy": "没有"}), "not_found", "选没有的线路")
    check("写明是线路", e.get("data", {}).get("entity") == "proxy", e)
    e = await refused(f.ask("proxy.select", {"group": "没有", "proxy": "好线"}), "not_found", "选没有的组")
    check("写明是组", e.get("data", {}).get("entity") == "group", e)
    await f.ask("proxy.select", {"group": "选择", "proxy": "好线"})
    check("换回来就通", await curl(w.at, w.small) == "200")


async def testing(f, w, events):
    await drain(events)
    good = await f.ask("delay.test", {"proxy": "好线", "url": w.small, "timeout": 3000})
    bad = await f.ask("delay.test", {"proxy": "坏线", "url": w.small, "timeout": 3000})
    none = await f.ask("delay.test", {"proxy": "没有", "url": w.small, "timeout": 3000})
    check("测速", good["value"] > 0 and good["name"] == "好线" and good["url"] == w.small and bad["value"] < 0 and none["value"] < 0, (good, bad, none))
    told = await drain(events)
    check("测速也走事件", any(e["type"] == "delay" and e["name"] == "好线" and e["value"] > 0 for e in told), told)
    got = await f.ask("probe.outboundIp", {"proxy": "坏线", "urls": [w.small], "timeout": 2000})
    check("问不到出口", got["url"] == "" and got["error"] in ("failed", "timeout") and got["epoch"] >= 1, got)
    if not OLD:  # Concord 不肯问不加密的网址
        got = await f.ask("probe.outboundIp", {"proxy": "好线", "urls": ["http://127.0.0.1:1/", w.small], "timeout": 2000})
        check("问得到出口", got["url"] == w.small and got["body"] and got["delay"] > 0 and got["chains"] == ["好线"], got)
        got = await f.ask("probe.outboundIp", {"proxy": "", "urls": [w.small], "timeout": 2000})
        check("按规则问出口", got["chains"] == ["好线", "选择"], got)
    got = await f.ask("probe.services", {"proxy": "坏线", "names": ["github", "没有这种"], "timeout": 1500})
    check("网站检测", len(got["items"]) == 1 and got["items"][0]["name"] == "github" and got["items"][0]["status"] in ("timeout", "failed"), got)


async def steady(f, w, states):
    """正在下载的时候换配置、改设置、换网络，都不许断。"""
    args = ["curl", "-sS", "--limit-rate", "4M", "-o", "/dev/null", "-w", "%{http_code} %{size_download}", "-x", f"http://127.0.0.1:{w.at}", w.big]
    down = await asyncio.create_subprocess_exec(*args, stdout=-1, stderr=-1)
    await asyncio.sleep(0.5)
    await f.apply(w.config(rules="  - DOMAIN,new.example,DIRECT\n"), {"选择": "好线"})
    same = {"mixedPort": w.at, "allowLan": False, "ipv6": False, "logLevel": "info", "findProcessMode": "always", "externalController": "", "secret": "", "authentication": [], "geoAutoUpdate": False,
            "options": {"testUrl": w.small, "skipCertVerify": False, "delayTestTimeout": 5000, "mitmCapture": False}}
    got = await f.ask("config.patch", same)
    check("改设置回编号", isinstance(got["seq"], int), got)
    await f.ask("network.update")
    await f.ask("dns.clearCache")
    check("换了以后新规则在", (await f.ask("rule.list"))["rules"][0]["payload"] == "new.example")
    out, err = await down.communicate()
    check("下载没有断", out.decode().startswith("200") and out.decode().split()[1] == str(40 << 20), (out, err))
    new = port()
    await f.ask("config.patch", {**same, "mixedPort": new})
    check("改端口", await curl(new, w.small) == "200" and await curl(w.at, w.small) == "000")
    check("设置里也变了", (await f.ask("config.general"))["mixedPort"] == new)
    await f.ask("config.patch", same)
    check("改回来", await curl(w.at, w.small) == "200" and await curl(new, w.small) == "000")
    await drain(states)


async def faults(f, w, states):
    busy = socket.socket()
    busy.bind(("127.0.0.1", 0))
    busy.listen()
    taken = busy.getsockname()[1]
    async def blame(conf):
        """换上开不全的配置，回它说的毛病。正在用的时候整份不换，旧的接着用。"""
        if OLD:
            await f.apply(conf, {"选择": "好线"})
            got = await drain(states, until=lambda d: d and d[-1].get("faults"))
            return (got[-1].get("faults") or [{}])[0] if got else {}
        e = await refused(f.apply(conf, {"选择": "好线"}), "rejected", "开不全就不换")
        check("旧的接着用", await curl(w.at, w.small) == "200" and not await drain(states))
        return e["data"]["issues"][0].get("fault") or {}
    fault = await blame(w.config(at=taken))
    check("端口被占要说", (fault.get("service"), fault.get("reason"), fault.get("address")) == ("mixed", "address_in_use", f"127.0.0.1:{taken}"), fault)
    # 管理员真能把网卡开起来，那样就接管了这台机器的联网，不许试。
    if os.geteuid():
        fault = await blame(w.config("tun: {enable: true, stack: gvisor, auto-route: true, device: utun77}\n"))
        check("网卡开不了要说", (fault.get("service"), fault.get("reason")) == ("tun", "permission_denied"), fault)
    # 一开始就开不全的：能开的照开，毛病写在状态里。
    await f.ask("engine.stop")
    await f.apply(w.config(at=taken), {"选择": "好线"})
    await f.ask("engine.start")
    got = await drain(states, until=lambda d: d and d[-1].get("faults"))
    check("启动时端口被占，写在状态里", got and got[-1]["state"] == "running" and got[-1]["faults"][0]["reason"] == "address_in_use", got)
    busy.close()
    await f.apply(w.config(), {"选择": "好线"})
    got = await drain(states, until=lambda d: d and not d[-1].get("faults"))
    check("好了就没有毛病了", got and got[-1] == {"state": "running"}, got)
    check("又能用了", await curl(w.at, w.small) == "200")
    (f.work / "config.yaml").write_text("proxies: [")
    bad = {"source": {"whole": {"path": str(f.work / "config.yaml"), "selection": {}}}}
    await refused(f.ask("config.apply", bad), "rejected", "坏配置不收")
    if not OLD:
        check("坏配置不影响原来的", await curl(w.at, w.small) == "200" and (await f.ask("config.general"))["mixedPort"] == w.at)
        (f.work / "config.yaml").write_text(w.config(rules="  - 没有这种规则,x,DIRECT\n"))
        said = await f.ask("config.validate", {"profile": {"path": str(f.work / "config.yaml")}})
        odd = [x for x in said["warnings"] if x["subject"]["kind"] == "rule"]
        check("认不出的规则要说出来，别的照用", said["issues"] == [] and len(odd) == 1, said)
    await f.apply(w.config(), {"选择": "好线"})
    await drain(states)


async def books(f, w):
    first = await f.ask("usage.take")
    if first["id"]:
        await f.ask("usage.ack", {"id": first["id"]})
    await curl(w.at, w.small)
    await asyncio.sleep(0.3)
    one, two = await f.ask("usage.take"), await f.ask("usage.take")
    check("没确认就还是那一批", one == two and one["id"] > 0, (one, two))
    e = next((e for e in one["entries"] if e["node"] == "好线"), {})
    check("账记得对", e and (e["host"], e["direct"]) == ("127.0.0.1", False) and e["up"] > 50 and e["down"] > 100 and e["slot"] % 900_000 == 0, one)
    await f.ask("usage.ack", {"id": one["id"]})
    check("确认了就没有了", await f.ask("usage.take") == {"id": 0, "entries": []})
    r, out = await asyncio.open_connection("127.0.0.1", w.at)
    out.write(f"CONNECT 127.0.0.1:{w.site.http} HTTP/1.1\r\nHost: x\r\n\r\n".encode())
    await r.readuntil(b"\r\n\r\n")
    for n, part in enumerate((b"GET /small HTTP/1.1\r\n", b"Host: 127.0.0.1\r\n")):
        out.write(part)
        await asyncio.sleep(0.4)
        one = await f.ask("usage.take")
        e = next((e for e in one["entries"] if e["node"] == "好线"), {})
        check(f"还开着的连接也记账，第 {n + 1} 次", e and (e["up"], e["down"]) == (len(part), 0), one)
        await f.ask("usage.ack", {"id": one["id"]})
    out.close()
    total, feed = await f.watch("traffic.watch", {"onlyProxy": True, "intervalMs": 200})
    await curl(w.at, w.big)
    got = await drain(feed, until=lambda d: d and d[-1]["totalDown"] - total["totalDown"] > 40 << 20 and max(x["down"] for x in d))
    check("流量", got and got[-1]["totalDown"] - total["totalDown"] > 40 << 20 and max(x["down"] for x in got) > 1 << 20, got[-3:])
    await f.ask("traffic.reset")
    got = await drain(feed, most=1)
    check("清零", got[-1]["totalDown"] < 1 << 20, got[-1:])
    check("内存", 1 << 20 < (await f.ask("core.stats", {"view": "summary"}))["rss"] < 200 << 20)
    check("还内存", await f.ask("core.releaseMemory") == {})


async def closing(f, w, feed, states):
    async def slow():
        args = ["curl", "-sS", "--limit-rate", "4M", "-o", "/dev/null", "-x", f"http://127.0.0.1:{w.at}", w.big]
        p = await asyncio.create_subprocess_exec(*args, stdout=-1, stderr=-1)
        got = await drain(feed, until=lambda g: any(d.get("opened") for d in g))
        return p, [c["id"] for d in got for c in d.get("opened", [])][-1]
    await drain(feed)
    for what, ask in [("断开一条", lambda id: f.ask("connection.close", {"ids": [id, 999_999]})), ("全部断开", lambda _: f.ask("connection.close", {"all": True})), ("重置连接", lambda _: f.ask("network.reset"))]:
        p, id = await slow()
        await ask(id)
        try:
            check(what, await asyncio.wait_for(p.wait(), 3) != 0)
        except asyncio.TimeoutError:
            # Concord 重置的时候留着还活着的连接。
            check(what, OLD and what == "重置连接", "还在下载")
            p.kill()
        await drain(feed)
    check("重置以后能用", await curl(w.at, w.small) == "200")
    await f.ask("engine.stop")
    got = await drain(states, until=lambda d: d and d[-1]["state"] == "configured")
    check("停了", got and got[-1]["state"] == "configured", got)
    check("停了口子就关", await curl(w.at, w.small) == "000")
    check("再停一次也行", await f.ask("engine.stop") == {})
    await f.ask("engine.start")
    check("再开", await curl(w.at, w.small) == "200" and (await f.ask("config.general"))["selections"]["选择"] == "好线")


async def converting(f, w):
    link = "hysteria2://pw@b.example.com:443?sni=www.example.com#示例"
    got = (await f.ask("convert.decodeLinks", {"lines": [link, "不是链接"]}))["results"]
    check("链接换成线路", len(got) == 2 and got[1] == [] and (got[0][0]["name"], got[0][0]["type"], got[0][0]["server"]) == ("示例", "hysteria2", "b.example.com"), got)
    links = (await f.ask("convert.encodeLinks", {"proxies": got[0]}))["links"]
    again = (await f.ask("convert.decodeLinks", {"lines": links}))["results"]
    check("线路换成链接再换回来", again == [got[0]], (links, again))
    got = (await f.ask("validate.proxies", {"proxies": [{"name": "坏", "type": "vless"}]}))["issues"]
    check("检查线路", [i["index"] for i in got] == [0] and got[0]["message"], got)
    got = (await f.ask("validate.filters", {"filters": ["好.*", "("]}))["issues"]
    check("检查筛选", [i["index"] for i in got] == [1], got)
    at = f.work / "另一份.yaml"
    at.write_text(w.config())
    got = await f.ask("profile.inspect", {"profile": {"path": str(at)}})
    check("看一份配置", (got["proxies"], got["proxyGroups"], got["rules"], got["matchRules"]) == (3, 3, 6, ["MATCH,选择"]) and got["config"]["mode"] == "rule" and len(got["digest"]) == 64, got)
    got = await f.ask("profile.preview", {"compose": {"source": {"path": str(at)}}, "document": True})
    check("预览一份配置", got["proxies"][0] == {"name": "好线", "type": "ss"} and got["proxyGroups"][0] == {"name": "选择", "type": "select"} and "好线" in got["document"], got)
    at.write_text(link + "\n")
    got = (await f.ask("convert.subscription", {"profile": {"path": str(at)}}))["proxies"]
    check("一串链接的订阅", got and got[0]["name"] == "示例", got)
    folder = f.work / "providers" / "rules"
    folder.mkdir(parents=True, exist_ok=True)
    for name, text, kind in [("a1", "+.example.net\nexample.org\n", "domain"), ("a2", "192.0.2.0/24\n2001:db8::/32\n", "ipcidr"), ("a3", "DOMAIN,a.example\nDST-PORT,80\n", "classical")]:
        (folder / name).write_text(text)
        got = await f.ask("ruleSet.compile", {"name": name, "url": ""})
        check(f"规则集 {kind}", got == {"behavior": kind, "format": "text"} and (folder / f"{name}.mrs").exists() == (kind != "classical"), got)
    got = await f.ask("ruleSet.dump", {"profile": {"path": str(folder / "a1.mrs")}})
    check("规则集写回文字", sorted(got["text"].split()) == ["+.example.net", "example.org"], got)
    if not OLD:
        got = await f.ask("ruleSet.compile", {"name": "a4", "url": w.small.replace("small", "small")}, 20)
        check("下载规则集", (folder / "a4").exists(), got)
    await refused(f.ask("ruleSet.compile", {"name": "../x", "url": ""}), "invalid_params", "名字不许往外走")


async def manners(w):
    """口令不对、通道断了。"""
    f = Front(CORE)
    right, f.token = f.token, "0" * 32
    given = f.token
    async def wrong():
        async with f:
            pass
    # 启动时给的是对的，核对时用错的。
    f.token = right
    prove = f.prove
    async def lie():
        f.token = given
        try:
            await prove()
        finally:
            f.token = right
    f.prove = lie
    try:
        await wrong()
        check("口令不对就走", False)
    except (asyncio.IncompleteReadError, ConnectionError, AssertionError):
        check("口令不对就走", await asyncio.wait_for(f.core.wait(), 3) == 1, f.core.returncode)
    async with Front(CORE) as f:
        await f.greet()
        (f.work / "rules.txt").write_text("")
        (f.work / "nodes.yaml").write_text("proxies: []\n")
        await f.apply(w.config().replace("  - {name: 空组, type: select, use: [外面], filter: 没有, empty-fallback: REJECT}\n", "").replace("  - DOMAIN,empty.example,空组\n", ""), {"选择": "好线"})
        await f.ask("engine.start")
        p = await asyncio.create_subprocess_exec("curl", "-sS", "--limit-rate", "100K", "-o", "/dev/null", "-x", f"http://127.0.0.1:{w.at}", w.big, stdout=-1, stderr=-1)
        await asyncio.sleep(0.5)
        f.writer.close()
        began = time.monotonic()
        code = await asyncio.wait_for(f.core.wait(), 5)
        check("通道断了一秒内走", time.monotonic() - began < 1 and code == 0, (time.monotonic() - began, code))
        await p.wait()


async def main():
    w = World()
    if not OLD:
        told = subprocess.run([CORE, "--version"], capture_output=True, text=True).stdout.split()
        check("问得到版本", len(told) == 2 and told[0] == "mynthe" and told[1][0].isdigit(), told)
    async with Front(CORE) as f:
        await before_config(f)
        states = await put_on(f, w)
        _, events = await f.watch("events.watch", {"delays": True, "state": True})
        _, lines = await f.watch("proxy.watch")
        _, ways = await f.watch("route.watch")
        live, feed = await f.watch("connection.watch", {"counters": True})
        check("连接的快照", isinstance(live["connections"], list), live)
        await lists(f, w)
        await connections(f, w, feed)
        await crowd(f, w)
        await names(f)
        if not OLD:
            await details(f, w)
        await f.apply(w.config(), {"选择": "好线"})
        await picking(f, w, events, lines, ways)
        await testing(f, w, events)
        await steady(f, w, states)
        await faults(f, w, states)
        await books(f, w)
        await closing(f, w, feed, states)
        await converting(f, w)
    await manners(w)
    print(f"{len(TOLD)} 件事，{len(BAD)} 件不对")
    sys.exit(bool(BAD))


if __name__ == "__main__":
    asyncio.run(main())
