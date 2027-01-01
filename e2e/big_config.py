#!/usr/bin/env python3
"""很大的订阅换上要多久、占多少内存。用法：e2e/big_config.py <核心> [几千条线路] [几万条规则]"""
import asyncio, random, subprocess, sys, time

from front import Front

LINES, RULES = (int(a) for a in (sys.argv[2:] + ["3", "20"][len(sys.argv) - 2:]))
LINES, RULES = LINES * 1000, RULES * 10000


def config(tail):
    out = ["mode: rule", "proxies:"]
    for n in range(LINES):
        kind = ("{name: 线%d, type: vless, server: s%d.example, port: 443, uuid: 00000000-0000-4000-8000-%012d, tls: true, servername: www.example.com}" % (n, n, n),
                "{name: 线%d, type: hysteria2, server: s%d.example, port: 443, password: p%d, sni: www.example.com}" % (n, n, n),
                "{name: 线%d, type: ss, server: s%d.example, port: 8388, cipher: aes-128-gcm, password: p%d}" % (n, n, n))[n % 3]
        out.append("  - " + kind)
    names = ", ".join(f"线{n}" for n in range(LINES))
    out += ["proxy-groups:", f"  - {{name: 选, type: select, proxies: [{names}]}}", "rules:"]
    dice = random.Random(7)
    for n in range(RULES):
        out.append(("  - DOMAIN-SUFFIX,d%d.example,选" % n, "  - DOMAIN,w%d.example,DIRECT" % n,
                    "  - IP-CIDR,%d.%d.%d.0/24,选,no-resolve" % (dice.randrange(11, 99), dice.randrange(256), dice.randrange(256)))[n % 3])
    return "\n".join(out + [f"  - DOMAIN,{tail}.example,DIRECT", "  - MATCH,选", ""])


def memory(pid):
    """系统算给它的内存，压缩过的也算（活动监视器里的那个数）。"""
    said = subprocess.run(["top", "-l", "1", "-pid", str(pid), "-stats", "mem"], capture_output=True, text=True).stdout
    last = said.split()[-1].rstrip("+-")
    return float(last[:-1]) * {"K": 1 / 1024, "M": 1, "G": 1024}[last[-1]]


async def main(binary):
    one, two = config("甲"), config("乙")
    async with Front(binary) as f:
        await f.greet()
        took = []
        for n, text in enumerate([one, two, one, two]):
            at = f.work / "大.yaml"
            at.write_text(text)
            source = {"source": {"whole": {"path": str(at), "selection": {"选": "线1"}}}}
            began = time.monotonic()
            await f.ask("config.apply", source, 120)
            took.append(time.monotonic() - began)
            if n == 0:
                await f.ask("engine.start")
        began = time.monotonic()
        rules = (await f.ask("rule.list", seconds=60))["rules"]
        listed = time.monotonic() - began
        assert len(rules) == RULES + 2, len(rules)
        await asyncio.sleep(3)
        print(f"{LINES} 条线路、{RULES} 条规则：头一次换上 {took[0]:.2f} 秒，再换 {sorted(took[1:])[1]:.2f} 秒，"
              f"列出规则 {listed:.2f} 秒，平时占 {memory(f.core.pid):.0f} 兆内存")


asyncio.run(main(sys.argv[1]))
