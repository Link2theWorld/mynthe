#!/usr/bin/env python3
"""真的地区数据：两个核心用同一份，随机抽网站和地址，比各自认成第几条规则。
用法：e2e/geo.py <Mynthe> <Concord> <GEOSITE.dat> <GEOIP.metadb> [多少个]
线路都指向本机一个什么都不回的口子，不会真的连出去。"""
import asyncio, ipaddress, os, random, shutil, socket, struct, sys
from collections import Counter

from rig import port
from front import Front

COUNTRIES = "cn us jp hk tw sg kr de fr gb nl ru in au ca br se ch it es private google telegram cloudflare facebook twitter netflix".split()


def fields(data):
    """protobuf 一层：编号和内容。"""
    at = 0
    def number():
        nonlocal at
        got = shift = 0
        while True:
            b = data[at]
            at += 1
            got |= (b & 127) << shift
            if b < 128:
                return got
            shift += 7
    while at < len(data):
        key = number()
        if key & 7 == 2:
            size = number()
            yield key >> 3, data[at:at + size]
            at += size
        elif key & 7 == 0:
            yield key >> 3, number()
        else:
            raise ValueError(key)


def sites(path):
    """每一类的名字，和里面的每一条（种类，文字，标签）。"""
    out = {}
    for _, site in fields(open(path, "rb").read()):
        name, items = "", []
        for no, body in fields(site):
            if no == 1:
                name = body.decode().lower()
            elif no == 2:
                one = {1: 0, 2: b"", 3: []}
                for k, v in fields(body):
                    if k == 3:
                        one[3].append(next(b for n, b in fields(v) if n == 1).decode())
                    else:
                        one[k] = v
                items.append((one[1], one[2].decode(), one[3]))
        out[name] = items
    return out


def asked(all, picked, count, dice):
    """要问哪些：类里真有的、加一段的、改一个字的、随便编的，还有地址。"""
    words = ["www", "a", "cdn", "x-1", "mail"]
    hosts = []
    for _ in range(count):
        kind, text, _ = dice.choice(all[dice.choice(picked)])
        how = dice.randrange(6)
        if kind == 1:  # 正则没法反推，拿里面的字凑一个
            text = "".join(c for c in text.replace("\\.", ".") if c.isalnum() or c in ".-").strip(".-") or "x.example"
        if kind == 0:
            text = text.strip(".-") + dice.choice(["", ".com", "abc.net"])
        name = [text, text, dice.choice(words) + "." + text, text.upper(), "x" + text, text.split(".", 1)[-1]][how]
        name = name.strip(".-") or "x"
        if len(name) < 200 and all_ok(name):
            hosts.append(name)
    for _ in range(count // 2):
        if dice.random() < 0.8:
            hosts.append(str(ipaddress.IPv4Address(dice.randrange(1 << 24, 224 << 24))))
        else:
            hosts.append("[" + str(ipaddress.IPv6Address((0x2000 + dice.randrange(0x1000)) << 112 | dice.getrandbits(100))) + "]")
    return hosts


def all_ok(name):
    return all(0 < len(p) < 64 and not p.startswith("-") and not p.endswith("-") for p in name.split(".")) and name.isascii()


async def judge(binary, config, files, hosts, at):
    async with Front(binary) as f:
        await f.greet()
        for path, names in files.items():
            for name in names:
                shutil.copy(path, f.work / name)
        got = await f.apply(config)
        print([w["message"] for w in got["warnings"] if w["level"] == "warning"][:3] or "没有提醒")
        await f.ask("engine.start")
        _, feed = await f.watch("connection.watch")
        said, going = {}, []
        opened = {}
        async def listen():
            while True:
                for got in (await feed.get())["data"]:
                    for c in got.get("opened", []):
                        opened[int(c["sourcePort"])] = (c.get("rule"), c.get("rulePayload") or "", c.get("ruleIndex"))
        ear = asyncio.create_task(listen())
        for start in range(0, len(hosts), 200):
            mine = {}
            for host in hosts[start:start + 200]:
                r, w = await asyncio.open_connection("127.0.0.1", at)
                mine[w.get_extra_info("sockname")[1]] = host
                # 断开就把端口还了，不然几千条会把本机的端口用光。
                w.get_extra_info("socket").setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                w.write(f"CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\nhello".encode())
                going.append(w)
            for _ in range(200):
                if ear.done():
                    ear.result()
                if mine.keys() <= opened.keys():
                    break
                await asyncio.sleep(0.05)
            print(start, len(mine), sum(p in opened for p in mine), len(opened), flush=True) if "--看" in sys.argv else None
            for p, host in mine.items():
                said[host] = opened.get(p)
            for w in going:
                w.close()
            going.clear()
            opened.clear()
        ear.cancel()
        return said


async def main(new, now, site_file, ip_file, count="3000"):
    dice = random.Random(int(os.environ.get("SEED", "1")))
    all = sites(site_file)
    big = [n for n in all if len(all[n]) >= 2]
    picked = dice.sample(big, 120) + ["cn", "google", "apple", "microsoft", "geolocation-!cn", "category-ads-all"]
    picked = [n for n in dict.fromkeys(picked) if n in all]
    tagged = [f"{n}@{t}" for n in picked for t in {t for *_, ts in all[n] for t in ts}][:40]
    rules = [f"GEOSITE,{n}" for n in picked + tagged] + [f"GEOIP,{c}" + dice.choice(["", ",no-resolve"]) for c in COUNTRIES]
    rules = [r.replace(",no-resolve", ",选,no-resolve") if "no-resolve" in r else r + ",选" for r in rules]
    # 网站的放前面：地址规则要先查域名，查不到就没得比了。
    hole = await asyncio.start_server(lambda r, w: asyncio.sleep(3600), "127.0.0.1", 0)
    hosts = list(dict.fromkeys(asked(all, picked, int(count), dice)))
    files = {site_file: ("GeoSite.dat",), ip_file: ("geoip.metadb",)}
    said = []
    for binary in (new, now):
        at = port()
        config = "\n".join([f"mixed-port: {at}", "mode: rule", "ipv6: true", "geodata-mode: false", "log-level: error",
                            "dns: {enable: false}", "proxies:", f"  - {{name: 选, type: ss, server: 127.0.0.1, port: {hole.sockets[0].getsockname()[1]}, cipher: aes-128-gcm, password: x}}",
                            "rules:"] + [f"  - {r}" for r in dice_order(rules)] + ["  - MATCH,选", ""])
        said.append(await judge(binary, config, files, hosts, at))
    one, two = said
    same = sum(one[h] == two[h] for h in hosts)
    print(f"{len(hosts)} 个里 {same} 个一样；认成哪一种：{Counter(v[0] if v else '没看到' for v in one.values())}")
    for h in [h for h in hosts if one[h] != two[h]][:25]:
        print(" ", h, "新", one[h], "现在的", two[h])


def dice_order(rules):
    site = [r for r in rules if r.startswith("GEOSITE")]
    random.Random(5).shuffle(site)
    return site + [r if "no-resolve" in r else r + ",no-resolve" for r in rules if r.startswith("GEOIP")]


asyncio.run(main(*[a for a in sys.argv[1:] if a != "--看"]))
