#!/usr/bin/env python3
"""网页控制接口：两个核心开同一份配置，逐个地址问，比回答的样子（有哪些字段、各是什么种类）。
用法：e2e/web_api.py <Mynthe> <Concord>。只列不一样的，是不是故意的由人看。"""
import asyncio, json, sys, urllib.parse

from rig import port
from front import Front
from walkthrough import World

KEY = "kouling-abc"


async def ask(at, method, path, body=None):
    """自己写请求：要看得到状态码，也要能只收流的头一行。"""
    r, w = await asyncio.open_connection("127.0.0.1", at)
    data = json.dumps(body).encode() if body is not None else b""
    head = f"{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{at}\r\nAuthorization: Bearer {KEY}\r\nContent-Length: {len(data)}\r\nConnection: close\r\n\r\n"
    w.write(head.encode() + data)
    try:
        head = (await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), 12)).decode()
        code, chunked = int(head.split()[1]), "chunked" in head.lower()
        stream = path.split("?")[0] in ("/traffic", "/memory", "/logs")
        if stream:
            if chunked:
                await asyncio.wait_for(r.readline(), 5)
            text = await asyncio.wait_for(r.readline(), 5)
        else:
            text = await asyncio.wait_for(r.read(), 12)
            if chunked:
                out = b""
                while text:
                    size, text = text.split(b"\r\n", 1)
                    n = int(size, 16)
                    out, text = out + text[:n], text[n + 2:]
                    if not n:
                        break
                text = out
    except asyncio.TimeoutError:
        return "没等到", None
    finally:
        w.close()
    try:
        return code, json.loads(text) if text.strip() else None
    except ValueError:
        return code, text[:80]


def shape(value, deep=0):
    if isinstance(value, dict):
        return {k: shape(v, deep + 1) for k, v in value.items()}
    if isinstance(value, list):
        return [shape(value[0], deep + 1)] if value else []
    return type(value).__name__


def differ(one, two, at=""):
    """一行一处。`one` 是Mynthe的。"""
    if isinstance(one, dict) and isinstance(two, dict):
        for k in sorted(set(one) | set(two)):
            if k not in one:
                yield f"{at}.{k} Mynthe 没有（现在的是 {json.dumps(two[k], ensure_ascii=False)[:60]}）"
            elif k not in two:
                yield f"{at}.{k} 只有Mynthe有"
            else:
                yield from differ(one[k], two[k], f"{at}.{k}")
    elif isinstance(one, list) and isinstance(two, list):
        if one and two:
            yield from differ(one[0], two[0], at + "[]")
        elif one != two:
            yield f"{at} 一边是空的：新 {len(one)} 项，现在的 {len(two)} 项"
    elif one != two:
        yield f"{at} 种类不同：新 {one}，现在的 {two}"


async def visit(binary, world):
    web = port()
    async with Front(binary) as f:
        await f.greet()
        (f.work / "rules.txt").write_text("direct.example\n+.b.example\n")
        (f.work / "nodes.yaml").write_text("proxies:\n  - {name: 名单线, type: ss, server: 127.0.0.1, port: 9, cipher: aes-128-gcm, password: y}\n")
        at = port()
        await f.apply(world.config(at=at).replace("log-level: warning", "log-level: debug"), {"选择": "好线"})
        await f.ask("config.patch", {"externalController": f"127.0.0.1:{web}", "secret": KEY})
        await f.ask("engine.start")
        await asyncio.sleep(0.5)
        slow = await asyncio.create_subprocess_exec("curl", "-s", "-o", "/dev/null", "--limit-rate", "100k", "-x", f"http://127.0.0.1:{at}", world.big)
        await asyncio.sleep(0.7)
        q = urllib.parse.quote
        probe = "url=" + q(world.small, safe="") + "&timeout=3000"
        asks = [("GET", p, None) for p in (
            "/", "/version", "/configs", "/proxies", "/proxies/" + q("选择"), "/proxies/" + q("好线"), "/proxies/" + q("没有"),
            "/proxies/DIRECT", "/proxies/GLOBAL", f"/proxies/{q('好线')}/delay?{probe}", f"/proxies/{q('坏线')}/delay?{probe}",
            "/group", "/group/" + q("选择"), "/group/" + q("好线"), f"/group/{q('自动')}/delay?{probe}", "/providers/proxies", "/providers/proxies/" + q("外面"),
            "/providers/rules", "/rules", "/connections", "/traffic", "/memory", "/logs", "/dns/query?name=here.example&type=A", "/没有")]
        asks += [("PUT", "/proxies/" + q("选择"), {"name": "坏线"}), ("PUT", "/proxies/" + q("选择"), {"name": "没有"}), ("PUT", "/proxies/" + q("好线"), {"name": "好线"}),
                 ("PUT", "/proxies/" + q("选择"), {"name": "好线"}), ("PATCH", "/configs", {"mode": "global"}), ("PATCH", "/configs", {"mode": "rule"}), ("PATCH", "/configs", {"log-level": "info"}),
                 ("PUT", "/providers/rules/" + q("名单"), None), ("POST", "/cache/fakeip/flush", None), ("POST", "/cache/dns/flush", None),
                 ("DELETE", "/connections/no-such", None), ("DELETE", "/connections", None)]
        said = {}
        for method, path, body in asks:
            if path == "/logs":  # 要有点动静才有日志
                asyncio.get_running_loop().call_later(0.5, lambda: asyncio.ensure_future(ask(web, "GET", f"/proxies/{q('坏线')}/delay?{probe}")))
                asyncio.get_running_loop().call_later(0.6, lambda: asyncio.ensure_future(asyncio.create_subprocess_exec("curl", "-s", "-m", "3", "-o", "/dev/null", "-x", f"http://127.0.0.1:{at}", world.small)))
            said[f"{method} {urllib.parse.unquote(path.split('?')[0])} {json.dumps(body, ensure_ascii=False) if body else ''}"] = await ask(web, method, path, body)
        if slow.returncode is None:
            slow.kill()
        return said


async def main(new, now):
    world = World()
    one, two = await visit(new, world), await visit(now, world)
    same = 0
    for what in one:
        (code, body), (code2, body2) = one[what], two[what]
        odd = [f"状态码 新 {code}，现在的 {code2}"] if code != code2 else []
        odd += differ(shape(body), shape(body2)) if code == code2 or body2 is not None else []
        same += not odd
        for line in odd:
            print(f"{what}：{line}")
    print(f"{len(one)} 个地址，{same} 个的样子一点不差")


if __name__ == "__main__":
    asyncio.run(main(*sys.argv[1:3]))
