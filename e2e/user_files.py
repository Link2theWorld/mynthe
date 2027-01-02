#!/usr/bin/env python3
"""核心借着管理员的权限跑，别的程序能不能骗它替自己碰系统文件。由 `user_files.sh` 在容器里跑。

核心的文件带着“以管理员身份运行”的标记，启动它的是普通用户，和装在用户电脑上时一样。
系统那边预先放好 `/系统`：里面的东西只有管理员能看、能改。
"""
import asyncio, os, pathlib, sys

from front import Front, Refused

SYSTEM = pathlib.Path("/系统")
SECRET = "proxies: [] # 只给管理员看的字"
fine = True


def check(what, good, saw=""):
    global fine
    fine &= bool(good)
    print("✓" if good else "✗", what, "" if good else saw, flush=True)


async def refused(ask, what):
    """不许成，也不许把内容说出来。"""
    try:
        check(what, False, await ask)
    except Refused as e:
        check(what, "只给管理员" not in str(e.error), e.error)


def config(extra=""):
    return f"mode: rule\nproxies:\n  - {{name: 好, type: socks5, server: 127.0.0.1, port: 9}}\n{extra}rules: ['MATCH,好']\n"


async def reading(f):
    for at in (SYSTEM / "配置.yaml", f.work / "链接.yaml"):
        if at.parent == f.work:
            at.symlink_to(SYSTEM / "配置.yaml")
        where = {"profile": {"path": str(at)}}
        issues = (await f.ask("config.validate", where))["issues"]
        check(f"查不了 {at.name}", issues and "只给管理员" not in str(issues), issues)
        await refused(f.ask("config.decrypt", where), f"读不出 {at.name}")
        await refused(f.ask("config.apply", {"source": {"whole": {"path": str(at), "selection": {}}}}), f"换不上 {at.name}")
        await refused(f.ask("ruleSet.dump", where), f"当规则集也读不出 {at.name}")
    (f.work / "名单.txt").symlink_to(SYSTEM / "名单.txt")
    await f.apply(config("rule-providers:\n  名单: {type: file, behavior: domain, format: text, path: ./名单.txt}\n"))
    sets = (await f.ask("provider.list"))["providers"]
    check("规则集也读不到", sets[0]["count"] == 0, sets)


async def writing(f):
    (f.work / "providers").mkdir(exist_ok=True)
    rules = f.work / "providers" / "rules"
    rules.symlink_to(SYSTEM / "公开", target_is_directory=True)
    await refused(f.ask("ruleSet.compile", {"name": "a1", "url": ""}), "写不进系统的文件夹")
    rules.unlink()
    rules.mkdir()
    (rules / "a1").write_text("example.org\n")
    (rules / "a1.mrs").symlink_to(SYSTEM / "公开" / "a2")
    await refused(f.ask("ruleSet.compile", {"name": "a1", "url": ""}), "不顺着链接写到别处")
    (rules / "a1.mrs").unlink()
    await f.ask("ruleSet.compile", {"name": "a1", "url": ""})
    check("写出来的是用户自己的", (rules / "a1.mrs").lstat().st_uid == os.getuid() and not (rules / "a1.mrs").is_symlink())
    check("系统的文件没有变", sorted(p.name for p in (SYSTEM / "公开").iterdir()) == ["a1", "a2"] and (SYSTEM / "公开" / "a2").read_text() == "原样\n")
    strange = [p for p in f.work.rglob("*") if p.lstat().st_uid != os.getuid()]
    check("没有留下管理员的文件", not strange, strange)


async def still_able(f):
    """碰完文件以后，该有的权限还在：开得了虚拟网卡，每条线程都换回来了。"""
    await f.apply(config("tun: {enable: true, device: myntra0, auto-route: true, auto-detect-interface: true}\n"
                         "dns: {enable: true, enhanced-mode: fake-ip, nameserver: ['udp://127.0.0.1:53'], default-nameserver: ['127.0.0.1']}\n"))
    state, more = await f.watch("engine.state")
    await f.ask("engine.start")
    while state["state"] != "running":
        state = (await asyncio.wait_for(more.get(), 10))["data"][-1]
    check("虚拟网卡照开", not state.get("faults") and pathlib.Path("/sys/class/net/myntra0").exists(), state)
    want, threads = f"{os.getuid()} 0 0 0", []
    for at in pathlib.Path(f"/proc/{f.core.pid}/task").iterdir():
        lines = (at / "status").read_text().splitlines()
        threads.append(" ".join(next(x for x in lines if x.startswith("Uid:")).split()[1:]))
    check(f"{len(threads)} 条线程的身份都对", set(threads) == {want}, set(threads))


async def main(binary):
    async with Front(binary) as f:
        await f.greet()
        await reading(f)
        await writing(f)
        await still_able(f)
    check("好好退出了", f.left == 0, f.left)
    sys.exit(not fine)


asyncio.run(main(sys.argv[1]))
