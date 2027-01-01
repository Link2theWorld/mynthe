#!/usr/bin/env python3
"""扮成 Myntra 跟核心说话：开好通道、核对口令、发请求、收主动说的。

别的脚本从这里取用 `Front`。自己跑时把问到的东西打出来：
  e2e/front.py <核心> <方法> [参数的 JSON]…
"""
import asyncio, hmac, json, os, pathlib, secrets, shutil, signal, struct, sys, tempfile

WORD = b"concord-ipc/1"


class Refused(Exception):
    """核心回了出错。`data` 里的 `kind` 是哪一种。"""

    def __init__(self, error):
        super().__init__(error.get("message"))
        self.error = error
        self.kind = (error.get("data") or {}).get("kind")


class Front:
    """一个假的 Myntra，带着它启动的核心。用 `async with`。"""

    def __init__(self, binary, *, token=None, env=None, show=False, more=()):
        self.binary, self.env, self.show, self.more = binary, env, show, more
        self.token = token or secrets.token_hex(16)  # Concord 只认 32 个小写十六进制字
        self.home = pathlib.Path(tempfile.mkdtemp(prefix="mynthe-front-", dir="/tmp"))
        self.work = self.home / "工作"
        self.work.mkdir()
        self.next, self.waiting, self.feeds, self.calls = 1, {}, {}, {}
        self.log = self.home / "核心.log"

    async def __aenter__(self):
        arrived = asyncio.get_running_loop().create_future()
        at = self.home / "s.sock"

        async def on(reader, writer):
            arrived.done() or arrived.set_result((reader, writer))
        self.server = await asyncio.start_unix_server(on, at)
        out = None if self.show else open(self.log, "wb")
        self.core = await asyncio.create_subprocess_exec(str(self.binary), str(at), *map(str, self.more), stdin=asyncio.subprocess.PIPE,
            stdout=out, stderr=out, env={**os.environ, **(self.env or {})})
        self.core.stdin.write(self.token.encode() + b"\n")
        await self.core.stdin.drain()
        self.core.stdin.close()
        try:
            self.reader, self.writer = await asyncio.wait_for(arrived, 10)
        except asyncio.TimeoutError:
            self.core.returncode is None and self.core.kill()
            raise SystemExit("核心没有连过来：" + ("" if self.show else self.log.read_text()))
        await asyncio.wait_for(self.prove(), 10)
        self.listening = asyncio.create_task(self.listen())
        return self

    async def __aexit__(self, *_):
        self.listening.cancel()
        self.writer.close()
        try:
            self.left = await asyncio.wait_for(self.core.wait(), 5)
        except asyncio.TimeoutError:
            self.left = None
            self.core.kill()
        self.server.close()
        shutil.rmtree(self.home, True)

    async def prove(self):
        """两边各自证明知道口令，口令本身不上通道。"""
        a = await self.read()
        b = secrets.token_bytes(16)

        def proof(n):
            return hmac.digest(self.token.encode(), WORD + bytes([n]) + a + b, "sha256")
        self.send(b + proof(2))
        assert await self.read() == proof(1), "核心的证明不对"

    async def read(self):
        size, = struct.unpack("<I", await self.reader.readexactly(4))
        return await self.reader.readexactly(size)

    def send(self, data):
        self.writer.write(struct.pack("<I", len(data)) + data)

    def say(self, method, params, **more):
        self.send(json.dumps({"jsonrpc": "2.0", **more, "method": method, "params": params}).encode())

    async def listen(self):
        try:
            while True:
                said = json.loads(await self.read())
                if said.get("method") == "$/event":
                    p = said["params"]
                    self.feeds.setdefault(p["sub"], asyncio.Queue()).put_nowait(p)
                    self.say("$/credit", {"sub": p["sub"], "n": 1})
                elif "id" in said:
                    self.waiting.pop(said["id"]).set_result(said)
        except (asyncio.IncompleteReadError, ConnectionError) as e:
            for w in self.waiting.values():
                w.done() or w.set_exception(ConnectionError("核心断开了"))

    async def ask(self, method, params=None, seconds=15):
        """问一句，回 `result`；核心说不行就抛 `Refused`。"""
        id, self.next = self.next, self.next + 1
        self.waiting[id] = asyncio.get_running_loop().create_future()
        self.say(method, params or {}, id=id)
        said = await asyncio.wait_for(self.waiting[id], seconds)
        if "error" in said:
            raise Refused(said["error"])
        return said["result"]

    async def watch(self, method, params=None):
        """订阅，回一开始的样子和往后收东西的队列。"""
        got = await self.ask(method, {"credit": 4, **(params or {})})
        return got.get("snapshot"), self.feeds.setdefault(got["sub"], asyncio.Queue())

    async def greet(self):
        hello = await self.ask("core.hello", {"protocol": {"min": 1, "max": 1}, "client": {"name": "Myntra", "version": "developer"}})
        able = await self.ask("core.capabilities")
        await self.ask("core.init", {"home": str(self.work)})
        return hello, able

    async def apply(self, text, selection=None, **options):
        """先查再换上，和 Myntra 一样。回 `config.apply` 的回答。"""
        at = self.work / "config.yaml"
        at.write_text(text)
        issues = (await self.ask("config.validate", {"profile": {"path": str(at)}}))["issues"]
        if issues:
            raise Refused({"message": json.dumps(issues, ensure_ascii=False), "data": {"kind": "rejected"}})
        options = {"testUrl": "https://example.com/", "skipCertVerify": False, "delayTestTimeout": 5000, "mitmCapture": False, **options}
        return await self.ask("config.apply", {"source": {"whole": {"path": str(at), "selection": selection or {}, "options": options}}})


async def main(binary, words):
    async with Front(binary) as front:
        hello, able = await front.greet()
        asks = []
        while words:
            method = words.pop(0)
            asks.append((method, json.loads(words.pop(0)) if words and words[0].startswith("{") else {}))
        told = {"core.hello": hello, "core.capabilities": able}
        for method, params in asks:
            try:
                told[method] = await front.ask(method, params)
            except Refused as e:
                told[method] = {"出错": e.error}
        print(json.dumps(told, ensure_ascii=False, indent=1))


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))
    asyncio.run(main(sys.argv[1], sys.argv[2:]))
