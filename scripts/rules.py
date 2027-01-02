#!/usr/bin/env python3
"""编译器查不出来的规矩：文件长短、Chrome 版本号、往外建连接、分块的方向、放开禁令的地方。"""
import pathlib, re, sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
MAX_LINES = 600
# 箭头只能往下：每一块只许用这里写的块。
LAYERS = {
    "model": set(),
    "pool": set(),
    "hello": {"model", "pool"},
    "stack": {"model", "pool"},
    "system": {"stack", "model", "pool"},
    "web": {"hello", "model", "pool"},
    "three": {"hello"},
    "line": {"three", "stack", "hello", "model", "pool"},
    "intake": {"stack", "hello", "model", "pool"},
    "names": {"three", "web", "hello", "model", "pool"},
    "route": {"model"},
    "serve": {"line", "stack", "hello", "model", "pool"},
    "mesh": {"line", "stack", "hello", "model", "pool"},
    "peek": {"hello", "model"},
    "import": {"model"},
    "run": {"three", "system", "stack", "route", "names", "web", "line", "intake", "serve", "mesh", "peek", "hello", "model", "pool"},
    "control": {"run", "import", "hello", "model"},
    "myntra": {"control", "run", "route", "import", "web", "hello", "model"},
    "app": {"myntra", "control", "run", "import", "hello", "model"},
    "lib": {"myntra", "control", "run", "hello", "model"},
    "tools/hello-check": {"hello"},
}
# 只有拨号口能往外建连接。
DIALS = re.compile(r"TcpStream::connect|TcpSocket::|UdpSocket::bind|UdpSocket::from_std|Socket::new\(|net::lookup_host|ToSocketAddrs")
# ports.rs、udp.rs 里开的是等别人来连的口子，pings.rs 里的只听 ping、回给来问的那台设备，都不往外连。
DIAL_HERE = {
    "crates/run/src/dial.rs", "crates/run/src/ports.rs", "crates/run/src/udp.rs",
    "crates/system/src/tproxy/pings.rs",
}
# 放开“不许崩溃”“不许 unsafe”的地方要在这里登记，并在文件里写明理由。
ALLOWED = {
    "crates/hello/build.rs": {"clippy::unwrap_used", "clippy::expect_used"},
    "crates/hello/src/browser.rs": {"unsafe_code"},
    "crates/line/src/hy2/tls.rs": {"deprecated"},
    "crates/system/src/net/linux.rs": {"unsafe_code"},
    "crates/system/src/net/mac.rs": {"unsafe_code"},
    "lib/src/ffi.rs": {"unsafe_code"},
    # 量内存的台子，不进成品。
    "lib/examples/memory/mac.rs": {"unsafe_code", "clippy::unwrap_used", "clippy::expect_used", "clippy::indexing_slicing", "clippy::print_stdout"},
    "crates/system/src/net/unix.rs": {"unsafe_code"},
    "crates/system/src/net/windows.rs": {"unsafe_code"},
    "crates/system/src/mac_store.rs": {"unsafe_code"},
    "crates/system/src/speech.rs": {"unsafe_code"},
    "crates/system/src/user/mod.rs": {"unsafe_code"},
    "crates/system/src/who/linux.rs": {"unsafe_code"},
    "crates/system/src/who/mac.rs": {"unsafe_code"},
    "crates/system/src/who/windows.rs": {"unsafe_code"},
    "tools/hello-check/src/main.rs": {"clippy::expect_used"},
}
bad = []


def is_test(path, text, at):
    """测试代码不受限：单独的测试文件，或者文件末尾的测试模块。"""
    name = path.name
    if name in {"tests.rs", "units.rs", "testing.rs"} or "tests" in path.parts:
        return True
    mark = text.find("#[cfg(test)]\nmod tests {")
    return 0 <= mark < at


versions = set()
for data in (ROOT / "hello").glob("*.toml"):
    versions.add(re.search(r"-(\d+)$", data.stem).group(1))
number = re.compile(r"\b(" + "|".join(versions) + r")\b|Chrome/\d")

sources = [p for top in ("crates", "app", "lib", "tools") for p in (ROOT / top).rglob("*.rs")]
for path in sources:
    name, text = str(path.relative_to(ROOT)), path.read_text()
    lines = text.count("\n")
    if lines > MAX_LINES:
        bad.append(f"{name} 有 {lines} 行，超过 {MAX_LINES} 行")
    for found in number.finditer(text):
        bad.append(f"{name} 里写了浏览器版本号 {found.group()}，只许写在 hello/ 的数据文件里")
    if name not in DIAL_HERE and not name.startswith("tools/"):
        for found in DIALS.finditer(text):
            around = text[found.start():found.start() + 80]
            if not is_test(path, text, found.start()) and "Ipv4Addr::LOCALHOST" not in around:
                bad.append(f"{name} 自己建了连接（{found.group()}），只许走 run 的拨号口")
    for found in re.finditer(r"#!?\[(?:allow|expect)\(([^)]*)\)", text):
        if is_test(path, text, found.start()):
            continue
        for lint in re.split(r"[,\s]+", found.group(1).split("reason")[0]):
            risky = lint == "unsafe_code" or lint.startswith("clippy::")
            if risky and lint not in ALLOWED.get(name, set()):
                bad.append(f"{name} 放开了 {lint}，没有登记")

for block, may in LAYERS.items():
    folder = ROOT / ("crates/" + block if (ROOT / "crates" / block).exists() else block)
    text = (folder / "Cargo.toml").read_text().split("[dev-dependencies]")[0]
    uses = {b for b in LAYERS if re.search(rf"^{b}(\.workspace)? *=", text, re.M)}
    for extra in uses - may:
        bad.append(f"{block} 用了 {extra}，方向反了")

# 有乱数据入口的块都要在总程序里登记。
known = (ROOT / "fuzz/fuzz_targets/any.rs").read_text()
for path in sources:
    if re.search(r"^pub const FUZZ\b", path.read_text(), re.M):
        words = path.relative_to(ROOT / "crates").parts
        block = words[0] + ("::tun" if "tun" in words else "")
        # 线路和服务端按 KINDS 登记。
        if f"{block}::FUZZ" not in known and f"{block}::KINDS" not in known:
            bad.append(f"{block} 的乱数据入口没有在 fuzz/fuzz_targets/any.rs 里登记")

for line in sorted(set(bad)):
    print("✗", line)
if not bad:
    total = sum(p.read_text().count("\n") for p in sources)
    print(f"✓ 规矩：{len(sources)} 个文件、{total} 行，都合规")
sys.exit(1 if bad else 0)
