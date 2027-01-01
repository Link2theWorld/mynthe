"""stress.py [几遍] [同时几份] [只压名字里带这个的]：把编好的测试整套反复跑，几份同时，数挂了几次。

挂了的留下全部输出，放在 .work/反复压/。
"""
import collections, concurrent.futures, json, os, pathlib, random, re, shutil, subprocess, sys, time

root = pathlib.Path(__file__).resolve().parent.parent
rounds = int(sys.argv[1]) if len(sys.argv) > 1 else 200
many = int(sys.argv[2]) if len(sys.argv) > 2 else 4
only = sys.argv[3] if len(sys.argv) > 3 else ""
# 要管理员、要真网卡的，和只量速度的，不在这里压。
SKIP = {"linux_netns", "bench", "geo_data", "real_mrs"}
out = root / ".work/反复压"
out.mkdir(parents=True, exist_ok=True)

built = subprocess.run(
    ["cargo", "test", "--all", "--no-run", "--features", "mynthe/standalone", "--message-format=json"],
    cwd=root, capture_output=True, text=True, check=True).stdout
jobs = []
for line in built.splitlines():
    said = json.loads(line)
    exe, name = said.get("executable"), said.get("target", {}).get("name", "")
    if exe and said["profile"]["test"] and name not in SKIP and only in name:
        # 留一份，压的时候别处重编也不受影响。
        copy = out / name
        shutil.copy2(exe, copy)
        jobs.append((name, copy, pathlib.Path(said["manifest_path"]).parent))


def rest():
    """刚用过的本机端口要过一阵才放出来。用得太多就先等等，不然测试会乱挂，别的程序也上不了网。"""
    while subprocess.run(["netstat", "-an", "-p", "tcp"], capture_output=True, text=True).stdout.count("TIME_WAIT") > 5000:
        time.sleep(3)


def once(job):
    (name, exe, where), n = job
    rest()
    env = {**os.environ, "RUST_BACKTRACE": "1"}
    try:
        ran = subprocess.run([exe, "-q"], cwd=where, capture_output=True, text=True, env=env, timeout=600)
        text, good = ran.stdout + ran.stderr, ran.returncode == 0
    except subprocess.TimeoutExpired as e:
        text, good = f"十分钟没跑完\n{e.stdout}", False
    if good:
        return name, None
    (out / f"{name}-{n}.txt").write_text(text)
    return name, tuple(re.findall(r"^    (\S+::\S+)$", text, re.M)) or ("没跑完",)


todo = [(job, n) for n in range(rounds) for job in jobs]
random.shuffle(todo)
ran, broke = collections.Counter(), collections.Counter()
with concurrent.futures.ThreadPoolExecutor(many) as pool:
    for done, (name, failed) in enumerate(pool.map(once, todo), 1):
        ran[name] += 1
        for test in set(failed or ()):
            broke[test] += 1
            print(f"✗ {name} {test}", flush=True)
        if done % 200 == 0:
            print(f"… {done}/{len(todo)}，挂了 {sum(broke.values())}", flush=True)
print("、".join(f"{k} {v} 遍" for k, v in sorted(ran.items())))
print("一次没挂" if not broke else "\n".join(f"✗ {v} 次 {k}" for k, v in broke.most_common()))
sys.exit(bool(broke))
