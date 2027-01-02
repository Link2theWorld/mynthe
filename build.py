#!/usr/bin/env python3
"""Writes index.html, zh/index.html and sitemap.xml from the texts below. Usage: build.py <date>"""
import html, json, math, pathlib, sys

BASE = "https://link2theworld.github.io/mynthe/"
REPO = "https://github.com/Link2theWorld/mynthe"
VERSION = "0.1.1"
here = pathlib.Path(__file__).resolve().parent

EN = dict(
    lang="en", path="", root="", other=("zh/", "zh-Hans", "普通话"), chart="", guide=REPO + "/blob/main/standalone/GUIDE.md",
    title="Mynthe: a network proxy core written in Rust",
    card=("Mynthe: network debugging tool", "Written in Rust, for Linux, macOS and Windows.", "share.png"),
    desc="Mynthe is a network proxy core in Rust for VLESS REALITY, Hysteria 2, NaiveProxy, Shadowsocks and WireGuard. It reads Clash configurations, works as client, server or router, and refuses what no rule covers.",
    h1="Every connection needs a rule",
    lede="Mynthe is a network proxy core written in Rust. It sends each connection where your rules say, and refuses whatever no rule covers.",
    pick="Choose a destination", list="Rules, tried from top to bottom",
    dest=["192.168.1.20", "git.example.com", "video.example.net", "unknown.example.org"],
    leaves=[("Home network", "Goes direct"), ("git.example.com", "Through WireGuard"), ("Anything in example.net", "Through the fastest line")],
    end=("No rule covers it", "Refused"),
    says=["{d} is on the home network. The first rule takes it, and it goes direct.",
          "{d} passes the first rule. The second one takes it and sends it through WireGuard.",
          "{d} passes two rules. The third one takes it and sends it through the fastest line.",
          "No rule covers {d}, so Mynthe refuses the connection. It does not fall back to a direct one."],
    speaks="What it speaks", th=["Protocol", "Connects out", "Accepts users"], yes="Yes", no="No",
    protos=[("VLESS with REALITY", 1, 1), ("Hysteria 2", 1, 1), ("NaiveProxy", 1, 1), ("Shadowsocks 2022", 1, 1),
            ("Shadowsocks, older ciphers", 1, 0), ("VMess", 1, 0), ("Trojan", 1, 0), ("WireGuard", 1, 0), ("2Simple", 1, 0)],
    speaks_p="Programs on the same computer reach it through HTTP, SOCKS5 or a virtual network card. On Linux it also accepts transparent proxy traffic.",
    jobs="Where it works",
    rows=[("In a desktop app", "The app starts Mynthe and controls it over a local socket. It is being built for Myntra."),
          ("On your server", "Your own devices connect with VLESS, Hysteria 2, NaiveProxy or Shadowsocks. Visitors cannot reach the server itself or its local network unless you allow it."),
          ("On a home router", "Phones and TVs need no software. If Mynthe stops, they lose the connection instead of going direct."),
          ("Between your devices", "A WireGuard mesh connects them like one local network. When two devices cannot connect directly, your own server relays the traffic and cannot read it.")],
    measured="Compared with Concord and mihomo",
    measured_p="The charts include the results where Mynthe is not the lowest. Versions, hardware and the steps to repeat the test are in the repository.",
    measured_a="Repeat the test", alt="Nine bar charts comparing Mynthe, Concord and mihomo, in that order. Memory at start (MB, VLESS): 11.7, 21.8, 47.1. Memory, 1,000 idle connections (MB, VLESS): 23.6, 38.4, 157. Peak memory, 8 downloads (MB, VLESS): 14.3, 26.1, 50.4. CPU, 8 downloads at once (CPU seconds, VLESS): 0.23, 0.50, 0.27. CPU, 8 downloads at once (CPU seconds, Hysteria 2): 8.8, 9.5, 10.5. CPU, 500 small requests (CPU seconds, VLESS): 0.24, 0.21, 0.43. Time, 8 downloads at once (seconds, VLESS): 1.85, 1.98, 1.84. Time to recover from a dead line (seconds, Hysteria 2): 2.5, 30.0, 30.0. Time, 5 MB upload, 3% packet loss (seconds, WireGuard): 2.6, 15.0, 80.7.",
    start="Start with a Clash configuration", start_p="Download the program for your system, then turn an existing configuration into a Mynthe plan and run it.",
    cmds=["mynthe convert config.yaml plan", "mynthe run plan/plan.toml"], copy="Copy", done="Copied",
    get="Download Mynthe " + VERSION, more="Read the setup guide",
    limits="What to know first",
    limits_p=["Nobody outside the project has audited it.",
              "TUIC, AnyTLS, SSR and Snell are not supported. Lines that use them are skipped and named, and the rest of the configuration still works."],
    faq="Questions",
    qa=[("Is Mynthe open source?", "The source is public, but the license is not an open source license. MINTNC-1.0 lets people and eligible companies use, change and sell it. It excludes the state bodies and companies listed in the license."),
        ("Does it contain code from mihomo, sing-box or Xray?", "No. It was written from public protocol documents and tested against the official programs."),
        ("Can I keep my Clash dashboard?", "Yes. Dashboards such as yacd and zashboard connect to its web interface. It is off until you turn it on, and it needs a password."),
        ("Where does the name come from?", "Minthe is the nymph in Greek myth who became the mint plant.")],
    links=[("Source code", REPO), ("Discussions", REPO + "/discussions"), ("MINTNC-1.0 license", "https://link2theworld.github.io/mintnc/"), ("Myntra", "https://github.com/Link2theWorld/Myntra")],
)
ZH = dict(
    lang="zh-Hans", path="zh/", root="../", other=("../", "en", "English"), chart="-zh", guide=REPO + "/blob/main/standalone/GUIDE_zh.md",
    title="Mynthe：用 Rust 写的网络代理核心",
    card=("Mynthe：网络调试工具", "用 Rust 写的，Linux、macOS 和 Windows 都能用。", "share-zh.png"),
    desc="Mynthe 是用 Rust 写的网络代理核心，支持 VLESS REALITY、Hysteria 2、NaiveProxy、Shadowsocks 和 WireGuard，能读 Clash 配置，可以当客户端、服务器和软路由。没写规则的连接一律拒绝。",
    h1='<span class="keep">每条连接，</span><span class="keep">都要有规则</span>',
    lede="Mynthe 是用 Rust 写的网络代理核心。每条连接去哪里，照你写的规则走；没写到的，一律拒绝。",
    pick="选一个要去的地方", list="规则，从上往下看",
    dest=["192.168.1.20", "git.example.com", "video.example.net", "unknown.example.org"],
    leaves=[("家里的网络", "直接连"), ("git.example.com", "走 WireGuard"), ("example.net 下面的全部", "走最快的线路")],
    end=("没有规则写到它", "拒绝"),
    says=["{d} 在家里的网络。第一条规则对上了，直接连。",
          "{d} 对不上第一条，第二条对上了，走 WireGuard。",
          "{d} 前两条都对不上，第三条对上了，走最快的线路。",
          "没有规则写到 {d}，Mynthe 拒绝这条连接，不会改成直接连。"],
    speaks="支持哪些协议", th=["协议", "连出去", "给别人连"], yes="支持", no="不支持",
    protos=[("VLESS（带 REALITY）", 1, 1), ("Hysteria 2", 1, 1), ("NaiveProxy", 1, 1), ("Shadowsocks 2022", 1, 1),
            ("Shadowsocks 旧的加密方式", 1, 0), ("VMess", 1, 0), ("Trojan", 1, 0), ("WireGuard", 1, 0), ("2Simple", 1, 0)],
    speaks_p="本机的软件可以走 HTTP、SOCKS5 或者虚拟网卡进来。Linux 上还能当透明代理。",
    jobs="用在哪里",
    rows=[("放在电脑软件里", "软件启动 Mynthe，用本机的通道控制它。它是为 Myntra 做的。"),
          ("放在服务器上", "你自己的设备用 VLESS、Hysteria 2、NaiveProxy 或 Shadowsocks 连上来。不特别允许，访客碰不到服务器自己和它的内网。"),
          ("放在家里的软路由上", "手机、电视不用装软件。Mynthe 停了，它们只会断网，不会变成直接连。"),
          ("把几台设备连成内网", "用 WireGuard 组网，像在同一个局域网里。两台不能直接连的，由你自己的服务器转，服务器看不到内容。")],
    measured="和 Concord、mihomo 对比",
    measured_p="Mynthe 不是最低的项目也画在里面。版本、机器和重做一遍的步骤都在仓库里。",
    measured_a="自己重做一遍", alt="九格柱状图，依次是 Mynthe、Concord、mihomo。刚启动时的内存（兆，VLESS）：11.7、21.8、47.1。一千条空闲连接的内存（兆，VLESS）：23.6、38.4、157。八个同时下载的最高内存（兆，VLESS）：14.3、26.1、50.4。八个同时下载的处理器（处理器用时，秒，VLESS）：0.23、0.50、0.27。八个同时下载的处理器（处理器用时，秒，Hysteria 2）：8.8、9.5、10.5。五百个小请求的处理器（处理器用时，秒，VLESS）：0.24、0.21、0.43。八个同时下载的用时（秒，VLESS）：1.85、1.98、1.84。线路忽然断了，多久恢复（秒，Hysteria 2）：2.5、30.0、30.0。丢包 3% 时上传 5 兆的用时（秒，WireGuard）：2.6、15.0、80.7。",
    start="从 Clash 配置开始", start_p="先下载你的系统用的程序，再把现有的配置转成 Mynthe 的计划，然后运行。",
    cmds=["mynthe convert config.yaml plan", "mynthe run plan/plan.toml"], copy="复制", done="已复制",
    get="下载 Mynthe " + VERSION, more="看使用说明",
    limits="先知道这些",
    limits_p=["还没有外面的人做过安全审计。",
              "不支持 TUIC、AnyTLS、SSR 和 Snell。配置里有这些线路时会跳过，并告诉你是哪几条，其余的照常用。"],
    faq="常见问题",
    qa=[("Mynthe 是开源的吗？", "源码是公开的，但用的不是开源许可。MINTNC-1.0 允许个人和符合条件的公司使用、修改、出售，许可里列出的政府机构和公司不能用。"),
        ("里面有 mihomo、sing-box 或 Xray 的代码吗？", "没有。照公开的协议说明写成，再和官方程序对着测。"),
        ("原来的 Clash 面板还能用吗？", "能。yacd、zashboard 这类面板可以连它的网页接口。接口默认关着，打开时必须设口令。"),
        ("名字是什么意思？", "Minthe 是希腊神话里的仙女，后来变成了薄荷。")],
    links=[("源代码", REPO), ("讨论区", REPO + "/discussions"), ("MINTNC-1.0 许可", "https://link2theworld.github.io/mintnc/"), ("Myntra", "https://github.com/Link2theWorld/Myntra")],
)


def leaf(mirror):
    """A toothed mint leaf, 340 by 128, stalk on the left. Mirrored for the left side of the stem."""
    L, H, n = 340, 128, 10
    width = lambda t: 60 * math.sin(math.pi * min(t, 1) ** .82) ** .62
    x = lambda t: (L - (16 + t * 322)) if mirror else 16 + t * 322
    at = lambda t, s, k=1: f"{x(t):.1f} {H / 2 + s * width(t) * k:.1f}"
    body = f"M{x(0):.1f} 64"
    for s, teeth in ((-1, range(n)), (1, range(n - 1, -1, -1))):
        for i in teeth:
            a, b, c = i / n, (i + .72) / n, (i + 1) / n
            body += (f"Q{at((a + b) / 2, s, 1.06)} {at(b, s, 1.03)}L{at(c, s, .93)}" if s < 0
                     else f"L{at(b, s, 1.03)}Q{at((a + b) / 2, s, 1.06)} {at(a, s, .93)}")
    body += "Z"
    veins = f"M{x(-.05):.0f} 64H{x(.97):.0f}"
    for i in range(1, 6):
        t = i / 6.4
        for s in (-1, 1):
            veins += f"M{x(t):.0f} 64L{x(t + .1):.0f} {64 + s * width(t + .1) * .8:.0f}"
    return f'<svg viewBox="0 0 {L} {H}" aria-hidden="true"><path class="blade" d="{body}"/><path class="veins" d="{veins}"/></svg>'


def page(t):
    e, r, url = html.escape, t["root"], BASE + t["path"]
    ld = {"@context": "https://schema.org", "@type": "SoftwareApplication", "name": "Mynthe", "description": t["desc"], "url": url,
          "applicationCategory": "UtilitiesApplication", "operatingSystem": "Linux, macOS, Windows", "softwareVersion": VERSION,
          "downloadUrl": REPO + "/releases", "license": "https://link2theworld.github.io/mintnc/", "inLanguage": t["lang"], "sameAs": REPO,
          "offers": {"@type": "Offer", "price": "0", "priceCurrency": "USD"}}
    leaves = "\n".join(f'      <li class="leaf {"left" if i % 2 else "right"}{" on" if i == 1 else ""}">{leaf(i % 2)}<div><b>{e(a)}</b><span>{e(b)}</span></div></li>'
                       for i, (a, b) in enumerate(t["leaves"]))
    dests = "\n".join(f'      <button type="button" aria-pressed="{"true" if i == 1 else "false"}" data-says="{e(t["says"][i].format(d=d))}">{e(d)}</button>' for i, d in enumerate(t["dest"]))
    mark = lambda ok: f'<td class="{"yes" if ok else "no"}">{t["yes"] if ok else t["no"]}</td>'
    measured = f'''  <section>
  <h2>{e(t["measured"])}</h2>
  <p>{e(t["measured_p"])} <a href="{REPO}/tree/main/e2e">{e(t["measured_a"])}</a></p>
  <picture><source media="(prefers-color-scheme: dark)" srcset="{r}compare{t["chart"]}-dark.svg"><img src="{r}compare{t["chart"]}-light.svg" alt="{e(t["alt"])}" loading="lazy" width="1200" height="1156"></picture>
  </section>
''' if (here / f"compare{t['chart']}-light.svg").exists() else ""
    return f'''<!doctype html>
<html lang="{t["lang"]}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{e(t["title"])}</title>
<meta name="description" content="{e(t["desc"])}">
<link rel="canonical" href="{url}">
<link rel="alternate" hreflang="en" href="{BASE}">
<link rel="alternate" hreflang="zh-Hans" href="{BASE}zh/">
<link rel="alternate" hreflang="x-default" href="{BASE}">
<link rel="icon" href="{r}favicon.svg" type="image/svg+xml">
<link rel="stylesheet" href="{r}style.css">
<meta property="og:type" content="website">
<meta property="og:site_name" content="Mynthe">
<meta property="og:title" content="{e(t["card"][0])}">
<meta property="og:description" content="{e(t["card"][1])}">
<meta property="og:url" content="{url}">
<meta property="og:image" content="{BASE}{t["card"][2]}">
<meta property="og:image:width" content="1280">
<meta property="og:image:height" content="640">
<meta name="twitter:card" content="summary_large_image">
<script type="application/ld+json">{json.dumps(ld, ensure_ascii=False)}</script>
</head>
<body>
<header class="wrap top">
  <a class="name" href="./">Mynthe</a>
  <nav><a href="{REPO}">GitHub</a><a href="{t["other"][0]}" hreflang="{t["other"][1]}" lang="{t["other"][1]}">{t["other"][2]}</a></nav>
</header>
<main class="wrap">
  <div class="hero">
    <div class="say">
      <h1>{t["h1"]}</h1>
      <p class="lede">{e(t["lede"])}</p>
      <p class="pick" id="pick">{e(t["pick"])}</p>
      <div class="dest" role="group" aria-labelledby="pick">
{dests}
      </div>
      <p class="result" id="result" aria-live="polite">{e(t["says"][1].format(d=t["dest"][1]))}</p>
    </div>
    <ol class="sprig" id="sprig" aria-label="{e(t["list"])}">
{leaves}
      <li class="end"><div><b>{e(t["end"][0])}</b><span>{e(t["end"][1])}</span></div></li>
    </ol>
  </div>

  <section>
  <h2>{e(t["start"])}</h2>
  <p>{e(t["start_p"])}</p>
  <div class="cmd"><pre tabindex="0"><code id="command">{chr(10).join(t["cmds"])}</code></pre><button id="copy" type="button" data-done="{t["done"]}" hidden>{t["copy"]}</button></div>
  <p class="go"><a class="button" href="{REPO}/releases/latest">{e(t["get"])}</a><a href="{t["guide"]}">{e(t["more"])}</a></p>
  </section>

  <section>
  <h2>{e(t["speaks"])}</h2>
  <table>
    <thead><tr>{"".join(f'<th scope="col">{e(x)}</th>' for x in t["th"])}</tr></thead>
    <tbody>
{chr(10).join(f'      <tr><th scope="row">{e(n)}</th>{mark(o)}{mark(i)}</tr>' for n, o, i in t["protos"])}
    </tbody>
  </table>
  <p>{e(t["speaks_p"])}</p>
  </section>

  <section>
  <h2>{e(t["jobs"])}</h2>
  <dl>
{chr(10).join(f"    <dt>{e(a)}</dt><dd>{e(b)}</dd>" for a, b in t["rows"])}
  </dl>
  </section>

{measured}
  <section>
  <h2>{e(t["limits"])}</h2>
{chr(10).join(f"  <p>{e(x)}</p>" for x in t["limits_p"])}
  </section>

  <section class="qa">
  <h2>{e(t["faq"])}</h2>
{chr(10).join(f"  <h3>{e(q)}</h3>{chr(10)}  <p>{e(a)}</p>" for q, a in t["qa"])}
  </section>
</main>
<footer class="wrap"><p>{"".join(f'<a href="{u}">{e(a)}</a>' for a, u in t["links"])}</p></footer>
<script src="{r}sprig.js"></script>
</body>
</html>
'''


for t in (EN, ZH):
    (here / t["path"] / "index.html").write_text(page(t), encoding="utf-8")
alt = "".join(f'<xhtml:link rel="alternate" hreflang="{l}" href="{BASE}{p}"/>' for l, p in (("en", ""), ("zh-Hans", "zh/"), ("x-default", "")))
(here / "sitemap.xml").write_text('<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" xmlns:xhtml="http://www.w3.org/1999/xhtml">\n'
    + "".join(f"<url><loc>{BASE}{p}</loc><lastmod>{sys.argv[1]}</lastmod>{alt}</url>\n" for p in ("", "zh/")) + "</urlset>\n", encoding="utf-8")
