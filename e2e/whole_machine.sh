#!/bin/bash
# 整机漏网测试：在本机的虚拟机里真的接管一台“电脑”的全部联网，抓包看有没有绕过去的。
# 两台“电脑”都是容器里的网络空间，没有外网，碰不到这台 Mac。
# 用法：e2e/whole_machine.sh [每一段跑几秒]          接管一台电脑
#       WHAT=router e2e/whole_machine.sh [几秒]      当软路由
#       WHAT=takes e2e/whole_machine.sh              当软路由，每一种线路都走一遍（ONLY=hy2,naive 只试这几种）
#       WHAT=mesh e2e/whole_machine.sh [几秒]        几台设备在不同的路由器后面组网
#       WHAT=switch_net e2e/whole_machine.sh [几轮]      旧连接忽然断路，多久换上新的（和 Concord 一起量，有 .work/linux/mihomo 就再加上它）
# 先要有 .work/linux/mynthe-arm64（ARCH=arm64 scripts/build_linux.sh）和 .tools/linux/xray。
# 和 Concord 一起量时，它是 x86 的：要把 x86 的系统库放在 .work/x86（从任何一台 x86 的 Linux 拷）。
# 用的镜像由 whole_machine.dockerfile 编；想用别的写 IMAGE=。
set -euo pipefail
cd "$(dirname "$0")/.."
x86=(); [ -d .work/x86 ] && x86=(-v "$PWD/.work/x86:/lib64:ro" -v "$PWD/.work/x86:/lib/x86_64-linux-gnu:ro")
mihomo=""; [ -e .work/linux/mihomo ] && mihomo=/src/.work/linux/mihomo
image=${IMAGE:-mynthe-machine}
[ -n "${IMAGE:-}" ] || docker build --platform linux/arm64 -q -t "$image" -f e2e/whole_machine.dockerfile e2e >/dev/null
exec docker run --rm --platform linux/arm64 --privileged --device /dev/net/tun --network none --memory 2g --cpus 3 \
  ${x86[@]+"${x86[@]}"} -v "$PWD:/src:ro" -w /src/e2e -e PYTHONDONTWRITEBYTECODE=1 -e TOOLS=/src/.tools/linux \
  -e CORE="/src/.work/linux/${CORE:-mynthe-arm64}" -e SHOW -e ONLY -e CUT=1 -e MYNTHE="/src/.work/linux/${CORE:-mynthe-arm64}" -e CONCORD=/src/.work/linux/concord -e MIHOMO="$mihomo" --entrypoint python3 \
  "$image" "${WHAT:-whole_machine}.py" "$@"
