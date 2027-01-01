#!/bin/bash
# 在本机的 docker 里造出又慢又丢包的网络，几个核心对比。延迟和丢包只加在容器自己的网卡上。
# 用法：e2e/weak_net.sh <协议> [轮数] [跨洋|丢一点|丢很多 …]，`DOWN_MB`、`UP_MB` 改文件大小，`ONLY=上传` 只量一项，`EACH=1` 列出每一次
# 先要有 .work/linux/mynthe（scripts/build_linux.sh）和 .work/linux/concord（Concord 的 Linux 版）；有 .work/linux/mihomo 就一起比。
set -euo pipefail
cd "$(dirname "$0")/.."
docker build --platform linux/amd64 -q -t mynthe-weak -f e2e/weak_net.dockerfile e2e >/dev/null
exec docker run --rm --platform linux/amd64 --cap-add NET_ADMIN --network none --memory 3g --cpus 4 \
  -v "$PWD:/src:ro" -w /src/e2e -e PYTHONDONTWRITEBYTECODE=1 -e TOOLS=/src/.tools/linux \
  -e DOWN_MB -e UP_MB -e ONLY -e EACH -e MYNTHE=/src/.work/linux/mynthe -e CONCORD=/src/.work/linux/concord \
 $([ -e .work/linux/mihomo ] && printf -- "-e %s" MIHOMO=/src/.work/linux/mihomo) \
  mynthe-weak python3 weak_net.py "$@"
