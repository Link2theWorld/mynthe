#!/bin/bash
# 同一份订阅、同一批目标，看 Mynthe、Concord、mihomo 各把连接送到哪里。
# 在本机的 docker 里跑，没有网络：任何地址都落到容器自己身上，“直连”也出不去。
# 用法：e2e/routes.sh [几份订阅] [从第几号开始] [每份几个目标]
# 先要有 .work/linux/{mynthe,concord,mihomo}。后两个是官方编好的程序，只拿来跑。
set -euo pipefail
cd "$(dirname "$0")/.."
docker build --platform linux/amd64 -q -t mynthe-weak -f e2e/weak_net.dockerfile e2e >/dev/null
exec docker run --rm --platform linux/amd64 --cap-add NET_ADMIN --network none --memory 2g --cpus 3 \
  -v "$PWD:/src:ro" -w /src/e2e -e PYTHONDONTWRITEBYTECODE=1 -e TOOLS=/src/.tools/linux -e SHOW \
  -e LINUX=/src/.work/linux mynthe-weak python3 routes.py "$@"
