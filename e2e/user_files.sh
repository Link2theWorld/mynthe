#!/bin/bash
# 在容器里真以“普通用户启动、管理员权限运行”的样子跑核心，看它会不会被骗去碰系统文件。
# 先用 `ARCH=arm64 scripts/build_linux.sh` 编好。
set -euo pipefail
cd "$(dirname "$0")/.."
docker build --platform linux/arm64 -q -t mynthe-weak -f e2e/weak_net.dockerfile e2e >/dev/null
docker run --rm -i --platform linux/arm64 --network none --cap-add NET_ADMIN --device /dev/net/tun \
  -v "$PWD:/src:ro" mynthe-weak bash -s <<'IN'
set -eu
install -o root -m 4755 /src/.work/linux/mynthe-arm64 /usr/local/bin/mynthe
mkdir -p /系统/公开
echo 'proxies: [] # 只给管理员看的字' > /系统/配置.yaml
printf 'only.example\nadmin.example\n' > /系统/名单.txt
printf 'example.net\n' > /系统/公开/a1
echo 原样 > /系统/公开/a2
chmod 600 /系统/配置.yaml /系统/名单.txt
useradd -m mint
exec setpriv --reuid mint --regid mint --init-groups env HOME=/home/mint PYTHONDONTWRITEBYTECODE=1 \
  python3 /src/e2e/user_files.py /usr/local/bin/mynthe
IN
