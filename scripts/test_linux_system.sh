#!/bin/bash
# 在本机的虚拟机里真开虚拟网卡、真改路由来测系统层。都在容器自己的网络空间里，碰不到这台电脑。
# 用法：scripts/test_linux_system.sh [遍数]
set -euo pipefail
cd "$(dirname "$0")/.."
docker build --platform linux/arm64 -q -t mynthe-build -f scripts/build_linux.dockerfile scripts >/dev/null
common=(--rm --platform linux/arm64 --memory "${MEMORY:-4g}" --cpus "${JOBS:-3}"
  -v "$PWD:/src:ro" -v mynthe-target:/target -v mynthe-cargo:/usr/local/cargo/registry
  -e CARGO_TARGET_DIR=/target -e CARGO_BUILD_JOBS="${JOBS:-3}" -w /src)
# 先把测试编好，再关掉网络跑。
docker run "${common[@]}" mynthe-build cargo test --locked -q -p system --no-run
docker run "${common[@]}" --network none --privileged --device /dev/net/tun mynthe-build bash -c "
  set -e
  cargo test --locked --offline -q -p system
  for n in \$(seq ${1:-1}); do
    cargo test --locked --offline -q -p system --test linux_netns -- --ignored --test-threads=1
  done"
