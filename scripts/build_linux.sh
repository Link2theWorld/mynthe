#!/bin/bash
# 在本机的 docker 里编 Linux 版，放到 .work/linux/mynthe。只读挂载源码，不会改到仓库。
# 编的是独立版，能当服务器用。要桌面版写 KIND=desktop。
# 默认编 x86_64；写 ARCH=arm64 编 arm64 的，放到 .work/linux/mynthe-arm64，给本机虚拟机里的整机测试用。
# 默认只用三个核、4 GB，这台电脑还要给人用。嫌慢可以写 JOBS=6 MEMORY=6g。
set -euo pipefail
cd "$(dirname "$0")/.."
docker build --platform linux/arm64 -q -t mynthe-build -f scripts/build_linux.dockerfile scripts >/dev/null
mkdir -p .work/linux
features="--features standalone"
[ "${KIND:-}" = desktop ] && features=""
target=x86_64-unknown-linux-gnu out=mynthe
[ "${ARCH:-}" = arm64 ] && target=aarch64-unknown-linux-gnu out=mynthe-arm64
docker run --rm --platform linux/arm64 --memory "${MEMORY:-4g}" --cpus "${JOBS:-3}" \
  -v "$PWD:/src:ro" -v mynthe-target:/target -v mynthe-cargo:/usr/local/cargo/registry \
  -e CARGO_TARGET_DIR=/target -e CARGO_BUILD_JOBS="${JOBS:-3}" -w /src mynthe-build \
  cargo build --release --locked -p mynthe $features --target $target
docker run --rm -v mynthe-target:/target -v "$PWD/.work/linux:/out" mynthe-build \
  cp /target/$target/release/mynthe /out/$out
file .work/linux/$out
