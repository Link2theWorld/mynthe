#!/bin/bash
# 用法：scripts/fetch_roots.sh <Chrome 完整版本号> <存到哪个文件夹>
set -euo pipefail
version=${1:?要写 Chrome 的完整版本号}; to=${2:?要写存到哪里}
[[ $version =~ ^[0-9]+(\.[0-9]+){3}$ ]] || { echo "版本号不对：$version"; exit 1; }
mkdir -p "$to"
base=https://chromium.googlesource.com/chromium/src/+/refs/tags/$version/net/data/ssl/chrome_root_store
for file in root_store.certs root_store.textproto additional.certs; do
  curl -fsSL --retry 3 "$base/$file?format=TEXT" | base64 -d >"$to/$file"
  echo "已取到 $file"
done
