#!/bin/bash
# iPhone 模拟器里真的跑一遍 C 接口：e2e/phone/iphone.sh [哪一台，默认头一台]
# 先编好库：TARGETS=aarch64-apple-ios-sim scripts/build_phone.sh ios
set -euo pipefail
cd "$(dirname "$0")/../.."
sdk=$(xcrun --sdk iphonesimulator --show-sdk-path) out=$PWD/.work/phone
xcrun --sdk iphonesimulator clang -arch arm64 -mios-simulator-version-min=15.0 -isysroot "$sdk" -Wall -Wextra -Werror \
  lib/tests/c/smoke.c "$out/aarch64-apple-ios-sim/libmynthe.a" -lc++ -lresolv \
  -framework Security -framework CoreFoundation -framework SystemConfiguration -o "$out/smoke"
phone=${1:-$(xcrun simctl list devices available | grep -m1 iPhone | grep -oE '[0-9A-F-]{36}')}
home=$(mktemp -d)
trap 'rm -rf "$home"' EXIT
# `-s`：不用开机，直接在它的系统里跑。
xcrun simctl spawn -s "$phone" "$out/smoke" "$home"
