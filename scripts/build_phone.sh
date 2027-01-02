#!/bin/bash
# 编手机上用的库。
#   scripts/build_phone.sh ios      放到 .work/phone/Mynthe.xcframework，要装了 Xcode 的 Mac
#   scripts/build_phone.sh android  放到 .work/phone/android/<架构>/libmynthe.so，要写 ANDROID_NDK_HOME
# 先装好编译目标：rustup target add aarch64-apple-ios aarch64-apple-ios-sim
#                 rustup target add aarch64-linux-android x86_64-linux-android armv7-linux-androideabi
# 只想编几种，用 TARGETS="aarch64-linux-android" 写明。
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/env.sh
target_dir=${CARGO_TARGET_DIR:-$PWD/target}
out=$PWD/.work/phone
mkdir -p "$out"
# 对外只有这几个名字。别的全藏起来：同一个程序里可能还有别人的加密库和内存分配器。
names=(mynthe_open mynthe_tell mynthe_feed mynthe_close)

ios() {
  export IPHONEOS_DEPLOYMENT_TARGET=15.0
  local headers=$out/headers args=()
  rm -rf "$out/Mynthe.xcframework" "$headers"
  mkdir -p "$headers"
  cp lib/mynthe.h "$headers/"
  printf 'module Mynthe {\n  header "mynthe.h"\n  export *\n}\n' >"$headers/module.modulemap"
  printf '_%s\n' "${names[@]}" >"$out/names.txt"
  for target in ${TARGETS:-aarch64-apple-ios aarch64-apple-ios-sim}; do
    cargo rustc --release --locked --quiet -p mynthe-lib --lib --crate-type staticlib --target "$target"
    local sdk=iphoneos platform=ios dir=$out/$target
    [[ $target == *-sim || $target == x86_64-* ]] && sdk=iphonesimulator platform=ios-simulator
    local arch=${target%%-*}
    [ "$arch" = aarch64 ] && arch=arm64
    rm -rf "$dir"
    mkdir -p "$dir"
    # 先并成一个，再把不对外的名字都变成自己用的。
    xcrun --sdk $sdk ld -r -arch "$arch" -platform_version $platform 15.0 "$(xcrun --sdk $sdk --show-sdk-version)" \
      -force_load "$target_dir/$target/release/libmynthe.a" \
      -exported_symbols_list "$out/names.txt" -o "$dir/mynthe.o"
    xcrun libtool -static -o "$dir/libmynthe.a" "$dir/mynthe.o"
    rm "$dir/mynthe.o"
    args+=(-library "$dir/libmynthe.a" -headers "$headers")
  done
  xcodebuild -create-xcframework "${args[@]}" -output "$out/Mynthe.xcframework" >/dev/null
  echo "$out/Mynthe.xcframework"
}

android() {
  local ndk=${ANDROID_NDK_HOME:?要写明 NDK 在哪里}
  local host tools target abi
  host=$(uname -s | tr '[:upper:]' '[:lower:]')-x86_64
  tools=$ndk/toolchains/llvm/prebuilt/$host/bin
  { echo '{ global:'; printf '%s;\n' "${names[@]}"; echo 'local: *; };'; } >"$out/names.map"
  for target in ${TARGETS:-aarch64-linux-android x86_64-linux-android armv7-linux-androideabi}; do
    case $target in
      aarch64-*) abi=arm64-v8a ;;
      x86_64-*) abi=x86_64 ;;
      armv7-*) abi=armeabi-v7a ;;
    esac
    local clang=$tools/${target/armv7-/armv7a-}24-clang aim=${target/armv7-/armv7a-}24
    local low=${target//-/_} up
    up=$(tr '[:lower:]' '[:upper:]' <<<"$low")
    # 加密库要配置两遍，编译器写得和 NDK 自己记的不一样，第二遍就忘了是在编安卓。
    export "CC_$low=$tools/clang" "CXX_$low=$tools/clang++" "CFLAGS_$low=--target=$aim" "CXXFLAGS_$low=--target=$aim"
    export "AR_$low=$tools/llvm-ar" "CARGO_TARGET_${up}_LINKER=$clang"
    # 新的 NDK 不认没写系统版本的架构名，生成接口的那一步也要写明。
    export "BINDGEN_EXTRA_CLANG_ARGS_$low=--target=$aim"
    cargo rustc --release --locked --quiet -p mynthe-lib --lib --crate-type staticlib --target "$target"
    mkdir -p "$out/android/$abi"
    local so=$out/android/$abi/libmynthe.so
    # 自己来连：有的零件会多露出名字，交给 cargo 连藏不住。16 KB 内存页的手机也要装得上。
    "$clang" -shared -o "$so" -Wl,-soname,libmynthe.so -Wl,-z,max-page-size=16384 -Wl,--gc-sections -Wl,--strip-all \
      -Wl,--version-script="$out/names.map" $(printf -- '-Wl,-u,%s ' "${names[@]}") \
      "$target_dir/$target/release/libmynthe.a" -lc++_static -lc++abi -ldl -lm
    # 只许借每台手机上都有的，对外也只许有那几个名字。
    local lent shown
    lent=$("$tools/llvm-readelf" -d "$so" | sed -n 's/.*NEEDED.*\[\(.*\)\]/\1/p' | grep -vE '^lib(c|m|dl|log)\.so$' || true)
    shown=$("$tools/llvm-nm" -D --defined-only "$so" | awk '{print $NF}' | sort | xargs)
    [ -z "$lent" ] || { echo "$abi 还要借 $lent"; exit 1; }
    [ "$shown" = "$(printf '%s\n' "${names[@]}" | sort | xargs)" ] || { echo "$abi 多露出了名字：$shown"; exit 1; }
  done
  cp lib/mynthe.h "$out/android/"
  echo "$out/android"
}

case ${1:-} in
  ios | android) "$1" ;;
  *) sed -n 2,7p "$0"; exit 2 ;;
esac
