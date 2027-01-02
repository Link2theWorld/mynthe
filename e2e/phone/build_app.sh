#!/bin/bash
# 编安卓模拟器上用的小应用，放到 .work/phone/test.apk。只用系统的工具，不用下载别的。
# 先编好库：TARGETS=x86_64-linux-android scripts/build_phone.sh android
# 要写明 ANDROID_HOME、ANDROID_NDK_HOME，PATH 里要有 javac。ABI 默认 x86_64，苹果电脑上写 arm64-v8a。
set -euo pipefail
cd "$(dirname "$0")/../.."
abi=${ABI:-x86_64}
sdk=${ANDROID_HOME:?} ndk=${ANDROID_NDK_HOME:?}
newest() { ls -d "$1"/* | sort -V | tail -1; }
tools=$(newest "$sdk/build-tools") jar=$(newest "$sdk/platforms")/android.jar
out=$PWD/.work/phone/app lib=$PWD/.work/phone/android
rm -rf "$out" && mkdir -p "$out/classes" "$out/lib/$abi"
case $abi in x86_64) triple=x86_64-linux-android ;; arm64-v8a) triple=aarch64-linux-android ;; esac
clang=$(ls "$ndk"/toolchains/llvm/prebuilt/*/bin/"${triple}"24-clang)
cp "$lib/$abi/libmynthe.so" "$out/lib/$abi/"
"$clang" -shared -fPIC -O2 -Wall -Werror -I lib -o "$out/lib/$abi/libglue.so" e2e/phone/glue.c -L "$lib/$abi" -lmynthe
javac -nowarn -source 11 -target 11 -Xlint:-options -cp "$jar" -d "$out/classes" e2e/phone/Tunnel.java
"$tools/d8" --min-api 24 --lib "$jar" --output "$out" $(find "$out/classes" -name '*.class')
"$tools/aapt2" compile --dir e2e/phone/res -o "$out/res.zip"
"$tools/aapt2" link "$out/res.zip" -o "$out/raw.apk" -I "$jar" --manifest e2e/phone/AndroidManifest.xml
(cd "$out" && zip -qr raw.apk classes.dex lib)
"$tools/zipalign" -f -p 4 "$out/raw.apk" "$out/even.apk"
# 每次现做一把测试用的钥匙，装到模拟器上以后就没用了。
keytool -genkeypair -keystore "$out/key" -storepass testing -alias a -keyalg RSA -dname CN=test -validity 30 2>/dev/null
"$tools/apksigner" sign --ks "$out/key" --ks-pass pass:testing --out .work/phone/test.apk "$out/even.apk"
echo .work/phone/test.apk
