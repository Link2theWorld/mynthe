# 用法：source scripts/env.sh 。把编译工具放进 PATH；测试用的官方服务端在 .tools/bin。
here=$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")/.." && pwd)
for chain in "$HOME"/.rustup/toolchains/1.99.0-*; do
  # 后一句给瘦身工具指路：Mac 上它找不到自己的库，瘦身会悄悄失败，程序大四分之一。
  [ -d "$chain/bin" ] && PATH="$chain/bin:$PATH" && export DYLD_FALLBACK_LIBRARY_PATH="$chain/lib" && break
done
PATH="$here/.tools/bin:$PATH"
export PATH CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-6}
