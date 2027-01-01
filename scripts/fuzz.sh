#!/bin/bash
# 乱数据测试。用法：
#   scripts/fuzz.sh <秒数> [入口名 …]     不写入口名就全测；同时跑 JOBS 个（默认 3）
# 找到的崩溃样本在 .work/fuzz/<入口名>/crash-*，每个入口的结果写在 .work/fuzz/<入口名>.log
set -uo pipefail
cd "$(dirname "$0")/.."
source scripts/env.sh
seconds=${1:?要写跑多少秒}; shift
out=$PWD/.work/fuzz; mkdir -p "$out"
export RUSTC_BOOTSTRAP=1 # 插桩选项只在开发版编译器里开放，用这个变量让稳定版也接受
# boringtun 还会顺带编一份动态库，里面的插桩符号要等主程序来补，Mac 上得明说。
[ "$(uname)" = Darwin ] && export RUSTFLAGS="-Clink-arg=-Wl,-undefined,dynamic_lookup"
(cd fuzz && cargo fuzz build --fuzz-dir . -s none any) || exit 1
bin=$(ls -t fuzz/target/*/release/any | head -1)
cp "$bin" "$out/any-$$"; bin=$out/any-$$; trap 'rm -f "$bin"' EXIT
[ $# -gt 0 ] || { while read -r n; do set -- "$@" "$n"; done < <(WHAT=list "$bin" -artifact_prefix="$out/list-" 2>/dev/null); }
one() {
  mkdir -p "$out/$1/seeds"
  WHAT=$1 nice -n 19 "$bin" -max_total_time="$seconds" -rss_limit_mb=1024 -max_len="${MAX_LEN:-4096}" \
    -print_final_stats=1 -artifact_prefix="$out/$1/" "$out/$1/seeds" >"$out/$1.log" 2>&1
  local code=$?
  echo "$([ $code = 0 ] && echo ✓ || echo ✗) $1：$(grep -o 'number_of_executed_units: *[0-9]*' "$out/$1.log" | grep -o '[0-9]*$') 次，$(date '+%H:%M')" | tee -a "$out/results.txt"
}
for name in "$@"; do
  while [ "$(jobs -rp | wc -l)" -ge "${JOBS:-3}" ]; do sleep 1; done
  one "$name" &
done
wait
