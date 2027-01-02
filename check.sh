#!/bin/bash
# 提交前跑一遍。`./check.sh` 跑快的；`./check.sh all` 再加真程序走通三种协议。
# 需要 .tools/bin 里有 cargo-deny 和官方服务端 xray、hysteria、caddy，见 scripts/SETUP_zh.md。
set -uo pipefail
cd "$(dirname "$0")"
source scripts/env.sh
logs=$(mktemp -d); trap 'rm -rf "$logs"' EXIT
names=(); pids=()
go() { local n=$1; shift; names+=("$n"); ("$@") >"$logs/$n" 2>&1 & pids+=($!); }
# 桌面版里不许有当服务器用的代码。
desktop_only() {
  local tree; tree=$(cargo tree -p mynthe -e normal --prefix none) || return 1
  ! grep -E '^(serve|mesh) ' <<<"$tree"
}
failed=0
settle() {
  for i in "${!pids[@]}"; do
    if wait "${pids[$i]}"; then echo "✓ ${names[$i]}"; else echo "✗ ${names[$i]}"; tail -60 "$logs/${names[$i]}"; failed=1; fi
  done
  names=(); pids=()
}
go fmt cargo fmt --all --check
go licenses cargo deny --log-level error check
go rules python3 scripts/rules.py
go notices python3 scripts/licenses.py --check
go clippy cargo clippy --workspace --all-targets --quiet -- -D warnings
go clippy-standalone cargo clippy --workspace --all-targets --quiet --features mynthe/standalone -- -D warnings
go desktop-has-no-server desktop_only
settle
[ $failed = 0 ] || exit 1
cargo build --workspace --tests --quiet --features mynthe/standalone || exit 1
go tests cargo test --workspace --quiet --no-fail-fast --features mynthe/standalone
settle
# 手机上用的库，带上只有测试版才有的那两个请求。
go tests-phone cargo test --quiet -p mynthe-lib --features drill
go handshake cargo run --quiet -p hello-check -- self
settle
if [ "${1:-}" = all ]; then
  cargo build --release --quiet -p mynthe || exit 1
  for kind in vless hy2 naive; do go "walk-$kind" python3 e2e/rig.py walk $kind; done
  settle
fi
exit $failed
