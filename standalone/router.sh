#!/bin/bash
# 软路由的防火墙规则：家里设备的全部联网都交给核心。核心没在跑，它们就上不了网，绝不会变成直连。
#
# 用法（要管理员身份）：
#   LAN="lan0" router.sh on     家里设备接在哪张网卡上，好几张用空格隔开
#   router.sh off                撤掉规则，家里设备照旧上不了网（这台机器不替它们转发）
#   router.sh show                看规则和数目
#
# 核心的计划里要有对应的口子（端口写在 PORT，默认 7895）：
#   [[take]]
#   kind = "tproxy"
#   address = "127.0.0.1:7895"
#   [[take]]                  家里有 IPv6 时才写
#   kind = "tproxy"
#   address = "[::1]:7895"
#
# 规则只动自己的一张表（inet mynthe）、一条策略路由和一张路由表，别的都不碰。
# 这台机器自己的程序（系统更新之类）不经过核心。
set -euo pipefail
PORT=${PORT:-7895}
MARK=0x6e63      # 给交给核心的包做的记号
BACK=0x6e64      # 核心替别人回的 ping 上的记号
TABLE=25443      # 有记号的包查这张路由表：都算这台机器自己的

close() {
  nft delete table inet mynthe 2>/dev/null || true
  for v in -4 -6; do
    while ip $v rule del fwmark $MARK lookup $TABLE 2>/dev/null; do :; done
    ip $v route flush table $TABLE 2>/dev/null || true
  done
}

open() {
  : "${LAN:?要写家里设备接在哪张网卡上，比如 LAN=\"lan0\"}"
  local cards=""
  for card in $LAN; do
    ip link show "$card" >/dev/null || { echo "没有这张网卡：$card" >&2; exit 1; }
    cards="$cards\"$card\", "
  done
  for v in -4 -6; do
    ip $v rule show | grep -q "fwmark $MARK lookup $TABLE" || ip $v rule add fwmark $MARK lookup $TABLE
    ip $v route replace local default dev lo table $TABLE
  done
  # 一次换好，中间没有空档。
  nft -f - <<RULES
table inet mynthe
delete table inet mynthe
table inet mynthe {
  chain take {
    type filter hook prerouting priority mangle; policy accept;
    iifname != { $cards } accept
    # 问域名的，不管问的是谁，都交给核心。
    meta nfproto ipv4 meta l4proto { tcp, udp } th dport 53 tproxy ip to 127.0.0.1:$PORT meta mark set $MARK accept
    meta nfproto ipv6 meta l4proto { tcp, udp } th dport 53 tproxy ip6 to [::1]:$PORT meta mark set $MARK accept
    meta l4proto { tcp, udp } th dport 53 counter reject
    # 找这台机器自己的：要地址、登录、看面板。核心的口子只收上面转来的，不许直接连。
    meta l4proto { tcp, udp } th dport $PORT fib daddr type local counter reject
    fib daddr type { local, broadcast, anycast, multicast } accept
    meta nfproto ipv4 meta l4proto { tcp, udp } tproxy ip to 127.0.0.1:$PORT meta mark set $MARK accept
    meta nfproto ipv6 meta l4proto { tcp, udp } tproxy ip6 to [::1]:$PORT meta mark set $MARK accept
    # ping 别处的，也送到核心那里。
    icmp type echo-request meta mark set $MARK accept
    icmpv6 type echo-request meta mark set $MARK accept
    # 走到这里：核心没在跑，或者是核心传不了的。
    counter reject
  }
  chain back {
    # 系统会抢着替别处回 ping，那不算数。只放核心回的，和这台机器自己的。
    type filter hook output priority mangle; policy accept;
    meta mark $BACK accept
    icmp type echo-reply fib saddr type != local counter drop
    icmpv6 type echo-reply fib saddr type != local counter drop
  }
  chain through {
    # 保险：哪怕别的程序打开了转发，家里设备的包也不从这台机器穿过去。
    type filter hook forward priority filter - 1; policy accept;
    iifname { $cards } oifname != { $cards } counter reject
  }
}
RULES
}

case "${1:-}" in
  on) open ;;
  off) close ;;
  show) nft list table inet mynthe; ip rule show; ip route show table $TABLE ;;
  *) sed -n '2,20p' "$0"; exit 1 ;;
esac
