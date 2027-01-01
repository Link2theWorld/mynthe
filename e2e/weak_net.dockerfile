# 弱网对比用的环境。只有本机的 Mac 用得到。
FROM debian:13
RUN apt-get update && apt-get install -y --no-install-recommends python3 curl iproute2 ethtool ca-certificates && rm -rf /var/lib/apt/lists/*
