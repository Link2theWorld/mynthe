# 整机测试用的“电脑”：带 Python、ip、nft、setpriv，测试时不联网。
FROM debian:13-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
    python3 curl iproute2 nftables util-linux openssl tcpdump iputils-ping procps && rm -rf /var/lib/apt/lists/*
