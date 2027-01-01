#!/bin/bash
# 做一套测试用的证书：自己的根证书，和它签的几张——正常的、过期的、域名不对的，另有一张自签的。
# 只在本机测试用，不进仓库。
set -euo pipefail
export MSYS2_ARG_CONV_EXCL="*" # Windows 上 Git 带的命令行会把 /CN=… 当成路径改掉
# macOS 自带的 LibreSSL 不能指定有效期，要用 OpenSSL 3。
for bin in /opt/homebrew/opt/openssl@3/bin /opt/homebrew/bin; do [ -x "$bin/openssl" ] && PATH="$bin:$PATH" && break; done
cd "$(dirname "$0")"; mkdir -p certs; cd certs
[ -f address.pem ] && [ "${1:-}" != redo ] && exit 0
new_key() { openssl ecparam -name prime256v1 -genkey -noout -out "$1"; }
new_key root.key
openssl req -x509 -new -key root.key -subj "/CN=mynthe test root" -days 3650 -out root.pem \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign"
sign() { # 文件名 给谁 起 止
  new_key "$1.key"
  openssl req -new -key "$1.key" -subj "/CN=mynthe test" -out "$1.csr"
  printf 'subjectAltName=%s\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature\n' "$2" >"$1.ext"
  openssl x509 -req -in "$1.csr" -CA root.pem -CAkey root.key -CAcreateserial -extfile "$1.ext" \
    -not_before "$3" -not_after "$4" -out "$1.leaf" 2>/dev/null
  cat "$1.leaf" root.pem >"$1.pem"
  rm -f "$1.csr" "$1.ext" "$1.leaf"
}
sign good DNS:test.example 20260101000000Z 20360101000000Z
sign expired DNS:test.example 20200101000000Z 20210101000000Z
sign other DNS:other.example 20260101000000Z 20360101000000Z
new_key self.key
openssl req -x509 -new -key self.key -subj "/CN=test.example" -days 3650 -out self.pem \
  -addext "subjectAltName=DNS:test.example"
sign address IP:192.0.2.7,IP:2001:db8::7 20260101000000Z 20360101000000Z
