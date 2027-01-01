# 准备测试用的东西

都放在 `.tools/bin`，不进仓库，不装到系统里。下载以后要核对官方给的校验和。

| 程序 | 从哪里来 | 用来做什么 |
|---|---|---|
| `cargo-deny` | https://github.com/EmbarkStudios/cargo-deny/releases | 查零件的许可证和漏洞 |
| `cargo-fuzz` | `cargo install cargo-fuzz --root .tools --locked` | 乱数据测试 |
| `xray` | https://github.com/XTLS/Xray-core/releases | VLESS 的官方服务端 |
| `hysteria` | https://github.com/apernet/hysteria/releases | HY2 的官方服务端 |
| `caddy` | 用 xcaddy 加上 `github.com/klzgrad/forwardproxy` 的 naive 分支编出来 | Naive 的官方服务端，也当测试网站用 |

编 `caddy`：

```bash
xcaddy build --with github.com/caddyserver/forwardproxy=github.com/klzgrad/forwardproxy@naive --output .tools/bin/caddy
```

测试证书由 `e2e/make_certs.sh` 生成，要有 OpenSSL 3（Mac 用 Homebrew 装）。

编译工具是 Rust 1.99.0；`source scripts/env.sh` 会把它和 `.tools/bin` 放进这个终端的 PATH。
