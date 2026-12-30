# rddns

独立、零外部动态库依赖的静态 Rust DDNS 守护进程（`rddnsd`），面向 OpenWrt、标准 Linux、Docker 及 NAS 环境。

## 核心特性

- **纯静态 musl 单二进制**：不依赖 `libubus`、`libuci`、系统 OpenSSL 或 `ca-bundle`，内置 `webpki-roots` 根证书表，ARM64 静态产物约 1.65 MB，空闲常驻内存约 1.35 MB。
- **原生 RTNETLINK 事件驱动**：直接订阅 Linux 内核地址与链路变更事件，配合防抖、0 HTTP 短路、±10% 抖动指数退避与致命错误熔断。
- **多级 A/B 兜底与原子操作**：纯同步极简架构，支持网卡私网/异常自动回退多路 URL 探测、系统/多路公共 UDP DNS 回退、原子配置热重载（失败零污染回滚）。
- **内置主流服务商**：Cloudflare（API v4）、阿里云 DNS（纯 Rust `ACS3-HMAC-SHA256`）、腾讯云 DNSPod（纯 Rust `TC3-HMAC-SHA256`），均支持最长后缀自动域名拆分与只读 Dry-Run。
- **TLS 隔离与全链路脱敏**：主链路 DNS API 强制严格校验证书；Webhook 独立 TLS 上下文支持自签 CA 或跳过校验，内置 `bark`、`telegram` 与 `custom` 模板。
- **双入口控制 API**：提供 `0600` Unix Domain Socket（NDJSON）与零依赖 CLI（`rddnsd ctl`），供 LuCI 或其他 Web 控制台直接集成。

## 快速使用

```bash
# 启动守护进程
rddnsd --config /var/run/rddns/config.json --socket /var/run/rddns/control.sock

# 通过内置 CLI 查询控制面
rddnsd ctl health
rddnsd ctl status
rddnsd ctl test '{"record":"home_v4"}'
```

完整控制面协议、配置字段与外部集成示例请参阅 [docs/API.md](docs/API.md)。

## 本地检查与测试

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

## 许可证

本项目采用 [MIT + No Capture License (MITNC-1.1)](LICENSE)（`SPDX-License-Identifier: LicenseRef-MITNC-1.1`）。
