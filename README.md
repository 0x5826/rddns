# rddns — 独立静态 Rust DDNS 守护进程

[![License: MITNC-1.1](https://img.shields.io/badge/License-MITNC--1.1-red.svg)](https://github.com/the-shop/mitnc/blob/main/LICENSE)

轻量、零外部动态库依赖的纯静态 Rust DDNS 守护进程（`rddnsd`），面向 OpenWrt、标准 Linux、Docker 及 NAS 环境，支持实时网卡变更感知、多级故障兜底与外部控制台 API 集成。

- **配置文件完整说明**：[`docs/CONFIG.md`](./docs/CONFIG.md)
- **控制面与集成 API 文档**：[`docs/API.md`](./docs/API.md)
- **完整配置模板**：[`config.example.json`](./config.example.json)
- **架构设计蓝图**：[`rddns_design.md`](./rddns_design.md)
- **许可证原文**：[`LICENSE`](./LICENSE)

## 核心特性

1. **纯静态单二进制与极低资源占用**：不依赖 `libubus`、`libuci`、系统 OpenSSL 或 `ca-bundle`，内置 `webpki-roots` 根证书表；ARM64 静态产物约 1.65 MB（未加 UPX），空闲常驻内存约 1.35 MB。
2. **原生 RTNETLINK 事件驱动**：直接订阅 Linux 内核地址与链路变更事件（`RTMGRP_IPV4_IFADDR` / `RTMGRP_IPV6_IFADDR` / `RTMGRP_LINK`），空闲态阻塞于内核多路复用；内置防抖、0 HTTP 短路、±10% 抖动指数退避与致命错误 `halted` 熔断。
3. **纯同步原子化与多级 A/B 兜底**：不引入重型异步运行时，所有状态变更与配置热重载（`reload` / `SIGHUP`）均按原子化事务提交（失败完整保留旧状态）；支持网卡私网/异常自动回退多路 URL 探测（`fallback_to_url`）以及系统 `/etc/resolv.conf` 到多路公共 UDP DNS 的级联兜底。
4. **主流云服务商与自动域名拆分**：内置 Cloudflare（API v4，支持 `proxied` 短路）、阿里云 DNS（纯 Rust `ACS3-HMAC-SHA256`）、腾讯云 DNSPod（纯 Rust `TC3-HMAC-SHA256`），均支持 `.com.cn` / `.co.uk` 等双后缀最长匹配自动拆分与只读 Dry-Run 诊断。
5. **TLS 严格隔离与全链路脱敏**：主链路 DNS API 与公网 IP 探测强制校验证书，绝不跳过校验；Webhook 通知使用独立 TLS 上下文（按需支持自签 CA 或跳过校验），内置 `bark`、`telegram` 与 `custom` 模板；所有日志、错误响应与控制面输出均经过统一凭据脱敏管道。
6. **双入口控制 API**：暴露 `0600` 权限 Unix Domain Socket（NDJSON，`api_version = 1`）与零依赖 CLI 子命令（`rddnsd ctl`），便于 LuCI、自研 Web 控制台及运维脚本直接集成。

## 架构流程

```mermaid
flowchart LR
    subgraph External["外部控制台与脚本 (LuCI / Web UI / CLI)"]
        UI["Web 控制台 / LuCI rpcd"]
        CLI["rddnsd ctl 零依赖客户端"]
    end

    subgraph Core["rddnsd 纯静态守护进程 (同步 + 内核 poll)"]
        SOCK["控制面 Unix Socket (0600)<br/>get_health / get_status / diagnose_record / reload_config"]
        NL["RTNETLINK 监听器<br/>网卡地址变更 + wake pipe"]
        ENG["单记录独立状态机<br/>防抖 / 短路 / 指数退避 / 熔断"]
        IP["IP 探测引擎<br/>网卡直读 -> A/B/C URL 兜底"]
        DNS["轻量 UDP DNS 解析器<br/>resolv.conf -> 公共 DNS 兜底"]
        PROV["服务商插件 (严格 TLS)<br/>Cloudflare / 阿里云 / 腾讯云"]
        WH["Webhook 线程 (独立 TLS)<br/>Bark / Telegram / Custom"]
    end

    UI -->|"NDJSON / ctl"| SOCK
    CLI -->|"NDJSON"| SOCK
    NL --> ENG
    SOCK <--> ENG
    ENG --> IP
    ENG --> DNS
    ENG --> PROV
    ENG --> WH
```

## 快速使用

```bash
# 启动守护进程（可复制 config.example.json 修改后使用）
rddnsd --config /var/run/rddns/config.json --socket /var/run/rddns/control.sock --timezone Asia/Shanghai

# 通过内置 CLI 调用控制面 API
rddnsd ctl get_health
rddnsd ctl list_dns_providers
rddnsd ctl list_notify_channels
rddnsd ctl get_status
rddnsd ctl diagnose_record '{"record":"home_v4"}'
rddnsd ctl reload_config
```

完整控制面协议、配置字段与外部集成示例请参阅 [docs/API.md](./docs/API.md)。

## 本地检查与测试

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

## 许可证

本项目采用 [MIT + No Capture License (MITNC-1.1)](./LICENSE)（`SPDX-License-Identifier: LicenseRef-MITNC-1.1`）。
