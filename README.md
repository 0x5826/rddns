# rddns — 轻量级动态域名更新守护进程

[![License: MITNC-1.1](https://img.shields.io/badge/License-MITNC--1.1-red.svg)](https://github.com/the-shop/mitnc/blob/main/LICENSE)

独立、单二进制的动态域名更新（DDNS）守护进程，面向 OpenWrt、Linux、Docker 及 NAS 环境，支持实时网卡地址监测、多云 DNS 自动同步、状态变更通知与外部控制台集成。

- **配置文件说明**：[`docs/CONFIG.md`](./docs/CONFIG.md)
- **控制面与集成 API**：[`docs/API.md`](./docs/API.md)
- **完整配置模板**：[`config.example.json`](./config.example.json)
- **许可证原文**：[`LICENSE`](./LICENSE)

## 核心功能

1. **单文件轻量运行**：无外部动态库与系统证书包依赖，开箱即用，常驻内存约 1.5 ~ 3 MB，适合路由器与精简容器长期运行。
2. **IPv4 与 IPv6 独立管理**：支持按记录分别配置 `A` 与 `AAAA`，互不干扰；支持直读指定网卡、多路公网地址探测、外部命令获取，以及网卡异常或内网地址时自动回退公网探测；IPv6 支持按序号、前缀、后缀或通配规则筛选目标地址。
3. **内置主流 DNS 服务商**：支持 Cloudflare（含代理模式兼容）、阿里云 DNS 与腾讯云 DNSPod，自动识别主域名与双后缀，记录不存在时自动创建，支持只读诊断测试（不执行写入）。
4. **稳定更新与故障保护**：实时监听网卡地址变动并自动防抖，地址未变化时跳过远端请求；临时网络故障自动退避重试，鉴权失败或配置错误自动暂停重试防止触发风控；支持配置文件热重载，配置有误时保留原有运行状态。
5. **状态变更通知与自定义模板**：内置 Bark、Telegram 与自定义 Webhook 通知，仅在地址更新、连续失败、熔断或恢复时触发；支持全局与按事件自定义模板、自定义时区显示及只读预览测试；通知通道支持独立的自签证书配置。
6. **外部控制台集成**：提供本地控制接口与内置 `rddnsd ctl` 管理命令，可查询健康状态、记录详情、服务商与通知能力清单，便于 LuCI、自研 Web 控制台或运维脚本直接对接。

## 工作流程

```mermaid
flowchart LR
    UI["外部控制台 / LuCI / CLI"] -->|"本地控制接口"| CTL["控制与配置管理"]
    NET["网卡变动 / 定时巡检"] --> ENG["记录调度与防抖"]
    CTL <--> ENG
    ENG --> IP["本机地址获取<br/>网卡 / 公网接口 / 外部命令"]
    ENG --> DNS["当前解析核对"]
    ENG --> PROV["DNS 服务商同步<br/>Cloudflare / 阿里云 / 腾讯云"]
    ENG --> NOTIFY["状态变更通知<br/>Bark / Telegram / Custom"]
```

## 快速使用

```bash
# 1. 复制模板并按需修改配置
cp config.example.json /var/run/rddns/config.json

# 2. 启动守护进程（可通过 --timezone 和 --log-level 覆盖配置）
rddnsd --config /var/run/rddns/config.json --socket /var/run/rddns/control.sock --timezone Asia/Shanghai

# 3. 通过内置命令查看状态与诊断
rddnsd ctl get_health
rddnsd ctl get_status
rddnsd ctl diagnose_record '{"record":"home_cf_v4"}'
rddnsd ctl test_notify '{"dry_run":true,"event":"ip_updated"}'
rddnsd ctl reload_config
```

详细配置字段请参阅 [docs/CONFIG.md](./docs/CONFIG.md)，外部集成接口请参阅 [docs/API.md](./docs/API.md)。

## 本地构建与测试

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

## 许可证

本项目采用 [MIT + No Capture License (MITNC-1.1)](./LICENSE)（`SPDX-License-Identifier: LicenseRef-MITNC-1.1`）。
