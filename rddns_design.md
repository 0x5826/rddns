# rddns 与 luci-app-rddns 架构设计文档

- **核心程序**：`rddns`（独立 Rust 仓库，产出纯静态 `musl` 单二进制 `rddnsd`）
- **OpenWrt 封装**：`rddns`（预编译二进制打包）+ `luci-app-rddns`（UCI 配置、`procd`、`hotplug`、`rpcd` 桥接与纯 JS 前端）
- **目标平台**：OpenWrt 23.05 / 24.10 (IPK) / 25.12+ & Snapshot (APK)，以及任意标准 Linux / Docker / NAS 环境
- **文档定位**：架构蓝图、进程间接口契约与交付验收门禁

---

## 1. 设计目标与核心原则

1. **二进制彻底独立（零 OpenWrt 强耦合）**
   - `rddnsd` 为纯静态链接 `musl` 单一可执行文件，不动态链接 `libubus`、`libuci` 或系统 OpenSSL/mbedTLS，不依赖 OpenWrt SDK 内置的 Rust 工具链版本。
   - 内置 `webpki-roots` 根证书表，在无 `ca-bundle` 的精简固件或 `scratch` 容器中亦可开箱即用。
2. **原生事件驱动优先**
   - 通过 Linux 内核 **RTNETLINK** 实时订阅网卡地址变更事件（`RTMGRP_IPV4_IFADDR` / `RTMGRP_IPV6_IFADDR` / `RTMGRP_LINK`），配合低频兜底定时器和 OpenWrt `hotplug` 辅助触发。
   - 空闲态完全阻塞于内核事件多路复用，CPU 占用接近 0%。
3. **极致体积与低内存占用**
   - 严控依赖树，关闭重型异步运行时与冗余特性，目标单二进制体积 **≤ 2.0 MB**（未加 UPX），常驻内存（VmRSS）稳定在 **1.5 ~ 3.5 MB**，长期运行无内存上涨。
4. **Trait 依赖注入与全量本地可测**
   - 网络 HTTP、DNS 解析、网卡地址监听、时钟与通知通道均通过 Rust Trait 注入，核心状态机、签名算法、脱敏管道与服务商逻辑可在宿主机 `cargo test` 下毫秒级跑通。
5. **强安全边界与可观测**
   - DNS API 主链路强制严格校验 TLS；Webhook 通知使用独立 TLS 上下文，按需支持自签 CA 或跳过校验。
   - 通过本地 Unix Domain Socket 暴露结构化运行状态与 Dry-Run 诊断接口，强制执行指数退避、致命错误熔断与全链路凭据脱敏。

---

## 2. 双层架构与仓库划分

系统拆分为两个边界清晰的仓库，OpenWrt 专属逻辑全部收口在封装层。

```mermaid
flowchart LR
    subgraph OpenWrt["OpenWrt / LuCI 封装层 (openwrt-packages-extras)"]
        UI["LuCI2 纯 JS 前端<br/>overview.js / config.js"]
        RPCD["极薄 rpcd ucode 插件<br/>ubus <-> Unix Socket"]
        UCI["/etc/config/rddns (0600)"]
        INIT["init.d/rddns (procd)<br/>UCI 渲染 JSON + 解析 l3_device"]
        HP["hotplug.d/iface/95-rddns<br/>接口变更兜底 SIGHUP"]
    end

    subgraph Core["独立静态二进制 (rddns 仓库)"]
        BIN["rddnsd (musl static)"]
        NL["RTNETLINK 监听器"]
        ENG["核心状态机与防抖退避"]
        DNS["轻量 UDP DNS 解析器"]
        PROV["服务商插件<br/>Cloudflare / 阿里云 / 腾讯云"]
        WH["Webhook 通知器<br/>独立 TLS (支持自签)"]
        SOCK["/var/run/rddns/control.sock"]
    end

    UI -->|ubus call rddns| RPCD
    RPCD -->|JSON-RPC| SOCK
    UCI --> INIT
    INIT -->|生成 config.json (0600)| BIN
    HP -->|SIGHUP / reload| INIT
    NL --> ENG
    SOCK <--> ENG
    ENG --> DNS
    ENG --> PROV
    ENG --> WH
```

### 2.1 独立 Rust 仓库目录结构（`rddns`）

```text
rddns/
├── Cargo.toml
├── Cargo.lock
├── .gitea/workflows/release.yml           # cargo-zigbuild 多架构静态发布流水线
├── src/
│   ├── main.rs                            # CLI 参数解析、信号处理、依赖装配
│   ├── config.rs                          # config.json 反序列化与静态校验
│   ├── control.rs                         # Unix Socket JSON-RPC 服务端
│   ├── core/
│   │   ├── mod.rs
│   │   ├── traits.rs                      # HttpClient / DnsResolver / NetMonitor / Clock Trait
│   │   ├── engine.rs                      # 调度器、防抖、状态机、指数退避与熔断
│   │   ├── ip.rs                          # IPv4/IPv6 提取、公网校验、临时/ULA 地址过滤
│   │   ├── hmac.rs                        # HMAC-SHA1 / HMAC-SHA256 与 Hex/Bin 工具
│   │   ├── redact.rs                      # 凭据与敏感字段统一脱敏管道
│   │   └── notify.rs                      # 状态跃迁 Webhook 通知（独立 TLS 客户端）
│   ├── adapters/
│   │   ├── mod.rs
│   │   ├── http_ureq.rs                   # ureq v3 + rustls (主链路严格 TLS / Webhook 独立 TLS)
│   │   ├── dns_udp.rs                     # 轻量可控超时 UDP DNS A/AAAA 查询
│   │   └── net_netlink.rs                 # Linux RTNETLINK 地址读取与实时事件监听
│   └── providers/
│       ├── mod.rs                         # Provider Trait 与注册表
│       ├── cloudflare.rs                  # Cloudflare API v4 (Bearer Token)
│       ├── aliyun.rs                      # 阿里云 DNS (ACS3-HMAC-SHA256)
│       └── tencent.rs                     # 腾讯云 DNSPod (TC3-HMAC-SHA256)
└── tests/
    ├── hmac_vectors.rs                    # 阿里云/腾讯云官方测试向量黄金用例
    ├── ip_filter.rs                       # IPv4/IPv6 过滤与边界用例
    ├── engine_fsm.rs                      # 状态机、防抖、退避、熔断、脱敏用例
    ├── providers_mock.rs                  # 各服务商请求拼装与响应解析用例
    └── webhook_tls.rs                     # 自签证书 Webhook 与主链路 TLS 隔离用例
```

### 2.2 OpenWrt 封装目录结构（`openwrt-packages-extras`）

```text
openwrt-packages-extras/
├── rddns/
│   └── Makefile                           # 拉取 Release 静态 musl 二进制安装至 /usr/bin/rddnsd
└── luci-app-rddns/
    ├── Makefile                           # PKGARCH:=all，含 conffiles 与 postinst 刷新 rpcd
    ├── htdocs/luci-static/resources/view/rddns/
    │   ├── overview.js                    # 状态监控面板、立即更新、Dry-Run 诊断
    │   └── config.js                      # 全局设置、Webhook 配置与动态服务商表单
    ├── po/
    │   ├── templates/rddns.pot
    │   └── zh_Hans/rddns.po
    └── root/
        ├── etc/
        │   ├── config/rddns               # 默认 UCI 配置（安装权限 0600）
        │   ├── init.d/rddns               # procd 服务脚本（UCI -> JSON 渲染与权限自愈）
        │   └── hotplug.d/iface/95-rddns   # 接口 ifup/ifupdate 兜底重载触发
        └── usr/share/
            ├── luci/menu.d/luci-app-rddns.json
            ├── rpcd/acl.d/luci-app-rddns.json
            └── ucode/rpcd/rddns           # 极薄 ubus -> Unix Socket 桥接插件
```

---

## 3. Rust 技术栈与体积优化规范

### 3.1 核心 Crate 选型

DDNS 属于低并发、高稳定性诉求的常驻守护进程，**禁止引入重型多线程异步运行时（如 `tokio` full）与 `reqwest`**，优先采用同步极简栈配合轻量内核轮询：

| 能力域 | 推荐 Crate | 选型依据 |
| :--- | :--- | :--- |
| **HTTP + TLS** | `ureq` (v3, `rustls` + `webpki-roots`, 关闭默认多余特性) + `rustls` + `rustls-pemfile` | 同步零重型 runtime 开销；内置只读 `.rodata` 根证书表，零堆内存解析开销；支持独立构建 Webhook TLS 配置 |
| **加密签名** | `hmac` + `sha2` + `sha1`（RustCrypto 纯 Rust） | 无 C/OpenSSL 依赖，交叉编译零障碍 |
| **序列化** | `serde` + `serde_json` | 配置反序列化、控制面 JSON-RPC 与云厂商 API 报文处理 |
| **内核网卡事件** | 原生 `libc`（RTNETLINK + `getifaddrs`/Netlink dump + `poll`）或极简无重依赖封装 | 几百行即可完成 `RTM_NEWADDR`/`RTM_DELADDR` 监听，无多余依赖 |
| **DNS 查询** | 自研轻量 RFC 1035 UDP 报文构造/解析（或极简 DNS crate） | 完全可控超时与上游服务器，杜绝 `musl` 同步 `res_query` 卡死问题 |
| **日志** | 极简结构化 stderr/syslog 输出（支持 `procd` 捕获至 `logread`） | 零重型 tracing 体积开销 |

### 3.2 `Cargo.toml` 极限体积编译配置

```toml
[profile.release]
opt-level = "z"
lto = "fat"
codegen-units = 1
panic = "abort"
strip = true
```

### 3.3 多架构静态 CI 发布

独立仓库通过 Gitea Actions / GitHub Actions 使用 `cargo-zigbuild` 产出纯静态二进制并归档至 Release，完全脱离 OpenWrt SDK 版本约束：

| 目标架构 | Rust Target | OpenWrt `ARCH` 映射 |
| :--- | :--- | :--- |
| x86_64 | `x86_64-unknown-linux-musl` | `x86_64` |
| ARM64 | `aarch64-unknown-linux-musl` | `aarch64` |
| ARMv7 | `armv7-unknown-linux-musleabihf` | `arm` |
| MIPSLE（按需） | `mipsel-unknown-linux-musl` | `mipsel` |

---

## 4. 进程间三大契约

### 4.1 契约一：运行时配置文件（`config.json`）

启动命令：`rddnsd --config /var/run/rddns/config.json --socket /var/run/rddns/control.sock`

```json
{
  "global": {
    "log_level": "info",
    "check_interval": 600,
    "debounce_sec": 5,
    "http_timeout": 15,
    "dns_timeout": 3,
    "max_backoff": 3600,
    "ca_file": "",
    "ip4_urls": ["https://api4.ipify.org", "https://4.ipw.cn"],
    "ip6_urls": ["https://api6.ipify.org", "https://6.ipw.cn"],
    "webhook": {
      "enabled": false,
      "url": "",
      "method": "POST",
      "timeout": 10,
      "ca_file": "",
      "insecure_skip_verify": false,
      "headers": {}
    }
  },
  "records": [
    {
      "id": "home_v4",
      "enabled": true,
      "provider": "cloudflare",
      "domain": "home.example.com",
      "zone": "",
      "record_type": "A",
      "ip_source": "interface",
      "device": "pppoe-wan",
      "prefer_eui64": false,
      "ttl": 300,
      "proxied": false,
      "credentials": {
        "token": "cf_api_token_xxx",
        "access_key_id": "",
        "access_key_secret": "",
        "zone_id": ""
      }
    }
  ]
}
```

> **说明**：`records[].device` 为 Linux 内核三层网卡名（如 `pppoe-wan`、`eth0.2`）。在 OpenWrt 侧由 `init.d/rddns` 通过 `ubus` 将 UCI 逻辑接口名（如 `wan`）自动解析为 `l3_device` 后写入。

### 4.2 契约二：Unix Domain Socket 控制面协议

- **路径与权限**：`/var/run/rddns/control.sock`，文件权限强制 `0600`（仅属主 root 可访问）。
- **传输协议**：单连接单请求，换行符 `\n` 分隔的 JSON 文本（NDJSON），服务端处理完毕后返回单行 JSON 并关闭或复用连接。

**请求格式**：

```json
{"method": "status", "params": {}}
{"method": "force_update", "params": {"record": "home_v4"}}
{"method": "test", "params": {"record": "home_v4"}}
{"method": "reload", "params": {}}
{"method": "clear_error", "params": {"record": "home_v4"}}
```

**响应 Schema**：

1. `status`：
```json
{
  "ok": true,
  "data": {
    "version": "1.0.0",
    "uptime_sec": 86420,
    "records": {
      "home_v4": {
        "enabled": true,
        "provider": "cloudflare",
        "domain": "home.example.com",
        "record_type": "A",
        "state": "ok",
        "detected_ip": "203.0.113.10",
        "dns_ip": "203.0.113.10",
        "last_check_ts": 1735512000,
        "last_update_ts": 1735490000,
        "next_retry_ts": 0,
        "consecutive_failures": 0,
        "last_http_code": 200,
        "last_error": ""
      }
    }
  }
}
```

2. `test`（Dry-Run 分步耗时诊断，只查不写）：
```json
{
  "ok": true,
  "data": {
    "ok": true,
    "steps": [
      {"step": "detect_ip", "ok": true, "ms": 2, "detail": "203.0.113.10 (via pppoe-wan)"},
      {"step": "dns_resolve", "ok": true, "ms": 24, "detail": "203.0.113.9"},
      {"step": "provider_auth", "ok": true, "ms": 186, "detail": "dry_run_ok (record found)"}
    ]
  }
}
```

3. `force_update` / `reload` / `clear_error`：
```json
{"ok": true, "data": {"queued": ["home_v4"]}}
```

### 4.3 契约三：系统信号与热插拔联动

- `SIGHUP`：热重载 `config.json`，平滑重建变更记录的状态机，并立即对新配置触发一次防抖检查。
- `SIGTERM` / `SIGINT`：停止接收新任务，清理 `/var/run/rddns/control.sock` 后优雅退出。
- `hotplug.d/iface/95-rddns`：仅作为 OpenWrt 侧的辅助触发器，在 `ifup` / `ifupdate` 且涉及配置接口时，调用 `/etc/init.d/rddns reload` 重新解析 `l3_device` 并通知 `rddnsd`。

---

## 5. 核心引擎与状态机设计

### 5.1 Trait 依赖注入契约（`src/core/traits.rs`）

`core/engine.rs` 与所有 `providers/*.rs` 严禁直接调用系统网络或时钟，全部通过 Trait 注入：

- `HttpClient`：执行 HTTP(S) 请求，返回 `HttpResponse { status, headers, body }` 或分类错误（超时、连接失败、TLS 错误）。
- `DnsResolver`：执行指定域名与记录类型（`A` / `AAAA`）查询，返回 `Vec<IpAddr>`。
- `NetMonitor`：读取指定内核网卡名的当前地址列表（含 IPv6 生命周期与标志位），并输出网卡变更事件流。
- `Clock`：提供单调时钟与当前 Unix 时间戳，便于单元测试瞬时推进防抖与退避时间。
- `Notifier`：发送状态跃迁 Webhook 事件。

### 5.2 IP 提取与过滤规则（`src/core/ip.rs`）

- **IPv4 网卡模式**：
  - 读取指定 `device` 的 IPv4 地址。
  - 拦截 RFC1918 私有地址（`10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`）、CGNAT（`100.64.0.0/10`）、Loopback 与 Link-Local，记录 `WARN` 并返回明确错误提示用户切换为 `ip_source = url`。
- **IPv6 网卡模式**：
  - 强制剔除 Link-Local（`fe80::/10`）、ULA（`fc00::/7`）、Loopback（`::1`）以及 `preferred_lft == 0`（deprecated）地址。
  - 仅保留全局单播（`2000::/3`）；当 `prefer_eui64 = true` 时，优先排除临时隐私地址（`IFA_F_TEMPORARY`），在剩余稳定地址中选取有效生命周期最长者。
- **URL 探测模式**：
  - 按 `ip4_urls` / `ip6_urls` 顺序依次请求，对响应体去首尾空白后执行 `IpAddr` 严格解析与地址族匹配；首个合法结果即短路返回，全部失败进入退避流程。

### 5.3 单条记录独立状态机（`src/core/engine.rs`）

每条 `record` 独立维护状态，单条失败绝不阻塞其他记录：

| 状态 | 含义 | 允许流转 |
| :--- | :--- | :--- |
| `idle` | 初始态或已禁用 | 触发检查 → `checking` |
| `checking` | 正在提取本机 IP 与解析当前 DNS 记录 | IP 一致 → `ok`；IP 变更 → `updating`；临时异常 → `backoff`；配置错误 → `halted` |
| `updating` | 正在调用服务商 API 写入记录 | 成功 → `ok`；临时错误 → `backoff`；致命错误 → `halted` |
| `ok` | 本机公网 IP 与 DNS 记录一致 | 收到网卡事件或兜底定时器 → `checking` |
| `backoff` | 临时故障退避等待中 | 退避到期或 `force_update` → `checking`；`clear_error` → `idle` |
| `halted` | 致命错误熔断（停止所有自动请求） | 仅配置重载（`reload`）或人工 `force_update` / `clear_error` 解除 |

### 5.4 防抖、短路、指数退避与熔断

1. **接口防抖**：收到 RTNETLINK 地址变更事件后重置 `debounce_sec` 定时器，仅在静默期结束后执行一次检查，吸收 PPPoE 重拨或 DHCPv6 续租的瞬时抖动。
2. **短路跳过**：当 `detected_ip == last_synced_ip && detected_ip == dns_ip` 时，直接置为 `ok`，HTTP 请求次数严格为 0。
3. **指数退避**：网络超时、DNS 失败、HTTP 429 / 5xx 视为临时错误。退避时长按 `min(30 * 2^(failures - 1), max_backoff)` 计算（30s → 60s → 120s → ... → 3600s），叠加 ±10% 随机抖动。
4. **不可恢复错误熔断**：HTTP 401/403、服务商明确的鉴权失败/域名不存在错误码或本地配置校验失败时，立即转入 `halted`，停止后续自动重试，防止账号触发风控。

---

## 6. DNS 服务商插件契约（`src/providers/`）

所有服务商实现统一 `DnsProvider` Trait，新增服务商只需新增模块并在注册表登记：

- `name() -> &'static str`
- `validate(&self, cfg: &RecordConfig) -> Result<(), String>`
- `sync(&self, ctx: &ProviderContext, cfg: &RecordConfig, target_ip: IpAddr, dry_run: bool) -> Result<SyncOutcome, ProviderError>`
  - `ProviderError` 显式区分 `fatal: bool`（决定进入 `halted` 还是 `backoff`）与 `http_status: Option<u16>`。
  - `SyncOutcome` 返回 `action`（`created` / `updated` / `noop` / `dry_run_ok`）、`record_id`、`old_ip`、`new_ip`。

### 首批三家内置实现要点

1. **Cloudflare（`cloudflare.rs`）**
   - 认证：Bearer Token（`Authorization: Bearer <token>`）。
   - Zone 定位：若配置了 `zone_id` 直接复用；否则查询账号下 Zone 列表按最长后缀匹配自动定位。
   - 记录同步：按 `name + type` 查询记录，不存在则 `POST` 创建，IP 变更则 `PUT` 更新；`dry_run = true` 时查到 Zone/Record 即返回成功。
2. **阿里云 DNS（`aliyun.rs`）**
   - 签名：纯 Rust 实现 **ACS3-HMAC-SHA256**（标准规范化请求 + UTC 时间戳 + 随机 Nonce）。
   - 主/子域名拆分：若配置了 `zone` 则直接使用；否则调用 `DescribeDomains` 对账号下域名列表做**最长后缀匹配**，准确区分 `.com.cn` / `.co.uk` 等双后缀，禁止硬编码按最后两段切割。
   - 接口：`DescribeSubDomainRecords` 查询、`AddDomainRecord` / `UpdateDomainRecord` 写入。
3. **腾讯云 DNSPod（`tencent.rs`）**
   - 签名：纯 Rust 实现 **TC3-HMAC-SHA256**（派生链路 `kDate -> kService -> kSigning` 严格使用原始二进制字节摘要）。
   - 主/子域名拆分：同上，支持 `zone` 覆盖或调用 `DescribeDomainList` 最长后缀匹配。
   - 接口：`DescribeRecordList` 查询、`CreateRecord` / `ModifyRecord` 写入。

---

## 7. 安全、脱敏与 Webhook 通知

### 7.1 TLS 严格隔离策略

- **主链路客户端（DNS API 与公网 IP 探测）**：
  - 始终开启严格证书校验，默认加载内置 `webpki-roots`；若全局配置了 `ca_file`，则追加加载至信任库。
  - 绝不提供跳过证书校验的开关。
- **Webhook 专用客户端（`core/notify.rs`）**：
  - 独立构建 `rustls::ClientConfig`，默认使用内置 `webpki-roots`。
  - 支持 `webhook.ca_file` 追加内网自签 CA。
  - 支持 `webhook.insecure_skip_verify = true` 时启用独立自定义 `ServerCertVerifier` 跳过证书校验，仅作用于 Webhook 请求。

### 7.2 统一日志脱敏（`src/core/redact.rs`）

所有日志输出、错误消息与控制面返回的 `last_error` 必须经过统一脱敏管道：
- 掩码 `Authorization` 头与 URL Query 中的 `Signature` / `Token` / `Secret` 字段；
- 动态收集当前配置中所有非空凭据值（`token`、`access_key_id`、`access_key_secret`），任意日志中出现其字面值一律替换为 `***REDACTED***`。

### 7.3 状态跃迁 Webhook 通知

通知在独立后台工作线程异步派发（带固定超时），发送失败仅记 `WARN` 日志，严禁阻塞主状态机。**仅在以下状态跃迁时触发**：
1. IP 更新成功（携带记录 ID、域名、旧 IP、新 IP、时间戳）；
2. 连续失败达到 3 次，状态从 `ok` / `idle` 跌落至 `backoff`；
3. 触发致命错误进入 `halted`；
4. 从 `backoff` 或 `halted` 恢复至 `ok`。

---

## 8. OpenWrt 封装层设计（`rddns` + `luci-app-rddns`）

### 8.1 后端二进制包（`rddns/Makefile`）

- 参照 `shadowsocks-rust-next/Makefile` 模式，按 `$(ARCH)` 映射拉取对应 Release 预编译纯静态二进制并安装至 `/usr/bin/rddnsd`。
- 无外部动态库依赖，无需 `ca-bundle` 强依赖，跨 OpenWrt 版本直接运行。

### 8.2 UCI 配置模型（`/etc/config/rddns`）

安装权限强制 `0600`，且必须在 `luci-app-rddns/Makefile` 的 `conffiles` 中声明：

```text
config global 'main'
	option enabled '1'
	option log_level 'info'
	option check_interval '600'
	option debounce_sec '5'
	option http_timeout '15'
	option dns_timeout '3'
	option max_backoff '3600'
	option ca_file ''
	option webhook_enabled '0'
	option webhook_url ''
	option webhook_method 'POST'
	option webhook_timeout '10'
	option webhook_ca_file ''
	option webhook_insecure_skip_verify '0'
	list ip4_urls 'https://api4.ipify.org'
	list ip4_urls 'https://4.ipw.cn'
	list ip6_urls 'https://api6.ipify.org'
	list ip6_urls 'https://6.ipw.cn'

config record 'home_v4'
	option enabled '1'
	option provider 'cloudflare'
	option domain 'home.example.com'
	option zone ''
	option record_type 'A'
	option ip_source 'interface'
	option interface 'wan'
	option prefer_eui64 '0'
	option ttl '300'
	option proxied '0'
	option token ''
	option access_key_id ''
	option access_key_secret ''
	option zone_id ''
```

### 8.3 `init.d/rddns` 与 `hotplug.d/iface/95-rddns`

- **`init.d/rddns`**：
  - 使用 `procd` 托管 `/usr/bin/rddnsd`，配置 `procd_set_param respawn` 与 `procd_set_param stdout/stderr 1`（日志统一归入 `logread`）。
  - 启动与 `reload_service()` 时调用内置 `ucode` 片段读取 `/etc/config/rddns`，通过 `ubus` 查询 `network.interface.<iface> status` 将逻辑接口解析为内核 `l3_device`，写出 `0600` 权限的 `/var/run/rddns/config.json`，并同步自愈 `/etc/config/rddns` 权限为 `0600`。
  - 定义 `service_triggers()` 注册 `procd_add_reload_trigger "rddns"`。
- **`hotplug.d/iface/95-rddns`**：
  - 仅监听 `ifup` / `ifupdate` 事件；当变更接口被已启用的 `record` 引用时，触发 `/etc/init.d/rddns reload` 更新 `l3_device` 映射并向 `rddnsd` 发送 `SIGHUP`。

### 8.4 `rpcd` 桥接与 LuCI2 纯 JS 前端规范

- **`/usr/share/ucode/rpcd/rddns`**：约 30~50 行纯 ucode 插件，向 `ubus` 注册 `rddns` 对象（`status` / `force_update` / `test` / `reload` / `clear_error`），连接 `/var/run/rddns/control.sock` 透传 JSON 请求与响应。
- **Makefile 必做项**：`luci-app-rddns` 必须包含 `postinst` 执行 `/etc/init.d/rpcd restart`，避免安装后前端调用报 `Object not found`。
- **最小权限 ACL**：`/usr/share/rpcd/acl.d/luci-app-rddns.json` 仅授予 `ubus` 的 `rddns` 对象权限与 `uci` 的 `rddns` 配置读写权限。
- **前端界面规范**：
  - 多 Tab 拆分为独立文件：`overview.js`（状态概览、本机 IP 与 DNS IP 对比、退避倒计时、单条立即更新与 Dry-Run 诊断弹窗）与 `config.js`（全局配置、Webhook 与自签证书选项、动态服务商凭据表单且凭据框设置 `password = true`）。
  - 严禁使用 Emoji，严禁中英混排括号，文案直白克制，统一使用 `_('...')` 包裹并同步维护 `po/templates/rddns.pot` 与 `po/zh_Hans/rddns.po`。

---

## 9. 测试体系与验收门禁

交付前必须完整通过以下三层验证：

### 第一层：静态检查门禁
- Rust 侧：`cargo fmt --check`、`cargo clippy --all-targets -- -D warnings`。
- OpenWrt 封装侧：`ucode -c` 检查 `rpcd` 脚本、`node --check` 检查全部 LuCI `.js`、`jq .` 检查 Menu 与 ACL JSON。

### 第二层：宿主机单元测试（`cargo test`）
- **加密签名黄金用例（`hmac_vectors.rs`）**：使用阿里云 ACS3、腾讯云 TC3 官方文档标准测试向量精确比对，要求 100% 一致。
- **IP 过滤用例（`ip_filter.rs`）**：覆盖私有 IPv4/CGNAT 拦截、IPv6 ULA/Link-Local/Deprecated 剔除、EUI-64 稳定地址优先与双栈 URL 解析。
- **状态机与熔断用例（`engine_fsm.rs`）**：
  - IP 未变化时断言 HTTP 调用次数为 0；
  - 防抖窗口内连续注入 5 次网卡事件，断言仅触发 1 次同步；
  - 模拟 503 验证指数退避间隔递增；模拟 401 验证立即进入 `halted` 且停止重试；
  - 验证全部日志与 `last_error` 输出不包含任何明文凭据。
- **服务商与 Webhook TLS 隔离用例（`providers_mock.rs`、`webhook_tls.rs`）**：
  - 覆盖新建记录、更新记录、`dry_run` 只查不写、非法 JSON 响应、双后缀域名自动拆分；
  - 启动本地自签 HTTPS 服务：验证 `webhook.insecure_skip_verify = false` 时拒绝连接、`true` 或配置 `webhook.ca_file` 时发送成功，同时验证主链路 DNS API 始终拒绝自签证书。

### 第三层：容器集成、体积与内存稳定性门禁
- 使用 `cargo-zigbuild` 编译 `x86_64-unknown-linux-musl` 与 `aarch64-unknown-linux-musl` 静态二进制，核验 `ldd` 为纯静态且单文件体积 **≤ 2.0 MB**。
- 在 OpenWrt 容器中安装 `rddns` 与 `luci-app-rddns`，启动本地 Mock Server，联调 `ubus call rddns status / test / force_update / clear_error / reload`。
- 通过 Mock Server 连续触发 200 次更新循环，采集 `/proc/<pid>/status` 的 `VmRSS`，验证无持续上涨趋势且稳定在 **≤ 3.5 MB**。

---

## 10. 分阶段实施顺序

- **Phase 1（Rust 底座与核心算法）**：初始化 `rddns` 仓库、`Cargo.toml` 体积优化配置、Trait 定义、`core/redact.rs`、`core/hmac.rs`、`core/ip.rs` 及首批单元测试。
- **Phase 2（状态机、三家服务商与 Webhook）**：实现 `core/engine.rs`、`core/notify.rs`（含独立自签 TLS）与 Cloudflare / 阿里云 / 腾讯云实现，跑通全量 `cargo test`。
- **Phase 3（系统适配器、控制面与 CI 发布）**：实现 `adapters/http_ureq.rs`、`adapters/dns_udp.rs`、`adapters/net_netlink.rs`、`control.rs` Unix Socket 协议与 `main.rs`，配通 `cargo-zigbuild` 静态构建并验证体积与 RSS。
- **Phase 4（OpenWrt 封装与 LuCI2 前端）**：在 `openwrt-packages-extras` 新增 `rddns` 与 `luci-app-rddns`（UCI、`init.d`、`hotplug`、`rpcd` 桥接、`overview.js`、`config.js`、i18n），完成 OpenWrt 容器端到端联调验收。
