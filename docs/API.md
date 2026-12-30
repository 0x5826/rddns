# rddns 控制面与集成 API 文档

本文档面向 **LuCI（`luci-app-rddns`）**、**自研 Web 控制台**、**运维脚本**及第三方集成程序，完整定义 `rddnsd` 的本地 IPC 协议、CLI 控制命令、配置文件契约与 Webhook 通知格式。

- **当前 API 版本**：`api_version = 1`
- **默认控制面 Socket**：`/var/run/rddns/control.sock`（权限强制 `0600`）
- **默认配置文件**：`/var/run/rddns/config.json`

---

## 1. 调用方式（双入口）

外部程序可通过以下任一方式调用 `rddnsd` 控制面，两者返回完全一致的 JSON 响应信封。

### 方式 A：Unix Domain Socket（NDJSON）

- **连接类型**：`AF_UNIX` + `SOCK_STREAM`
- **帧格式**：单连接单请求，以换行符 `\n` 结尾的单行 UTF-8 JSON；单请求最大 **64 KB**；服务端处理完毕后返回单行 JSON + `\n` 并关闭连接。
- **请求格式**：
  ```json
  {"method": "<method_name>", "params": {}}
  ```

### 方式 B：内置零依赖 CLI 子命令（`rddnsd ctl`）

适用于未安装 `socat` 或 `ucode-mod-socket` 的精简固件（如 OpenWrt 25.12 默认环境）：

```bash
rddnsd ctl [--socket /var/run/rddns/control.sock] <method> [<params_json>]
```

- **标准输出**：服务端原始单行 JSON 响应。
- **退出码**：响应中 `ok == true` 返回 `0`，否则返回 `1`。

示例：
```bash
# 健康检查
rddnsd ctl get_health

# 查询内置 DNS 服务商元数据（用于动态表单渲染）
rddnsd ctl list_dns_providers

# 查询通知渠道、事件与模板变量元数据
rddnsd ctl list_notify_channels

# 查询全量状态 / 单条记录状态
rddnsd ctl get_status
rddnsd ctl get_record '{"record":"home_v4"}'

# 执行只读 Dry-Run 诊断
rddnsd ctl diagnose_record '{"record":"home_v4"}'
```

---

## 2. 统一响应信封

所有接口均返回统一 JSON 结构：

**成功响应**：
```json
{
  "ok": true,
  "api_version": 1,
  "data": { ... }
}
```

**失败响应**：
```json
{
  "ok": false,
  "api_version": 1,
  "error": "具体错误说明（已执行全链路凭据脱敏）"
}
```

---

## 3. 控制面 RPC 接口全集

### 3.1 `get_health` — 轻量健康检查

用于 Web 控制台顶栏状态灯、探活监控与摘要统计。

- **请求**：`{"method": "get_health", "params": {}}`
- **响应 `data`**：
  ```json
  {
    "version": "1.0.0",
    "uptime_sec": 86420,
    "record_count": 2,
    "ok_count": 2,
    "degraded_count": 0,
    "halted_count": 0
  }
  ```
  | 字段 | 类型 | 说明 |
  | :--- | :--- | :--- |
  | `version` | string | `rddnsd` 版本号 |
  | `uptime_sec` | u64 | 守护进程运行时长（秒） |
  | `record_count` | usize | 已加载记录总数 |
  | `ok_count` | usize | 处于 `ok` 状态的记录数 |
  | `degraded_count` | usize | 处于 `backoff` 或 `halted` 状态的记录数 |
  | `halted_count` | usize | 处于 `halted` 熔断状态的记录数 |

---

### 3.2 `list_dns_providers` — 查询内置 DNS 服务商元数据

特指 DNS 服务商列表，供外部前端动态生成 DNS 记录与凭据表单，避免硬编码。

- **请求**：`{"method": "list_dns_providers", "params": {}}`
- **响应 `data`**：
  ```json
  {
    "dns_providers": [
      {
        "id": "cloudflare",
        "required_credentials": ["token"],
        "optional_credentials": ["zone_id"],
        "supports_proxied": true
      },
      {
        "id": "aliyun",
        "required_credentials": ["access_key_id", "access_key_secret"],
        "optional_credentials": [],
        "supports_proxied": false
      },
      {
        "id": "tencent",
        "required_credentials": ["access_key_id", "access_key_secret"],
        "optional_credentials": [],
        "supports_proxied": false
      }
    ]
  }
  ```

---

### 3.3 `list_notify_channels` — 查询通知渠道与模板变量元数据

与 `list_dns_providers` 并列，专门返回通知渠道（`channels`）、触发事件（`events`）与可用模板占位符（`template_variables`），供外部控制台渲染通知配置与模板编辑器。

- **请求**：`{"method": "list_notify_channels", "params": {}}`
- **响应 `data`**：
  ```json
  {
    "channels": [
      {
        "id": "custom",
        "required_fields": ["url"],
        "optional_fields": ["method", "headers", "body_template", "event_templates", "ca_file", "insecure_skip_verify"]
      },
      {
        "id": "bark",
        "required_fields": ["url"],
        "optional_fields": ["title_template", "body_template", "event_templates", "headers", "ca_file", "insecure_skip_verify"]
      },
      {
        "id": "telegram",
        "required_fields": ["chat_id"],
        "optional_fields": ["bot_token", "url", "title_template", "body_template", "event_templates", "headers", "ca_file", "insecure_skip_verify"]
      }
    ],
    "events": ["ip_updated", "backoff_reached", "halted", "recovered"],
    "template_variables": [
      "event",
      "domain",
      "record_id",
      "provider",
      "record_type",
      "state",
      "old_ip",
      "new_ip",
      "consecutive_failures",
      "error",
      "timestamp",
      "time_utc"
    ]
  }
  ```

---

### 3.4 `get_status` — 全量运行状态快照

返回进程概览与所有记录的当前状态、检测到的 IP、DNS 解析 IP、退避时间及最近错误。

- **请求**：`{"method": "get_status", "params": {}}`
- **响应 `data`**：
  ```json
  {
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
  ```

#### `state` 枚举值说明

| 状态值 | 含义 | 说明 |
| :--- | :--- | :--- |
| `idle` | 空闲 / 已禁用 | 初始态或 `enabled: false` |
| `checking` | 巡检中 | 正在提取本机 IP 或解析 DNS |
| `updating` | 同步中 | 正在调用云服务商 API 写入记录 |
| `ok` | 正常 | 本机公网 IP 与目标 DNS 记录一致 |
| `backoff` | 退避重试中 | 临时错误触发指数退避（30s 起步，±10% 抖动，上限 `max_backoff`） |
| `halted` | 致命错误熔断 | 鉴权失败（401/403）、域名不存在或配置错误；已停止自动请求，需人工修复后通过 `reload_config` / `clear_record_error` / `sync_record` 解除 |

---

### 3.5 `get_record` — 查询单条记录状态

- **请求**：`{"method": "get_record", "params": {"record": "home_v4"}}`
- **响应 `data`**：单条 `RecordStatusSnapshot` 对象（字段同 `get_status.records.<id>`）。
- **错误**：当 `record` 缺失或不存在时返回 `ok: false`。

---

### 3.6 `diagnose_record` — 分步 Dry-Run 诊断（只查不写）

依次执行本机 IP 探测、UDP DNS 解析、服务商鉴权与记录查询（**不执行任何写操作**），返回每步结果与毫秒耗时。

- **请求**：`{"method": "diagnose_record", "params": {"record": "home_v4"}}`
- **响应 `data`**：
  ```json
  {
    "ok": true,
    "steps": [
      {
        "step": "detect_ip",
        "ok": true,
        "ms": 2,
        "detail": "203.0.113.10 (via pppoe-wan)"
      },
      {
        "step": "dns_resolve",
        "ok": true,
        "ms": 24,
        "detail": "203.0.113.9"
      },
      {
        "step": "provider_auth",
        "ok": true,
        "ms": 186,
        "detail": "dry_run_ok (record found: 203.0.113.9)"
      }
    ]
  }
  ```
  > 注：外层 `ok: true` 表示 RPC 执行完成；诊断是否全部通过以 `data.ok` 为准。所有 `detail` 字段均经过凭据脱敏管道处理。

---

### 3.7 `sync_record` — 立即触发同步

跳过防抖与退避等待，立即将目标记录加入下一次调度周期（若原处于 `halted` 会同时解除熔断）。

- **请求（单条）**：`{"method": "sync_record", "params": {"record": "home_v4"}}`
- **请求（全部启用记录）**：`{"method": "sync_record", "params": {}}`
- **响应 `data`**：
  ```json
  {
    "queued": ["home_v4"]
  }
  ```

---

### 3.8 `clear_record_error` — 清除错误与熔断状态

将目标记录的 `state` 重置为 `idle`，清零 `consecutive_failures`、`next_retry_ts`、`last_error`，并立即安排重新检查。

- **请求（单条）**：`{"method": "clear_record_error", "params": {"record": "home_v4"}}`
- **请求（全部异常记录）**：`{"method": "clear_record_error", "params": {}}`
- **响应 `data`**：
  ```json
  {
    "cleared": ["home_v4"]
  }
  ```

---

### 3.9 `reload_config` — 原子热重载配置

重新读取 `--config` 指定的 JSON 文件。整个流程严格原子化：先完成配置校验、主链路严格 TLS 客户端、UDP DNS 解析器与 Webhook 客户端的完整构建，**全部成功后一次性提交切换**；任意步骤失败均返回 `ok: false` 并完整保留旧配置与旧运行态。

- **请求**：`{"method": "reload_config", "params": {}}`
- **响应 `data`**：
  ```json
  {
    "queued": ["home_v4"]
  }
  ```

---

## 4. 系统信号契约

| 信号 | 行为 |
| :--- | :--- |
| `SIGHUP` | 唤醒主循环并执行与 `reload_config` 等价的原子热重载 |
| `SIGTERM` / `SIGINT` | 优雅停止主循环，自动删除 `control.sock` 后退出 |

---

## 5. 运行时配置契约（`config.json`）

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
    "dns_servers": [],
    "ip4_urls": [
      "https://4.ipw.cn",
      "https://api4.ipify.org",
      "https://ipv4.icanhazip.com"
    ],
    "ip6_urls": [
      "https://6.ipw.cn",
      "https://api6.ipify.org",
      "https://ipv6.icanhazip.com"
    ],
    "webhook": {
      "enabled": false,
      "type": "custom",
      "url": "",
      "method": "POST",
      "timeout": 10,
      "ca_file": "",
      "insecure_skip_verify": false,
      "headers": {},
      "bot_token": "",
      "chat_id": "",
      "title_template": "",
      "body_template": "",
      "event_templates": {}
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
      "fallback_to_url": false,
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

### 关键字段与兜底行为说明

1. **`global.dns_servers`**：可选数组。优先使用显式配置项；为空时自动解析系统 `/etc/resolv.conf` 中的 `nameserver`；并自动追加 `223.5.5.5:53`、`119.29.29.29:53`、`1.1.1.1:53` 作为多级回退。
2. **`records[].fallback_to_url`**：当 `ip_source == "interface"` 且网卡读取失败、仅存在私网/CGNAT IPv4 或无有效全局单播 IPv6 时，设为 `true` 可自动回退至 `ip4_urls` / `ip6_urls` 执行多级 URL 探测。
3. **`records[].proxied`**：仅 Cloudflare 生效。开启后自动跳过 `detected_ip == dns_ip` 比对，改用 `detected_ip == last_synced_ip` 短路，避免代理边缘 IP 引发重复更新。
4. **TLS 安全边界**：主链路（DNS API 与公网 IP 探测）强制严格校验服务器证书（内置 `webpki-roots`，可选 `global.ca_file`），不提供跳过开关；`global.webhook` 使用独立 TLS 上下文，按需支持 `webhook.ca_file` 或 `webhook.insecure_skip_verify`。

---

## 6. Webhook 通知格式

仅在以下状态跃迁时通过独立后台线程异步投递（失败自动执行 2 次短间隔重试 `1s -> 3s`，不阻塞主状态机）：
- `ip_updated`：记录创建或更新成功
- `backoff_reached`：连续失败达到 3 次进入退避告警
- `halted`：触发致命错误进入熔断
- `recovered`：从 `backoff` 或 `halted` 恢复至 `ok`

### 6.1 模板自定义与三级兜底

所有渠道（`bark` / `telegram` / `custom`）均支持零依赖双层占位符模板，优先级按以下顺序三级回退：

1. `webhook.event_templates.<event>.title` / `.body`（按事件定制）
2. `webhook.title_template` / `webhook.body_template`（全局通用模板）
3. 内置默认摘要文案

支持的占位符变量（也可通过 `list_notify_channels` 动态获取）：
`{{event}}`、`{{domain}}`、`{{record_id}}`、`{{provider}}`、`{{record_type}}`、`{{state}}`、`{{old_ip}}`、`{{new_ip}}`、`{{consecutive_failures}}`、`{{error}}`、`{{timestamp}}`、`{{time_utc}}`。

- `bark` 与 `telegram` 渲染纯文本后由 `serde_json` 统一序列化，天然免疫引号/换行转义问题；
- `custom` 在 `Content-Type` 为 `application/json` 时，自动对占位符值执行 JSON 字符串内容转义。

### 6.2 `type = "bark"`

向 `webhook.url`（例如 `https://api.day.app/<key>` 或自建 Bark 地址）发送 `POST application/json`：
```json
{
  "title": "RDDNS IP Updated: home.example.com",
  "body": "record=home_v4 (A) 203.0.113.9 -> 203.0.113.10",
  "group": "rddns"
}
```

### 6.3 `type = "telegram"`

向 `webhook.url`（为空时自动拼接 `https://api.telegram.org/bot<bot_token>/sendMessage`）发送 `POST application/json`：
```json
{
  "chat_id": "987654321",
  "text": "RDDNS IP Updated: home.example.com\nrecord=home_v4 (A) 203.0.113.9 -> 203.0.113.10"
}
```

### 6.4 `type = "custom"`（默认）

- 若 `body_template` 与 `event_templates.<event>.body` 均为空，发送标准结构化 JSON：
  ```json
  {
    "event": "ip_updated",
    "timestamp": 1735512000,
    "record_id": "home_v4",
    "provider": "cloudflare",
    "domain": "home.example.com",
    "record_type": "A",
    "state": "ok",
    "old_ip": "203.0.113.9",
    "new_ip": "203.0.113.10",
    "consecutive_failures": 0,
    "error": ""
  }
  ```
- 若配置了模板，按 6.1 占位符规则渲染并发送。

---

## 7. 外部集成示例

### 7.1 OpenWrt `rpcd` ucode 插件（零依赖调用）

```javascript
import * as fs from 'fs';

function call_rddns(method, params) {
    let args = ['/usr/bin/rddnsd', 'ctl', '--socket', '/var/run/rddns/control.sock', method];
    if (params)
        push(args, sprintf('%J', params));
    let p = fs.popen(args, 'r');
    if (!p)
        return { ok: false, error: 'failed to invoke rddnsd ctl' };
    let out = p.read('all');
    p.close();
    try {
        return json(out);
    } catch (e) {
        return { ok: false, error: 'invalid response from rddnsd' };
    }
}
```

### 7.2 Python Web 控制台直连 Unix Socket

```python
import json, socket

def rddns_rpc(method: str, params: dict | None = None, sock_path: str = "/var/run/rddns/control.sock") -> dict:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(30)
        s.connect(sock_path)
        s.sendall((json.dumps({"method": method, "params": params or {}}) + "\n").encode("utf-8"))
        data = b""
        while not data.endswith(b"\n"):
            chunk = s.recv(4096)
            if not chunk:
                break
            data += chunk
    return json.loads(data.decode("utf-8").strip())
```
