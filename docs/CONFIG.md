# rddns 配置文件完整说明（`config.json`）

本文档详细说明 `rddnsd` 运行时配置文件（默认 `/var/run/rddns/config.json`，建议文件权限 `0600`）的全部字段、默认值、静态校验规则与典型场景示例。可直接复制根目录 [config.example.json](../config.example.json) 修改使用。

---

## 1. 命令行参数与优先级

```bash
rddnsd [--config <path>] [--socket <path>] [--timezone <tz>] [--log-level <level>]
```

| 参数 | 短参数 | 默认值 | 说明 |
| :--- | :--- | :--- | :--- |
| `--config` | `-c` | `/var/run/rddns/config.json` | 配置文件路径 |
| `--socket` | `-s` | `/var/run/rddns/control.sock` | 控制面 Unix Domain Socket 路径（自动 `chmod 0600`） |
| `--timezone` | `-z` | （读取 `global.timezone`） | 显式覆盖通知时间显示时区，优先级高于配置文件，热重载时保持生效 |
| `--log-level` | `-l` | （读取 `global.log_level`） | 显式覆盖日志级别（`error`/`warn`/`info`/`debug`），优先级高于配置文件，热重载时保持生效 |

> **OpenWrt `procd` / `logread` 分级适配**：`INFO` 与 `DEBUG` 日志输出至 `stdout`（立即 flush，由 `procd` 归入 `daemon.info`），`WARN` 与 `ERROR` 输出至 `stderr`（由 `procd` 归入 `daemon.err`），避免常规运行日志在系统日志中被误标为错误级别。

---

## 2. 全局配置（`global`）

| 字段 | 类型 | 必填 | 默认值 | 校验规则与说明 |
| :--- | :--- | :--- | :--- | :--- |
| `log_level` | string | 否 | `"info"` | 日志级别：`error` / `warn` / `info` / `debug` |
| `log_file` | string | 否 | `""` | 可选独立日志文件路径（如 `/var/log/rddns.log`）；为空时输出至 `stdout`/`stderr`，非空时写入带时区时间戳的独立日志文件 |
| `log_max_kb` | u64 | 否 | `512` | 独立日志文件体积上限（KB），超出后按行边界自动截断保留最新一半日志 |
| `timezone` | string | 否 | `"UTC"` | 通知时间与 `{{time_local}}` 时区。支持 `UTC`、`Z`、`Asia/Shanghai`、`Asia/Hong_Kong`、`Asia/Taipei`、`Asia/Singapore`、`Asia/Tokyo`、`+08:00`、`UTC+8`、`-05:00` 等；非法格式将拒绝加载 |
| `check_interval` | u64 | 否 | `600` | 兜底巡检周期（秒），必须 `> 0` |
| `debounce_sec` | u64 | 否 | `5` | RTNETLINK 网卡变更与热重载防抖静默期（秒） |
| `http_timeout` | u64 | 否 | `15` | DNS API、URL 探测与 `ip_cmd` 超时上限（秒），必须 `> 0` |
| `dns_timeout` | u64 | 否 | `3` | 单次 UDP DNS 解析超时（秒），必须 `> 0` |
| `max_backoff` | u64 | 否 | `3600` | 临时故障指数退避上限（秒），必须 `>= 30` |
| `backoff_notify_threshold` | u32 | 否 | `3` | 连续临时失败达到此次数后触发 `backoff_reached` 告警；设为 `0` 表示关闭退避告警 |
| `provider_verify_cooldown_sec` | u64 | 否 | `1800` | 非代理记录经服务商权威核验一致后的冷却期（秒）；冷却期内即使递归 DNS 仍返回旧缓存也跳过重复查询服务商 API，且不将状态 `dns_ip` 回退为旧缓存值。设为 `0` 表示关闭冷却 |
| `ca_file` | string | 否 | `""` | 主链路可选自定义 PEM CA 文件路径；为空时使用内置 `webpki-roots`；非空时校验文件必须存在 |
| `dns_servers` | string[] | 否 | `[]` | 上游 UDP DNS 服务器（如 `["1.1.1.1:53", "223.5.5.5"]`）；为空时读取 `/etc/resolv.conf`，并在末尾自动追加内置公共 DNS 兜底与 `Last-Good-First` 记忆 |
| `ip4_urls` | string[] | 否 | `["https://4.ipw.cn", "https://myip4.ipip.net", "https://ddns.oray.com/checkip", "https://ip.3322.net"]` | IPv4 URL 探测源列表（须 `http://` 或 `https://` 开头），默认采用国内直连源并支持从带前后文/HTML 文本中提取公网 IP，支持 `Last-Good-First` 轮转 |
| `ip4_force_v4` | bool | 否 | `true` | 请求 `ip4_urls` 时强制使用 IPv4-only 拨号，避免双栈探测站返回 IPv6 |
| `ip6_urls` | string[] | 否 | `["https://6.ipw.cn", "https://speed.neu6.edu.cn/getIP.php"]` | IPv6 URL 探测源列表（须 `http://` 或 `https://` 开头），默认采用国内直连源并支持文本提取与 `Last-Good-First` 轮转 |
| `ip6_force_v6` | bool | 否 | `true` | 请求 `ip6_urls` 时强制使用 IPv6-only 拨号 |
| `probe_bind_device` | string | 否 | `""` | Linux 专用：仅对公网 IP 探测请求绑定出口网卡（`SO_BINDTODEVICE`），绕过透明代理，不影响 DNS 服务商与通知流量 |
| `probe_so_mark` | u32 | 否 | `0` | Linux 专用：仅对公网 IP 探测请求附加防火墙标记（`SO_MARK`），绕过透明代理策略路由，`0` 表示禁用 |
| `on_updated_cmd` | string | 否 | `""` | 全局默认后置联动命令，任意记录真实更新成功后通过 `/bin/sh -c` 异步执行，通过 `RDDNS_RECORD_ID` / `RDDNS_PROVIDER` / `RDDNS_DOMAIN` / `RDDNS_RECORD_TYPE` / `RDDNS_OLD_IP` / `RDDNS_NEW_IP` / `RDDNS_TIMESTAMP` 环境变量传递上下文 |
| `hook_timeout` | u64 | 否 | `30` | 后置联动命令执行超时上限（秒），必须 `> 0` |

---

## 3. 通知配置（`global.webhook`）

通知使用独立后台线程（失败自动重试 `1s -> 3s`）与独立 TLS 上下文，与主链路 DNS API 严格隔离。

| 字段 | 类型 | 必填 | 默认值 | 校验规则与说明 |
| :--- | :--- | :--- | :--- | :--- |
| `enabled` | bool | 否 | `false` | 是否启用状态跃迁通知 |
| `type` | string | 否 | `"custom"` | 渠道类型：`custom` / `bark` / `telegram` |
| `url` | string | 条件必填 | `""` | `custom` 与 `bark` 必填；`telegram` 可选（留空自动拼接官方 API；填反代基础前缀如 `https://tg.example.com` 或 `https://proxy.example.com/https://api.telegram.org` 且配了 `bot_token` 时自动补全 `/bot<token>/sendMessage`；填完整地址则原样使用）；非空须 `http://` 或 `https://` 开头 |
| `method` | string | 否 | `"POST"` | 仅 `custom` 生效：`GET` / `POST` / `PUT` / `DELETE` |
| `timeout` | u64 | 否 | `10` | 单次通知请求超时（秒） |
| `ca_file` | string | 否 | `""` | 仅作用于 Webhook 的自签 CA PEM 文件路径；非空时校验文件存在 |
| `insecure_skip_verify` | bool | 否 | `false` | 仅作用于 Webhook，设为 `true` 时跳过证书校验（绝不影响主链路 DNS API） |
| `headers` | object | 否 | `{}` | 附加自定义 HTTP 请求头（含 `auth`/`token`/`secret` 的头值自动脱敏） |
| `bot_token` | string | 条件必填 | `""` | `telegram` 未填写完整 `url` 时必填；自动纳入脱敏管道 |
| `chat_id` | string | 条件必填 | `""` | `telegram` 必填（频道或会话 ID） |
| `parse_mode` | string | 否 | `""` | `telegram` 解析模式：`HTML` / `Markdown` / `MarkdownV2`；留空且未自定义模板时默认使用 `HTML` |
| `title_template` | string | 否 | `""` | 全局自定义标题模板（空则用内置默认标题） |
| `body_template` | string | 否 | `""` | 全局自定义正文模板（空则用内置默认模板；`custom` 在 JSON Content-Type 下自动转义变量值） |
| `event_templates` | object | 否 | `{}` | 按事件覆盖模板，键为 `ip_updated` / `backoff_reached` / `halted` / `recovered`，值为 `{"title": "...", "body": "..."}` |
| `events` | string[] | 否 | `[]` | 订阅事件白名单（`ip_updated` / `backoff_reached` / `halted` / `recovered`）；为空表示订阅全部事件 |
| `batch_window_sec` | u64 | 否 | `0` | 批次聚合窗口（秒）；`> 0` 时将窗口内同类型事件合并为单条摘要推送，防止双栈/多域名重拨刷屏，`0` 表示逐条发送 |

---

## 4. DNS 记录配置（`records[]`）

每条记录独立运行状态机、IP 探测、防抖、退避与熔断，IPv4（`A`）与 IPv6（`AAAA`）完全独立配置、互不阻塞。

> **草稿记录宽容规则**：当 `enabled: false` 时，仅校验 `id` 非空且唯一，允许凭据或网卡暂空；当 `enabled: true` 时，加载与 `reload_config` 阶段会严格执行全部必填项静态校验并返回精确定位到 `record '<id>'` 的错误提示。

| 字段 | 类型 | 必填（启用时） | 默认值 | 校验规则与说明 |
| :--- | :--- | :--- | :--- | :--- |
| `id` | string | **是** | — | 唯一记录标识，非空且不可重复 |
| `enabled` | bool | 否 | `true` | 是否启用本条记录 |
| `provider` | string | **是** | — | DNS 服务商：`cloudflare` / `aliyun` / `tencent` |
| `domain` | string | **是** | — | 完整域名（如 `home.example.com`、根域名 `example.com` 或泛域名 `*.home.example.com`） |
| `zone` | string | 否 | `""` | 可选主域名覆盖（如 `example.com.cn`）；为空时自动调用服务商接口按最长后缀匹配 |
| `record_type` | string | **是** | — | `"A"`（IPv4）或 `"AAAA"`（IPv6） |
| `ip_source` | string | **是** | — | 获取方式：`"interface"`（网卡直读）/ `"url"`（多路 URL 探测）/ `"cmd"`（外部命令 stdout）/ `"neighbor"`（Linux 内核 NDP 邻居表按 MAC 发现内网主机 IPv6）/ `"ipv6_prefix"`（接口 IPv6 前缀 + 主机后缀拼接） |
| `device` | string | 条件必填 | `""` | `ip_source = "interface"`（且 `fallback_to_url = false`）或 `ip_source = "ipv6_prefix"` 时必填，为 Linux 内核网卡名（如 `pppoe-wan`、`br-lan`）；`neighbor` 模式下可选用于限定查询接口 |
| `ip_cmd` | string | 条件必填 | `""` | `ip_source = "cmd"` 时必填，通过 `/bin/sh -c` 带超时执行并读取 stdout 首行公网 IP |
| `neighbor_mac` | string | 条件必填 | `""` | `ip_source = "neighbor"` 时必填，目标内网设备 MAC（如 `aa:bb:cc:dd:ee:ff`） |
| `ipv6_suffix` | string | 条件必填 | `""` | `ip_source = "ipv6_prefix"` 时必填，主机后缀（如 `::10:2`）或 `eui64:<MAC>`（自动按 RFC 4291 计算接口标识） |
| `ipv6_prefix_len` | u8 | 否 | `0` | `ip_source = "ipv6_prefix"` 生效，前缀掩码位数（`0` 自动继承接口地址前缀长度，或填 `1..=127`） |
| `ipv6_match` | string | 否 | `""` | IPv6 `interface` / `neighbor` / `ipv6_prefix` 模式生效，精准筛选规则（见第 5 节） |
| `fallback_to_url` | bool | 否 | `false` | `interface` 或 `cmd` 模式读取失败/仅含私网地址时，自动回退至 `ip4_urls` / `ip6_urls` |
| `prefer_eui64` | bool | 否 | `false` | IPv6 模式下优先选择稳定/EUI-64 地址 |
| `ttl` | u32 | 否 | `300` | DNS 记录 TTL（秒），必须 `> 0` |
| `proxied` | bool | 否 | `false` | 仅 Cloudflare 生效；开启后跳过 `dns_ip == detected_ip` 比对以免代理边缘 IP 引发重复请求 |
| `on_updated_cmd` | string | 否 | `""` | 记录级后置联动命令覆盖；留空继承 `global.on_updated_cmd`，填 `"none"` 显式禁用 |
| `credentials` | object | **是** | `{}` | 服务商鉴权凭据（见第 6 节） |

---

## 5. `ipv6_match` 筛选语法速查

用于多前缀/多地址网卡下精准锁定目标全局单播 IPv6 地址（自动剔除 `fe80::/10`、`fc00::/7` 与 `deprecated` 地址）：

| 语法 | 示例 | 匹配行为 |
| :--- | :--- | :--- |
| `@<n>`（1-based 序号） | `@1`、`@2` | 按有效生命周期降序排列后取第 `n` 个地址 |
| `prefix:<str>` 或 `<str>:` | `240e:`、`prefix:2409:8a` | 匹配规范小写 IPv6 字符串前缀 |
| `suffix:<str>` 或 `:<str>` | `::100`、`suffix::abcd` | 匹配规范小写 IPv6 字符串后缀 |
| `*` 通配符 | `240e:*:100` | 按通配符匹配任意中间段 |
| 纯子串 | `30b2` | 包含该子串即匹配 |

---

## 6. 服务商凭据要求（`records[].credentials`）

| 服务商 | 必填凭据字段 | 可选字段 | 最小权限建议 |
| :--- | :--- | :--- | :--- |
| `cloudflare` | `token` | `zone_id` | API Token：`Zone:DNS:Edit`（若未填 `zone_id` 需加 `Zone:Zone:Read`） |
| `aliyun` | `access_key_id`、`access_key_secret` | — | RAM 授权 `AliyunDNSFullAccess` 或仅目标域名解析读写权限 |
| `tencent` | `access_key_id`、`access_key_secret` | — | CAM 授权 `QcloudDNSPodFullAccess` 或 DNSPod 记录读写权限 |

---

## 7. 常见静态校验报错对照

启动或执行 `reload_config`（原子热重载）时，若配置缺失必要参数会直接拒绝加载并保留旧配置：

| 报错信息 | 原因与修复方式 |
| :--- | :--- |
| `unsupported timezone '...'` | `global.timezone` 或 `--timezone` 格式无效，改为 `UTC`、`Asia/Shanghai`、`+08:00` 等 |
| `record '<id>': cloudflare: credentials.token is required` | 启用的 Cloudflare 记录未填写 `credentials.token` |
| `record '<id>': device is required when ip_source is 'interface'` | `interface` 模式未填 `device`，需填内核网卡名或开启 `fallback_to_url: true` |
| `record '<id>': ip_cmd is required when ip_source is 'cmd'` | `cmd` 模式未填写 `ip_cmd` 命令 |
| `global.webhook.chat_id is required for telegram webhook` | 启用 Telegram 通知但缺少 `chat_id` |
| `global.ca_file does not exist or is not a file` | 配置的 CA 证书路径不存在，核对路径与权限 |
