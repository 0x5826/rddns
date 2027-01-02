use crate::config::WebhookConfig;
use crate::core::hmac::{format_timestamp_with_tz, format_utc_iso8601};
use crate::core::redact::{Logger, Redactor};
use crate::core::traits::{
    HttpClient, HttpIpFamily, HttpMethod, HttpRequest, Notifier, NotifyEvent, NotifyEventKind,
};
use serde::Serialize;
use serde_json::json;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::mpsc::{self, RecvTimeoutError, SyncSender};
use std::thread;
use std::time::{Duration, Instant};

pub const WEBHOOK_VARIABLES: &[&str] = &[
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
    "time_utc",
    "time_local",
];

/// Returns true if `kind` is enabled in `cfg.events` (empty list allows all events for compatibility).
pub fn webhook_event_allowed(cfg: &WebhookConfig, kind: NotifyEventKind) -> bool {
    if cfg.events.is_empty() {
        return true;
    }
    let want = kind.as_str();
    cfg.events
        .iter()
        .any(|e| e.trim().eq_ignore_ascii_case(want))
}

fn parse_method(method: &str) -> HttpMethod {
    match method.trim().to_ascii_uppercase().as_str() {
        "GET" => HttpMethod::Get,
        "PUT" => HttpMethod::Put,
        "DELETE" => HttpMethod::Delete,
        _ => HttpMethod::Post,
    }
}

fn default_summary(ev: &NotifyEvent, timezone: &str) -> (String, String) {
    let time_str = format_timestamp_with_tz(ev.timestamp, timezone);
    let title = match ev.event {
        NotifyEventKind::IpUpdated => "RDDNS 更新成功".to_string(),
        NotifyEventKind::BackoffReached => "RDDNS 同步异常".to_string(),
        NotifyEventKind::Halted => "RDDNS 已熔断".to_string(),
        NotifyEventKind::Recovered => "RDDNS 已恢复".to_string(),
    };
    let body = match ev.event {
        NotifyEventKind::IpUpdated => format!(
            "服务商：{}\n域名：{}\n记录类型：{}\n原地址：{}\n新地址：{}\n更新时间：{}",
            ev.provider,
            ev.domain,
            ev.record_type,
            if ev.old_ip.is_empty() {
                "无"
            } else {
                &ev.old_ip
            },
            ev.new_ip,
            time_str
        ),
        NotifyEventKind::BackoffReached => format!(
            "服务商：{}\n域名：{}\n记录类型：{}\n连续失败：{} 次\n原因：{}\n更新时间：{}",
            ev.provider, ev.domain, ev.record_type, ev.consecutive_failures, ev.error, time_str
        ),
        NotifyEventKind::Halted => format!(
            "服务商：{}\n域名：{}\n记录类型：{}\n状态：已停止自动重试，请检查配置或凭据\n原因：{}\n更新时间：{}",
            ev.provider, ev.domain, ev.record_type, ev.error, time_str
        ),
        NotifyEventKind::Recovered => format!(
            "服务商：{}\n域名：{}\n记录类型：{}\n当前地址：{}\n更新时间：{}",
            ev.provider, ev.domain, ev.record_type, ev.new_ip, time_str
        ),
    };
    (title, body)
}

fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            c => out.push(c),
        }
    }
    out
}

fn default_telegram_html(ev: &NotifyEvent, timezone: &str) -> String {
    let time_str = format_timestamp_with_tz(ev.timestamp, timezone);
    let domain = escape_html(&ev.domain);
    let rtype = escape_html(&ev.record_type);
    let provider = escape_html(&ev.provider);
    let old_ip = if ev.old_ip.is_empty() {
        "无".to_string()
    } else {
        format!("<code>{}</code>", escape_html(&ev.old_ip))
    };
    let new_ip = escape_html(&ev.new_ip);
    let err = escape_html(&ev.error);

    match ev.event {
        NotifyEventKind::IpUpdated => format!(
            "<b>RDDNS 更新成功</b>\n\n\
             服务商：<code>{}</code>\n\
             域名：<code>{}</code>\n\
             记录类型：<code>{}</code>\n\
             原地址：{}\n\
             新地址：<code>{}</code>\n\
             更新时间：<code>{}</code>",
            provider, domain, rtype, old_ip, new_ip, time_str
        ),
        NotifyEventKind::BackoffReached => format!(
            "<b>RDDNS 同步异常</b>\n\n\
             服务商：<code>{}</code>\n\
             域名：<code>{}</code>\n\
             记录类型：<code>{}</code>\n\
             连续失败：<b>{} 次</b>\n\
             原因：<code>{}</code>\n\
             更新时间：<code>{}</code>",
            provider, domain, rtype, ev.consecutive_failures, err, time_str
        ),
        NotifyEventKind::Halted => format!(
            "<b>RDDNS 已熔断</b>\n\n\
             服务商：<code>{}</code>\n\
             域名：<code>{}</code>\n\
             记录类型：<code>{}</code>\n\
             状态：已停止自动重试，请检查配置或凭据\n\
             原因：<code>{}</code>\n\
             更新时间：<code>{}</code>",
            provider, domain, rtype, err, time_str
        ),
        NotifyEventKind::Recovered => format!(
            "<b>RDDNS 已恢复</b>\n\n\
             服务商：<code>{}</code>\n\
             域名：<code>{}</code>\n\
             记录类型：<code>{}</code>\n\
             当前地址：<code>{}</code>\n\
             更新时间：<code>{}</code>",
            provider, domain, rtype, new_ip, time_str
        ),
    }
}

fn escape_json_string_content(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

pub fn render_template(template: &str, ev: &NotifyEvent, json_escape: bool) -> String {
    render_template_with_tz(template, ev, "UTC", json_escape)
}

pub fn render_template_with_tz(
    template: &str,
    ev: &NotifyEvent,
    timezone: &str,
    json_escape: bool,
) -> String {
    let val = |raw: &str| -> String {
        if json_escape {
            escape_json_string_content(raw)
        } else {
            raw.to_string()
        }
    };
    let ts_str = ev.timestamp.to_string();
    let time_utc = format_utc_iso8601(ev.timestamp);
    let time_local = format_timestamp_with_tz(ev.timestamp, timezone);
    let failures_str = ev.consecutive_failures.to_string();

    template
        .replace("{{event}}", &val(ev.event.as_str()))
        .replace("{{timestamp}}", &ts_str)
        .replace("{{time_utc}}", &val(&time_utc))
        .replace("{{time_local}}", &val(&time_local))
        .replace("{{record_id}}", &val(&ev.record_id))
        .replace("{{provider}}", &val(&ev.provider))
        .replace("{{domain}}", &val(&ev.domain))
        .replace("{{record_type}}", &val(&ev.record_type))
        .replace("{{state}}", &val(&ev.state))
        .replace("{{old_ip}}", &val(&ev.old_ip))
        .replace("{{new_ip}}", &val(&ev.new_ip))
        .replace("{{consecutive_failures}}", &failures_str)
        .replace("{{error}}", &val(&ev.error))
}

/// Resolves effective `(title, body)` using 3-tier fallback:
/// `event_templates[event]` -> global `title_template`/`body_template` -> built-in default summary.
fn resolve_rendered_message(
    cfg: &WebhookConfig,
    ev: &NotifyEvent,
    timezone: &str,
) -> (String, String) {
    let (default_title, default_body) = default_summary(ev, timezone);
    let ev_tpl = cfg.event_templates.get(ev.event.as_str());

    let title_tpl = ev_tpl
        .map(|t| t.title.as_str())
        .filter(|s| !s.is_empty())
        .or_else(|| (!cfg.title_template.is_empty()).then_some(cfg.title_template.as_str()));

    let body_tpl = ev_tpl
        .map(|t| t.body.as_str())
        .filter(|s| !s.is_empty())
        .or_else(|| (!cfg.body_template.is_empty()).then_some(cfg.body_template.as_str()));

    let title = title_tpl
        .map(|t| render_template_with_tz(t, ev, timezone, false))
        .unwrap_or(default_title);
    let body = body_tpl
        .map(|t| render_template_with_tz(t, ev, timezone, false))
        .unwrap_or(default_body);
    (title, body)
}

fn is_json_content_type(headers: &[(String, String)]) -> bool {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        .map(|(_, v)| v.to_ascii_lowercase().contains("application/json"))
        .unwrap_or(true)
}

fn resolve_telegram_url(raw_url: &str, raw_token: &str) -> Result<String, String> {
    let url = raw_url.trim();
    let token = raw_token.trim();

    if url.is_empty() {
        if token.is_empty() {
            return Err("telegram webhook requires url or bot_token".to_string());
        }
        return Ok(format!("https://api.telegram.org/bot{}/sendMessage", token));
    }

    let lower = url.to_ascii_lowercase();
    if lower.contains("/sendmessage") || lower.contains("/bot") {
        return Ok(url.to_string());
    }

    if token.is_empty() {
        // Treat as custom endpoint (e.g. local mock server or custom relay without bot_token).
        return Ok(url.to_string());
    }

    let base = url.trim_end_matches('/');
    Ok(format!("{}/bot{}/sendMessage", base, token))
}

/// Builds an HTTP request for Bark, Telegram, or Custom webhook delivery (UTC default).
pub fn build_webhook_request(cfg: &WebhookConfig, ev: &NotifyEvent) -> Result<HttpRequest, String> {
    build_webhook_request_with_tz(cfg, ev, "UTC")
}

/// Builds an HTTP request for Bark, Telegram, or Custom webhook delivery using `timezone`.
pub fn build_webhook_request_with_tz(
    cfg: &WebhookConfig,
    ev: &NotifyEvent,
    timezone: &str,
) -> Result<HttpRequest, String> {
    let kind = cfg.kind.trim().to_ascii_lowercase();
    let mut headers: Vec<(String, String)> = vec![
        ("User-Agent".to_string(), "rddns/1.0".to_string()),
        ("Content-Type".to_string(), "application/json".to_string()),
    ];
    for (k, v) in &cfg.headers {
        if let Some(pos) = headers
            .iter()
            .position(|(ek, _)| ek.eq_ignore_ascii_case(k))
        {
            headers[pos] = (k.clone(), v.clone());
        } else {
            headers.push((k.clone(), v.clone()));
        }
    }

    let (method, url, body) = match kind.as_str() {
        "bark" => {
            if cfg.url.trim().is_empty() {
                return Err("bark webhook requires url".to_string());
            }
            let (title, body_text) = resolve_rendered_message(cfg, ev, timezone);
            let payload = json!({
                "title": title,
                "body": body_text,
                "group": "rddns",
            });
            let bytes = serde_json::to_vec(&payload)
                .map_err(|e| format!("failed to serialize bark payload: {}", e))?;
            (HttpMethod::Post, cfg.url.clone(), Some(bytes))
        }
        "telegram" => {
            if cfg.chat_id.trim().is_empty() {
                return Err("telegram webhook requires chat_id".to_string());
            }
            let url = resolve_telegram_url(&cfg.url, &cfg.bot_token)?;
            let ev_tpl = cfg.event_templates.get(ev.event.as_str());
            let has_custom_title = ev_tpl.map(|t| !t.title.is_empty()).unwrap_or(false)
                || !cfg.title_template.is_empty();
            let has_custom_body = ev_tpl.map(|t| !t.body.is_empty()).unwrap_or(false)
                || !cfg.body_template.is_empty();

            let (text, parse_mode) = if !has_custom_title && !has_custom_body {
                if cfg.parse_mode.trim().is_empty() || cfg.parse_mode.eq_ignore_ascii_case("html") {
                    (
                        default_telegram_html(ev, timezone),
                        Some("HTML".to_string()),
                    )
                } else {
                    let (title, body_text) = resolve_rendered_message(cfg, ev, timezone);
                    (
                        format!("{}\n{}", title, body_text),
                        Some(cfg.parse_mode.trim().to_string()),
                    )
                }
            } else {
                let (title, body_text) = resolve_rendered_message(cfg, ev, timezone);
                let txt = if has_custom_body && !has_custom_title {
                    body_text
                } else {
                    format!("{}\n{}", title, body_text)
                };
                let pm =
                    (!cfg.parse_mode.trim().is_empty()).then(|| cfg.parse_mode.trim().to_string());
                (txt, pm)
            };

            let mut payload = json!({
                "chat_id": cfg.chat_id,
                "text": text,
            });
            if let Some(pm) = parse_mode {
                payload["parse_mode"] = json!(pm);
            }
            let bytes = serde_json::to_vec(&payload)
                .map_err(|e| format!("failed to serialize telegram payload: {}", e))?;
            (HttpMethod::Post, url, Some(bytes))
        }
        _ => {
            if cfg.url.trim().is_empty() {
                return Err("custom webhook requires url".to_string());
            }
            let method = parse_method(&cfg.method);
            let ev_body = cfg
                .event_templates
                .get(ev.event.as_str())
                .map(|t| t.body.as_str())
                .filter(|s| !s.is_empty());
            let custom_tpl = ev_body
                .or_else(|| (!cfg.body_template.is_empty()).then_some(cfg.body_template.as_str()));

            let bytes = if let Some(tpl) = custom_tpl {
                let json_escape = is_json_content_type(&headers);
                render_template_with_tz(tpl, ev, timezone, json_escape).into_bytes()
            } else {
                serde_json::to_vec(ev)
                    .map_err(|e| format!("failed to serialize webhook payload: {}", e))?
            };
            let body = if method == HttpMethod::Get {
                None
            } else {
                Some(bytes)
            };
            (method, cfg.url.clone(), body)
        }
    };

    Ok(HttpRequest {
        method,
        url,
        headers,
        body,
        timeout_sec: cfg.timeout.max(1),
        ip_family: HttpIpFamily::Any,
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct TestNotifyReport {
    pub dry_run: bool,
    pub sent: bool,
    pub http_status: u16,
    pub ms: u64,
    pub method: String,
    pub url: String,
    pub body: String,
}

pub fn parse_notify_event_kind(raw: Option<&str>) -> Result<NotifyEventKind, String> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None | Some("ip_updated") => Ok(NotifyEventKind::IpUpdated),
        Some("backoff_reached") => Ok(NotifyEventKind::BackoffReached),
        Some("halted") => Ok(NotifyEventKind::Halted),
        Some("recovered") => Ok(NotifyEventKind::Recovered),
        Some(other) => Err(format!("unsupported notify event: {}", other)),
    }
}

pub fn run_test_notify(
    http: Option<&dyn HttpClient>,
    cfg: &WebhookConfig,
    event_kind: NotifyEventKind,
    now_unix: u64,
    dry_run: bool,
    redactor: &Redactor,
) -> Result<TestNotifyReport, String> {
    run_test_notify_with_tz(http, cfg, event_kind, now_unix, "UTC", dry_run, redactor)
}

pub fn run_test_notify_with_tz(
    http: Option<&dyn HttpClient>,
    cfg: &WebhookConfig,
    event_kind: NotifyEventKind,
    now_unix: u64,
    timezone: &str,
    dry_run: bool,
    redactor: &Redactor,
) -> Result<TestNotifyReport, String> {
    let sample = NotifyEvent {
        event: event_kind,
        timestamp: now_unix,
        record_id: "test_record".to_string(),
        provider: "cloudflare".to_string(),
        domain: "test.example.com".to_string(),
        record_type: "A".to_string(),
        state: match event_kind {
            NotifyEventKind::BackoffReached => "backoff",
            NotifyEventKind::Halted => "halted",
            _ => "ok",
        }
        .to_string(),
        old_ip: "203.0.113.1".to_string(),
        new_ip: "203.0.113.2".to_string(),
        consecutive_failures: match event_kind {
            NotifyEventKind::BackoffReached => 3,
            NotifyEventKind::Halted => 1,
            _ => 0,
        },
        error: match event_kind {
            NotifyEventKind::BackoffReached => "simulated upstream timeout".to_string(),
            NotifyEventKind::Halted => "simulated auth failure (HTTP 401)".to_string(),
            _ => String::new(),
        },
    };

    let req = build_webhook_request_with_tz(cfg, &sample, timezone)?;
    let safe_url = redactor.redact(&req.url);
    let safe_body = req
        .body
        .as_deref()
        .map(|b| redactor.redact(&String::from_utf8_lossy(b)))
        .unwrap_or_default();

    if dry_run {
        return Ok(TestNotifyReport {
            dry_run: true,
            sent: false,
            http_status: 0,
            ms: 0,
            method: req.method.as_str().to_string(),
            url: safe_url,
            body: safe_body,
        });
    }

    let client = http.ok_or_else(|| "webhook http client is not initialized".to_string())?;
    let started = Instant::now();
    let resp = client.execute(&req).map_err(|e| e.to_string())?;
    let ms = started.elapsed().as_millis() as u64;
    if !(200..300).contains(&resp.status) {
        return Err(format!("webhook HTTP {}", resp.status));
    }

    Ok(TestNotifyReport {
        dry_run: false,
        sent: true,
        http_status: resp.status,
        ms,
        method: req.method.as_str().to_string(),
        url: safe_url,
        body: safe_body,
    })
}

fn default_batch_summary(events: &[NotifyEvent], timezone: &str) -> (String, String) {
    let first = &events[0];
    let last_ts = events
        .iter()
        .map(|e| e.timestamp)
        .max()
        .unwrap_or(first.timestamp);
    let time_str = format_timestamp_with_tz(last_ts, timezone);
    let base_title = match first.event {
        NotifyEventKind::IpUpdated => "RDDNS 更新成功",
        NotifyEventKind::BackoffReached => "RDDNS 同步异常",
        NotifyEventKind::Halted => "RDDNS 已熔断",
        NotifyEventKind::Recovered => "RDDNS 已恢复",
    };
    let title = format!("{} ({}条)", base_title, events.len());
    let mut lines = Vec::with_capacity(events.len() + 1);
    for ev in events {
        let line = match ev.event {
            NotifyEventKind::IpUpdated => {
                let old = if ev.old_ip.is_empty() {
                    "无"
                } else {
                    &ev.old_ip
                };
                format!(
                    "- {} [{}] ({}): {} -> {}",
                    ev.domain, ev.record_type, ev.provider, old, ev.new_ip
                )
            }
            NotifyEventKind::BackoffReached => format!(
                "- {} [{}] ({}): 连续失败 {} 次 ({})",
                ev.domain, ev.record_type, ev.provider, ev.consecutive_failures, ev.error
            ),
            NotifyEventKind::Halted => format!(
                "- {} [{}] ({}): 已熔断 ({})",
                ev.domain, ev.record_type, ev.provider, ev.error
            ),
            NotifyEventKind::Recovered => format!(
                "- {} [{}] ({}): 已恢复 ({})",
                ev.domain, ev.record_type, ev.provider, ev.new_ip
            ),
        };
        lines.push(line);
    }
    lines.push(format!("更新时间：{}", time_str));
    (title, lines.join("\n"))
}

fn default_batch_telegram_html(events: &[NotifyEvent], timezone: &str) -> String {
    let first = &events[0];
    let last_ts = events
        .iter()
        .map(|e| e.timestamp)
        .max()
        .unwrap_or(first.timestamp);
    let time_str = format_timestamp_with_tz(last_ts, timezone);
    let base_title = match first.event {
        NotifyEventKind::IpUpdated => "RDDNS 更新成功",
        NotifyEventKind::BackoffReached => "RDDNS 同步异常",
        NotifyEventKind::Halted => "RDDNS 已熔断",
        NotifyEventKind::Recovered => "RDDNS 已恢复",
    };
    let mut lines = Vec::with_capacity(events.len() + 2);
    lines.push(format!("<b>{}（{}条）</b>\n", base_title, events.len()));
    for ev in events {
        let domain = escape_html(&ev.domain);
        let rtype = escape_html(&ev.record_type);
        let provider = escape_html(&ev.provider);
        let line = match ev.event {
            NotifyEventKind::IpUpdated => {
                let old = if ev.old_ip.is_empty() {
                    "无".to_string()
                } else {
                    format!("<code>{}</code>", escape_html(&ev.old_ip))
                };
                format!(
                    "- <code>{}</code> [<code>{}</code>] ({}): {} -> <code>{}</code>",
                    domain,
                    rtype,
                    provider,
                    old,
                    escape_html(&ev.new_ip)
                )
            }
            NotifyEventKind::BackoffReached => format!(
                "- <code>{}</code> [<code>{}</code>] ({}): 连续失败 <b>{} 次</b> (<code>{}</code>)",
                domain,
                rtype,
                provider,
                ev.consecutive_failures,
                escape_html(&ev.error)
            ),
            NotifyEventKind::Halted => format!(
                "- <code>{}</code> [<code>{}</code>] ({}): 已熔断 (<code>{}</code>)",
                domain,
                rtype,
                provider,
                escape_html(&ev.error)
            ),
            NotifyEventKind::Recovered => format!(
                "- <code>{}</code> [<code>{}</code>] ({}): 已恢复 <code>{}</code>",
                domain,
                rtype,
                provider,
                escape_html(&ev.new_ip)
            ),
        };
        lines.push(line);
    }
    lines.push(format!("\n更新时间：<code>{}</code>", time_str));
    lines.join("\n")
}

/// Builds a single HTTP request for one or more events of the same kind.
/// When `events.len() == 1`, delegates directly to `build_webhook_request_with_tz`.
pub fn build_batch_webhook_request_with_tz(
    cfg: &WebhookConfig,
    events: &[NotifyEvent],
    timezone: &str,
) -> Result<HttpRequest, String> {
    if events.is_empty() {
        return Err("empty notification batch".to_string());
    }
    if events.len() == 1 {
        return build_webhook_request_with_tz(cfg, &events[0], timezone);
    }

    let kind = cfg.kind.trim().to_ascii_lowercase();
    let mut headers: Vec<(String, String)> = vec![
        ("User-Agent".to_string(), "rddns/1.0".to_string()),
        ("Content-Type".to_string(), "application/json".to_string()),
    ];
    for (k, v) in &cfg.headers {
        if let Some(pos) = headers
            .iter()
            .position(|(ek, _)| ek.eq_ignore_ascii_case(k))
        {
            headers[pos] = (k.clone(), v.clone());
        } else {
            headers.push((k.clone(), v.clone()));
        }
    }

    let (method, url, body) = match kind.as_str() {
        "bark" => {
            if cfg.url.trim().is_empty() {
                return Err("bark webhook requires url".to_string());
            }
            let (title, body_text) = default_batch_summary(events, timezone);
            let payload = json!({
                "title": title,
                "body": body_text,
                "group": "rddns",
            });
            let bytes = serde_json::to_vec(&payload)
                .map_err(|e| format!("failed to serialize bark batch payload: {}", e))?;
            (HttpMethod::Post, cfg.url.clone(), Some(bytes))
        }
        "telegram" => {
            if cfg.chat_id.trim().is_empty() {
                return Err("telegram webhook requires chat_id".to_string());
            }
            let url = resolve_telegram_url(&cfg.url, &cfg.bot_token)?;
            let (text, parse_mode) = if cfg.parse_mode.trim().is_empty()
                || cfg.parse_mode.eq_ignore_ascii_case("html")
            {
                (
                    default_batch_telegram_html(events, timezone),
                    Some("HTML".to_string()),
                )
            } else {
                let (title, body_text) = default_batch_summary(events, timezone);
                (
                    format!("{}\n{}", title, body_text),
                    Some(cfg.parse_mode.trim().to_string()),
                )
            };
            let mut payload = json!({
                "chat_id": cfg.chat_id,
                "text": text,
            });
            if let Some(pm) = parse_mode {
                payload["parse_mode"] = json!(pm);
            }
            let bytes = serde_json::to_vec(&payload)
                .map_err(|e| format!("failed to serialize telegram batch payload: {}", e))?;
            (HttpMethod::Post, url, Some(bytes))
        }
        _ => {
            if cfg.url.trim().is_empty() {
                return Err("custom webhook requires url".to_string());
            }
            let method = parse_method(&cfg.method);
            let payload = json!({
                "batch": true,
                "event": events[0].event.as_str(),
                "count": events.len(),
                "events": events,
            });
            let bytes = serde_json::to_vec(&payload)
                .map_err(|e| format!("failed to serialize custom batch payload: {}", e))?;
            let body = if method == HttpMethod::Get {
                None
            } else {
                Some(bytes)
            };
            (method, cfg.url.clone(), body)
        }
    };

    Ok(HttpRequest {
        method,
        url,
        headers,
        body,
        timeout_sec: cfg.timeout.max(1),
        ip_family: HttpIpFamily::Any,
    })
}

pub fn send_webhook_sync(
    http: &dyn HttpClient,
    cfg: &WebhookConfig,
    ev: &NotifyEvent,
) -> Result<u16, String> {
    send_webhook_sync_with_tz(http, cfg, ev, "UTC")
}

pub fn send_webhook_sync_with_tz(
    http: &dyn HttpClient,
    cfg: &WebhookConfig,
    ev: &NotifyEvent,
    timezone: &str,
) -> Result<u16, String> {
    let req = build_webhook_request_with_tz(cfg, ev, timezone)?;
    let resp = http.execute(&req).map_err(|e| e.to_string())?;
    if (200..300).contains(&resp.status) {
        Ok(resp.status)
    } else {
        Err(format!("webhook HTTP {}", resp.status))
    }
}

pub fn send_webhook_batch_with_tz(
    http: &dyn HttpClient,
    cfg: &WebhookConfig,
    events: &[NotifyEvent],
    timezone: &str,
) -> Result<u16, String> {
    let req = build_batch_webhook_request_with_tz(cfg, events, timezone)?;
    let resp = http.execute(&req).map_err(|e| e.to_string())?;
    if (200..300).contains(&resp.status) {
        Ok(resp.status)
    } else {
        Err(format!("webhook HTTP {}", resp.status))
    }
}

fn deliver_batch_with_retries(
    http: &dyn HttpClient,
    cfg: &WebhookConfig,
    timezone: &str,
    events: &[NotifyEvent],
    logger: &Logger,
) {
    if events.is_empty() {
        return;
    }
    let delays = [0u64, 1, 3];
    let ev_name = events[0].event.as_str();
    let label = if events.len() == 1 {
        format!("record {}", events[0].record_id)
    } else {
        format!("batch({} records)", events.len())
    };
    for (attempt, &delay_sec) in delays.iter().enumerate() {
        if delay_sec > 0 {
            thread::sleep(Duration::from_secs(delay_sec));
        }
        match send_webhook_batch_with_tz(http, cfg, events, timezone) {
            Ok(status) => {
                logger.debug(&format!(
                    "webhook delivered ({}) for {} HTTP {} (attempt {})",
                    ev_name,
                    label,
                    status,
                    attempt + 1
                ));
                break;
            }
            Err(e) => {
                if attempt + 1 == delays.len() {
                    logger.warn(&format!(
                        "webhook delivery failed after {} attempts ({}) for {}: {}",
                        delays.len(),
                        ev_name,
                        label,
                        e
                    ));
                }
            }
        }
    }
}

fn flush_pending_batches(
    pending: &mut BTreeMap<&'static str, Vec<NotifyEvent>>,
    http: &dyn HttpClient,
    cfg: &WebhookConfig,
    timezone: &str,
    logger: &Logger,
) {
    let groups: Vec<Vec<NotifyEvent>> = std::mem::take(pending).into_values().collect();
    for group in groups {
        deliver_batch_with_retries(http, cfg, timezone, &group, logger);
    }
}

pub struct WebhookNotifier {
    tx: SyncSender<NotifyEvent>,
}

impl WebhookNotifier {
    pub fn spawn(
        cfg: WebhookConfig,
        timezone: String,
        http: Arc<dyn HttpClient>,
        logger: Arc<Logger>,
    ) -> Self {
        let (tx, rx) = mpsc::sync_channel::<NotifyEvent>(64);
        thread::Builder::new()
            .name("rddns-webhook".to_string())
            .stack_size(256 * 1024)
            .spawn(move || {
                let window_sec = cfg.batch_window_sec;
                let mut pending: BTreeMap<&'static str, Vec<NotifyEvent>> = BTreeMap::new();
                let mut deadline: Option<Instant> = None;

                loop {
                    let recv_res = match deadline {
                        Some(dl) => {
                            let wait = dl.saturating_duration_since(Instant::now());
                            rx.recv_timeout(wait)
                        }
                        None => rx.recv().map_err(|_| RecvTimeoutError::Disconnected),
                    };

                    match recv_res {
                        Ok(ev) => {
                            if !cfg.enabled || !webhook_event_allowed(&cfg, ev.event) {
                                continue;
                            }
                            if window_sec == 0 {
                                deliver_batch_with_retries(
                                    http.as_ref(),
                                    &cfg,
                                    &timezone,
                                    &[ev],
                                    &logger,
                                );
                            } else {
                                pending.entry(ev.event.as_str()).or_default().push(ev);
                                if deadline.is_none() {
                                    deadline =
                                        Some(Instant::now() + Duration::from_secs(window_sec));
                                }
                                let total: usize = pending.values().map(Vec::len).sum();
                                if total >= 16 {
                                    flush_pending_batches(
                                        &mut pending,
                                        http.as_ref(),
                                        &cfg,
                                        &timezone,
                                        &logger,
                                    );
                                    deadline = None;
                                }
                            }
                        }
                        Err(RecvTimeoutError::Timeout) => {
                            flush_pending_batches(
                                &mut pending,
                                http.as_ref(),
                                &cfg,
                                &timezone,
                                &logger,
                            );
                            deadline = None;
                        }
                        Err(RecvTimeoutError::Disconnected) => {
                            flush_pending_batches(
                                &mut pending,
                                http.as_ref(),
                                &cfg,
                                &timezone,
                                &logger,
                            );
                            break;
                        }
                    }
                }
            })
            .expect("failed to spawn webhook worker thread");
        Self { tx }
    }
}

impl Notifier for WebhookNotifier {
    fn notify(&self, event: NotifyEvent) {
        let _ = self.tx.try_send(event);
    }
}
