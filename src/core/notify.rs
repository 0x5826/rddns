use crate::config::WebhookConfig;
use crate::core::hmac::format_utc_iso8601;
use crate::core::redact::Logger;
use crate::core::traits::{
    HttpClient, HttpMethod, HttpRequest, Notifier, NotifyEvent, NotifyEventKind,
};
use serde_json::json;
use std::sync::Arc;
use std::sync::mpsc::{self, SyncSender};
use std::thread;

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
];

fn parse_method(method: &str) -> HttpMethod {
    match method.trim().to_ascii_uppercase().as_str() {
        "GET" => HttpMethod::Get,
        "PUT" => HttpMethod::Put,
        "DELETE" => HttpMethod::Delete,
        _ => HttpMethod::Post,
    }
}

fn default_summary(ev: &NotifyEvent) -> (String, String) {
    let title = match ev.event {
        NotifyEventKind::IpUpdated => format!("RDDNS IP Updated: {}", ev.domain),
        NotifyEventKind::BackoffReached => format!("RDDNS Repeated Failure: {}", ev.domain),
        NotifyEventKind::Halted => format!("RDDNS Halted: {}", ev.domain),
        NotifyEventKind::Recovered => format!("RDDNS Recovered: {}", ev.domain),
    };
    let body = match ev.event {
        NotifyEventKind::IpUpdated => format!(
            "record={} ({}) {} -> {}",
            ev.record_id,
            ev.record_type,
            if ev.old_ip.is_empty() {
                "none"
            } else {
                &ev.old_ip
            },
            ev.new_ip
        ),
        NotifyEventKind::BackoffReached => format!(
            "record={} ({}) failures={} error={}",
            ev.record_id, ev.record_type, ev.consecutive_failures, ev.error
        ),
        NotifyEventKind::Halted => format!(
            "record={} ({}) halted: {}",
            ev.record_id, ev.record_type, ev.error
        ),
        NotifyEventKind::Recovered => format!(
            "record={} ({}) recovered ip={}",
            ev.record_id, ev.record_type, ev.new_ip
        ),
    };
    (title, body)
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
    let val = |raw: &str| -> String {
        if json_escape {
            escape_json_string_content(raw)
        } else {
            raw.to_string()
        }
    };
    let ts_str = ev.timestamp.to_string();
    let time_utc = format_utc_iso8601(ev.timestamp);
    let failures_str = ev.consecutive_failures.to_string();

    template
        .replace("{{event}}", &val(ev.event.as_str()))
        .replace("{{timestamp}}", &ts_str)
        .replace("{{time_utc}}", &val(&time_utc))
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
fn resolve_rendered_message(cfg: &WebhookConfig, ev: &NotifyEvent) -> (String, String) {
    let (default_title, default_body) = default_summary(ev);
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
        .map(|t| render_template(t, ev, false))
        .unwrap_or(default_title);
    let body = body_tpl
        .map(|t| render_template(t, ev, false))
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

/// Builds an HTTP request for Bark, Telegram, or Custom webhook delivery.
pub fn build_webhook_request(cfg: &WebhookConfig, ev: &NotifyEvent) -> Result<HttpRequest, String> {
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
            let (title, body_text) = resolve_rendered_message(cfg, ev);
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
            let url = if !cfg.url.trim().is_empty() {
                cfg.url.clone()
            } else if !cfg.bot_token.trim().is_empty() {
                format!(
                    "https://api.telegram.org/bot{}/sendMessage",
                    cfg.bot_token.trim()
                )
            } else {
                return Err("telegram webhook requires url or bot_token".to_string());
            };
            let ev_tpl = cfg.event_templates.get(ev.event.as_str());
            let has_custom_title = ev_tpl.map(|t| !t.title.is_empty()).unwrap_or(false)
                || !cfg.title_template.is_empty();
            let has_custom_body = ev_tpl.map(|t| !t.body.is_empty()).unwrap_or(false)
                || !cfg.body_template.is_empty();

            let (title, body_text) = resolve_rendered_message(cfg, ev);
            let text = if has_custom_body && !has_custom_title {
                body_text
            } else {
                format!("{}\n{}", title, body_text)
            };

            let payload = json!({
                "chat_id": cfg.chat_id,
                "text": text,
            });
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
                render_template(tpl, ev, json_escape).into_bytes()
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
    })
}

pub fn send_webhook_sync(
    http: &dyn HttpClient,
    cfg: &WebhookConfig,
    ev: &NotifyEvent,
) -> Result<u16, String> {
    let req = build_webhook_request(cfg, ev)?;
    let resp = http.execute(&req).map_err(|e| e.to_string())?;
    if (200..300).contains(&resp.status) {
        Ok(resp.status)
    } else {
        Err(format!("webhook HTTP {}", resp.status))
    }
}

pub struct WebhookNotifier {
    tx: SyncSender<NotifyEvent>,
}

impl WebhookNotifier {
    pub fn spawn(cfg: WebhookConfig, http: Arc<dyn HttpClient>, logger: Arc<Logger>) -> Self {
        let (tx, rx) = mpsc::sync_channel::<NotifyEvent>(64);
        thread::Builder::new()
            .name("rddns-webhook".to_string())
            .spawn(move || {
                while let Ok(ev) = rx.recv() {
                    if !cfg.enabled {
                        continue;
                    }
                    let delays = [0u64, 1, 3];
                    for (attempt, &delay_sec) in delays.iter().enumerate() {
                        if delay_sec > 0 {
                            thread::sleep(std::time::Duration::from_secs(delay_sec));
                        }
                        match send_webhook_sync(http.as_ref(), &cfg, &ev) {
                            Ok(status) => {
                                logger.debug(&format!(
                                    "webhook delivered ({}) for record {} HTTP {} (attempt {})",
                                    ev.event.as_str(),
                                    ev.record_id,
                                    status,
                                    attempt + 1
                                ));
                                break;
                            }
                            Err(e) => {
                                if attempt + 1 == delays.len() {
                                    logger.warn(&format!(
                                        "webhook delivery failed after {} attempts ({}) for record {}: {}",
                                        delays.len(),
                                        ev.event.as_str(),
                                        ev.record_id,
                                        e
                                    ));
                                }
                            }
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
