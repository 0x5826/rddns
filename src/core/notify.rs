use crate::config::WebhookConfig;
use crate::core::redact::Logger;
use crate::core::traits::{
    HttpClient, HttpMethod, HttpRequest, Notifier, NotifyEvent, NotifyEventKind,
};
use serde_json::json;
use std::sync::Arc;
use std::sync::mpsc::{self, SyncSender};
use std::thread;

fn parse_method(method: &str) -> HttpMethod {
    match method.trim().to_ascii_uppercase().as_str() {
        "GET" => HttpMethod::Get,
        "PUT" => HttpMethod::Put,
        "DELETE" => HttpMethod::Delete,
        _ => HttpMethod::Post,
    }
}

fn format_summary(ev: &NotifyEvent) -> (String, String) {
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

fn render_custom_template(template: &str, ev: &NotifyEvent) -> String {
    template
        .replace("{{event}}", ev.event.as_str())
        .replace("{{timestamp}}", &ev.timestamp.to_string())
        .replace("{{record_id}}", &ev.record_id)
        .replace("{{provider}}", &ev.provider)
        .replace("{{domain}}", &ev.domain)
        .replace("{{record_type}}", &ev.record_type)
        .replace("{{state}}", &ev.state)
        .replace("{{old_ip}}", &ev.old_ip)
        .replace("{{new_ip}}", &ev.new_ip)
        .replace(
            "{{consecutive_failures}}",
            &ev.consecutive_failures.to_string(),
        )
        .replace("{{error}}", &ev.error)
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
            let (title, body_text) = format_summary(ev);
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
            let (title, body_text) = format_summary(ev);
            let payload = json!({
                "chat_id": cfg.chat_id,
                "text": format!("{}\n{}", title, body_text),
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
            let bytes = if !cfg.body_template.is_empty() {
                render_custom_template(&cfg.body_template, ev).into_bytes()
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
