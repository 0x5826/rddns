use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Config {
    #[serde(default)]
    pub global: GlobalConfig,
    #[serde(default)]
    pub records: Vec<RecordConfig>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct GlobalConfig {
    #[serde(default = "default_log_level")]
    pub log_level: String,
    #[serde(default = "default_timezone")]
    pub timezone: String,
    #[serde(default = "default_check_interval")]
    pub check_interval: u64,
    #[serde(default = "default_debounce_sec")]
    pub debounce_sec: u64,
    #[serde(default = "default_http_timeout")]
    pub http_timeout: u64,
    #[serde(default = "default_dns_timeout")]
    pub dns_timeout: u64,
    #[serde(default = "default_max_backoff")]
    pub max_backoff: u64,
    #[serde(default)]
    pub ca_file: String,
    #[serde(default)]
    pub dns_servers: Vec<String>,
    #[serde(default = "default_ip4_urls")]
    pub ip4_urls: Vec<String>,
    #[serde(default = "default_true")]
    pub ip4_force_v4: bool,
    #[serde(default = "default_ip6_urls")]
    pub ip6_urls: Vec<String>,
    #[serde(default = "default_true")]
    pub ip6_force_v6: bool,
    #[serde(default)]
    pub webhook: WebhookConfig,
}

impl Default for GlobalConfig {
    fn default() -> Self {
        Self {
            log_level: default_log_level(),
            timezone: default_timezone(),
            check_interval: default_check_interval(),
            debounce_sec: default_debounce_sec(),
            http_timeout: default_http_timeout(),
            dns_timeout: default_dns_timeout(),
            max_backoff: default_max_backoff(),
            ca_file: String::new(),
            dns_servers: Vec::new(),
            ip4_urls: default_ip4_urls(),
            ip4_force_v4: true,
            ip6_urls: default_ip6_urls(),
            ip6_force_v6: true,
            webhook: WebhookConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct EventTemplate {
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub body: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct WebhookConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_webhook_type", rename = "type", alias = "kind")]
    pub kind: String,
    #[serde(default)]
    pub url: String,
    #[serde(default = "default_webhook_method")]
    pub method: String,
    #[serde(default = "default_webhook_timeout")]
    pub timeout: u64,
    #[serde(default)]
    pub ca_file: String,
    #[serde(default)]
    pub insecure_skip_verify: bool,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub bot_token: String,
    #[serde(default)]
    pub chat_id: String,
    #[serde(default)]
    pub parse_mode: String,
    #[serde(default)]
    pub title_template: String,
    #[serde(default)]
    pub body_template: String,
    #[serde(default)]
    pub event_templates: BTreeMap<String, EventTemplate>,
}

impl Default for WebhookConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            kind: default_webhook_type(),
            url: String::new(),
            method: default_webhook_method(),
            timeout: default_webhook_timeout(),
            ca_file: String::new(),
            insecure_skip_verify: false,
            headers: BTreeMap::new(),
            bot_token: String::new(),
            chat_id: String::new(),
            parse_mode: String::new(),
            title_template: String::new(),
            body_template: String::new(),
            event_templates: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize, Serialize)]
pub enum RecordType {
    #[serde(rename = "A")]
    A,
    #[serde(rename = "AAAA")]
    AAAA,
}

impl RecordType {
    pub fn as_str(self) -> &'static str {
        match self {
            RecordType::A => "A",
            RecordType::AAAA => "AAAA",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum IpSource {
    Interface,
    Url,
    Cmd,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct Credentials {
    #[serde(default)]
    pub token: String,
    #[serde(default)]
    pub access_key_id: String,
    #[serde(default)]
    pub access_key_secret: String,
    #[serde(default)]
    pub zone_id: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct RecordConfig {
    pub id: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub provider: String,
    pub domain: String,
    #[serde(default)]
    pub zone: String,
    pub record_type: RecordType,
    pub ip_source: IpSource,
    #[serde(default)]
    pub device: String,
    #[serde(default)]
    pub ip_cmd: String,
    #[serde(default)]
    pub ipv6_match: String,
    #[serde(default)]
    pub fallback_to_url: bool,
    #[serde(default)]
    pub prefer_eui64: bool,
    #[serde(default = "default_ttl")]
    pub ttl: u32,
    #[serde(default)]
    pub proxied: bool,
    #[serde(default)]
    pub credentials: Credentials,
}

fn default_log_level() -> String {
    "info".to_string()
}

fn default_timezone() -> String {
    "UTC".to_string()
}

fn default_check_interval() -> u64 {
    600
}

fn default_debounce_sec() -> u64 {
    5
}

fn default_http_timeout() -> u64 {
    15
}

fn default_dns_timeout() -> u64 {
    3
}

fn default_max_backoff() -> u64 {
    3600
}

fn default_ip4_urls() -> Vec<String> {
    vec![
        "https://4.ipw.cn".to_string(),
        "https://api4.ipify.org".to_string(),
        "https://ipv4.icanhazip.com".to_string(),
    ]
}

fn default_ip6_urls() -> Vec<String> {
    vec![
        "https://6.ipw.cn".to_string(),
        "https://api6.ipify.org".to_string(),
        "https://ipv6.icanhazip.com".to_string(),
    ]
}

fn default_webhook_type() -> String {
    "custom".to_string()
}

fn default_webhook_method() -> String {
    "POST".to_string()
}

fn default_webhook_timeout() -> u64 {
    10
}

fn default_true() -> bool {
    true
}

fn default_ttl() -> u32 {
    300
}

impl Config {
    pub fn load_from_path<P: AsRef<Path>>(path: P) -> Result<Self, String> {
        let content = fs::read_to_string(path.as_ref())
            .map_err(|e| format!("failed to read config {}: {}", path.as_ref().display(), e))?;
        Self::from_json_str(&content)
    }

    pub fn from_json_str(s: &str) -> Result<Self, String> {
        let cfg: Config =
            serde_json::from_str(s).map_err(|e| format!("invalid config json: {}", e))?;
        cfg.validate_global()?;
        Ok(cfg)
    }

    pub fn validate_global(&self) -> Result<(), String> {
        crate::core::hmac::parse_timezone_offset(&self.global.timezone)?;
        if self.global.check_interval == 0 {
            return Err("global.check_interval must be > 0".to_string());
        }
        if self.global.http_timeout == 0 {
            return Err("global.http_timeout must be > 0".to_string());
        }
        if self.global.dns_timeout == 0 {
            return Err("global.dns_timeout must be > 0".to_string());
        }
        if self.global.max_backoff < 30 {
            return Err("global.max_backoff must be >= 30".to_string());
        }
        let mut seen = HashSet::new();
        for rec in &self.records {
            if rec.id.trim().is_empty() {
                return Err("record.id must not be empty".to_string());
            }
            if !seen.insert(rec.id.as_str()) {
                return Err(format!("duplicate record.id: {}", rec.id));
            }
        }
        if self.global.webhook.enabled {
            let kind = self.global.webhook.kind.to_ascii_lowercase();
            match kind.as_str() {
                "custom" | "bark" => {
                    if self.global.webhook.url.trim().is_empty() {
                        return Err(format!(
                            "global.webhook.url is required when webhook type is {}",
                            kind
                        ));
                    }
                }
                "telegram" => {
                    if self.global.webhook.url.trim().is_empty()
                        && self.global.webhook.bot_token.trim().is_empty()
                    {
                        return Err(
                            "global.webhook.bot_token or url is required for telegram webhook"
                                .to_string(),
                        );
                    }
                    if self.global.webhook.chat_id.trim().is_empty() {
                        return Err(
                            "global.webhook.chat_id is required for telegram webhook".to_string()
                        );
                    }
                }
                other => {
                    return Err(format!("unsupported webhook type: {}", other));
                }
            }
        }
        Ok(())
    }

    pub fn collect_secrets(&self) -> Vec<String> {
        let mut secrets = Vec::new();
        for rec in &self.records {
            if !rec.credentials.token.is_empty() {
                secrets.push(rec.credentials.token.clone());
            }
            if !rec.credentials.access_key_id.is_empty() {
                secrets.push(rec.credentials.access_key_id.clone());
            }
            if !rec.credentials.access_key_secret.is_empty() {
                secrets.push(rec.credentials.access_key_secret.clone());
            }
        }
        if !self.global.webhook.bot_token.is_empty() {
            secrets.push(self.global.webhook.bot_token.clone());
        }
        for (k, v) in &self.global.webhook.headers {
            let lower = k.to_ascii_lowercase();
            if (lower.contains("auth") || lower.contains("token") || lower.contains("secret"))
                && !v.is_empty()
            {
                secrets.push(v.clone());
            }
        }
        secrets
    }
}
