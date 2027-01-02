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
    #[serde(default)]
    pub log_file: String,
    #[serde(default = "default_log_max_kb")]
    pub log_max_kb: u64,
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
    #[serde(default = "default_backoff_notify_threshold")]
    pub backoff_notify_threshold: u32,
    #[serde(default = "default_provider_verify_cooldown_sec")]
    pub provider_verify_cooldown_sec: u64,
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
    pub probe_bind_device: String,
    #[serde(default)]
    pub probe_so_mark: u32,
    #[serde(default)]
    pub on_updated_cmd: String,
    #[serde(default = "default_hook_timeout")]
    pub hook_timeout: u64,
    #[serde(default)]
    pub webhook: WebhookConfig,
}

impl Default for GlobalConfig {
    fn default() -> Self {
        Self {
            log_level: default_log_level(),
            log_file: String::new(),
            log_max_kb: default_log_max_kb(),
            timezone: default_timezone(),
            check_interval: default_check_interval(),
            debounce_sec: default_debounce_sec(),
            http_timeout: default_http_timeout(),
            dns_timeout: default_dns_timeout(),
            max_backoff: default_max_backoff(),
            backoff_notify_threshold: default_backoff_notify_threshold(),
            provider_verify_cooldown_sec: default_provider_verify_cooldown_sec(),
            ca_file: String::new(),
            dns_servers: Vec::new(),
            ip4_urls: default_ip4_urls(),
            ip4_force_v4: true,
            ip6_urls: default_ip6_urls(),
            ip6_force_v6: true,
            probe_bind_device: String::new(),
            probe_so_mark: 0,
            on_updated_cmd: String::new(),
            hook_timeout: default_hook_timeout(),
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
    #[serde(default)]
    pub events: Vec<String>,
    #[serde(default)]
    pub batch_window_sec: u64,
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
            events: Vec::new(),
            batch_window_sec: 0,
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
#[serde(rename_all = "snake_case")]
pub enum IpSource {
    Interface,
    Url,
    Cmd,
    Neighbor,
    Ipv6Prefix,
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
    pub neighbor_mac: String,
    #[serde(default)]
    pub ipv6_suffix: String,
    #[serde(default)]
    pub ipv6_prefix_len: u8,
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
    pub on_updated_cmd: String,
    #[serde(default)]
    pub credentials: Credentials,
}

impl Default for RecordConfig {
    fn default() -> Self {
        Self {
            id: String::new(),
            enabled: true,
            provider: "cloudflare".to_string(),
            domain: String::new(),
            zone: String::new(),
            record_type: RecordType::A,
            ip_source: IpSource::Interface,
            device: String::new(),
            ip_cmd: String::new(),
            neighbor_mac: String::new(),
            ipv6_suffix: String::new(),
            ipv6_prefix_len: 0,
            ipv6_match: String::new(),
            fallback_to_url: false,
            prefer_eui64: false,
            ttl: default_ttl(),
            proxied: false,
            on_updated_cmd: String::new(),
            credentials: Credentials::default(),
        }
    }
}

fn default_log_level() -> String {
    "info".to_string()
}

fn default_log_max_kb() -> u64 {
    512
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

fn default_backoff_notify_threshold() -> u32 {
    3
}

fn default_hook_timeout() -> u64 {
    30
}

fn default_provider_verify_cooldown_sec() -> u64 {
    1800
}

fn default_ip4_urls() -> Vec<String> {
    vec![
        "https://4.ipw.cn".to_string(),
        "https://myip4.ipip.net".to_string(),
        "https://ddns.oray.com/checkip".to_string(),
        "https://ip.3322.net".to_string(),
    ]
}

fn default_ip6_urls() -> Vec<String> {
    vec![
        "https://6.ipw.cn".to_string(),
        "https://speed.neu6.edu.cn/getIP.php".to_string(),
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
        if self.global.hook_timeout == 0 {
            return Err("global.hook_timeout must be > 0".to_string());
        }
        if self.global.probe_bind_device.len() >= 16 {
            return Err(format!(
                "global.probe_bind_device '{}' exceeds Linux IFNAMSIZ limit (15 bytes)",
                self.global.probe_bind_device
            ));
        }
        if !self.global.ca_file.trim().is_empty()
            && !Path::new(self.global.ca_file.trim()).is_file()
        {
            return Err(format!(
                "global.ca_file does not exist or is not a file: '{}'",
                self.global.ca_file
            ));
        }
        for srv in &self.global.dns_servers {
            let s = srv.trim();
            if s.parse::<std::net::SocketAddr>().is_err() && s.parse::<std::net::IpAddr>().is_err()
            {
                return Err(format!(
                    "global.dns_servers contains invalid address '{}' (expected IP or IP:port)",
                    srv
                ));
            }
        }
        for (field, urls) in [
            ("global.ip4_urls", &self.global.ip4_urls),
            ("global.ip6_urls", &self.global.ip6_urls),
        ] {
            for u in urls {
                if !u.starts_with("https://") && !u.starts_with("http://") {
                    return Err(format!(
                        "{} contains invalid url '{}' (must start with https:// or http://)",
                        field, u
                    ));
                }
            }
        }

        let mut seen = HashSet::new();
        for rec in &self.records {
            if rec.id.trim().is_empty() {
                return Err("record.id must not be empty".to_string());
            }
            if !seen.insert(rec.id.as_str()) {
                return Err(format!("duplicate record.id: {}", rec.id));
            }
            if !rec.enabled {
                continue;
            }
            self.validate_enabled_record(rec)?;
        }

        if self.global.webhook.enabled {
            for ev_name in &self.global.webhook.events {
                let norm = ev_name.trim().to_ascii_lowercase();
                if !matches!(
                    norm.as_str(),
                    "ip_updated" | "backoff_reached" | "halted" | "recovered"
                ) {
                    return Err(format!(
                        "global.webhook.events contains unsupported event '{}' (supported: ip_updated, backoff_reached, halted, recovered)",
                        ev_name
                    ));
                }
            }
            let kind = self.global.webhook.kind.to_ascii_lowercase();
            if !self.global.webhook.ca_file.trim().is_empty()
                && !Path::new(self.global.webhook.ca_file.trim()).is_file()
            {
                return Err(format!(
                    "global.webhook.ca_file does not exist or is not a file: '{}'",
                    self.global.webhook.ca_file
                ));
            }
            if !self.global.webhook.url.trim().is_empty()
                && !self.global.webhook.url.starts_with("https://")
                && !self.global.webhook.url.starts_with("http://")
            {
                return Err(format!(
                    "global.webhook.url must start with https:// or http:// (got '{}')",
                    self.global.webhook.url
                ));
            }
            match kind.as_str() {
                "custom" | "bark" => {
                    if self.global.webhook.url.trim().is_empty() {
                        return Err(format!(
                            "global.webhook.url is required when webhook type is '{}'",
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
                    return Err(format!(
                        "unsupported webhook type '{}' (supported: custom, bark, telegram)",
                        other
                    ));
                }
            }
        }
        Ok(())
    }

    fn validate_enabled_record(&self, rec: &RecordConfig) -> Result<(), String> {
        let id = &rec.id;
        if rec.domain.trim().is_empty() {
            return Err(format!("record '{}': domain is required", id));
        }
        if rec.ttl == 0 {
            return Err(format!("record '{}': ttl must be > 0", id));
        }
        let provider = crate::providers::get_provider(&rec.provider).ok_or_else(|| {
            format!(
                "record '{}': unsupported provider '{}' (supported: cloudflare, aliyun, tencent)",
                id, rec.provider
            )
        })?;
        provider
            .validate(rec)
            .map_err(|e| format!("record '{}': {}", id, e))?;

        let probe_urls = match rec.record_type {
            RecordType::A => ("global.ip4_urls", &self.global.ip4_urls),
            RecordType::AAAA => ("global.ip6_urls", &self.global.ip6_urls),
        };

        match rec.ip_source {
            IpSource::Interface => {
                if rec.device.trim().is_empty() && !rec.fallback_to_url {
                    return Err(format!(
                        "record '{}': device is required when ip_source is 'interface' (or set fallback_to_url=true)",
                        id
                    ));
                }
                if rec.fallback_to_url && probe_urls.1.is_empty() {
                    return Err(format!(
                        "record '{}': fallback_to_url is enabled but {} is empty",
                        id, probe_urls.0
                    ));
                }
            }
            IpSource::Url => {
                if probe_urls.1.is_empty() {
                    return Err(format!(
                        "record '{}': ip_source is 'url' but {} is empty",
                        id, probe_urls.0
                    ));
                }
            }
            IpSource::Cmd => {
                if rec.ip_cmd.trim().is_empty() {
                    return Err(format!(
                        "record '{}': ip_cmd is required when ip_source is 'cmd'",
                        id
                    ));
                }
            }
            IpSource::Neighbor => {
                if rec.record_type != RecordType::AAAA {
                    return Err(format!(
                        "record '{}': ip_source 'neighbor' only supports AAAA records",
                        id
                    ));
                }
                crate::core::ip::parse_mac(&rec.neighbor_mac)
                    .map_err(|e| format!("record '{}': {}", id, e))?;
            }
            IpSource::Ipv6Prefix => {
                if rec.record_type != RecordType::AAAA {
                    return Err(format!(
                        "record '{}': ip_source 'ipv6_prefix' only supports AAAA records",
                        id
                    ));
                }
                if rec.device.trim().is_empty() {
                    return Err(format!(
                        "record '{}': device is required when ip_source is 'ipv6_prefix'",
                        id
                    ));
                }
                if rec.ipv6_prefix_len > 127 {
                    return Err(format!(
                        "record '{}': ipv6_prefix_len must be 0 (auto) or 1..=127",
                        id
                    ));
                }
                crate::core::ip::parse_ipv6_suffix(&rec.ipv6_suffix)
                    .map_err(|e| format!("record '{}': {}", id, e))?;
            }
        }

        let match_rule = rec.ipv6_match.trim();
        if let Some(idx_str) = match_rule.strip_prefix('@') {
            match idx_str.parse::<usize>() {
                Ok(n) if n >= 1 => {}
                _ => {
                    return Err(format!(
                        "record '{}': invalid ipv6_match '{}' (expected positive integer like @1, @2)",
                        id, rec.ipv6_match
                    ));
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
