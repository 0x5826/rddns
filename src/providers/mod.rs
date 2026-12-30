pub mod aliyun;
pub mod cloudflare;
pub mod tencent;

use crate::config::RecordConfig;
use crate::core::traits::{Clock, HttpClient};
use std::fmt;
use std::net::IpAddr;

pub struct ProviderContext<'a> {
    pub http: &'a dyn HttpClient,
    pub clock: &'a dyn Clock,
    pub http_timeout: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncAction {
    Created,
    Updated,
    Noop,
    DryRunOk,
}

impl SyncAction {
    pub fn as_str(self) -> &'static str {
        match self {
            SyncAction::Created => "created",
            SyncAction::Updated => "updated",
            SyncAction::Noop => "noop",
            SyncAction::DryRunOk => "dry_run_ok",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncOutcome {
    pub action: SyncAction,
    pub record_id: String,
    pub old_ip: Option<String>,
    pub new_ip: String,
    pub http_status: u16,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderError {
    pub message: String,
    pub fatal: bool,
    pub http_status: Option<u16>,
}

impl ProviderError {
    pub fn transient(message: impl Into<String>, http_status: Option<u16>) -> Self {
        Self {
            message: message.into(),
            fatal: false,
            http_status,
        }
    }

    pub fn fatal(message: impl Into<String>, http_status: Option<u16>) -> Self {
        Self {
            message: message.into(),
            fatal: true,
            http_status,
        }
    }
}

impl fmt::Display for ProviderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.message)
    }
}

pub trait DnsProvider: Send + Sync {
    fn name(&self) -> &'static str;
    fn validate(&self, cfg: &RecordConfig) -> Result<(), String>;
    fn sync(
        &self,
        ctx: &ProviderContext<'_>,
        cfg: &RecordConfig,
        target_ip: IpAddr,
        dry_run: bool,
    ) -> Result<SyncOutcome, ProviderError>;
}

pub fn get_provider(name: &str) -> Option<Box<dyn DnsProvider>> {
    match name.trim().to_ascii_lowercase().as_str() {
        "cloudflare" => Some(Box::new(cloudflare::CloudflareProvider)),
        "aliyun" => Some(Box::new(aliyun::AliyunProvider)),
        "tencent" | "dnspod" => Some(Box::new(tencent::TencentProvider)),
        _ => None,
    }
}

/// Normalize a domain name (lowercase, strip trailing dot).
pub fn normalize_domain(domain: &str) -> String {
    domain.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// Split `domain` into `(sub_domain, zone)` using longest-suffix match against `zones`.
/// Returns `("@", zone)` for apex records.
pub fn split_domain_by_zones(domain: &str, zones: &[String]) -> Option<(String, String)> {
    let target = normalize_domain(domain);
    let mut best_zone: Option<String> = None;

    for raw in zones {
        let z = normalize_domain(raw);
        if z.is_empty() {
            continue;
        }
        let matches = target == z
            || (target.len() > z.len()
                && target.ends_with(&z)
                && target.as_bytes()[target.len() - z.len() - 1] == b'.');
        if matches {
            let is_longer = best_zone
                .as_ref()
                .map(|b| z.len() > b.len())
                .unwrap_or(true);
            if is_longer {
                best_zone = Some(z);
            }
        }
    }

    best_zone.map(|zone| {
        if target == zone {
            ("@".to_string(), zone)
        } else {
            let sub = target[..target.len() - zone.len() - 1].to_string();
            (sub, zone)
        }
    })
}

pub fn split_domain_with_explicit_zone(
    domain: &str,
    explicit_zone: &str,
) -> Result<(String, String), ProviderError> {
    let target = normalize_domain(domain);
    let zone = normalize_domain(explicit_zone);
    if target == zone {
        Ok(("@".to_string(), zone))
    } else if target.len() > zone.len()
        && target.ends_with(&zone)
        && target.as_bytes()[target.len() - zone.len() - 1] == b'.'
    {
        Ok((target[..target.len() - zone.len() - 1].to_string(), zone))
    } else {
        Err(ProviderError::fatal(
            format!("domain '{}' does not belong to zone '{}'", target, zone),
            None,
        ))
    }
}
