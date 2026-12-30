use crate::config::RecordConfig;
use crate::core::hmac::percent_encode_rfc3986;
use crate::core::traits::{HttpIpFamily, HttpMethod, HttpRequest};
use crate::providers::{
    DnsProvider, ProviderContext, ProviderError, SyncAction, SyncOutcome, normalize_domain,
    split_domain_by_zones,
};
use serde::Deserialize;
use serde_json::json;
use std::net::IpAddr;

const CF_API_BASE: &str = "https://api.cloudflare.com/client/v4";

pub struct CloudflareProvider;

#[derive(Deserialize)]
struct CfEnvelope<T> {
    success: bool,
    #[serde(default)]
    errors: Vec<CfErrorItem>,
    result: Option<T>,
}

#[derive(Deserialize)]
struct CfErrorItem {
    #[serde(default)]
    code: i64,
    #[serde(default)]
    message: String,
}

#[derive(Deserialize)]
struct CfZone {
    id: String,
    name: String,
}

#[derive(Deserialize)]
struct CfRecord {
    id: String,
    name: String,
    #[serde(rename = "type")]
    record_type: String,
    content: String,
    #[serde(default)]
    ttl: u32,
    #[serde(default)]
    proxied: bool,
}

fn is_fatal_cf_error(status: u16, errors: &[CfErrorItem]) -> bool {
    if matches!(status, 400 | 401 | 403 | 404) {
        return true;
    }
    errors
        .iter()
        .any(|e| matches!(e.code, 6003 | 7003 | 9103 | 9106 | 9109 | 10000))
}

fn cf_headers(token: &str, with_json: bool) -> Vec<(String, String)> {
    let mut headers = vec![
        ("Authorization".to_string(), format!("Bearer {}", token)),
        ("User-Agent".to_string(), "rddns/1.0".to_string()),
    ];
    if with_json {
        headers.push(("Content-Type".to_string(), "application/json".to_string()));
    }
    headers
}

fn cf_request<T: for<'de> Deserialize<'de>>(
    ctx: &ProviderContext<'_>,
    token: &str,
    method: HttpMethod,
    url: String,
    body: Option<Vec<u8>>,
) -> Result<(T, u16), ProviderError> {
    let req = HttpRequest {
        method,
        url,
        headers: cf_headers(token, body.is_some()),
        body,
        timeout_sec: ctx.http_timeout,
        ip_family: HttpIpFamily::Any,
    };
    let resp = ctx
        .http
        .execute(&req)
        .map_err(|e| ProviderError::transient(e.to_string(), None))?;

    let status = resp.status;
    let parsed: CfEnvelope<T> = serde_json::from_slice(&resp.body).map_err(|e| {
        if matches!(status, 401 | 403) {
            ProviderError::fatal(format!("cloudflare HTTP {}", status), Some(status))
        } else {
            ProviderError::transient(
                format!("cloudflare invalid json (HTTP {}): {}", status, e),
                Some(status),
            )
        }
    })?;

    if !parsed.success || !(200..300).contains(&status) {
        let msg = if parsed.errors.is_empty() {
            format!("cloudflare request failed (HTTP {})", status)
        } else {
            parsed
                .errors
                .iter()
                .map(|e| format!("[{}] {}", e.code, e.message))
                .collect::<Vec<_>>()
                .join("; ")
        };
        if is_fatal_cf_error(status, &parsed.errors) {
            return Err(ProviderError::fatal(msg, Some(status)));
        }
        return Err(ProviderError::transient(msg, Some(status)));
    }

    match parsed.result {
        Some(data) => Ok((data, status)),
        None => Err(ProviderError::transient(
            format!("cloudflare empty result (HTTP {})", status),
            Some(status),
        )),
    }
}

fn resolve_zone_id(ctx: &ProviderContext<'_>, cfg: &RecordConfig) -> Result<String, ProviderError> {
    if !cfg.credentials.zone_id.trim().is_empty() {
        return Ok(cfg.credentials.zone_id.trim().to_string());
    }

    let url = if !cfg.zone.trim().is_empty() {
        format!(
            "{}/zones?name={}&per_page=50",
            CF_API_BASE,
            percent_encode_rfc3986(&normalize_domain(&cfg.zone))
        )
    } else {
        format!("{}/zones?per_page=50&status=active", CF_API_BASE)
    };

    let (zones, status): (Vec<CfZone>, u16) =
        cf_request(ctx, &cfg.credentials.token, HttpMethod::Get, url, None)?;
    if zones.is_empty() {
        return Err(ProviderError::fatal(
            format!("cloudflare zone not found for domain {}", cfg.domain),
            Some(status),
        ));
    }

    let zone_names: Vec<String> = zones.iter().map(|z| z.name.clone()).collect();
    let (_, matched_zone) = split_domain_by_zones(&cfg.domain, &zone_names).ok_or_else(|| {
        ProviderError::fatal(
            format!("no matching cloudflare zone for domain {}", cfg.domain),
            Some(status),
        )
    })?;

    zones
        .into_iter()
        .find(|z| normalize_domain(&z.name) == matched_zone)
        .map(|z| z.id)
        .ok_or_else(|| {
            ProviderError::fatal(
                format!("cloudflare zone id missing for {}", matched_zone),
                Some(status),
            )
        })
}

impl DnsProvider for CloudflareProvider {
    fn name(&self) -> &'static str {
        "cloudflare"
    }

    fn validate(&self, cfg: &RecordConfig) -> Result<(), String> {
        if cfg.domain.trim().is_empty() {
            return Err("cloudflare: domain is required".to_string());
        }
        if cfg.credentials.token.trim().is_empty() {
            return Err("cloudflare: credentials.token is required".to_string());
        }
        Ok(())
    }

    fn sync(
        &self,
        ctx: &ProviderContext<'_>,
        cfg: &RecordConfig,
        target_ip: IpAddr,
        dry_run: bool,
    ) -> Result<SyncOutcome, ProviderError> {
        let domain = normalize_domain(&cfg.domain);
        let rtype = cfg.record_type.as_str();
        let ip_str = target_ip.to_string();

        let zone_id = resolve_zone_id(ctx, cfg)?;
        let query_url = format!(
            "{}/zones/{}/dns_records?type={}&name={}",
            CF_API_BASE,
            zone_id,
            rtype,
            percent_encode_rfc3986(&domain)
        );
        let (records, query_status): (Vec<CfRecord>, u16) = cf_request(
            ctx,
            &cfg.credentials.token,
            HttpMethod::Get,
            query_url,
            None,
        )?;

        let existing = records.into_iter().find(|r| {
            normalize_domain(&r.name) == domain && r.record_type.eq_ignore_ascii_case(rtype)
        });

        if dry_run {
            let detail = match &existing {
                Some(r) => format!("dry_run_ok (record found: {})", r.content),
                None => "dry_run_ok (zone verified, record will be created)".to_string(),
            };
            return Ok(SyncOutcome {
                action: SyncAction::DryRunOk,
                record_id: existing.as_ref().map(|r| r.id.clone()).unwrap_or_default(),
                old_ip: existing.map(|r| r.content),
                new_ip: ip_str,
                http_status: query_status,
                detail,
            });
        }

        let payload = json!({
            "type": rtype,
            "name": domain,
            "content": ip_str,
            "ttl": cfg.ttl,
            "proxied": cfg.proxied,
        });
        let body = serde_json::to_vec(&payload)
            .map_err(|e| ProviderError::fatal(format!("json encode failed: {}", e), None))?;

        match existing {
            Some(rec) => {
                if rec.content == ip_str && rec.proxied == cfg.proxied && rec.ttl == cfg.ttl {
                    return Ok(SyncOutcome {
                        action: SyncAction::Noop,
                        record_id: rec.id,
                        old_ip: Some(rec.content),
                        new_ip: ip_str,
                        http_status: query_status,
                        detail: "record already up to date".to_string(),
                    });
                }
                let put_url = format!("{}/zones/{}/dns_records/{}", CF_API_BASE, zone_id, rec.id);
                let (updated, status): (CfRecord, u16) = cf_request(
                    ctx,
                    &cfg.credentials.token,
                    HttpMethod::Put,
                    put_url,
                    Some(body),
                )?;
                Ok(SyncOutcome {
                    action: SyncAction::Updated,
                    record_id: updated.id,
                    old_ip: Some(rec.content),
                    new_ip: ip_str,
                    http_status: status,
                    detail: "record updated".to_string(),
                })
            }
            None => {
                let post_url = format!("{}/zones/{}/dns_records", CF_API_BASE, zone_id);
                let (created, status): (CfRecord, u16) = cf_request(
                    ctx,
                    &cfg.credentials.token,
                    HttpMethod::Post,
                    post_url,
                    Some(body),
                )?;
                Ok(SyncOutcome {
                    action: SyncAction::Created,
                    record_id: created.id,
                    old_ip: None,
                    new_ip: ip_str,
                    http_status: status,
                    detail: "record created".to_string(),
                })
            }
        }
    }
}
