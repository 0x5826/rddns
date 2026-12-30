use crate::config::RecordConfig;
use crate::core::hmac::{format_utc_iso8601, hmac_sha256_hex, percent_encode_rfc3986, sha256_hex};
use crate::core::traits::{HttpIpFamily, HttpMethod, HttpRequest};
use crate::providers::{
    DnsProvider, ProviderContext, ProviderError, SyncAction, SyncOutcome, normalize_domain,
    split_domain_by_zones, split_domain_with_explicit_zone,
};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};

const ALIYUN_HOST: &str = "alidns.aliyuncs.com";
const ALIYUN_VERSION: &str = "2015-01-09";
static NONCE_SEQ: AtomicU64 = AtomicU64::new(1);

pub struct AliyunProvider;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Acs3Signature {
    pub canonical_request: String,
    pub string_to_sign: String,
    pub signed_headers: String,
    pub signature: String,
    pub authorization: String,
    pub canonical_query: String,
}

/// Pure Rust implementation of Aliyun ACS3-HMAC-SHA256 signing.
pub fn sign_acs3(
    method: &str,
    canonical_uri: &str,
    query_params: &[(&str, &str)],
    headers: &[(&str, &str)],
    payload: &[u8],
    access_key_id: &str,
    access_key_secret: &str,
) -> Acs3Signature {
    let mut encoded_query: Vec<(String, String)> = query_params
        .iter()
        .map(|(k, v)| (percent_encode_rfc3986(k), percent_encode_rfc3986(v)))
        .collect();
    encoded_query.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let canonical_query = encoded_query
        .iter()
        .map(|(k, v)| format!("{}={}", k, v))
        .collect::<Vec<_>>()
        .join("&");

    let mut header_map: BTreeMap<String, String> = BTreeMap::new();
    for (k, v) in headers {
        let lk = k.trim().to_ascii_lowercase();
        if lk == "host" || lk == "content-type" || lk.starts_with("x-acs-") {
            header_map.insert(lk, v.trim().to_string());
        }
    }

    let mut canonical_headers = String::new();
    let mut signed_keys = Vec::with_capacity(header_map.len());
    for (k, v) in &header_map {
        canonical_headers.push_str(k);
        canonical_headers.push(':');
        canonical_headers.push_str(v);
        canonical_headers.push('\n');
        signed_keys.push(k.as_str());
    }
    let signed_headers = signed_keys.join(";");
    let hashed_payload = sha256_hex(payload);

    let canonical_request = format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        method, canonical_uri, canonical_query, canonical_headers, signed_headers, hashed_payload
    );

    let hashed_canonical_request = sha256_hex(canonical_request.as_bytes());
    let string_to_sign = format!("ACS3-HMAC-SHA256\n{}", hashed_canonical_request);
    let signature = hmac_sha256_hex(access_key_secret.as_bytes(), string_to_sign.as_bytes());
    let authorization = format!(
        "ACS3-HMAC-SHA256 Credential={},SignedHeaders={},Signature={}",
        access_key_id, signed_headers, signature
    );

    Acs3Signature {
        canonical_request,
        string_to_sign,
        signed_headers,
        signature,
        authorization,
        canonical_query,
    }
}

#[derive(Deserialize)]
struct AliyunErrorResp {
    #[serde(rename = "Code")]
    code: Option<String>,
    #[serde(rename = "Message")]
    message: Option<String>,
}

#[derive(Deserialize)]
struct DescribeDomainsResp {
    #[serde(rename = "Domains")]
    domains: Option<DomainsWrap>,
}

#[derive(Deserialize)]
struct DomainsWrap {
    #[serde(rename = "Domain", default)]
    domain: Vec<AliyunDomainItem>,
}

#[derive(Deserialize)]
struct AliyunDomainItem {
    #[serde(rename = "DomainName")]
    domain_name: String,
}

#[derive(Deserialize)]
struct DescribeSubDomainResp {
    #[serde(rename = "DomainRecords")]
    domain_records: Option<RecordsWrap>,
}

#[derive(Deserialize)]
struct RecordsWrap {
    #[serde(rename = "Record", default)]
    record: Vec<AliyunRecord>,
}

#[derive(Deserialize)]
struct AliyunRecord {
    #[serde(rename = "RecordId")]
    record_id: String,
    #[serde(rename = "RR")]
    rr: String,
    #[serde(rename = "Type")]
    record_type: String,
    #[serde(rename = "Value")]
    value: String,
    #[serde(rename = "TTL", default)]
    ttl: u32,
}

#[derive(Deserialize)]
struct ModifyRecordResp {
    #[serde(rename = "RecordId", default)]
    record_id: String,
}

fn is_fatal_aliyun_error(status: u16, code: &str) -> bool {
    if matches!(status, 401 | 403) {
        return true;
    }
    matches!(
        code,
        "InvalidAccessKeyId.NotFound"
            | "SignatureDoesNotMatch"
            | "InvalidAccessKeySecret"
            | "Forbidden.RAM"
            | "Forbidden.User"
            | "InvalidDomainName.NoExist"
            | "DomainNotExist"
    ) || code.starts_with("Forbidden.")
}

fn aliyun_rpc<T: for<'de> Deserialize<'de>>(
    ctx: &ProviderContext<'_>,
    cfg: &RecordConfig,
    action: &str,
    params: &[(&str, &str)],
) -> Result<(T, u16), ProviderError> {
    let now = ctx.clock.now_unix();
    let acs_date = format_utc_iso8601(now);
    let seq = NONCE_SEQ.fetch_add(1, Ordering::Relaxed);
    let nonce = format!("rddns-{}-{}", now, seq);
    let payload: &[u8] = b"";
    let content_sha256 = sha256_hex(payload);

    let sign_headers = [
        ("host", ALIYUN_HOST),
        ("x-acs-action", action),
        ("x-acs-content-sha256", content_sha256.as_str()),
        ("x-acs-date", acs_date.as_str()),
        ("x-acs-signature-nonce", nonce.as_str()),
        ("x-acs-version", ALIYUN_VERSION),
    ];

    let sig = sign_acs3(
        "POST",
        "/",
        params,
        &sign_headers,
        payload,
        &cfg.credentials.access_key_id,
        &cfg.credentials.access_key_secret,
    );

    let url = if sig.canonical_query.is_empty() {
        format!("https://{}/", ALIYUN_HOST)
    } else {
        format!("https://{}/?{}", ALIYUN_HOST, sig.canonical_query)
    };

    let req = HttpRequest {
        method: HttpMethod::Post,
        url,
        headers: vec![
            ("Host".to_string(), ALIYUN_HOST.to_string()),
            ("x-acs-action".to_string(), action.to_string()),
            ("x-acs-content-sha256".to_string(), content_sha256),
            ("x-acs-date".to_string(), acs_date),
            ("x-acs-signature-nonce".to_string(), nonce),
            ("x-acs-version".to_string(), ALIYUN_VERSION.to_string()),
            ("Authorization".to_string(), sig.authorization),
            ("Accept".to_string(), "application/json".to_string()),
            ("User-Agent".to_string(), "rddns/1.0".to_string()),
        ],
        body: Some(Vec::new()),
        timeout_sec: ctx.http_timeout,
        ip_family: HttpIpFamily::Any,
    };

    let resp = ctx
        .http
        .execute(&req)
        .map_err(|e| ProviderError::transient(e.to_string(), None))?;
    let status = resp.status;

    if !(200..300).contains(&status) {
        if let Ok(err) = serde_json::from_slice::<AliyunErrorResp>(&resp.body) {
            let code = err.code.unwrap_or_default();
            let msg = format!(
                "aliyun {} failed: [{}] {}",
                action,
                code,
                err.message.unwrap_or_default()
            );
            if is_fatal_aliyun_error(status, &code) {
                return Err(ProviderError::fatal(msg, Some(status)));
            }
            return Err(ProviderError::transient(msg, Some(status)));
        }
        if matches!(status, 401 | 403) {
            return Err(ProviderError::fatal(
                format!("aliyun {} HTTP {}", action, status),
                Some(status),
            ));
        }
        return Err(ProviderError::transient(
            format!("aliyun {} HTTP {}", action, status),
            Some(status),
        ));
    }

    let parsed: T = serde_json::from_slice(&resp.body).map_err(|e| {
        ProviderError::transient(
            format!("aliyun {} invalid json (HTTP {}): {}", action, status, e),
            Some(status),
        )
    })?;
    Ok((parsed, status))
}

fn resolve_rr_and_zone(
    ctx: &ProviderContext<'_>,
    cfg: &RecordConfig,
) -> Result<(String, String), ProviderError> {
    if !cfg.zone.trim().is_empty() {
        return split_domain_with_explicit_zone(&cfg.domain, &cfg.zone);
    }

    let (resp, status): (DescribeDomainsResp, u16) =
        aliyun_rpc(ctx, cfg, "DescribeDomains", &[("PageSize", "100")])?;
    let zones: Vec<String> = resp
        .domains
        .map(|d| d.domain.into_iter().map(|i| i.domain_name).collect())
        .unwrap_or_default();

    split_domain_by_zones(&cfg.domain, &zones).ok_or_else(|| {
        ProviderError::fatal(
            format!("aliyun zone not found for domain {}", cfg.domain),
            Some(status),
        )
    })
}

impl DnsProvider for AliyunProvider {
    fn name(&self) -> &'static str {
        "aliyun"
    }

    fn validate(&self, cfg: &RecordConfig) -> Result<(), String> {
        if cfg.domain.trim().is_empty() {
            return Err("aliyun: domain is required".to_string());
        }
        if cfg.credentials.access_key_id.trim().is_empty() {
            return Err("aliyun: credentials.access_key_id is required".to_string());
        }
        if cfg.credentials.access_key_secret.trim().is_empty() {
            return Err("aliyun: credentials.access_key_secret is required".to_string());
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

        let (rr, zone) = resolve_rr_and_zone(ctx, cfg)?;
        let (list_resp, query_status): (DescribeSubDomainResp, u16) = aliyun_rpc(
            ctx,
            cfg,
            "DescribeSubDomainRecords",
            &[
                ("DomainName", zone.as_str()),
                ("SubDomain", domain.as_str()),
                ("Type", rtype),
            ],
        )?;

        let existing = list_resp.domain_records.and_then(|w| {
            w.record.into_iter().find(|r| {
                r.rr.eq_ignore_ascii_case(&rr) && r.record_type.eq_ignore_ascii_case(rtype)
            })
        });

        if dry_run {
            let detail = match &existing {
                Some(r) => format!("dry_run_ok (record found: {})", r.value),
                None => format!(
                    "dry_run_ok (zone {} verified, record will be created)",
                    zone
                ),
            };
            return Ok(SyncOutcome {
                action: SyncAction::DryRunOk,
                record_id: existing
                    .as_ref()
                    .map(|r| r.record_id.clone())
                    .unwrap_or_default(),
                old_ip: existing.map(|r| r.value),
                new_ip: ip_str,
                http_status: query_status,
                detail,
            });
        }

        let ttl_str = cfg.ttl.to_string();
        match existing {
            Some(rec) => {
                if rec.value == ip_str && (rec.ttl == 0 || rec.ttl == cfg.ttl) {
                    return Ok(SyncOutcome {
                        action: SyncAction::Noop,
                        record_id: rec.record_id,
                        old_ip: Some(rec.value),
                        new_ip: ip_str,
                        http_status: query_status,
                        detail: "record already up to date".to_string(),
                    });
                }
                let (upd, status): (ModifyRecordResp, u16) = aliyun_rpc(
                    ctx,
                    cfg,
                    "UpdateDomainRecord",
                    &[
                        ("RecordId", rec.record_id.as_str()),
                        ("RR", rr.as_str()),
                        ("Type", rtype),
                        ("Value", ip_str.as_str()),
                        ("TTL", ttl_str.as_str()),
                    ],
                )?;
                Ok(SyncOutcome {
                    action: SyncAction::Updated,
                    record_id: if upd.record_id.is_empty() {
                        rec.record_id
                    } else {
                        upd.record_id
                    },
                    old_ip: Some(rec.value),
                    new_ip: ip_str,
                    http_status: status,
                    detail: "record updated".to_string(),
                })
            }
            None => {
                let (created, status): (ModifyRecordResp, u16) = aliyun_rpc(
                    ctx,
                    cfg,
                    "AddDomainRecord",
                    &[
                        ("DomainName", zone.as_str()),
                        ("RR", rr.as_str()),
                        ("Type", rtype),
                        ("Value", ip_str.as_str()),
                        ("TTL", ttl_str.as_str()),
                    ],
                )?;
                Ok(SyncOutcome {
                    action: SyncAction::Created,
                    record_id: created.record_id,
                    old_ip: None,
                    new_ip: ip_str,
                    http_status: status,
                    detail: "record created".to_string(),
                })
            }
        }
    }
}
