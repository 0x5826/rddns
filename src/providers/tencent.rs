use crate::config::RecordConfig;
use crate::core::hmac::{format_utc_date, hmac_sha256, hmac_sha256_hex, sha256_hex};
use crate::core::traits::{HttpIpFamily, HttpMethod, HttpRequest};
use crate::providers::{
    DnsProvider, ProviderContext, ProviderError, SyncAction, SyncOutcome, split_domain_by_zones,
    split_domain_with_explicit_zone,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::net::IpAddr;

const TENCENT_HOST: &str = "dnspod.tencentcloudapi.com";
const TENCENT_SERVICE: &str = "dnspod";
const TENCENT_VERSION: &str = "2021-03-23";
const TENCENT_CONTENT_TYPE: &str = "application/json; charset=utf-8";

pub struct TencentProvider;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tc3Signature {
    pub canonical_request: String,
    pub credential_scope: String,
    pub string_to_sign: String,
    pub signed_headers: String,
    pub signature: String,
    pub authorization: String,
}

/// Pure Rust implementation of Tencent Cloud TC3-HMAC-SHA256 signing.
/// Strictly uses raw binary digest bytes across kDate -> kService -> kSigning.
#[allow(clippy::too_many_arguments)]
pub fn sign_tc3(
    service: &str,
    host: &str,
    action: &str,
    content_type: &str,
    payload: &[u8],
    timestamp: u64,
    secret_id: &str,
    secret_key: &str,
    include_action_header: bool,
) -> Tc3Signature {
    let mut header_map: BTreeMap<&str, String> = BTreeMap::new();
    header_map.insert("content-type", content_type.trim().to_ascii_lowercase());
    header_map.insert("host", host.trim().to_ascii_lowercase());
    if include_action_header {
        header_map.insert("x-tc-action", action.trim().to_ascii_lowercase());
    }

    let mut canonical_headers = String::new();
    let mut signed_keys = Vec::with_capacity(header_map.len());
    for (k, v) in &header_map {
        canonical_headers.push_str(k);
        canonical_headers.push(':');
        canonical_headers.push_str(v);
        canonical_headers.push('\n');
        signed_keys.push(*k);
    }
    let signed_headers = signed_keys.join(";");
    let hashed_payload = sha256_hex(payload);

    let canonical_request = format!(
        "POST\n/\n\n{}\n{}\n{}",
        canonical_headers, signed_headers, hashed_payload
    );

    let date = format_utc_date(timestamp);
    let credential_scope = format!("{}/{}/tc3_request", date, service);
    let hashed_canonical_request = sha256_hex(canonical_request.as_bytes());
    let string_to_sign = format!(
        "TC3-HMAC-SHA256\n{}\n{}\n{}",
        timestamp, credential_scope, hashed_canonical_request
    );

    let k_secret = format!("TC3{}", secret_key);
    let k_date = hmac_sha256(k_secret.as_bytes(), date.as_bytes());
    let k_service = hmac_sha256(&k_date, service.as_bytes());
    let k_signing = hmac_sha256(&k_service, b"tc3_request");
    let signature = hmac_sha256_hex(&k_signing, string_to_sign.as_bytes());

    let authorization = format!(
        "TC3-HMAC-SHA256 Credential={}/{}, SignedHeaders={}, Signature={}",
        secret_id, credential_scope, signed_headers, signature
    );

    Tc3Signature {
        canonical_request,
        credential_scope,
        string_to_sign,
        signed_headers,
        signature,
        authorization,
    }
}

#[derive(Deserialize)]
struct TcEnvelope {
    #[serde(rename = "Response")]
    response: Value,
}

#[derive(Deserialize)]
struct TcError {
    #[serde(rename = "Code", default)]
    code: String,
    #[serde(rename = "Message", default)]
    message: String,
}

#[derive(Deserialize)]
struct DescribeDomainListResp {
    #[serde(rename = "DomainList", default)]
    domain_list: Vec<TcDomainItem>,
}

#[derive(Deserialize)]
struct TcDomainItem {
    #[serde(rename = "Name")]
    name: String,
}

#[derive(Deserialize)]
struct DescribeRecordListResp {
    #[serde(rename = "RecordList", default)]
    record_list: Vec<TcRecordItem>,
}

#[derive(Deserialize)]
struct TcRecordItem {
    #[serde(rename = "RecordId")]
    record_id: u64,
    #[serde(rename = "Name")]
    name: String,
    #[serde(rename = "Type")]
    record_type: String,
    #[serde(rename = "Value")]
    value: String,
    #[serde(rename = "Line", default)]
    line: String,
    #[serde(rename = "TTL", default)]
    ttl: u32,
}

#[derive(Deserialize)]
struct WriteRecordResp {
    #[serde(rename = "RecordId", default)]
    record_id: u64,
}

fn is_fatal_tc_error(status: u16, code: &str) -> bool {
    if matches!(status, 401 | 403) {
        return true;
    }
    code.starts_with("AuthFailure")
        || code.starts_with("UnauthorizedOperation")
        || matches!(
            code,
            "InvalidParameter.DomainIdInvalid"
                | "ResourceNotFound.NoDataOfDomain"
                | "InvalidParameterValue.DomainNotExists"
        )
}

fn tencent_rpc(
    ctx: &ProviderContext<'_>,
    cfg: &RecordConfig,
    action: &str,
    payload: &Value,
) -> Result<(Value, u16), ProviderError> {
    let body = serde_json::to_vec(payload)
        .map_err(|e| ProviderError::fatal(format!("json encode failed: {}", e), None))?;
    let ts = ctx.clock.now_unix();
    let sig = sign_tc3(
        TENCENT_SERVICE,
        TENCENT_HOST,
        action,
        TENCENT_CONTENT_TYPE,
        &body,
        ts,
        &cfg.credentials.access_key_id,
        &cfg.credentials.access_key_secret,
        true,
    );

    let req = HttpRequest {
        method: HttpMethod::Post,
        url: format!("https://{}/", TENCENT_HOST),
        headers: vec![
            ("Host".to_string(), TENCENT_HOST.to_string()),
            ("Content-Type".to_string(), TENCENT_CONTENT_TYPE.to_string()),
            ("X-TC-Action".to_string(), action.to_string()),
            ("X-TC-Version".to_string(), TENCENT_VERSION.to_string()),
            ("X-TC-Timestamp".to_string(), ts.to_string()),
            ("Authorization".to_string(), sig.authorization),
            ("User-Agent".to_string(), "rddns/1.0".to_string()),
        ],
        body: Some(body),
        timeout_sec: ctx.http_timeout,
        ip_family: HttpIpFamily::Any,
    };

    let resp = ctx
        .http
        .execute(&req)
        .map_err(|e| ProviderError::transient(e.to_string(), None))?;
    let status = resp.status;

    let env: TcEnvelope = serde_json::from_slice(&resp.body).map_err(|e| {
        if matches!(status, 401 | 403) {
            ProviderError::fatal(format!("tencent {} HTTP {}", action, status), Some(status))
        } else {
            ProviderError::transient(
                format!("tencent {} invalid json (HTTP {}): {}", action, status, e),
                Some(status),
            )
        }
    })?;

    if let Some(err_val) = env.response.get("Error") {
        let err: TcError = serde_json::from_value(err_val.clone()).unwrap_or(TcError {
            code: "Unknown".to_string(),
            message: err_val.to_string(),
        });
        // Special case: DescribeRecordList returns ResourceNotFound.NoDataOfRecord when no record exists.
        if action == "DescribeRecordList" && err.code == "ResourceNotFound.NoDataOfRecord" {
            return Ok((json!({ "RecordList": [] }), status));
        }
        let msg = format!("tencent {} failed: [{}] {}", action, err.code, err.message);
        if is_fatal_tc_error(status, &err.code) {
            return Err(ProviderError::fatal(msg, Some(status)));
        }
        return Err(ProviderError::transient(msg, Some(status)));
    }

    if !(200..300).contains(&status) {
        return Err(ProviderError::transient(
            format!("tencent {} HTTP {}", action, status),
            Some(status),
        ));
    }

    Ok((env.response, status))
}

fn resolve_sub_and_zone(
    ctx: &ProviderContext<'_>,
    cfg: &RecordConfig,
) -> Result<(String, String), ProviderError> {
    if !cfg.zone.trim().is_empty() {
        return split_domain_with_explicit_zone(&cfg.domain, &cfg.zone);
    }

    let (val, status) = tencent_rpc(ctx, cfg, "DescribeDomainList", &json!({ "Limit": 100 }))?;
    let parsed: DescribeDomainListResp = serde_json::from_value(val).map_err(|e| {
        ProviderError::transient(
            format!("tencent DescribeDomainList parse error: {}", e),
            Some(status),
        )
    })?;
    let zones: Vec<String> = parsed.domain_list.into_iter().map(|d| d.name).collect();
    split_domain_by_zones(&cfg.domain, &zones).ok_or_else(|| {
        ProviderError::fatal(
            format!("tencent zone not found for domain {}", cfg.domain),
            Some(status),
        )
    })
}

impl DnsProvider for TencentProvider {
    fn name(&self) -> &'static str {
        "tencent"
    }

    fn validate(&self, cfg: &RecordConfig) -> Result<(), String> {
        if cfg.domain.trim().is_empty() {
            return Err("tencent: domain is required".to_string());
        }
        if cfg.credentials.access_key_id.trim().is_empty() {
            return Err("tencent: credentials.access_key_id is required".to_string());
        }
        if cfg.credentials.access_key_secret.trim().is_empty() {
            return Err("tencent: credentials.access_key_secret is required".to_string());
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
        let rtype = cfg.record_type.as_str();
        let ip_str = target_ip.to_string();
        let (sub, zone) = resolve_sub_and_zone(ctx, cfg)?;

        let (list_val, query_status) = tencent_rpc(
            ctx,
            cfg,
            "DescribeRecordList",
            &json!({
                "Domain": zone,
                "Subdomain": sub,
                "RecordType": rtype,
            }),
        )?;
        let list: DescribeRecordListResp = serde_json::from_value(list_val).map_err(|e| {
            ProviderError::transient(
                format!("tencent DescribeRecordList parse error: {}", e),
                Some(query_status),
            )
        })?;

        let existing = list.record_list.into_iter().find(|r| {
            r.name.eq_ignore_ascii_case(&sub) && r.record_type.eq_ignore_ascii_case(rtype)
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
                    .map(|r| r.record_id.to_string())
                    .unwrap_or_default(),
                old_ip: existing.map(|r| r.value),
                new_ip: ip_str,
                http_status: query_status,
                detail,
            });
        }

        match existing {
            Some(rec) => {
                if rec.value == ip_str && (rec.ttl == 0 || rec.ttl == cfg.ttl) {
                    return Ok(SyncOutcome {
                        action: SyncAction::Noop,
                        record_id: rec.record_id.to_string(),
                        old_ip: Some(rec.value),
                        new_ip: ip_str,
                        http_status: query_status,
                        detail: "record already up to date".to_string(),
                    });
                }
                let line = if rec.line.is_empty() {
                    "默认".to_string()
                } else {
                    rec.line
                };
                let (upd_val, status) = tencent_rpc(
                    ctx,
                    cfg,
                    "ModifyRecord",
                    &json!({
                        "Domain": zone,
                        "RecordId": rec.record_id,
                        "SubDomain": sub,
                        "RecordType": rtype,
                        "RecordLine": line,
                        "Value": ip_str,
                        "TTL": cfg.ttl,
                    }),
                )?;
                let upd: WriteRecordResp =
                    serde_json::from_value(upd_val).unwrap_or(WriteRecordResp {
                        record_id: rec.record_id,
                    });
                Ok(SyncOutcome {
                    action: SyncAction::Updated,
                    record_id: upd.record_id.to_string(),
                    old_ip: Some(rec.value),
                    new_ip: ip_str,
                    http_status: status,
                    detail: "record updated".to_string(),
                })
            }
            None => {
                let (created_val, status) = tencent_rpc(
                    ctx,
                    cfg,
                    "CreateRecord",
                    &json!({
                        "Domain": zone,
                        "SubDomain": sub,
                        "RecordType": rtype,
                        "RecordLine": "默认",
                        "Value": ip_str,
                        "TTL": cfg.ttl,
                    }),
                )?;
                let created: WriteRecordResp =
                    serde_json::from_value(created_val).unwrap_or(WriteRecordResp { record_id: 0 });
                Ok(SyncOutcome {
                    action: SyncAction::Created,
                    record_id: created.record_id.to_string(),
                    old_ip: None,
                    new_ip: ip_str,
                    http_status: status,
                    detail: "record created".to_string(),
                })
            }
        }
    }
}
