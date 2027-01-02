use rddns::adapters::dns_udp::{build_dns_query, parse_dns_response};
use rddns::config::{Credentials, IpSource, RecordConfig, RecordType};
use rddns::core::traits::{Clock, HttpClient, HttpError, HttpMethod, HttpRequest, HttpResponse};
use rddns::providers::{ProviderContext, SyncAction, get_provider, split_domain_by_zones};
use serde_json::json;
use std::collections::VecDeque;
use std::net::IpAddr;
use std::sync::Mutex;

struct FixedClock(u64);

impl Clock for FixedClock {
    fn now_unix(&self) -> u64 {
        self.0
    }
    fn now_mono_ms(&self) -> u64 {
        0
    }
}

struct QueueHttp {
    queue: Mutex<VecDeque<Result<HttpResponse, HttpError>>>,
    requests: Mutex<Vec<HttpRequest>>,
}

impl QueueHttp {
    fn new(resps: Vec<HttpResponse>) -> Self {
        Self {
            queue: Mutex::new(resps.into_iter().map(Ok).collect()),
            requests: Mutex::new(Vec::new()),
        }
    }

    fn requests(&self) -> Vec<HttpRequest> {
        self.requests.lock().unwrap().clone()
    }
}

impl HttpClient for QueueHttp {
    fn execute(&self, req: &HttpRequest) -> Result<HttpResponse, HttpError> {
        self.requests.lock().unwrap().push(req.clone());
        self.queue
            .lock()
            .unwrap()
            .pop_front()
            .expect("unexpected extra HTTP call")
    }
}

fn json_resp(status: u16, val: serde_json::Value) -> HttpResponse {
    HttpResponse {
        status,
        headers: vec![],
        body: serde_json::to_vec(&val).unwrap(),
    }
}

#[test]
fn longest_suffix_domain_split_handles_double_tld() {
    let zones = vec![
        "com.cn".to_string(),
        "example.com.cn".to_string(),
        "sub.example.com.cn".to_string(),
        "example.co.uk".to_string(),
    ];

    assert_eq!(
        split_domain_by_zones("home.example.com.cn", &zones),
        Some(("home".to_string(), "example.com.cn".to_string()))
    );
    assert_eq!(
        split_domain_by_zones("a.sub.example.com.cn", &zones),
        Some(("a".to_string(), "sub.example.com.cn".to_string()))
    );
    assert_eq!(
        split_domain_by_zones("example.co.uk", &zones),
        Some(("@".to_string(), "example.co.uk".to_string()))
    );
    assert_eq!(split_domain_by_zones("notexample.co.uk", &zones), None);
}

#[test]
fn cloudflare_create_update_dry_run_and_invalid_json() {
    let provider = get_provider("cloudflare").unwrap();
    let clock = FixedClock(1_700_000_000);
    let cfg = RecordConfig {
        id: "cf1".to_string(),
        provider: "cloudflare".to_string(),
        domain: "nas.example.com.cn".to_string(),
        record_type: RecordType::A,
        ip_source: IpSource::Url,
        credentials: Credentials {
            token: "cf_tok".to_string(),
            ..Credentials::default()
        },
        ..RecordConfig::default()
    };
    provider.validate(&cfg).unwrap();

    // 1. Create record (auto zone lookup + empty record list + POST create)
    let http = QueueHttp::new(vec![
        json_resp(
            200,
            json!({"success": true, "result": [{"id": "z_cn", "name": "example.com.cn"}]}),
        ),
        json_resp(200, json!({"success": true, "result": []})),
        json_resp(
            200,
            json!({"success": true, "result": {"id": "r_new", "name": "nas.example.com.cn", "type": "A", "content": "203.0.113.5", "ttl": 300, "proxied": false}}),
        ),
    ]);
    let ctx = ProviderContext {
        http: &http,
        clock: &clock,
        http_timeout: 10,
    };
    let out = provider
        .sync(&ctx, &cfg, "203.0.113.5".parse().unwrap(), false)
        .unwrap();
    assert_eq!(out.action, SyncAction::Created);
    assert_eq!(out.record_id, "r_new");
    assert_eq!(http.requests()[2].method, HttpMethod::Post);

    // 2. Dry-run must NOT issue POST/PUT
    let http_dry = QueueHttp::new(vec![
        json_resp(
            200,
            json!({"success": true, "result": [{"id": "z_cn", "name": "example.com.cn"}]}),
        ),
        json_resp(
            200,
            json!({"success": true, "result": [{"id": "r_1", "name": "nas.example.com.cn", "type": "A", "content": "203.0.113.4", "ttl": 300, "proxied": false}]}),
        ),
    ]);
    let ctx_dry = ProviderContext {
        http: &http_dry,
        clock: &clock,
        http_timeout: 10,
    };
    let out_dry = provider
        .sync(&ctx_dry, &cfg, "203.0.113.5".parse().unwrap(), true)
        .unwrap();
    assert_eq!(out_dry.action, SyncAction::DryRunOk);
    assert_eq!(http_dry.requests().len(), 2);

    // 3. Invalid JSON -> transient error
    let http_bad = QueueHttp::new(vec![HttpResponse {
        status: 502,
        headers: vec![],
        body: b"<html>bad gateway</html>".to_vec(),
    }]);
    let ctx_bad = ProviderContext {
        http: &http_bad,
        clock: &clock,
        http_timeout: 10,
    };
    let err = provider
        .sync(&ctx_bad, &cfg, "203.0.113.5".parse().unwrap(), false)
        .unwrap_err();
    assert!(!err.fatal);
    assert_eq!(err.http_status, Some(502));
}

#[test]
fn aliyun_double_tld_auto_split_and_update() {
    let provider = get_provider("aliyun").unwrap();
    let clock = FixedClock(1_700_000_000);
    let cfg = RecordConfig {
        id: "ali1".to_string(),
        provider: "aliyun".to_string(),
        domain: "vpn.corp.co.uk".to_string(),
        record_type: RecordType::A,
        ip_source: IpSource::Url,
        ttl: 600,
        credentials: Credentials {
            access_key_id: "LTAI_test".to_string(),
            access_key_secret: "secret_test".to_string(),
            ..Credentials::default()
        },
        ..RecordConfig::default()
    };
    provider.validate(&cfg).unwrap();

    let http = QueueHttp::new(vec![
        // DescribeDomains
        json_resp(
            200,
            json!({"Domains": {"Domain": [{"DomainName": "corp.co.uk"}]}}),
        ),
        // DescribeSubDomainRecords
        json_resp(
            200,
            json!({"DomainRecords": {"Record": [{"RecordId": "888", "RR": "vpn", "Type": "A", "Value": "203.0.113.1", "TTL": 600}]}}),
        ),
        // UpdateDomainRecord
        json_resp(200, json!({"RecordId": "888"})),
    ]);
    let ctx = ProviderContext {
        http: &http,
        clock: &clock,
        http_timeout: 10,
    };
    let out = provider
        .sync(&ctx, &cfg, "203.0.113.99".parse().unwrap(), false)
        .unwrap();
    assert_eq!(out.action, SyncAction::Updated);
    assert_eq!(out.old_ip.as_deref(), Some("203.0.113.1"));

    let reqs = http.requests();
    assert!(reqs[1].url.contains("DomainName=corp.co.uk"));
    assert!(reqs[2].url.contains("RR=vpn"));
    assert!(reqs[2].url.contains("Value=203.0.113.99"));
    assert!(
        reqs[2]
            .headers
            .iter()
            .any(|(k, v)| k == "Authorization" && v.starts_with("ACS3-HMAC-SHA256 "))
    );
}

#[test]
fn tencent_handles_no_data_of_record_and_creates() {
    let provider = get_provider("tencent").unwrap();
    let clock = FixedClock(1_700_000_000);
    let cfg = RecordConfig {
        id: "tx1".to_string(),
        provider: "tencent".to_string(),
        domain: "ipv6.example.com.cn".to_string(),
        record_type: RecordType::AAAA,
        ip_source: IpSource::Url,
        ttl: 600,
        credentials: Credentials {
            access_key_id: "AKID_test".to_string(),
            access_key_secret: "KEY_test".to_string(),
            ..Credentials::default()
        },
        ..RecordConfig::default()
    };
    provider.validate(&cfg).unwrap();

    let http = QueueHttp::new(vec![
        // DescribeDomainList
        json_resp(
            200,
            json!({"Response": {"DomainList": [{"Name": "example.com.cn"}]}}),
        ),
        // DescribeRecordList -> ResourceNotFound.NoDataOfRecord (must trigger create, not error)
        json_resp(
            200,
            json!({"Response": {"Error": {"Code": "ResourceNotFound.NoDataOfRecord", "Message": "empty"}}}),
        ),
        // CreateRecord
        json_resp(200, json!({"Response": {"RecordId": 999123}})),
    ]);
    let ctx = ProviderContext {
        http: &http,
        clock: &clock,
        http_timeout: 10,
    };
    let out = provider
        .sync(&ctx, &cfg, "240e:3b0::1".parse().unwrap(), false)
        .unwrap();
    assert_eq!(out.action, SyncAction::Created);
    assert_eq!(out.record_id, "999123");

    let reqs = http.requests();
    let body: serde_json::Value = serde_json::from_slice(reqs[2].body.as_deref().unwrap()).unwrap();
    assert_eq!(body["Domain"], "example.com.cn");
    assert_eq!(body["SubDomain"], "ipv6");
    assert_eq!(body["RecordType"], "AAAA");
    assert_eq!(body["Value"], "240e:3b0::1");
}

#[test]
fn udp_dns_query_and_response_parser() {
    let query = build_dns_query(0x4242, "home.example.com", 1).unwrap();
    assert_eq!(&query[0..2], &[0x42, 0x42]);

    // Craft a valid DNS A response with name compression pointer (0xC0 0x0C)
    let mut resp = query.clone();
    resp[2] = 0x81; // QR=1, RD=1
    resp[3] = 0x80; // RA=1, RCODE=0
    resp[7] = 0x01; // ANCOUNT=1
    resp.extend_from_slice(&[
        0xc0, 0x0c, // pointer to QNAME at offset 12
        0x00, 0x01, // TYPE A
        0x00, 0x01, // CLASS IN
        0x00, 0x00, 0x01, 0x2c, // TTL 300
        0x00, 0x04, // RDLENGTH 4
        203, 0, 113, 77, // 203.0.113.77
    ]);

    let ips = parse_dns_response(&resp, 0x4242, 1).unwrap();
    assert_eq!(ips, vec!["203.0.113.77".parse::<IpAddr>().unwrap()]);

    // NXDOMAIN returns empty vec (not error)
    let mut nx = query;
    nx[2] = 0x81;
    nx[3] = 0x83; // RCODE=3
    assert_eq!(
        parse_dns_response(&nx, 0x4242, 1).unwrap(),
        Vec::<IpAddr>::new()
    );
}

#[test]
fn wildcard_domain_splits_and_syncs_across_providers() {
    let zones = vec!["example.com.cn".to_string()];
    assert_eq!(
        split_domain_by_zones("*.example.com.cn", &zones),
        Some(("*".to_string(), "example.com.cn".to_string()))
    );
    assert_eq!(
        split_domain_by_zones("*.home.example.com.cn", &zones),
        Some(("*.home".to_string(), "example.com.cn".to_string()))
    );

    let clock = FixedClock(1_700_000_000);
    let cf = get_provider("cloudflare").unwrap();
    let cfg = RecordConfig {
        id: "cf_wild".to_string(),
        provider: "cloudflare".to_string(),
        domain: "*.home.example.com.cn".to_string(),
        record_type: RecordType::A,
        ip_source: IpSource::Url,
        credentials: Credentials {
            token: "tok".to_string(),
            zone_id: "z1".to_string(),
            ..Credentials::default()
        },
        ..RecordConfig::default()
    };
    let http = QueueHttp::new(vec![
        json_resp(200, json!({"success": true, "result": []})),
        json_resp(
            200,
            json!({"success": true, "result": {"id": "rw1", "name": "*.home.example.com.cn", "type": "A", "content": "203.0.113.8", "ttl": 300, "proxied": false}}),
        ),
    ]);
    let ctx = ProviderContext {
        http: &http,
        clock: &clock,
        http_timeout: 10,
    };
    let out = cf
        .sync(&ctx, &cfg, "203.0.113.8".parse().unwrap(), false)
        .unwrap();
    assert_eq!(out.action, SyncAction::Created);
    let body: serde_json::Value =
        serde_json::from_slice(http.requests()[1].body.as_deref().unwrap()).unwrap();
    assert_eq!(body["name"], "*.home.example.com.cn");
}
