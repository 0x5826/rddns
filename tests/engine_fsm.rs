use rddns::config::{Config, Credentials, GlobalConfig, IpSource, RecordConfig, RecordType};
use rddns::core::engine::{Engine, RecordState};
use rddns::core::redact::{LogLevel, Logger, Redactor};
use rddns::core::traits::{
    Clock, DnsResolver, HttpClient, HttpError, HttpRequest, HttpResponse, InterfaceAddr, NetEvent,
    NetMonitor, Notifier, NotifyEvent, NotifyEventKind,
};
use serde_json::json;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

struct FakeClock {
    unix: AtomicU64,
    mono_ms: AtomicU64,
}

impl FakeClock {
    fn new(unix: u64) -> Self {
        Self {
            unix: AtomicU64::new(unix),
            mono_ms: AtomicU64::new(0),
        }
    }

    fn advance_sec(&self, secs: u64) {
        self.unix.fetch_add(secs, Ordering::SeqCst);
        self.mono_ms.fetch_add(secs * 1000, Ordering::SeqCst);
    }
}

impl Clock for FakeClock {
    fn now_unix(&self) -> u64 {
        self.unix.load(Ordering::SeqCst)
    }

    fn now_mono_ms(&self) -> u64 {
        self.mono_ms.load(Ordering::SeqCst)
    }
}

struct FakeNet {
    addrs: Mutex<Vec<InterfaceAddr>>,
}

impl FakeNet {
    fn with_ip(ip: &str) -> Self {
        Self {
            addrs: Mutex::new(vec![InterfaceAddr {
                ip: ip.parse().unwrap(),
                prefix_len: 32,
                preferred_lft: u32::MAX,
                valid_lft: u32::MAX,
                is_temporary: false,
                is_deprecated: false,
            }]),
        }
    }

    fn set_ip(&self, ip: &str) {
        let mut g = self.addrs.lock().unwrap();
        g[0].ip = ip.parse().unwrap();
    }
}

impl NetMonitor for FakeNet {
    fn get_addrs(&self, _device: &str) -> Result<Vec<InterfaceAddr>, String> {
        Ok(self.addrs.lock().unwrap().clone())
    }

    fn poll_events(&self, _timeout: Duration) -> Result<Vec<NetEvent>, String> {
        Ok(Vec::new())
    }
}

struct FakeDns {
    ips: Mutex<Vec<IpAddr>>,
}

impl FakeDns {
    fn with_ip(ip: &str) -> Self {
        Self {
            ips: Mutex::new(vec![ip.parse().unwrap()]),
        }
    }
}

impl DnsResolver for FakeDns {
    fn resolve(&self, _domain: &str, _record_type: RecordType) -> Result<Vec<IpAddr>, String> {
        Ok(self.ips.lock().unwrap().clone())
    }
}

type HttpHandler = Box<dyn Fn(&HttpRequest) -> Result<HttpResponse, HttpError> + Send>;

struct ScriptedHttp {
    calls: AtomicUsize,
    handler: Mutex<HttpHandler>,
}

impl ScriptedHttp {
    fn new<F>(f: F) -> Self
    where
        F: Fn(&HttpRequest) -> Result<HttpResponse, HttpError> + Send + 'static,
    {
        Self {
            calls: AtomicUsize::new(0),
            handler: Mutex::new(Box::new(f)),
        }
    }

    fn set_handler<F>(&self, f: F)
    where
        F: Fn(&HttpRequest) -> Result<HttpResponse, HttpError> + Send + 'static,
    {
        *self.handler.lock().unwrap() = Box::new(f);
    }

    fn call_count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl HttpClient for ScriptedHttp {
    fn execute(&self, req: &HttpRequest) -> Result<HttpResponse, HttpError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        (self.handler.lock().unwrap())(req)
    }
}

struct CaptureNotifier {
    events: Mutex<Vec<NotifyEvent>>,
}

impl CaptureNotifier {
    fn new() -> Self {
        Self {
            events: Mutex::new(Vec::new()),
        }
    }

    fn take(&self) -> Vec<NotifyEvent> {
        std::mem::take(&mut *self.events.lock().unwrap())
    }
}

impl Notifier for CaptureNotifier {
    fn notify(&self, event: NotifyEvent) {
        self.events.lock().unwrap().push(event);
    }
}

fn make_cf_config(token: &str, proxied: bool) -> Config {
    Config {
        global: GlobalConfig {
            check_interval: 600,
            debounce_sec: 5,
            max_backoff: 3600,
            ..GlobalConfig::default()
        },
        records: vec![RecordConfig {
            id: "home_v4".to_string(),
            enabled: true,
            provider: "cloudflare".to_string(),
            domain: "home.example.com".to_string(),
            record_type: RecordType::A,
            ip_source: IpSource::Interface,
            device: "pppoe-wan".to_string(),
            proxied,
            credentials: Credentials {
                token: token.to_string(),
                zone_id: "zone123".to_string(),
                ..Credentials::default()
            },
            ..RecordConfig::default()
        }],
    }
}

fn cf_ok_handler(req: &HttpRequest) -> Result<HttpResponse, HttpError> {
    if req.method == rddns::core::traits::HttpMethod::Get {
        let body = json!({
            "success": true,
            "errors": [],
            "result": [{
                "id": "rec_1",
                "name": "home.example.com",
                "type": "A",
                "content": "203.0.113.1",
                "ttl": 300,
                "proxied": false
            }]
        });
        Ok(HttpResponse {
            status: 200,
            headers: vec![],
            body: serde_json::to_vec(&body).unwrap(),
        })
    } else {
        let body = json!({
            "success": true,
            "errors": [],
            "result": {
                "id": "rec_1",
                "name": "home.example.com",
                "type": "A",
                "content": "203.0.113.2",
                "ttl": 300,
                "proxied": false
            }
        });
        Ok(HttpResponse {
            status: 200,
            headers: vec![],
            body: serde_json::to_vec(&body).unwrap(),
        })
    }
}

#[test]
fn short_circuit_zero_http_when_ip_unchanged() {
    let cfg = make_cf_config("cf_secret_token_xyz", false);
    let clock = Arc::new(FakeClock::new(1_700_000_000));
    let net = Arc::new(FakeNet::with_ip("203.0.113.10"));
    let dns = Arc::new(FakeDns::with_ip("203.0.113.10"));
    let http = Arc::new(ScriptedHttp::new(cf_ok_handler));
    let notifier = Arc::new(CaptureNotifier::new());
    let redactor = Arc::new(Redactor::default());
    let logger = Arc::new(Logger::new(LogLevel::Error, Arc::clone(&redactor)));

    let mut engine = Engine::new(
        cfg,
        http.clone(),
        dns,
        net,
        clock.clone(),
        notifier,
        redactor,
        logger,
    );

    engine.tick();
    assert_eq!(http.call_count(), 0);
    assert_eq!(engine.status().records["home_v4"].state, RecordState::Ok);

    // Advance past check_interval, still unchanged -> strictly 0 HTTP calls
    clock.advance_sec(601);
    engine.tick();
    assert_eq!(http.call_count(), 0);
}

#[test]
fn debounce_absorbs_five_rapid_net_events_into_single_sync() {
    let cfg = make_cf_config("cf_secret_token_xyz", false);
    let clock = Arc::new(FakeClock::new(1_700_000_000));
    let net = Arc::new(FakeNet::with_ip("203.0.113.10"));
    let dns = Arc::new(FakeDns::with_ip("203.0.113.10"));
    let http = Arc::new(ScriptedHttp::new(cf_ok_handler));
    let notifier = Arc::new(CaptureNotifier::new());
    let redactor = Arc::new(Redactor::default());
    let logger = Arc::new(Logger::new(LogLevel::Error, Arc::clone(&redactor)));

    let mut engine = Engine::new(
        cfg,
        http.clone(),
        dns,
        net.clone(),
        clock.clone(),
        notifier.clone(),
        redactor,
        logger,
    );

    // Initial check -> ok (0 HTTP)
    engine.tick();
    assert_eq!(http.call_count(), 0);

    // Simulate PPPoE flap: 5 netlink events spaced 1s apart (debounce = 5s)
    net.set_ip("203.0.113.20");
    for _ in 0..5 {
        engine.on_net_events(&[NetEvent {
            device: "pppoe-wan".to_string(),
        }]);
        clock.advance_sec(1);
        engine.tick();
        assert_eq!(http.call_count(), 0, "must stay within debounce window");
    }

    // Advance remaining 4s so total 5s silence passes after last event
    clock.advance_sec(4);
    engine.tick();
    // Exactly 1 sync cycle (GET list + PUT update = 2 HTTP calls)
    assert_eq!(http.call_count(), 2);
    assert_eq!(engine.status().records["home_v4"].state, RecordState::Ok);

    let evs = notifier.take();
    assert_eq!(evs.len(), 1);
    assert_eq!(evs[0].event, NotifyEventKind::IpUpdated);
    assert_eq!(evs[0].new_ip, "203.0.113.20");
}

#[test]
fn exponential_backoff_on_503_and_recovery_notification() {
    let cfg = make_cf_config("cf_secret_token_xyz", false);
    let clock = Arc::new(FakeClock::new(1_700_000_000));
    let net = Arc::new(FakeNet::with_ip("203.0.113.20"));
    let dns = Arc::new(FakeDns::with_ip("203.0.113.10"));
    let http = Arc::new(ScriptedHttp::new(|_| {
        Ok(HttpResponse {
            status: 503,
            headers: vec![],
            body: br#"{"success":false,"errors":[{"code":5000,"message":"upstream unavailable"}]}"#
                .to_vec(),
        })
    }));
    let notifier = Arc::new(CaptureNotifier::new());
    let redactor = Arc::new(Redactor::default());
    let logger = Arc::new(Logger::new(LogLevel::Error, Arc::clone(&redactor)));

    let mut engine = Engine::new(
        cfg,
        http.clone(),
        dns.clone(),
        net,
        clock.clone(),
        notifier.clone(),
        redactor,
        logger,
    );

    // Failure 1 -> backoff ~30s
    engine.tick();
    let s1 = engine.status().records["home_v4"].clone();
    assert_eq!(s1.state, RecordState::Backoff);
    assert_eq!(s1.consecutive_failures, 1);
    let d1 = s1.next_retry_ts - clock.now_unix();
    assert!((27..=33).contains(&d1), "d1={} not in 30s±10%", d1);
    assert!(notifier.take().is_empty());

    // Failure 2 -> backoff ~60s
    clock.advance_sec(d1 + 1);
    engine.tick();
    let s2 = engine.status().records["home_v4"].clone();
    assert_eq!(s2.consecutive_failures, 2);
    let d2 = s2.next_retry_ts - clock.now_unix();
    assert!((54..=66).contains(&d2), "d2={} not in 60s±10%", d2);
    assert!(d2 > d1);
    assert!(notifier.take().is_empty());

    // Failure 3 -> backoff ~120s + BackoffReached webhook notification
    clock.advance_sec(d2 + 1);
    engine.tick();
    let s3 = engine.status().records["home_v4"].clone();
    assert_eq!(s3.consecutive_failures, 3);
    let d3 = s3.next_retry_ts - clock.now_unix();
    assert!((108..=132).contains(&d3), "d3={} not in 120s±10%", d3);
    assert!(d3 > d2);
    let evs = notifier.take();
    assert_eq!(evs.len(), 1);
    assert_eq!(evs[0].event, NotifyEventKind::BackoffReached);

    // Recovery -> IpUpdated + Recovered
    http.set_handler(cf_ok_handler);
    clock.advance_sec(d3 + 1);
    engine.tick();
    assert_eq!(engine.status().records["home_v4"].state, RecordState::Ok);
    let rec_evs = notifier.take();
    assert!(
        rec_evs
            .iter()
            .any(|e| e.event == NotifyEventKind::IpUpdated)
    );
    assert!(
        rec_evs
            .iter()
            .any(|e| e.event == NotifyEventKind::Recovered)
    );
}

#[test]
fn fatal_401_halts_record_and_redacts_secrets() {
    let secret = "cf_super_secret_token_987654";
    let cfg = make_cf_config(secret, false);
    let clock = Arc::new(FakeClock::new(1_700_000_000));
    let net = Arc::new(FakeNet::with_ip("203.0.113.20"));
    let dns = Arc::new(FakeDns::with_ip("203.0.113.10"));
    let http = Arc::new(ScriptedHttp::new(move |_| {
        Ok(HttpResponse {
            status: 401,
            headers: vec![],
            body: format!(
                r#"{{"success":false,"errors":[{{"code":10000,"message":"Authentication error for Authorization: Bearer {}?Signature=abc123"}}]}}"#,
                secret
            )
            .into_bytes(),
        })
    }));
    let notifier = Arc::new(CaptureNotifier::new());
    let redactor = Arc::new(Redactor::default());
    let logger = Arc::new(Logger::new(LogLevel::Error, Arc::clone(&redactor)));

    let mut engine = Engine::new(
        cfg,
        http.clone(),
        dns,
        net,
        clock.clone(),
        notifier.clone(),
        redactor,
        logger,
    );

    engine.tick();
    let st = engine.status().records["home_v4"].clone();
    assert_eq!(st.state, RecordState::Halted);
    assert_eq!(st.last_http_code, 401);
    assert!(
        !st.last_error.contains(secret),
        "secret leaked in last_error"
    );
    assert!(
        !st.last_error.contains("abc123"),
        "signature leaked in last_error"
    );
    assert!(st.last_error.contains("***REDACTED***"));

    let evs = notifier.take();
    assert_eq!(evs.len(), 1);
    assert_eq!(evs[0].event, NotifyEventKind::Halted);
    assert!(!evs[0].error.contains(secret));

    // Advance time & send netlink events -> halted record must NOT auto-retry
    let calls_before = http.call_count();
    clock.advance_sec(7200);
    engine.on_net_events(&[NetEvent {
        device: "pppoe-wan".to_string(),
    }]);
    clock.advance_sec(10);
    engine.tick();
    assert_eq!(http.call_count(), calls_before);

    // Dry-run test reports 3 steps
    let report = engine.dry_run_test("home_v4").unwrap();
    assert!(!report.ok);
    assert_eq!(report.steps.len(), 3);
    assert!(report.steps[0].ok);
    assert!(report.steps[1].ok);
    assert!(!report.steps[2].ok);
    assert!(!report.steps[2].detail.contains(secret));
}

#[test]
fn proxied_cloudflare_record_short_circuits_without_dns_match() {
    let cfg = make_cf_config("cf_token_proxied", true);
    let clock = Arc::new(FakeClock::new(1_700_000_000));
    let net = Arc::new(FakeNet::with_ip("203.0.113.20"));
    // DNS resolves to Cloudflare edge IP, never equal to 203.0.113.20
    let dns = Arc::new(FakeDns::with_ip("104.21.10.5"));
    let http = Arc::new(ScriptedHttp::new(cf_ok_handler));
    let notifier = Arc::new(CaptureNotifier::new());
    let redactor = Arc::new(Redactor::default());
    let logger = Arc::new(Logger::new(LogLevel::Error, Arc::clone(&redactor)));

    let mut engine = Engine::new(
        cfg,
        http.clone(),
        dns,
        net,
        clock.clone(),
        notifier,
        redactor,
        logger,
    );

    // Cold start syncs once with provider
    engine.tick();
    let calls_after_first = http.call_count();
    assert!(calls_after_first > 0);
    assert_eq!(engine.status().records["home_v4"].state, RecordState::Ok);

    // Next check interval with same detected_ip must short-circuit with 0 HTTP calls
    clock.advance_sec(601);
    engine.tick();
    assert_eq!(http.call_count(), calls_after_first);

    // Reload sets debounce window; next_wake_ms must sleep for debounce_sec (not 0 busy-spin)
    let reloaded = make_cf_config("cf_token_proxied", true);
    engine.reload(reloaded);
    assert_eq!(engine.next_wake_ms(60_000), 5_000);
}

#[test]
fn same_tick_reuses_ip_probe_across_multiple_records() {
    let mut cfg = make_cf_config("cf_token_shared", false);
    cfg.global.ip4_urls = vec!["https://probe.example".to_string()];
    cfg.records[0].id = "rec_a".to_string();
    cfg.records[0].domain = "a.example.com".to_string();
    cfg.records[0].ip_source = IpSource::Url;

    let mut rec_b = cfg.records[0].clone();
    rec_b.id = "rec_b".to_string();
    rec_b.domain = "b.example.com".to_string();
    cfg.records.push(rec_b);

    let clock = Arc::new(FakeClock::new(1_700_000_000));
    let net = Arc::new(FakeNet::with_ip("203.0.113.10"));
    let dns = Arc::new(FakeDns::with_ip("203.0.113.10"));
    let http = Arc::new(ScriptedHttp::new(|_| {
        Ok(HttpResponse {
            status: 200,
            headers: vec![],
            body: b"203.0.113.10\n".to_vec(),
        })
    }));
    let notifier = Arc::new(CaptureNotifier::new());
    let redactor = Arc::new(Redactor::default());
    let logger = Arc::new(Logger::new(LogLevel::Error, Arc::clone(&redactor)));

    let mut engine = Engine::new(
        cfg,
        http.clone(),
        dns,
        net,
        clock,
        notifier,
        redactor,
        logger,
    );

    // Both rec_a and rec_b share the same URL probe -> only 1 HTTP probe in the tick
    engine.tick();
    assert_eq!(http.call_count(), 1);
    assert_eq!(engine.status().records["rec_a"].state, RecordState::Ok);
    assert_eq!(engine.status().records["rec_b"].state, RecordState::Ok);
}

#[test]
fn config_example_json_parses_and_validates() {
    let cfg = Config::load_from_path(concat!(env!("CARGO_MANIFEST_DIR"), "/config.example.json"))
        .expect("config.example.json must be valid");
    assert_eq!(cfg.global.timezone, "Asia/Shanghai");
    assert_eq!(cfg.records.len(), 4);
}

#[test]
fn config_validation_rejects_missing_required_fields_with_clear_errors() {
    let err = Config::from_json_str(
        r#"{
            "records": [{
                "id": "cf_missing_tok",
                "enabled": true,
                "provider": "cloudflare",
                "domain": "home.example.com",
                "record_type": "A",
                "ip_source": "url"
            }]
        }"#,
    )
    .unwrap_err();
    assert!(err.contains("cf_missing_tok"));
    assert!(err.contains("token"));

    let err2 = Config::from_json_str(
        r#"{
            "records": [{
                "id": "iface_missing_dev",
                "enabled": true,
                "provider": "cloudflare",
                "domain": "home.example.com",
                "record_type": "A",
                "ip_source": "interface",
                "credentials": {"token": "tok_123"}
            }]
        }"#,
    )
    .unwrap_err();
    assert!(err2.contains("iface_missing_dev"));
    assert!(err2.contains("device"));

    let err3 = Config::from_json_str(
        r#"{
            "records": [{
                "id": "cmd_missing",
                "enabled": true,
                "provider": "cloudflare",
                "domain": "home.example.com",
                "record_type": "A",
                "ip_source": "cmd",
                "credentials": {"token": "tok_123"}
            }]
        }"#,
    )
    .unwrap_err();
    assert!(err3.contains("cmd_missing"));
    assert!(err3.contains("ip_cmd"));

    assert!(
        Config::from_json_str(
            r#"{
                "records": [{
                    "id": "draft_rec",
                    "enabled": false,
                    "provider": "cloudflare",
                    "domain": "",
                    "record_type": "A",
                    "ip_source": "interface"
                }]
            }"#,
        )
        .is_ok()
    );
}

#[test]
fn debounce_max_cap_prevents_starvation_under_continuous_events() {
    let cfg = make_cf_config("cf_secret_cap", false);
    let clock = Arc::new(FakeClock::new(1_700_000_000));
    let net = Arc::new(FakeNet::with_ip("203.0.113.10"));
    let dns = Arc::new(FakeDns::with_ip("203.0.113.10"));
    let http = Arc::new(ScriptedHttp::new(cf_ok_handler));
    let notifier = Arc::new(CaptureNotifier::new());
    let redactor = Arc::new(Redactor::default());
    let logger = Arc::new(Logger::new(LogLevel::Error, Arc::clone(&redactor)));

    let mut engine = Engine::new(
        cfg,
        http.clone(),
        dns,
        net.clone(),
        clock.clone(),
        notifier,
        redactor,
        logger,
    );

    // Initial check -> ok (0 HTTP)
    engine.tick();
    assert_eq!(http.call_count(), 0);

    // Continuous flapping every 2s (< debounce_sec=5s) for 32s; max cap is 30s -> must sync once
    net.set_ip("203.0.113.50");
    let mut synced = false;
    for _ in 0..16 {
        engine.on_net_events(&[NetEvent {
            device: "pppoe-wan".to_string(),
        }]);
        clock.advance_sec(2);
        if !engine.tick().is_empty() {
            synced = true;
            break;
        }
    }
    assert!(synced, "continuous link flapping must not starve debounce");
    assert_eq!(http.call_count(), 2);
}

#[test]
fn noop_provider_verify_refreshes_dns_ip_and_cooldown_skips_repeat_get() {
    let mut cfg = make_cf_config("cf_secret_noop", false);
    cfg.global.check_interval = 600;
    cfg.global.provider_verify_cooldown_sec = 1800;

    let clock = Arc::new(FakeClock::new(1_700_000_000));
    let net = Arc::new(FakeNet::with_ip("203.0.113.20"));
    // Recursive DNS still serves stale old IP
    let dns = Arc::new(FakeDns::with_ip("203.0.113.10"));
    let http = Arc::new(ScriptedHttp::new(|req| {
        if req.method == rddns::core::traits::HttpMethod::Get {
            let body = json!({
                "success": true,
                "errors": [],
                "result": [{
                    "id": "rec_1",
                    "name": "home.example.com",
                    "type": "A",
                    "content": "203.0.113.20",
                    "ttl": 300,
                    "proxied": false
                }]
            });
            Ok(HttpResponse {
                status: 200,
                headers: vec![],
                body: serde_json::to_vec(&body).unwrap(),
            })
        } else {
            let body = json!({
                "success": true,
                "errors": [],
                "result": {
                    "id": "rec_1",
                    "name": "home.example.com",
                    "type": "A",
                    "content": "203.0.113.30",
                    "ttl": 300,
                    "proxied": false
                }
            });
            Ok(HttpResponse {
                status: 200,
                headers: vec![],
                body: serde_json::to_vec(&body).unwrap(),
            })
        }
    }));
    let notifier = Arc::new(CaptureNotifier::new());
    let redactor = Arc::new(Redactor::default());
    let logger = Arc::new(Logger::new(LogLevel::Error, Arc::clone(&redactor)));

    let mut engine = Engine::new(
        cfg,
        http.clone(),
        dns,
        net.clone(),
        clock.clone(),
        notifier.clone(),
        redactor,
        logger,
    );

    // Cold start: DNS mismatch -> 1 provider GET confirms Noop
    engine.tick();
    assert_eq!(http.call_count(), 1);
    let st1 = engine.status().records["home_v4"].clone();
    assert_eq!(st1.state, RecordState::Ok);
    assert_eq!(st1.detected_ip, "203.0.113.20");
    assert_eq!(st1.dns_ip, "203.0.113.20");
    assert_eq!(st1.last_update_ts, 0);
    assert!(notifier.take().is_empty());

    // Inside cooldown (t=601s, t=1202s): skip repeat GET and keep authoritative dns_ip
    clock.advance_sec(601);
    engine.tick();
    assert_eq!(http.call_count(), 1);
    assert_eq!(engine.status().records["home_v4"].dns_ip, "203.0.113.20");

    clock.advance_sec(601);
    engine.tick();
    assert_eq!(http.call_count(), 1);
    assert_eq!(engine.status().records["home_v4"].dns_ip, "203.0.113.20");

    // Cooldown expired (t=1803s >= 1800s): re-verify with provider GET (Noop)
    clock.advance_sec(601);
    engine.tick();
    assert_eq!(http.call_count(), 2);
    let st4 = engine.status().records["home_v4"].clone();
    assert_eq!(st4.dns_ip, "203.0.113.20");
    assert_eq!(st4.last_update_ts, 0);
    assert!(notifier.take().is_empty());

    // Within renewed cooldown (t=2404s): suppressed again
    clock.advance_sec(601);
    engine.tick();
    assert_eq!(http.call_count(), 2);

    // Reloading the same target during cooldown keeps both cooldown and authoritative dns_ip
    let mut reloaded_cfg = make_cf_config("cf_secret_noop", false);
    reloaded_cfg.global.check_interval = 600;
    reloaded_cfg.global.provider_verify_cooldown_sec = 1800;
    engine.reload(reloaded_cfg);
    clock.advance_sec(6);
    engine.tick();
    assert_eq!(http.call_count(), 2);
    assert_eq!(engine.status().records["home_v4"].dns_ip, "203.0.113.20");

    // Force sync bypasses cooldown immediately
    engine.force_update(Some("home_v4")).unwrap();
    engine.tick();
    assert_eq!(http.call_count(), 3);
    assert_eq!(engine.status().records["home_v4"].dns_ip, "203.0.113.20");

    // Detected IP change bypasses cooldown immediately (GET + PUT)
    net.set_ip("203.0.113.30");
    clock.advance_sec(601);
    engine.tick();
    assert_eq!(http.call_count(), 5);
    let st_final = engine.status().records["home_v4"].clone();
    assert_eq!(st_final.detected_ip, "203.0.113.30");
    assert_eq!(st_final.dns_ip, "203.0.113.30");
    assert!(st_final.last_update_ts > 0);
    let evs = notifier.take();
    assert_eq!(evs.len(), 1);
    assert_eq!(evs[0].event, NotifyEventKind::IpUpdated);
}

#[test]
fn proxied_record_keeps_edge_dns_ip_after_provider_verify() {
    let cfg = make_cf_config("cf_secret_proxied_noop", true);
    let clock = Arc::new(FakeClock::new(1_700_000_000));
    let net = Arc::new(FakeNet::with_ip("203.0.113.20"));
    let dns = Arc::new(FakeDns::with_ip("104.21.10.5"));
    let http = Arc::new(ScriptedHttp::new(|_| {
        let body = json!({
            "success": true,
            "errors": [],
            "result": [{
                "id": "rec_1",
                "name": "home.example.com",
                "type": "A",
                "content": "203.0.113.20",
                "ttl": 300,
                "proxied": true
            }]
        });
        Ok(HttpResponse {
            status: 200,
            headers: vec![],
            body: serde_json::to_vec(&body).unwrap(),
        })
    }));
    let notifier = Arc::new(CaptureNotifier::new());
    let redactor = Arc::new(Redactor::default());
    let logger = Arc::new(Logger::new(LogLevel::Error, Arc::clone(&redactor)));

    let mut engine = Engine::new(
        cfg,
        http.clone(),
        dns,
        net,
        clock,
        notifier,
        redactor,
        logger,
    );

    engine.tick();
    assert_eq!(http.call_count(), 1);
    let st = engine.status().records["home_v4"].clone();
    assert_eq!(st.state, RecordState::Ok);
    assert_eq!(st.detected_ip, "203.0.113.20");
    assert_eq!(st.dns_ip, "104.21.10.5");
}

#[test]
fn provider_verify_cooldown_default_and_zero_disable() {
    let default_cfg = Config::from_json_str("{}").unwrap();
    assert_eq!(default_cfg.global.provider_verify_cooldown_sec, 1800);

    let mut cfg = make_cf_config("cf_secret_zero_cd", false);
    cfg.global.provider_verify_cooldown_sec = 0;

    let clock = Arc::new(FakeClock::new(1_700_000_000));
    let net = Arc::new(FakeNet::with_ip("203.0.113.20"));
    let dns = Arc::new(FakeDns::with_ip("203.0.113.10"));
    let http = Arc::new(ScriptedHttp::new(|_| {
        let body = json!({
            "success": true,
            "errors": [],
            "result": [{
                "id": "rec_1",
                "name": "home.example.com",
                "type": "A",
                "content": "203.0.113.20",
                "ttl": 300,
                "proxied": false
            }]
        });
        Ok(HttpResponse {
            status: 200,
            headers: vec![],
            body: serde_json::to_vec(&body).unwrap(),
        })
    }));
    let notifier = Arc::new(CaptureNotifier::new());
    let redactor = Arc::new(Redactor::default());
    let logger = Arc::new(Logger::new(LogLevel::Error, Arc::clone(&redactor)));

    let mut engine = Engine::new(
        cfg,
        http.clone(),
        dns,
        net,
        clock.clone(),
        notifier,
        redactor,
        logger,
    );

    engine.tick();
    assert_eq!(http.call_count(), 1);
    clock.advance_sec(601);
    engine.tick();
    assert_eq!(http.call_count(), 2);
}

#[test]
fn probe_http_isolated_and_post_update_hook_runs_with_override_and_none() {
    use rddns::core::engine::dns_lookup_domain;
    use rddns::core::hook::run_hook_command;
    use rddns::core::traits::{HookEvent, HookRunner};

    assert_eq!(
        dns_lookup_domain("*.home.example.com"),
        "_rddns-wildcard.home.example.com"
    );
    assert_eq!(dns_lookup_domain("home.example.com"), "home.example.com");

    struct CaptureHooks(Mutex<Vec<HookEvent>>);
    impl HookRunner for CaptureHooks {
        fn trigger(&self, event: HookEvent) {
            self.0.lock().unwrap().push(event);
        }
    }

    let mut cfg = make_cf_config("cf_hook_tok", false);
    cfg.global.ip4_urls = vec!["https://probe.direct.example".to_string()];
    cfg.global.on_updated_cmd = "echo global-hook".to_string();
    cfg.records[0].ip_source = IpSource::Url;

    let mut rec_disabled_hook = cfg.records[0].clone();
    rec_disabled_hook.id = "home_v4_nohook".to_string();
    rec_disabled_hook.domain = "nohook.example.com".to_string();
    rec_disabled_hook.on_updated_cmd = "none".to_string();
    cfg.records.push(rec_disabled_hook);

    let clock = Arc::new(FakeClock::new(1_700_000_000));
    let net = Arc::new(FakeNet::with_ip("203.0.113.20"));
    let dns = Arc::new(FakeDns::with_ip("203.0.113.10"));
    let api_http = Arc::new(ScriptedHttp::new(cf_ok_handler));
    let probe_http = Arc::new(ScriptedHttp::new(|_| {
        Ok(HttpResponse {
            status: 200,
            headers: vec![],
            body: b"203.0.113.20\n".to_vec(),
        })
    }));
    let notifier = Arc::new(CaptureNotifier::new());
    let hooks = Arc::new(CaptureHooks(Mutex::new(Vec::new())));
    let redactor = Arc::new(Redactor::default());
    let logger = Arc::new(Logger::new(LogLevel::Error, Arc::clone(&redactor)));

    let mut engine = Engine::new(
        cfg,
        api_http.clone(),
        dns,
        net,
        clock,
        notifier,
        redactor,
        logger,
    );
    engine.set_probe_http(probe_http.clone());
    engine.set_hook_runner(hooks.clone());

    engine.tick();
    // IP probe went exclusively through probe_http (cached across both records -> 1 call)
    assert_eq!(probe_http.call_count(), 1);
    // DNS provider writes went exclusively through api_http
    assert_eq!(api_http.call_count(), 4);

    // Only home_v4 triggered the hook; home_v4_nohook opted out with "none"
    let fired = hooks.0.lock().unwrap();
    assert_eq!(fired.len(), 1);
    assert_eq!(fired[0].record_id, "home_v4");
    assert_eq!(fired[0].command, "echo global-hook");
    assert_eq!(fired[0].new_ip, "203.0.113.20");

    // Verify real shell hook receives structured RDDNS_* env vars
    let real_ev = HookEvent {
        command: "printf '%s|%s|%s' \"$RDDNS_DOMAIN\" \"$RDDNS_RECORD_TYPE\" \"$RDDNS_NEW_IP\""
            .to_string(),
        timeout_sec: 3,
        record_id: "home_v4".to_string(),
        provider: "cloudflare".to_string(),
        domain: "home.example.com".to_string(),
        record_type: "A".to_string(),
        old_ip: "203.0.113.10".to_string(),
        new_ip: "203.0.113.20".to_string(),
        timestamp: 1_700_000_000,
    };
    let out = run_hook_command(&real_ev).unwrap();
    assert_eq!(out.output, "home.example.com|A|203.0.113.20");
}

#[test]
fn backoff_notify_threshold_zero_disables_backoff_alert() {
    let mut cfg = make_cf_config("cf_thresh", false);
    cfg.global.backoff_notify_threshold = 0;

    let clock = Arc::new(FakeClock::new(1_700_000_000));
    let net = Arc::new(FakeNet::with_ip("203.0.113.20"));
    let dns = Arc::new(FakeDns::with_ip("203.0.113.10"));
    let http = Arc::new(ScriptedHttp::new(|_| {
        Ok(HttpResponse {
            status: 503,
            headers: vec![],
            body: br#"{"success":false,"errors":[{"code":5000,"message":"temp"}]}"#.to_vec(),
        })
    }));
    let notifier = Arc::new(CaptureNotifier::new());
    let redactor = Arc::new(Redactor::default());
    let logger = Arc::new(Logger::new(LogLevel::Error, Arc::clone(&redactor)));

    let mut engine = Engine::new(
        cfg,
        http,
        dns,
        net,
        clock.clone(),
        notifier.clone(),
        redactor,
        logger,
    );
    for _ in 0..4 {
        engine.tick();
        clock.advance_sec(400);
    }
    assert!(
        notifier.take().is_empty(),
        "threshold=0 must suppress BackoffReached"
    );
}

#[test]
fn config_validation_covers_neighbor_prefix_and_webhook_events() {
    // Valid neighbor AAAA config
    assert!(
        Config::from_json_str(
            r#"{
                "global": {
                    "probe_bind_device": "pppoe-wan",
                    "probe_so_mark": 255,
                    "backoff_notify_threshold": 5,
                    "webhook": {
                        "enabled": true,
                        "type": "bark",
                        "url": "https://api.day.app/test",
                        "events": ["ip_updated", "halted"],
                        "batch_window_sec": 10
                    }
                },
                "records": [
                    {
                        "id": "nas_neigh",
                        "enabled": true,
                        "provider": "cloudflare",
                        "domain": "nas.example.com",
                        "record_type": "AAAA",
                        "ip_source": "neighbor",
                        "device": "br-lan",
                        "neighbor_mac": "aa:bb:cc:dd:ee:ff",
                        "credentials": {"token": "tok"}
                    },
                    {
                        "id": "pve_prefix",
                        "enabled": true,
                        "provider": "cloudflare",
                        "domain": "*.pve.example.com",
                        "record_type": "AAAA",
                        "ip_source": "ipv6_prefix",
                        "device": "br-lan",
                        "ipv6_suffix": "eui64:00:11:22:33:44:55",
                        "ipv6_prefix_len": 64,
                        "credentials": {"token": "tok"}
                    }
                ]
            }"#
        )
        .is_ok()
    );

    // Neighbor with record_type A must fail
    let err = Config::from_json_str(
        r#"{
            "records": [{
                "id": "bad_neigh",
                "enabled": true,
                "provider": "cloudflare",
                "domain": "nas.example.com",
                "record_type": "A",
                "ip_source": "neighbor",
                "neighbor_mac": "aa:bb:cc:dd:ee:ff",
                "credentials": {"token": "tok"}
            }]
        }"#,
    )
    .unwrap_err();
    assert!(err.contains("AAAA"));

    // Invalid webhook event name must fail
    let err2 = Config::from_json_str(
        r#"{
            "global": {
                "webhook": {
                    "enabled": true,
                    "type": "bark",
                    "url": "https://api.day.app/test",
                    "events": ["unknown_event"]
                }
            }
        }"#,
    )
    .unwrap_err();
    assert!(err2.contains("unknown_event"));
}

#[test]
fn dedicated_log_file_redacts_and_truncates_by_size() {
    let secret = "super_secret_log_tok_999";
    let redactor = Arc::new(Redactor::new(vec![secret.to_string()]));
    let logger = Logger::new(LogLevel::Info, redactor);
    let log_path = std::env::temp_dir().join(format!("rddns_log_test_{}.log", std::process::id()));
    let _ = std::fs::remove_file(&log_path);

    logger.configure_file(log_path.to_str().unwrap(), 16, "Asia/Shanghai");
    logger.info(&format!("token={} updated", secret));
    for i in 0..300 {
        logger.info(&format!(
            "line-{:03} padding-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
            i
        ));
    }

    let content = std::fs::read_to_string(&log_path).unwrap();
    let _ = std::fs::remove_file(&log_path);

    assert!(
        !content.contains(secret),
        "secret must be redacted in log file"
    );
    assert!(
        content.contains("+08:00 [INFO]"),
        "must include local timezone timestamp"
    );
    assert!(
        content.contains("line-299"),
        "latest line must be retained after truncation"
    );
    assert!(
        content.len() <= 16 * 1024,
        "log file size {} must stay within max_bytes",
        content.len()
    );
}
