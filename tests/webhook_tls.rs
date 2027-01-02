use rddns::adapters::http_ureq::UreqHttpClient;
use rddns::config::WebhookConfig;
use rddns::core::notify::{build_webhook_request, run_test_notify, send_webhook_sync};
use rddns::core::redact::Redactor;
use rddns::core::traits::{
    HttpClient, HttpIpFamily, HttpMethod, HttpRequest, HttpResponse, NotifyEvent, NotifyEventKind,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::thread;

fn sample_event() -> NotifyEvent {
    NotifyEvent {
        event: NotifyEventKind::IpUpdated,
        timestamp: 1_735_512_000,
        record_id: "home_v4".to_string(),
        provider: "cloudflare".to_string(),
        domain: "home.example.com".to_string(),
        record_type: "A".to_string(),
        state: "ok".to_string(),
        old_ip: "203.0.113.9".to_string(),
        new_ip: "203.0.113.10".to_string(),
        consecutive_failures: 0,
        error: String::new(),
    }
}

#[test]
fn webhook_payload_builders_for_bark_telegram_and_custom() {
    let ev = sample_event();

    // Bark
    let bark_cfg = WebhookConfig {
        enabled: true,
        kind: "bark".to_string(),
        url: "https://bark.local/mykey".to_string(),
        ..WebhookConfig::default()
    };
    let bark_req = build_webhook_request(&bark_cfg, &ev).unwrap();
    assert_eq!(bark_req.method, HttpMethod::Post);
    assert_eq!(bark_req.url, "https://bark.local/mykey");
    let bark_json: serde_json::Value =
        serde_json::from_slice(bark_req.body.as_deref().unwrap()).unwrap();
    assert_eq!(bark_json["title"], "RDDNS 更新成功");
    assert!(
        bark_json["body"]
            .as_str()
            .unwrap()
            .contains("home.example.com")
    );
    assert!(bark_json["body"].as_str().unwrap().contains("203.0.113.10"));
    assert_eq!(bark_json["group"], "rddns");

    // Telegram
    let tg_cfg = WebhookConfig {
        enabled: true,
        kind: "telegram".to_string(),
        bot_token: "123456:ABCDEF_token".to_string(),
        chat_id: "987654321".to_string(),
        ..WebhookConfig::default()
    };
    let tg_req = build_webhook_request(&tg_cfg, &ev).unwrap();
    assert_eq!(
        tg_req.url,
        "https://api.telegram.org/bot123456:ABCDEF_token/sendMessage"
    );
    let tg_json: serde_json::Value =
        serde_json::from_slice(tg_req.body.as_deref().unwrap()).unwrap();
    assert_eq!(tg_json["chat_id"], "987654321");
    assert!(tg_json["text"].as_str().unwrap().contains("203.0.113.10"));

    // Custom with body_template (including JSON escaping for quotes & newlines in error)
    let mut err_ev = ev.clone();
    err_ev.event = NotifyEventKind::Halted;
    err_ev.error = "bad \"token\"\nline2".to_string();
    let custom_cfg = WebhookConfig {
        enabled: true,
        kind: "custom".to_string(),
        url: "https://hook.local/notify".to_string(),
        body_template:
            r#"{"msg":"{{domain}} -> {{new_ip}} ({{event}} @ {{time_utc}})","err":"{{error}}"}"#
                .to_string(),
        ..WebhookConfig::default()
    };
    let custom_req = build_webhook_request(&custom_cfg, &err_ev).unwrap();
    let custom_json: serde_json::Value =
        serde_json::from_slice(custom_req.body.as_deref().unwrap()).unwrap();
    assert_eq!(
        custom_json["msg"],
        "home.example.com -> 203.0.113.10 (halted @ 2024-12-29T22:40:00Z)"
    );
    assert_eq!(custom_json["err"], "bad \"token\"\nline2");

    // Bark with per-event template override
    let mut event_templates = std::collections::BTreeMap::new();
    event_templates.insert(
        "ip_updated".to_string(),
        rddns::config::EventTemplate {
            title: "DDNS {{domain}}".to_string(),
            body: "{{old_ip}} => {{new_ip}}".to_string(),
        },
    );
    let bark_tpl_cfg = WebhookConfig {
        enabled: true,
        kind: "bark".to_string(),
        url: "https://bark.local/mykey".to_string(),
        title_template: "fallback {{event}}".to_string(),
        event_templates,
        ..WebhookConfig::default()
    };
    let bark_tpl_req = build_webhook_request(&bark_tpl_cfg, &ev).unwrap();
    let bark_tpl_json: serde_json::Value =
        serde_json::from_slice(bark_tpl_req.body.as_deref().unwrap()).unwrap();
    assert_eq!(bark_tpl_json["title"], "DDNS home.example.com");
    assert_eq!(bark_tpl_json["body"], "203.0.113.9 => 203.0.113.10");

    // Telegram with body_template only (no extra default title prefix)
    let tg_tpl_cfg = WebhookConfig {
        enabled: true,
        kind: "telegram".to_string(),
        bot_token: "123456:ABCDEF_token".to_string(),
        chat_id: "987654321".to_string(),
        body_template: "[{{provider}}] {{domain}} -> {{new_ip}}".to_string(),
        ..WebhookConfig::default()
    };
    let tg_tpl_req = build_webhook_request(&tg_tpl_cfg, &ev).unwrap();
    let tg_tpl_json: serde_json::Value =
        serde_json::from_slice(tg_tpl_req.body.as_deref().unwrap()).unwrap();
    assert_eq!(
        tg_tpl_json["text"],
        "[cloudflare] home.example.com -> 203.0.113.10"
    );

    // Telegram with custom proxy base prefix + bot_token -> auto appends /bot<token>/sendMessage
    let tg_proxy_cfg = WebhookConfig {
        enabled: true,
        kind: "telegram".to_string(),
        url: "https://tg-proxy.example.com/https://api.telegram.org/".to_string(),
        bot_token: "123456:ABCDEF_token".to_string(),
        chat_id: "987654321".to_string(),
        ..WebhookConfig::default()
    };
    let tg_proxy_req = build_webhook_request(&tg_proxy_cfg, &ev).unwrap();
    assert_eq!(
        tg_proxy_req.url,
        "https://tg-proxy.example.com/https://api.telegram.org/bot123456:ABCDEF_token/sendMessage"
    );
}

fn read_http_request<R: Read>(reader: &mut R) -> Option<String> {
    let mut data = Vec::new();
    let mut buf = [0u8; 4096];
    let mut header_end: Option<usize> = None;
    let mut content_length: usize = 0;

    while data.len() < 65536 {
        let Ok(n) = reader.read(&mut buf) else {
            break;
        };
        if n == 0 {
            break;
        }
        data.extend_from_slice(&buf[..n]);

        if header_end.is_none()
            && let Some(pos) = data.windows(4).position(|w| w == b"\r\n\r\n")
        {
            let end = pos + 4;
            header_end = Some(end);
            let headers = String::from_utf8_lossy(&data[..pos]);
            for line in headers.lines() {
                if let Some((k, v)) = line.split_once(':')
                    && k.trim().eq_ignore_ascii_case("content-length")
                {
                    content_length = v.trim().parse::<usize>().unwrap_or(0);
                    break;
                }
            }
        }

        if let Some(end) = header_end
            && data.len() >= end + content_length
        {
            break;
        }
    }

    if data.is_empty() {
        None
    } else {
        Some(String::from_utf8_lossy(&data).into_owned())
    }
}

#[allow(deprecated)]
fn start_self_signed_https_server(
    expected_requests: usize,
) -> (u16, String, Arc<Mutex<Vec<String>>>, thread::JoinHandle<()>) {
    let cert =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string(), "127.0.0.1".to_string()])
            .unwrap();
    let cert_pem = cert.cert.pem();
    let cert_der = CertificateDer::from(cert.cert.der().to_vec());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()));

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server_cfg = Arc::new(
        ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap(),
    );

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let captured = Arc::new(Mutex::new(Vec::new()));
    let captured_bg = Arc::clone(&captured);

    let handle = thread::spawn(move || {
        for _ in 0..expected_requests {
            let Ok((tcp, _)) = listener.accept() else {
                break;
            };
            let _ = tcp.set_read_timeout(Some(std::time::Duration::from_secs(3)));
            let conn = ServerConnection::new(Arc::clone(&server_cfg)).unwrap();
            let mut tls = StreamOwned::new(conn, tcp);
            if let Some(req_str) = read_http_request(&mut tls) {
                captured_bg.lock().unwrap().push(req_str);
                let resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
                let _ = tls.write_all(resp.as_bytes());
                let _ = tls.flush();
            }
        }
    });

    (port, cert_pem, captured, handle)
}

#[test]
fn webhook_self_signed_tls_isolated_from_strict_main_client() {
    // 4 connections total:
    // 1. webhook insecure_skip_verify=false -> rejected at TLS handshake
    // 2. webhook insecure_skip_verify=true  -> succeeds (Bark)
    // 3. webhook ca_file=<self-signed pem>  -> succeeds (Telegram)
    // 4. strict main DNS API client         -> always rejects self-signed cert
    let (port, cert_pem, captured, handle) = start_self_signed_https_server(4);
    let url = format!("https://127.0.0.1:{}/hook", port);

    let ca_path = std::env::temp_dir().join(format!("rddns_test_ca_{}.pem", port));
    std::fs::write(&ca_path, &cert_pem).unwrap();

    let ev = sample_event();

    // 1. Webhook with default strict verification rejects self-signed cert
    let wh_strict = UreqHttpClient::new_webhook(None, false, 5).unwrap();
    let cfg1 = WebhookConfig {
        enabled: true,
        kind: "bark".to_string(),
        url: url.clone(),
        ..WebhookConfig::default()
    };
    let err1 = send_webhook_sync(&wh_strict, &cfg1, &ev).unwrap_err();
    assert!(
        err1.to_ascii_lowercase().contains("tls")
            || err1.to_ascii_lowercase().contains("cert")
            || err1.to_ascii_lowercase().contains("unknownissuer")
            || err1.to_ascii_lowercase().contains("error"),
        "expected TLS failure, got: {}",
        err1
    );

    // 2. Webhook with insecure_skip_verify=true succeeds
    let wh_insecure = UreqHttpClient::new_webhook(None, true, 5).unwrap();
    let cfg2 = WebhookConfig {
        enabled: true,
        kind: "bark".to_string(),
        url: url.clone(),
        insecure_skip_verify: true,
        ..WebhookConfig::default()
    };
    let status2 = send_webhook_sync(&wh_insecure, &cfg2, &ev).unwrap();
    assert_eq!(status2, 200);

    // 3. Webhook with custom ca_file succeeds
    let wh_ca = UreqHttpClient::new_webhook(Some(ca_path.to_str().unwrap()), false, 5).unwrap();
    let cfg3 = WebhookConfig {
        enabled: true,
        kind: "telegram".to_string(),
        url: url.clone(),
        chat_id: "10001".to_string(),
        ca_file: ca_path.to_str().unwrap().to_string(),
        ..WebhookConfig::default()
    };
    let status3 = send_webhook_sync(&wh_ca, &cfg3, &ev).unwrap();
    assert_eq!(status3, 200);

    // 4. Main DNS API strict client always rejects self-signed cert
    let main_strict = UreqHttpClient::new_strict(None, 5).unwrap();
    let main_req = HttpRequest {
        method: HttpMethod::Get,
        url,
        headers: vec![],
        body: None,
        timeout_sec: 5,
        ip_family: HttpIpFamily::Any,
    };
    let main_err = main_strict.execute(&main_req).unwrap_err();
    assert!(
        matches!(
            main_err,
            rddns::core::traits::HttpError::Tls(_) | rddns::core::traits::HttpError::Connection(_)
        ),
        "main client must reject self-signed cert, got: {:?}",
        main_err
    );

    let _ = handle.join();
    let _ = std::fs::remove_file(&ca_path);

    let received = captured.lock().unwrap();
    assert_eq!(received.len(), 2);
    assert!(received[0].contains("home.example.com"));
    assert!(received[1].contains("10001"));
}

#[test]
fn test_notify_dry_run_previews_and_redacts_without_network() {
    let secret_bot = "123456:SECRET_BOT_TOKEN_XYZ";
    let cfg = WebhookConfig {
        enabled: true,
        kind: "telegram".to_string(),
        bot_token: secret_bot.to_string(),
        chat_id: "987654".to_string(),
        body_template: "[{{event}}] {{domain}} -> {{new_ip}}".to_string(),
        ..WebhookConfig::default()
    };
    let redactor = Redactor::new(vec![secret_bot.to_string()]);
    let report = run_test_notify(
        None,
        &cfg,
        NotifyEventKind::IpUpdated,
        1_735_512_000,
        true,
        &redactor,
    )
    .unwrap();

    assert!(report.dry_run);
    assert!(!report.sent);
    assert!(!report.url.contains(secret_bot));
    assert!(report.url.contains("***REDACTED***"));
    assert!(
        report
            .body
            .contains("[ip_updated] test.example.com -> 203.0.113.2")
    );
}

#[test]
fn webhook_event_filter_and_batch_aggregation() {
    use rddns::core::notify::{
        WebhookNotifier, build_batch_webhook_request_with_tz, webhook_event_allowed,
    };
    use rddns::core::redact::{LogLevel, Logger};
    use std::time::Duration;

    let mut cfg = WebhookConfig {
        enabled: true,
        kind: "bark".to_string(),
        url: "https://bark.local/key".to_string(),
        events: vec!["halted".to_string(), "ip_updated".to_string()],
        ..WebhookConfig::default()
    };
    assert!(webhook_event_allowed(&cfg, NotifyEventKind::IpUpdated));
    assert!(webhook_event_allowed(&cfg, NotifyEventKind::Halted));
    assert!(!webhook_event_allowed(
        &cfg,
        NotifyEventKind::BackoffReached
    ));
    assert!(!webhook_event_allowed(&cfg, NotifyEventKind::Recovered));

    let ev1 = sample_event();
    let mut ev2 = sample_event();
    ev2.record_id = "home_v6".to_string();
    ev2.record_type = "AAAA".to_string();
    ev2.old_ip = "240e:3b0::1".to_string();
    ev2.new_ip = "240e:3b0::2".to_string();

    // Bark batch
    let bark_req =
        build_batch_webhook_request_with_tz(&cfg, &[ev1.clone(), ev2.clone()], "Asia/Shanghai")
            .unwrap();
    let bark_json: serde_json::Value =
        serde_json::from_slice(bark_req.body.as_deref().unwrap()).unwrap();
    assert_eq!(bark_json["title"], "RDDNS 更新成功 (2条)");
    let bark_body = bark_json["body"].as_str().unwrap();
    assert!(bark_body.contains("203.0.113.10"));
    assert!(bark_body.contains("240e:3b0::2"));

    // Telegram batch HTML
    let tg_cfg = WebhookConfig {
        enabled: true,
        kind: "telegram".to_string(),
        bot_token: "123:ABC".to_string(),
        chat_id: "999".to_string(),
        ..WebhookConfig::default()
    };
    let tg_req =
        build_batch_webhook_request_with_tz(&tg_cfg, &[ev1.clone(), ev2.clone()], "Asia/Shanghai")
            .unwrap();
    let tg_json: serde_json::Value =
        serde_json::from_slice(tg_req.body.as_deref().unwrap()).unwrap();
    assert_eq!(tg_json["parse_mode"], "HTML");
    assert!(tg_json["text"].as_str().unwrap().contains("2条"));

    // Live batch window aggregation via WebhookNotifier
    struct CaptureBatchHttp(Mutex<Vec<HttpRequest>>);
    impl HttpClient for CaptureBatchHttp {
        fn execute(
            &self,
            req: &HttpRequest,
        ) -> Result<HttpResponse, rddns::core::traits::HttpError> {
            self.0.lock().unwrap().push(req.clone());
            Ok(HttpResponse {
                status: 200,
                headers: vec![],
                body: b"ok".to_vec(),
            })
        }
    }

    cfg.batch_window_sec = 1;
    let mock_http = Arc::new(CaptureBatchHttp(Mutex::new(Vec::new())));
    let redactor = Arc::new(Redactor::default());
    let logger = Arc::new(Logger::new(LogLevel::Error, redactor));
    let notifier =
        WebhookNotifier::spawn(cfg, "Asia/Shanghai".to_string(), mock_http.clone(), logger);

    use rddns::core::traits::Notifier;
    // Filtered-out event should be ignored
    let mut ignored = sample_event();
    ignored.event = NotifyEventKind::Recovered;
    notifier.notify(ignored);

    // Two allowed IpUpdated events within 1s window -> aggregated into 1 request
    notifier.notify(ev1);
    notifier.notify(ev2);
    drop(notifier);
    thread::sleep(Duration::from_millis(120));

    let reqs = mock_http.0.lock().unwrap();
    assert_eq!(
        reqs.len(),
        1,
        "two events in batch window must coalesce into 1 HTTP request"
    );
    let payload: serde_json::Value =
        serde_json::from_slice(reqs[0].body.as_deref().unwrap()).unwrap();
    assert_eq!(payload["title"], "RDDNS 更新成功 (2条)");
}
