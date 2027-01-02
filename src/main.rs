use rddns::adapters::dns_udp::UdpDnsResolver;
use rddns::adapters::http_ureq::UreqHttpClient;
use rddns::adapters::net_netlink::NetlinkMonitor;
use rddns::config::Config;
use rddns::control::{ControlEnvelope, ControlServer, error_json, ok_json};
use rddns::core::engine::Engine;
use rddns::core::hmac::parse_timezone_offset;
use rddns::core::hook::ShellHookRunner;
use rddns::core::notify::{
    WEBHOOK_VARIABLES, WebhookNotifier, parse_notify_event_kind, run_test_notify_with_tz,
};
use rddns::core::redact::{LogLevel, Logger, Redactor};
use rddns::core::traits::{
    Clock, HookRunner, HttpClient, NetMonitor, NoopHookRunner, NoopNotifier, Notifier, SystemClock,
};
use serde_json::json;
use std::env;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::io::RawFd;
use std::os::unix::net::UnixStream;
use std::process;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::time::Duration;

static STOP_FLAG: AtomicBool = AtomicBool::new(false);
static RELOAD_FLAG: AtomicBool = AtomicBool::new(false);
static WAKE_WRITE_FD: AtomicI32 = AtomicI32::new(-1);

extern "C" fn handle_signal(sig: libc::c_int) {
    match sig {
        libc::SIGINT | libc::SIGTERM => {
            STOP_FLAG.store(true, Ordering::SeqCst);
        }
        libc::SIGHUP => {
            RELOAD_FLAG.store(true, Ordering::SeqCst);
        }
        _ => {}
    }
    let fd = WAKE_WRITE_FD.load(Ordering::Relaxed);
    if fd >= 0 {
        let byte: u8 = 1;
        unsafe {
            let _ = libc::write(fd, (&byte as *const u8).cast(), 1);
        }
    }
}

fn wake_main_loop() {
    let fd = WAKE_WRITE_FD.load(Ordering::Relaxed);
    if fd >= 0 {
        let byte: u8 = 1;
        unsafe {
            let _ = libc::write(fd, (&byte as *const u8).cast(), 1);
        }
    }
}

fn create_wake_pipe() -> Result<(RawFd, RawFd), String> {
    let mut fds = [0 as libc::c_int; 2];
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return Err("failed to create wake pipe".to_string());
    }
    for &fd in &fds {
        unsafe {
            let flags = libc::fcntl(fd, libc::F_GETFL);
            libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
            let fd_flags = libc::fcntl(fd, libc::F_GETFD);
            libc::fcntl(fd, libc::F_SETFD, fd_flags | libc::FD_CLOEXEC);
        }
    }
    Ok((fds[0], fds[1]))
}

enum CliCommand {
    Daemon {
        config_path: String,
        socket_path: String,
        timezone_override: Option<String>,
        log_level_override: Option<String>,
    },
    Ctl {
        socket_path: String,
        method: String,
        params_json: String,
    },
}

fn parse_args() -> Result<CliCommand, String> {
    let mut config_path = String::from("/var/run/rddns/config.json");
    let mut socket_path = String::from("/var/run/rddns/control.sock");
    let mut timezone_override: Option<String> = None;
    let mut log_level_override: Option<String> = None;

    let mut args = env::args().skip(1).peekable();
    if args.peek().map(String::as_str) == Some("ctl") {
        args.next();
        let mut method: Option<String> = None;
        let mut params_json = String::from("{}");
        while let Some(arg) = args.next() {
            match arg.as_str() {
                "--socket" | "-s" => {
                    socket_path = args
                        .next()
                        .ok_or_else(|| "--socket requires a path".to_string())?;
                }
                "--help" | "-h" => {
                    println!(
                        "Usage: rddnsd ctl [--socket <path>] <method> [<params_json>]\n\
                         Methods: get_health, get_status, get_record, reload_config, sync_record, diagnose_record, clear_record_error, test_notify, list_dns_providers, list_notify_channels"
                    );
                    process::exit(0);
                }
                val => {
                    if method.is_none() {
                        method = Some(val.to_string());
                    } else {
                        params_json = val.to_string();
                    }
                }
            }
        }
        let method = method.ok_or_else(|| "ctl requires <method>".to_string())?;
        return Ok(CliCommand::Ctl {
            socket_path,
            method,
            params_json,
        });
    }

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--config" | "-c" => {
                config_path = args
                    .next()
                    .ok_or_else(|| "--config requires a path".to_string())?;
            }
            "--socket" | "-s" => {
                socket_path = args
                    .next()
                    .ok_or_else(|| "--socket requires a path".to_string())?;
            }
            "--timezone" | "-z" => {
                let tz = args.next().ok_or_else(|| {
                    "--timezone requires a value (e.g. Asia/Shanghai or +08:00)".to_string()
                })?;
                parse_timezone_offset(&tz)?;
                timezone_override = Some(tz);
            }
            "--log-level" | "-l" => {
                let lvl = args.next().ok_or_else(|| {
                    "--log-level requires a value (error, warn, info, debug)".to_string()
                })?;
                if !matches!(
                    lvl.trim().to_ascii_lowercase().as_str(),
                    "error" | "warn" | "warning" | "info" | "debug"
                ) {
                    return Err(format!(
                        "invalid --log-level '{}' (expected error, warn, info, debug)",
                        lvl
                    ));
                }
                log_level_override = Some(lvl);
            }
            "--version" | "-V" => {
                println!("rddnsd {}", env!("CARGO_PKG_VERSION"));
                process::exit(0);
            }
            "--help" | "-h" => {
                println!(
                    "Usage:\n  \
                     rddnsd [--config <path>] [--socket <path>] [--timezone <tz>] [--log-level <level>]\n  \
                     rddnsd ctl [--socket <path>] <method> [<params_json>]\n\
                     Default config: /var/run/rddns/config.json\n\
                     Default socket: /var/run/rddns/control.sock\n\
                     Timezone examples: UTC, Asia/Shanghai, +08:00, UTC+8\n\
                     Log levels: error, warn, info, debug"
                );
                process::exit(0);
            }
            other => {
                return Err(format!("unknown argument: {}", other));
            }
        }
    }

    Ok(CliCommand::Daemon {
        config_path,
        socket_path,
        timezone_override,
        log_level_override,
    })
}

fn run_ctl(socket_path: &str, method: &str, params_json: &str) -> Result<bool, String> {
    let params: serde_json::Value =
        serde_json::from_str(params_json).map_err(|e| format!("invalid params json: {}", e))?;
    let payload = json!({ "method": method, "params": params }).to_string();

    let mut stream = UnixStream::connect(socket_path)
        .map_err(|e| format!("failed to connect control socket '{}': {}", socket_path, e))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    stream
        .write_all(payload.as_bytes())
        .and_then(|_| stream.write_all(b"\n"))
        .and_then(|_| stream.flush())
        .map_err(|e| format!("failed to write control request: {}", e))?;

    let mut reader = BufReader::new(stream);
    let mut resp_line = String::new();
    reader
        .read_line(&mut resp_line)
        .map_err(|e| format!("failed to read control response: {}", e))?;
    let trimmed = resp_line.trim();
    if trimmed.is_empty() {
        return Err("empty response from daemon".to_string());
    }
    println!("{}", trimmed);
    let ok = serde_json::from_str::<serde_json::Value>(trimmed)
        .ok()
        .and_then(|v| v.get("ok").and_then(|b| b.as_bool()))
        .unwrap_or(false);
    Ok(ok)
}

fn has_active_hook(cfg: &Config) -> bool {
    let global_has = !cfg.global.on_updated_cmd.trim().is_empty();
    for rec in &cfg.records {
        if !rec.enabled {
            continue;
        }
        let cmd = rec.on_updated_cmd.trim();
        if cmd.eq_ignore_ascii_case("none") {
            continue;
        }
        if !cmd.is_empty() || global_has {
            return true;
        }
    }
    false
}

fn build_hook_runner(cfg: &Config, logger: Arc<Logger>) -> Arc<dyn HookRunner> {
    if has_active_hook(cfg) {
        Arc::new(ShellHookRunner::spawn(logger))
    } else {
        Arc::new(NoopHookRunner)
    }
}

fn build_notifier(cfg: &Config, logger: Arc<Logger>) -> Result<Arc<dyn Notifier>, String> {
    if !cfg.global.webhook.enabled {
        return Ok(Arc::new(NoopNotifier));
    }
    let ca = if cfg.global.webhook.ca_file.trim().is_empty() {
        None
    } else {
        Some(cfg.global.webhook.ca_file.as_str())
    };
    let webhook_http = Arc::new(UreqHttpClient::new_webhook(
        ca,
        cfg.global.webhook.insecure_skip_verify,
        cfg.global.webhook.timeout,
    )?);
    Ok(Arc::new(WebhookNotifier::spawn(
        cfg.global.webhook.clone(),
        cfg.global.timezone.clone(),
        webhook_http,
        logger,
    )))
}

fn main() {
    let (config_path, socket_path, timezone_override, log_level_override) = match parse_args() {
        Ok(CliCommand::Ctl {
            socket_path,
            method,
            params_json,
        }) => match run_ctl(&socket_path, &method, &params_json) {
            Ok(true) => process::exit(0),
            Ok(false) => process::exit(1),
            Err(e) => {
                eprintln!("{}", error_json(&e));
                process::exit(1);
            }
        },
        Ok(CliCommand::Daemon {
            config_path,
            socket_path,
            timezone_override,
            log_level_override,
        }) => (
            config_path,
            socket_path,
            timezone_override,
            log_level_override,
        ),
        Err(e) => {
            eprintln!("[rddns][ERROR] {}", e);
            process::exit(2);
        }
    };

    let mut config = match Config::load_from_path(&config_path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("[rddns][ERROR] {}", e);
            process::exit(1);
        }
    };
    if let Some(ref tz) = timezone_override {
        config.global.timezone = tz.clone();
    }
    if let Some(ref lvl) = log_level_override {
        config.global.log_level = lvl.clone();
    }

    let redactor = Arc::new(Redactor::new(config.collect_secrets()));
    let logger = Arc::new(Logger::new(
        LogLevel::parse(&config.global.log_level),
        Arc::clone(&redactor),
    ));
    logger.configure_file(
        &config.global.log_file,
        config.global.log_max_kb,
        &config.global.timezone,
    );

    let (wake_r, wake_w) = match create_wake_pipe() {
        Ok(p) => p,
        Err(e) => {
            logger.error(&e);
            process::exit(1);
        }
    };
    WAKE_WRITE_FD.store(wake_w, Ordering::SeqCst);

    unsafe {
        libc::signal(
            libc::SIGINT,
            handle_signal as *const () as libc::sighandler_t,
        );
        libc::signal(
            libc::SIGTERM,
            handle_signal as *const () as libc::sighandler_t,
        );
        libc::signal(
            libc::SIGHUP,
            handle_signal as *const () as libc::sighandler_t,
        );
    }

    let main_ca = if config.global.ca_file.trim().is_empty() {
        None
    } else {
        Some(config.global.ca_file.as_str())
    };
    let http = match UreqHttpClient::new_strict(main_ca, config.global.http_timeout) {
        Ok(c) => Arc::new(c),
        Err(e) => {
            logger.error(&format!("failed to init strict HTTP client: {}", e));
            process::exit(1);
        }
    };
    let probe_http: Arc<dyn HttpClient> =
        if !config.global.probe_bind_device.trim().is_empty() || config.global.probe_so_mark > 0 {
            match UreqHttpClient::new_probe(
                main_ca,
                config.global.http_timeout,
                &config.global.probe_bind_device,
                config.global.probe_so_mark,
            ) {
                Ok(c) => Arc::new(c),
                Err(e) => {
                    logger.error(&format!("failed to init probe HTTP client: {}", e));
                    process::exit(1);
                }
            }
        } else {
            Arc::clone(&http) as Arc<dyn HttpClient>
        };

    let dns = Arc::new(UdpDnsResolver::new(
        &config.global.dns_servers,
        config.global.dns_timeout,
    ));
    let net = match NetlinkMonitor::new(Some(wake_r)) {
        Ok(m) => Arc::new(m),
        Err(e) => {
            logger.error(&format!("failed to init netlink monitor: {}", e));
            process::exit(1);
        }
    };
    let clock = Arc::new(SystemClock::new());
    let notifier = match build_notifier(&config, Arc::clone(&logger)) {
        Ok(n) => n,
        Err(e) => {
            logger.error(&format!("failed to init webhook notifier: {}", e));
            process::exit(1);
        }
    };

    let control = match ControlServer::start(&socket_path, Box::new(wake_main_loop)) {
        Ok(c) => c,
        Err(e) => {
            logger.error(&e);
            process::exit(1);
        }
    };

    let hook_runner = build_hook_runner(&config, Arc::clone(&logger));
    let mut engine = Engine::new(
        config,
        http,
        dns,
        Arc::clone(&net) as Arc<dyn NetMonitor>,
        Arc::clone(&clock) as Arc<dyn Clock>,
        notifier,
        Arc::clone(&redactor),
        Arc::clone(&logger),
    );
    engine.set_probe_http(probe_http);
    engine.set_hook_runner(hook_runner);

    logger.info(&format!(
        "rddnsd {} started (socket={})",
        env!("CARGO_PKG_VERSION"),
        socket_path
    ));

    while !STOP_FLAG.load(Ordering::SeqCst) {
        if RELOAD_FLAG.swap(false, Ordering::SeqCst)
            && let Err(e) = reload_config(
                &config_path,
                timezone_override.as_deref(),
                log_level_override.as_deref(),
                &mut engine,
                &logger,
            )
        {
            logger.error(&format!("config reload failed: {}", e));
        }

        while let Some(env) = control.try_recv() {
            handle_control(
                env,
                &config_path,
                timezone_override.as_deref(),
                log_level_override.as_deref(),
                &mut engine,
                clock.as_ref(),
                &redactor,
                &logger,
            );
        }

        let _ = engine.tick_one();

        if STOP_FLAG.load(Ordering::SeqCst) {
            break;
        }

        let wait_ms = engine.next_wake_ms(60_000);
        if wait_ms > 0 {
            match net.poll_events(Duration::from_millis(wait_ms)) {
                Ok(events) => {
                    if !events.is_empty() {
                        engine.on_net_events(&events);
                    }
                }
                Err(e) => {
                    logger.warn(&format!("netlink poll error: {}", e));
                    std::thread::sleep(Duration::from_secs(1));
                }
            }
        }
    }

    logger.info("rddnsd shutting down");
    drop(control);
    WAKE_WRITE_FD.store(-1, Ordering::SeqCst);
    unsafe {
        libc::close(wake_r);
        libc::close(wake_w);
    }
}

fn reload_config(
    config_path: &str,
    timezone_override: Option<&str>,
    log_level_override: Option<&str>,
    engine: &mut Engine,
    logger: &Arc<Logger>,
) -> Result<Vec<String>, String> {
    // Atomic reload: parse, validate, and build all new clients before mutating live state.
    let mut new_cfg = Config::load_from_path(config_path)?;
    if let Some(tz) = timezone_override {
        new_cfg.global.timezone = tz.to_string();
    }
    if let Some(lvl) = log_level_override {
        new_cfg.global.log_level = lvl.to_string();
    }
    let main_ca = if new_cfg.global.ca_file.trim().is_empty() {
        None
    } else {
        Some(new_cfg.global.ca_file.as_str())
    };
    let new_http = Arc::new(UreqHttpClient::new_strict(
        main_ca,
        new_cfg.global.http_timeout,
    )?);
    let new_probe_http: Arc<dyn HttpClient> = if !new_cfg.global.probe_bind_device.trim().is_empty()
        || new_cfg.global.probe_so_mark > 0
    {
        Arc::new(UreqHttpClient::new_probe(
            main_ca,
            new_cfg.global.http_timeout,
            &new_cfg.global.probe_bind_device,
            new_cfg.global.probe_so_mark,
        )?)
    } else {
        Arc::clone(&new_http) as Arc<dyn HttpClient>
    };
    let new_dns = Arc::new(UdpDnsResolver::new(
        &new_cfg.global.dns_servers,
        new_cfg.global.dns_timeout,
    ));
    let new_notifier = build_notifier(&new_cfg, Arc::clone(logger))?;
    let new_hook_runner = build_hook_runner(&new_cfg, Arc::clone(logger));

    // Commit phase (infallible)
    logger.set_level(LogLevel::parse(&new_cfg.global.log_level));
    logger.configure_file(
        &new_cfg.global.log_file,
        new_cfg.global.log_max_kb,
        &new_cfg.global.timezone,
    );
    engine.set_clients(new_http, new_dns);
    engine.set_probe_http(new_probe_http);
    engine.set_notifier(new_notifier);
    engine.set_hook_runner(new_hook_runner);
    let queued = engine.reload(new_cfg);
    Ok(queued)
}

#[allow(clippy::too_many_arguments)]
fn handle_control(
    env: ControlEnvelope,
    config_path: &str,
    timezone_override: Option<&str>,
    log_level_override: Option<&str>,
    engine: &mut Engine,
    clock: &dyn Clock,
    redactor: &Redactor,
    logger: &Arc<Logger>,
) {
    let record_param = env.request.params.get("record").and_then(|v| v.as_str());
    let safe_err = |msg: &str| error_json(&redactor.redact(msg));

    let reply = match env.request.method.as_str() {
        "get_health" => {
            let st = engine.status();
            let total = st.records.len();
            let ok_count = st
                .records
                .values()
                .filter(|r| r.state == rddns::core::engine::RecordState::Ok)
                .count();
            let halted_count = st
                .records
                .values()
                .filter(|r| r.state == rddns::core::engine::RecordState::Halted)
                .count();
            let degraded_count = st
                .records
                .values()
                .filter(|r| {
                    matches!(
                        r.state,
                        rddns::core::engine::RecordState::Backoff
                            | rddns::core::engine::RecordState::Halted
                    )
                })
                .count();
            ok_json(json!({
                "version": st.version,
                "uptime_sec": st.uptime_sec,
                "record_count": total,
                "ok_count": ok_count,
                "degraded_count": degraded_count,
                "halted_count": halted_count,
            }))
        }
        "list_dns_providers" => ok_json(json!({
            "dns_providers": [
                {
                    "id": "cloudflare",
                    "required_credentials": ["token"],
                    "optional_credentials": ["zone_id"],
                    "supports_proxied": true
                },
                {
                    "id": "aliyun",
                    "required_credentials": ["access_key_id", "access_key_secret"],
                    "optional_credentials": [],
                    "supports_proxied": false
                },
                {
                    "id": "tencent",
                    "required_credentials": ["access_key_id", "access_key_secret"],
                    "optional_credentials": [],
                    "supports_proxied": false
                }
            ]
        })),
        "list_notify_channels" => ok_json(json!({
            "channels": [
                {
                    "id": "custom",
                    "required_fields": ["url"],
                    "optional_fields": ["method", "headers", "body_template", "event_templates", "events", "batch_window_sec", "ca_file", "insecure_skip_verify"]
                },
                {
                    "id": "bark",
                    "required_fields": ["url"],
                    "optional_fields": ["title_template", "body_template", "event_templates", "events", "batch_window_sec", "headers", "ca_file", "insecure_skip_verify"]
                },
                {
                    "id": "telegram",
                    "required_fields": ["chat_id"],
                    "optional_fields": ["bot_token", "url", "parse_mode", "title_template", "body_template", "event_templates", "events", "batch_window_sec", "headers", "ca_file", "insecure_skip_verify"]
                }
            ],
            "events": ["ip_updated", "backoff_reached", "halted", "recovered"],
            "template_variables": WEBHOOK_VARIABLES
        })),
        "get_status" => match serde_json::to_value(engine.status()) {
            Ok(v) => ok_json(v),
            Err(e) => safe_err(&e.to_string()),
        },
        "get_record" => match record_param {
            Some(id) if !id.is_empty() => match engine.get_record_status(id) {
                Some(snap) => match serde_json::to_value(snap) {
                    Ok(v) => ok_json(v),
                    Err(e) => safe_err(&e.to_string()),
                },
                None => safe_err(&format!("record not found: {}", id)),
            },
            _ => safe_err("params.record is required for get_record"),
        },
        "sync_record" => match engine.force_update(record_param) {
            Ok(queued) => ok_json(json!({ "queued": queued })),
            Err(e) => safe_err(&e),
        },
        "clear_record_error" => match engine.clear_error(record_param) {
            Ok(cleared) => ok_json(json!({ "cleared": cleared })),
            Err(e) => safe_err(&e),
        },
        "diagnose_record" => match record_param {
            Some(id) if !id.is_empty() => match engine.dry_run_test(id) {
                Ok(report) => match serde_json::to_value(report) {
                    Ok(v) => ok_json(v),
                    Err(e) => safe_err(&e.to_string()),
                },
                Err(e) => safe_err(&e),
            },
            _ => safe_err("params.record is required for diagnose_record"),
        },
        "test_notify" => {
            let dry_run = env
                .request
                .params
                .get("dry_run")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let event_raw = env.request.params.get("event").and_then(|v| v.as_str());
            match parse_notify_event_kind(event_raw) {
                Err(e) => safe_err(&e),
                Ok(kind) => {
                    let wh = &engine.config().global.webhook;
                    let tz = engine.config().global.timezone.as_str();
                    let res = if dry_run {
                        run_test_notify_with_tz(
                            None,
                            wh,
                            kind,
                            clock.now_unix(),
                            tz,
                            true,
                            redactor,
                        )
                    } else {
                        let ca = (!wh.ca_file.trim().is_empty()).then_some(wh.ca_file.as_str());
                        match UreqHttpClient::new_webhook(ca, wh.insecure_skip_verify, wh.timeout) {
                            Ok(client) => run_test_notify_with_tz(
                                Some(&client as &dyn HttpClient),
                                wh,
                                kind,
                                clock.now_unix(),
                                tz,
                                false,
                                redactor,
                            ),
                            Err(e) => Err(e),
                        }
                    };
                    match res {
                        Ok(report) => match serde_json::to_value(report) {
                            Ok(v) => ok_json(v),
                            Err(e) => safe_err(&e.to_string()),
                        },
                        Err(e) => safe_err(&e),
                    }
                }
            }
        }
        "reload_config" => {
            match reload_config(
                config_path,
                timezone_override,
                log_level_override,
                engine,
                logger,
            ) {
                Ok(queued) => ok_json(json!({ "queued": queued })),
                Err(e) => safe_err(&e),
            }
        }
        other => safe_err(&format!("unknown method: {}", other)),
    };

    let _ = env.reply_tx.send(reply);
}
