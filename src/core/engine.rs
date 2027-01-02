use crate::config::{Config, IpSource, RecordConfig, RecordType};
use crate::core::ip::detect_record_ip_with_options;
use crate::core::redact::{Logger, Redactor};
use crate::core::traits::{
    Clock, DnsResolver, HookEvent, HookRunner, HttpClient, NetEvent, NetMonitor, NoopHookRunner,
    Notifier, NotifyEvent, NotifyEventKind,
};
use crate::providers::{ProviderContext, SyncAction, get_provider};
use serde::Serialize;
use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

type TickIpCacheKey = (
    IpSource,
    String,
    String,
    String,
    String,
    u8,
    RecordType,
    bool,
    String,
    bool,
);
type TickIpCache = HashMap<TickIpCacheKey, (u64, IpAddr, String)>;
const PROBE_CACHE_TTL_MS: u64 = 2_000;

/// Returns the domain name used for recursive UDP DNS lookup.
/// For wildcard records (`*.example.com`), queries a synthetic non-existent label
/// (`_rddns-wildcard.example.com`) so RFC 4592 wildcard synthesis returns the live target IP.
pub fn dns_lookup_domain(domain: &str) -> String {
    let trimmed = domain.trim().trim_end_matches('.');
    if let Some(rest) = trimmed.strip_prefix("*.")
        && !rest.is_empty()
    {
        return format!("_rddns-wildcard.{}", rest);
    }
    trimmed.to_string()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RecordState {
    Idle,
    Checking,
    Updating,
    Ok,
    Backoff,
    Halted,
}

impl RecordState {
    pub fn as_str(self) -> &'static str {
        match self {
            RecordState::Idle => "idle",
            RecordState::Checking => "checking",
            RecordState::Updating => "updating",
            RecordState::Ok => "ok",
            RecordState::Backoff => "backoff",
            RecordState::Halted => "halted",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct RecordStatusSnapshot {
    pub enabled: bool,
    pub provider: String,
    pub domain: String,
    pub record_type: String,
    pub state: RecordState,
    pub detected_ip: String,
    pub dns_ip: String,
    pub last_check_ts: u64,
    pub last_update_ts: u64,
    pub next_retry_ts: u64,
    pub consecutive_failures: u32,
    pub last_http_code: u16,
    pub last_error: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct EngineStatusSnapshot {
    pub version: String,
    pub uptime_sec: u64,
    pub records: BTreeMap<String, RecordStatusSnapshot>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DryRunStep {
    pub step: &'static str,
    pub ok: bool,
    pub ms: u64,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DryRunReport {
    pub ok: bool,
    pub steps: Vec<DryRunStep>,
}

struct RecordRuntime {
    cfg: RecordConfig,
    state: RecordState,
    detected_ip: Option<IpAddr>,
    dns_ip: Option<IpAddr>,
    last_synced_ip: Option<IpAddr>,
    last_provider_verify_mono_ms: Option<u64>,
    last_check_ts: u64,
    last_update_ts: u64,
    next_retry_ts: u64,
    consecutive_failures: u32,
    last_http_code: u16,
    last_error: String,
    debounce_until_ms: Option<u64>,
    debounce_first_ms: Option<u64>,
    next_scheduled_ms: u64,
    force_pending: bool,
    backoff_notified: bool,
}

impl RecordRuntime {
    fn new(cfg: RecordConfig, now_mono_ms: u64) -> Self {
        Self {
            cfg,
            state: RecordState::Idle,
            detected_ip: None,
            dns_ip: None,
            last_synced_ip: None,
            last_provider_verify_mono_ms: None,
            last_check_ts: 0,
            last_update_ts: 0,
            next_retry_ts: 0,
            consecutive_failures: 0,
            last_http_code: 0,
            last_error: String::new(),
            debounce_until_ms: None,
            debounce_first_ms: None,
            next_scheduled_ms: now_mono_ms,
            force_pending: false,
            backoff_notified: false,
        }
    }

    fn snapshot(&self) -> RecordStatusSnapshot {
        RecordStatusSnapshot {
            enabled: self.cfg.enabled,
            provider: self.cfg.provider.clone(),
            domain: self.cfg.domain.clone(),
            record_type: self.cfg.record_type.as_str().to_string(),
            state: self.state,
            detected_ip: self
                .detected_ip
                .map(|ip| ip.to_string())
                .unwrap_or_default(),
            dns_ip: self.dns_ip.map(|ip| ip.to_string()).unwrap_or_default(),
            last_check_ts: self.last_check_ts,
            last_update_ts: self.last_update_ts,
            next_retry_ts: self.next_retry_ts,
            consecutive_failures: self.consecutive_failures,
            last_http_code: self.last_http_code,
            last_error: self.last_error.clone(),
        }
    }
}

pub struct Engine {
    config: Config,
    records: BTreeMap<String, RecordRuntime>,
    started_mono_ms: u64,
    http: Arc<dyn HttpClient>,
    probe_http: Arc<dyn HttpClient>,
    dns: Arc<dyn DnsResolver>,
    net: Arc<dyn NetMonitor>,
    clock: Arc<dyn Clock>,
    notifier: Arc<dyn Notifier>,
    hook_runner: Arc<dyn HookRunner>,
    redactor: Arc<Redactor>,
    logger: Arc<Logger>,
    last_good_ip4_url: AtomicUsize,
    last_good_ip6_url: AtomicUsize,
    probe_cache: TickIpCache,
}

impl Engine {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        config: Config,
        http: Arc<dyn HttpClient>,
        dns: Arc<dyn DnsResolver>,
        net: Arc<dyn NetMonitor>,
        clock: Arc<dyn Clock>,
        notifier: Arc<dyn Notifier>,
        redactor: Arc<Redactor>,
        logger: Arc<Logger>,
    ) -> Self {
        redactor.update_secrets(config.collect_secrets());
        let now_mono = clock.now_mono_ms();
        let mut records = BTreeMap::new();
        for rec in &config.records {
            records.insert(rec.id.clone(), RecordRuntime::new(rec.clone(), now_mono));
        }
        let probe_http = Arc::clone(&http);
        Self {
            config,
            records,
            started_mono_ms: now_mono,
            http,
            probe_http,
            dns,
            net,
            clock,
            notifier,
            hook_runner: Arc::new(NoopHookRunner),
            redactor,
            logger,
            last_good_ip4_url: AtomicUsize::new(0),
            last_good_ip6_url: AtomicUsize::new(0),
            probe_cache: HashMap::new(),
        }
    }

    pub fn set_notifier(&mut self, notifier: Arc<dyn Notifier>) {
        self.notifier = notifier;
    }

    pub fn set_hook_runner(&mut self, hook_runner: Arc<dyn HookRunner>) {
        self.hook_runner = hook_runner;
    }

    pub fn set_probe_http(&mut self, probe_http: Arc<dyn HttpClient>) {
        self.probe_http = probe_http;
    }

    pub fn set_clients(&mut self, http: Arc<dyn HttpClient>, dns: Arc<dyn DnsResolver>) {
        self.http = http;
        self.dns = dns;
    }

    pub fn get_record_status(&self, record_id: &str) -> Option<RecordStatusSnapshot> {
        self.records.get(record_id).map(|rt| rt.snapshot())
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    pub fn status(&self) -> EngineStatusSnapshot {
        let now_mono = self.clock.now_mono_ms();
        let uptime_sec = now_mono.saturating_sub(self.started_mono_ms) / 1000;
        let records = self
            .records
            .iter()
            .map(|(k, v)| (k.clone(), v.snapshot()))
            .collect();
        EngineStatusSnapshot {
            version: env!("CARGO_PKG_VERSION").to_string(),
            uptime_sec,
            records,
        }
    }

    pub fn reload(&mut self, new_config: Config) -> Vec<String> {
        self.redactor.update_secrets(new_config.collect_secrets());
        let now_mono = self.clock.now_mono_ms();
        let debounce_ms = new_config.global.debounce_sec.saturating_mul(1000);
        let mut next_records = BTreeMap::new();
        let mut queued = Vec::new();

        for rec in &new_config.records {
            let mut rt = RecordRuntime::new(rec.clone(), now_mono);
            if let Some(old) = self.records.get(&rec.id) {
                let same_target = old.cfg.provider == rec.provider
                    && old.cfg.domain == rec.domain
                    && old.cfg.zone == rec.zone
                    && old.cfg.record_type == rec.record_type
                    && old.cfg.proxied == rec.proxied;
                if same_target {
                    rt.last_synced_ip = old.last_synced_ip;
                    rt.last_update_ts = old.last_update_ts;
                    rt.dns_ip = old.dns_ip;
                    rt.last_provider_verify_mono_ms = old.last_provider_verify_mono_ms;
                }
            }
            if rec.enabled {
                rt.debounce_first_ms = Some(now_mono);
                rt.debounce_until_ms = Some(now_mono.saturating_add(debounce_ms));
                queued.push(rec.id.clone());
            }
            next_records.insert(rec.id.clone(), rt);
        }

        self.config = new_config;
        self.records = next_records;
        self.last_good_ip4_url.store(0, Ordering::Relaxed);
        self.last_good_ip6_url.store(0, Ordering::Relaxed);
        self.probe_cache.clear();
        self.logger.info("configuration reloaded");
        queued
    }

    pub fn on_net_events(&mut self, events: &[NetEvent]) {
        if events.is_empty() {
            return;
        }
        let now_mono = self.clock.now_mono_ms();
        let debounce_ms = self.config.global.debounce_sec.saturating_mul(1000);
        // Cap maximum debounce deferral to prevent starvation under continuous link flapping.
        let max_defer_ms = debounce_ms.saturating_mul(4).max(30_000);

        for ev in events {
            for rt in self.records.values_mut() {
                if !rt.cfg.enabled || rt.state == RecordState::Halted {
                    continue;
                }
                let matched = match rt.cfg.ip_source {
                    IpSource::Interface | IpSource::Ipv6Prefix => rt.cfg.device == ev.device,
                    IpSource::Neighbor => {
                        rt.cfg.device.trim().is_empty() || rt.cfg.device == ev.device
                    }
                    IpSource::Url | IpSource::Cmd => false,
                };
                if matched {
                    let first = *rt.debounce_first_ms.get_or_insert(now_mono);
                    let cap_until = first.saturating_add(max_defer_ms);
                    let desired = now_mono.saturating_add(debounce_ms).min(cap_until);
                    rt.debounce_until_ms = Some(desired);
                }
            }
        }
    }

    pub fn force_update(&mut self, record_id: Option<&str>) -> Result<Vec<String>, String> {
        let mut queued = Vec::new();
        match record_id {
            Some(id) if !id.is_empty() => {
                let rt = self
                    .records
                    .get_mut(id)
                    .ok_or_else(|| format!("record not found: {}", id))?;
                if !rt.cfg.enabled {
                    return Err(format!("record is disabled: {}", id));
                }
                rt.force_pending = true;
                rt.debounce_until_ms = None;
                rt.debounce_first_ms = None;
                rt.next_retry_ts = 0;
                if rt.state == RecordState::Halted {
                    rt.state = RecordState::Idle;
                }
                queued.push(id.to_string());
            }
            _ => {
                for (id, rt) in self.records.iter_mut() {
                    if !rt.cfg.enabled {
                        continue;
                    }
                    rt.force_pending = true;
                    rt.debounce_until_ms = None;
                    rt.next_retry_ts = 0;
                    if rt.state == RecordState::Halted {
                        rt.state = RecordState::Idle;
                    }
                    queued.push(id.clone());
                }
            }
        }
        Ok(queued)
    }

    pub fn clear_error(&mut self, record_id: Option<&str>) -> Result<Vec<String>, String> {
        let mut cleared = Vec::new();
        let now_mono = self.clock.now_mono_ms();
        match record_id {
            Some(id) if !id.is_empty() => {
                let rt = self
                    .records
                    .get_mut(id)
                    .ok_or_else(|| format!("record not found: {}", id))?;
                reset_error_state(rt, now_mono);
                cleared.push(id.to_string());
            }
            _ => {
                for (id, rt) in self.records.iter_mut() {
                    if matches!(rt.state, RecordState::Backoff | RecordState::Halted)
                        || !rt.last_error.is_empty()
                    {
                        reset_error_state(rt, now_mono);
                        cleared.push(id.clone());
                    }
                }
            }
        }
        Ok(cleared)
    }

    /// Computes how many milliseconds until the next due record, capped at `max_wait_ms`.
    pub fn next_wake_ms(&self, max_wait_ms: u64) -> u64 {
        let now_mono = self.clock.now_mono_ms();
        let mut best = max_wait_ms;

        for rt in self.records.values() {
            if !rt.cfg.enabled || rt.state == RecordState::Halted {
                continue;
            }
            if rt.force_pending {
                return 0;
            }
            if let Some(deb) = rt.debounce_until_ms {
                let wait = deb.saturating_sub(now_mono);
                if wait < best {
                    best = wait;
                }
            } else {
                let sched_wait = rt.next_scheduled_ms.saturating_sub(now_mono);
                if sched_wait < best {
                    best = sched_wait;
                }
            }
        }
        best
    }

    /// Finds the next single due record (prioritizing forced updates).
    fn next_due_record(&self, now_mono: u64) -> Option<String> {
        let mut fallback = None;
        for (id, rt) in &self.records {
            if !rt.cfg.enabled {
                continue;
            }
            if rt.force_pending {
                return Some(id.clone());
            }
            if rt.state == RecordState::Halted {
                continue;
            }
            if let Some(deb) = rt.debounce_until_ms {
                if now_mono >= deb && fallback.is_none() {
                    fallback = Some(id.clone());
                }
                continue;
            }
            if now_mono >= rt.next_scheduled_ms && fallback.is_none() {
                fallback = Some(id.clone());
            }
        }
        fallback
    }

    /// Processes at most one due record so the main loop can promptly handle control RPCs and SIGTERM.
    pub fn tick_one(&mut self) -> Option<String> {
        let now_mono = self.clock.now_mono_ms();
        let id = self.next_due_record(now_mono)?;
        self.process_record(&id);
        Some(id)
    }

    /// Runs one scheduling pass over all currently due records. Returns the IDs processed.
    /// Reuses IP detection results across records sharing identical probe parameters within the short TTL window.
    pub fn tick(&mut self) -> Vec<String> {
        let now_mono = self.clock.now_mono_ms();
        let due_ids: Vec<String> = self
            .records
            .iter()
            .filter_map(|(id, rt)| {
                if !rt.cfg.enabled {
                    return None;
                }
                if rt.force_pending {
                    return Some(id.clone());
                }
                if rt.state == RecordState::Halted {
                    return None;
                }
                if let Some(deb) = rt.debounce_until_ms {
                    if now_mono >= deb {
                        return Some(id.clone());
                    }
                    return None;
                }
                if now_mono >= rt.next_scheduled_ms {
                    return Some(id.clone());
                }
                None
            })
            .collect();

        for id in &due_ids {
            self.process_record(id);
        }
        due_ids
    }

    fn process_record(&mut self, id: &str) {
        let now_unix = self.clock.now_unix();
        let now_mono = self.clock.now_mono_ms();

        let (cfg, prev_state, was_forced, last_synced_ip, last_provider_verify_mono_ms) =
            match self.records.get_mut(id) {
                Some(rt) => {
                    let prev = rt.state;
                    let forced = rt.force_pending;
                    rt.force_pending = false;
                    rt.debounce_until_ms = None;
                    rt.debounce_first_ms = None;
                    rt.state = RecordState::Checking;
                    rt.last_check_ts = now_unix;
                    (
                        rt.cfg.clone(),
                        prev,
                        forced,
                        rt.last_synced_ip,
                        rt.last_provider_verify_mono_ms,
                    )
                }
                None => return,
            };

        let provider = match get_provider(&cfg.provider) {
            Some(p) => p,
            None => {
                self.mark_halted(
                    id,
                    prev_state,
                    format!("unsupported provider: {}", cfg.provider),
                    None,
                );
                return;
            }
        };

        if let Err(err) = provider.validate(&cfg) {
            self.mark_halted(id, prev_state, err, None);
            return;
        }

        let cache_key: TickIpCacheKey = (
            cfg.ip_source,
            cfg.device.clone(),
            cfg.ip_cmd.clone(),
            cfg.neighbor_mac.clone(),
            cfg.ipv6_suffix.clone(),
            cfg.ipv6_prefix_len,
            cfg.record_type,
            cfg.prefer_eui64,
            cfg.ipv6_match.clone(),
            cfg.fallback_to_url,
        );
        let cached_hit = if was_forced {
            None
        } else {
            self.probe_cache
                .get(&cache_key)
                .filter(|(ts, _, _)| now_mono.saturating_sub(*ts) <= PROBE_CACHE_TTL_MS)
                .map(|(_, ip, src)| (*ip, src.clone()))
        };

        let (detected_ip, _source) = if let Some(cached) = cached_hit {
            cached
        } else {
            let sticky = match cfg.record_type {
                RecordType::A => &self.last_good_ip4_url,
                RecordType::AAAA => &self.last_good_ip6_url,
            };
            match detect_record_ip_with_options(
                &cfg,
                &self.config.global.ip4_urls,
                &self.config.global.ip6_urls,
                self.config.global.ip4_force_v4,
                self.config.global.ip6_force_v6,
                self.config.global.http_timeout,
                self.net.as_ref(),
                self.probe_http.as_ref(),
                Some(sticky),
            ) {
                Ok(res) => {
                    self.probe_cache
                        .retain(|_, (ts, _, _)| now_mono.saturating_sub(*ts) <= PROBE_CACHE_TTL_MS);
                    self.probe_cache
                        .insert(cache_key, (now_mono, res.0, res.1.clone()));
                    res
                }
                Err(err) => {
                    if err.fatal {
                        self.mark_halted(id, prev_state, err.message, None);
                    } else {
                        self.mark_backoff(id, prev_state, err.message, None);
                    }
                    return;
                }
            }
        };

        if let Some(rt) = self.records.get_mut(id) {
            rt.detected_ip = Some(detected_ip);
        }

        let cooldown_ms = self
            .config
            .global
            .provider_verify_cooldown_sec
            .saturating_mul(1000);
        let in_verify_cooldown = !cfg.proxied
            && !was_forced
            && last_synced_ip == Some(detected_ip)
            && cooldown_ms > 0
            && last_provider_verify_mono_ms
                .map(|ts| now_mono.saturating_sub(ts) < cooldown_ms)
                .unwrap_or(false);

        // Resolve current DNS record (best-effort when proxied or record may not exist yet).
        let lookup_name = dns_lookup_domain(&cfg.domain);
        let resolved_ips = match self.dns.resolve(&lookup_name, cfg.record_type) {
            Ok(ips) => {
                let ips_match = ips.contains(&detected_ip);
                if let Some(rt) = self.records.get_mut(id) {
                    // Avoid reverting dns_ip back to a stale recursive cache value during cooldown.
                    if !in_verify_cooldown || ips_match {
                        rt.dns_ip = ips.first().copied();
                    }
                }
                Some(ips)
            }
            Err(err) => {
                self.logger.debug(&format!(
                    "record {} dns resolve failed (continuing to provider check): {}",
                    id, err
                ));
                None
            }
        };

        let dns_matches = resolved_ips
            .as_ref()
            .map(|ips| ips.contains(&detected_ip))
            .unwrap_or(false);

        // Short-circuit: 0 HTTP calls when unchanged.
        // For proxied Cloudflare records, DNS resolves to edge IP, so rely on last_synced_ip.
        // For non-proxied records, skip repeat provider GET while inside verify cooldown.
        let can_short_circuit = if cfg.proxied {
            !was_forced && last_synced_ip == Some(detected_ip)
        } else {
            !was_forced
                && last_synced_ip == Some(detected_ip)
                && (dns_matches || in_verify_cooldown)
        };

        if can_short_circuit {
            self.mark_ok(id, prev_state, detected_ip, None, 0, false, false);
            return;
        }

        // Also short-circuit on cold start if non-proxied DNS already matches detected_ip.
        if !was_forced && !cfg.proxied && last_synced_ip.is_none() && dns_matches {
            self.mark_ok(id, prev_state, detected_ip, None, 0, false, false);
            return;
        }

        if let Some(rt) = self.records.get_mut(id) {
            rt.state = RecordState::Updating;
        }

        let ctx = ProviderContext {
            http: self.http.as_ref(),
            clock: self.clock.as_ref(),
            http_timeout: self.config.global.http_timeout,
        };

        match provider.sync(&ctx, &cfg, detected_ip, false) {
            Ok(outcome) => {
                let changed = matches!(outcome.action, SyncAction::Created | SyncAction::Updated);
                self.mark_ok(
                    id,
                    prev_state,
                    detected_ip,
                    outcome.old_ip,
                    outcome.http_status,
                    changed,
                    true,
                );
                if changed {
                    self.logger.info(&format!(
                        "record {} ({}) {} -> {}",
                        id,
                        cfg.domain,
                        outcome.action.as_str(),
                        detected_ip
                    ));
                }
            }
            Err(err) => {
                if err.fatal {
                    self.mark_halted(id, prev_state, err.message, err.http_status);
                } else {
                    self.mark_backoff(id, prev_state, err.message, err.http_status);
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn mark_ok(
        &mut self,
        id: &str,
        prev_state: RecordState,
        ip: IpAddr,
        old_ip: Option<String>,
        http_status: u16,
        changed: bool,
        verified_by_provider: bool,
    ) {
        let now_unix = self.clock.now_unix();
        let now_mono = self.clock.now_mono_ms();
        let interval_ms = self.config.global.check_interval.saturating_mul(1000);

        let Some(rt) = self.records.get_mut(id) else {
            return;
        };
        let was_degraded = matches!(prev_state, RecordState::Backoff | RecordState::Halted);

        rt.state = RecordState::Ok;
        rt.last_synced_ip = Some(ip);
        if verified_by_provider && !rt.cfg.proxied {
            rt.dns_ip = Some(ip);
            rt.last_provider_verify_mono_ms = Some(now_mono);
        }
        if changed {
            rt.last_update_ts = now_unix;
        }
        if http_status > 0 {
            rt.last_http_code = http_status;
        }
        rt.consecutive_failures = 0;
        rt.next_retry_ts = 0;
        rt.last_error.clear();
        rt.backoff_notified = false;
        rt.next_scheduled_ms = now_mono.saturating_add(interval_ms);

        let cfg = rt.cfg.clone();
        if changed {
            let old_ip_str = old_ip.unwrap_or_default();
            let new_ip_str = ip.to_string();
            self.notifier.notify(NotifyEvent {
                event: NotifyEventKind::IpUpdated,
                timestamp: now_unix,
                record_id: cfg.id.clone(),
                provider: cfg.provider.clone(),
                domain: cfg.domain.clone(),
                record_type: cfg.record_type.as_str().to_string(),
                state: RecordState::Ok.as_str().to_string(),
                old_ip: old_ip_str.clone(),
                new_ip: new_ip_str.clone(),
                consecutive_failures: 0,
                error: String::new(),
            });

            let rec_cmd = cfg.on_updated_cmd.trim();
            let effective_hook = if rec_cmd.eq_ignore_ascii_case("none") {
                ""
            } else if !rec_cmd.is_empty() {
                rec_cmd
            } else {
                self.config.global.on_updated_cmd.trim()
            };
            if !effective_hook.is_empty() {
                self.hook_runner.trigger(HookEvent {
                    command: effective_hook.to_string(),
                    timeout_sec: self.config.global.hook_timeout,
                    record_id: cfg.id.clone(),
                    provider: cfg.provider.clone(),
                    domain: cfg.domain.clone(),
                    record_type: cfg.record_type.as_str().to_string(),
                    old_ip: old_ip_str,
                    new_ip: new_ip_str,
                    timestamp: now_unix,
                });
            }
        }
        if was_degraded {
            self.notifier.notify(NotifyEvent {
                event: NotifyEventKind::Recovered,
                timestamp: now_unix,
                record_id: cfg.id,
                provider: cfg.provider,
                domain: cfg.domain,
                record_type: cfg.record_type.as_str().to_string(),
                state: RecordState::Ok.as_str().to_string(),
                old_ip: String::new(),
                new_ip: ip.to_string(),
                consecutive_failures: 0,
                error: String::new(),
            });
        }
    }

    fn mark_backoff(
        &mut self,
        id: &str,
        _prev_state: RecordState,
        raw_error: String,
        http_status: Option<u16>,
    ) {
        let now_unix = self.clock.now_unix();
        let now_mono = self.clock.now_mono_ms();
        let safe_err = self.redactor.redact(&raw_error);
        let max_backoff = self.config.global.max_backoff;

        let Some(rt) = self.records.get_mut(id) else {
            return;
        };
        rt.consecutive_failures = rt.consecutive_failures.saturating_add(1);
        rt.state = RecordState::Backoff;
        rt.last_error = safe_err.clone();
        if let Some(code) = http_status {
            rt.last_http_code = code;
        }

        let delay_sec = compute_backoff_sec(rt.consecutive_failures, max_backoff, id, now_unix);
        rt.next_retry_ts = now_unix.saturating_add(delay_sec);
        rt.next_scheduled_ms = now_mono.saturating_add(delay_sec.saturating_mul(1000));

        self.logger.warn(&format!(
            "record {} backoff (failures={}, retry_in={}s): {}",
            id, rt.consecutive_failures, delay_sec, safe_err
        ));

        let threshold = self.config.global.backoff_notify_threshold;
        if threshold > 0 && rt.consecutive_failures >= threshold && !rt.backoff_notified {
            rt.backoff_notified = true;
            let cfg = rt.cfg.clone();
            let failures = rt.consecutive_failures;
            self.notifier.notify(NotifyEvent {
                event: NotifyEventKind::BackoffReached,
                timestamp: now_unix,
                record_id: cfg.id,
                provider: cfg.provider,
                domain: cfg.domain,
                record_type: cfg.record_type.as_str().to_string(),
                state: RecordState::Backoff.as_str().to_string(),
                old_ip: String::new(),
                new_ip: rt.detected_ip.map(|ip| ip.to_string()).unwrap_or_default(),
                consecutive_failures: failures,
                error: safe_err,
            });
        }
    }

    fn mark_halted(
        &mut self,
        id: &str,
        prev_state: RecordState,
        raw_error: String,
        http_status: Option<u16>,
    ) {
        let now_unix = self.clock.now_unix();
        let safe_err = self.redactor.redact(&raw_error);

        let Some(rt) = self.records.get_mut(id) else {
            return;
        };
        rt.consecutive_failures = rt.consecutive_failures.saturating_add(1);
        rt.state = RecordState::Halted;
        rt.last_error = safe_err.clone();
        rt.next_retry_ts = 0;
        if let Some(code) = http_status {
            rt.last_http_code = code;
        }

        self.logger
            .error(&format!("record {} halted: {}", id, safe_err));

        if prev_state != RecordState::Halted {
            let cfg = rt.cfg.clone();
            let failures = rt.consecutive_failures;
            self.notifier.notify(NotifyEvent {
                event: NotifyEventKind::Halted,
                timestamp: now_unix,
                record_id: cfg.id,
                provider: cfg.provider,
                domain: cfg.domain,
                record_type: cfg.record_type.as_str().to_string(),
                state: RecordState::Halted.as_str().to_string(),
                old_ip: String::new(),
                new_ip: rt.detected_ip.map(|ip| ip.to_string()).unwrap_or_default(),
                consecutive_failures: failures,
                error: safe_err,
            });
        }
    }

    pub fn dry_run_test(&self, record_id: &str) -> Result<DryRunReport, String> {
        let rt = self
            .records
            .get(record_id)
            .ok_or_else(|| format!("record not found: {}", record_id))?;
        let cfg = &rt.cfg;
        let mut steps = Vec::new();
        let mut overall_ok = true;

        // Step 1: detect_ip
        let t0 = self.clock.now_mono_ms();
        let sticky = match cfg.record_type {
            RecordType::A => &self.last_good_ip4_url,
            RecordType::AAAA => &self.last_good_ip6_url,
        };
        let detected = detect_record_ip_with_options(
            cfg,
            &self.config.global.ip4_urls,
            &self.config.global.ip6_urls,
            self.config.global.ip4_force_v4,
            self.config.global.ip6_force_v6,
            self.config.global.http_timeout,
            self.net.as_ref(),
            self.probe_http.as_ref(),
            Some(sticky),
        );
        let ms0 = self.clock.now_mono_ms().saturating_sub(t0);
        let target_ip = match detected {
            Ok((ip, src)) => {
                steps.push(DryRunStep {
                    step: "detect_ip",
                    ok: true,
                    ms: ms0,
                    detail: format!("{} ({})", ip, src),
                });
                Some(ip)
            }
            Err(err) => {
                overall_ok = false;
                steps.push(DryRunStep {
                    step: "detect_ip",
                    ok: false,
                    ms: ms0,
                    detail: self.redactor.redact(&err.message),
                });
                None
            }
        };

        // Step 2: dns_resolve
        let t1 = self.clock.now_mono_ms();
        let lookup_name = dns_lookup_domain(&cfg.domain);
        let dns_res = self.dns.resolve(&lookup_name, cfg.record_type);
        let ms1 = self.clock.now_mono_ms().saturating_sub(t1);
        match dns_res {
            Ok(ips) => {
                let detail = if ips.is_empty() {
                    "no records".to_string()
                } else {
                    ips.iter()
                        .map(|ip| ip.to_string())
                        .collect::<Vec<_>>()
                        .join(", ")
                };
                steps.push(DryRunStep {
                    step: "dns_resolve",
                    ok: true,
                    ms: ms1,
                    detail,
                });
            }
            Err(err) => {
                overall_ok = false;
                steps.push(DryRunStep {
                    step: "dns_resolve",
                    ok: false,
                    ms: ms1,
                    detail: self.redactor.redact(&err),
                });
            }
        }

        // Step 3: provider_auth (dry_run = true)
        let t2 = self.clock.now_mono_ms();
        let provider_res = match get_provider(&cfg.provider) {
            None => Err(format!("unsupported provider: {}", cfg.provider)),
            Some(provider) => match provider.validate(cfg) {
                Err(e) => Err(e),
                Ok(()) => {
                    let probe_ip = target_ip.unwrap_or_else(|| match cfg.record_type {
                        crate::config::RecordType::A => "203.0.113.1".parse().unwrap(),
                        crate::config::RecordType::AAAA => "2001:db8::1".parse().unwrap(),
                    });
                    let ctx = ProviderContext {
                        http: self.http.as_ref(),
                        clock: self.clock.as_ref(),
                        http_timeout: self.config.global.http_timeout,
                    };
                    provider
                        .sync(&ctx, cfg, probe_ip, true)
                        .map(|o| o.detail)
                        .map_err(|e| e.message)
                }
            },
        };
        let ms2 = self.clock.now_mono_ms().saturating_sub(t2);
        match provider_res {
            Ok(detail) => {
                steps.push(DryRunStep {
                    step: "provider_auth",
                    ok: true,
                    ms: ms2,
                    detail: self.redactor.redact(&detail),
                });
            }
            Err(err) => {
                overall_ok = false;
                steps.push(DryRunStep {
                    step: "provider_auth",
                    ok: false,
                    ms: ms2,
                    detail: self.redactor.redact(&err),
                });
            }
        }

        Ok(DryRunReport {
            ok: overall_ok,
            steps,
        })
    }
}

fn reset_error_state(rt: &mut RecordRuntime, now_mono_ms: u64) {
    rt.state = RecordState::Idle;
    rt.consecutive_failures = 0;
    rt.next_retry_ts = 0;
    rt.last_error.clear();
    rt.backoff_notified = false;
    rt.debounce_until_ms = None;
    rt.debounce_first_ms = None;
    rt.last_provider_verify_mono_ms = None;
    rt.next_scheduled_ms = now_mono_ms;
}

/// Exponential backoff: min(30 * 2^(failures - 1), max_backoff) with ±10% jitter.
pub fn compute_backoff_sec(failures: u32, max_backoff: u64, seed_id: &str, now_unix: u64) -> u64 {
    let shift = failures.saturating_sub(1).min(20);
    let base = 30u64.saturating_mul(1u64 << shift).min(max_backoff.max(30));

    let mut hash = now_unix ^ ((failures as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15));
    for b in seed_id.as_bytes() {
        hash = hash.wrapping_mul(31).wrapping_add(*b as u64);
    }
    // Map hash into [-10, +10] percent
    let pct_offset = (hash % 21) as i64 - 10;
    let delta = ((base as i64) * pct_offset) / 100;
    ((base as i64) + delta).max(1) as u64
}
