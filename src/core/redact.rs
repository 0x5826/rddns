use crate::core::hmac::format_timestamp_with_tz;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::{Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

pub const REDACTED: &str = "***REDACTED***";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LogLevel {
    Error = 1,
    Warn = 2,
    Info = 3,
    Debug = 4,
}

impl LogLevel {
    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "error" => LogLevel::Error,
            "warn" | "warning" => LogLevel::Warn,
            "debug" => LogLevel::Debug,
            _ => LogLevel::Info,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            LogLevel::Error => "ERROR",
            LogLevel::Warn => "WARN",
            LogLevel::Info => "INFO",
            LogLevel::Debug => "DEBUG",
        }
    }
}

#[derive(Debug, Default)]
pub struct Redactor {
    secrets: RwLock<Vec<String>>,
}

impl Redactor {
    pub fn new(secrets: Vec<String>) -> Self {
        let r = Self::default();
        r.update_secrets(secrets);
        r
    }

    pub fn update_secrets(&self, mut secrets: Vec<String>) {
        secrets.retain(|s| s.len() >= 4);
        secrets.sort_by_key(|a| std::cmp::Reverse(a.len()));
        secrets.dedup();
        if let Ok(mut guard) = self.secrets.write() {
            *guard = secrets;
        }
    }

    pub fn redact(&self, input: &str) -> String {
        let mut out = input.to_string();

        if let Ok(guard) = self.secrets.read() {
            for secret in guard.iter() {
                if out.contains(secret.as_str()) {
                    out = out.replace(secret.as_str(), REDACTED);
                }
            }
        }

        out = redact_header_values(&out, "authorization:");
        out = redact_query_params(
            &out,
            &["signature", "token", "secret", "accesskeyid", "access_key"],
        );
        out = redact_telegram_bot_path(&out);
        out
    }
}

fn redact_header_values(input: &str, header_lower: &str) -> String {
    let mut result = String::with_capacity(input.len());
    let mut remaining = input;

    while let Some(pos) = find_ascii_case_insensitive(remaining, header_lower) {
        let after_header = pos + header_lower.len();
        result.push_str(&remaining[..after_header]);
        let rest = &remaining[after_header..];
        let val_end = rest
            .find(['\r', '\n', ',', ';', '"', '\''])
            .unwrap_or(rest.len());
        result.push(' ');
        result.push_str(REDACTED);
        remaining = &rest[val_end..];
    }
    result.push_str(remaining);
    result
}

fn redact_query_params(input: &str, keys: &[&str]) -> String {
    let mut out = input.to_string();
    for key in keys {
        let needle = format!("{}=", key);
        let mut next = String::with_capacity(out.len());
        let mut remaining = out.as_str();
        while let Some(pos) = find_ascii_case_insensitive(remaining, &needle) {
            let valid_boundary = pos == 0
                || matches!(
                    remaining.as_bytes()[pos - 1],
                    b'?' | b'&' | b';' | b' ' | b'\t' | b'"' | b'\''
                );
            if !valid_boundary {
                let split = pos + needle.len();
                next.push_str(&remaining[..split]);
                remaining = &remaining[split..];
                continue;
            }
            let after_eq = pos + needle.len();
            next.push_str(&remaining[..after_eq]);
            let rest = &remaining[after_eq..];
            let val_end = rest
                .find(['&', ' ', '\r', '\n', '"', '\'', ')'])
                .unwrap_or(rest.len());
            next.push_str(REDACTED);
            remaining = &rest[val_end..];
        }
        next.push_str(remaining);
        out = next;
    }
    out
}

fn redact_telegram_bot_path(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut remaining = input;
    while let Some(pos) = remaining.find("/bot") {
        let after_bot = pos + 4;
        let rest = &remaining[after_bot..];
        if let Some(slash) = rest.find('/') {
            let token_part = &rest[..slash];
            if token_part.contains(':') && token_part.len() >= 10 {
                out.push_str(&remaining[..after_bot]);
                out.push_str(REDACTED);
                remaining = &rest[slash..];
                continue;
            }
        }
        out.push_str(&remaining[..after_bot]);
        remaining = rest;
    }
    out.push_str(remaining);
    out
}

fn find_ascii_case_insensitive(haystack: &str, needle_lower: &str) -> Option<usize> {
    let h = haystack.as_bytes();
    let n = needle_lower.as_bytes();
    if n.is_empty() || h.len() < n.len() {
        return None;
    }
    for i in 0..=(h.len() - n.len()) {
        let mut matched = true;
        for j in 0..n.len() {
            if h[i + j].to_ascii_lowercase() != n[j] {
                matched = false;
                break;
            }
        }
        if matched {
            return Some(i);
        }
    }
    None
}

#[derive(Debug, Default)]
struct LogFileConfig {
    path: String,
    max_bytes: u64,
    timezone: String,
    bytes_since_check: u64,
}

#[derive(Debug)]
pub struct Logger {
    level: RwLock<LogLevel>,
    redactor: std::sync::Arc<Redactor>,
    file_cfg: Mutex<LogFileConfig>,
}

impl Logger {
    pub fn new(level: LogLevel, redactor: std::sync::Arc<Redactor>) -> Self {
        Self {
            level: RwLock::new(level),
            redactor,
            file_cfg: Mutex::new(LogFileConfig::default()),
        }
    }

    pub fn set_level(&self, level: LogLevel) {
        if let Ok(mut g) = self.level.write() {
            *g = level;
        }
    }

    /// Configures an optional dedicated log file with size-based truncation and local timestamps.
    /// Passing an empty path reverts logging back to stdout/stderr.
    pub fn configure_file(&self, path: &str, max_kb: u64, timezone: &str) {
        if let Ok(mut g) = self.file_cfg.lock() {
            let trimmed = path.trim();
            if !trimmed.is_empty()
                && let Some(parent) = Path::new(trimmed).parent()
                && !parent.as_os_str().is_empty()
            {
                let _ = fs::create_dir_all(parent);
            }
            g.path = trimmed.to_string();
            g.max_bytes = max_kb.max(16).saturating_mul(1024);
            g.timezone = if timezone.trim().is_empty() {
                "UTC".to_string()
            } else {
                timezone.trim().to_string()
            };
            // Force a size check on next write after configuration change.
            g.bytes_since_check = g.max_bytes;
        }
    }

    pub fn log(&self, level: LogLevel, msg: &str) {
        let current = self.level.read().map(|g| *g).unwrap_or(LogLevel::Info);
        if level > current {
            return;
        }
        let safe = self.redactor.redact(msg);

        if let Ok(mut cfg) = self.file_cfg.lock()
            && !cfg.path.is_empty()
            && write_log_file_line(&mut cfg, level, &safe).is_ok()
        {
            return;
        }

        match level {
            LogLevel::Error | LogLevel::Warn => {
                eprintln!("[rddns][{}] {}", level.as_str(), safe);
            }
            LogLevel::Info | LogLevel::Debug => {
                println!("[rddns][{}] {}", level.as_str(), safe);
                let _ = std::io::stdout().flush();
            }
        }
    }

    pub fn error(&self, msg: &str) {
        self.log(LogLevel::Error, msg);
    }

    pub fn warn(&self, msg: &str) {
        self.log(LogLevel::Warn, msg);
    }

    pub fn info(&self, msg: &str) {
        self.log(LogLevel::Info, msg);
    }

    pub fn debug(&self, msg: &str) {
        self.log(LogLevel::Debug, msg);
    }
}

fn write_log_file_line(
    cfg: &mut LogFileConfig,
    level: LogLevel,
    safe_msg: &str,
) -> std::io::Result<()> {
    let p = Path::new(&cfg.path);
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let ts = format_timestamp_with_tz(now_unix, &cfg.timezone);
    let line = format!("{} [{}] {}\n", ts, level.as_str(), safe_msg);
    let line_len = line.len() as u64;

    cfg.bytes_since_check = cfg.bytes_since_check.saturating_add(line_len);
    let check_step = (cfg.max_bytes / 16).max(512);

    if cfg.max_bytes > 0 && cfg.bytes_since_check >= check_step {
        if let Ok(meta) = fs::metadata(p) {
            let cur_len = meta.len();
            if cur_len.saturating_add(line_len) > cfg.max_bytes {
                let keep = (cfg.max_bytes / 2).min(cur_len) as usize;
                let mut tail_buf = Vec::with_capacity(keep);
                if let Ok(mut rf) = File::open(p) {
                    let seek_pos = cur_len.saturating_sub(keep as u64);
                    if rf.seek(SeekFrom::Start(seek_pos)).is_ok() {
                        let _ = rf.read_to_end(&mut tail_buf);
                    }
                }
                let mut start = 0usize;
                if cur_len > keep as u64
                    && let Some(rel_nl) = tail_buf.iter().position(|&b| b == b'\n')
                {
                    start = rel_nl + 1;
                }
                let mut wf = OpenOptions::new()
                    .create(true)
                    .write(true)
                    .truncate(true)
                    .open(p)?;
                if start < tail_buf.len() {
                    wf.write_all(&tail_buf[start..])?;
                }
                wf.write_all(line.as_bytes())?;
                wf.flush()?;
                cfg.bytes_since_check = 0;
                return Ok(());
            }
            cfg.bytes_since_check = 0;
        } else {
            cfg.bytes_since_check = 0;
        }
    }

    let mut f = OpenOptions::new().create(true).append(true).open(p)?;
    f.write_all(line.as_bytes())?;
    f.flush()
}
