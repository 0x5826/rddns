use std::io::Write;
use std::sync::RwLock;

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

#[derive(Debug)]
pub struct Logger {
    level: RwLock<LogLevel>,
    redactor: std::sync::Arc<Redactor>,
}

impl Logger {
    pub fn new(level: LogLevel, redactor: std::sync::Arc<Redactor>) -> Self {
        Self {
            level: RwLock::new(level),
            redactor,
        }
    }

    pub fn set_level(&self, level: LogLevel) {
        if let Ok(mut g) = self.level.write() {
            *g = level;
        }
    }

    pub fn log(&self, level: LogLevel, msg: &str) {
        let current = self.level.read().map(|g| *g).unwrap_or(LogLevel::Info);
        if level <= current {
            let safe = self.redactor.redact(msg);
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
