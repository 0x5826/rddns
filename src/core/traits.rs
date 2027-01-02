use crate::config::RecordType;
use serde::Serialize;
use std::fmt;
use std::net::IpAddr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpMethod {
    Get,
    Post,
    Put,
    Delete,
}

impl HttpMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            HttpMethod::Get => "GET",
            HttpMethod::Post => "POST",
            HttpMethod::Put => "PUT",
            HttpMethod::Delete => "DELETE",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HttpIpFamily {
    #[default]
    Any,
    V4Only,
    V6Only,
}

#[derive(Debug, Clone)]
pub struct HttpRequest {
    pub method: HttpMethod,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
    pub timeout_sec: u64,
    pub ip_family: HttpIpFamily,
}

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    pub fn body_text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpError {
    Timeout(String),
    Connection(String),
    Tls(String),
    Other(String),
}

impl fmt::Display for HttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HttpError::Timeout(m) => write!(f, "http timeout: {}", m),
            HttpError::Connection(m) => write!(f, "http connection error: {}", m),
            HttpError::Tls(m) => write!(f, "http tls error: {}", m),
            HttpError::Other(m) => write!(f, "http error: {}", m),
        }
    }
}

pub trait HttpClient: Send + Sync {
    fn execute(&self, req: &HttpRequest) -> Result<HttpResponse, HttpError>;
}

pub trait DnsResolver: Send + Sync {
    fn resolve(&self, domain: &str, record_type: RecordType) -> Result<Vec<IpAddr>, String>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterfaceAddr {
    pub ip: IpAddr,
    pub prefix_len: u8,
    pub preferred_lft: u32,
    pub valid_lft: u32,
    pub is_temporary: bool,
    pub is_deprecated: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum NeighborState {
    Permanent,
    Reachable,
    Delay,
    Probe,
    Stale,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NeighborEntry {
    pub ip: IpAddr,
    pub mac: [u8; 6],
    pub device: String,
    pub state: NeighborState,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetEvent {
    pub device: String,
}

pub trait NetMonitor: Send + Sync {
    fn get_addrs(&self, device: &str) -> Result<Vec<InterfaceAddr>, String>;
    fn get_neighbors(&self, _device: Option<&str>) -> Result<Vec<NeighborEntry>, String> {
        Err("neighbor table reading is not supported by this NetMonitor".to_string())
    }
    fn poll_events(&self, timeout: Duration) -> Result<Vec<NetEvent>, String>;
}

pub trait Clock: Send + Sync {
    fn now_unix(&self) -> u64;
    fn now_mono_ms(&self) -> u64;
}

pub struct SystemClock {
    start: Instant,
}

impl SystemClock {
    pub fn new() -> Self {
        Self {
            start: Instant::now(),
        }
    }
}

impl Default for SystemClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for SystemClock {
    fn now_unix(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    fn now_mono_ms(&self) -> u64 {
        self.start.elapsed().as_millis() as u64
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NotifyEventKind {
    IpUpdated,
    BackoffReached,
    Halted,
    Recovered,
}

impl NotifyEventKind {
    pub fn as_str(self) -> &'static str {
        match self {
            NotifyEventKind::IpUpdated => "ip_updated",
            NotifyEventKind::BackoffReached => "backoff_reached",
            NotifyEventKind::Halted => "halted",
            NotifyEventKind::Recovered => "recovered",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct NotifyEvent {
    pub event: NotifyEventKind,
    pub timestamp: u64,
    pub record_id: String,
    pub provider: String,
    pub domain: String,
    pub record_type: String,
    pub state: String,
    pub old_ip: String,
    pub new_ip: String,
    pub consecutive_failures: u32,
    pub error: String,
}

pub trait Notifier: Send + Sync {
    fn notify(&self, event: NotifyEvent);
}

pub struct NoopNotifier;

impl Notifier for NoopNotifier {
    fn notify(&self, _event: NotifyEvent) {}
}

#[derive(Debug, Clone)]
pub struct HookEvent {
    pub command: String,
    pub timeout_sec: u64,
    pub record_id: String,
    pub provider: String,
    pub domain: String,
    pub record_type: String,
    pub old_ip: String,
    pub new_ip: String,
    pub timestamp: u64,
}

pub trait HookRunner: Send + Sync {
    fn trigger(&self, event: HookEvent);
}

pub struct NoopHookRunner;

impl HookRunner for NoopHookRunner {
    fn trigger(&self, _event: HookEvent) {}
}
