use crate::config::{IpSource, RecordConfig, RecordType};
use crate::core::traits::{
    HttpClient, HttpIpFamily, HttpMethod, HttpRequest, InterfaceAddr, NeighborEntry, NetMonitor,
};
use std::fmt;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::unix::io::AsRawFd;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpDetectError {
    pub message: String,
    pub fatal: bool,
}

impl fmt::Display for IpDetectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.message)
    }
}

/// Returns true if the IPv4 address is a routable public unicast address.
/// Explicitly rejects RFC1918 private, CGNAT (100.64.0.0/10), loopback, link-local,
/// unspecified, multicast, and reserved ranges.
pub fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    if o[0] == 0 {
        return false; // 0.0.0.0/8
    }
    if o[0] == 10 {
        return false; // 10.0.0.0/8 RFC1918
    }
    if o[0] == 100 && (o[1] & 0xc0) == 64 {
        return false; // 100.64.0.0/10 CGNAT
    }
    if o[0] == 127 {
        return false; // 127.0.0.0/8 loopback
    }
    if o[0] == 169 && o[1] == 254 {
        return false; // 169.254.0.0/16 link-local
    }
    if o[0] == 172 && (16..=31).contains(&o[1]) {
        return false; // 172.16.0.0/12 RFC1918
    }
    if o[0] == 192 && o[1] == 168 {
        return false; // 192.168.0.0/16 RFC1918
    }
    if o[0] >= 224 {
        return false; // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved/broadcast
    }
    true
}

/// Returns true if the IPv6 address is in Global Unicast range (2000::/3).
/// Automatically excludes link-local (fe80::/10), ULA (fc00::/7), loopback (::1),
/// unspecified (::), and multicast (ff00::/8).
pub fn is_global_unicast_ipv6(ip: Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xe000) == 0x2000
}

/// Parses a 6-byte MAC address in `aa:bb:cc:dd:ee:ff` or `aa-bb-cc-dd-ee-ff` format.
pub fn parse_mac(raw: &str) -> Result<[u8; 6], String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("neighbor_mac is required".to_string());
    }
    let sep = if trimmed.contains(':') {
        ':'
    } else if trimmed.contains('-') {
        '-'
    } else {
        return Err(format!(
            "invalid MAC address '{}' (expected xx:xx:xx:xx:xx:xx)",
            raw
        ));
    };
    let parts: Vec<&str> = trimmed.split(sep).collect();
    if parts.len() != 6 {
        return Err(format!("invalid MAC address '{}' (expected 6 octets)", raw));
    }
    let mut mac = [0u8; 6];
    for (i, part) in parts.iter().enumerate() {
        if part.len() != 2 {
            return Err(format!("invalid MAC octet '{}' in '{}'", part, raw));
        }
        mac[i] = u8::from_str_radix(part, 16)
            .map_err(|_| format!("invalid hex MAC octet '{}' in '{}'", part, raw))?;
    }
    Ok(mac)
}

/// Formats a 6-byte MAC address as lowercase colon-separated hex.
pub fn format_mac(mac: [u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

/// Computes the standard RFC 4291 modified EUI-64 64-bit interface identifier from a MAC address.
pub fn mac_to_eui64_interface_id(mac: [u8; 6]) -> u64 {
    let bytes = [
        mac[0] ^ 0x02,
        mac[1],
        mac[2],
        0xff,
        0xfe,
        mac[3],
        mac[4],
        mac[5],
    ];
    u64::from_be_bytes(bytes)
}

/// Parses an IPv6 host suffix specification into a 128-bit host-bit pattern.
/// Supported formats:
/// - `eui64:<mac>` (e.g. `eui64:aa:bb:cc:dd:ee:ff`)
/// - IPv6 suffix with leading `::` (e.g. `::10:2`, `::1`, `::a:b:c:d`)
/// - Bare suffix segments without leading `::` (e.g. `10:2`, `0:0:0:100`)
pub fn parse_ipv6_suffix(raw: &str) -> Result<u128, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("ipv6_suffix is required".to_string());
    }

    let lower = trimmed.to_ascii_lowercase();
    if let Some(mac_str) = lower.strip_prefix("eui64:") {
        let mac = parse_mac(mac_str)?;
        return Ok(mac_to_eui64_interface_id(mac) as u128);
    }

    let candidate = if trimmed.starts_with("::") {
        trimmed.to_string()
    } else if let Some(rest) = trimmed.strip_prefix(':') {
        format!("::{}", rest)
    } else {
        format!("::{}", trimmed)
    };

    let addr = candidate.parse::<Ipv6Addr>().map_err(|_| {
        format!(
            "invalid ipv6_suffix '{}' (expected e.g. ::10:2 or eui64:aa:bb:cc:dd:ee:ff)",
            raw
        )
    })?;
    Ok(u128::from(addr))
}

/// Combines the top `prefix_len` bits of `prefix_ip` with the bottom `(128 - prefix_len)` bits of `suffix_bits`.
pub fn compose_ipv6_from_prefix(
    prefix_ip: Ipv6Addr,
    prefix_len: u8,
    suffix_bits: u128,
) -> Ipv6Addr {
    let plen = prefix_len.clamp(1, 127);
    let mask = !0u128 << (128 - plen);
    let combined = (u128::from(prefix_ip) & mask) | (suffix_bits & !mask);
    Ipv6Addr::from(combined)
}

/// Selects a valid global unicast IPv6 address from kernel neighbor entries matching `mac`.
/// Ranks by EUI-64 preference (when enabled), neighbor reachability state, and optional `ipv6_match`.
pub fn select_ipv6_from_neighbors(
    neighbors: &[NeighborEntry],
    mac: [u8; 6],
    prefer_eui64: bool,
    ipv6_match: &str,
) -> Result<(Ipv6Addr, String), IpDetectError> {
    let mut candidates: Vec<&NeighborEntry> = neighbors
        .iter()
        .filter(|n| match n.ip {
            IpAddr::V6(v6) => n.mac == mac && is_global_unicast_ipv6(v6),
            IpAddr::V4(_) => false,
        })
        .collect();

    if candidates.is_empty() {
        return Err(IpDetectError {
            message: format!(
                "no global unicast IPv6 neighbor found for MAC {}",
                format_mac(mac)
            ),
            fatal: false,
        });
    }

    let expected_eui64 = mac_to_eui64_interface_id(mac);
    candidates.sort_by(|a, b| {
        let a_eui = match a.ip {
            IpAddr::V6(v6) => (u128::from(v6) as u64) == expected_eui64,
            IpAddr::V4(_) => false,
        };
        let b_eui = match b.ip {
            IpAddr::V6(v6) => (u128::from(v6) as u64) == expected_eui64,
            IpAddr::V4(_) => false,
        };
        let eui_ord = if prefer_eui64 {
            b_eui.cmp(&a_eui)
        } else {
            std::cmp::Ordering::Equal
        };
        eui_ord
            .then_with(|| a.state.cmp(&b.state))
            .then_with(|| a.ip.to_string().cmp(&b.ip.to_string()))
    });

    // Deduplicate identical IPs preserving highest-priority order.
    let mut unique: Vec<&NeighborEntry> = Vec::with_capacity(candidates.len());
    for entry in candidates {
        if !unique.iter().any(|u| u.ip == entry.ip) {
            unique.push(entry);
        }
    }

    let rule = ipv6_match.trim().to_ascii_lowercase();
    let chosen = if !rule.is_empty() {
        if let Some(idx_str) = rule.strip_prefix('@') {
            let one_based = idx_str.parse::<usize>().map_err(|_| IpDetectError {
                message: format!("invalid ipv6_match index '{}'", ipv6_match),
                fatal: true,
            })?;
            if one_based == 0 || one_based > unique.len() {
                return Err(IpDetectError {
                    message: format!(
                        "ipv6_match '{}' out of range (MAC {} has {} neighbor IPv6 addrs)",
                        ipv6_match,
                        format_mac(mac),
                        unique.len()
                    ),
                    fatal: false,
                });
            }
            unique[one_based - 1]
        } else {
            unique
                .into_iter()
                .find(|entry| match entry.ip {
                    IpAddr::V6(v6) => ipv6_matches_rule(&v6.to_string(), &rule),
                    IpAddr::V4(_) => false,
                })
                .ok_or_else(|| IpDetectError {
                    message: format!(
                        "no neighbor IPv6 for MAC {} matched rule '{}'",
                        format_mac(mac),
                        ipv6_match
                    ),
                    fatal: false,
                })?
        }
    } else {
        unique[0]
    };

    match chosen.ip {
        IpAddr::V6(v6) => Ok((
            v6,
            format!("via neighbor {} on {}", format_mac(mac), chosen.device),
        )),
        IpAddr::V4(_) => unreachable!(),
    }
}

pub fn select_ipv4_from_addrs(
    addrs: &[InterfaceAddr],
    device: &str,
) -> Result<Ipv4Addr, IpDetectError> {
    let mut saw_private = None;
    for a in addrs {
        if let IpAddr::V4(v4) = a.ip {
            if is_public_ipv4(v4) {
                return Ok(v4);
            }
            if saw_private.is_none() {
                saw_private = Some(v4);
            }
        }
    }
    if let Some(priv_ip) = saw_private {
        Err(IpDetectError {
            message: format!(
                "interface {} only has non-public IPv4 ({}); switch ip_source to url",
                device, priv_ip
            ),
            fatal: false,
        })
    } else {
        Err(IpDetectError {
            message: format!("no IPv4 address found on interface {}", device),
            fatal: false,
        })
    }
}

pub fn select_ipv6_from_addrs(
    addrs: &[InterfaceAddr],
    device: &str,
    prefer_eui64: bool,
) -> Result<Ipv6Addr, IpDetectError> {
    select_ipv6_from_addrs_filtered(addrs, device, prefer_eui64, "")
}

/// Selects a valid global unicast IPv6 address from interface addresses.
/// Supports optional `ipv6_match` rules inspired by ddns-go (zero regex dependency):
/// - `@<n>` (1-based index): picks the n-th valid IPv6 address after sorting
/// - `prefix:<str>` or `<str>:` : prefix match on canonical lowercase IPv6 string
/// - `suffix:<str>` or `:<str>` : suffix match on canonical lowercase IPv6 string
/// - pattern with `*` : simple wildcard match (e.g. `240e:*:100`)
/// - plain substring : substring match
pub fn select_ipv6_from_addrs_filtered(
    addrs: &[InterfaceAddr],
    device: &str,
    prefer_eui64: bool,
    ipv6_match: &str,
) -> Result<Ipv6Addr, IpDetectError> {
    let mut candidates: Vec<&InterfaceAddr> = addrs
        .iter()
        .filter(|a| match a.ip {
            IpAddr::V6(v6) => is_global_unicast_ipv6(v6) && !a.is_deprecated && a.preferred_lft > 0,
            IpAddr::V4(_) => false,
        })
        .collect();

    if candidates.is_empty() {
        return Err(IpDetectError {
            message: format!(
                "no valid global unicast IPv6 address found on interface {}",
                device
            ),
            fatal: false,
        });
    }

    if prefer_eui64 {
        let non_temp: Vec<&InterfaceAddr> = candidates
            .iter()
            .copied()
            .filter(|a| !a.is_temporary)
            .collect();
        if !non_temp.is_empty() {
            candidates = non_temp;
        }
    }

    candidates.sort_by(|a, b| {
        b.valid_lft
            .cmp(&a.valid_lft)
            .then_with(|| b.preferred_lft.cmp(&a.preferred_lft))
    });

    let rule = ipv6_match.trim().to_ascii_lowercase();
    if !rule.is_empty() {
        if let Some(idx_str) = rule.strip_prefix('@') {
            let one_based = idx_str.parse::<usize>().map_err(|_| IpDetectError {
                message: format!("invalid ipv6_match index '{}'", ipv6_match),
                fatal: true,
            })?;
            if one_based == 0 || one_based > candidates.len() {
                return Err(IpDetectError {
                    message: format!(
                        "ipv6_match '{}' out of range (interface {} has {} valid IPv6 addrs)",
                        ipv6_match,
                        device,
                        candidates.len()
                    ),
                    fatal: false,
                });
            }
            return match candidates[one_based - 1].ip {
                IpAddr::V6(v6) => Ok(v6),
                IpAddr::V4(_) => unreachable!(),
            };
        }

        let matched = candidates.into_iter().find(|a| match a.ip {
            IpAddr::V6(v6) => ipv6_matches_rule(&v6.to_string(), &rule),
            IpAddr::V4(_) => false,
        });

        return match matched {
            Some(a) => match a.ip {
                IpAddr::V6(v6) => Ok(v6),
                IpAddr::V4(_) => unreachable!(),
            },
            None => Err(IpDetectError {
                message: format!(
                    "no global unicast IPv6 on interface {} matched rule '{}'",
                    device, ipv6_match
                ),
                fatal: false,
            }),
        };
    }

    match candidates[0].ip {
        IpAddr::V6(v6) => Ok(v6),
        IpAddr::V4(_) => unreachable!(),
    }
}

fn ipv6_matches_rule(ip_str: &str, rule_lower: &str) -> bool {
    if let Some(p) = rule_lower.strip_prefix("prefix:") {
        return ip_str.starts_with(p);
    }
    if let Some(s) = rule_lower.strip_prefix("suffix:") {
        return ip_str.ends_with(s);
    }
    if rule_lower.contains('*') {
        return wildcard_match(rule_lower, ip_str);
    }
    if rule_lower.starts_with(':') {
        return ip_str.ends_with(rule_lower);
    }
    if rule_lower.ends_with(':') {
        return ip_str.starts_with(rule_lower);
    }
    ip_str.contains(rule_lower)
}

fn wildcard_match(pattern: &str, text: &str) -> bool {
    let parts: Vec<&str> = pattern.split('*').collect();
    if parts.len() == 1 {
        return text == pattern;
    }
    let mut rest = text;
    if !parts[0].is_empty() {
        let Some(after) = rest.strip_prefix(parts[0]) else {
            return false;
        };
        rest = after;
    }
    let last = parts[parts.len() - 1];
    if !last.is_empty() {
        let Some(before) = rest.strip_suffix(last) else {
            return false;
        };
        rest = before;
    }
    for mid in &parts[1..parts.len() - 1] {
        if mid.is_empty() {
            continue;
        }
        let Some(pos) = rest.find(mid) else {
            return false;
        };
        rest = &rest[pos + mid.len()..];
    }
    true
}

fn parse_and_validate_ip(
    raw: &str,
    record_type: RecordType,
    source: &str,
) -> Result<IpAddr, String> {
    let trimmed = raw.trim();
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v4) if record_type == RecordType::A => {
                if is_public_ipv4(v4) {
                    Ok(IpAddr::V4(v4))
                } else {
                    Err(format!("{}: non-public IPv4 {}", source, v4))
                }
            }
            IpAddr::V6(v6) if record_type == RecordType::AAAA => {
                if is_global_unicast_ipv6(v6) {
                    Ok(IpAddr::V6(v6))
                } else {
                    Err(format!("{}: non-global IPv6 {}", source, v6))
                }
            }
            other => Err(format!(
                "{}: family mismatch (got {}, expected {})",
                source,
                other,
                record_type.as_str()
            )),
        };
    }

    extract_public_ip_from_text(trimmed, record_type, source)
}

fn extract_public_ip_from_text(
    text: &str,
    record_type: RecordType,
    source: &str,
) -> Result<IpAddr, String> {
    let bytes = text.as_bytes();
    let mut i = 0usize;
    let mut last_rejected: Option<String> = None;

    match record_type {
        RecordType::A => {
            while i < bytes.len() {
                if bytes[i].is_ascii_digit() {
                    let start = i;
                    while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
                        i += 1;
                    }
                    let token = text[start..i].trim_matches('.');
                    if token.bytes().filter(|&b| b == b'.').count() == 3
                        && let Ok(v4) = token.parse::<Ipv4Addr>()
                    {
                        if is_public_ipv4(v4) {
                            return Ok(IpAddr::V4(v4));
                        }
                        last_rejected = Some(format!("{}: non-public IPv4 {}", source, v4));
                    }
                } else {
                    i += 1;
                }
            }
        }
        RecordType::AAAA => {
            while i < bytes.len() {
                if bytes[i].is_ascii_hexdigit() || bytes[i] == b':' {
                    let start = i;
                    while i < bytes.len()
                        && (bytes[i].is_ascii_hexdigit() || bytes[i] == b':' || bytes[i] == b'.')
                    {
                        i += 1;
                    }
                    let mut token = text[start..i].trim_matches('.');
                    // If the run started mid-identifier (e.g. "IPv6:240e:..."), drop the word's trailing hex prefix.
                    if start > 0
                        && bytes[start - 1].is_ascii_alphanumeric()
                        && let Some(colon_pos) = token.find(':')
                    {
                        token = &token[colon_pos + 1..];
                    }
                    if token.starts_with(':') && !token.starts_with("::") {
                        token = &token[1..];
                    }
                    if token.ends_with(':') && !token.ends_with("::") {
                        token = &token[..token.len() - 1];
                    }
                    if token.bytes().filter(|&b| b == b':').count() >= 2
                        && let Ok(v6) = token.parse::<Ipv6Addr>()
                    {
                        if is_global_unicast_ipv6(v6) {
                            return Ok(IpAddr::V6(v6));
                        }
                        last_rejected = Some(format!("{}: non-global IPv6 {}", source, v6));
                    }
                } else {
                    i += 1;
                }
            }
        }
    }

    Err(last_rejected.unwrap_or_else(|| format!("{}: invalid ip response", source)))
}

pub fn detect_ip_via_cmd(
    cmd: &str,
    record_type: RecordType,
    timeout_sec: u64,
) -> Result<IpAddr, IpDetectError> {
    if cmd.trim().is_empty() {
        return Err(IpDetectError {
            message: "ip_source is cmd but ip_cmd is empty".to_string(),
            fatal: true,
        });
    }

    let mut child = Command::new("/bin/sh")
        .arg("-c")
        .arg(cmd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| IpDetectError {
            message: format!("failed to spawn ip_cmd: {}", e),
            fatal: false,
        })?;

    let mut stdout = child.stdout.take();
    if let Some(ref s) = stdout {
        let fd = s.as_raw_fd();
        unsafe {
            let flags = libc::fcntl(fd, libc::F_GETFL);
            if flags >= 0 {
                let _ = libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
            }
        }
    }

    let mut captured = Vec::with_capacity(256);
    let mut drain_buf = [0u8; 1024];
    let mut drain_stdout = |s: &mut Option<std::process::ChildStdout>, out: &mut Vec<u8>| {
        if let Some(pipe) = s.as_mut() {
            loop {
                match pipe.read(&mut drain_buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        if out.len() < 4096 {
                            let take = n.min(4096 - out.len());
                            out.extend_from_slice(&drain_buf[..take]);
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(_) => break,
                }
            }
        }
    };

    let deadline = Instant::now() + Duration::from_secs(timeout_sec.max(1));
    let exit_status = loop {
        drain_stdout(&mut stdout, &mut captured);
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(IpDetectError {
                        message: format!("ip_cmd timed out after {}s", timeout_sec.max(1)),
                        fatal: false,
                    });
                }
                std::thread::sleep(Duration::from_millis(15));
            }
            Err(e) => {
                let _ = child.kill();
                return Err(IpDetectError {
                    message: format!("ip_cmd wait failed: {}", e),
                    fatal: false,
                });
            }
        }
    };

    drain_stdout(&mut stdout, &mut captured);

    if !exit_status.success() {
        return Err(IpDetectError {
            message: format!("ip_cmd exited with status {}", exit_status),
            fatal: false,
        });
    }

    let out = String::from_utf8_lossy(&captured);
    let first_line = out.lines().find(|l| !l.trim().is_empty()).unwrap_or("");
    parse_and_validate_ip(first_line, record_type, "ip_cmd").map_err(|message| IpDetectError {
        message,
        fatal: false,
    })
}

pub fn detect_ip_via_urls(
    http: &dyn HttpClient,
    urls: &[String],
    record_type: RecordType,
    timeout_sec: u64,
) -> Result<(IpAddr, String), IpDetectError> {
    detect_ip_via_urls_sticky(http, urls, record_type, timeout_sec, true, None)
}

pub fn detect_ip_via_urls_sticky(
    http: &dyn HttpClient,
    urls: &[String],
    record_type: RecordType,
    timeout_sec: u64,
    force_family: bool,
    last_good_idx: Option<&AtomicUsize>,
) -> Result<(IpAddr, String), IpDetectError> {
    if urls.is_empty() {
        return Err(IpDetectError {
            message: format!("no probe urls configured for {}", record_type.as_str()),
            fatal: true,
        });
    }

    let ip_family = if !force_family {
        HttpIpFamily::Any
    } else {
        match record_type {
            RecordType::A => HttpIpFamily::V4Only,
            RecordType::AAAA => HttpIpFamily::V6Only,
        }
    };

    let len = urls.len();
    let start = last_good_idx
        .map(|idx| idx.load(Ordering::Relaxed) % len)
        .unwrap_or(0);

    let mut errors = Vec::new();
    for offset in 0..len {
        let actual_idx = (start + offset) % len;
        let url = &urls[actual_idx];
        let req = HttpRequest {
            method: HttpMethod::Get,
            url: url.clone(),
            headers: vec![("User-Agent".to_string(), "rddns/1.0".to_string())],
            body: None,
            timeout_sec,
            ip_family,
        };
        match http.execute(&req) {
            Ok(resp) if (200..300).contains(&resp.status) => {
                let text = resp.body_text();
                match parse_and_validate_ip(&text, record_type, url) {
                    Ok(ip) => {
                        if let Some(idx) = last_good_idx {
                            idx.store(actual_idx, Ordering::Relaxed);
                        }
                        return Ok((ip, url.clone()));
                    }
                    Err(err) => errors.push(err),
                }
            }
            Ok(resp) => {
                errors.push(format!("{}: HTTP {}", url, resp.status));
            }
            Err(e) => {
                errors.push(format!("{}: {}", url, e));
            }
        }
    }

    Err(IpDetectError {
        message: format!("all IP probe urls failed: {}", errors.join("; ")),
        fatal: false,
    })
}

pub fn detect_record_ip(
    rec: &RecordConfig,
    ip4_urls: &[String],
    ip6_urls: &[String],
    http_timeout: u64,
    net: &dyn NetMonitor,
    http: &dyn HttpClient,
) -> Result<(IpAddr, String), IpDetectError> {
    detect_record_ip_with_options(
        rec,
        ip4_urls,
        ip6_urls,
        true,
        true,
        http_timeout,
        net,
        http,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn detect_record_ip_with_options(
    rec: &RecordConfig,
    ip4_urls: &[String],
    ip6_urls: &[String],
    ip4_force_v4: bool,
    ip6_force_v6: bool,
    http_timeout: u64,
    net: &dyn NetMonitor,
    http: &dyn HttpClient,
    last_good_idx: Option<&AtomicUsize>,
) -> Result<(IpAddr, String), IpDetectError> {
    let (urls, force_family) = match rec.record_type {
        RecordType::A => (ip4_urls, ip4_force_v4),
        RecordType::AAAA => (ip6_urls, ip6_force_v6),
    };

    match rec.ip_source {
        IpSource::Interface => {
            if rec.device.trim().is_empty() {
                if rec.fallback_to_url && !urls.is_empty() {
                    let (ip, url) = detect_ip_via_urls_sticky(
                        http,
                        urls,
                        rec.record_type,
                        http_timeout,
                        force_family,
                        last_good_idx,
                    )?;
                    return Ok((ip, format!("fallback via {}", url)));
                }
                return Err(IpDetectError {
                    message: "ip_source is interface but device is empty".to_string(),
                    fatal: true,
                });
            }
            let iface_res = net
                .get_addrs(&rec.device)
                .map_err(|e| IpDetectError {
                    message: format!("failed to read interface {}: {}", rec.device, e),
                    fatal: false,
                })
                .and_then(|addrs| match rec.record_type {
                    RecordType::A => {
                        let ip = select_ipv4_from_addrs(&addrs, &rec.device)?;
                        Ok((IpAddr::V4(ip), format!("via {}", rec.device)))
                    }
                    RecordType::AAAA => {
                        let ip = select_ipv6_from_addrs_filtered(
                            &addrs,
                            &rec.device,
                            rec.prefer_eui64,
                            &rec.ipv6_match,
                        )?;
                        Ok((IpAddr::V6(ip), format!("via {}", rec.device)))
                    }
                });

            match iface_res {
                Ok(res) => Ok(res),
                Err(iface_err) if rec.fallback_to_url && !urls.is_empty() => {
                    match detect_ip_via_urls_sticky(
                        http,
                        urls,
                        rec.record_type,
                        http_timeout,
                        force_family,
                        last_good_idx,
                    ) {
                        Ok((ip, url)) => Ok((ip, format!("fallback via {}", url))),
                        Err(url_err) => Err(IpDetectError {
                            message: format!(
                                "interface failed ({}); url fallback failed ({})",
                                iface_err.message, url_err.message
                            ),
                            fatal: false,
                        }),
                    }
                }
                Err(err) => Err(err),
            }
        }
        IpSource::Cmd => match detect_ip_via_cmd(&rec.ip_cmd, rec.record_type, http_timeout) {
            Ok(ip) => Ok((ip, "via cmd".to_string())),
            Err(cmd_err) if !cmd_err.fatal && rec.fallback_to_url && !urls.is_empty() => {
                match detect_ip_via_urls_sticky(
                    http,
                    urls,
                    rec.record_type,
                    http_timeout,
                    force_family,
                    last_good_idx,
                ) {
                    Ok((ip, url)) => Ok((ip, format!("fallback via {}", url))),
                    Err(url_err) => Err(IpDetectError {
                        message: format!(
                            "cmd failed ({}); url fallback failed ({})",
                            cmd_err.message, url_err.message
                        ),
                        fatal: false,
                    }),
                }
            }
            Err(err) => Err(err),
        },
        IpSource::Url => {
            let (ip, url) = detect_ip_via_urls_sticky(
                http,
                urls,
                rec.record_type,
                http_timeout,
                force_family,
                last_good_idx,
            )?;
            Ok((ip, format!("via {}", url)))
        }
        IpSource::Neighbor => {
            if rec.record_type != RecordType::AAAA {
                return Err(IpDetectError {
                    message: "ip_source 'neighbor' only supports AAAA records".to_string(),
                    fatal: true,
                });
            }
            let mac = parse_mac(&rec.neighbor_mac).map_err(|message| IpDetectError {
                message,
                fatal: true,
            })?;
            let dev_filter = (!rec.device.trim().is_empty()).then_some(rec.device.trim());
            let neighbors = net.get_neighbors(dev_filter).map_err(|e| IpDetectError {
                message: format!("failed to read neighbor table: {}", e),
                fatal: false,
            })?;
            let (ip, src) =
                select_ipv6_from_neighbors(&neighbors, mac, rec.prefer_eui64, &rec.ipv6_match)?;
            Ok((IpAddr::V6(ip), src))
        }
        IpSource::Ipv6Prefix => {
            if rec.record_type != RecordType::AAAA {
                return Err(IpDetectError {
                    message: "ip_source 'ipv6_prefix' only supports AAAA records".to_string(),
                    fatal: true,
                });
            }
            if rec.device.trim().is_empty() {
                return Err(IpDetectError {
                    message: "ip_source 'ipv6_prefix' requires device".to_string(),
                    fatal: true,
                });
            }
            let suffix_bits =
                parse_ipv6_suffix(&rec.ipv6_suffix).map_err(|message| IpDetectError {
                    message,
                    fatal: true,
                })?;
            let addrs = net.get_addrs(&rec.device).map_err(|e| IpDetectError {
                message: format!("failed to read interface {}: {}", rec.device, e),
                fatal: false,
            })?;
            let prefix_ip = select_ipv6_from_addrs_filtered(
                &addrs,
                &rec.device,
                rec.prefer_eui64,
                &rec.ipv6_match,
            )?;
            let detected_plen = addrs
                .iter()
                .find(|a| a.ip == IpAddr::V6(prefix_ip))
                .map(|a| a.prefix_len)
                .unwrap_or(64);
            let effective_plen = if rec.ipv6_prefix_len > 0 {
                rec.ipv6_prefix_len
            } else if detected_plen > 0 && detected_plen < 128 {
                detected_plen
            } else {
                64
            };
            let composed = compose_ipv6_from_prefix(prefix_ip, effective_plen, suffix_bits);
            if !is_global_unicast_ipv6(composed) {
                return Err(IpDetectError {
                    message: format!("composed IPv6 {} is not global unicast", composed),
                    fatal: false,
                });
            }
            Ok((
                IpAddr::V6(composed),
                format!("via prefix {}/{} + suffix", rec.device, effective_plen),
            ))
        }
    }
}
