use crate::config::{IpSource, RecordConfig, RecordType};
use crate::core::traits::{HttpClient, HttpMethod, HttpRequest, InterfaceAddr, NetMonitor};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicUsize, Ordering};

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

    match candidates[0].ip {
        IpAddr::V6(v6) => Ok(v6),
        IpAddr::V4(_) => unreachable!(),
    }
}

pub fn detect_ip_via_urls(
    http: &dyn HttpClient,
    urls: &[String],
    record_type: RecordType,
    timeout_sec: u64,
) -> Result<(IpAddr, String), IpDetectError> {
    detect_ip_via_urls_sticky(http, urls, record_type, timeout_sec, None)
}

pub fn detect_ip_via_urls_sticky(
    http: &dyn HttpClient,
    urls: &[String],
    record_type: RecordType,
    timeout_sec: u64,
    last_good_idx: Option<&AtomicUsize>,
) -> Result<(IpAddr, String), IpDetectError> {
    if urls.is_empty() {
        return Err(IpDetectError {
            message: format!("no probe urls configured for {}", record_type.as_str()),
            fatal: true,
        });
    }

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
        };
        match http.execute(&req) {
            Ok(resp) if (200..300).contains(&resp.status) => {
                let text = resp.body_text();
                let trimmed = text.trim();
                match trimmed.parse::<IpAddr>() {
                    Ok(IpAddr::V4(v4)) if record_type == RecordType::A => {
                        if is_public_ipv4(v4) {
                            if let Some(idx) = last_good_idx {
                                idx.store(actual_idx, Ordering::Relaxed);
                            }
                            return Ok((IpAddr::V4(v4), url.clone()));
                        }
                        errors.push(format!("{}: non-public IPv4 {}", url, v4));
                    }
                    Ok(IpAddr::V6(v6)) if record_type == RecordType::AAAA => {
                        if is_global_unicast_ipv6(v6) {
                            if let Some(idx) = last_good_idx {
                                idx.store(actual_idx, Ordering::Relaxed);
                            }
                            return Ok((IpAddr::V6(v6), url.clone()));
                        }
                        errors.push(format!("{}: non-global IPv6 {}", url, v6));
                    }
                    Ok(other) => {
                        errors.push(format!(
                            "{}: family mismatch (got {}, expected {})",
                            url,
                            other,
                            record_type.as_str()
                        ));
                    }
                    Err(_) => {
                        errors.push(format!("{}: invalid ip response", url));
                    }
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
    detect_record_ip_with_sticky(rec, ip4_urls, ip6_urls, http_timeout, net, http, None)
}

pub fn detect_record_ip_with_sticky(
    rec: &RecordConfig,
    ip4_urls: &[String],
    ip6_urls: &[String],
    http_timeout: u64,
    net: &dyn NetMonitor,
    http: &dyn HttpClient,
    last_good_idx: Option<&AtomicUsize>,
) -> Result<(IpAddr, String), IpDetectError> {
    let urls = match rec.record_type {
        RecordType::A => ip4_urls,
        RecordType::AAAA => ip6_urls,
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
                        let ip = select_ipv6_from_addrs(&addrs, &rec.device, rec.prefer_eui64)?;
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
        IpSource::Url => {
            let (ip, url) = detect_ip_via_urls_sticky(
                http,
                urls,
                rec.record_type,
                http_timeout,
                last_good_idx,
            )?;
            Ok((ip, format!("via {}", url)))
        }
    }
}
