use crate::config::RecordType;
use crate::core::traits::DnsResolver;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicU16, AtomicUsize, Ordering};
use std::time::Duration;

const FALLBACK_SERVERS: &[&str] = &["223.5.5.5:53", "119.29.29.29:53", "1.1.1.1:53"];
static TX_ID: AtomicU16 = AtomicU16::new(0x1234);

pub struct UdpDnsResolver {
    servers: Vec<SocketAddr>,
    timeout: Duration,
    last_good_idx: AtomicUsize,
}

impl UdpDnsResolver {
    /// Builds a lightweight RFC 1035 UDP DNS resolver.
    /// Priority: system `/etc/resolv.conf` (or explicit `configured_servers` if provided)
    /// followed by built-in public fallback resolvers.
    pub fn new(configured_servers: &[String], timeout_sec: u64) -> Self {
        let mut servers = Vec::new();

        for raw in configured_servers {
            if let Some(addr) = parse_dns_server(raw)
                && !servers.contains(&addr)
            {
                servers.push(addr);
            }
        }

        if servers.is_empty() {
            for addr in read_system_resolv_conf() {
                if !servers.contains(&addr) {
                    servers.push(addr);
                }
            }
        }

        for raw in FALLBACK_SERVERS {
            if let Ok(addr) = raw.parse::<SocketAddr>()
                && !servers.contains(&addr)
            {
                servers.push(addr);
            }
        }

        Self {
            servers,
            timeout: Duration::from_secs(timeout_sec.max(1)),
            last_good_idx: AtomicUsize::new(0),
        }
    }

    pub fn servers(&self) -> &[SocketAddr] {
        &self.servers
    }
}

fn parse_dns_server(raw: &str) -> Option<SocketAddr> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Ok(sock) = s.parse::<SocketAddr>() {
        return Some(sock);
    }
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Some(SocketAddr::new(ip, 53));
    }
    None
}

fn read_system_resolv_conf() -> Vec<SocketAddr> {
    let Ok(content) = fs::read_to_string("/etc/resolv.conf") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        if parts.next() == Some("nameserver")
            && let Some(host) = parts.next()
        {
            // Strip IPv6 zone index if present (e.g. fe80::1%eth0)
            let clean = host.split('%').next().unwrap_or(host);
            if let Some(addr) = parse_dns_server(clean)
                && !out.contains(&addr)
            {
                out.push(addr);
            }
        }
    }
    out
}

impl DnsResolver for UdpDnsResolver {
    fn resolve(&self, domain: &str, record_type: RecordType) -> Result<Vec<IpAddr>, String> {
        let tx_id = TX_ID.fetch_add(1, Ordering::Relaxed);
        let qtype = match record_type {
            RecordType::A => 1u16,
            RecordType::AAAA => 28u16,
        };
        let query = build_dns_query(tx_id, domain, qtype)?;
        let mut last_err = String::from("no dns servers available");
        let len = self.servers.len();
        if len == 0 {
            return Err(last_err);
        }
        let start = self.last_good_idx.load(Ordering::Relaxed) % len;

        for offset in 0..len {
            let idx = (start + offset) % len;
            let server = self.servers[idx];
            let bind_addr = match server {
                SocketAddr::V4(_) => "0.0.0.0:0",
                SocketAddr::V6(_) => "[::]:0",
            };
            let sock = match UdpSocket::bind(bind_addr) {
                Ok(s) => s,
                Err(e) => {
                    last_err = format!("dns socket bind failed: {}", e);
                    continue;
                }
            };
            let _ = sock.set_read_timeout(Some(self.timeout));
            let _ = sock.set_write_timeout(Some(self.timeout));

            if let Err(e) = sock.send_to(&query, server) {
                last_err = format!("dns send to {} failed: {}", server, e);
                continue;
            }

            let mut buf = [0u8; 1024];
            let n = match sock.recv(&mut buf) {
                Ok(n) => n,
                Err(e) => {
                    last_err = format!("dns recv from {} failed: {}", server, e);
                    continue;
                }
            };

            match parse_dns_response(&buf[..n], tx_id, qtype) {
                Ok(ips) => {
                    self.last_good_idx.store(idx, Ordering::Relaxed);
                    return Ok(ips);
                }
                Err(e) => {
                    last_err = format!("dns parse from {} failed: {}", server, e);
                }
            }
        }

        Err(last_err)
    }
}

pub fn build_dns_query(tx_id: u16, domain: &str, qtype: u16) -> Result<Vec<u8>, String> {
    let clean = domain.trim().trim_end_matches('.');
    if clean.is_empty() {
        return Err("empty domain".to_string());
    }
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&tx_id.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // Standard query, RD=1
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT=0
    pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0

    for label in clean.split('.') {
        let bytes = label.as_bytes();
        if bytes.is_empty() || bytes.len() > 63 {
            return Err(format!("invalid dns label '{}' in '{}'", label, domain));
        }
        pkt.push(bytes.len() as u8);
        pkt.extend_from_slice(bytes);
    }
    pkt.push(0); // root terminator
    pkt.extend_from_slice(&qtype.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QCLASS=IN
    Ok(pkt)
}

pub fn parse_dns_response(
    pkt: &[u8],
    expected_tx_id: u16,
    qtype: u16,
) -> Result<Vec<IpAddr>, String> {
    if pkt.len() < 12 {
        return Err("dns packet too short".to_string());
    }
    let tx_id = u16::from_be_bytes([pkt[0], pkt[1]]);
    if tx_id != expected_tx_id {
        return Err("dns transaction id mismatch".to_string());
    }
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    if (flags & 0x8000) == 0 {
        return Err("dns packet is not a response".to_string());
    }
    let rcode = flags & 0x000f;
    if rcode == 3 {
        // NXDOMAIN -> empty result
        return Ok(Vec::new());
    }
    if rcode != 0 {
        return Err(format!("dns error rcode={}", rcode));
    }

    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;

    let mut pos = 12usize;
    for _ in 0..qdcount {
        pos = skip_dns_name(pkt, pos)?;
        if pos + 4 > pkt.len() {
            return Err("truncated dns question".to_string());
        }
        pos += 4;
    }

    let mut ips = Vec::new();
    for _ in 0..ancount {
        pos = skip_dns_name(pkt, pos)?;
        if pos + 10 > pkt.len() {
            return Err("truncated dns answer header".to_string());
        }
        let rtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
        let rclass = u16::from_be_bytes([pkt[pos + 2], pkt[pos + 3]]);
        let rdlength = u16::from_be_bytes([pkt[pos + 8], pkt[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlength > pkt.len() {
            return Err("truncated dns rdata".to_string());
        }
        if rclass == 1 && rtype == qtype {
            if qtype == 1 && rdlength == 4 {
                let ip = Ipv4Addr::new(pkt[pos], pkt[pos + 1], pkt[pos + 2], pkt[pos + 3]);
                ips.push(IpAddr::V4(ip));
            } else if qtype == 28 && rdlength == 16 {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&pkt[pos..pos + 16]);
                ips.push(IpAddr::V6(Ipv6Addr::from(octets)));
            }
        }
        pos += rdlength;
    }

    Ok(ips)
}

fn skip_dns_name(pkt: &[u8], mut pos: usize) -> Result<usize, String> {
    let mut jumps = 0;
    loop {
        if pos >= pkt.len() {
            return Err("dns name out of bounds".to_string());
        }
        let len = pkt[pos];
        if len == 0 {
            return Ok(pos + 1);
        }
        if (len & 0xc0) == 0xc0 {
            if pos + 2 > pkt.len() {
                return Err("truncated dns compression pointer".to_string());
            }
            return Ok(pos + 2);
        }
        if (len & 0xc0) != 0 {
            return Err("invalid dns label prefix".to_string());
        }
        pos += 1 + (len as usize);
        jumps += 1;
        if jumps > 128 {
            return Err("dns name too deep".to_string());
        }
    }
}
