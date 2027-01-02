use rddns::config::RecordType;
use rddns::core::ip::{
    detect_ip_via_urls, is_global_unicast_ipv6, is_public_ipv4, select_ipv4_from_addrs,
    select_ipv6_from_addrs,
};
use rddns::core::traits::{HttpClient, HttpError, HttpRequest, HttpResponse, InterfaceAddr};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Mutex;

struct MockUrlHttp {
    responses: Mutex<Vec<Result<HttpResponse, HttpError>>>,
    seen_urls: Mutex<Vec<String>>,
}

impl MockUrlHttp {
    fn new(responses: Vec<Result<HttpResponse, HttpError>>) -> Self {
        Self {
            responses: Mutex::new(responses),
            seen_urls: Mutex::new(Vec::new()),
        }
    }
}

impl HttpClient for MockUrlHttp {
    fn execute(&self, req: &HttpRequest) -> Result<HttpResponse, HttpError> {
        self.seen_urls.lock().unwrap().push(req.url.clone());
        self.responses.lock().unwrap().remove(0)
    }
}

#[test]
fn ipv4_private_and_cgnat_rejected() {
    let blocked = [
        "10.0.0.1",
        "172.16.0.1",
        "172.31.255.254",
        "192.168.1.1",
        "100.64.0.1",
        "100.127.255.254",
        "127.0.0.1",
        "169.254.1.1",
        "0.0.0.0",
        "224.0.0.1",
    ];
    for s in blocked {
        let ip: Ipv4Addr = s.parse().unwrap();
        assert!(!is_public_ipv4(ip), "{} should be rejected", s);
    }

    let allowed = [
        "1.1.1.1",
        "100.63.255.255",
        "100.128.0.1",
        "172.32.0.1",
        "203.0.113.10",
    ];
    for s in allowed {
        let ip: Ipv4Addr = s.parse().unwrap();
        assert!(is_public_ipv4(ip), "{} should be accepted", s);
    }

    let addrs = vec![InterfaceAddr {
        ip: IpAddr::V4("100.64.10.2".parse().unwrap()),
        prefix_len: 32,
        preferred_lft: u32::MAX,
        valid_lft: u32::MAX,
        is_temporary: false,
        is_deprecated: false,
    }];
    let err = select_ipv4_from_addrs(&addrs, "pppoe-wan").unwrap_err();
    assert!(err.message.contains("switch ip_source to url"));
}

#[test]
fn ipv6_filtering_and_eui64_preference() {
    assert!(!is_global_unicast_ipv6("fe80::1".parse().unwrap()));
    assert!(!is_global_unicast_ipv6("fc00::1".parse().unwrap()));
    assert!(!is_global_unicast_ipv6("fd12:3456::1".parse().unwrap()));
    assert!(!is_global_unicast_ipv6("::1".parse().unwrap()));
    assert!(is_global_unicast_ipv6("240e:3b0::1".parse().unwrap()));

    let addrs = vec![
        // Link-local -> ignored
        InterfaceAddr {
            ip: IpAddr::V6("fe80::1".parse().unwrap()),
            prefix_len: 64,
            preferred_lft: u32::MAX,
            valid_lft: u32::MAX,
            is_temporary: false,
            is_deprecated: false,
        },
        // ULA -> ignored
        InterfaceAddr {
            ip: IpAddr::V6("fd00::1".parse().unwrap()),
            prefix_len: 64,
            preferred_lft: 3600,
            valid_lft: 7200,
            is_temporary: false,
            is_deprecated: false,
        },
        // Deprecated global -> ignored
        InterfaceAddr {
            ip: IpAddr::V6("240e:3b0::dead".parse().unwrap()),
            prefix_len: 64,
            preferred_lft: 0,
            valid_lft: 99999,
            is_temporary: false,
            is_deprecated: true,
        },
        // Temporary global with longer valid_lft
        InterfaceAddr {
            ip: IpAddr::V6("240e:3b0::cafe".parse().unwrap()),
            prefix_len: 64,
            preferred_lft: 3600,
            valid_lft: 86400,
            is_temporary: true,
            is_deprecated: false,
        },
        // Stable EUI-64 global with shorter valid_lft
        InterfaceAddr {
            ip: IpAddr::V6("240e:3b0::1111".parse().unwrap()),
            prefix_len: 64,
            preferred_lft: 1800,
            valid_lft: 7200,
            is_temporary: false,
            is_deprecated: false,
        },
        // Stable EUI-64 global with longest valid_lft among stable
        InterfaceAddr {
            ip: IpAddr::V6("240e:3b0::2222".parse().unwrap()),
            prefix_len: 64,
            preferred_lft: 1800,
            valid_lft: 14400,
            is_temporary: false,
            is_deprecated: false,
        },
    ];

    // prefer_eui64 = true -> skips temporary, picks longest-lived stable
    let chosen_stable = select_ipv6_from_addrs(&addrs, "eth0", true).unwrap();
    assert_eq!(chosen_stable, "240e:3b0::2222".parse::<Ipv6Addr>().unwrap());

    // prefer_eui64 = false -> picks longest-lived valid global (temp has 86400)
    let chosen_any = select_ipv6_from_addrs(&addrs, "eth0", false).unwrap();
    assert_eq!(chosen_any, "240e:3b0::cafe".parse::<Ipv6Addr>().unwrap());
}

#[test]
fn url_probe_short_circuits_and_validates_family() {
    let http = MockUrlHttp::new(vec![
        // First URL returns IPv6 for an A record -> mismatch, try next
        Ok(HttpResponse {
            status: 200,
            headers: vec![],
            body: b"240e:3b0::1\n".to_vec(),
        }),
        // Second URL returns valid public IPv4 -> short-circuit, third URL never called
        Ok(HttpResponse {
            status: 200,
            headers: vec![],
            body: b"  203.0.113.42 \r\n".to_vec(),
        }),
    ]);

    let urls = vec![
        "https://bad-family.example".to_string(),
        "https://4.ipw.cn".to_string(),
        "https://should-not-be-called.example".to_string(),
    ];

    let (ip, src) = detect_ip_via_urls(&http, &urls, RecordType::A, 5).unwrap();
    assert_eq!(ip, "203.0.113.42".parse::<IpAddr>().unwrap());
    assert_eq!(src, "https://4.ipw.cn");
    assert_eq!(http.seen_urls.lock().unwrap().len(), 2);
}

#[test]
fn interface_private_ip_falls_back_to_url_when_enabled() {
    use rddns::config::{Credentials, IpSource, RecordConfig};
    use rddns::core::ip::detect_record_ip;
    use rddns::core::traits::{NetEvent, NetMonitor};
    use std::time::Duration;

    struct PrivateNet;
    impl NetMonitor for PrivateNet {
        fn get_addrs(&self, _device: &str) -> Result<Vec<InterfaceAddr>, String> {
            Ok(vec![InterfaceAddr {
                ip: IpAddr::V4("192.168.10.131".parse().unwrap()),
                prefix_len: 24,
                preferred_lft: u32::MAX,
                valid_lft: u32::MAX,
                is_temporary: false,
                is_deprecated: false,
            }])
        }
        fn poll_events(&self, _timeout: Duration) -> Result<Vec<NetEvent>, String> {
            Ok(Vec::new())
        }
    }

    let rec = RecordConfig {
        id: "r1".to_string(),
        enabled: true,
        provider: "cloudflare".to_string(),
        domain: "home.example.com".to_string(),
        record_type: RecordType::A,
        ip_source: IpSource::Interface,
        device: "eth0".to_string(),
        fallback_to_url: true,
        credentials: Credentials::default(),
        ..RecordConfig::default()
    };
    let http = MockUrlHttp::new(vec![
        Err(HttpError::Timeout("primary timed out".to_string())),
        Ok(HttpResponse {
            status: 200,
            headers: vec![],
            body: b"203.0.113.88\n".to_vec(),
        }),
    ]);
    let urls = vec![
        "https://4.ipw.cn".to_string(),
        "https://api4.ipify.org".to_string(),
    ];

    let (ip, src) = detect_record_ip(&rec, &urls, &[], 5, &PrivateNet, &http).unwrap();
    assert_eq!(ip, "203.0.113.88".parse::<IpAddr>().unwrap());
    assert!(src.starts_with("fallback via https://api4.ipify.org"));
}

#[test]
fn url_probe_sticky_prefers_last_good_source() {
    use rddns::core::ip::detect_ip_via_urls_sticky;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let urls = vec![
        "https://a.example".to_string(),
        "https://b.example".to_string(),
        "https://c.example".to_string(),
    ];
    let sticky = AtomicUsize::new(0);

    // Round 1: A times out -> B succeeds -> sticky updates to 1
    let http1 = MockUrlHttp::new(vec![
        Err(HttpError::Timeout("a timed out".to_string())),
        Ok(HttpResponse {
            status: 200,
            headers: vec![],
            body: b"203.0.113.11\n".to_vec(),
        }),
    ]);
    let (ip1, src1) =
        detect_ip_via_urls_sticky(&http1, &urls, RecordType::A, 5, true, Some(&sticky)).unwrap();
    assert_eq!(ip1, "203.0.113.11".parse::<IpAddr>().unwrap());
    assert_eq!(src1, "https://b.example");
    assert_eq!(sticky.load(Ordering::Relaxed), 1);
    assert_eq!(http1.seen_urls.lock().unwrap().len(), 2);

    // Round 2: starts directly at B (index 1) -> 1 single request, skips dead A
    let http2 = MockUrlHttp::new(vec![Ok(HttpResponse {
        status: 200,
        headers: vec![],
        body: b"203.0.113.12\n".to_vec(),
    })]);
    let (ip2, src2) =
        detect_ip_via_urls_sticky(&http2, &urls, RecordType::A, 5, true, Some(&sticky)).unwrap();
    assert_eq!(ip2, "203.0.113.12".parse::<IpAddr>().unwrap());
    assert_eq!(src2, "https://b.example");
    assert_eq!(*http2.seen_urls.lock().unwrap(), vec!["https://b.example"]);

    // Round 3: B fails -> rotates to C (index 2) -> sticky updates to 2
    let http3 = MockUrlHttp::new(vec![
        Err(HttpError::Connection("b down".to_string())),
        Ok(HttpResponse {
            status: 200,
            headers: vec![],
            body: b"203.0.113.13\n".to_vec(),
        }),
    ]);
    let (ip3, src3) =
        detect_ip_via_urls_sticky(&http3, &urls, RecordType::A, 5, true, Some(&sticky)).unwrap();
    assert_eq!(ip3, "203.0.113.13".parse::<IpAddr>().unwrap());
    assert_eq!(src3, "https://c.example");
    assert_eq!(sticky.load(Ordering::Relaxed), 2);
}

#[test]
fn ipv6_match_supports_index_prefix_suffix_and_wildcard() {
    use rddns::core::ip::select_ipv6_from_addrs_filtered;

    let addrs = vec![
        InterfaceAddr {
            ip: IpAddr::V6("240e:3b0:1::100".parse().unwrap()),
            prefix_len: 64,
            preferred_lft: 3600,
            valid_lft: 86400,
            is_temporary: false,
            is_deprecated: false,
        },
        InterfaceAddr {
            ip: IpAddr::V6("2409:8a55:2::200".parse().unwrap()),
            prefix_len: 64,
            preferred_lft: 3600,
            valid_lft: 7200,
            is_temporary: false,
            is_deprecated: false,
        },
    ];

    assert_eq!(
        select_ipv6_from_addrs_filtered(&addrs, "eth0", false, "@1").unwrap(),
        "240e:3b0:1::100".parse::<Ipv6Addr>().unwrap()
    );
    assert_eq!(
        select_ipv6_from_addrs_filtered(&addrs, "eth0", false, "@2").unwrap(),
        "2409:8a55:2::200".parse::<Ipv6Addr>().unwrap()
    );
    assert_eq!(
        select_ipv6_from_addrs_filtered(&addrs, "eth0", false, "2409:").unwrap(),
        "2409:8a55:2::200".parse::<Ipv6Addr>().unwrap()
    );
    assert_eq!(
        select_ipv6_from_addrs_filtered(&addrs, "eth0", false, "::200").unwrap(),
        "2409:8a55:2::200".parse::<Ipv6Addr>().unwrap()
    );
    assert_eq!(
        select_ipv6_from_addrs_filtered(&addrs, "eth0", false, "2409:*:200").unwrap(),
        "2409:8a55:2::200".parse::<Ipv6Addr>().unwrap()
    );
    assert!(select_ipv6_from_addrs_filtered(&addrs, "eth0", false, "@3").is_err());
    assert!(select_ipv6_from_addrs_filtered(&addrs, "eth0", false, "::999").is_err());
}

#[test]
fn cmd_ip_source_and_force_family_flag() {
    use rddns::core::ip::{detect_ip_via_cmd, detect_ip_via_urls_sticky};
    use rddns::core::traits::HttpIpFamily;

    // Valid command returning public IPv4
    let ip = detect_ip_via_cmd("printf '203.0.113.55\\n'", RecordType::A, 3).unwrap();
    assert_eq!(ip, "203.0.113.55".parse::<IpAddr>().unwrap());

    // Verify force_family toggles HttpIpFamily
    struct CaptureFamilyHttp(Mutex<Vec<HttpIpFamily>>);
    impl HttpClient for CaptureFamilyHttp {
        fn execute(&self, req: &HttpRequest) -> Result<HttpResponse, HttpError> {
            self.0.lock().unwrap().push(req.ip_family);
            Ok(HttpResponse {
                status: 200,
                headers: vec![],
                body: b"203.0.113.66\n".to_vec(),
            })
        }
    }

    let cap = CaptureFamilyHttp(Mutex::new(Vec::new()));
    let urls = vec!["https://ip.sb".to_string()];
    detect_ip_via_urls_sticky(&cap, &urls, RecordType::A, 5, true, None).unwrap();
    detect_ip_via_urls_sticky(&cap, &urls, RecordType::A, 5, false, None).unwrap();
    assert_eq!(
        *cap.0.lock().unwrap(),
        vec![HttpIpFamily::V4Only, HttpIpFamily::Any]
    );
}

#[test]
fn cmd_ip_source_handles_large_stdout_without_pipe_deadlock() {
    use rddns::core::ip::detect_ip_via_cmd;

    // Outputs >128KB (exceeds typical 64KB OS pipe buffer); must drain without deadlocking
    let cmd = "printf '203.0.113.77\\n'; head -c 131072 /dev/zero | tr '\\0' 'x'";
    let ip = detect_ip_via_cmd(cmd, RecordType::A, 3).unwrap();
    assert_eq!(ip, "203.0.113.77".parse::<IpAddr>().unwrap());
}

#[test]
fn url_probe_extracts_ip_from_cn_wrapped_text_and_html() {
    // 1. myip4.ipip.net style Chinese text
    let http_ipip = MockUrlHttp::new(vec![Ok(HttpResponse {
        status: 200,
        headers: vec![],
        body: "当前 IP：203.0.113.91  来自于：中国 广东 深圳  电信\n"
            .as_bytes()
            .to_vec(),
    })]);
    let (ip1, _) = detect_ip_via_urls(
        &http_ipip,
        &["https://myip4.ipip.net".to_string()],
        RecordType::A,
        5,
    )
    .unwrap();
    assert_eq!(ip1, "203.0.113.91".parse::<IpAddr>().unwrap());

    // 2. ddns.oray.com/checkip HTML response
    let http_oray = MockUrlHttp::new(vec![Ok(HttpResponse {
        status: 200,
        headers: vec![],
        body: b"<html><head><title>Current IP Check</title></head><body>Current IP Address: 203.0.113.92</body></html>".to_vec(),
    })]);
    let (ip2, _) = detect_ip_via_urls(
        &http_oray,
        &["https://ddns.oray.com/checkip".to_string()],
        RecordType::A,
        5,
    )
    .unwrap();
    assert_eq!(ip2, "203.0.113.92".parse::<IpAddr>().unwrap());

    // 3. Embedded CGNAT IP only must still be rejected
    let http_cgnat = MockUrlHttp::new(vec![Ok(HttpResponse {
        status: 200,
        headers: vec![],
        body: b"Current IP Address: 100.64.12.34".to_vec(),
    })]);
    let err = detect_ip_via_urls(
        &http_cgnat,
        &["https://ddns.oray.com/checkip".to_string()],
        RecordType::A,
        5,
    )
    .unwrap_err();
    assert!(err.message.contains("non-public IPv4 100.64.12.34"));

    // 4. IPv6 embedded in text with leading colon prefix and HTML tag
    let http_v6 = MockUrlHttp::new(vec![Ok(HttpResponse {
        status: 200,
        headers: vec![],
        body: b"<html><body>IPv6:240e:3b0:1234::5678</body></html>".to_vec(),
    })]);
    let (ip6, _) = detect_ip_via_urls(
        &http_v6,
        &["https://speed.neu6.edu.cn/getIP.php".to_string()],
        RecordType::AAAA,
        5,
    )
    .unwrap();
    assert_eq!(ip6, "240e:3b0:1234::5678".parse::<IpAddr>().unwrap());
}

#[test]
fn ipv6_prefix_composition_and_eui64_suffix() {
    use rddns::config::{IpSource, RecordConfig};
    use rddns::core::ip::{
        compose_ipv6_from_prefix, detect_record_ip, mac_to_eui64_interface_id, parse_ipv6_suffix,
        parse_mac,
    };
    use rddns::core::traits::{NetEvent, NetMonitor};
    use std::time::Duration;

    let mac = parse_mac("00:11:22:33:44:55").unwrap();
    assert_eq!(mac, [0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
    assert_eq!(
        parse_mac("AA-BB-CC-DD-EE-FF").unwrap(),
        [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]
    );
    assert!(parse_mac("invalid-mac").is_err());

    // RFC 4291: flip bit 0x02 of first octet (0x00 -> 0x02) and insert ff:fe
    let iid = mac_to_eui64_interface_id(mac);
    assert_eq!(iid, 0x0211_22ff_fe33_4455);

    let prefix: Ipv6Addr = "240e:3bb:3016:38e0::1".parse().unwrap();
    // /64 + ::10:2
    let s1 = parse_ipv6_suffix("::10:2").unwrap();
    assert_eq!(
        compose_ipv6_from_prefix(prefix, 64, s1),
        "240e:3bb:3016:38e0::10:2".parse::<Ipv6Addr>().unwrap()
    );
    // /60 + ::5:0:0:0:80 (subnet 5, host 80)
    let s2 = parse_ipv6_suffix("::5:0:0:0:80").unwrap();
    assert_eq!(
        compose_ipv6_from_prefix(prefix, 60, s2),
        "240e:3bb:3016:38e5::80".parse::<Ipv6Addr>().unwrap()
    );
    // /64 + eui64:<mac>
    let s3 = parse_ipv6_suffix("eui64:00:11:22:33:44:55").unwrap();
    assert_eq!(
        compose_ipv6_from_prefix(prefix, 64, s3),
        "240e:3bb:3016:38e0:211:22ff:fe33:4455"
            .parse::<Ipv6Addr>()
            .unwrap()
    );

    struct PrefixNet;
    impl NetMonitor for PrefixNet {
        fn get_addrs(&self, _device: &str) -> Result<Vec<InterfaceAddr>, String> {
            Ok(vec![InterfaceAddr {
                ip: IpAddr::V6("240e:3bb:3016:38e0::1".parse().unwrap()),
                prefix_len: 64,
                preferred_lft: 3600,
                valid_lft: 7200,
                is_temporary: false,
                is_deprecated: false,
            }])
        }
        fn poll_events(&self, _timeout: Duration) -> Result<Vec<NetEvent>, String> {
            Ok(Vec::new())
        }
    }

    let rec = RecordConfig {
        id: "nas_v6".to_string(),
        domain: "nas.example.com".to_string(),
        record_type: RecordType::AAAA,
        ip_source: IpSource::Ipv6Prefix,
        device: "br-lan".to_string(),
        ipv6_suffix: "::10:2".to_string(),
        ..RecordConfig::default()
    };
    let http = MockUrlHttp::new(vec![]);
    let (ip, src) = detect_record_ip(&rec, &[], &[], 5, &PrefixNet, &http).unwrap();
    assert_eq!(ip, "240e:3bb:3016:38e0::10:2".parse::<IpAddr>().unwrap());
    assert!(src.contains("br-lan/64"));
}

#[test]
fn neighbor_ipv6_discovery_prefers_eui64_and_reachable_state() {
    use rddns::config::{IpSource, RecordConfig};
    use rddns::core::ip::detect_record_ip;
    use rddns::core::traits::{NeighborEntry, NeighborState, NetEvent, NetMonitor};
    use std::time::Duration;

    struct NeighNet;
    impl NetMonitor for NeighNet {
        fn get_addrs(&self, _device: &str) -> Result<Vec<InterfaceAddr>, String> {
            Ok(Vec::new())
        }
        fn get_neighbors(&self, _device: Option<&str>) -> Result<Vec<NeighborEntry>, String> {
            Ok(vec![
                // Link-local -> ignored
                NeighborEntry {
                    ip: IpAddr::V6("fe80::211:22ff:fe33:4455".parse().unwrap()),
                    mac: [0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
                    device: "br-lan".to_string(),
                    state: NeighborState::Reachable,
                },
                // Other host MAC -> ignored
                NeighborEntry {
                    ip: IpAddr::V6("240e:3bb:3016:38e0::999".parse().unwrap()),
                    mac: [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff],
                    device: "br-lan".to_string(),
                    state: NeighborState::Reachable,
                },
                // Temporary/random global IPv6 (Reachable)
                NeighborEntry {
                    ip: IpAddr::V6("240e:3bb:3016:38e0:abcd:1234:5678:9999".parse().unwrap()),
                    mac: [0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
                    device: "br-lan".to_string(),
                    state: NeighborState::Reachable,
                },
                // Stable EUI-64 global IPv6 (Stale)
                NeighborEntry {
                    ip: IpAddr::V6("240e:3bb:3016:38e0:211:22ff:fe33:4455".parse().unwrap()),
                    mac: [0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
                    device: "br-lan".to_string(),
                    state: NeighborState::Stale,
                },
            ])
        }
        fn poll_events(&self, _timeout: Duration) -> Result<Vec<NetEvent>, String> {
            Ok(Vec::new())
        }
    }

    let http = MockUrlHttp::new(vec![]);
    let rec_eui = RecordConfig {
        id: "nas_neigh".to_string(),
        domain: "nas.example.com".to_string(),
        record_type: RecordType::AAAA,
        ip_source: IpSource::Neighbor,
        device: "br-lan".to_string(),
        neighbor_mac: "00:11:22:33:44:55".to_string(),
        prefer_eui64: true,
        ..RecordConfig::default()
    };
    let (ip1, src1) = detect_record_ip(&rec_eui, &[], &[], 5, &NeighNet, &http).unwrap();
    assert_eq!(
        ip1,
        "240e:3bb:3016:38e0:211:22ff:fe33:4455"
            .parse::<IpAddr>()
            .unwrap()
    );
    assert!(src1.contains("00:11:22:33:44:55"));

    let mut rec_reach = rec_eui.clone();
    rec_reach.prefer_eui64 = false;
    let (ip2, _) = detect_record_ip(&rec_reach, &[], &[], 5, &NeighNet, &http).unwrap();
    assert_eq!(
        ip2,
        "240e:3bb:3016:38e0:abcd:1234:5678:9999"
            .parse::<IpAddr>()
            .unwrap()
    );
}
