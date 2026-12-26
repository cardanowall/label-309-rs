//! The guard for a URL a stranger supplied: where a webhook may be delivered.
//!
//! [`assert_webhook_url_safe`] works at the IP layer. It resolves the host
//! name (A and AAAA) through an injectable resolver, checks every address it
//! resolves to against the blocklist ([`BLOCKED_IPV4_RANGES`],
//! [`BLOCKED_IPV6_RANGES`]), and returns the address it accepted, so that the
//! caller can pin the connection to it
//! (`ReqwestTransport::pinned`, behind the `client` feature). Pinning
//! closes the window between the check and the use of a name, in which a
//! resolver could hand out another address. A name trick
//! (`1.0.0.1.nip.io`) does not get past it either, because the addresses are
//! judged, not the name.
//!
//! This is another hazard than the deny list of a verification run
//! ([`matches_deny_list`](super::matches_deny_list)), which is a filter on
//! names as they are written and resolves nothing.

use std::net::{Ipv4Addr, Ipv6Addr};

/// The discriminated reason a webhook URL was judged unsafe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WebhookUrlUnsafeReason {
    /// The URL could not be parsed.
    InvalidUrl,
    /// The scheme is not `https:` (or `http:` under the test escape hatch).
    UnsupportedProtocol,
    /// DNS resolution of the hostname failed.
    DnsResolutionFailed,
    /// A resolved IP fell inside a blocked range.
    BlockedIpRange,
    /// DNS resolution returned no records.
    NoDnsRecords,
}

impl WebhookUrlUnsafeReason {
    /// The stable wire token for this reason, identical across the SDKs.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            WebhookUrlUnsafeReason::InvalidUrl => "invalid-url",
            WebhookUrlUnsafeReason::UnsupportedProtocol => "unsupported-protocol",
            WebhookUrlUnsafeReason::DnsResolutionFailed => "dns-resolution-failed",
            WebhookUrlUnsafeReason::BlockedIpRange => "blocked-ip-range",
            WebhookUrlUnsafeReason::NoDnsRecords => "no-dns-records",
        }
    }
}

/// A webhook URL was judged unsafe for outbound delivery.
#[derive(Debug, thiserror::Error)]
#[error("WEBHOOK_URL_UNSAFE: {reason} (url={url}, hostname={hostname}{})",
    resolved_ip.as_ref().map_or_else(String::new, |ip| format!(", ip={ip}")))]
pub struct WebhookUrlUnsafeError {
    /// The discriminated cause.
    pub reason: WebhookUrlUnsafeReason,
    /// The offending URL.
    pub url: String,
    /// The parsed hostname (empty for an unparseable URL).
    pub hostname: String,
    /// The resolved IP, when the failure is a blocked range.
    pub resolved_ip: Option<String>,
}

impl std::fmt::Display for WebhookUrlUnsafeReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl WebhookUrlUnsafeError {
    /// The stable wire `code` for this error.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        "WEBHOOK_URL_UNSAFE"
    }
}

/// One resolved DNS record: an address and its IP family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedRecord {
    /// The resolved IP address.
    pub address: std::net::IpAddr,
    /// The IP family (`4` or `6`).
    pub family: u8,
}

/// A DNS resolver for the SSRF guard. Injected so tests supply deterministic
/// A/AAAA records; the default ([`SystemResolver`]) consults the OS resolver.
pub trait ResolveHost: Send + Sync {
    /// Resolve `hostname` to its A and AAAA records, or return an error string on
    /// resolution failure.
    fn resolve(&self, hostname: &str) -> Result<Vec<ResolvedRecord>, String>;
}

/// The default resolver: the standard library's blocking name resolution.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemResolver;

impl ResolveHost for SystemResolver {
    fn resolve(&self, hostname: &str) -> Result<Vec<ResolvedRecord>, String> {
        use std::net::ToSocketAddrs;
        // Port 0 is a placeholder; only the addresses matter here.
        let addrs = (hostname, 0u16)
            .to_socket_addrs()
            .map_err(|e| e.to_string())?;
        Ok(addrs
            .map(|sa| {
                let ip = sa.ip();
                let family = if ip.is_ipv4() { 4 } else { 6 };
                ResolvedRecord {
                    address: ip,
                    family,
                }
            })
            .collect())
    }
}

/// Options for [`assert_webhook_url_safe`].
///
/// The two loosenings are independent axes: `allow_http_scheme` relaxes only the
/// HTTPS requirement and `allow_private_for_tests` relaxes only the blocked-IP
/// range check. Neither implies the other, so a deployment that must deliver to
/// a plain-HTTP endpoint keeps the full loopback / private / link-local /
/// metadata range block.
#[derive(Default)]
pub struct AssertWebhookUrlSafeOptions<'a> {
    /// Accept `http://` targets in addition to `https://` (self-host / dev
    /// deployments delivering to internal plain-HTTP endpoints). Loosens ONLY
    /// the scheme requirement: every resolved address is still checked against
    /// the blocked ranges.
    pub allow_http_scheme: bool,
    /// Accept targets that resolve into blocked ranges (loopback, private,
    /// link-local, metadata). NEVER enable in production; tests use it to
    /// exercise the pinned-connection path against a local listener. Loosens
    /// ONLY the range check: `http://` still requires `allow_http_scheme`.
    pub allow_private_for_tests: bool,
    /// Injectable resolver. Defaults to [`SystemResolver`] when `None`.
    pub resolve_host: Option<&'a dyn ResolveHost>,
}

/// The successful outcome of the SSRF guard.
#[derive(Debug, Clone)]
pub struct AssertWebhookUrlSafeResult {
    /// The first resolved IP — the caller pins the TCP socket to this address.
    pub resolved_ip: std::net::IpAddr,
    /// The IP family (`4` or `6`) of the resolved IP.
    pub family: u8,
    /// The original hostname, preserved for the `Host:` header and TLS SNI.
    pub hostname: String,
}

/// The host of a URL as the resolver and the `Host` header take it: without
/// the brackets of an IPv6 literal and without one trailing dot, lower case.
fn canonicalise_host(host: &str) -> String {
    let mut h = host;
    h = h.strip_prefix('[').unwrap_or(h);
    h = h.strip_suffix(']').unwrap_or(h);
    h = h.strip_suffix('.').unwrap_or(h);
    h.to_lowercase()
}

/// `true` if a host string is a bare IP literal (so DNS is skipped).
fn looks_like_ip_literal(host: &str) -> bool {
    host.parse::<Ipv4Addr>().is_ok() || host.contains(':')
}

/// Assert `url` is safe for outbound webhook delivery.
///
/// On success returns the resolved IP and family; the caller is REQUIRED to pin
/// the TCP connection to that IP (the `client`-feature `ReqwestTransport::pinned`
/// constructor does this) so a DNS-rebind between check time and use time cannot
/// redirect the request to a private address. The guard is HTTPS-only by
/// default; resolves A + AAAA; rejects the whole check if ANY resolved address
/// is in a blocked range. The two opt-outs are independent:
/// `allow_http_scheme` permits `http://` without loosening the range block,
/// and `allow_private_for_tests` permits blocked ranges without loosening the
/// scheme requirement.
pub fn assert_webhook_url_safe(
    url: &str,
    opts: &AssertWebhookUrlSafeOptions<'_>,
) -> Result<AssertWebhookUrlSafeResult, WebhookUrlUnsafeError> {
    let parsed = url::Url::parse(url).map_err(|_| WebhookUrlUnsafeError {
        reason: WebhookUrlUnsafeReason::InvalidUrl,
        url: url.to_string(),
        hostname: String::new(),
        resolved_ip: None,
    })?;

    let scheme = parsed.scheme();
    if scheme != "https" && !(opts.allow_http_scheme && scheme == "http") {
        return Err(WebhookUrlUnsafeError {
            reason: WebhookUrlUnsafeReason::UnsupportedProtocol,
            url: url.to_string(),
            hostname: parsed.host_str().unwrap_or("").to_string(),
            resolved_ip: None,
        });
    }

    // A URL whose host cannot be a network host (e.g. data:, file:) has no
    // host_str; treat it as an unparseable target.
    let raw_host = parsed.host_str().ok_or_else(|| WebhookUrlUnsafeError {
        reason: WebhookUrlUnsafeReason::InvalidUrl,
        url: url.to_string(),
        hostname: String::new(),
        resolved_ip: None,
    })?;
    let hostname = canonicalise_host(raw_host);

    let records: Vec<ResolvedRecord> = if looks_like_ip_literal(&hostname) {
        let address: std::net::IpAddr = hostname.parse().map_err(|_| WebhookUrlUnsafeError {
            // A bracketed/odd literal that fails to parse is treated as an
            // unresolvable target rather than silently allowed.
            reason: WebhookUrlUnsafeReason::DnsResolutionFailed,
            url: url.to_string(),
            hostname: hostname.clone(),
            resolved_ip: None,
        })?;
        let family = if address.is_ipv4() { 4 } else { 6 };
        vec![ResolvedRecord { address, family }]
    } else {
        let resolver: &dyn ResolveHost = opts.resolve_host.unwrap_or(&SystemResolver);
        resolver
            .resolve(&hostname)
            .map_err(|_| WebhookUrlUnsafeError {
                reason: WebhookUrlUnsafeReason::DnsResolutionFailed,
                url: url.to_string(),
                hostname: hostname.clone(),
                resolved_ip: None,
            })?
    };

    if records.is_empty() {
        return Err(WebhookUrlUnsafeError {
            reason: WebhookUrlUnsafeReason::NoDnsRecords,
            url: url.to_string(),
            hostname,
            resolved_ip: None,
        });
    }

    // ANY blocked IP fails the WHOLE check — a hostname resolving to both 8.8.8.8
    // and 127.0.0.1 must be rejected. An attacker who can add a private IP to a
    // multi-A record gets no wiggle room.
    for rec in &records {
        if !opts.allow_private_for_tests && is_blocked_ip(rec.address) {
            return Err(WebhookUrlUnsafeError {
                reason: WebhookUrlUnsafeReason::BlockedIpRange,
                url: url.to_string(),
                hostname,
                resolved_ip: Some(rec.address.to_string()),
            });
        }
    }

    let first = records[0];
    Ok(AssertWebhookUrlSafeResult {
        resolved_ip: first.address,
        family: first.family,
        hostname,
    })
}

// ---------------------------------------------------------------------------
// IP-range blocklist (pure logic)
// ---------------------------------------------------------------------------

/// A blocked IP range: a CIDR plus the reason it is blocked.
#[derive(Debug, Clone, Copy)]
pub struct BlockedRange {
    /// The CIDR in `addr/prefix` form.
    pub cidr: &'static str,
    /// Why the range is blocked.
    pub reason: &'static str,
}

/// Canonical blocked IPv4 ranges.
///
/// Covers RFC 1918 private space, RFC 5737 documentation (TEST-NET 1/2/3),
/// RFC 6598 CGNAT, loopback, link-local (including cloud metadata
/// `169.254.169.254`), IETF assignment, RFC 2544 benchmarking, multicast,
/// reserved/future-use, and the limited broadcast address.
pub const BLOCKED_IPV4_RANGES: [BlockedRange; 15] = [
    BlockedRange {
        cidr: "0.0.0.0/8",
        reason: "current network / \"this host\"",
    },
    BlockedRange {
        cidr: "10.0.0.0/8",
        reason: "RFC 1918 private",
    },
    BlockedRange {
        cidr: "100.64.0.0/10",
        reason: "CGNAT (RFC 6598)",
    },
    BlockedRange {
        cidr: "127.0.0.0/8",
        reason: "loopback",
    },
    BlockedRange {
        cidr: "169.254.0.0/16",
        reason: "link-local (covers AWS/GCE/Azure metadata 169.254.169.254)",
    },
    BlockedRange {
        cidr: "172.16.0.0/12",
        reason: "RFC 1918 private",
    },
    BlockedRange {
        cidr: "192.0.0.0/24",
        reason: "IETF assignment",
    },
    BlockedRange {
        cidr: "192.0.2.0/24",
        reason: "TEST-NET-1 (RFC 5737)",
    },
    BlockedRange {
        cidr: "192.168.0.0/16",
        reason: "RFC 1918 private",
    },
    BlockedRange {
        cidr: "198.18.0.0/15",
        reason: "benchmarking",
    },
    BlockedRange {
        cidr: "198.51.100.0/24",
        reason: "TEST-NET-2 (RFC 5737)",
    },
    BlockedRange {
        cidr: "203.0.113.0/24",
        reason: "TEST-NET-3 (RFC 5737)",
    },
    BlockedRange {
        cidr: "224.0.0.0/4",
        reason: "multicast",
    },
    BlockedRange {
        cidr: "240.0.0.0/4",
        reason: "reserved / future use",
    },
    BlockedRange {
        cidr: "255.255.255.255/32",
        reason: "broadcast",
    },
];

/// Canonical blocked IPv6 ranges.
///
/// Covers the unspecified and loopback addresses, the IPv4-mapped range
/// (`::ffff:0:0/96`, whose embedded IPv4 is peeled and re-checked), NAT64
/// translation, the discard prefix, RFC 3849 documentation, RFC 4193 ULA,
/// link-local, multicast, AWS IMDS-v6, Teredo, and 6to4.
pub const BLOCKED_IPV6_RANGES: [BlockedRange; 12] = [
    BlockedRange {
        cidr: "::/128",
        reason: "unspecified",
    },
    BlockedRange {
        cidr: "::1/128",
        reason: "loopback",
    },
    BlockedRange {
        cidr: "::ffff:0:0/96",
        reason: "IPv4-mapped IPv6",
    },
    BlockedRange {
        cidr: "64:ff9b::/96",
        reason: "IPv4/IPv6 translation",
    },
    BlockedRange {
        cidr: "100::/64",
        reason: "discard prefix",
    },
    BlockedRange {
        cidr: "2001:db8::/32",
        reason: "documentation",
    },
    BlockedRange {
        cidr: "fc00::/7",
        reason: "unique-local (ULA)",
    },
    BlockedRange {
        cidr: "fe80::/10",
        reason: "link-local",
    },
    BlockedRange {
        cidr: "ff00::/8",
        reason: "multicast",
    },
    BlockedRange {
        cidr: "fd00:ec2::/32",
        reason: "AWS IMDS v6",
    },
    BlockedRange {
        cidr: "2001:0:0:1::/64",
        reason: "Teredo",
    },
    BlockedRange {
        cidr: "2002::/16",
        reason: "6to4",
    },
];

/// Returns `true` if `ip` falls within ANY entry of the canonical blocklist.
///
/// IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) have their embedded IPv4 peeled
/// and re-checked against the IPv4 list; the mapped `/96` range is also rejected
/// outright (no legitimate webhook target lives there).
#[must_use]
pub fn is_blocked_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => is_blocked_ipv4(v4),
        std::net::IpAddr::V6(v6) => is_blocked_ipv6(v6),
    }
}

/// Parse an IP string and classify it. A malformed string is blocked
/// (fail-closed). Accepts IPv4-mapped notation such as `::ffff:127.0.0.1`.
#[must_use]
pub fn is_blocked_ip_str(ip: &str) -> bool {
    let normalised = canonicalise_host(ip);
    match normalised.parse::<std::net::IpAddr>() {
        Ok(addr) => is_blocked_ip(addr),
        Err(_) => true,
    }
}

fn is_blocked_ipv4(addr: Ipv4Addr) -> bool {
    let num = u32::from(addr);
    BLOCKED_IPV4_RANGES
        .iter()
        .any(|r| ipv4_in_cidr(num, r.cidr))
}

fn is_blocked_ipv6(addr: Ipv6Addr) -> bool {
    let octets = addr.octets();

    // Peel IPv4-mapped IPv6 (::ffff:a.b.c.d): first 10 bytes zero, bytes 10/11 =
    // 0xff, last 4 bytes the embedded IPv4. Re-check the embedded address, then
    // reject the mapped range outright regardless.
    if octets[..10].iter().all(|&b| b == 0) && octets[10] == 0xff && octets[11] == 0xff {
        let embedded = Ipv4Addr::new(octets[12], octets[13], octets[14], octets[15]);
        if is_blocked_ipv4(embedded) {
            return true;
        }
        return true;
    }

    BLOCKED_IPV6_RANGES
        .iter()
        .any(|r| ipv6_in_cidr(&octets, r.cidr))
}

/// Test whether an IPv4 (as a `u32`) is inside `cidr`.
fn ipv4_in_cidr(ip_num: u32, cidr: &str) -> bool {
    let Some((base, bits_str)) = cidr.split_once('/') else {
        return false;
    };
    let Ok(bits) = bits_str.parse::<u32>() else {
        return false;
    };
    let Ok(base_addr) = base.parse::<Ipv4Addr>() else {
        return false;
    };
    let base_num = u32::from(base_addr);
    if bits == 0 {
        return true;
    }
    if bits >= 32 {
        return ip_num == base_num;
    }
    let mask = u32::MAX << (32 - bits);
    (ip_num & mask) == (base_num & mask)
}

/// Test whether an IPv6 (as 16 octets) is inside `cidr`.
fn ipv6_in_cidr(ip_bytes: &[u8; 16], cidr: &str) -> bool {
    let Some((base, bits_str)) = cidr.split_once('/') else {
        return false;
    };
    let Ok(bits) = bits_str.parse::<usize>() else {
        return false;
    };
    let Ok(base_addr) = base.parse::<Ipv6Addr>() else {
        return false;
    };
    let base_bytes = base_addr.octets();

    let full_bytes = bits / 8;
    let rem_bits = bits % 8;
    for i in 0..full_bytes {
        if ip_bytes[i] != base_bytes[i] {
            return false;
        }
    }
    if rem_bits == 0 {
        return true;
    }
    let mask = 0xffu8 << (8 - rem_bits);
    (ip_bytes[full_bytes] & mask) == (base_bytes[full_bytes] & mask)
}

#[cfg(test)]
mod tests {
    use super::*;

    // ---- IP classification ----

    fn ip(s: &str) -> std::net::IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn ipv4_ranges_all_blocked() {
        for s in [
            "0.0.0.1",
            "10.0.0.1",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "192.0.0.1",
            "192.0.2.1",
            "192.168.1.1",
            "198.18.0.1",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
        ] {
            assert!(is_blocked_ip(ip(s)), "expected {s} blocked");
        }
    }

    #[test]
    fn ipv4_public_not_blocked() {
        for s in ["8.8.8.8", "1.1.1.1", "9.9.9.9", "192.0.1.1"] {
            assert!(!is_blocked_ip(ip(s)), "expected {s} allowed");
        }
    }

    #[test]
    fn ipv6_ranges_all_blocked() {
        for s in [
            "::",
            "::1",
            "64:ff9b::1",
            "100::1",
            "2001:db8::1",
            "fd12:3456:789a:1::1",
            "fe80::1",
            "ff02::1",
            "fd00:ec2::1",
            "2001:0:0:1::1",
            "2002::1",
        ] {
            assert!(is_blocked_ip(ip(s)), "expected {s} blocked");
        }
    }

    #[test]
    fn ipv6_public_not_blocked() {
        for s in ["2606:4700:4700::1111", "2001:4860:4860::8888"] {
            assert!(!is_blocked_ip(ip(s)), "expected {s} allowed");
        }
    }

    #[test]
    fn ipv4_mapped_ipv6_peeled_and_blocked() {
        assert!(is_blocked_ip_str("::ffff:127.0.0.1"));
        assert!(is_blocked_ip_str("::ffff:10.0.0.1"));
        assert!(is_blocked_ip_str("::ffff:169.254.169.254"));
        // The mapped /96 itself is blocked even for a public embedded IPv4.
        assert!(is_blocked_ip_str("::ffff:8.8.8.8"));
        assert!(is_blocked_ip_str("::ffff:0a00:0001"));
    }

    #[test]
    fn malformed_ip_strings_fail_closed() {
        assert!(is_blocked_ip_str(""));
        assert!(is_blocked_ip_str("not-an-ip"));
        assert!(is_blocked_ip_str("999.0.0.1"));
    }

    #[test]
    fn range_constants_have_expected_counts() {
        assert_eq!(BLOCKED_IPV4_RANGES.len(), 15);
        assert_eq!(BLOCKED_IPV6_RANGES.len(), 12);
    }

    // ---- assert_webhook_url_safe with stub resolver ----

    struct StubResolver(Vec<ResolvedRecord>);
    impl ResolveHost for StubResolver {
        fn resolve(&self, _hostname: &str) -> Result<Vec<ResolvedRecord>, String> {
            Ok(self.0.clone())
        }
    }
    struct FailingResolver;
    impl ResolveHost for FailingResolver {
        fn resolve(&self, _hostname: &str) -> Result<Vec<ResolvedRecord>, String> {
            Err("ENOTFOUND".into())
        }
    }

    fn rec(s: &str) -> ResolvedRecord {
        let address = ip(s);
        ResolvedRecord {
            address,
            family: if address.is_ipv4() { 4 } else { 6 },
        }
    }

    fn with_resolver<'a>(r: &'a dyn ResolveHost) -> AssertWebhookUrlSafeOptions<'a> {
        AssertWebhookUrlSafeOptions {
            resolve_host: Some(r),
            ..Default::default()
        }
    }

    #[test]
    fn webhook_https_public_ip_allowed() {
        let resolver = StubResolver(vec![rec("93.184.216.34")]);
        let r =
            assert_webhook_url_safe("https://example.com/hook", &with_resolver(&resolver)).unwrap();
        assert_eq!(r.resolved_ip, ip("93.184.216.34"));
        assert_eq!(r.family, 4);
        assert_eq!(r.hostname, "example.com");
    }

    #[test]
    fn webhook_http_rejected_by_default() {
        let resolver = StubResolver(vec![rec("93.184.216.34")]);
        let err = assert_webhook_url_safe("http://example.com/hook", &with_resolver(&resolver))
            .unwrap_err();
        assert_eq!(err.reason, WebhookUrlUnsafeReason::UnsupportedProtocol);
    }

    #[test]
    fn webhook_non_http_schemes_rejected() {
        for url in [
            "data:text/plain;base64,SGVsbG8=",
            "file:///etc/passwd",
            "ftp://x/y",
        ] {
            let err =
                assert_webhook_url_safe(url, &AssertWebhookUrlSafeOptions::default()).unwrap_err();
            assert_eq!(err.reason, WebhookUrlUnsafeReason::UnsupportedProtocol);
        }
    }

    #[test]
    fn webhook_mixed_records_any_blocked_rejects() {
        let resolver = StubResolver(vec![rec("8.8.8.8"), rec("127.0.0.1")]);
        let err = assert_webhook_url_safe("https://attacker.example/x", &with_resolver(&resolver))
            .unwrap_err();
        assert_eq!(err.reason, WebhookUrlUnsafeReason::BlockedIpRange);
        assert_eq!(err.resolved_ip.as_deref(), Some("127.0.0.1"));
    }

    #[test]
    fn webhook_ipv6_blocked() {
        let resolver = StubResolver(vec![rec("fe80::1")]);
        let err = assert_webhook_url_safe("https://attacker.example/x", &with_resolver(&resolver))
            .unwrap_err();
        assert_eq!(err.reason, WebhookUrlUnsafeReason::BlockedIpRange);
    }

    #[test]
    fn webhook_dns_failure_and_empty() {
        let err =
            assert_webhook_url_safe("https://nope.invalid/x", &with_resolver(&FailingResolver))
                .unwrap_err();
        assert_eq!(err.reason, WebhookUrlUnsafeReason::DnsResolutionFailed);

        let empty = StubResolver(vec![]);
        let err =
            assert_webhook_url_safe("https://void.example/x", &with_resolver(&empty)).unwrap_err();
        assert_eq!(err.reason, WebhookUrlUnsafeReason::NoDnsRecords);
    }

    #[test]
    fn webhook_invalid_urls_rejected() {
        for url in ["", "not a url"] {
            let err =
                assert_webhook_url_safe(url, &AssertWebhookUrlSafeOptions::default()).unwrap_err();
            assert_eq!(err.reason, WebhookUrlUnsafeReason::InvalidUrl);
        }
    }

    #[test]
    fn webhook_ip_literals() {
        // Public IPv4 literal: no DNS consulted.
        let r = assert_webhook_url_safe(
            "https://8.8.8.8/hook",
            &AssertWebhookUrlSafeOptions::default(),
        )
        .unwrap();
        assert_eq!(r.resolved_ip, ip("8.8.8.8"));
        assert_eq!(r.family, 4);

        // Private / loopback literals rejected.
        let err = assert_webhook_url_safe(
            "https://127.0.0.1/hook",
            &AssertWebhookUrlSafeOptions::default(),
        )
        .unwrap_err();
        assert_eq!(err.reason, WebhookUrlUnsafeReason::BlockedIpRange);

        let err = assert_webhook_url_safe(
            "https://[fe80::1]/hook",
            &AssertWebhookUrlSafeOptions::default(),
        )
        .unwrap_err();
        assert_eq!(err.reason, WebhookUrlUnsafeReason::BlockedIpRange);

        let err = assert_webhook_url_safe(
            "https://[::1]/hook",
            &AssertWebhookUrlSafeOptions::default(),
        )
        .unwrap_err();
        assert_eq!(err.reason, WebhookUrlUnsafeReason::BlockedIpRange);
    }

    #[test]
    fn webhook_ipv4_mapped_loopback_via_resolver() {
        let resolver = StubResolver(vec![rec("::ffff:127.0.0.1")]);
        let err = assert_webhook_url_safe("https://sneaky.example/x", &with_resolver(&resolver))
            .unwrap_err();
        assert_eq!(err.reason, WebhookUrlUnsafeReason::BlockedIpRange);
    }

    #[test]
    fn webhook_metadata_ip_via_resolver() {
        let resolver = StubResolver(vec![rec("169.254.169.254")]);
        let err = assert_webhook_url_safe("https://metadata.example/x", &with_resolver(&resolver))
            .unwrap_err();
        assert_eq!(err.reason, WebhookUrlUnsafeReason::BlockedIpRange);
    }

    #[test]
    fn webhook_both_loosenings_permit_http_loopback() {
        // A local plain-HTTP test listener needs both axes opened explicitly.
        let opts = AssertWebhookUrlSafeOptions {
            allow_http_scheme: true,
            allow_private_for_tests: true,
            resolve_host: None,
        };
        let r = assert_webhook_url_safe("http://127.0.0.1:3000/hook", &opts).unwrap();
        assert_eq!(r.resolved_ip, ip("127.0.0.1"));
    }

    #[test]
    fn webhook_http_scheme_optin_keeps_the_range_block() {
        // The scheme opt-in alone must not loosen the IP range check: a
        // plain-HTTP target in a blocked range is still refused…
        let opts = AssertWebhookUrlSafeOptions {
            allow_http_scheme: true,
            ..Default::default()
        };
        for url in [
            "http://127.0.0.1/hook",
            "http://10.0.0.1/hook",
            "http://169.254.169.254/latest/meta-data",
            "http://[::1]/hook",
        ] {
            let err = assert_webhook_url_safe(url, &opts).unwrap_err();
            assert_eq!(
                err.reason,
                WebhookUrlUnsafeReason::BlockedIpRange,
                "{url} must stay range-blocked under the scheme opt-in"
            );
        }
        // …while the same opt-in accepts plain HTTP to a public address.
        let r = assert_webhook_url_safe("http://8.8.8.8/hook", &opts).unwrap();
        assert_eq!(r.resolved_ip, ip("8.8.8.8"));
    }

    #[test]
    fn webhook_private_optin_keeps_the_https_requirement() {
        // The range opt-in alone must not loosen the scheme: http:// is still
        // refused…
        let opts = AssertWebhookUrlSafeOptions {
            allow_private_for_tests: true,
            ..Default::default()
        };
        let err = assert_webhook_url_safe("http://127.0.0.1:3000/hook", &opts).unwrap_err();
        assert_eq!(err.reason, WebhookUrlUnsafeReason::UnsupportedProtocol);
        // …while HTTPS into a blocked range is exactly what the seam opens.
        let r = assert_webhook_url_safe("https://127.0.0.1/hook", &opts).unwrap();
        assert_eq!(r.resolved_ip, ip("127.0.0.1"));
    }

    #[test]
    fn webhook_error_carries_fields() {
        let resolver = StubResolver(vec![rec("10.0.0.1")]);
        let err =
            assert_webhook_url_safe("https://x.example/y", &with_resolver(&resolver)).unwrap_err();
        assert_eq!(err.code(), "WEBHOOK_URL_UNSAFE");
        assert_eq!(err.reason, WebhookUrlUnsafeReason::BlockedIpRange);
        assert_eq!(err.url, "https://x.example/y");
        assert_eq!(err.hostname, "x.example");
        assert_eq!(err.resolved_ip.as_deref(), Some("10.0.0.1"));
    }
}
