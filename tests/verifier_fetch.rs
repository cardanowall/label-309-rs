//! The outbound layer of the verifier: the deny list, the address ranges a
//! webhook may not reach, the recording egress and the production transport.
//!
//! The matrices of the deny list and of the blocked address ranges are pure.
//! The egress is driven by scripted transports where the point is what it
//! asks of a transport, and over a loopback socket where the point is what
//! the production transport does on the wire: the byte ceiling, a body that
//! breaks off, encodings it must not undo, redirects it must not follow and
//! the address a pinned transport connects to. The loopback server is a few
//! lines of `std`; no further crate is pulled in.

mod common;

use std::io::Read;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use cardanowall::verifier::fetch::{
    assert_webhook_url_safe, collect_body, is_blocked_ip, matches_deny_list, wrap_fetch_outbound,
    AssertWebhookUrlSafeOptions, EgressOptions, EgressRequest, FetchTransport, HttpMethod,
    HttpPurpose, OutboundError, ResolveHost, ResolvedRecord, TransportAnswer, TransportRequest,
    WebhookUrlUnsafeReason, BLOCKED_IPV4_RANGES, BLOCKED_IPV6_RANGES, DEFAULT_OUTBOUND_MAX_BYTES,
    DENY_HOSTS_DEFAULT,
};

use common::net::{Net, Reply};

// ===========================================================================
// Default constants, pinned so that a change of them is a conscious edit here.
// ===========================================================================

#[test]
fn default_constants_are_pinned() {
    assert_eq!(DEFAULT_OUTBOUND_MAX_BYTES, 64 * 1024 * 1024, "64 MiB");
    assert_eq!(DENY_HOSTS_DEFAULT, ["localhost", "127.0.0.1"]);
}

// ===========================================================================
// Deny-host matching matrix.
// ===========================================================================

#[test]
fn deny_host_full_matrix() {
    // exact
    assert!(matches_deny_list("operator.example", &["operator.example"]));
    assert!(!matches_deny_list("other.example", &["operator.example"]));

    // wildcard subdomain (single + multi label), not bare
    assert!(matches_deny_list(
        "api.operator.example",
        &["*.operator.example"]
    ));
    assert!(matches_deny_list(
        "nested.api.operator.example",
        &["*.operator.example"]
    ));
    assert!(!matches_deny_list(
        "operator.example",
        &["*.operator.example"]
    ));

    // case + trailing-dot
    assert!(matches_deny_list(
        "Operator.Example.",
        &["operator.example"]
    ));

    // localhost aliases
    assert!(matches_deny_list("[::1]", &["localhost"]));
    assert!(matches_deny_list("::1", &["localhost"]));
    assert!(matches_deny_list("0.0.0.0", &["localhost"]));
    assert!(matches_deny_list("169.254.169.254", &["localhost"]));

    // 127/8
    assert!(matches_deny_list("127.1.2.3", &["127.0.0.1"]));
    assert!(matches_deny_list("127.0.0.99", &["127.0.0.1"]));

    // public control + empty list
    assert!(!matches_deny_list("8.8.8.8", &["localhost", "127.0.0.1"]));
    assert!(!matches_deny_list("operator.example", &[] as &[&str]));
    assert!(!matches_deny_list("127.0.0.1", &[] as &[&str]));

    // the default deny list, applied: loopback closed, public hosts pass
    assert!(matches_deny_list("localhost", &DENY_HOSTS_DEFAULT));
    assert!(matches_deny_list("127.5.5.5", &DENY_HOSTS_DEFAULT));
    assert!(matches_deny_list("[::1]", &DENY_HOSTS_DEFAULT));
    assert!(!matches_deny_list("8.8.8.8", &DENY_HOSTS_DEFAULT));
    assert!(!matches_deny_list("operator.example", &DENY_HOSTS_DEFAULT));
}

// ===========================================================================
// SSRF IP classification matrix: one representative IP per blocked range,
// plus public control IPs that must stay unblocked.
// ===========================================================================

/// One sample IP per IPv4 range, kept aligned with `BLOCKED_IPV4_RANGES`.
const IPV4_SAMPLES: [(&str, &str); 15] = [
    ("0.0.0.0/8", "0.0.0.1"),
    ("10.0.0.0/8", "10.0.0.1"),
    ("100.64.0.0/10", "100.64.0.1"),
    ("127.0.0.0/8", "127.0.0.1"),
    ("169.254.0.0/16", "169.254.169.254"),
    ("172.16.0.0/12", "172.16.0.1"),
    ("192.0.0.0/24", "192.0.0.1"),
    ("192.0.2.0/24", "192.0.2.1"),
    ("192.168.0.0/16", "192.168.1.1"),
    ("198.18.0.0/15", "198.18.0.1"),
    ("198.51.100.0/24", "198.51.100.1"),
    ("203.0.113.0/24", "203.0.113.1"),
    ("224.0.0.0/4", "224.0.0.1"),
    ("240.0.0.0/4", "240.0.0.1"),
    ("255.255.255.255/32", "255.255.255.255"),
];

/// One sample IP per IPv6 range, kept aligned with `BLOCKED_IPV6_RANGES`.
const IPV6_SAMPLES: [(&str, &str); 12] = [
    ("::/128", "::"),
    ("::1/128", "::1"),
    ("::ffff:0:0/96", "::ffff:1.2.3.4"),
    ("64:ff9b::/96", "64:ff9b::1"),
    ("100::/64", "100::1"),
    ("2001:db8::/32", "2001:db8::1"),
    ("fc00::/7", "fd12:3456:789a:1::1"),
    ("fe80::/10", "fe80::1"),
    ("ff00::/8", "ff02::1"),
    ("fd00:ec2::/32", "fd00:ec2::1"),
    ("2001:0:0:1::/64", "2001:0:0:1::1"),
    ("2002::/16", "2002::1"),
];

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

#[test]
fn ipv4_sample_parity_with_range_table() {
    let mut documented: Vec<&str> = BLOCKED_IPV4_RANGES.iter().map(|r| r.cidr).collect();
    let mut sampled: Vec<&str> = IPV4_SAMPLES.iter().map(|(c, _)| *c).collect();
    documented.sort_unstable();
    sampled.sort_unstable();
    assert_eq!(sampled, documented, "every IPv4 range needs a sample");
}

#[test]
fn ipv6_sample_parity_with_range_table() {
    let mut documented: Vec<&str> = BLOCKED_IPV6_RANGES.iter().map(|r| r.cidr).collect();
    let mut sampled: Vec<&str> = IPV6_SAMPLES.iter().map(|(c, _)| *c).collect();
    documented.sort_unstable();
    sampled.sort_unstable();
    assert_eq!(sampled, documented, "every IPv6 range needs a sample");
}

#[test]
fn every_blocked_range_sample_is_blocked() {
    for (cidr, sample) in IPV4_SAMPLES {
        assert!(
            is_blocked_ip(ip(sample)),
            "{sample} ({cidr}) must be blocked"
        );
    }
    // ::ffff:1.2.3.4 is parsed via the mapped path inside is_blocked_ip_str;
    // here we exercise the parsed-IpAddr path for every other v6 sample.
    for (cidr, sample) in IPV6_SAMPLES {
        if let Ok(addr) = sample.parse::<IpAddr>() {
            assert!(is_blocked_ip(addr), "{sample} ({cidr}) must be blocked");
        }
    }
}

#[test]
fn public_ips_are_not_blocked() {
    for s in ["8.8.8.8", "1.1.1.1", "9.9.9.9", "192.0.1.1"] {
        assert!(!is_blocked_ip(ip(s)), "{s} must be allowed");
    }
    for s in ["2606:4700:4700::1111", "2001:4860:4860::8888"] {
        assert!(!is_blocked_ip(ip(s)), "{s} must be allowed");
    }
}

// ===========================================================================
// SSRF end-to-end: assert_webhook_url_safe driven through a stub resolver.
// ===========================================================================

struct StubResolver(Vec<ResolvedRecord>);
impl ResolveHost for StubResolver {
    fn resolve(&self, _hostname: &str) -> Result<Vec<ResolvedRecord>, String> {
        Ok(self.0.clone())
    }
}

fn rec(s: &str) -> ResolvedRecord {
    let address = ip(s);
    ResolvedRecord {
        address,
        family: if address.is_ipv4() { 4 } else { 6 },
    }
}

fn with_resolver(r: &dyn ResolveHost) -> AssertWebhookUrlSafeOptions<'_> {
    AssertWebhookUrlSafeOptions {
        resolve_host: Some(r),
        ..Default::default()
    }
}

#[test]
fn ssrf_resolver_public_allowed_loopback_blocked() {
    let public = StubResolver(vec![rec("93.184.216.34")]);
    let ok = assert_webhook_url_safe("https://example.com/hook", &with_resolver(&public)).unwrap();
    assert_eq!(ok.resolved_ip, ip("93.184.216.34"));
    assert_eq!(ok.hostname, "example.com");

    let loop_back = StubResolver(vec![rec("127.0.0.1")]);
    let err =
        assert_webhook_url_safe("https://x.example/y", &with_resolver(&loop_back)).unwrap_err();
    assert_eq!(err.reason, WebhookUrlUnsafeReason::BlockedIpRange);
}

#[test]
fn ssrf_rebind_style_mixed_records_rejected() {
    // One of several A records is private: the whole hop is rejected.
    let mixed = StubResolver(vec![rec("8.8.8.8"), rec("8.8.4.4"), rec("10.0.0.1")]);
    let err =
        assert_webhook_url_safe("https://rebind.example/x", &with_resolver(&mixed)).unwrap_err();
    assert_eq!(err.reason, WebhookUrlUnsafeReason::BlockedIpRange);
    assert_eq!(err.resolved_ip.as_deref(), Some("10.0.0.1"));
}

// ===========================================================================
// What the egress asks of a transport
// ===========================================================================

/// A transport whose bodies never end and that notes how much room each
/// read was given.
struct Endless {
    rooms: Arc<Mutex<Vec<usize>>>,
}

struct EndlessBody(Arc<Mutex<Vec<usize>>>);

impl Read for EndlessBody {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        self.0.lock().expect("lock").push(buffer.len());
        buffer.fill(0x61);
        Ok(buffer.len())
    }
}

impl FetchTransport for Endless {
    fn fetch(
        &self,
        _url: &str,
        _request: &TransportRequest<'_>,
    ) -> Result<TransportAnswer, OutboundError> {
        let mut answer = TransportAnswer::new(200, Vec::new());
        answer.body = Box::new(EndlessBody(Arc::clone(&self.rooms)));
        Ok(answer)
    }
}

/// However much a transport could hand out at once, the egress gives it room
/// for one piece and for no more than one byte beyond the ceiling. A body
/// that grows without end, as a decoded one may from a few bytes on the
/// wire, is therefore cut after ceiling plus one bytes were produced.
#[test]
fn a_body_without_end_is_cut_one_byte_past_the_ceiling_and_read_in_bounded_pieces() {
    const CEILING: u64 = 100_000;
    let rooms = Arc::new(Mutex::new(Vec::new()));
    let transport = Endless {
        rooms: Arc::clone(&rooms),
    };
    let egress = wrap_fetch_outbound(&transport, EgressOptions::default());
    let mut request = EgressRequest::new(HttpMethod::Get, HttpPurpose::Arweave);
    request.max_bytes = Some(CEILING);
    let mut largest_piece = 0usize;
    let outcome = egress.ask("https://gw.example/endless", &request, |answer| {
        while let Some(piece) = answer.body.next_piece()? {
            largest_piece = largest_piece.max(piece.len());
        }
        Ok(())
    });

    match outcome {
        Err(OutboundError::BodyTooLarge { limit_bytes, .. }) => assert_eq!(limit_bytes, CEILING),
        other => panic!("expected the ceiling to cut, got {other:?}"),
    }
    let rooms = rooms.lock().expect("lock").clone();
    assert!(
        rooms.iter().all(|room| *room <= 64 * 1024),
        "a read was given room for {:?} bytes",
        rooms.iter().max()
    );
    assert_eq!(rooms.iter().sum::<usize>() as u64, CEILING + 1);
    assert!(largest_piece <= 64 * 1024);
    let audit = egress.audit_trail();
    assert_eq!(audit.len(), 1);
    assert_eq!(audit[0].bytes, CEILING + 1);
    assert_eq!(audit[0].status, None);
}

/// Hands a body out in pieces of the listed sizes, over and over, each no
/// larger than the room a read is given.
struct InSizes {
    body: Vec<u8>,
    at: usize,
    sizes: &'static [usize],
    reads: usize,
}

impl Read for InSizes {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let left = self.body.len() - self.at;
        let wanted = self.sizes[self.reads % self.sizes.len()];
        self.reads += 1;
        let count = wanted.min(buffer.len()).min(left);
        buffer[..count].copy_from_slice(&self.body[self.at..self.at + count]);
        self.at += count;
        Ok(count)
    }
}

struct ServesInSizes(Vec<u8>);

impl FetchTransport for ServesInSizes {
    fn fetch(
        &self,
        _url: &str,
        _request: &TransportRequest<'_>,
    ) -> Result<TransportAnswer, OutboundError> {
        let mut answer = TransportAnswer::new(200, Vec::new());
        answer.body = Box::new(InSizes {
            body: self.0.clone(),
            at: 0,
            sizes: &[1, 70_000, 3, 65_536, 9_000_000, 7],
            reads: 0,
        });
        Ok(answer)
    }
}

/// The egress reads every piece into the same buffer, so a body that is
/// collected must keep what a piece held before the next one is read.
#[test]
fn a_body_that_arrives_in_pieces_of_every_size_is_collected_whole_and_in_order() {
    let expected: Vec<u8> = (0..9_200_000usize)
        .map(|i| ((i * 31 + (i >> 8)) & 0xff) as u8)
        .collect();
    let transport = ServesInSizes(expected.clone());
    let egress = wrap_fetch_outbound(&transport, EgressOptions::default());
    let request = EgressRequest::new(HttpMethod::Get, HttpPurpose::Arweave);
    let whole = egress
        .ask("https://gw.example/x", &request, |answer| {
            collect_body(&mut answer.body)
        })
        .expect("the body");
    assert!(whole == expected, "the collected body differs");
    assert_eq!(egress.audit_trail()[0].bytes, 9_200_000);
}

#[test]
fn a_body_of_nothing_is_collected_as_nothing() {
    let net = Net::new(|_| Reply::ok(b""));
    let egress = wrap_fetch_outbound(&net, EgressOptions::default());
    let request = EgressRequest::new(HttpMethod::Get, HttpPurpose::Arweave);
    let whole = egress
        .ask("https://gw.example/x", &request, |answer| {
            collect_body(&mut answer.body)
        })
        .expect("the body");
    assert!(whole.is_empty());
    let audit = egress.audit_trail();
    assert_eq!((audit[0].status, audit[0].bytes), (Some(200), 0));
}

/// A reader that reports more bytes than it was given room for.
struct Overstates;

impl Read for Overstates {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        Ok(buffer.len() + 1)
    }
}

struct OverstatingTransport;

impl FetchTransport for OverstatingTransport {
    fn fetch(
        &self,
        _url: &str,
        _request: &TransportRequest<'_>,
    ) -> Result<TransportAnswer, OutboundError> {
        let mut answer = TransportAnswer::new(200, Vec::new());
        answer.body = Box::new(Overstates);
        Ok(answer)
    }
}

#[test]
fn a_transport_that_reports_more_than_it_was_given_room_for_fails_the_call() {
    let egress = wrap_fetch_outbound(&OverstatingTransport, EgressOptions::default());
    let request = EgressRequest::new(HttpMethod::Get, HttpPurpose::Arweave);
    let outcome = egress.ask("https://gw.example/x", &request, |answer| {
        collect_body(&mut answer.body)
    });
    assert_eq!(
        outcome.map(|body| body.len()).map_err(|e| e.code()),
        Err("OUTBOUND_TRANSPORT")
    );
}

/// A Location header is text a stranger wrote. Whatever stands where a
/// host, a port or a number is expected, the redirect is judged and never
/// brings the run down.
#[test]
fn digits_without_end_in_a_location_header_are_judged_not_parsed_into_a_number() {
    let nines = "9".repeat(5000);
    let ones = "1".repeat(5000);
    let locations = [
        format!("https://gw.example:{nines}/x"),
        format!("https://{ones}/x"),
        format!("https://{ones}.{ones}.{ones}.{ones}/x"),
        "https://99999999999999999999/x".to_string(),
        "https://0x7f.0x0.0x0.0xffffffffffffffffffff/x".to_string(),
        format!("https://[{ones}]/x"),
        format!("https://gw.example:0{nines}"),
        format!("//{ones}:{nines}"),
        format!("https://gw.example/{nines}?{nines}#{nines}"),
    ];
    for location in locations {
        let pointed = location.clone();
        let net = Net::new(move |asked| {
            if asked.url == "https://gw.example/start" {
                Reply::Redirect(302, pointed.clone())
            } else {
                Reply::ok(b"reached")
            }
        });
        let egress = wrap_fetch_outbound(&net, EgressOptions::default());
        let request = EgressRequest::new(HttpMethod::Get, HttpPurpose::Arweave);
        let outcome = egress.ask("https://gw.example/start", &request, |answer| {
            collect_body(&mut answer.body)
        });
        // The last of them stays on the host that was asked and is followed;
        // every other one names another host or no host at all.
        let short: String = location.chars().take(40).collect();
        let expected = if location.starts_with("https://gw.example/") {
            Ok(b"reached".to_vec())
        } else {
            Err("OUTBOUND_REDIRECT_REFUSED")
        };
        assert_eq!(outcome.map_err(|error| error.code()), expected, "{short}");
        // No recorded address is longer than the audit trail allows.
        assert!(egress
            .audit_trail()
            .iter()
            .all(|call| call.url.encode_utf16().count() <= 2048));
    }
}

// ===========================================================================
// Over a loopback socket: the production transport.
// ===========================================================================

#[cfg(feature = "client")]
mod real_socket {
    use std::io::{Read, Write};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread;

    use cardanowall::verifier::fetch::{
        collect_body, parse_content_range, wrap_fetch_outbound, Egress, EgressOptions,
        EgressRequest, FetchTransport, HttpMethod, HttpPurpose, OutboundError, ReqwestTransport,
        TransportRequest, DENY_HOSTS_DEFAULT,
    };

    /// A loopback server for one connection. The handler is given the bytes
    /// of the request and returns the bytes of the whole answer.
    fn spawn_once<F>(handler: F) -> SocketAddr
    where
        F: FnOnce(&[u8]) -> Vec<u8> + Send + 'static,
    {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 4096];
                let read = stream.read(&mut buf).unwrap_or(0);
                let resp = handler(&buf[..read]);
                let _ = stream.write_all(&resp);
                let _ = stream.flush();
            }
        });
        addr
    }

    /// HTTP 200 with `body`, extra header lines, and the Content-Length the
    /// body has unless `announced` states another.
    fn http_200_with(body: &[u8], headers: &str, announced: Option<&str>) -> Vec<u8> {
        let length = announced.map_or_else(|| body.len().to_string(), str::to_string);
        let mut out = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {length}\r\n{headers}Connection: close\r\n\r\n"
        )
        .into_bytes();
        out.extend_from_slice(body);
        out
    }

    fn http_200(body: &[u8]) -> Vec<u8> {
        http_200_with(body, "", None)
    }

    fn http_url(addr: SocketAddr, path: &str) -> String {
        format!("http://{addr}{path}")
    }

    /// One GET for content under a ceiling of 1024 bytes, with the body
    /// collected.
    fn fetch(egress: &Egress<'_>, url: &str) -> Result<Vec<u8>, OutboundError> {
        let mut request = EgressRequest::new(HttpMethod::Get, HttpPurpose::Arweave);
        request.max_bytes = Some(1024);
        egress.ask(url, &request, |answer| collect_body(&mut answer.body))
    }

    #[test]
    fn a_fetch_under_the_ceiling_returns_the_body_and_records_the_call() {
        let addr = spawn_once(|_| http_200(b"hello-world"));
        let transport = ReqwestTransport::new();
        let egress = wrap_fetch_outbound(&transport, EgressOptions::default());
        let url = http_url(addr, "/blob");
        assert_eq!(fetch(&egress, &url).expect("a body"), b"hello-world");

        let audit = egress.audit_trail();
        assert_eq!(audit.len(), 1);
        assert_eq!(audit[0].status, Some(200));
        assert_eq!(audit[0].bytes, 11);
        assert_eq!(audit[0].method, HttpMethod::Get);
        assert_eq!(audit[0].purpose.as_str(), "arweave");
        assert_eq!(audit[0].url, url);
    }

    #[test]
    fn a_body_that_announces_more_than_the_ceiling_is_not_read() {
        let addr = spawn_once(|_| http_200(&vec![b'x'; 4096]));
        let transport = ReqwestTransport::new();
        let egress = wrap_fetch_outbound(&transport, EgressOptions::default());
        match fetch(&egress, &http_url(addr, "/big")) {
            Err(OutboundError::BodyTooLarge { limit_bytes, .. }) => assert_eq!(limit_bytes, 1024),
            other => panic!("expected the ceiling to cut, got {other:?}"),
        }
        let audit = egress.audit_trail();
        assert_eq!(audit[0].bytes, 0);
        assert_eq!(audit[0].status, None);
    }

    #[test]
    fn a_body_of_exactly_the_ceiling_is_whole() {
        let addr = spawn_once(|_| http_200(&vec![7u8; 1024]));
        let transport = ReqwestTransport::new();
        let egress = wrap_fetch_outbound(&transport, EgressOptions::default());
        assert_eq!(
            fetch(&egress, &http_url(addr, "/exact"))
                .expect("a body")
                .len(),
            1024
        );
    }

    /// A body that ends before the length it announced is a download that
    /// broke off, and what it sent is counted.
    #[test]
    fn a_body_that_ends_before_the_length_it_announced_is_a_failed_call() {
        let addr = spawn_once(|_| http_200_with(b"xx", "", Some("999")));
        let transport = ReqwestTransport::new();
        let egress = wrap_fetch_outbound(&transport, EgressOptions::default());
        let error = fetch(&egress, &http_url(addr, "/short")).expect_err("a broken download");
        assert_eq!(error.code(), "OUTBOUND_TRANSPORT");
        let audit = egress.audit_trail();
        assert_eq!(audit[0].status, None);
        assert_eq!(audit[0].bytes, 2);
    }

    /// A header that comes twice is no value to choose from: it reads as a
    /// list, which is no range.
    #[test]
    fn a_range_that_is_stated_twice_is_no_range() {
        let twice = "Content-Range: bytes 1-5/6\r\nContent-Range: bytes 0-4/5\r\n";
        let addr = spawn_once(move |_| http_200_with(b"hello", twice, None));
        let transport = ReqwestTransport::new();
        let egress = wrap_fetch_outbound(&transport, EgressOptions::default());
        let request = EgressRequest::new(HttpMethod::Get, HttpPurpose::Arweave);
        let stated = egress
            .ask(&http_url(addr, "/twice"), &request, |answer| {
                Ok(answer.content_range.clone())
            })
            .expect("an answer");
        assert_eq!(stated.as_deref(), Some("bytes 1-5/6, bytes 0-4/5"));
        assert_eq!(parse_content_range(stated.as_deref()), None);
    }

    /// Digits without end where a length is announced: the answer is refused
    /// or read without a length, and nothing overflows.
    #[test]
    fn a_length_of_digits_without_end_never_becomes_a_number() {
        for announced in [
            "9".repeat(16),
            "9".repeat(40),
            "9".repeat(5000),
            "18446744073709551616".to_string(),
            "-1".to_string(),
        ] {
            let lie = announced.clone();
            let addr = spawn_once(move |_| http_200_with(b"xx", "", Some(&lie)));
            let transport = ReqwestTransport::new();
            let egress = wrap_fetch_outbound(&transport, EgressOptions::default());
            let mut request = EgressRequest::new(HttpMethod::Get, HttpPurpose::Arweave);
            request.max_bytes = Some(1024);
            let outcome = egress.ask(&http_url(addr, "/liar"), &request, |answer| {
                let stated = answer.content_length;
                collect_body(&mut answer.body).map(|body| (stated, body))
            });
            let short: String = announced.chars().take(24).collect();
            match outcome {
                // Read to the end of the connection, with no size stated.
                Ok((stated, body)) => {
                    assert_eq!(stated, None, "{short}");
                    assert_eq!(body, b"xx", "{short}");
                }
                Err(error) => assert_eq!(error.code(), "OUTBOUND_TRANSPORT", "{short}"),
            }
        }
    }

    /// "hello" as a gzip member with one stored block.
    const GZIP_OF_HELLO: [u8; 28] = [
        0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x01, 0x05, 0x00, 0xfa, 0xff,
        b'h', b'e', b'l', b'l', b'o', 0x86, 0xa6, 0x10, 0x36, 0x05, 0x00, 0x00, 0x00,
    ];

    /// A body that was decoded on the way would be counted after it grew,
    /// and one that was not is no copy of the content. The transport asks for
    /// the content as it is and undoes no encoding, so the body of a server
    /// that encodes all the same is not read: it says nothing about the
    /// content.
    #[test]
    fn an_encoded_body_is_not_read() {
        for encoding in ["gzip", "br", "deflate", "zstd", "identity, gzip", "GZIP"] {
            let seen = Arc::new(Mutex::new(Vec::new()));
            let noted = Arc::clone(&seen);
            let header = format!("Content-Encoding: {encoding}\r\n");
            let addr = spawn_once(move |request| {
                noted.lock().unwrap().extend_from_slice(request);
                http_200_with(&GZIP_OF_HELLO, &header, None)
            });
            let transport = ReqwestTransport::new();
            let egress = wrap_fetch_outbound(&transport, EgressOptions::default());
            let mut request = EgressRequest::new(HttpMethod::Get, HttpPurpose::Arweave);
            request.max_bytes = Some(1024);
            let mut answered = None;
            let error = egress
                .ask(&http_url(addr, "/encoded"), &request, |answer| {
                    answered = Some((answer.status, answer.content_length));
                    collect_body(&mut answer.body)
                })
                .expect_err("a body that is not read");
            assert_eq!(answered, Some((200, None)), "{encoding}");
            assert_eq!(error.code(), "OUTBOUND_TRANSPORT", "{encoding}");
            assert_eq!(egress.audit_trail()[0].bytes, 0, "{encoding}");

            let sent = String::from_utf8_lossy(&seen.lock().unwrap()).to_ascii_lowercase();
            assert!(
                sent.contains("accept-encoding: identity\r\n"),
                "the request did not ask for the content as it is: {sent}"
            );
        }
    }

    #[test]
    fn a_body_that_names_no_encoding_but_identity_is_read() {
        for encoding in ["identity", "Identity", "identity, identity", ""] {
            let header = format!("Content-Encoding: {encoding}\r\n");
            let addr = spawn_once(move |_| http_200_with(b"hello", &header, None));
            let transport = ReqwestTransport::new();
            let egress = wrap_fetch_outbound(&transport, EgressOptions::default());
            assert_eq!(
                fetch(&egress, &http_url(addr, "/plain")).expect("a body"),
                b"hello",
                "{encoding}"
            );
        }
    }

    #[test]
    fn a_denied_host_is_refused_before_a_socket_is_opened() {
        // Nothing listens on the port: only a refusal before the connection
        // explains an answer that names the deny list.
        let deny: Vec<String> = DENY_HOSTS_DEFAULT
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        let transport = ReqwestTransport::new();
        let egress = wrap_fetch_outbound(
            &transport,
            EgressOptions {
                deny_hosts: &deny,
                ..EgressOptions::default()
            },
        );
        let error = fetch(&egress, "http://127.0.0.1:9/never").expect_err("a refusal");
        assert_eq!(error.code(), "SERVICE_INDEPENDENCE_VIOLATION");
        let audit = egress.audit_trail();
        assert_eq!(audit.len(), 1);
        assert_eq!(audit[0].status, None);
    }

    // -----------------------------------------------------------------------
    // The pinned transport connects to the address that was judged, and to
    // no other name.
    // -----------------------------------------------------------------------

    /// The status and body of one GET through `transport` itself.
    fn get(transport: &ReqwestTransport, url: &str) -> Result<(u16, Vec<u8>), OutboundError> {
        let mut answer = transport.fetch(url, &TransportRequest::new(HttpMethod::Get))?;
        let mut body = Vec::new();
        let _ = answer.body.read_to_end(&mut body);
        Ok((answer.status, body))
    }

    /// A loopback server for one connection that notes whether it was
    /// reached.
    fn spawn_noting(body: &'static [u8]) -> (SocketAddr, Arc<AtomicBool>) {
        let reached = Arc::new(AtomicBool::new(false));
        let noted = Arc::clone(&reached);
        let addr = spawn_once(move |_| {
            noted.store(true, Ordering::SeqCst);
            http_200(body)
        });
        (addr, reached)
    }

    #[test]
    fn pinned_transport_connects_to_validated_ip() {
        let (addr, served) = spawn_noting(b"pinned-ok");
        // A name no resolver knows: the request lands on the socket only if
        // the pin decides where the connection goes.
        let host = "webhook-target.invalid";
        let pinned = ReqwestTransport::pinned(host, IpAddr::V4(Ipv4Addr::LOCALHOST));
        let url = format!("http://{host}:{}/hook", addr.port());
        assert_eq!(
            get(&pinned, &url).expect("an answer"),
            (200, b"pinned-ok".to_vec())
        );
        assert!(served.load(Ordering::SeqCst));
    }

    #[test]
    fn pinned_transport_refuses_unexpected_host() {
        let pinned =
            ReqwestTransport::pinned("pinned-host.invalid", IpAddr::V4(Ipv4Addr::LOCALHOST));
        // Refused as a request that was set up wrong, not as a name that no
        // resolver knows.
        let error = get(&pinned, "http://other-host.invalid/hook").expect_err("a refusal");
        assert!(
            matches!(error, OutboundError::Configuration { .. }),
            "{error:?}"
        );
    }

    /// A URL that names an address is never resolved, so a pin that acted on
    /// names alone would let it through.
    #[test]
    fn pinned_transport_refuses_another_address() {
        let (addr, served) = spawn_noting(b"not-the-pinned-one");
        let url = http_url(addr, "/hook");
        let elsewhere = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
        let error =
            get(&ReqwestTransport::pinned("203.0.113.7", elsewhere), &url).expect_err("a refusal");
        assert!(
            matches!(error, OutboundError::Configuration { .. }),
            "{error:?}"
        );
        assert!(!served.load(Ordering::SeqCst));

        let itself = ReqwestTransport::pinned("127.0.0.1", IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_eq!(get(&itself, &url).expect("an answer").0, 200);
    }

    // -----------------------------------------------------------------------
    // Redirects. The transport follows none: it hands the answer to the
    // egress, which follows a hop only to an https address on the host that
    // was asked or a sub-domain of it. Over a plain-HTTP loopback socket the
    // refusals can be driven, which is where the risk lies; the vectors of
    // the redirect rule cover the hops that are followed.
    // -----------------------------------------------------------------------

    fn http_redirect(location: &str) -> Vec<u8> {
        format!(
            "HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )
        .into_bytes()
    }

    #[test]
    fn a_redirect_to_an_internal_host_is_not_followed() {
        let (internal, internal_reached) = spawn_noting(b"INTERNAL-SECRET");
        let location = format!("http://127.0.0.1:{}/metadata", internal.port());
        let gateway = spawn_once(move |_| http_redirect(&location));

        let transport = ReqwestTransport::new();
        // The transport itself surfaces the answer.
        let (status, body) = get(&transport, &http_url(gateway, "/redirect")).expect("an answer");
        assert_eq!(status, 302);
        assert_ne!(body, b"INTERNAL-SECRET");
        assert!(!internal_reached.load(Ordering::SeqCst));
    }

    #[test]
    fn the_egress_refuses_a_redirect_to_another_host_and_to_the_metadata_address() {
        for location in [
            "http://169.254.169.254/latest/meta-data/".to_string(),
            "https://169.254.169.254/latest/meta-data/".to_string(),
            "https://internal.example/x".to_string(),
        ] {
            let pointed = location.clone();
            let gateway = spawn_once(move |_| http_redirect(&location));
            let transport = ReqwestTransport::new();
            let egress = wrap_fetch_outbound(&transport, EgressOptions::default());
            let error = fetch(&egress, &http_url(gateway, "/redirect")).expect_err("a refusal");
            assert_eq!(error.code(), "OUTBOUND_REDIRECT_REFUSED");
            // One request was made. The hop that was not made has a row of
            // its own, without a status.
            let audit = egress.audit_trail();
            assert_eq!(
                audit.iter().map(|call| call.status).collect::<Vec<_>>(),
                [Some(302), None]
            );
            assert_eq!(audit[1].url, pointed);
        }
    }

    #[test]
    fn the_pinned_transport_follows_no_redirect_even_to_its_own_host() {
        let (target, target_reached) = spawn_noting(b"FOLLOWED");
        let host = "webhook-target.invalid";
        let location = format!("http://{host}:{}/next", target.port());
        let gateway = spawn_once(move |_| http_redirect(&location));

        let pinned = ReqwestTransport::pinned(host, IpAddr::V4(Ipv4Addr::LOCALHOST));
        let url = format!("http://{host}:{}/hook", gateway.port());
        let (status, _) = get(&pinned, &url).expect("an answer");
        assert_eq!(status, 302);
        assert!(!target_reached.load(Ordering::SeqCst));
    }
}
