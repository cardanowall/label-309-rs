//! The client's outbound HTTP layer.
//!
//! Before a request is sent, the production transport
//! ([`ReqwestClientTransport`]) applies the checks a call of the verifier
//! passes: only `http` and `https` are called, and a host on the deny list is
//! never contacted. It follows no redirect and reads an answer no further
//! than a fixed size. Tests substitute a capturing [`ClientTransport`] and
//! assert the outgoing request directly.
//!
//! The `reqwest` clients live as long as the transport, so consecutive requests
//! reuse connections and TLS sessions; the time limit is set per request.
//!
//! A proxy the environment names (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`,
//! less the hosts in `NO_PROXY`) is used for every host but this machine. A
//! request to `localhost`, to an address in 127.0.0.0/8 or to `::1` is always
//! sent directly: such a URL is chosen because nothing leaves the machine, and
//! over plain `http` a proxy would read the credential with the request.

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use crate::verifier::fetch::{
    denied_host_of, HttpMethod, OutboundError, DEFAULT_OUTBOUND_MAX_BYTES,
};

/// One field of a multipart `/uploads` form. Everything is borrowed: the
/// transport copies the value once, into the encoded request body. Its `Debug`
/// output gives the size of the value and not the value.
#[derive(Clone, Copy)]
pub struct MultipartField<'a> {
    /// The form field name (e.g. `target`, `file_0`).
    pub name: &'a str,
    /// The optional filename (`Some` for binary blobs, `None` for text fields).
    pub filename: Option<&'a str>,
    /// The optional MIME type (e.g. `application/octet-stream`).
    pub content_type: Option<&'a str>,
    /// The field's raw bytes.
    pub value: &'a [u8],
}

impl std::fmt::Debug for MultipartField<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MultipartField")
            .field("name", &self.name)
            .field("filename", &self.filename)
            .field("content_type", &self.content_type)
            .field("value_bytes", &self.value.len())
            .finish()
    }
}

/// The body of a client request, borrowed from the caller so that sending the
/// same request again after a transient failure costs no copy on its side. Its
/// `Debug` output gives the size of the body and not the body.
#[derive(Clone, Copy)]
pub enum RequestBody<'a> {
    /// No body (e.g. a `GET`).
    None,
    /// A compact-JSON string body.
    Json(&'a str),
    /// A multipart form body (the single-shot `/uploads` path).
    Multipart(&'a [MultipartField<'a>]),
    /// A raw binary body (the resumable-upload chunk `PUT` path). Carries the
    /// chunk's `application/octet-stream` bytes without the multipart framing.
    Bytes(&'a [u8]),
}

impl std::fmt::Debug for RequestBody<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RequestBody::None => f.write_str("None"),
            RequestBody::Json(json) => write!(f, "Json(<{} bytes>)", json.len()),
            RequestBody::Multipart(fields) => f.debug_tuple("Multipart").field(fields).finish(),
            RequestBody::Bytes(bytes) => write!(f, "Bytes(<{} bytes>)", bytes.len()),
        }
    }
}

/// A multipart boundary for one request.
///
/// A file that contains the boundary would be cut at it, and whoever made the
/// file may know this source: so it is drawn at random each time, and no file
/// can contain it but by a chance of one in 2^128.
fn draw_multipart_boundary() -> Result<String, getrandom::Error> {
    let mut random = [0u8; 16];
    getrandom::fill(&mut random)?;
    Ok(format!("label309-{}", crate::hex::encode(&random)))
}

/// Serialise multipart fields into the raw `multipart/form-data` body bytes.
///
/// `reqwest`'s `multipart` cargo feature is not enabled, so the form is written
/// by hand; the receiver learns the boundary from the `Content-Type` header.
fn encode_multipart(fields: &[MultipartField<'_>], boundary: &str) -> Vec<u8> {
    let framing = (160 + boundary.len()) * (fields.len() + 1);
    let payload: usize = fields.iter().map(|field| field.value.len()).sum();
    let mut out: Vec<u8> = Vec::with_capacity(framing + payload);
    for field in fields {
        out.extend_from_slice(b"--");
        out.extend_from_slice(boundary.as_bytes());
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(b"Content-Disposition: form-data; name=\"");
        out.extend_from_slice(field.name.as_bytes());
        out.push(b'"');
        if let Some(filename) = field.filename {
            out.extend_from_slice(b"; filename=\"");
            out.extend_from_slice(filename.as_bytes());
            out.push(b'"');
        }
        out.extend_from_slice(b"\r\n");
        if let Some(ct) = field.content_type {
            out.extend_from_slice(b"Content-Type: ");
            out.extend_from_slice(ct.as_bytes());
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(field.value);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"--");
    out.extend_from_slice(boundary.as_bytes());
    out.extend_from_slice(b"--\r\n");
    out
}

/// The longest wait a `Retry-After` header can ask for, in seconds. A larger
/// value is honoured up to this bound, so a gateway (or anything between it and
/// the client) cannot park a caller for hours.
pub const MAX_RETRY_AFTER_SECONDS: u64 = 300;

/// Read a `Retry-After` header value as whole seconds.
///
/// Only the delay form counts, and only when it is one to nine ASCII digits
/// with nothing around them; the result is capped at
/// [`MAX_RETRY_AFTER_SECONDS`]. A date, a sign, a space, an exponent or a hex
/// prefix yields `None`, which callers treat as "no hint". The three SDKs read
/// the header identically, so the same answer paces them the same way.
#[must_use]
pub fn parse_retry_after(value: &str) -> Option<u64> {
    if value.is_empty() || value.len() > 9 || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    value
        .parse::<u64>()
        .ok()
        .map(|seconds| seconds.min(MAX_RETRY_AFTER_SECONDS))
}

/// The response headers the HTTP-error mapping consumes.
#[derive(Debug, Clone, Default)]
pub struct ResponseHeaders {
    /// `X-Request-Id` response header, when present.
    pub request_id: Option<String>,
    /// `Retry-After` response header as whole seconds, when present and valid.
    /// A transport fills it through [`parse_retry_after`].
    pub retry_after_seconds: Option<u64>,
}

impl ResponseHeaders {
    /// Pick the two headers out of a `reqwest` header map.
    fn from_header_map(headers: &reqwest::header::HeaderMap) -> Self {
        let text = |name: &str| headers.get(name).and_then(|value| value.to_str().ok());
        Self {
            request_id: text("x-request-id").map(str::to_string),
            retry_after_seconds: text("retry-after").and_then(parse_retry_after),
        }
    }
}

/// One client-level HTTP response: status, body, and the two error-mapping
/// headers.
#[derive(Debug, Clone)]
pub struct ClientResponse {
    /// HTTP status code.
    pub status: u16,
    /// The response body bytes, never more than the size an answer is read to.
    pub body: Vec<u8>,
    /// The `X-Request-Id` / `Retry-After` headers the error mapping reads.
    pub headers: ResponseHeaders,
}

/// A transport that can also surface the two response headers the error mapping
/// needs.
///
/// The production path is [`ReqwestClientTransport`]; tests implement this
/// directly to stub responses and capture requests.
pub trait ClientTransport {
    /// Perform one request and return the status, body, and error-mapping
    /// headers.
    ///
    /// `timeout` bounds the whole exchange, from sending the request to the
    /// last byte of the response body. The client computes it per request (a
    /// large upload gets longer than a status read), so an implementation must
    /// apply the value it is given rather than a fixed limit of its own, and
    /// report a limit that was reached as [`OutboundError::Timeout`].
    ///
    /// # Errors
    ///
    /// Returns the egress [`OutboundError`] for a deny-host short circuit, a
    /// protocol/method rejection, an over-cap body, a reached time limit, or a
    /// transport failure.
    fn send(
        &self,
        url: &str,
        method: HttpMethod,
        headers: &[(String, String)],
        body: &RequestBody<'_>,
        timeout: Duration,
    ) -> Result<ClientResponse, OutboundError>;
}

impl<T: ClientTransport + ?Sized> ClientTransport for Arc<T> {
    fn send(
        &self,
        url: &str,
        method: HttpMethod,
        headers: &[(String, String)],
        body: &RequestBody<'_>,
        timeout: Duration,
    ) -> Result<ClientResponse, OutboundError> {
        (**self).send(url, method, headers, body, timeout)
    }
}

/// The longest a connection attempt may take. A host that does not answer the
/// handshake is given up on well before the request's own limit, which is sized
/// for the gateway's work rather than for reaching it.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// The TCP keep-alive interval. Probes detect a socket whose peer vanished
/// without closing it, so a blocked read fails instead of waiting out the
/// request's whole limit (or, on an event stream, its silence limit).
const TCP_KEEPALIVE: Duration = Duration::from_secs(20);

/// The production transport, on blocking `reqwest`.
///
/// Deny-host patterns default to none for the client (the gateway base URL is
/// the caller's own chosen host, not a third-party storage endpoint).
///
/// A proxy from the environment is used for every host except this machine
/// (`localhost`, 127.0.0.0/8, `::1`), which is always contacted directly.
///
/// The transport owns its blocking `reqwest` clients, each built on first
/// use. Like any blocking `reqwest` client they must be used and dropped
/// outside an async executor's worker threads.
#[derive(Default)]
pub struct ReqwestClientTransport {
    deny_hosts: Vec<String>,
    /// The client for every host but this machine. It takes its proxy from
    /// the environment.
    client: OnceLock<Result<reqwest::blocking::Client, String>>,
    /// The client for this machine, which has no proxy.
    direct: OnceLock<Result<reqwest::blocking::Client, String>>,
}

/// Whether a request URL names this machine: the host `localhost`, an address
/// in 127.0.0.0/8, or `::1`. It is read off the parsed host, so every spelling
/// of such an address counts and a name that only contains one does not.
pub(crate) fn names_this_machine(url: &str) -> bool {
    let Ok(url) = url::Url::parse(url) else {
        return false;
    };
    match url.host() {
        Some(url::Host::Domain(name)) => name == "localhost",
        Some(url::Host::Ipv4(address)) => address.is_loopback(),
        Some(url::Host::Ipv6(address)) => address.is_loopback(),
        None => false,
    }
}

impl ReqwestClientTransport {
    /// A transport with no deny-host patterns (the client default).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A transport that rejects the supplied deny-host patterns.
    #[must_use]
    pub fn with_deny_hosts(deny_hosts: Vec<String>) -> Self {
        Self {
            deny_hosts,
            ..Self::default()
        }
    }

    /// What refuses a request before a connection is attempted: an address
    /// that is not `http` or `https`, and a host on the deny list.
    fn admit(&self, url: &str) -> Result<(), OutboundError> {
        let scheme = url::Url::parse(url)
            .map(|parsed| parsed.scheme().to_string())
            .ok();
        if !matches!(scheme.as_deref(), Some("http" | "https")) {
            return Err(OutboundError::UnsupportedProtocol {
                protocol: scheme
                    .map(|scheme| format!("{scheme}:"))
                    .unwrap_or_default(),
                url: url.to_string(),
            });
        }
        match denied_host_of(url, &self.deny_hosts) {
            Some(host) => Err(OutboundError::DenyHost {
                host,
                url: url.to_string(),
            }),
            None => Ok(()),
        }
    }

    /// The `reqwest` client for this URL, built the first time a request
    /// needs it.
    fn client(&self, url: &str) -> Result<&reqwest::blocking::Client, OutboundError> {
        let direct = names_this_machine(url);
        let slot = if direct { &self.direct } else { &self.client };
        slot.get_or_init(|| {
            // Every request carries its own limit; the default of the client
            // would silently cut a long upload short.
            build_client(direct, None)
        })
        .as_ref()
        .map_err(|message| OutboundError::Configuration {
            url: url.to_string(),
            message: message.clone(),
        })
    }
}

/// Build one `reqwest` client.
///
/// `longest_silence` is the limit of the client itself, which `reqwest`
/// applies to the wait for the response headers and then to each read of the
/// body on its own. The limit of a single request is another thing: it ends
/// the whole exchange, its body included.
fn build_client(
    direct: bool,
    longest_silence: Option<Duration>,
) -> Result<reqwest::blocking::Client, String> {
    let builder = reqwest::blocking::Client::builder()
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(longest_silence)
        .tcp_keepalive(TCP_KEEPALIVE)
        // Never follow redirects: the deny-host / SSRF guard checks only the
        // original URL, so an un-rechecked `Location` hop could pivot into a
        // blocked host. A 3xx surfaces as a non-2xx status to the caller.
        .redirect(reqwest::redirect::Policy::none());
    // A request to this machine handed to a proxy would leave it.
    let builder = if direct { builder.no_proxy() } else { builder };
    builder.build().map_err(|e| e.to_string())
}

impl std::fmt::Debug for ReqwestClientTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReqwestClientTransport")
            .field("deny_hosts", &self.deny_hosts)
            .finish_non_exhaustive()
    }
}

/// Whether a `reqwest` failure is a TLS handshake the client refused: an
/// untrusted, expired or mismatched certificate, or a protocol mismatch. The
/// TLS layer reports all of these as an `InvalidData` I/O error under the
/// connect error, which no plain network fault produces.
fn is_tls_refusal(error: &reqwest::Error) -> bool {
    let mut source = std::error::Error::source(error);
    while let Some(cause) = source {
        if cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|io| io.kind() == std::io::ErrorKind::InvalidData)
        {
            return true;
        }
        source = cause.source();
    }
    false
}

/// Sort a failed `reqwest` send into the egress error kinds: a reached limit,
/// a request that can never succeed as set up, or a network fault.
fn send_error(error: &reqwest::Error, url: &str, timeout: Duration) -> OutboundError {
    if error.is_timeout() {
        return timeout_error(url, timeout);
    }
    if error.is_builder() || (error.is_connect() && is_tls_refusal(error)) {
        return OutboundError::Configuration {
            url: url.to_string(),
            message: error.to_string(),
        };
    }
    OutboundError::Transport {
        url: url.to_string(),
        message: error.to_string(),
    }
}

fn timeout_error(url: &str, timeout: Duration) -> OutboundError {
    OutboundError::Timeout {
        url: url.to_string(),
        timeout_ms: u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX),
    }
}

/// Whether a body-read failure is `reqwest` reporting its time limit.
fn is_read_timeout(error: &std::io::Error) -> bool {
    error.kind() == std::io::ErrorKind::TimedOut
        || error
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<reqwest::Error>())
            .is_some_and(reqwest::Error::is_timeout)
}

/// Stream the response body, aborting the instant the running total exceeds the
/// cap. The size guard never trusts `Content-Length`. `timeout` is the limit the
/// request was sent with; it covers the body too, so a body that keeps trickling
/// in cannot stretch a request past it.
fn read_body_capped(
    mut resp: reqwest::blocking::Response,
    url: &str,
    max_bytes: u64,
    timeout: Duration,
) -> Result<Vec<u8>, OutboundError> {
    use std::io::Read;
    let mut out: Vec<u8> = Vec::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = resp.read(&mut buf).map_err(|e| {
            if is_read_timeout(&e) {
                timeout_error(url, timeout)
            } else {
                OutboundError::Transport {
                    url: url.to_string(),
                    message: e.to_string(),
                }
            }
        })?;
        if n == 0 {
            break;
        }
        if out.len() as u64 + n as u64 > max_bytes {
            return Err(OutboundError::BodyTooLarge {
                url: url.to_string(),
                limit_bytes: max_bytes,
            });
        }
        out.extend_from_slice(&buf[..n]);
    }
    Ok(out)
}

/// One opened streaming response: the HTTP status, the two error-mapping
/// headers, and the raw body reader.
///
/// Unlike [`ClientResponse`], the body is NOT buffered: the caller reads it
/// incrementally (an SSE consumer parses frames as they arrive and bounds its
/// own memory). On a non-2xx status the body is still returned so the caller
/// can read a bounded error document.
pub struct StreamingResponse {
    /// HTTP status code.
    pub status: u16,
    /// The `X-Request-Id` / `Retry-After` headers the error mapping reads.
    pub headers: ResponseHeaders,
    /// The response body as an incremental reader.
    pub body: Box<dyn std::io::Read>,
}

/// Options for opening one streaming connection.
#[derive(Debug, Clone, Copy)]
pub struct StreamOpenOptions {
    /// The longest silence the consumer accepts on this connection. A stream
    /// has no limit on its total lifetime; what marks it dead is going this
    /// long without a byte (the gateway sends a keep-alive comment well inside
    /// the window). A consumer with a deadline of its own passes the smaller of
    /// the two, so a silent connection cannot hold a blocking read past it.
    pub idle_timeout: Duration,
}

/// A transport that can hold a long-lived streaming response open.
///
/// The buffered [`ClientTransport`] cannot serve a server-sent-event stream: it
/// reads the whole body before returning, and an SSE body never ends. This
/// separate seam opens a `GET` and hands back the body as a reader; the
/// production implementation is [`ReqwestClientTransport`], and tests substitute
/// a scripted reader.
pub trait StreamingTransport {
    /// Open one streaming `GET` and return the status, headers, and body reader.
    ///
    /// An implementation must honour [`StreamOpenOptions::idle_timeout`]: the
    /// response headers must arrive within it, and afterwards every read of the
    /// body must either yield bytes within it or fail, so a caller is never
    /// blocked on a connection that has gone quiet.
    ///
    /// # Errors
    ///
    /// Returns the egress [`OutboundError`] for a deny-host short circuit, a
    /// protocol rejection, or a connection-level transport failure. A non-2xx
    /// HTTP status is NOT an error here — the caller decides its retry policy.
    fn open_stream(
        &self,
        url: &str,
        headers: &[(String, String)],
        options: &StreamOpenOptions,
    ) -> Result<StreamingResponse, OutboundError>;
}

impl<T: StreamingTransport + ?Sized> StreamingTransport for Arc<T> {
    fn open_stream(
        &self,
        url: &str,
        headers: &[(String, String)],
        options: &StreamOpenOptions,
    ) -> Result<StreamingResponse, OutboundError> {
        (**self).open_stream(url, headers, options)
    }
}

impl StreamingTransport for ReqwestClientTransport {
    fn open_stream(
        &self,
        url: &str,
        headers: &[(String, String)],
        options: &StreamOpenOptions,
    ) -> Result<StreamingResponse, OutboundError> {
        // The same pre-flight as a buffered request, so that the streaming
        // seam cannot reach a host the buffered seam would refuse.
        self.admit(url)?;

        // The connection may live for hours, but no single read waits longer
        // than this for a byte. That limit belongs to a client, and a stream
        // holds its connection alone, so it gets a client of its own.
        let client = build_client(names_this_machine(url), Some(options.idle_timeout)).map_err(
            |message| OutboundError::Configuration {
                url: url.to_string(),
                message,
            },
        )?;
        let mut request = client.get(url);
        for (k, v) in headers {
            request = request.header(k.as_str(), v.as_str());
        }
        let response = request
            .send()
            .map_err(|e| send_error(&e, url, options.idle_timeout))?;

        Ok(StreamingResponse {
            status: response.status().as_u16(),
            headers: ResponseHeaders::from_header_map(response.headers()),
            body: Box::new(response),
        })
    }
}

impl ClientTransport for ReqwestClientTransport {
    fn send(
        &self,
        url: &str,
        method: HttpMethod,
        headers: &[(String, String)],
        body: &RequestBody<'_>,
        timeout: Duration,
    ) -> Result<ClientResponse, OutboundError> {
        self.admit(url)?;
        let client = self.client(url)?;

        let method = match method {
            HttpMethod::Get => reqwest::Method::GET,
            HttpMethod::Post => reqwest::Method::POST,
            HttpMethod::Put => reqwest::Method::PUT,
            HttpMethod::Delete => reqwest::Method::DELETE,
        };
        let mut req = client.request(method, url).timeout(timeout);
        for (k, v) in headers {
            req = req.header(k.as_str(), v.as_str());
        }
        // Each arm makes the one owned copy `reqwest` needs. A binary body
        // brings its own content-type (the multipart boundary, or
        // `application/octet-stream` for a chunk); the header list
        // deliberately omits one on those paths.
        req = match *body {
            RequestBody::None => req,
            RequestBody::Json(json) => req.body(json.to_owned()),
            RequestBody::Multipart(fields) => {
                let boundary =
                    draw_multipart_boundary().map_err(|error| OutboundError::Configuration {
                        url: url.to_string(),
                        message: format!("no randomness for the multipart boundary: {error}"),
                    })?;
                req.header(
                    "content-type",
                    format!("multipart/form-data; boundary={boundary}"),
                )
                .body(encode_multipart(fields, &boundary))
            }
            RequestBody::Bytes(bytes) => req
                .header("content-type", "application/octet-stream")
                .body(bytes.to_vec()),
        };

        let resp = req.send().map_err(|e| send_error(&e, url, timeout))?;
        let status = resp.status().as_u16();
        let headers = ResponseHeaders::from_header_map(resp.headers());
        let body = read_body_capped(resp, url, DEFAULT_OUTBOUND_MAX_BYTES, timeout)?;
        Ok(ClientResponse {
            status,
            body,
            headers,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{
        draw_multipart_boundary, encode_multipart, parse_retry_after, MultipartField, RequestBody,
        MAX_RETRY_AFTER_SECONDS,
    };

    /// The shared `Retry-After` vectors: the same header yields the same wait
    /// in every SDK.
    #[test]
    fn retry_after_vectors() {
        let document: serde_json::Value =
            serde_json::from_str(include_str!("../../tests/fixtures/client/retry-after.json"))
                .expect("the retry-after vectors parse");
        let vectors = document["vectors"].as_array().expect("a vectors array");
        assert!(!vectors.is_empty());
        for vector in vectors {
            let header = vector["header"].as_str().expect("a header string");
            assert_eq!(
                parse_retry_after(header),
                vector["seconds"].as_u64(),
                "header {header:?}"
            );
        }
        assert_eq!(MAX_RETRY_AFTER_SECONDS, 300);
    }

    /// Pin the exact `/uploads` wire bytes. `reqwest`'s `multipart` feature is
    /// disabled, so `encode_multipart` is the production body encoder; a
    /// boundary/CRLF regression here would silently corrupt every upload. The
    /// snapshot is asserted as a UTF-8 string so a CRLF drift is legible in the
    /// failure diff (every field value here is printable ASCII).
    #[test]
    fn encode_multipart_emits_exact_rfc2046_bytes() {
        let fields = vec![
            MultipartField {
                name: "target",
                filename: None,
                content_type: None,
                value: b"arweave",
            },
            MultipartField {
                name: "file_0",
                filename: Some("file_0.bin"),
                content_type: Some("application/octet-stream"),
                value: b"AB",
            },
            MultipartField {
                name: "file_1",
                filename: Some("file_1.bin"),
                content_type: Some("application/octet-stream"),
                value: b"CD",
            },
        ];

        let b = "boundary-of-this-test";
        let raw = encode_multipart(&fields, b);
        let expected = format!(
            "--{b}\r\n\
             Content-Disposition: form-data; name=\"target\"\r\n\
             \r\n\
             arweave\r\n\
             --{b}\r\n\
             Content-Disposition: form-data; name=\"file_0\"; filename=\"file_0.bin\"\r\n\
             Content-Type: application/octet-stream\r\n\
             \r\n\
             AB\r\n\
             --{b}\r\n\
             Content-Disposition: form-data; name=\"file_1\"; filename=\"file_1.bin\"\r\n\
             Content-Type: application/octet-stream\r\n\
             \r\n\
             CD\r\n\
             --{b}--\r\n"
        );

        assert_eq!(
            String::from_utf8(raw.clone()).expect("encoder emits UTF-8 for ASCII inputs"),
            expected,
            "multipart wire bytes drifted (boundary / CRLF / header structure)"
        );

        // Cross-check structural invariants independent of the string snapshot:
        // CRLF-terminated, exactly one closing `--boundary--` delimiter, and a
        // leading `--boundary` opener per the three fields.
        assert!(raw.ends_with(format!("--{b}--\r\n").as_bytes()));
        let opener = format!("--{b}\r\n");
        let opener_count = expected.matches(&opener).count();
        assert_eq!(opener_count, 3, "one opening delimiter per field");
    }

    /// A file that carries the boundary of one upload cannot cut another short.
    #[test]
    fn every_request_draws_a_boundary_of_its_own() {
        let first = draw_multipart_boundary().expect("randomness");
        let second = draw_multipart_boundary().expect("randomness");
        assert_ne!(first, second);
        // The most a boundary may have.
        assert!(first.len() <= 70);
    }

    #[test]
    fn the_debug_output_of_a_body_does_not_hold_its_bytes() {
        let secret = "the-content-of-the-file";
        let fields = [MultipartField {
            name: "file_0",
            filename: None,
            content_type: None,
            value: secret.as_bytes(),
        }];
        for body in [
            RequestBody::Json(secret),
            RequestBody::Bytes(secret.as_bytes()),
            RequestBody::Multipart(&fields),
        ] {
            let printed = format!("{body:?}");
            assert!(!printed.contains(secret), "{printed}");
            // The first bytes, as a list of numbers.
            assert!(!printed.contains("116, 104"), "{printed}");
        }
    }

    /// A binary (non-UTF-8) field value must pass through the encoder verbatim,
    /// framed by the same CRLF delimiters.
    #[test]
    fn encode_multipart_passes_binary_value_through_verbatim() {
        let fields = vec![MultipartField {
            name: "file_0",
            filename: Some("file_0.bin"),
            content_type: Some("application/octet-stream"),
            value: &[0x00, 0xff, 0x0d, 0x0a, 0xaa],
        }];
        let b = "boundary-of-this-test";
        let raw = encode_multipart(&fields, b);
        let header = format!(
            "--{b}\r\n\
             Content-Disposition: form-data; name=\"file_0\"; filename=\"file_0.bin\"\r\n\
             Content-Type: application/octet-stream\r\n\
             \r\n"
        );
        let mut expected = header.into_bytes();
        expected.extend_from_slice(&[0x00, 0xff, 0x0d, 0x0a, 0xaa]);
        expected.extend_from_slice(b"\r\n");
        expected.extend_from_slice(format!("--{b}--\r\n").as_bytes());
        assert_eq!(raw, expected);
    }
}
