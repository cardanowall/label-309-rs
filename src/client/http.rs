//! Shared request-building and response-handling plumbing for the namespaces.
//!
//! The three namespaces (`poe`, `records`, `account`) and the publish helpers
//! all build the same auth/content headers, give every request its time limit,
//! check a success body the same way, and raise the same typed
//! [`Label309HttpError`] on a non-2xx response. That logic lives here once.

use std::time::Duration;

use crate::client::errors::{parse_http_error, Label309HttpError, ParseHttpErrorArgs};
use crate::client::events::PoeStatusSnapshot;
use crate::client::retry::Clock;
use crate::client::transport::{ClientResponse, ClientTransport, RequestBody, StreamingTransport};
use crate::verifier::fetch::{HttpMethod, OutboundError};

/// A 2xx answer the client cannot rely on: the body is empty, is not JSON, or
/// lacks a field the call needs (a quote without an id, an upload entry that is
/// neither stored, refused nor accepted, …). Treating such a body as success
/// would hand the caller an empty value where a URI or an id belongs, so the
/// call fails instead.
///
/// The error names the HTTP status and the endpoint only. It never carries the
/// response body or the API key, so it is safe to log.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("the gateway answered {http_status} on {endpoint} with a body the client cannot use")]
pub struct MalformedResponseError {
    /// The 2xx status the gateway answered with.
    pub http_status: u16,
    /// The resource suffix the request went to, e.g. `/poe/quote`.
    pub endpoint: String,
}

/// The error a namespace call returns.
///
/// The [`Label309HttpError`] is boxed because it carries the full RFC 7807
/// document; the box keeps `Result<T, ClientError>` small on the success path.
#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    /// A typed RFC 7807 error from the gateway (non-2xx response).
    #[error(transparent)]
    Http(#[from] Box<Label309HttpError>),
    /// An outbound egress failure (deny-host, protocol/method, over-cap body, a
    /// reached time limit, or a transport error).
    #[error(transparent)]
    Outbound(#[from] OutboundError),
    /// A 2xx whose body is not an answer the client can rely on.
    #[error(transparent)]
    Malformed(#[from] MalformedResponseError),
    /// The gateway accepted the publish request but reports the record as
    /// failed for good. This happens when the same bytes were published before
    /// and that publish failed terminally: the answer is a deduplicated echo of
    /// the failed record, not a new submission, so it is not a success.
    #[error("PoE {} failed for good and will not reach the chain", .0.id)]
    PoeFailed(Box<PoeStatusSnapshot>),
}

impl ClientError {
    /// Whether the same request may succeed when it is sent again: a network
    /// fault, a reached time limit, or one of the statuses a gateway uses for
    /// "not now" (408, 429 and 5xx). Every other failure is final.
    #[must_use]
    pub fn is_transient(&self) -> bool {
        match self {
            ClientError::Http(error) => {
                let status = error.http_status();
                status == 408 || status == 429 || (500..600).contains(&status)
            }
            ClientError::Outbound(error) => matches!(
                error,
                OutboundError::Transport { .. }
                    | OutboundError::Timeout { .. }
                    | OutboundError::Idle { .. }
            ),
            ClientError::Malformed(_) | ClientError::PoeFailed(_) => false,
        }
    }

    /// The wait the gateway asked for with a `Retry-After` header, when the
    /// failure is an HTTP error that carried a valid one.
    pub(crate) fn retry_after(&self) -> Option<Duration> {
        match self {
            ClientError::Http(error) => error.retry_after_seconds().map(Duration::from_secs),
            _ => None,
        }
    }
}

/// How long the client waits for one request, from sending it to the last byte
/// of the answer.
///
/// Two base limits cover every buffered request. A request that carries or
/// settles content gets extra time in proportion to its size, on top of the
/// base, so a large upload on a slow link is not cut off while it is still
/// making progress. The event stream is not bounded by either: it has no total
/// limit and is only given up on after a long silence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientTimeouts {
    /// The limit for a request during which the gateway stores nothing: a
    /// quote, a publish, a status read, a session create. Also the base for a
    /// chunk `PUT`, which adds one second per 64 KiB of chunk.
    pub request: Duration,
    /// The base limit for a request the gateway answers only after it stored
    /// content, which can take minutes: a single-shot upload (plus one second
    /// per 64 KiB of files) and a session `complete` (plus one second per
    /// 32 MiB of session).
    pub upload: Duration,
}

impl Default for ClientTimeouts {
    fn default() -> Self {
        Self {
            request: Duration::from_secs(60),
            upload: Duration::from_secs(330),
        }
    }
}

/// The slowest upload link the limits are sized for, in bytes per second.
const SLOWEST_LINK_BYTES_PER_SECOND: u64 = 64 * 1024;

/// The slowest rate at which the gateway is expected to assemble and hash an
/// uploaded session, in bytes per second.
const SLOWEST_ASSEMBLY_BYTES_PER_SECOND: u64 = 32 * 1024 * 1024;

/// The time `bytes` take at `bytes_per_second`, rounded down to a whole
/// millisecond so the three SDKs arrive at the same limit.
fn transfer_time(bytes: u64, bytes_per_second: u64) -> Duration {
    let millis = u128::from(bytes) * 1000 / u128::from(bytes_per_second);
    Duration::from_millis(u64::try_from(millis).unwrap_or(u64::MAX))
}

impl ClientTimeouts {
    /// The limit for a chunk `PUT` of `bytes`.
    pub(crate) fn chunk_put(&self, bytes: u64) -> Duration {
        self.request
            .saturating_add(transfer_time(bytes, SLOWEST_LINK_BYTES_PER_SECOND))
    }

    /// The limit for a single-shot upload carrying `bytes` of files.
    pub(crate) fn single_shot(&self, bytes: u64) -> Duration {
        self.upload
            .saturating_add(transfer_time(bytes, SLOWEST_LINK_BYTES_PER_SECOND))
    }

    /// The limit for completing a session of `bytes`.
    pub(crate) fn complete(&self, bytes: u64) -> Duration {
        self.upload
            .saturating_add(transfer_time(bytes, SLOWEST_ASSEMBLY_BYTES_PER_SECOND))
    }
}

/// The resolved per-namespace configuration: the opaque bearer key, the gateway
/// base URL (trailing slash stripped), the time limits, and the shared
/// transports and clock.
pub struct NamespaceConfig<'t> {
    /// The opaque bearer key, forwarded as `Authorization: Bearer <key>`.
    pub api_key: Option<String>,
    /// The gateway base URL with any single trailing slash removed.
    pub base_url: String,
    /// The per-request time limits.
    pub timeouts: ClientTimeouts,
    /// The shared outbound transport.
    pub transport: &'t dyn ClientTransport,
    /// The streaming transport behind the event-stream APIs, when the client was
    /// constructed with one. `None` makes those APIs return
    /// [`PoeEventsError::StreamingUnsupported`](crate::client::PoeEventsError::StreamingUnsupported).
    pub stream_transport: Option<&'t dyn StreamingTransport>,
    /// The clock every wait runs on: the pause before a retry, between two
    /// polls of an upload attempt, and before an event-stream reconnect.
    pub clock: &'t dyn Clock,
}

impl std::fmt::Debug for NamespaceConfig<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The key is a credential: its presence is shown, its value never.
        f.debug_struct("NamespaceConfig")
            .field("api_key", &self.api_key.as_ref().map(|_| "<redacted>"))
            .field("base_url", &self.base_url)
            .field("timeouts", &self.timeouts)
            .field("streaming", &self.stream_transport.is_some())
            .finish_non_exhaustive()
    }
}

/// One request to a gateway resource.
pub(crate) struct Request<'a> {
    pub method: HttpMethod,
    /// The bare resource suffix appended to the base URL, e.g. `/poe/quote`.
    /// It is also what an error names, so it never includes the query.
    pub endpoint: &'a str,
    /// The encoded query string without its `?`; empty for none.
    pub query: &'a str,
    /// The caller's idempotency key, sent as given.
    pub idempotency_key: Option<&'a str>,
    /// Headers only this request has (the length and digest of a chunk).
    pub headers: &'a [(String, String)],
    pub body: RequestBody<'a>,
    pub timeout: Duration,
}

/// Whether a value the caller supplies may travel in a request header:
/// visible ASCII only, so no space, line break, control or non-ASCII
/// character. An HTTP stack that refuses a header value may quote it in its
/// error, and a credential must never end up in error text, so such a value
/// is turned down here, by an error that names the setting and not the value.
pub(crate) fn is_header_value(value: &str) -> bool {
    value.bytes().all(|byte| (0x21..=0x7e).contains(&byte))
}

/// What the refusal of such a value says. It never contains the value.
pub(crate) fn not_a_header_value(setting: &str) -> String {
    format!(
        "Label309Client: {setting} may contain visible ASCII characters only \
         (no spaces, line breaks or other control characters)."
    )
}

impl NamespaceConfig<'_> {
    /// The error for a caller-supplied `setting` that cannot travel in a
    /// header of a request to `endpoint`.
    pub(crate) fn unsendable(&self, setting: &str, endpoint: &str) -> ClientError {
        ClientError::Outbound(OutboundError::Configuration {
            url: format!("{}{endpoint}", self.base_url),
            message: not_a_header_value(setting),
        })
    }

    /// The headers of a request. This is the one place where a value the
    /// caller supplied becomes a header, so it is where such a value is
    /// checked: no request leaves with one the transport would have to
    /// refuse.
    fn headers(&self, request: &Request<'_>) -> Result<Vec<(String, String)>, ClientError> {
        let mut headers = Vec::with_capacity(4 + request.headers.len());
        // A body that brings its own content type (a multipart form carries
        // its boundary, a chunk is an octet stream) has it set by the
        // transport.
        if matches!(request.body, RequestBody::None | RequestBody::Json(_)) {
            headers.push(("content-type".to_string(), "application/json".to_string()));
        }
        headers.push(("accept".to_string(), "application/json".to_string()));
        if let Some(key) = &self.api_key {
            if !is_header_value(key) {
                return Err(self.unsendable("api_key", request.endpoint));
            }
            headers.push(("authorization".to_string(), format!("Bearer {key}")));
        }
        if let Some(key) = request.idempotency_key {
            if !is_header_value(key) {
                return Err(self.unsendable("idempotency_key", request.endpoint));
            }
            headers.push(("idempotency-key".to_string(), key.to_string()));
        }
        headers.extend(request.headers.iter().cloned());
        Ok(headers)
    }

    /// Send a request and return the raw [`ClientResponse`] for ANY HTTP
    /// status, failing only on a transport/egress failure.
    ///
    /// The resumable-upload driver speaks a protocol in which several non-2xx
    /// codes are signals rather than errors: a `402` at session create is a
    /// funding decision, a `409 incomplete-upload` at complete is a cue to
    /// send chunks again, a `404` on a delete means the session is already
    /// gone. Such callers branch on the status themselves.
    pub(crate) fn send_raw(&self, request: &Request<'_>) -> Result<ClientResponse, ClientError> {
        let mut url = String::with_capacity(
            self.base_url.len() + request.endpoint.len() + request.query.len() + 1,
        );
        url.push_str(&self.base_url);
        url.push_str(request.endpoint);
        if !request.query.is_empty() {
            url.push('?');
            url.push_str(request.query);
        }
        let headers = self.headers(request)?;
        Ok(self.transport.send(
            &url,
            request.method,
            &headers,
            &request.body,
            request.timeout,
        )?)
    }

    /// Send a request and raise the typed error on a non-2xx status. On
    /// success the raw [`ClientResponse`] is returned so the caller can read
    /// the body (and the HTTP status, for dedup-hit detection).
    pub(crate) fn send(&self, request: &Request<'_>) -> Result<ClientResponse, ClientError> {
        ensure_ok(self.send_raw(request)?)
    }

    /// `GET` a resource and read its answer.
    pub(crate) fn get<T: Answer>(&self, endpoint: &str, query: &str) -> Result<T, ClientError> {
        let response = self.send(&Request {
            method: HttpMethod::Get,
            endpoint,
            query,
            idempotency_key: None,
            headers: &[],
            body: RequestBody::None,
            timeout: self.timeouts.request,
        })?;
        decode(&response, endpoint)
    }

    /// `POST` a JSON body to a resource that stores nothing while the request
    /// is open, and return the 2xx response.
    pub(crate) fn post_json(
        &self,
        endpoint: &str,
        body: &serde_json::Value,
        idempotency_key: Option<&str>,
    ) -> Result<ClientResponse, ClientError> {
        // `Value`'s `Display` is compact JSON and cannot fail.
        let body = body.to_string();
        self.send(&Request {
            method: HttpMethod::Post,
            endpoint,
            query: "",
            idempotency_key,
            headers: &[],
            body: RequestBody::Json(&body),
            timeout: self.timeouts.request,
        })
    }
}

/// Parse a JSON response body, returning `None` for an empty or non-JSON body.
fn read_json(body: &[u8]) -> Option<serde_json::Value> {
    if body.is_empty() {
        return None;
    }
    serde_json::from_slice(body).ok()
}

/// The typed error a non-2xx response stands for.
pub(crate) fn http_error(response: &ClientResponse) -> ClientError {
    ClientError::Http(Box::new(parse_http_error(ParseHttpErrorArgs {
        http_status: response.status,
        body: read_json(&response.body),
        request_id: response.headers.request_id.clone(),
        retry_after_seconds: response.headers.retry_after_seconds,
    })))
}

/// Raise the most specific [`ClientError::Http`] on a non-2xx response;
/// otherwise return the response for the caller to read.
pub(crate) fn ensure_ok(response: ClientResponse) -> Result<ClientResponse, ClientError> {
    if (200..300).contains(&response.status) {
        Ok(response)
    } else {
        Err(http_error(&response))
    }
}

/// A success body the client relies on.
///
/// Deserialization already refuses a missing member or one of the wrong type;
/// [`usable`](Self::usable) adds what a deserializer cannot express, such as a
/// string that must not be empty. Members the client does not read are never
/// required, and unknown ones are ignored, so a newer gateway stays readable.
pub(crate) trait Answer: serde::de::DeserializeOwned {
    /// Whether the parsed value can be relied on.
    fn usable(&self) -> bool {
        true
    }
}

/// The error for a 2xx on `endpoint` whose body cannot be used.
pub(crate) fn malformed(response: &ClientResponse, endpoint: &str) -> ClientError {
    ClientError::Malformed(MalformedResponseError {
        http_status: response.status,
        endpoint: endpoint.to_string(),
    })
}

/// Read a success body as `T`, or fail with a [`MalformedResponseError`]. The
/// parser's own message is dropped on purpose: it can quote the body.
pub(crate) fn decode<T: Answer>(
    response: &ClientResponse,
    endpoint: &str,
) -> Result<T, ClientError> {
    match serde_json::from_slice::<T>(&response.body) {
        Ok(value) if value.usable() => Ok(value),
        _ => Err(malformed(response, endpoint)),
    }
}

/// Percent-encode one URL path segment the way `encodeURIComponent` does, so
/// a caller-supplied id (a transaction hash, a record id, a session or attempt
/// id) can never add a segment or a query to the request it is put into.
pub(crate) fn encode_path_segment(segment: &str) -> String {
    let mut out = String::with_capacity(segment.len());
    for byte in segment.bytes() {
        let unreserved = byte.is_ascii_alphanumeric()
            || matches!(
                byte,
                b'-' | b'_' | b'.' | b'!' | b'~' | b'*' | b'\'' | b'(' | b')'
            );
        if unreserved {
            out.push(byte as char);
        } else {
            out.push('%');
            out.push_str(&format!("{byte:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The shared time-limit vectors: the same request size yields the same
    /// limit in every SDK.
    #[test]
    fn time_limit_vectors() {
        let document: serde_json::Value =
            serde_json::from_str(include_str!("../../tests/fixtures/client/timeouts.json"))
                .expect("the time-limit vectors parse");
        let vectors = document["vectors"].as_array().expect("a vectors array");
        assert!(!vectors.is_empty());
        let timeouts = ClientTimeouts::default();
        for vector in vectors {
            let bytes = vector["bytes"].as_u64().expect("a byte count");
            let millis = |limit: Duration| u64::try_from(limit.as_millis()).unwrap();
            assert_eq!(
                Some(millis(timeouts.chunk_put(bytes))),
                vector["chunk_put_ms"].as_u64(),
                "chunk PUT of {bytes} bytes"
            );
            assert_eq!(
                Some(millis(timeouts.single_shot(bytes))),
                vector["single_shot_ms"].as_u64(),
                "single-shot upload of {bytes} bytes"
            );
            assert_eq!(
                Some(millis(timeouts.complete(bytes))),
                vector["complete_ms"].as_u64(),
                "complete of a {bytes}-byte session"
            );
        }
    }

    #[test]
    fn a_size_that_overflows_the_arithmetic_saturates_instead_of_wrapping() {
        let timeouts = ClientTimeouts {
            request: Duration::MAX,
            upload: Duration::MAX,
        };
        assert_eq!(timeouts.chunk_put(u64::MAX), Duration::MAX);
        assert_eq!(timeouts.complete(u64::MAX), Duration::MAX);
    }

    #[test]
    fn path_segments_cannot_escape_their_segment() {
        assert_eq!(encode_path_segment("abc-123_.~"), "abc-123_.~");
        assert_eq!(encode_path_segment("a/b?c#d e"), "a%2Fb%3Fc%23d%20e");
        assert_eq!(encode_path_segment("../x"), "..%2Fx");
    }
}
