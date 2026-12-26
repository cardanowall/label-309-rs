//! Parity tests for the gateway-agnostic HTTP client.
//!
//! These tests pin the exact request bytes the client emits against the shared
//! `poe-request` / `records-request` fixtures, port the RFC 7807 error-mapping
//! cases from the TypeScript / Python `http-error` and per-error tests, exercise
//! the records / publish / batch flows through a capturing transport, and
//! byte-pin the off-host signing helper against the shared
//! `cose/sign1-build.json` corpus. No fixtures are copied — the canonical trees
//! are path-referenced from the sibling packages.
//!
//! The entire binary targets the `client` namespace, so it is compiled only when
//! the `client` feature is enabled.
#![cfg(feature = "client")]

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use cardanowall::client::testing::{passphrase_seal_prepare_with_rng, seal_prepare_with_rng};
use cardanowall::client::{
    encode_passphrase_sealed_record, parse_http_error, passphrase_seal_prepare,
    passphrase_sealed_record, AccountBalance, ClientError, ClientResponse, ClientTransport, Clock,
    HttpErrorKind, InvalidClientConfigError, Label309Client, Label309ClientConfig,
    Label309HttpError, MerkleLeaf, ParseHttpErrorArgs, PassphraseSealPrepareInput,
    PreparedPassphraseSeal, PreparedSeal, PublishBatchEntry, PublishBatchInput,
    PublishBatchResultEntry, PublishContentInput, PublishInput, PublishMerkleInput,
    PublishPrehashedInput, PublishSealedInput, QuoteInput, QuotePreparedPassphraseSealInput,
    RecordsListInput, RequestBody, ResponseHeaders, ResumableSource, ResumableUploadError,
    ResumableUploadErrorKind, ResumableUploadInput, SealPrepareError, SealPrepareInput,
    SealPrepareItem, SealedKemChoice, Signer, SignerError, SubmitPassphraseSealedInput,
    SubmitSealedInput, SupportedHashAlg, UploadEntry, UploadReceipt, UploadsInput,
};
use cardanowall::verifier::fetch::{HttpMethod, OutboundError};

// ---------------------------------------------------------------------------
// Capturing transport
// ---------------------------------------------------------------------------

/// One captured outgoing request, recorded by [`MockTransport`].
#[derive(Debug, Clone)]
struct Captured {
    url: String,
    method: HttpMethod,
    headers: Vec<(String, String)>,
    body: RequestBodySnapshot,
    /// The time limit the client set for this request.
    timeout: Duration,
}

/// A snapshot of one multipart field for assertions.
#[derive(Debug, Clone, PartialEq, Eq)]
struct MultipartFieldSnapshot {
    name: String,
    filename: Option<String>,
    content_type: Option<String>,
    value: Vec<u8>,
}

/// A snapshot of the request body suitable for assertions.
#[derive(Debug, Clone, PartialEq, Eq)]
enum RequestBodySnapshot {
    None,
    Json(String),
    Multipart(Vec<MultipartFieldSnapshot>),
    Bytes(Vec<u8>),
}

impl RequestBodySnapshot {
    fn from(body: &RequestBody<'_>) -> Self {
        match *body {
            RequestBody::None => RequestBodySnapshot::None,
            RequestBody::Json(text) => RequestBodySnapshot::Json(text.to_string()),
            RequestBody::Multipart(fields) => RequestBodySnapshot::Multipart(
                fields
                    .iter()
                    .map(|f| MultipartFieldSnapshot {
                        name: f.name.to_string(),
                        filename: f.filename.map(str::to_string),
                        content_type: f.content_type.map(str::to_string),
                        value: f.value.to_vec(),
                    })
                    .collect(),
            ),
            RequestBody::Bytes(bytes) => RequestBodySnapshot::Bytes(bytes.to_vec()),
        }
    }

    fn as_json(&self) -> &str {
        match self {
            RequestBodySnapshot::Json(s) => s,
            _ => panic!("expected a JSON body, got {self:?}"),
        }
    }

    fn as_bytes(&self) -> &[u8] {
        match self {
            RequestBodySnapshot::Bytes(b) => b,
            _ => panic!("expected a binary body, got {self:?}"),
        }
    }
}

/// What the mock does with the next request: answer it, or fail the way a
/// transport does when no answer arrives.
#[derive(Clone)]
enum Outcome {
    Answer,
    /// The connection failed before an answer arrived.
    NetworkError,
    /// The request's time limit was reached.
    TimedOut,
    /// Store the one file of a single-shot upload at this URI and say so,
    /// naming the digest and size of the bytes that arrived, as a gateway
    /// does, and what storing them was charged when the answer is to name
    /// that.
    StoredUpload {
        uri: String,
        charged_usd_micros: Option<u64>,
    },
}

/// A stubbed outcome the mock returns for the next request.
#[derive(Clone)]
struct StubResponse {
    outcome: Outcome,
    status: u16,
    body: Vec<u8>,
    headers: ResponseHeaders,
}

impl StubResponse {
    fn json(status: u16, value: serde_json::Value) -> Self {
        Self::raw(status, serde_json::to_vec(&value).unwrap())
    }

    /// An answer whose body is these exact bytes, valid JSON or not.
    fn raw(status: u16, body: impl Into<Vec<u8>>) -> Self {
        Self {
            outcome: Outcome::Answer,
            status,
            body: body.into(),
            headers: ResponseHeaders::default(),
        }
    }

    /// No answer: the connection failed.
    fn network_error() -> Self {
        Self {
            outcome: Outcome::NetworkError,
            ..Self::raw(0, Vec::new())
        }
    }

    /// No answer: the request ran into its time limit.
    fn timed_out() -> Self {
        Self {
            outcome: Outcome::TimedOut,
            ..Self::raw(0, Vec::new())
        }
    }

    /// A single-shot upload stored at `uri`: the answer names the digest and
    /// size of whatever file the request carried.
    fn stored_upload(uri: &str) -> Self {
        Self::stored_upload_charged(uri, None)
    }

    /// A single-shot upload stored at `uri` whose answer names this charge,
    /// or none.
    fn stored_upload_charged(uri: &str, charged_usd_micros: Option<u64>) -> Self {
        Self {
            outcome: Outcome::StoredUpload {
                uri: uri.to_string(),
                charged_usd_micros,
            },
            ..Self::raw(200, Vec::new())
        }
    }

    fn with_request_id(mut self, id: &str) -> Self {
        self.headers.request_id = Some(id.to_string());
        self
    }

    fn with_retry_after(mut self, seconds: u64) -> Self {
        self.headers.retry_after_seconds = Some(seconds);
        self
    }
}

/// A scripted gateway: records every request and replays the queued outcomes
/// in order, repeating the last one. It also keeps the log of the waits the
/// client took, because the client's clock is wired to it: no test waits for
/// real, and the pauses between retries can be asserted.
struct MockTransport {
    captured: Mutex<Vec<Captured>>,
    responses: Mutex<Vec<StubResponse>>,
    waits: Arc<Mutex<Vec<Duration>>>,
}

impl MockTransport {
    fn new(responses: Vec<StubResponse>) -> Self {
        Self {
            captured: Mutex::new(Vec::new()),
            responses: Mutex::new(responses),
            waits: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn single(response: StubResponse) -> Self {
        Self::new(vec![response])
    }

    fn first(&self) -> Captured {
        self.captured.lock().unwrap()[0].clone()
    }

    fn nth(&self, index: usize) -> Captured {
        self.captured.lock().unwrap()[index].clone()
    }

    fn call_count(&self) -> usize {
        self.captured.lock().unwrap().len()
    }

    /// Every request so far as `"METHOD path"`, the path relative to
    /// `base_url`.
    fn calls(&self, base_url: &str) -> Vec<String> {
        self.captured
            .lock()
            .unwrap()
            .iter()
            .map(|c| {
                let path = c.url.strip_prefix(base_url).unwrap_or(&c.url);
                format!("{} {path}", c.method.as_str())
            })
            .collect()
    }

    /// The waits the client took, in milliseconds, in order.
    fn waits_ms(&self) -> Vec<u128> {
        self.waits
            .lock()
            .unwrap()
            .iter()
            .map(Duration::as_millis)
            .collect()
    }
}

impl ClientTransport for MockTransport {
    fn send(
        &self,
        url: &str,
        method: HttpMethod,
        headers: &[(String, String)],
        body: &RequestBody<'_>,
        timeout: Duration,
    ) -> Result<ClientResponse, OutboundError> {
        self.captured.lock().unwrap().push(Captured {
            url: url.to_string(),
            method,
            headers: headers.to_vec(),
            body: RequestBodySnapshot::from(body),
            timeout,
        });
        let mut responses = self.responses.lock().unwrap();
        let stub = if responses.len() == 1 {
            responses[0].clone()
        } else {
            responses.remove(0)
        };
        match stub.outcome {
            Outcome::Answer => Ok(ClientResponse {
                status: stub.status,
                body: stub.body,
                headers: stub.headers,
            }),
            Outcome::StoredUpload {
                uri,
                charged_usd_micros,
            } => {
                let RequestBody::Multipart(fields) = body else {
                    panic!("a single-shot upload is a multipart request");
                };
                let file = fields
                    .iter()
                    .find(|field| field.name == "file_0")
                    .expect("a single-shot upload carries file_0")
                    .value;
                let mut entry = serde_json::json!({
                    "idx": 0,
                    "ok": true,
                    "uri": uri,
                    "sha256": cardanowall::hex::encode(&cardanowall::hash::sha256(file)),
                    "bytes": file.len(),
                });
                if let Some(charged) = charged_usd_micros {
                    entry["charged_usd_micros"] = charged.into();
                }
                Ok(ClientResponse {
                    status: 200,
                    body: serde_json::to_vec(&serde_json::json!({ "uploads": [entry] })).unwrap(),
                    headers: stub.headers,
                })
            }
            Outcome::NetworkError => Err(OutboundError::Transport {
                url: url.to_string(),
                message: "connection reset".to_string(),
            }),
            Outcome::TimedOut => Err(OutboundError::Timeout {
                url: url.to_string(),
                timeout_ms: u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX),
            }),
        }
    }
}

/// A clock that returns at once and logs how long it was asked to wait.
struct RecordingClock(Arc<Mutex<Vec<Duration>>>);

impl Clock for RecordingClock {
    fn sleep(&self, duration: Duration) {
        self.0.lock().unwrap().push(duration);
    }
}

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

const QUOTE_ID: &str = "01956b41-7c00-7000-8000-000000000001";

/// An opaque bearer credential. The client forwards it verbatim and never
/// inspects its shape, so the test value can be any non-empty token.
fn bearer_key() -> String {
    "opaque-bearer-aaaa".to_string()
}

fn header(captured: &Captured, name: &str) -> Option<String> {
    captured
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.clone())
}

fn client_config(base_url: &str, api_key: Option<&str>) -> Label309ClientConfig {
    Label309ClientConfig {
        api_key: api_key.map(str::to_string),
        base_url: Some(base_url.to_string()),
        ..Label309ClientConfig::default()
    }
}

/// Build a client over a mock transport with an explicit base URL. The mock is
/// shared with the caller, which inspects the captured requests afterwards.
fn client_with(
    base_url: &str,
    api_key: Option<&str>,
    transport: MockTransport,
) -> (Label309Client, Arc<MockTransport>) {
    let mock = Arc::new(transport);
    let client =
        Label309Client::with_transport(client_config(base_url, api_key), Box::new(mock.clone()))
            .unwrap()
            .with_clock(Box::new(RecordingClock(mock.waits.clone())));
    (client, mock)
}

fn problem_body(overrides: serde_json::Value) -> serde_json::Value {
    let mut base = serde_json::json!({
        "type": "https://cardanowall.com/problems/example",
        "title": "Example",
        "status": 400,
        "detail": "Example failure.",
        "code": "example",
        "trace_id": "01977c00-0000-7000-8000-000000000000",
    });
    if let (serde_json::Value::Object(b), serde_json::Value::Object(o)) = (&mut base, &overrides) {
        for (k, v) in o {
            b.insert(k.clone(), v.clone());
        }
    }
    base
}

/// A far-future price lock, so an internally-quoting helper never triggers
/// its stale-quote refresh mid-test.
fn fresh_quote_body(amount: &str) -> serde_json::Value {
    serde_json::json!({
        "quote_id": QUOTE_ID,
        "amount": amount,
        "currency": "USD",
        "expires_at": "2100-01-01T00:00:00Z",
    })
}

fn publish_success_body() -> serde_json::Value {
    serde_json::json!({
        "id": "poe_06bqrjg0csvqfanaqexvqexvqc",
        "tx_hash": null,
        "status": "submitting",
        "items_count": 1,
        "signed": false,
        "sealed": false,
        "items": [],
        "conformance_profile": "core",
        "balance_after_usd_micros": "4500000",
    })
}

fn records_list_body(
    data: serde_json::Value,
    has_more: bool,
    next: Option<&str>,
) -> serde_json::Value {
    serde_json::json!({
        "object": "list",
        "data": data,
        "has_more": has_more,
        "next_cursor": next,
        "url": "/api/v1/records",
    })
}

include!("client_parts/request_parity.rs");
include!("client_parts/error_mapping.rs");
include!("client_parts/namespaces.rs");
include!("client_parts/sealed_two_phase.rs");
include!("client_parts/sealed_retry.rs");
include!("client_parts/off_host_sign.rs");
include!("client_parts/resumable.rs");
include!("client_parts/events.rs");
include!("client_parts/responses.rs");
include!("client_parts/header_values.rs");
include!("client_parts/loopback_proxy.rs");
