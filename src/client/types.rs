//! Request and response shapes for the gateway data-plane surface.
//!
//! The path comments below are relative to the configured `base_url`, which
//! carries the gateway's version segment (e.g. `https://host/api/vN`).
//!
//! Wire fields stay snake_case so JSON round-trips without translation; the SDK
//! helper structs use Rust idiom. Money crosses the wire as decimal strings
//! (USD micro-cents, 1 USD = 1,000,000 micros) so a caller can promote to an
//! arbitrary-precision integer at the application boundary without losing
//! precision to a float.

use serde::Deserialize;

use crate::client::http::Answer;

/// Read a member the client can do without. One that is absent, `null` or of
/// another shape than expected is `None` instead of failing the whole answer.
pub(crate) fn lenient<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::de::DeserializeOwned,
{
    let value = serde_json::Value::deserialize(deserializer)?;
    Ok(serde_json::from_value(value).ok())
}

/// Read a member that may be left out. When it is there it has to be a value:
/// a `null` is an answer the gateway does not give.
fn present<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

/// A Label 309 hash algorithm the high-level publish helpers support.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SupportedHashAlg {
    /// SHA-256 (`sha2-256`).
    Sha2_256,
    /// BLAKE2b-256 (`blake2b-256`).
    Blake2b256,
}

impl SupportedHashAlg {
    /// The on-wire algorithm identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            SupportedHashAlg::Sha2_256 => "sha2-256",
            SupportedHashAlg::Blake2b256 => "blake2b-256",
        }
    }
}

/// The KEM a sealed-PoE envelope is built under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SealedKemChoice {
    /// Classical age-style ECIES over X25519 (32-byte recipient keys).
    X25519,
    /// X-Wing hybrid ML-KEM-768 + X25519 (1216-byte recipient keys); the
    /// post-quantum-safe default.
    Mlkem768X25519,
}

/// The lifecycle status of a published PoE, as the publish / publish-batch /
/// publish-merkle responses report it.
///
/// The gateway projects its internal record lifecycle onto a small wire
/// vocabulary; this enum names every value it currently emits plus the adjacent
/// engine-state names, and round-trips any future value through
/// [`PoeStatus::Other`] so a gateway that adds a status string never breaks an
/// older client. It is publish-specific: the record-read projection
/// ([`RecordResource::status`]) keeps its own raw string, since the indexer and
/// the publish pipeline report status independently.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PoeStatus {
    /// The transaction is being built and submitted.
    Submitting,
    /// The transaction has been submitted to the network.
    Submitted,
    /// The transaction is on chain but below the confirmation threshold.
    Confirming,
    /// The transaction crossed the confirmation threshold.
    Confirmed,
    /// The publish failed terminally (engine `permanent_failure`).
    PermanentFailure,
    /// The publish failed (the gateway's terminal-failure wire string).
    Failed,
    /// A status string this SDK build does not have a named variant for, carried
    /// verbatim so it round-trips. Forward-compatibility for new gateway values.
    Other(String),
}

impl PoeStatus {
    /// The on-wire status string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            PoeStatus::Submitting => "submitting",
            PoeStatus::Submitted => "submitted",
            PoeStatus::Confirming => "confirming",
            PoeStatus::Confirmed => "confirmed",
            PoeStatus::PermanentFailure => "permanent_failure",
            PoeStatus::Failed => "failed",
            PoeStatus::Other(s) => s,
        }
    }

    /// Fold the engine-vocabulary statuses onto the wire vocabulary: `submitted`
    /// reports as [`Confirming`](Self::Confirming) and `permanent_failure` as
    /// [`Failed`](Self::Failed). The wire statuses and any unknown value pass
    /// through unchanged.
    ///
    /// Most responses already carry wire statuses; the raw engine names surface
    /// only on paths that echo a stored engine row (e.g. the publish dedup hit),
    /// so a caller comparing statuses normalizes first. The event-stream APIs
    /// normalize on the caller's behalf.
    #[must_use]
    pub fn normalized(self) -> PoeStatus {
        match self {
            PoeStatus::Submitted => PoeStatus::Confirming,
            PoeStatus::PermanentFailure => PoeStatus::Failed,
            other => other,
        }
    }
}

impl std::fmt::Display for PoeStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The known wire status strings, kept separate so `serde` matches them exactly
/// (`snake_case`) and routes anything else to [`PoeStatusDe::Other`]. A
/// `#[serde(other)]` arm only accepts a unit variant and so cannot retain the
/// unknown string; the untagged catch-all below preserves it for round-tripping.
#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum KnownPoeStatus {
    Submitting,
    Submitted,
    Confirming,
    Confirmed,
    PermanentFailure,
    Failed,
}

/// The deserialize shadow: try the known strings first, else keep the raw value.
#[derive(Deserialize)]
#[serde(untagged)]
enum PoeStatusDe {
    Known(KnownPoeStatus),
    Other(String),
}

impl From<KnownPoeStatus> for PoeStatus {
    fn from(k: KnownPoeStatus) -> Self {
        match k {
            KnownPoeStatus::Submitting => PoeStatus::Submitting,
            KnownPoeStatus::Submitted => PoeStatus::Submitted,
            KnownPoeStatus::Confirming => PoeStatus::Confirming,
            KnownPoeStatus::Confirmed => PoeStatus::Confirmed,
            KnownPoeStatus::PermanentFailure => PoeStatus::PermanentFailure,
            KnownPoeStatus::Failed => PoeStatus::Failed,
        }
    }
}

impl<'de> Deserialize<'de> for PoeStatus {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        Ok(match PoeStatusDe::deserialize(deserializer)? {
            PoeStatusDe::Known(known) => known.into(),
            PoeStatusDe::Other(raw) => PoeStatus::Other(raw),
        })
    }
}

impl serde::Serialize for PoeStatus {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

/// The conformance profile a published record satisfies.
pub type ConformanceProfile = String;

// ---------------------------------------------------------------------------
// POST /poe/quote
// ---------------------------------------------------------------------------

/// Input to `client.poe.quote(...)`: the byte counts the server prices against.
#[derive(Debug, Clone)]
pub struct QuoteInput {
    /// Canonical-CBOR record length in bytes (header + items).
    pub record_bytes: u64,
    /// Number of sealed-PoE recipients (each adds an envelope slot).
    pub recipient_count: u64,
    /// The size in bytes of each file the publish stores (empty for a
    /// hash-only record). Storage is charged per file, and a gateway can store
    /// small files free of charge, so several files need their own sizes for
    /// an exact price.
    pub file_sizes: Vec<u64>,
}

/// The per-component cost breakdown a quote may carry, each value a decimal
/// string of USD micro-cents.
///
/// Present only on a gateway that exposes its pricing components (a dashboard
/// surface); a gateway that returns only the opaque price omits it, which is why
/// the field on [`QuoteResponse`] is optional.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct QuoteBreakdown {
    /// The Cardano network (transaction fee) component, USD micro-cents.
    pub network_usd_micros: String,
    /// Storage of the files, the operator's margin on it included, USD
    /// micro-cents.
    pub storage_usd_micros: String,
    /// The operator's margin on the network component, USD micro-cents.
    pub service_usd_micros: String,
}

/// A price lock returned by `POST /poe/quote`.
///
/// The first four fields are the always-present opaque price token: pass
/// `quote_id` to `/publish` and surface `amount` / `currency` / `expires_at` to
/// the user. The remaining fields are an OPTIONAL pricing breakdown a gateway may
/// expose for a dashboard; one that is absent, or not of the shape described here,
/// is `None`.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct QuoteResponse {
    /// Opaque id of the persisted price lock; pass to `/publish`.
    pub quote_id: String,
    /// Total locked price, as a decimal string (promote to an arbitrary-precision
    /// integer at the application boundary as needed).
    pub amount: String,
    /// Currency the `amount` is denominated in (e.g. ISO 4217 `USD`).
    pub currency: String,
    /// ISO 8601 expiry timestamp after which the gateway rejects the quote.
    pub expires_at: String,
    /// The total price in USD micro-cents, as a decimal string. Present only on a
    /// gateway that exposes the breakdown.
    #[serde(default, deserialize_with = "lenient")]
    pub usd_micros: Option<String>,
    /// The per-component cost breakdown. Present only on a gateway that exposes
    /// it.
    #[serde(default, deserialize_with = "lenient")]
    pub breakdown: Option<QuoteBreakdown>,
    /// The operator margin as a fraction (a JSON number). Present only on a
    /// gateway that exposes the breakdown.
    #[serde(default, deserialize_with = "lenient")]
    pub margin_pct: Option<f64>,
    /// How the margin was attributed (`"account-override"` or
    /// `"operator-default"`). Present only on a gateway that exposes the
    /// breakdown.
    #[serde(default, deserialize_with = "lenient")]
    pub margin_source: Option<String>,
    /// The age in seconds of the FX snapshot the quote was priced from. Present
    /// only on a gateway that exposes the breakdown.
    #[serde(default, deserialize_with = "lenient")]
    pub fx_age_seconds: Option<u64>,
}

impl Answer for QuoteResponse {
    fn usable(&self) -> bool {
        // A quote is a price to show and an id to pay with; without any of
        // the four it is neither.
        [
            &self.quote_id,
            &self.amount,
            &self.currency,
            &self.expires_at,
        ]
        .iter()
        .all(|member| !member.is_empty())
    }
}

// ---------------------------------------------------------------------------
// POST /poe/uploads
// ---------------------------------------------------------------------------

/// Input to `client.poe.uploads(...)`: a storage target and 1..32 file blobs.
#[derive(Debug, Clone)]
pub struct UploadsInput {
    /// The storage backend (`arweave`).
    pub target: String,
    /// The file blobs; position `i` lands on the response as `uploads[i]`.
    pub data: Vec<Vec<u8>>,
    /// Optional idempotency key, sent as given. The client never makes one up:
    /// the gateway stores content under its hash, so the same bytes are stored
    /// and charged once with or without a key.
    pub idempotency_key: Option<String>,
}

/// The byte source a resumable upload reads from.
///
/// A path is streamed from disk so a multi-GB file is never buffered in memory;
/// in-memory bytes cover the common case where the caller already holds the blob
/// (e.g. a sealed ciphertext or an encoded leaves-list).
#[derive(Debug, Clone)]
pub enum ResumableSource {
    /// A file on disk, read and hashed in bounded-memory streaming passes.
    Path(std::path::PathBuf),
    /// An in-memory blob.
    Bytes(Vec<u8>),
}

impl Default for ResumableSource {
    /// An empty in-memory blob, so a [`ResumableUploadInput`] can be
    /// `..Default::default()`-constructed and have its `source` set explicitly.
    fn default() -> Self {
        ResumableSource::Bytes(Vec::new())
    }
}

/// Progress of a resumable upload, reported to
/// [`ResumableUploadInput::on_progress`] after each chunk lands.
///
/// On the single-shot path it fires exactly once on success, at 100%
/// (`bytes_sent == total_bytes`, `chunk_index == 0`, `chunks_total == 1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UploadProgress {
    /// Cumulative bytes durably acknowledged by the gateway so far.
    pub bytes_sent: u64,
    /// The declared whole-file size in bytes.
    pub total_bytes: u64,
    /// The zero-based index of the chunk that just completed.
    pub chunk_index: u32,
    /// The total number of chunks in the grid.
    pub chunks_total: u32,
}

/// A progress callback: invoked after each chunk is durably acknowledged.
///
/// A closure (not an async type) so the blocking SDK adds no runtime dependency;
/// a host bridges its own progress sink to it. `Send + Sync` so it can be shared
/// across the (single-threaded) upload without constraining where the input is
/// held.
pub type UploadProgressCallback = std::sync::Arc<dyn Fn(UploadProgress) + Send + Sync>;

/// A cooperative-cancel predicate: polled before each cancellable step. Returns
/// `true` to request cancellation.
///
/// A closure rather than a `tokio`/async cancellation token so the blocking SDK
/// stays runtime-free; the desktop bridges its `CancellationToken` to it.
pub type UploadCancelCallback = std::sync::Arc<dyn Fn() -> bool + Send + Sync>;

/// A session-created callback: invoked the instant a chunked-upload session is
/// created, before any chunk is sent, with the new `session_id`.
///
/// Lets a host persist the session id immediately so a crash after the session
/// exists — but before [`upload_resumable`](crate::client::PoeNamespace::upload_resumable)
/// returns — can still be resumed.
pub type UploadSessionCreatedCallback = std::sync::Arc<dyn Fn(&str) + Send + Sync>;

/// Input to [`upload_resumable`](crate::client::PoeNamespace::upload_resumable).
///
/// The helper is threshold-gated: a source at or below `threshold_bytes` goes
/// out as one single-shot `POST /poe/uploads`; a larger source runs the
/// chunked session flow. Both defaults
/// (`threshold_bytes` and `chunk_bytes`) sit comfortably under the ~100 MB body
/// cap a CDN or proxy commonly imposes; the server's `max_chunk_bytes` from the
/// create response always clamps the effective chunk size down further when it is
/// tighter.
#[derive(Clone, Default)]
pub struct ResumableUploadInput {
    /// The storage backend (`arweave`).
    pub target: String,
    /// The bytes to upload (a path streamed from disk, or an in-memory blob).
    pub source: ResumableSource,
    /// Optional MIME type recorded on the storage data item's `Content-Type` tag.
    pub content_type: Option<String>,
    /// The single-shot/chunked switch threshold in bytes. `None` uses
    /// [`DEFAULT_RESUMABLE_THRESHOLD_BYTES`](crate::client::DEFAULT_RESUMABLE_THRESHOLD_BYTES).
    pub threshold_bytes: Option<u64>,
    /// The client's intended chunk size in bytes. `None` uses
    /// [`DEFAULT_RESUMABLE_CHUNK_BYTES`](crate::client::DEFAULT_RESUMABLE_CHUNK_BYTES).
    /// The server's authoritative
    /// `max_chunk_bytes` always clamps this down when it is smaller.
    pub chunk_bytes: Option<u64>,
    /// An existing session id to resume. When set, the helper GETs the session
    /// and re-`PUT`s only the missing chunks rather than creating a new session.
    /// The source must be the one the session was opened for: a source of
    /// another size is refused before anything is sent.
    pub resume_session_id: Option<String>,
    /// The SHA-256 the source must have (hex, either case), for a caller that
    /// already knows it, for example because it has put that digest into a
    /// record. A fresh upload hashes the source before the first request and
    /// sends nothing when the digest differs: a single request carries the
    /// very buffer that was hashed, and a chunked upload opens no session. A
    /// resume compares it with the digest the session was opened for and
    /// refuses a session of other content. Either refusal is a
    /// [`SourceMismatch`](crate::client::ResumableUploadErrorKind::SourceMismatch).
    /// Without it a file that changed since the caller read it is stored and
    /// charged as it is now, and a resume can only compare sizes.
    pub expected_sha256: Option<String>,
    /// Optional idempotency key, carried on the single-shot upload and the
    /// session `complete` exactly as given. Without one neither request has
    /// the header. Like every idempotency key the client takes, it may
    /// contain visible ASCII characters only; any other value is refused
    /// before anything is sent.
    pub idempotency_key: Option<String>,
    /// How many times one request of the upload is sent again after a
    /// transient failure (a network fault, a reached time limit, HTTP 408, 429
    /// or 5xx). `None` uses
    /// [`DEFAULT_MAX_RETRIES`](crate::client::DEFAULT_MAX_RETRIES); `Some(0)`
    /// turns retries off. Every request has its own budget.
    pub max_retries: Option<u32>,
    /// Optional progress sink, called after each durably-acknowledged chunk (and
    /// once at 100% on the single-shot path).
    pub on_progress: Option<UploadProgressCallback>,
    /// Optional cooperative-cancel predicate, polled before each cancellable
    /// step and during every wait. On cancel the helper deletes the session,
    /// then returns
    /// [`ResumableUploadErrorKind::Cancelled`](crate::client::ResumableUploadErrorKind::Cancelled).
    pub cancel: Option<UploadCancelCallback>,
    /// Optional session-created callback, fired the instant a chunked-upload
    /// session is created (before any chunk), with the new `session_id`.
    pub on_session_created: Option<UploadSessionCreatedCallback>,
}

impl std::fmt::Debug for ResumableUploadInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResumableUploadInput")
            .field("target", &self.target)
            .field("source", &self.source)
            .field("content_type", &self.content_type)
            .field("threshold_bytes", &self.threshold_bytes)
            .field("chunk_bytes", &self.chunk_bytes)
            .field("resume_session_id", &self.resume_session_id)
            .field("expected_sha256", &self.expected_sha256)
            .field("idempotency_key", &self.idempotency_key)
            .field("max_retries", &self.max_retries)
            .field(
                "on_progress",
                &self.on_progress.as_ref().map(|_| "<callback>"),
            )
            .field("cancel", &self.cancel.as_ref().map(|_| "<callback>"))
            .field(
                "on_session_created",
                &self.on_session_created.as_ref().map(|_| "<callback>"),
            )
            .finish()
    }
}

/// A single upload outcome entry: the gateway answers each file of a
/// `POST /poe/uploads` with exactly one of the three.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UploadEntry {
    /// A successful upload: the stored URI plus content hash and byte count.
    Success {
        /// The position of the file in the request.
        idx: u64,
        /// Always `true`.
        ok: bool,
        /// The resulting storage URI (e.g. `ar://<tx>`).
        uri: String,
        /// The SHA-256 of the stored bytes (lowercase hex).
        sha256: String,
        /// The number of stored bytes.
        bytes: u64,
        /// What storing the file cost, in micro-USD: `Some(0)` when it cost
        /// nothing, `None` when the file matched bytes that were already
        /// stored and the answer names no charge.
        charged_usd_micros: Option<u64>,
    },
    /// A failed upload: the per-file error code and detail.
    Failure {
        /// The position of the file in the request.
        idx: u64,
        /// Always `false`.
        ok: bool,
        /// The per-file error.
        error: UploadError,
    },
    /// The same bytes are already being stored for this account, by an earlier
    /// or a concurrent upload. Nothing is known yet; the outcome is read from
    /// `GET /poe/uploads/attempts/{attempt_id}`. The helpers that need a URI
    /// follow the attempt themselves; the raw
    /// [`uploads`](crate::client::PoeNamespace::uploads) call returns the entry
    /// as it is.
    Accepted {
        /// The position of the file in the request.
        idx: u64,
        /// The attempt to poll for the outcome.
        attempt_id: String,
    },
}

impl UploadEntry {
    /// Whether this entry succeeded.
    #[must_use]
    pub fn is_ok(&self) -> bool {
        matches!(self, UploadEntry::Success { .. })
    }

    /// The `idx` of this entry.
    #[must_use]
    pub fn idx(&self) -> u64 {
        match self {
            UploadEntry::Success { idx, .. }
            | UploadEntry::Failure { idx, .. }
            | UploadEntry::Accepted { idx, .. } => *idx,
        }
    }
}

/// The members an upload entry may carry on the wire. Which of them must be
/// present depends on the kind, so the kind is decided first and the entry is
/// refused when it fits none of the three.
#[derive(Deserialize)]
struct UploadEntryWire {
    idx: u64,
    #[serde(default)]
    ok: Option<bool>,
    #[serde(default)]
    accepted: Option<bool>,
    #[serde(default)]
    uri: Option<String>,
    #[serde(default)]
    sha256: Option<String>,
    #[serde(default)]
    bytes: Option<u64>,
    #[serde(default, deserialize_with = "lenient")]
    charged_usd_micros: Option<u64>,
    #[serde(default)]
    error: Option<UploadError>,
    #[serde(default)]
    attempt_id: Option<String>,
}

impl<'de> Deserialize<'de> for UploadEntry {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let wire = UploadEntryWire::deserialize(deserializer)?;
        let idx = wire.idx;
        match (wire.ok, wire.accepted) {
            (Some(true), _) => match (wire.uri, wire.sha256, wire.bytes) {
                (Some(uri), Some(sha256), Some(bytes)) if !uri.is_empty() => {
                    Ok(UploadEntry::Success {
                        idx,
                        ok: true,
                        uri,
                        sha256,
                        bytes,
                        charged_usd_micros: wire.charged_usd_micros,
                    })
                }
                _ => Err(serde::de::Error::custom(
                    "a stored upload entry lacks its uri, sha256 or bytes",
                )),
            },
            (Some(false), _) => match wire.error {
                Some(error) => Ok(UploadEntry::Failure {
                    idx,
                    ok: false,
                    error,
                }),
                None => Err(serde::de::Error::custom(
                    "a refused upload entry lacks its error",
                )),
            },
            (None, Some(true)) => match wire.attempt_id {
                Some(attempt_id) if !attempt_id.is_empty() => {
                    Ok(UploadEntry::Accepted { idx, attempt_id })
                }
                _ => Err(serde::de::Error::custom(
                    "an accepted upload entry lacks its attempt_id",
                )),
            },
            _ => Err(serde::de::Error::custom(
                "an upload entry is neither stored, refused nor accepted",
            )),
        }
    }
}

/// A per-file upload error.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct UploadError {
    /// Stable lowercase-kebab error code.
    pub code: String,
    /// Human-readable detail.
    pub detail: String,
}

/// The response to `client.poe.uploads(...)`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct UploadsResponse {
    /// One entry per uploaded file, in request order.
    pub uploads: Vec<UploadEntry>,
}

impl Answer for UploadsResponse {}

// ---------------------------------------------------------------------------
// POST /poe/uploads/sessions — resumable / chunked upload
// ---------------------------------------------------------------------------

/// The `201 Created` body of a resumable-upload session create.
///
/// `chunk_bytes` is the AUTHORITATIVE chunk size the server will accept (it may
/// clamp the client's request down to `max_chunk_bytes`); the client honours it
/// for every subsequent chunk slice. The index ↔ offset map is then a pure
/// function (`offset = index * chunk_bytes`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct UploadSessionCreated {
    /// The session id; carries every subsequent chunk / status / complete call.
    pub session_id: String,
    /// The server-clamped, authoritative chunk size in bytes.
    pub chunk_bytes: u64,
    /// `ceil(total_bytes / chunk_bytes)` — the number of chunks to send.
    pub chunk_count: u32,
    /// The chunk indices already on the server (empty on a fresh create).
    pub received: Vec<u32>,
    /// ISO 8601 expiry after which the server abandons the session (empty
    /// when the gateway does not report it).
    #[serde(default)]
    pub expires_at: String,
    /// The server's per-chunk ceiling (zero when the gateway does not report
    /// it). `chunk_bytes` above is already within it.
    #[serde(default)]
    pub max_chunk_bytes: u64,
}

impl Answer for UploadSessionCreated {
    fn usable(&self) -> bool {
        // A session without an id cannot be addressed.
        !self.session_id.is_empty()
    }
}

/// The `200 OK` create short-circuit when the declared bytes are already a
/// committed receipt for this account + backend: no session, no upload, no
/// charge.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct UploadSessionDeduplicated {
    /// Always `true`.
    #[serde(default)]
    pub deduplicated: bool,
    /// The existing storage URI for the declared content.
    pub uri: String,
    /// The SHA-256 of the stored bytes (lowercase hex).
    pub sha256: String,
    /// The number of stored bytes.
    pub bytes: u64,
    /// The charge the answer names: `0`, since nothing was stored anew.
    #[serde(default, deserialize_with = "lenient")]
    pub charged_usd_micros: Option<u64>,
}

impl Answer for UploadSessionDeduplicated {
    fn usable(&self) -> bool {
        !self.uri.is_empty()
    }
}

/// The resume contract: `GET /poe/uploads/sessions/{sid}`.
///
/// `missing` is the set of chunk indices the server has not yet received; a
/// reconnecting client re-`PUT`s only those.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct UploadSessionStatus {
    /// The session id.
    pub session_id: String,
    /// `open | assembling | completed | failed | expired`.
    pub state: String,
    /// The declared content digest (lowercase hex).
    pub sha256: String,
    /// The declared total size in bytes.
    pub total_bytes: u64,
    /// The authoritative chunk size in bytes.
    pub chunk_bytes: u64,
    /// The number of chunks in the grid.
    pub chunk_count: u32,
    /// The chunk indices the server has received.
    pub received: Vec<u32>,
    /// The chunk indices still outstanding (the resume set). `None` when the
    /// gateway does not list them: they are then the grid minus `received`.
    #[serde(default, deserialize_with = "present")]
    pub missing: Option<Vec<u32>>,
    /// ISO 8601 expiry timestamp, when the gateway reports it.
    #[serde(default)]
    pub expires_at: Option<String>,
    /// The reserved attempt id, once `/complete` reserves one (else `None`).
    #[serde(default)]
    pub attempt_id: Option<String>,
    /// The terminal storage URI, on success (else `None`).
    #[serde(default)]
    pub uri: Option<String>,
}

impl Answer for UploadSessionStatus {
    fn usable(&self) -> bool {
        !self.session_id.is_empty() && !self.state.is_empty() && !self.sha256.is_empty()
    }
}

/// The `200 OK` body of a chunk `PUT`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct UploadSessionChunkAck {
    /// The index just acknowledged.
    pub index: u32,
    /// The chunk indices the server has received.
    #[serde(default)]
    pub received: Vec<u32>,
    /// The number of chunks still outstanding.
    #[serde(default)]
    pub remaining: u32,
    /// Whether every chunk has now been received.
    #[serde(default)]
    pub complete: bool,
}

impl Answer for UploadSessionChunkAck {}

/// The terminal disposition of a resumable upload, returned by
/// [`upload_resumable`](crate::client::PoeNamespace::upload_resumable).
///
/// The protocol converges every ingress path (single-shot, fresh chunked upload,
/// resumed chunked upload, dedup short-circuit) on one storage URI, so the helper
/// always yields a `uri`; `charged_usd_micros` is `Some(0)` for a dedup hit, the
/// charge for a fresh commit, and `None` when the gateway did not report one
/// (an upload that matched stored bytes before it was sent, a resumed session
/// that had already finished).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResumableUploadResult {
    /// The resulting storage URI (e.g. `ar://<tx>`).
    pub uri: String,
    /// The SHA-256 of the stored bytes (lowercase hex), as the gateway names
    /// it. For a continued session this is the digest the session was opened
    /// for, which is how a caller tells a session of its own from one that
    /// belongs to other content.
    pub sha256: String,
    /// The number of stored bytes, as the gateway names it.
    pub bytes: u64,
    /// The amount charged for storage in USD micro-cents, when known. `Some(0)`
    /// is a dedup hit (no charge).
    pub charged_usd_micros: Option<u64>,
    /// Whether the upload short-circuited at create as an existing-content dedup
    /// hit (no bytes flowed).
    pub deduplicated: bool,
    /// The session id that carried the upload, when the chunked path ran. `None`
    /// for the single-shot path and a create-time dedup hit (no session exists).
    pub session_id: Option<String>,
}

/// The terminal-poll body: `GET /poe/uploads/attempts/{attempt_id}`.
///
/// `state` is `reserved` (still in flight), `committed` (success, with `uri` +
/// `charged_usd_micros`), or `released` (failure, with `reason`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct UploadAttemptStatus {
    /// The attempt id.
    #[serde(default)]
    pub attempt_id: String,
    /// `reserved | committed | released`.
    pub state: String,
    /// The content digest (lowercase hex).
    #[serde(default)]
    pub sha256: String,
    /// The byte count.
    #[serde(default)]
    pub bytes: u64,
    /// The storage backend that holds (or will hold) the bytes.
    #[serde(default)]
    pub backend: String,
    /// The storage URI, set once `committed`.
    #[serde(default)]
    pub uri: Option<String>,
    /// The amount charged in USD micro-cents, set once `committed`.
    #[serde(default, deserialize_with = "lenient")]
    pub charged_usd_micros: Option<u64>,
    /// The failure reason, set once `released`.
    #[serde(default)]
    pub reason: Option<String>,
}

impl Answer for UploadAttemptStatus {
    fn usable(&self) -> bool {
        let present = |member: &Option<String>| member.as_deref().is_some_and(|m| !m.is_empty());
        match self.state.as_str() {
            "reserved" => true,
            // A committed attempt is the upload's result; without a URI and
            // the digest it stands for, it is none.
            "committed" => present(&self.uri) && !self.sha256.is_empty(),
            "released" => present(&self.reason),
            // A state the client cannot act on is not an answer to wait on.
            _ => false,
        }
    }
}

// ---------------------------------------------------------------------------
// POST /poe/publish
// ---------------------------------------------------------------------------

/// Input to the low-level `client.poe.publish(...)`.
///
/// The record is published exactly as given. A signature belongs inside it, in
/// its `sigs` array: build a signed record with the publish helpers or with
/// [`assemble_cose_sign1`](crate::client::assemble_cose_sign1).
#[derive(Debug, Clone)]
pub struct PublishInput {
    /// The finalised canonical-CBOR record bytes.
    pub record: Vec<u8>,
    /// The quote id returned by `/poe/quote`.
    pub quote_id: String,
    /// Optional idempotency key, sent as given.
    pub idempotency_key: Option<String>,
}

/// A per-item projection on a publish response.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct PoeItemResponse {
    /// The item index.
    pub item_idx: u64,
    /// Hash map: algorithm identifier → lowercase-hex digest.
    pub hashes: std::collections::BTreeMap<String, String>,
    /// Storage URIs, when present.
    pub uris: Option<Vec<String>>,
    /// The sealed envelope projection, when present.
    pub enc: Option<serde_json::Value>,
}

/// The response to `client.poe.publish(...)`.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct PublishResponse {
    /// Prefixed id (`poe_<26-char-crockford>`) of the inserted record row.
    pub id: String,
    /// The Cardano transaction hash, once known.
    #[serde(default)]
    pub tx_hash: Option<String>,
    /// The lifecycle status.
    pub status: PoeStatus,
    /// The number of content items in the record.
    #[serde(default)]
    pub items_count: u64,
    /// Whether the record carries a record-level signature.
    #[serde(default)]
    pub signed: bool,
    /// Whether the record is a sealed PoE.
    #[serde(default)]
    pub sealed: bool,
    /// The per-item projections.
    #[serde(default)]
    pub items: Vec<PoeItemResponse>,
    /// The satisfied conformance profile.
    #[serde(default)]
    pub conformance_profile: ConformanceProfile,
    /// Account balance after the debit (decimal string).
    #[serde(default)]
    pub balance_after_usd_micros: String,
    /// `true` when the server returned 200 (dedup hit) rather than 202 (fresh).
    /// Populated by the client from the HTTP status, not the body.
    #[serde(default)]
    pub dedup_hit: bool,
}

impl Answer for PublishResponse {
    fn usable(&self) -> bool {
        // The id is how the record is followed and the status is what the
        // caller acts on; the rest describes the record and may be absent.
        !self.id.is_empty() && !self.status.as_str().is_empty()
    }
}

// ---------------------------------------------------------------------------
// POST /poe/publish-batch
// ---------------------------------------------------------------------------

/// A single entry in a publish-batch request.
#[derive(Debug, Clone)]
pub struct PublishBatchEntry {
    /// The finalised canonical-CBOR record bytes.
    pub record: Vec<u8>,
    /// The quote id scoped to this record.
    pub quote_id: String,
}

/// Input to `client.poe.publish_batch(...)`.
#[derive(Debug, Clone)]
pub struct PublishBatchInput {
    /// The 1..50 records to submit.
    pub records: Vec<PublishBatchEntry>,
    /// Optional idempotency key.
    pub idempotency_key: Option<String>,
}

/// A successful per-record entry inside a publish-batch result.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct PublishBatchSuccessEntry {
    /// The index of the record in the request.
    pub record_idx: u64,
    /// The inserted record id.
    pub id: String,
    /// The Cardano transaction hash, once known.
    pub tx_hash: Option<String>,
    /// The lifecycle status.
    pub status: PoeStatus,
    /// The number of content items in the record.
    pub items_count: u64,
    /// Whether the record is signed.
    pub signed: bool,
    /// Whether the record is sealed.
    pub sealed: bool,
    /// The per-item projections.
    pub items: Vec<PoeItemResponse>,
    /// The satisfied conformance profile.
    pub conformance_profile: ConformanceProfile,
}

/// A per-record failure body inside a publish-batch result.
///
/// Carries only the body-level RFC 7807 fields, since the entry is already
/// nested inside a 200 response (no per-row `type` / `status` / `trace_id`).
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct PublishBatchFailureError {
    /// Stable lowercase-kebab error code.
    pub code: String,
    /// Human-readable detail.
    pub detail: String,
    /// Per-field validation errors, when present.
    pub errors: Option<Vec<crate::client::errors::ProblemErrorEntry>>,
    /// Extension members, when present.
    pub extensions: Option<serde_json::Map<String, serde_json::Value>>,
}

/// A per-record failure entry inside a publish-batch result.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct PublishBatchFailureEntry {
    /// The index of the record in the request.
    pub record_idx: u64,
    /// The per-record error.
    pub error: PublishBatchFailureError,
}

/// One result entry in a publish-batch response: success or per-record failure.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(untagged)]
pub enum PublishBatchResultEntry {
    /// A successful per-record entry.
    Success(PublishBatchSuccessEntry),
    /// A per-record failure entry.
    Failure(PublishBatchFailureEntry),
}

/// The response to `client.poe.publish_batch(...)`.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct PublishBatchResponse {
    /// One result per submitted record (successes alongside failures). Each
    /// success keeps its own `status`, a failed one included: the batch call
    /// reports per record and does not fail as a whole for one of them.
    pub results: Vec<PublishBatchResultEntry>,
    /// Aggregate balance after every successful debit (decimal string).
    #[serde(default)]
    pub balance_after_usd_micros: String,
}

impl Answer for PublishBatchResponse {}

// ---------------------------------------------------------------------------
// GET /records/{tx_hash}
// ---------------------------------------------------------------------------

/// A single record resource projection.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct RecordResource {
    /// The Cardano transaction hash. `None` while the record is still being
    /// submitted: the owner sees such a row before a transaction exists, and
    /// it is then identified by [`id`](Self::id).
    #[serde(default)]
    pub tx_hash: Option<String>,
    /// The gateway's id of the record (`poe_…`), when the gateway reports it.
    #[serde(default)]
    pub id: Option<String>,
    /// The chain-derived lifecycle status.
    #[serde(default)]
    pub status: Option<String>,
    /// The block height, when anchored.
    #[serde(default)]
    pub block_height: Option<u64>,
    /// The block time, when anchored.
    #[serde(default)]
    pub block_time: Option<String>,
    /// The confirmation depth.
    pub num_confirmations: u64,
    /// The record scheme (`0` core, `1` sealed, `2` …).
    pub scheme: u8,
    /// The number of content items.
    pub item_count: u64,
    /// The record-level Ed25519 signer (lowercase hex), when signed.
    #[serde(default)]
    pub signer_ed25519: Option<String>,
    /// Base64-encoded canonical-CBOR record bytes.
    pub metadata_cbor_base64: String,
    /// The conformance profile the record satisfies, when the gateway reports
    /// it.
    #[serde(default)]
    pub conformance_profile: Option<ConformanceProfile>,
    /// Owner-only account id (present only for the row's authenticated owner).
    #[serde(default)]
    pub account_id: Option<String>,
}

impl Answer for RecordResource {}

// ---------------------------------------------------------------------------
// GET /account/balance
// ---------------------------------------------------------------------------

/// The caller's current prepaid USD balance.
///
/// `balance_usd_micros` is the balance in USD micro-cents, carried as a decimal
/// `String` (never a numeric type) so the bigint value survives without
/// precision loss. An account with no ledger activity yet reads `"0"`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct AccountBalance {
    /// The current USD balance in micro-cents, as a decimal string. Negative
    /// (a leading `-`) for an account in arrears.
    pub balance_usd_micros: String,
}

impl Answer for AccountBalance {
    fn usable(&self) -> bool {
        // The value is money a caller will parse: decimal digits with an
        // optional leading minus, and nothing else.
        let digits = self
            .balance_usd_micros
            .strip_prefix('-')
            .unwrap_or(&self.balance_usd_micros);
        !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
    }
}

// ---------------------------------------------------------------------------
// GET /records — paginated record list (client.records.list)
// ---------------------------------------------------------------------------

/// Input to `client.records.list(...)`.
///
/// Every filter is optional and narrows the page; with none set the page lists
/// every record the caller may read. The filters are the ones
/// [`RecordsCountInput`] has, so a list and a count over the same input
/// describe the same records.
///
/// `sealed` selects sealed records as such. The feed does not know who a
/// sealed record is for: a reader finds its own by trying to open each one
/// with its key.
#[derive(Debug, Clone, Default)]
pub struct RecordsListInput {
    /// Opaque pagination cursor from a prior page.
    pub cursor: Option<String>,
    /// Page size (the gateway may clamp).
    pub limit: Option<u64>,
    /// When `Some(true)`, restrict the page to sealed records, whoever they
    /// are addressed to. Otherwise sealed and plain records are listed alike.
    pub sealed: Option<bool>,
    /// Restrict to records signed by this Ed25519 key (64 lowercase-hex
    /// characters).
    pub signer: Option<String>,
    /// Restrict to one record scheme (`0` core, `1` sealed, …).
    pub scheme: Option<u8>,
    /// The inclusive lower block-height bound.
    pub from_block: Option<u64>,
    /// The inclusive upper block-height bound.
    pub to_block: Option<u64>,
    /// The inclusive lower block-time bound (ISO 8601).
    pub from_time: Option<String>,
    /// The inclusive upper block-time bound (ISO 8601).
    pub to_time: Option<String>,
}

/// The response to `client.records.list(...)`.
///
/// Each `data[]` entry is the same [`RecordResource`] projection
/// `records.get` returns. Page with `cursor = next_cursor` until `has_more` is
/// `false`. An answer that does not say whether more pages follow, or says so
/// without naming the next one, is a
/// [`MalformedResponseError`](crate::client::MalformedResponseError): the first
/// would end a scan early, the second would start it over.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct RecordsListResponse {
    /// Always `"list"`.
    #[serde(default)]
    pub object: String,
    /// The record resources on this page.
    pub data: Vec<RecordResource>,
    /// Whether more pages remain.
    pub has_more: bool,
    /// The opaque cursor for the next page, when present.
    #[serde(default)]
    pub next_cursor: Option<String>,
    /// The canonical URL of this list resource.
    #[serde(default)]
    pub url: String,
    /// The chain tip block height observed when this page was served, used to
    /// compute confirmation depth during a sealed-record sync.
    ///
    /// Optional: a gateway that reports it (JSON key `tip_block_height`)
    /// populates confirmation data directly; otherwise the SDK derives it from
    /// the page rows as `max(block_height + num_confirmations - 1)`, falling
    /// back to `None` for an empty page or rows without a block height.
    #[serde(default)]
    pub tip_block_height: Option<u64>,
}

impl Answer for RecordsListResponse {
    fn usable(&self) -> bool {
        !self.has_more || self.next_cursor.as_deref().is_some_and(|c| !c.is_empty())
    }
}

// ---------------------------------------------------------------------------
// GET /records/count — count of matching records (client.records.count)
// ---------------------------------------------------------------------------

/// Input to `client.records.count(...)`.
///
/// The gateway requires the count to be scoped to a publisher: a bare block /
/// time window can span the whole chain and a `scheme` / `sealed` predicate only
/// partitions it, so `signer` is **non-optional** (the gateway returns 422
/// without it). The remaining filters mirror
/// [`RecordsListInput`] — they narrow the count but do not
/// bound it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordsCountInput {
    /// The record-level Ed25519 signer to scope the count to (64 lowercase-hex
    /// characters). Required — the gateway 422s a count without it.
    pub signer: String,
    /// Restrict to one record scheme (`0` core, `1` sealed, …).
    pub scheme: Option<u8>,
    /// When `Some(true)`, restrict to sealed records, whoever they are
    /// addressed to.
    pub sealed: Option<bool>,
    /// The inclusive lower block-height bound.
    pub from_block: Option<u64>,
    /// The inclusive upper block-height bound.
    pub to_block: Option<u64>,
    /// The inclusive lower block-time bound (ISO 8601).
    pub from_time: Option<String>,
    /// The inclusive upper block-time bound (ISO 8601).
    pub to_time: Option<String>,
}

impl RecordsCountInput {
    /// Construct a count input scoped to `signer`, every optional filter unset.
    #[must_use]
    pub fn new(signer: impl Into<String>) -> Self {
        Self {
            signer: signer.into(),
            scheme: None,
            sealed: None,
            from_block: None,
            to_block: None,
            from_time: None,
            to_time: None,
        }
    }
}

/// The response to `client.records.count(...)`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct RecordsCountResponse {
    /// Always `"count"`.
    #[serde(default)]
    pub object: String,
    /// The number of records matching the filter.
    pub count: u64,
    /// The canonical URL of this count resource.
    #[serde(default)]
    pub url: String,
}

impl Answer for RecordsCountResponse {}

// ---------------------------------------------------------------------------
// High-level publish helper inputs / responses
// ---------------------------------------------------------------------------

/// Input to `client.poe.publish_content(...)` — hash-only.
pub struct PublishContentInput<'a> {
    /// The content bytes to anchor.
    pub content: Vec<u8>,
    /// The quote id returned by `/poe/quote`.
    pub quote_id: String,
    /// The hash algorithm (defaults to SHA-256). Co-hashing under several
    /// algorithms is expressed with [`hash_algs`](Self::hash_algs); when both
    /// are set the union is used.
    pub hash_alg: Option<SupportedHashAlg>,
    /// Additional hash algorithms to co-hash the content under, producing a
    /// multi-entry `hashes` map (e.g. `sha2-256` + `blake2b-256`). Empty by
    /// default; the union of `hash_alg` and these is used, defaulting to
    /// SHA-256 when both are empty.
    pub hash_algs: Vec<SupportedHashAlg>,
    /// Optional content-discovery URIs to attach (`ar://` / `ipfs://`), each an
    /// absolute URI in the record's fetch set. `None` for a hash-only record.
    pub uris: Option<Vec<String>>,
    /// The 64-hex transaction hash of a record this one supersedes, when any.
    pub supersedes: Option<String>,
    /// The optional record-level signer.
    pub signer: Option<&'a dyn crate::client::publish::Signer>,
    /// Optional idempotency key, sent as given.
    pub idempotency_key: Option<String>,
}

/// Input to `client.poe.publish_prehashed(...)` — caller already holds digests.
pub struct PublishPrehashedInput<'a> {
    /// Algorithm identifier → lowercase-hex digest. At least one is required;
    /// several entries co-hash the same item under multiple algorithms.
    pub hashes: Vec<(SupportedHashAlg, String)>,
    /// The quote id returned by `/poe/quote`.
    pub quote_id: String,
    /// Optional content-discovery URIs to attach (`ar://` / `ipfs://`), each an
    /// absolute URI in the record's fetch set. `None` for a hash-only record.
    pub uris: Option<Vec<String>>,
    /// The 64-hex transaction hash of a record this one supersedes, when any.
    pub supersedes: Option<String>,
    /// The optional record-level signer.
    pub signer: Option<&'a dyn crate::client::publish::Signer>,
    /// Optional idempotency key, sent as given.
    pub idempotency_key: Option<String>,
}

/// Input to `client.poe.publish_sealed(...)` — the one-shot sealed publish
/// (`seal_prepare` + `submit_sealed` in one call).
///
/// The helper quotes internally from the exact-width record-size estimate;
/// there is no caller-supplied quote id, and no idempotency key: a retry gets
/// a new quote, so its request differs, and the gateway recognises a repeated
/// record by its bytes. A failure still hands back the prepared seal and
/// whatever was uploaded
/// ([`SubmitSealedError`](crate::client::sealed::SubmitSealedError)), and the
/// retry is this same input with that error as [`retry`](Self::retry). Flows
/// that must survive a crash of the process itself persist the prepared
/// artifact first and use the two-phase [`crate::client::sealed`] surface.
#[non_exhaustive]
pub struct PublishSealedInput<'a> {
    /// The plaintext items to seal (1..=N). Every item is sealed to the same
    /// recipient set under the same KEM; the published record carries one
    /// content item per input item.
    pub items: Vec<crate::client::sealed::SealPrepareItem<'a>>,
    /// The recipient public keys (32 B for x25519, 1216 B for the hybrid KEM).
    pub recipients: Vec<Vec<u8>>,
    /// The plaintext-bind hash algorithms. Empty defaults to a single SHA-256
    /// entry; several algorithms co-hash each item into a multi-entry `hashes`
    /// map (e.g. `sha2-256` + `blake2b-256`).
    pub hash_algs: Vec<SupportedHashAlg>,
    /// The KEM the envelopes are built under (defaults to the X-Wing hybrid).
    pub kem: Option<SealedKemChoice>,
    /// The optional record-level signer.
    pub signer: Option<&'a dyn crate::client::publish::Signer>,
    /// Refuse to publish when the price exceeds this many USD micro-cents
    /// (1 USD = 1,000,000); see
    /// [`SubmitSealedInput::max_usd_micros`](crate::client::sealed::SubmitSealedInput::max_usd_micros)
    /// for what is compared.
    pub max_usd_micros: Option<u64>,
    /// The 64-hex transaction hash of the record this one supersedes.
    pub supersedes: Option<String>,
    /// The intended chunk size in bytes for the ciphertext uploads. `None` uses
    /// the resumable helper's default. A ciphertext over the resumable threshold
    /// uploads in resumable chunks (so a multi-GB sealed blob over a flaky link
    /// resumes instead of restarting); a ciphertext at or under it rides the
    /// single-shot path unchanged. The server's `max_chunk_bytes` always clamps
    /// this down when it is tighter.
    pub chunk_bytes: Option<u64>,
    /// The error an earlier call with this same input failed with. The call
    /// then goes on from where that one stopped instead of starting over: it
    /// does not seal again, skips the uploads that finished, continues the
    /// one that was cut short, and publishes the record as it was assembled
    /// if it got that far. Everything else in the input must be what it was,
    /// which is why the retry is the same input value with the error put
    /// into it.
    pub retry: Option<Box<crate::client::sealed::SubmitSealedError>>,
}

impl<'a> PublishSealedInput<'a> {
    /// Construct the input over its required fields; every option keeps its
    /// default until set.
    #[must_use]
    pub fn new(
        items: Vec<crate::client::sealed::SealPrepareItem<'a>>,
        recipients: Vec<Vec<u8>>,
    ) -> Self {
        Self {
            items,
            recipients,
            hash_algs: Vec::new(),
            kem: None,
            signer: None,
            max_usd_micros: None,
            supersedes: None,
            chunk_bytes: None,
            retry: None,
        }
    }

    /// Add a plaintext-bind hash algorithm (repeatable: each call co-hashes one
    /// more algorithm into the item's `hashes` map).
    #[must_use]
    pub fn with_hash_alg(mut self, hash_alg: SupportedHashAlg) -> Self {
        self.hash_algs.push(hash_alg);
        self
    }

    /// Set the full plaintext-bind hash-algorithm set (replacing any prior).
    #[must_use]
    pub fn with_hash_algs(mut self, hash_algs: Vec<SupportedHashAlg>) -> Self {
        self.hash_algs = hash_algs;
        self
    }

    /// Select the KEM the envelopes are built under.
    #[must_use]
    pub fn with_kem(mut self, kem: SealedKemChoice) -> Self {
        self.kem = Some(kem);
        self
    }

    /// Sign the record with this signer.
    #[must_use]
    pub fn with_signer(mut self, signer: &'a dyn crate::client::publish::Signer) -> Self {
        self.signer = Some(signer);
        self
    }

    /// Set the price cap in USD micro-cents.
    #[must_use]
    pub fn with_max_usd_micros(mut self, max_usd_micros: u64) -> Self {
        self.max_usd_micros = Some(max_usd_micros);
        self
    }

    /// Mark the record as superseding an earlier transaction.
    #[must_use]
    pub fn with_supersedes(mut self, supersedes: impl Into<String>) -> Self {
        self.supersedes = Some(supersedes.into());
        self
    }

    /// Set the intended upload chunk size in bytes.
    #[must_use]
    pub fn with_chunk_bytes(mut self, chunk_bytes: u64) -> Self {
        self.chunk_bytes = Some(chunk_bytes);
        self
    }

    /// Go on from where an earlier call with this same input failed.
    #[must_use]
    pub fn with_retry(mut self, retry: Box<crate::client::sealed::SubmitSealedError>) -> Self {
        self.retry = Some(retry);
        self
    }
}

/// A leaf hash for `client.poe.publish_merkle(...)`: raw bytes or hex.
#[derive(Debug, Clone)]
pub enum MerkleLeaf {
    /// A raw 32-byte digest.
    Bytes(Vec<u8>),
    /// A 64-character hex digest.
    Hex(String),
}

/// Input to `client.poe.publish_merkle(...)`.
///
/// The helper quotes internally from the exact-width record-size estimate;
/// there is no caller-supplied quote id, and no idempotency key: a retry gets
/// a new quote, so its request differs, and the gateway recognises a repeated
/// record by its bytes.
#[non_exhaustive]
pub struct PublishMerkleInput<'a> {
    /// The leaf hashes (raw 32-byte digests or hex).
    pub leaves: Vec<MerkleLeaf>,
    /// The leaf-hash algorithm (only SHA-256 is supported).
    pub hash_alg: Option<SupportedHashAlg>,
    /// The advisory `leaf_alg` written into the uploaded leaves-list, naming
    /// how the leaves were computed (e.g. `sha2-256`). Omitted when the
    /// leaves carry no such claim (pass-through digests computed elsewhere).
    pub leaf_alg: Option<String>,
    /// The 64-hex transaction hash of a record this Merkle commitment
    /// supersedes, when any.
    pub supersedes: Option<String>,
    /// The optional record-level signer.
    pub signer: Option<&'a dyn crate::client::publish::Signer>,
    /// Refuse to publish when the price exceeds this many USD micro-cents
    /// (1 USD = 1,000,000). Checked against the total of the quote before
    /// the leaves-list is stored, and once it is stored against
    /// [`price_after_storing`](crate::client::price_after_storing): what its
    /// storage was charged plus what the publish will charge.
    pub max_usd_micros: Option<u64>,
    /// The intended chunk size in bytes for the leaves-list upload. `None` uses
    /// the resumable helper's default. A leaves-list over the resumable threshold
    /// uploads in resumable chunks; one at or under it rides the single-shot path
    /// unchanged. The server's `max_chunk_bytes` always clamps this down when it
    /// is tighter.
    pub chunk_bytes: Option<u64>,
}

impl<'a> PublishMerkleInput<'a> {
    /// Construct the input over the leaf set; every option keeps its default
    /// until set.
    #[must_use]
    pub fn new(leaves: Vec<MerkleLeaf>) -> Self {
        Self {
            leaves,
            hash_alg: None,
            leaf_alg: None,
            supersedes: None,
            signer: None,
            max_usd_micros: None,
            chunk_bytes: None,
        }
    }

    /// Select the leaf-hash algorithm.
    #[must_use]
    pub fn with_hash_alg(mut self, hash_alg: SupportedHashAlg) -> Self {
        self.hash_alg = Some(hash_alg);
        self
    }

    /// Record the advisory `leaf_alg` in the uploaded leaves-list.
    #[must_use]
    pub fn with_leaf_alg(mut self, leaf_alg: impl Into<String>) -> Self {
        self.leaf_alg = Some(leaf_alg.into());
        self
    }

    /// Mark the record as superseding an earlier transaction.
    #[must_use]
    pub fn with_supersedes(mut self, supersedes: impl Into<String>) -> Self {
        self.supersedes = Some(supersedes.into());
        self
    }

    /// Sign the record with this signer.
    #[must_use]
    pub fn with_signer(mut self, signer: &'a dyn crate::client::publish::Signer) -> Self {
        self.signer = Some(signer);
        self
    }

    /// Set the price cap in USD micro-cents.
    #[must_use]
    pub fn with_max_usd_micros(mut self, max_usd_micros: u64) -> Self {
        self.max_usd_micros = Some(max_usd_micros);
        self
    }

    /// Set the intended upload chunk size in bytes.
    #[must_use]
    pub fn with_chunk_bytes(mut self, chunk_bytes: u64) -> Self {
        self.chunk_bytes = Some(chunk_bytes);
        self
    }
}

/// The response to `client.poe.publish_merkle(...)`.
#[derive(Debug, Clone, PartialEq)]
pub struct PublishMerkleResponse {
    /// The inserted record id.
    pub id: String,
    /// The Cardano transaction hash, once known.
    pub tx_hash: Option<String>,
    /// The lifecycle status.
    pub status: PoeStatus,
    /// The Merkle root (lowercase hex).
    pub root: String,
    /// The number of committed leaves.
    pub leaf_count: u64,
    /// The `ar://<tx>` URI of the uploaded leaves-list.
    pub ar_uri: String,
    /// The exact canonical-CBOR record bytes that were published — archive
    /// them (e.g. as `record_hex` in a receipt).
    pub record_bytes: Vec<u8>,
    /// Account balance after the debit (decimal string).
    pub balance_after_usd_micros: String,
}
