//! The resumable / chunked upload helper.
//!
//! [`upload_resumable`] uploads one blob and returns its storage URI. It
//! exists for one reason: a single request body is commonly capped at ~100 MB
//! by a CDN or reverse proxy, so a larger file cannot ride one multipart
//! `POST`. The helper splits a large file into chunks the gateway reassembles,
//! and continues a dropped transfer instead of starting it again.
//!
//! Path selection is by size:
//!
//! - A source at or below the threshold (default
//!   [`DEFAULT_RESUMABLE_THRESHOLD_BYTES`]) goes out as one single-shot
//!   `POST /poe/uploads`.
//! - A larger source runs the content-addressed session flow: declare the
//!   whole-file SHA-256 and size up front (which lets the gateway recognise
//!   content it already holds and check the balance before any byte flows),
//!   `PUT` each chunk under its own integrity digest, then `complete` to have
//!   the gateway assemble the file and store it.
//!
//! ## Repeating a request is safe
//!
//! The gateway stores content under its hash: the same bytes for the same
//! account are stored and charged once, and an upload of bytes that are
//! already on their way attaches to the one in flight. So every request of an
//! upload except the session create can be sent again, and is, under the
//! client's one retry policy (see [`DEFAULT_MAX_RETRIES`]). No idempotency key
//! is involved; the helper sends one only when the caller supplies it.
//!
//! ## What happens to the session when an upload stops
//!
//! A session holds the chunks sent so far, which is work a caller does not
//! want to repeat. It is deleted only when it cannot be useful any more: the
//! caller cancelled, the gateway said that the session itself is over (it
//! expired, it is unknown, or its bytes did not match the digest it was
//! opened for), or the gateway gave up on storing its bytes. In every other
//! case it stays, the error names it
//! ([`ResumableUploadError::resumable_session`]), and passing that id as
//! [`ResumableUploadInput::resume_session_id`] sends only what is missing:
//!
//! - The retries ran out, the source could not be read, or an answer was not
//!   usable: the error is [`ResumableUploadErrorKind::Interrupted`], whichever
//!   request it happened on, and its cause says what failed.
//! - The gateway refused a request for a reason of its own: a wrong key, an
//!   empty balance, a missing permission, an idempotency key that was used
//!   before. That is no verdict on the session, so the typed HTTP error is
//!   returned at once and the session is left for the caller to continue once
//!   the request is put right.
//!
//! ## Whole-file hashing is streamed
//!
//! The declared digest is computed in one bounded-memory pass over the source,
//! so a multi-GB file is never held in memory. A chunk is read into one buffer
//! that is reused for the next.
//!
//! ## Chunks are sent sequentially
//!
//! The protocol lets chunks arrive out of order and in parallel. This client
//! is blocking and sends them one at a time: a caller that needs parallel
//! lanes can drive the wire protocol directly.

use std::collections::HashSet;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::time::Duration;

use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::client::errors::Label309HttpError;
use crate::client::http::{
    decode, encode_path_segment, ensure_ok, http_error, is_header_value, Answer, ClientError,
    MalformedResponseError, NamespaceConfig, Request,
};
use crate::client::retry::{Attempt, Retry, Stopped, DEFAULT_MAX_RETRIES};
use crate::client::transport::{ClientResponse, MultipartField, RequestBody};
use crate::client::types::{
    ResumableSource, ResumableUploadInput, ResumableUploadResult, UploadAttemptStatus, UploadEntry,
    UploadError, UploadProgress, UploadSessionChunkAck, UploadSessionCreated,
    UploadSessionDeduplicated, UploadSessionStatus, UploadsResponse,
};
use crate::poe_standard::is_arweave_tx_uri;
use crate::verifier::fetch::HttpMethod;

/// The default switch-to-chunked threshold: 48 MiB.
///
/// Comfortably under the ~100 MB single-request body cap a CDN/proxy commonly
/// imposes, with ample margin for multipart and transport overhead on the
/// single-shot path.
pub const DEFAULT_RESUMABLE_THRESHOLD_BYTES: u64 = 50_331_648;

/// The default chunk size: 48 MiB.
///
/// The server's authoritative `max_chunk_bytes` (from the create response) always
/// clamps this down further when it is tighter; this default is the client's
/// request, never an override of the server ceiling.
pub const DEFAULT_RESUMABLE_CHUNK_BYTES: u64 = 50_331_648;

/// The wait between two reads of an upload attempt that is still being
/// stored. A real storage commit takes seconds, so the reads are paced rather
/// than spun.
const ATTEMPT_POLL_INTERVAL: Duration = Duration::from_secs(1);

/// How many times an upload attempt is read before the helper stops waiting
/// (ten minutes at the interval above). The attempt is not lost when this runs
/// out: it keeps going on the gateway and the error names it.
const ATTEMPT_POLLS: u32 = 600;

/// How many times a `complete` that the gateway answers with
/// `409 incomplete-upload` is followed by sending the chunks it reports
/// missing and completing again. The bound keeps a gateway that never stops
/// reporting gaps from holding the caller forever.
const COMPLETE_RESEND_ROUNDS: u32 = 2;

/// The per-file error code a gateway uses for "the storage backend cannot take
/// this file right now".
const UPLOAD_CODE_SERVICE_UNAVAILABLE: &str = "service-unavailable";

pub(crate) const UPLOADS_ENDPOINT: &str = "/poe/uploads";
const SESSIONS_ENDPOINT: &str = "/poe/uploads/sessions";
const ATTEMPTS_ENDPOINT: &str = "/poe/uploads/attempts";
const OCTET_STREAM: &str = "application/octet-stream";

/// The storage backend the publish helpers upload to.
const STORAGE_TARGET_ARWEAVE: &str = "arweave";

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// The error a resumable upload returns: what went wrong, and where the upload
/// stood when it did.
#[derive(Debug)]
pub struct ResumableUploadError {
    /// What went wrong.
    pub kind: ResumableUploadErrorKind,
    /// The session the upload ran in, when it got as far as having one.
    ///
    /// Whether it can still be continued is what
    /// [`resumable_session`](Self::resumable_session) answers. After a cancel,
    /// an answer that ended the session or a failed storage attempt the
    /// client deleted it, unless [`abandon_error`](Self::abandon_error) says
    /// that failed.
    pub session_id: Option<String>,
    /// The upload attempt the gateway opened for the bytes, when one is known.
    /// Uploading the same bytes again attaches to it while it is in flight.
    pub attempt_id: Option<String>,
    /// Set when the client tried to delete the session and could not. The
    /// session then stays on the gateway until it expires;
    /// [`abandon_upload_session`](crate::client::PoeNamespace::abandon_upload_session)
    /// sends the delete again. The failure is reported here, next to `kind`,
    /// so it never stands in for the reason the upload stopped.
    pub abandon_error: Option<Box<ClientError>>,
}

impl ResumableUploadError {
    /// The session to pass as [`ResumableUploadInput::resume_session_id`] to
    /// continue this upload, when it stopped in a way that left one worth
    /// continuing: it holds every chunk sent so far.
    #[must_use]
    pub fn resumable_session(&self) -> Option<&str> {
        match &self.kind {
            Kind::Interrupted(_) | Kind::AttemptPollTimeout => self.session_id.as_deref(),
            Kind::Http(ClientError::Http(error))
                if !ends_session(error, self.attempt_id.as_deref()) =>
            {
                self.session_id.as_deref()
            }
            _ => None,
        }
    }
}

/// The problem codes with which a gateway says that a session is over: its
/// bytes did not match the digest it was opened for, the storage provider will
/// not have them, it expired, or it is not there.
const SESSION_OVER_CODES: [&str; 4] = [
    "sha256-mismatch",
    "storage-rejected",
    "session-expired",
    "not-found",
];

/// Whether an HTTP refusal says that the session is over. Any other refusal
/// is about the request it answered (the key, the balance, a reused
/// idempotency key, a malformed chunk) and leaves the session as it was. The
/// HTTP status cannot tell the two apart: a 409 is a reused idempotency key as
/// well as a chunk that conflicts. A refusal met while following a storage
/// attempt is about the attempt, whatever its code.
fn ends_session(error: &Label309HttpError, attempt_id: Option<&str>) -> bool {
    attempt_id.is_none() && SESSION_OVER_CODES.contains(&error.code())
}

impl std::fmt::Display for ResumableUploadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.kind)?;
        if let Some(session_id) = &self.session_id {
            write!(f, " (session {session_id})")?;
        }
        if let Some(attempt_id) = &self.attempt_id {
            write!(f, " (attempt {attempt_id})")?;
        }
        if let Some(error) = &self.abandon_error {
            write!(f, "; the session could not be deleted: {error}")?;
        }
        Ok(())
    }
}

impl std::error::Error for ResumableUploadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        std::error::Error::source(&self.kind)
    }
}

impl From<ResumableUploadErrorKind> for ResumableUploadError {
    fn from(kind: ResumableUploadErrorKind) -> Self {
        Self {
            kind,
            session_id: None,
            attempt_id: None,
            abandon_error: None,
        }
    }
}

/// What went wrong in a resumable upload.
#[derive(Debug, thiserror::Error)]
pub enum ResumableUploadErrorKind {
    /// A request failed and the upload cannot go on from it: the gateway
    /// refused it for good (a typed RFC 7807 error), or a request that is
    /// never repeated (the session create) did not get through.
    ///
    /// A refusal leaves the session, and
    /// [`ResumableUploadError::resumable_session`] names it, unless its
    /// problem code says that the session itself is over (`sha256-mismatch`,
    /// `storage-rejected`, `session-expired`, `not-found`): then the session
    /// is deleted.
    #[error(transparent)]
    Http(#[from] ClientError),
    /// The source could not be read (a missing path, a permissions failure, a
    /// file that ended early).
    #[error("upload source could not be read: {0}")]
    Source(String),
    /// The account cannot fund the chargeable bytes (the create-time `402`). The
    /// verbatim gateway problem document is carried for the caller to surface.
    #[error("insufficient funds for the upload: {0}")]
    InsufficientFunds(Box<Label309HttpError>),
    /// The upload reached a terminal failure: the gateway gave up on storing
    /// the bytes, or the session being resumed had failed or expired.
    #[error("the upload failed: {0}")]
    Failed(String),
    /// The gateway refused the file of a single-shot upload. The per-file
    /// `code` and `detail` are carried as the gateway sent them.
    #[error("the upload was rejected: {}: {}", .0.code, .0.detail)]
    UploadRejected(UploadError),
    /// The caller's `cancel` predicate requested cancellation.
    #[error("the upload was cancelled by the caller")]
    Cancelled,
    /// The upload stopped before its end for a reason that says nothing
    /// against the upload itself (the retries ran out, the source could not be
    /// read, an answer was not usable), and what it reached is still on the
    /// gateway. With a [`ResumableUploadError::session_id`], resume it by
    /// passing that id as [`ResumableUploadInput::resume_session_id`]. With
    /// only an [`attempt_id`](ResumableUploadError::attempt_id), upload the
    /// same bytes again: the gateway attaches them to the attempt in flight.
    /// The cause is what stopped it.
    #[error("the upload stopped before its end and can be continued: {0}")]
    Interrupted(#[source] Box<ResumableUploadErrorKind>),
    /// The source is not the one the caller named. Its digest is not the one
    /// the caller gave ([`ResumableUploadInput::expected_sha256`]), on a fresh
    /// upload as on a resume; or it is passed to a resume and its size or the
    /// digest the caller gave is not that of the session. Nothing was sent:
    /// no bytes, no session was opened, and a session being resumed is
    /// untouched. The text says which of these it was.
    #[error("the source is not the one the caller named, and nothing was sent: {0}")]
    SourceMismatch(String),
    /// The gateway says the file is stored, but names other content, another
    /// length or no address of the storage it was sent to. The file may be
    /// stored and charged; what the answer names is not it. The text says
    /// which of these it was.
    #[error("the gateway answered with something that is no receipt for the upload: {0}")]
    InvalidReceipt(String),
    /// The gateway was still storing the bytes when the helper stopped
    /// waiting. The attempt goes on; [`ResumableUploadError::attempt_id`]
    /// names it, and a session it belongs to is left in place.
    #[error("the gateway was still storing the upload when the client stopped waiting")]
    AttemptPollTimeout,
    /// The caller could not record the upload session
    /// ([`SubmitSealedInput::on_upload_session`](crate::client::SubmitSealedInput::on_upload_session)),
    /// so nothing was sent into it. The error is what the callback returned.
    #[error("the callback that records the upload session failed: {0}")]
    SessionCallback(#[source] Box<dyn std::error::Error + Send + Sync>),
}

use ResumableUploadErrorKind as Kind;

/// Where an upload stands, for the error it may raise.
#[derive(Clone, Copy, Default)]
struct Place<'a> {
    session_id: Option<&'a str>,
    attempt_id: Option<&'a str>,
}

/// An error at `place` that leaves the session as it is and reports `kind`
/// unchanged.
fn error_at(kind: Kind, place: Place<'_>) -> ResumableUploadError {
    ResumableUploadError {
        kind,
        session_id: place.session_id.map(str::to_string),
        attempt_id: place.attempt_id.map(str::to_string),
        abandon_error: None,
    }
}

/// An error at `place` for a failure that leaves the upload's state on the
/// gateway intact. With a session or an attempt the upload can be continued,
/// which is what `Interrupted` tells the caller; with neither there is nothing
/// to continue and the cause stands alone.
fn interrupted_at(cause: Kind, place: Place<'_>) -> ResumableUploadError {
    let kind = if place.session_id.is_some() || place.attempt_id.is_some() {
        Kind::Interrupted(Box::new(cause))
    } else {
        cause
    };
    error_at(kind, place)
}

/// The error for a 2xx on `endpoint` whose body parsed but cannot be right.
fn unusable(http_status: u16, endpoint: &str) -> Kind {
    Kind::Http(ClientError::Malformed(MalformedResponseError {
        http_status,
        endpoint: endpoint.to_string(),
    }))
}

// ---------------------------------------------------------------------------
// Entry points
// ---------------------------------------------------------------------------

/// Drive an upload, choosing the single-shot or chunked path by size.
///
/// # Errors
///
/// Returns [`ResumableUploadError`]; see [`ResumableUploadErrorKind`] for the
/// cases and the module docs for what each means for the session.
pub fn upload_resumable(
    config: &NamespaceConfig<'_>,
    input: &ResumableUploadInput,
) -> Result<ResumableUploadResult, ResumableUploadError> {
    // The key rides the last request of a chunked upload. One that can never
    // be sent is turned down before the first, not once every chunk is
    // stored.
    if let Some(key) = input.idempotency_key.as_deref() {
        if !is_header_value(key) {
            return Err(Kind::Http(config.unsendable("idempotency_key", UPLOADS_ENDPOINT)).into());
        }
    }
    let on_session_created = input.on_session_created.as_deref().map(|callback| {
        move |session_id: &str| {
            callback(session_id);
            Ok(())
        }
    });
    let driver = Driver {
        config,
        job: Job {
            target: &input.target,
            content_type: input.content_type.as_deref(),
            threshold_bytes: input.threshold_bytes,
            chunk_bytes: input.chunk_bytes,
            idempotency_key: input.idempotency_key.as_deref(),
            on_progress: input.on_progress.as_deref(),
            on_session_created: on_session_created
                .as_ref()
                .map(|callback| callback as &SessionCallback<'_>),
        },
        retry: Retry {
            max_retries: input.max_retries.unwrap_or(DEFAULT_MAX_RETRIES),
            clock: config.clock,
            cancel: input.cancel.as_deref(),
        },
    };
    match &input.resume_session_id {
        Some(session_id) => {
            let place = Place {
                session_id: Some(session_id),
                attempt_id: None,
            };
            let source = Source::open(&input.source)
                .map_err(|detail| interrupted_at(Kind::Source(detail), place))?;
            match driver.resume(source, session_id, input.expected_sha256.as_deref())? {
                Resumed::Finished(result) => Ok(result),
                Resumed::SessionLost(error) => Err(error),
            }
        }
        None => {
            let source = Source::open(&input.source).map_err(Kind::Source)?;
            driver.upload(source, input.expected_sha256.as_deref())
        }
    }
}

/// How a publish helper uploads one blob it holds in memory.
pub(crate) struct BlobUpload<'a> {
    /// The bytes to store.
    pub bytes: &'a [u8],
    /// The intended chunk size, when the caller set one.
    pub chunk_bytes: Option<u64>,
    /// A session a previous try left behind for these bytes, to continue from.
    pub resume_session_id: Option<&'a str>,
    /// The SHA-256 the bytes must have (hex, either case). Bytes with another
    /// digest are not sent, and a session to continue from must have been
    /// opened for it.
    pub expected_sha256: Option<&'a str>,
    /// Told the id of a session this upload opens, before the first chunk.
    pub on_session_created: Option<&'a SessionCallback<'a>>,
}

/// Upload one in-memory blob to Arweave for a publish helper.
///
/// A blob at or under the resumable threshold goes out as one single-shot
/// upload; a larger one (a multi-GB sealed ciphertext) goes in chunks.
/// `chunk_bytes` tunes the intended chunk size; the gateway's own limit
/// always clamps it down when tighter.
///
/// A session passed to continue from that the gateway no longer has, or that
/// reached an end other than success, is not a failure here: the bytes are
/// then uploaded afresh, since the session was only ever a shortcut. A
/// session that is there but was opened for another file is a failure: it is
/// left untouched and nothing is uploaded. Bytes whose digest is not the
/// expected one are not uploaded either way.
pub(crate) fn upload_blob(
    config: &NamespaceConfig<'_>,
    blob: &BlobUpload<'_>,
) -> Result<ResumableUploadResult, ResumableUploadError> {
    let driver = Driver {
        config,
        job: Job {
            target: STORAGE_TARGET_ARWEAVE,
            content_type: Some(OCTET_STREAM),
            threshold_bytes: None,
            chunk_bytes: blob.chunk_bytes,
            idempotency_key: None,
            on_progress: None,
            on_session_created: blob.on_session_created,
        },
        retry: Retry {
            max_retries: DEFAULT_MAX_RETRIES,
            clock: config.clock,
            cancel: None,
        },
    };
    if let Some(session_id) = blob.resume_session_id {
        let resumed =
            driver.resume(Source::Memory(blob.bytes), session_id, blob.expected_sha256)?;
        if let Resumed::Finished(result) = resumed {
            return Ok(result);
        }
    }
    driver.upload(Source::Memory(blob.bytes), blob.expected_sha256)
}

/// `DELETE /poe/uploads/sessions/{sid}` — abandon a resumable-upload session.
///
/// Idempotent: a `404`/`410` (the session is already gone or expired) is treated
/// as success, since the caller's goal — "this session no longer exists" — is
/// already met. The gateway returns `204 No Content` on a fresh delete. Any other
/// non-2xx is a typed [`ClientError`].
///
/// Exposed publicly (via [`PoeNamespace::abandon_upload_session`](crate::client::PoeNamespace::abandon_upload_session))
/// so a host can discard a session it will not resume, and send the delete
/// again when [`ResumableUploadError::abandon_error`] reports that the
/// helper's own delete failed.
///
/// # Errors
///
/// Returns a typed [`ClientError`] on any non-2xx response other than
/// `404`/`410`.
pub fn abandon_session(config: &NamespaceConfig<'_>, session_id: &str) -> Result<(), ClientError> {
    let endpoint = session_endpoint(session_id);
    // A gone or expired session answers 404/410, which is the end state the
    // caller asked for, so the status is read before it can become an error.
    let response = config.send_raw(&Request {
        method: HttpMethod::Delete,
        endpoint: &endpoint,
        query: "",
        idempotency_key: None,
        headers: &[],
        body: RequestBody::None,
        timeout: config.timeouts.request,
    })?;
    if response.status == 404 || response.status == 410 {
        return Ok(());
    }
    ensure_ok(response)?;
    Ok(())
}

/// One file of a single-shot upload.
pub(crate) struct UploadFile<'a> {
    pub bytes: &'a [u8],
    pub content_type: &'a str,
}

/// `POST /poe/uploads`: one multipart request carrying every file. Returns the
/// 2xx response for the caller to read, because the raw call and the helpers
/// expect different things of it.
pub(crate) fn post_uploads(
    config: &NamespaceConfig<'_>,
    target: &str,
    files: &[UploadFile<'_>],
    idempotency_key: Option<&str>,
) -> Result<ClientResponse, ClientError> {
    let names: Vec<(String, String)> = (0..files.len())
        .map(|idx| (format!("file_{idx}"), format!("file_{idx}.bin")))
        .collect();
    let mut fields = Vec::with_capacity(files.len() + 1);
    fields.push(MultipartField {
        name: "target",
        filename: None,
        content_type: None,
        value: target.as_bytes(),
    });
    for (file, (name, filename)) in files.iter().zip(&names) {
        fields.push(MultipartField {
            name,
            filename: Some(filename),
            content_type: Some(file.content_type),
            value: file.bytes,
        });
    }
    let file_bytes = files.iter().fold(0u64, |sum, file| {
        sum.saturating_add(file.bytes.len() as u64)
    });
    config.send(&Request {
        method: HttpMethod::Post,
        endpoint: UPLOADS_ENDPOINT,
        query: "",
        idempotency_key,
        headers: &[],
        body: RequestBody::Multipart(&fields),
        timeout: config.timeouts.single_shot(file_bytes),
    })
}

// ---------------------------------------------------------------------------
// The driver
// ---------------------------------------------------------------------------

/// Told the id of a new session before the first chunk is sent. An error stops
/// the upload there; the session stays.
pub(crate) type SessionCallback<'a> =
    dyn Fn(&str) -> Result<(), Box<dyn std::error::Error + Send + Sync>> + 'a;

/// What is being uploaded where, apart from the bytes themselves.
struct Job<'a> {
    target: &'a str,
    content_type: Option<&'a str>,
    threshold_bytes: Option<u64>,
    chunk_bytes: Option<u64>,
    idempotency_key: Option<&'a str>,
    on_progress: Option<&'a (dyn Fn(UploadProgress) + Send + Sync)>,
    on_session_created: Option<&'a SessionCallback<'a>>,
}

/// The outcome of continuing a session.
enum Resumed {
    /// The upload finished.
    Finished(ResumableUploadResult),
    /// The gateway no longer has the session, or it ended without storing the
    /// bytes. The error says which; a caller that can upload afresh need not
    /// treat it as one.
    SessionLost(ResumableUploadError),
}

/// What a single-shot upload answered for the one file it carried.
enum SingleShot {
    Stored {
        uri: String,
        sha256: String,
        bytes: u64,
        charged_usd_micros: Option<u64>,
    },
    /// The same bytes are already being stored; the attempt has the outcome.
    Accepted { attempt_id: String },
}

/// What a session `complete` answered.
enum Completion {
    Stored(CompleteAnswer),
    /// `409 incomplete-upload`: the gateway is missing chunks the client took
    /// for delivered. The cue to read the session and send them again.
    Incomplete(ClientError),
}

/// The 2xx body of a session `complete`: the stored file, or the attempt that
/// will have it.
#[derive(Deserialize)]
struct CompleteAnswer {
    #[serde(default)]
    uri: Option<String>,
    #[serde(default)]
    attempt_id: Option<String>,
    #[serde(default)]
    sha256: Option<String>,
    #[serde(default)]
    bytes: Option<u64>,
    #[serde(default, deserialize_with = "crate::client::types::lenient")]
    charged_usd_micros: Option<u64>,
}

impl CompleteAnswer {
    /// The stored file as `(uri, sha256, bytes)`, when the answer names one
    /// in full. The digest is part of it: it is how a caller tells that the
    /// session stored the bytes it meant to store.
    fn stored(&self) -> Option<(&str, &str, u64)> {
        let uri = self.uri.as_deref().filter(|uri| !uri.is_empty())?;
        let sha256 = self.sha256.as_deref().filter(|digest| !digest.is_empty())?;
        Some((uri, sha256, self.bytes?))
    }
}

impl Answer for CompleteAnswer {
    fn usable(&self) -> bool {
        self.stored().is_some() || self.attempt_id.as_deref().is_some_and(|id| !id.is_empty())
    }
}

// A chunk is read into memory before it is sent, and the chunks still missing
// are listed before the first one is. What the gateway answers decides both, so
// both have a ceiling far above any real session.
const MAX_CHUNK_BYTES: u64 = 1_073_741_824;
const MAX_CHUNK_COUNT: u32 = 1_000_000;

/// What the driver sent, or a session was opened for.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Sent {
    /// Lowercase hex.
    sha256: String,
    bytes: u64,
}

/// A session and the chunk grid the gateway laid over the file.
struct Session {
    id: String,
    endpoint: String,
    file: Sent,
    chunk_bytes: u64,
    chunk_count: u32,
    /// Where the file is, when the session had finished before this upload
    /// came to it.
    stored_at: Option<String>,
}

impl Session {
    /// The session over the grid the gateway reported, or `None` when that
    /// grid cannot be the grid of the file. Reading chunks off an impossible
    /// grid would send bytes from the wrong offsets.
    fn new(id: &str, file: Sent, chunk_bytes: u64, chunk_count: u32) -> Option<Self> {
        if chunk_bytes == 0 || chunk_bytes > MAX_CHUNK_BYTES || chunk_count > MAX_CHUNK_COUNT {
            return None;
        }
        if file.bytes.div_ceil(chunk_bytes) != u64::from(chunk_count) {
            return None;
        }
        Some(Self {
            id: id.to_string(),
            endpoint: session_endpoint(id),
            file,
            chunk_bytes,
            chunk_count,
            stored_at: None,
        })
    }

    /// The chunks still to be sent, or `None` when the answer lists a chunk
    /// the grid does not have, or one twice.
    ///
    /// What the gateway lists as missing is the source of truth, `received`
    /// only a progress signal. An answer that leaves `missing` out (a new
    /// session, or a gateway that does not report it) falls back to the gap
    /// derived from `received`.
    fn still_to_send(&self, received: &[u32], missing: Option<Vec<u32>>) -> Option<Vec<u32>> {
        let received = self.distinct(received)?;
        match missing {
            Some(missing) => self.distinct(&missing).map(|_| missing),
            None => Some(
                (0..self.chunk_count)
                    .filter(|index| !received.contains(index))
                    .collect(),
            ),
        }
    }

    fn distinct(&self, indices: &[u32]) -> Option<HashSet<u32>> {
        let mut seen = HashSet::new();
        indices
            .iter()
            .all(|index| *index < self.chunk_count && seen.insert(*index))
            .then_some(seen)
    }

    /// Whether a status is one of this session: a session keeps the size, the
    /// digest and the grid it was opened with.
    fn is_described_by(&self, status: &UploadSessionStatus) -> bool {
        status.total_bytes == self.file.bytes
            && status.sha256.eq_ignore_ascii_case(&self.file.sha256)
            && status.chunk_bytes == self.chunk_bytes
            && status.chunk_count == self.chunk_count
    }

    /// The offset and length of chunk `index`; the last chunk is the
    /// remainder. `None` for an index outside the grid.
    fn chunk(&self, index: u32) -> Option<(u64, u64)> {
        if index >= self.chunk_count {
            return None;
        }
        let offset = u64::from(index).checked_mul(self.chunk_bytes)?;
        let len = self.file.bytes.checked_sub(offset)?.min(self.chunk_bytes);
        Some((offset, len))
    }

    /// The bytes the gateway already holds when `missing` is what it lacks.
    fn bytes_held(&self, missing: &[u32]) -> u64 {
        let lacking = missing
            .iter()
            .filter_map(|index| self.chunk(*index))
            .fold(0u64, |sum, (_, len)| sum.saturating_add(len));
        self.file.bytes.saturating_sub(lacking)
    }

    fn place(&self) -> Place<'_> {
        Place {
            session_id: Some(&self.id),
            attempt_id: None,
        }
    }
}

fn session_endpoint(session_id: &str) -> String {
    format!("{SESSIONS_ENDPOINT}/{}", encode_path_segment(session_id))
}

/// One upload: the gateway, the job, and the retry budget its requests share.
struct Driver<'a> {
    config: &'a NamespaceConfig<'a>,
    job: Job<'a>,
    retry: Retry<'a>,
}

impl Driver<'_> {
    /// Upload `source` from the start, single-shot or chunked by its size.
    /// With `expected_sha256` the source is hashed before the first request,
    /// and a source with another digest is not sent.
    fn upload(
        &self,
        mut source: Source<'_>,
        expected_sha256: Option<&str>,
    ) -> Result<ResumableUploadResult, ResumableUploadError> {
        if self.retry.cancelled() {
            return Err(Kind::Cancelled.into());
        }
        let threshold = self
            .job
            .threshold_bytes
            .unwrap_or(DEFAULT_RESUMABLE_THRESHOLD_BYTES);
        if source.len() <= threshold {
            return self.single_shot(&mut source, expected_sha256);
        }

        let total_bytes = source.len();
        let file = Sent {
            sha256: hex::encode(source.sha256().map_err(Kind::Source)?),
            bytes: total_bytes,
        };
        // The digest a session is opened for is the one just taken, so it is
        // held against the caller's before a session exists.
        expect_digest(&file.sha256, expected_sha256)?;
        if self.retry.cancelled() {
            return Err(Kind::Cancelled.into());
        }
        let (session_id, response) = match self.create_session(&file)? {
            Created::Deduplicated(stored) => {
                return self.receipt_of(
                    &file,
                    ResumableUploadResult {
                        uri: stored.uri,
                        sha256: stored.sha256,
                        bytes: stored.bytes,
                        charged_usd_micros: stored.charged_usd_micros,
                        deduplicated: true,
                        session_id: None,
                    },
                );
            }
            Created::Session { id, response } => (id, response),
        };
        // The id is handed over the moment the session exists, before any
        // chunk is sent, so a host can persist it and resume even if the
        // process dies before this call returns.
        let place = Place {
            session_id: Some(&session_id),
            attempt_id: None,
        };
        if let Some(callback) = self.job.on_session_created {
            callback(&session_id)
                .map_err(|error| interrupted_at(Kind::SessionCallback(error), place))?;
        }
        // The rest of the answer is read once the caller knows the session: a
        // grid that cannot be used does not lose the id.
        let created: UploadSessionCreated = decode(&response, SESSIONS_ENDPOINT)
            .map_err(|error| interrupted_at(Kind::Http(error), place))?;
        let (session, missing) =
            Session::new(&session_id, file, created.chunk_bytes, created.chunk_count)
                .and_then(|session| {
                    let missing = session.still_to_send(&created.received, None)?;
                    Some((session, missing))
                })
                .ok_or_else(|| {
                    interrupted_at(unusable(response.status, SESSIONS_ENDPOINT), place)
                })?;
        // Progress counts every byte the gateway holds, so it starts from
        // whatever the create response reports as already received.
        let mut sent = session.bytes_held(&missing);
        self.send_chunks(&session, &mut source, &missing, &mut sent)?;
        self.complete(&session, &mut source, &mut sent)
    }

    /// Continue the session `session_id` with `source`, whose digest is
    /// `expected_sha256` when the caller knows it.
    fn resume(
        &self,
        mut source: Source<'_>,
        session_id: &str,
        expected_sha256: Option<&str>,
    ) -> Result<Resumed, ResumableUploadError> {
        let place = Place {
            session_id: Some(session_id),
            attempt_id: None,
        };
        // Nothing has been done with the session yet, so no way this first
        // read can end is a reason to delete it.
        let (http_status, status) = match self.read_session(session_id) {
            Ok(read) => read,
            Err(Stopped::Cancelled) => return Err(error_at(Kind::Cancelled, place)),
            Err(Stopped::Refused(ClientError::Http(error))) => {
                // Either the gateway no longer has the session, or it refused
                // the request and the session is still the one to continue.
                let gone = ends_session(&error, None);
                let error = error_at(Kind::Http(ClientError::Http(error)), place);
                return if gone {
                    Ok(Resumed::SessionLost(error))
                } else {
                    Err(error)
                };
            }
            Err(Stopped::Refused(error) | Stopped::Exhausted(error)) => {
                return Err(interrupted_at(Kind::Http(error), place));
            }
        };

        // A session that ended without storing the bytes has nothing left to
        // continue; the caller decides whether to start over.
        let lost = match status.state.as_str() {
            "failed" => Some("the session failed its integrity check"),
            "expired" => Some("the session has expired"),
            _ => None,
        };
        if let Some(reason) = lost {
            return Ok(Resumed::SessionLost(error_at(
                Kind::Failed(reason.to_string()),
                place,
            )));
        }

        // The size, and the digest when the caller knows it, are compared
        // before anything is sent or returned: a source that differs is not
        // the file this session belongs to. Its chunks would be cut at the
        // wrong offsets, completing the session would store and charge the
        // other file, and a finished session would answer with the URI of
        // other content. The content itself is not hashed again here; the
        // gateway checks the whole-file hash when the session completes.
        if source.len() != status.total_bytes {
            return Err(error_at(
                Kind::SourceMismatch(format!(
                    "it is {} bytes and the session was opened for {}",
                    source.len(),
                    status.total_bytes
                )),
                place,
            ));
        }
        if expected_sha256.is_some_and(|digest| !digest.eq_ignore_ascii_case(&status.sha256)) {
            return Err(error_at(
                Kind::SourceMismatch(
                    "its SHA-256 is not the one the session was opened for".to_string(),
                ),
                place,
            ));
        }

        let file = Sent {
            sha256: status.sha256,
            bytes: status.total_bytes,
        };
        let (mut session, missing) =
            Session::new(session_id, file, status.chunk_bytes, status.chunk_count)
                .and_then(|session| {
                    let missing = session.still_to_send(&status.received, status.missing)?;
                    Some((session, missing))
                })
                .ok_or_else(|| {
                    interrupted_at(unusable(http_status, &session_endpoint(session_id)), place)
                })?;
        // Progress counts every byte the gateway holds, so a resumed upload
        // starts from what earlier tries delivered.
        let mut sent = session.bytes_held(&missing);
        // Only an open session takes chunks. One past that point just needs
        // its completion asked for again, which answers with the stored file
        // (and its charge, which the status does not name) or the attempt that
        // will have it.
        if status.state == "open" {
            self.send_chunks(&session, &mut source, &missing, &mut sent)?;
        }
        if status.state == "completed" {
            session.stored_at = status.uri.filter(|uri| !uri.is_empty());
        }
        let finished = match self.complete(&session, &mut source, &mut sent) {
            // A gateway that does not answer for a finished session again has
            // still said where the file is. What storing it cost stays unsaid.
            Err(ResumableUploadError {
                kind: Kind::Http(ClientError::Http(_)),
                ..
            }) if session.stored_at.is_some() => self.receipt_of(
                &session.file,
                ResumableUploadResult {
                    uri: session.stored_at.clone().unwrap_or_default(),
                    sha256: session.file.sha256.clone(),
                    bytes: session.file.bytes,
                    charged_usd_micros: None,
                    deduplicated: false,
                    session_id: Some(session.id.clone()),
                },
            ),
            finished => finished,
        };
        finished.map(Resumed::Finished)
    }

    // -- single-shot ---------------------------------------------------------

    /// One multipart `POST /poe/uploads` carrying the whole source.
    fn single_shot(
        &self,
        source: &mut Source<'_>,
        expected_sha256: Option<&str>,
    ) -> Result<ResumableUploadResult, ResumableUploadError> {
        let total_bytes = source.len();
        let bytes = source.read(0, total_bytes).map_err(Kind::Source)?;
        // The buffer that is hashed is the one that is sent, so a file that
        // changes after this line cannot change what is stored.
        let file = Sent {
            sha256: hex::encode(sha256_bytes(bytes)),
            bytes: total_bytes,
        };
        expect_digest(&file.sha256, expected_sha256)?;
        let files = [UploadFile {
            bytes,
            content_type: self.job.content_type.unwrap_or(OCTET_STREAM),
        }];
        let answer = self
            .retry
            .run(|| {
                let response = match post_uploads(
                    self.config,
                    self.job.target,
                    &files,
                    self.job.idempotency_key,
                ) {
                    Ok(response) => response,
                    Err(error) => return again_or_stop(error).map_error(Kind::Http),
                };
                let parsed: UploadsResponse = match decode(&response, UPLOADS_ENDPOINT) {
                    Ok(parsed) => parsed,
                    Err(error) => return Attempt::Stop(Kind::Http(error)),
                };
                // The request carried one file, so its entry is the answer.
                match parsed.uploads.into_iter().find(|entry| entry.idx() == 0) {
                    Some(UploadEntry::Success {
                        uri,
                        sha256,
                        bytes,
                        charged_usd_micros,
                        ..
                    }) => Attempt::Done(SingleShot::Stored {
                        uri,
                        sha256,
                        bytes,
                        charged_usd_micros,
                    }),
                    Some(UploadEntry::Accepted { attempt_id, .. }) => {
                        Attempt::Done(SingleShot::Accepted { attempt_id })
                    }
                    Some(UploadEntry::Failure { error, .. })
                        if error.code == UPLOAD_CODE_SERVICE_UNAVAILABLE =>
                    {
                        Attempt::Again {
                            error: Kind::UploadRejected(error),
                            retry_after: None,
                        }
                    }
                    Some(UploadEntry::Failure { error, .. }) => {
                        Attempt::Stop(Kind::UploadRejected(error))
                    }
                    None => Attempt::Stop(unusable(response.status, UPLOADS_ENDPOINT)),
                }
            })
            .map_err(|stopped| match stopped {
                Stopped::Cancelled => ResumableUploadError::from(Kind::Cancelled),
                Stopped::Refused(kind) | Stopped::Exhausted(kind) => kind.into(),
            })?;

        let result = match answer {
            SingleShot::Stored {
                uri,
                sha256,
                bytes,
                charged_usd_micros,
            } => ResumableUploadResult {
                uri,
                sha256,
                bytes,
                charged_usd_micros,
                deduplicated: false,
                session_id: None,
            },
            SingleShot::Accepted { attempt_id } => {
                stored_result(self.follow_attempt(&attempt_id, None)?, None)
            }
        };
        let result = self.receipt_of(&file, result)?;
        // One request, so one tick: a progress sink converges the same way it
        // does on the chunked path.
        self.report_progress(UploadProgress {
            bytes_sent: total_bytes,
            total_bytes,
            chunk_index: 0,
            chunks_total: 1,
        });
        Ok(result)
    }

    // -- sessions ------------------------------------------------------------

    /// `POST /poe/uploads/sessions`. Sent once: a create that did not get
    /// through may still have opened a session, and a second one would open
    /// another.
    fn create_session(&self, file: &Sent) -> Result<Created, ResumableUploadError> {
        let mut body = serde_json::Map::new();
        body.insert("target".to_string(), self.job.target.into());
        body.insert("sha256".to_string(), file.sha256.as_str().into());
        body.insert("total_bytes".to_string(), file.bytes.into());
        body.insert(
            "chunk_bytes".to_string(),
            self.job
                .chunk_bytes
                .unwrap_or(DEFAULT_RESUMABLE_CHUNK_BYTES)
                .into(),
        );
        if let Some(content_type) = self.job.content_type {
            body.insert("content_type".to_string(), content_type.into());
        }
        let body = serde_json::Value::Object(body).to_string();
        let response = self
            .config
            .send_raw(&Request {
                method: HttpMethod::Post,
                endpoint: SESSIONS_ENDPOINT,
                query: "",
                idempotency_key: None,
                headers: &[],
                body: RequestBody::Json(&body),
                timeout: self.config.timeouts.request,
            })
            .map_err(Kind::Http)?;

        if !(200..300).contains(&response.status) {
            return Err(match http_error(&response) {
                // The account cannot pay for these bytes: its own case, so a
                // caller can send the user to top up.
                ClientError::Http(error) if response.status == 402 => {
                    Kind::InsufficientFunds(error)
                }
                error => Kind::Http(error),
            }
            .into());
        }
        // The answer itself says that the gateway already holds these bytes and
        // opened no session; any other success is a fresh session.
        let deduplicated = serde_json::from_slice::<serde_json::Value>(&response.body)
            .is_ok_and(|answer| answer["deduplicated"] == true);
        if deduplicated {
            let stored: UploadSessionDeduplicated =
                decode(&response, SESSIONS_ENDPOINT).map_err(Kind::Http)?;
            return Ok(Created::Deduplicated(stored));
        }
        let OpenedSession { session_id } =
            decode(&response, SESSIONS_ENDPOINT).map_err(Kind::Http)?;
        Ok(Created::Session {
            id: session_id,
            response,
        })
    }

    /// `GET /poe/uploads/sessions/{sid}`, with the status it was answered
    /// under for the error a later check of its content may raise.
    fn read_session(
        &self,
        session_id: &str,
    ) -> Result<(u16, UploadSessionStatus), Stopped<ClientError>> {
        let endpoint = &session_endpoint(session_id);
        self.retry.run(|| {
            Attempt::from(
                self.config
                    .send(&Request {
                        method: HttpMethod::Get,
                        endpoint,
                        query: "",
                        idempotency_key: None,
                        headers: &[],
                        body: RequestBody::None,
                        timeout: self.config.timeouts.request,
                    })
                    .and_then(|response| {
                        let status: UploadSessionStatus = decode(&response, endpoint)?;
                        // The answer has to be about the session that was asked
                        // for: what is sent next, and what is returned, is read
                        // off it.
                        if status.session_id != session_id {
                            return Err(ClientError::Malformed(MalformedResponseError {
                                http_status: response.status,
                                endpoint: endpoint.clone(),
                            }));
                        }
                        Ok((response.status, status))
                    }),
            )
        })
    }

    /// Send `indices`, one chunk at a time, in the order given.
    fn send_chunks(
        &self,
        session: &Session,
        source: &mut Source<'_>,
        indices: &[u32],
        sent: &mut u64,
    ) -> Result<(), ResumableUploadError> {
        let place = session.place();
        for &index in indices {
            if self.retry.cancelled() {
                return Err(self.discard(Kind::Cancelled, place));
            }
            let chunk = match session.chunk(index) {
                Some((offset, len)) => source.read(offset, len),
                None => Err(format!("chunk {index} is outside the session's grid")),
            }
            .map_err(|detail| interrupted_at(Kind::Source(detail), place))?;
            self.put_chunk(session, index, chunk)?;
            *sent = sent
                .saturating_add(chunk.len() as u64)
                .min(session.file.bytes);
            self.report_progress(UploadProgress {
                bytes_sent: *sent,
                total_bytes: session.file.bytes,
                chunk_index: index,
                chunks_total: session.chunk_count,
            });
        }
        Ok(())
    }

    /// `PUT /poe/uploads/sessions/{sid}/chunks/{index}`. The gateway takes the
    /// same bytes for the same index any number of times, so the request is
    /// repeated freely.
    fn put_chunk(
        &self,
        session: &Session,
        index: u32,
        chunk: &[u8],
    ) -> Result<(), ResumableUploadError> {
        let endpoint = format!("{}/chunks/{index}", session.endpoint);
        let headers = [
            ("content-length".to_string(), chunk.len().to_string()),
            (
                "digest".to_string(),
                format!("sha-256={}", base64_standard(&sha256_bytes(chunk))),
            ),
        ];
        let timeout = self.config.timeouts.chunk_put(chunk.len() as u64);
        self.retry
            .run(|| {
                let response = match self.config.send(&Request {
                    method: HttpMethod::Put,
                    endpoint: &endpoint,
                    query: "",
                    idempotency_key: None,
                    headers: &headers,
                    body: RequestBody::Bytes(chunk),
                    timeout,
                }) {
                    Ok(response) => response,
                    Err(error) => return again_or_stop(error),
                };
                // The acknowledgement must be for this chunk: a 2xx from
                // something other than the gateway (a proxy's own page) must
                // not count as a delivered chunk.
                match decode::<UploadSessionChunkAck>(&response, &endpoint) {
                    Ok(ack) if ack.index == index => Attempt::Done(()),
                    Ok(_) => Attempt::Stop(ClientError::Malformed(MalformedResponseError {
                        http_status: response.status,
                        endpoint: endpoint.clone(),
                    })),
                    Err(error) => Attempt::Stop(error),
                }
            })
            .map_err(|stopped| self.stopped(stopped, session.place()))
    }

    /// `POST /poe/uploads/sessions/{sid}/complete`, sending again whatever the
    /// gateway reports missing, then reading the outcome to its end.
    fn complete(
        &self,
        session: &Session,
        source: &mut Source<'_>,
        sent: &mut u64,
    ) -> Result<ResumableUploadResult, ResumableUploadError> {
        let place = session.place();
        let endpoint = format!("{}/complete", session.endpoint);
        let timeout = self.config.timeouts.complete(session.file.bytes);
        let mut resend_rounds = COMPLETE_RESEND_ROUNDS;
        loop {
            let completion = self
                .retry
                .run(|| {
                    let response = match self.config.send_raw(&Request {
                        method: HttpMethod::Post,
                        endpoint: &endpoint,
                        query: "",
                        idempotency_key: self.job.idempotency_key,
                        headers: &[],
                        body: RequestBody::Json("{}"),
                        timeout,
                    }) {
                        Ok(response) => response,
                        Err(error) => return again_or_stop(error),
                    };
                    if (200..300).contains(&response.status) {
                        return match decode::<CompleteAnswer>(&response, &endpoint) {
                            Ok(answer) => Attempt::Done(Completion::Stored(answer)),
                            Err(error) => Attempt::Stop(error),
                        };
                    }
                    let error = http_error(&response);
                    if is_incomplete_upload(&error) {
                        return Attempt::Done(Completion::Incomplete(error));
                    }
                    again_or_stop(error)
                })
                .map_err(|stopped| self.stopped_in(stopped, session))?;

            let incomplete = match completion {
                Completion::Stored(answer) => return self.finish(session, answer),
                Completion::Incomplete(error) => error,
            };
            if resend_rounds == 0 {
                // The gaps were sent again and the gateway still reports the
                // upload incomplete. That is its answer to this request, not
                // the end of the session: the chunks it holds stay.
                return Err(error_at(Kind::Http(incomplete), place));
            }
            resend_rounds -= 1;
            let (http_status, status) = self
                .read_session(&session.id)
                .map_err(|stopped| self.stopped_in(stopped, session))?;
            let missing = session
                .is_described_by(&status)
                .then_some(status)
                .and_then(|status| session.still_to_send(&status.received, status.missing))
                .ok_or_else(|| interrupted_at(unusable(http_status, &session.endpoint), place))?;
            self.send_chunks(session, source, &missing, sent)?;
        }
    }

    /// Turn a `complete` answer into the result, following the attempt when
    /// the gateway is still storing the file.
    fn finish(
        &self,
        session: &Session,
        answer: CompleteAnswer,
    ) -> Result<ResumableUploadResult, ResumableUploadError> {
        if let Some((uri, sha256, bytes)) = answer.stored() {
            return self.receipt_of(
                &session.file,
                ResumableUploadResult {
                    uri: uri.to_string(),
                    sha256: sha256.to_string(),
                    bytes,
                    charged_usd_micros: answer.charged_usd_micros,
                    deduplicated: answer.charged_usd_micros == Some(0),
                    session_id: Some(session.id.clone()),
                },
            );
        }
        // `usable` let the answer through, so without a stored file it names
        // an attempt.
        let attempt_id = answer.attempt_id.unwrap_or_default();
        let stored = self.follow_attempt(&attempt_id, Some(&session.id))?;
        self.receipt_of(&session.file, stored_result(stored, Some(&session.id)))
    }

    /// Refuse an answer that is not the receipt of the file that was sent: it
    /// names other content, another length, or no address of the storage it was
    /// meant for. Published, such an address would make a paid record that
    /// leads to something else.
    fn receipt_of(
        &self,
        file: &Sent,
        stored: ResumableUploadResult,
    ) -> Result<ResumableUploadResult, ResumableUploadError> {
        let named = if !stored.sha256.eq_ignore_ascii_case(&file.sha256) {
            format!("the digest {:?}", stored.sha256)
        } else if stored.bytes != file.bytes {
            format!("a length of {}", stored.bytes)
        } else if self.job.target == STORAGE_TARGET_ARWEAVE && !is_arweave_tx_uri(&stored.uri) {
            format!(
                "{:?}, not a valid Arweave ar://<43-char txid> uri",
                stored.uri
            )
        } else {
            return Ok(stored);
        };
        Err(error_at(
            Kind::InvalidReceipt(format!(
                "for {} ({} bytes) it named {named}",
                file.sha256, file.bytes
            )),
            Place {
                session_id: stored.session_id.as_deref(),
                attempt_id: None,
            },
        ))
    }

    // -- attempts ------------------------------------------------------------

    /// Read `GET /poe/uploads/attempts/{attempt_id}` until the gateway has
    /// stored the bytes (`committed`) or given up (`released`).
    ///
    /// Both ways into storage end here: a session `complete` and a
    /// single-shot upload can each answer "accepted" with an attempt id.
    fn follow_attempt(
        &self,
        attempt_id: &str,
        session_id: Option<&str>,
    ) -> Result<UploadAttemptStatus, ResumableUploadError> {
        let place = Place {
            session_id,
            attempt_id: Some(attempt_id),
        };
        let endpoint = format!("{ATTEMPTS_ENDPOINT}/{}", encode_path_segment(attempt_id));
        for _ in 0..ATTEMPT_POLLS {
            let status: UploadAttemptStatus = self
                .retry
                .run(|| {
                    Attempt::from(
                        self.config
                            .send(&Request {
                                method: HttpMethod::Get,
                                endpoint: &endpoint,
                                query: "",
                                idempotency_key: None,
                                headers: &[],
                                body: RequestBody::None,
                                timeout: self.config.timeouts.request,
                            })
                            .and_then(|response| decode(&response, &endpoint)),
                    )
                })
                .map_err(|stopped| self.stopped(stopped, place))?;
            match status.state.as_str() {
                "committed" => return Ok(status),
                // The gateway gave up on the bytes it took. A session they
                // came through has nothing left to resume, so it goes too.
                "released" => {
                    let reason = status.reason.unwrap_or_default();
                    return Err(self.discard(Kind::Failed(reason), place));
                }
                // `reserved`: still in flight.
                _ => {}
            }
            if !self.retry.pause(ATTEMPT_POLL_INTERVAL) {
                return Err(self.discard(Kind::Cancelled, place));
            }
        }
        Err(error_at(Kind::AttemptPollTimeout, place))
    }

    // -- failures ------------------------------------------------------------

    /// The error for a request of a session that ended without success. A
    /// session that finished before is no session to delete, whatever the
    /// gateway says of a request to complete it again.
    fn stopped_in(&self, stopped: Stopped<ClientError>, session: &Session) -> ResumableUploadError {
        match stopped {
            Stopped::Refused(error @ ClientError::Http(_)) if session.stored_at.is_some() => {
                error_at(Kind::Http(error), session.place())
            }
            stopped => self.stopped(stopped, session.place()),
        }
    }

    /// The error for a retried request that ended without success.
    fn stopped(&self, stopped: Stopped<ClientError>, place: Place<'_>) -> ResumableUploadError {
        match stopped {
            Stopped::Cancelled => self.discard(Kind::Cancelled, place),
            // The gateway said that the session is over. Nothing sent to it
            // can succeed any more, so it is deleted, and the refusal is
            // raised as the typed error it is.
            Stopped::Refused(ClientError::Http(error))
                if ends_session(&error, place.attempt_id) =>
            {
                self.discard(Kind::Http(ClientError::Http(error)), place)
            }
            // Any other refusal is about the request, not the session: it
            // stays, so that nothing is uploaded again once the request is
            // put right.
            Stopped::Refused(error @ ClientError::Http(_)) => error_at(Kind::Http(error), place),
            // Every other end (the retries ran out, the answer was not usable,
            // the request could not be sent at all) says nothing against the
            // session, so it stays for a resume.
            Stopped::Refused(error) | Stopped::Exhausted(error) => {
                interrupted_at(Kind::Http(error), place)
            }
        }
    }

    /// The error for a failure that makes a session useless: delete the
    /// session, when the upload has one, and report a delete that failed next
    /// to the failure itself.
    fn discard(&self, kind: Kind, place: Place<'_>) -> ResumableUploadError {
        let abandon_error = place
            .session_id
            .and_then(|session_id| abandon_session(self.config, session_id).err())
            .map(Box::new);
        ResumableUploadError {
            abandon_error,
            ..error_at(kind, place)
        }
    }

    fn report_progress(&self, progress: UploadProgress) {
        if let Some(callback) = self.job.on_progress {
            callback(progress);
        }
    }
}

/// The disposition of a session create.
enum Created {
    /// The gateway already holds the declared bytes: no session, no upload.
    Deduplicated(UploadSessionDeduplicated),
    /// A session was opened. The answer also names its chunks.
    Session {
        id: String,
        response: ClientResponse,
    },
}

/// The one member a session cannot be continued without.
#[derive(Deserialize)]
struct OpenedSession {
    session_id: String,
}

impl Answer for OpenedSession {
    fn usable(&self) -> bool {
        !self.session_id.is_empty()
    }
}

/// Sort a failed request into "send it again" or "give up".
fn again_or_stop<T>(error: ClientError) -> Attempt<T, ClientError> {
    Attempt::from(Err(error))
}

/// Whether an error is the `409 incomplete-upload` cue to send chunks again.
fn is_incomplete_upload(error: &ClientError) -> bool {
    matches!(
        error,
        ClientError::Http(error)
            if error.http_status() == 409 && error.code() == "incomplete-upload"
    )
}

/// The result for an attempt the gateway committed. A committed attempt
/// without a URI never gets here: the attempt answer is refused as unusable.
fn stored_result(stored: UploadAttemptStatus, session_id: Option<&str>) -> ResumableUploadResult {
    ResumableUploadResult {
        uri: stored.uri.unwrap_or_default(),
        sha256: stored.sha256,
        bytes: stored.bytes,
        charged_usd_micros: stored.charged_usd_micros,
        deduplicated: stored.charged_usd_micros == Some(0),
        session_id: session_id.map(str::to_string),
    }
}

// ---------------------------------------------------------------------------
// The source
// ---------------------------------------------------------------------------

/// The number of bytes read per pass when hashing a file.
const STREAM_READ_BYTES: usize = 64 * 1024;

/// The bytes being uploaded, opened once for the whole upload.
enum Source<'a> {
    /// A blob the caller holds in memory; chunks are slices of it.
    Memory(&'a [u8]),
    /// A file, with the size it had when it was opened and the one buffer its
    /// chunks are read into.
    File {
        path: &'a Path,
        file: std::fs::File,
        len: u64,
        buffer: Vec<u8>,
    },
}

impl<'a> Source<'a> {
    fn open(source: &'a ResumableSource) -> Result<Self, String> {
        match source {
            ResumableSource::Bytes(bytes) => Ok(Source::Memory(bytes)),
            ResumableSource::Path(path) => {
                let describe = |error: std::io::Error| format!("{}: {error}", path.display());
                let file = std::fs::File::open(path).map_err(describe)?;
                let len = file.metadata().map_err(describe)?.len();
                Ok(Source::File {
                    path,
                    file,
                    len,
                    buffer: Vec::new(),
                })
            }
        }
    }

    /// The size of the source, as measured when it was opened. This is the
    /// size an upload declares, so every later read is held to it.
    fn len(&self) -> u64 {
        match self {
            Source::Memory(bytes) => bytes.len() as u64,
            Source::File { len, .. } => *len,
        }
    }

    /// The SHA-256 of the whole source, in one bounded-memory pass.
    fn sha256(&mut self) -> Result<[u8; 32], String> {
        match self {
            Source::Memory(bytes) => Ok(sha256_bytes(bytes)),
            Source::File {
                path, file, len, ..
            } => {
                let describe = |error: std::io::Error| format!("{}: {error}", path.display());
                file.seek(SeekFrom::Start(0)).map_err(describe)?;
                let mut reader = Read::take(&mut *file, *len);
                let mut hasher = Sha256::new();
                let mut buffer = vec![0u8; STREAM_READ_BYTES];
                let mut hashed: u64 = 0;
                loop {
                    let read = match reader.read(&mut buffer) {
                        Ok(0) => break,
                        Ok(read) => read,
                        Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(error) => return Err(describe(error)),
                    };
                    Digest::update(&mut hasher, &buffer[..read]);
                    hashed += read as u64;
                }
                if hashed != *len {
                    return Err(format!(
                        "{}: the file ended after {hashed} of {len} bytes",
                        path.display()
                    ));
                }
                Ok(hasher.finalize().into())
            }
        }
    }

    /// Exactly `len` bytes from `offset`. A source that no longer has them (a
    /// file that shrank after it was opened) is an error rather than a short
    /// chunk, which the gateway would refuse on its digest.
    fn read(&mut self, offset: u64, len: u64) -> Result<&[u8], String> {
        match self {
            Source::Memory(bytes) => usize::try_from(offset)
                .ok()
                .zip(usize::try_from(len).ok())
                .and_then(|(offset, len)| bytes.get(offset..offset.checked_add(len)?))
                .ok_or_else(|| {
                    format!(
                        "the source holds {} bytes, fewer than the {len} wanted at offset {offset}",
                        bytes.len()
                    )
                }),
            Source::File {
                path, file, buffer, ..
            } => {
                let describe = |error: std::io::Error| format!("{}: {error}", path.display());
                let wanted = usize::try_from(len)
                    .map_err(|_| format!("a chunk of {len} bytes does not fit in memory"))?;
                file.seek(SeekFrom::Start(offset)).map_err(describe)?;
                buffer.resize(wanted, 0);
                file.read_exact(buffer).map_err(describe)?;
                Ok(buffer)
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

/// SHA-256 of a byte slice.
fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// Hold the digest of a source against the one its caller named, when the
/// caller named one (hex, either case). Called before the first request of a
/// fresh upload, so a mismatch has sent nothing.
fn expect_digest(actual: &str, expected: Option<&str>) -> Result<(), ResumableUploadError> {
    match expected {
        Some(expected) if !expected.eq_ignore_ascii_case(actual) => {
            Err(Kind::SourceMismatch(format!(
                "its SHA-256 is {actual}, and the caller expected {}",
                expected.to_ascii_lowercase()
            ))
            .into())
        }
        _ => Ok(()),
    }
}

/// Standard base64 (RFC 4648, with padding) of a byte slice.
///
/// Hand-rolled rather than pulling a base64 crate into the feature graph: the
/// only standard base64 the SDK emits is the per-chunk `Digest` header, and a
/// self-contained encoder keeps the dependency graph small.
fn base64_standard(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for triple in bytes.chunks(3) {
        let b0 = triple[0] as u32;
        let b1 = *triple.get(1).unwrap_or(&0) as u32;
        let b2 = *triple.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(ALPHABET[((n >> 18) & 0x3f) as usize] as char);
        out.push(ALPHABET[((n >> 12) & 0x3f) as usize] as char);
        if triple.len() > 1 {
            out.push(ALPHABET[((n >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if triple.len() > 2 {
            out.push(ALPHABET[(n & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_standard_matches_known_vectors() {
        // RFC 4648 test vectors.
        assert_eq!(base64_standard(b""), "");
        assert_eq!(base64_standard(b"f"), "Zg==");
        assert_eq!(base64_standard(b"fo"), "Zm8=");
        assert_eq!(base64_standard(b"foo"), "Zm9v");
        assert_eq!(base64_standard(b"foob"), "Zm9vYg==");
        assert_eq!(base64_standard(b"fooba"), "Zm9vYmE=");
        assert_eq!(base64_standard(b"foobar"), "Zm9vYmFy");
    }

    fn file_of(bytes: u64) -> Sent {
        Sent {
            sha256: "ab".repeat(32),
            bytes,
        }
    }

    #[test]
    fn the_grid_cuts_a_file_into_whole_chunks_and_a_remainder() {
        let session = Session::new("s", file_of(256), 100, 3).expect("a consistent grid");
        assert_eq!(session.chunk(0), Some((0, 100)));
        assert_eq!(session.chunk(1), Some((100, 100)));
        assert_eq!(session.chunk(2), Some((200, 56)));
        assert_eq!(
            session.chunk(3),
            None,
            "an index past the grid has no chunk"
        );
        assert_eq!(session.bytes_held(&[]), 256);
        assert_eq!(session.bytes_held(&[2]), 200);
        assert_eq!(session.bytes_held(&[0, 1, 2]), 0);
    }

    #[test]
    fn memory_chunks_are_slices_and_a_read_past_the_end_is_an_error() {
        let data: Vec<u8> = (0u8..=255).collect();
        let mut source = Source::Memory(&data);
        assert_eq!(source.len(), 256);
        assert_eq!(source.read(200, 56).unwrap(), &data[200..256]);
        assert!(source.read(200, 57).is_err());
        assert!(source.read(300, 1).is_err());
        assert_eq!(source.sha256().unwrap(), sha256_bytes(&data));
    }

    #[test]
    fn a_file_source_hashes_and_reads_what_it_held_when_opened() {
        let data: Vec<u8> = (0u8..=255).chain(0u8..44).collect();
        let path = std::env::temp_dir().join(format!(
            "label309-upload-source-{}-{:?}.bin",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::write(&path, &data).unwrap();
        let spec = ResumableSource::Path(path.clone());
        let outcome = (|| {
            let mut source = Source::open(&spec)?;
            let hash = source.sha256()?;
            let tail = source.read(200, 100)?.to_vec();
            // The file shrinks under the open source: the chunk it no longer
            // holds is an error, not a short read.
            std::fs::write(&path, &data[..250]).map_err(|e| e.to_string())?;
            let after_shrink = source.read(200, 100).map(<[u8]>::to_vec);
            Ok::<_, String>((source.len(), hash, tail, after_shrink))
        })();
        let _ = std::fs::remove_file(&path);
        let (len, hash, tail, after_shrink) = outcome.expect("the file source works");
        assert_eq!(len, 300);
        assert_eq!(hash, sha256_bytes(&data));
        assert_eq!(tail, &data[200..300]);
        assert!(after_shrink.is_err());
    }
}
