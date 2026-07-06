//! High-level publish helpers and the pluggable signer contract.
//!
//! Three common shapes collapse the quote + uploads + publish flow into a
//! single call:
//!
//! - [`publish_content`] — anchor a single content blob by its digest. No
//!   storage round-trip; the record is built client-side and posted to
//!   `/publish` against a caller-supplied quote.
//! - [`publish_prehashed`] — the caller already holds the digest(s).
//! - [`publish_merkle`] — commit N leaf hashes under one RFC 9162 root, upload
//!   the canonical leaves-list to Arweave, and bind the root + leaf count. The
//!   helper quotes internally from the exact-width record-size estimate,
//!   enforces the caller's price cap, and refreshes the price lock when the
//!   upload outlived it.
//!
//! The sealed-PoE flow lives in [`crate::client::sealed`]: the two-phase
//! [`seal_prepare`](crate::client::sealed::seal_prepare) /
//! [`submit_sealed`](crate::client::sealed::submit_sealed) pair plus the
//! one-shot [`publish_sealed`](crate::client::sealed::publish_sealed) wrapper.
//!
//! The SDK never holds identity keys. A caller passes a [`Signer`] that owns the
//! Ed25519 private key (in-memory, AWS KMS, GCP HSM, YubiHSM, an air-gapped
//! signer, …); the helper builds the canonical `Sig_structure`, hands the bytes
//! to the signer, validates the returned 64-byte signature, and assembles the
//! COSE_Sign1 into `sigs[0]`. When no signer is supplied the record publishes
//! unsigned.

use crate::client::http::{ClientError, NamespaceConfig};
use crate::client::off_host_sign::{assemble_cose_sign1, prepare_sig_structure};
use crate::client::resumable::{upload_resumable, ResumableUploadError};
use crate::client::sealed::SealPrepareError;
use crate::client::transport::RequestBody;
use crate::client::types::{
    MerkleLeaf, PublishContentInput, PublishMerkleInput, PublishMerkleResponse,
    PublishPrehashedInput, PublishResponse, QuoteInput, QuoteResponse, ResumableSource,
    ResumableUploadInput, SupportedHashAlg, UploadEntry, UploadError, UploadsResponse,
};
use crate::estimate::{MerkleShape, RecordShape};
use crate::hash::{blake2b256, sha256};
use crate::merkle::{encode_leaves_list, merkle_root, MERKLE_ALG_ID};
use crate::poe_standard::{encode_poe_record, ItemEntry, MerkleCommit, PoeRecord};
use crate::verifier::fetch::HttpMethod;

const ED25519_PUBLIC_KEY_LENGTH: usize = 32;
const ED25519_SIGNATURE_LENGTH: usize = 64;
const LEAF_DIGEST_LENGTH: usize = 32;
const DIGEST_BYTE_LENGTH: usize = 32;
const STORAGE_TARGET_ARWEAVE: &str = "arweave";

/// An Arweave transaction id is always 43 base64url characters, so a not-yet-
/// minted `ar://<tx>` URI has a fixed final width. Charging a placeholder of
/// exactly that width in a pre-upload record-size estimate keeps the quoted
/// `record_bytes` an upper bound of the published record.
const ARWEAVE_TX_ID_CHARS: usize = 43;

/// The prefix of the deterministic leaves-list upload idempotency key.
const MERKLE_UPLOAD_KEY_PREFIX: &str = "merkle1-";
/// How many leading hex characters of the leaves-list digest the key carries.
const MERKLE_UPLOAD_KEY_DIGEST_CHARS: usize = 32;

/// A pluggable Ed25519 signer for the high-level publish helpers.
///
/// The SDK does not hold identity keys; the integrator owns the key material and
/// decides how to expose signing. `signer_pubkey` is the 32-byte raw Ed25519
/// public key; `sign` receives the canonical `Sig_structure` bytes and returns a
/// 64-byte raw Ed25519 signature (the exact input AWS KMS `Sign` accepts for
/// Ed25519 keys).
pub trait Signer {
    /// The 32-byte raw Ed25519 public key.
    fn signer_pubkey(&self) -> Vec<u8>;
    /// Sign the canonical `Sig_structure` bytes, returning a 64-byte signature.
    ///
    /// # Errors
    ///
    /// Returns a boxed error if the underlying signer fails.
    fn sign(&self, sig_structure_bytes: &[u8]) -> Result<Vec<u8>, SignerError>;
}

/// An opaque signer failure surfaced from a [`Signer`] implementation.
#[derive(Debug, thiserror::Error)]
#[error("signer failed: {0}")]
pub struct SignerError(pub String);

/// A client-side publish-helper validation error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PublishError {
    /// The signer public key was not a 32-byte Ed25519 key.
    #[error("INVALID_SIGNER_PUBKEY: signer pubkey must be a 32-byte Ed25519 public key")]
    InvalidSignerPubkey,
    /// The signer returned a signature that was not 64 bytes.
    #[error("INVALID_SIGNER_SIGNATURE: signer must return a 64-byte Ed25519 signature")]
    InvalidSignerSignature,
    /// A Merkle leaf was malformed (wrong length or invalid hex).
    #[error("INVALID_LEAVES: a Merkle leaf is malformed")]
    InvalidLeaves,
    /// A supplied digest was the wrong length.
    #[error("INVALID_DIGEST: a digest is the wrong length")]
    InvalidDigest,
    /// A recipient public key was the wrong length for the chosen KEM.
    #[error("INVALID_RECIPIENT: a recipient public key is the wrong length for the chosen KEM")]
    InvalidRecipient,
    /// An unsupported hash algorithm was requested.
    #[error("UNSUPPORTED_HASH_ALG: hash algorithm is not supported")]
    UnsupportedHashAlg,
    /// `supersedes` was not the 64-hex hash of the superseded transaction.
    #[error("INVALID_SUPERSEDES: supersedes must be the 64-hex transaction hash")]
    InvalidSupersedes,
    /// A content-discovery URI was not a well-formed `ar://` / `ipfs://` URI.
    #[error("INVALID_URI: a uri is not an absolute ar:// or ipfs:// uri")]
    InvalidUri,
}

impl PublishError {
    /// The stable discriminator code for this error.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            PublishError::InvalidSignerPubkey => "INVALID_SIGNER_PUBKEY",
            PublishError::InvalidSignerSignature => "INVALID_SIGNER_SIGNATURE",
            PublishError::InvalidLeaves => "INVALID_LEAVES",
            PublishError::InvalidDigest => "INVALID_DIGEST",
            PublishError::InvalidRecipient => "INVALID_RECIPIENT",
            PublishError::UnsupportedHashAlg => "UNSUPPORTED_HASH_ALG",
            PublishError::InvalidSupersedes => "INVALID_SUPERSEDES",
            PublishError::InvalidUri => "INVALID_URI",
        }
    }
}

/// The transaction-hash width `supersedes` carries as lowercase hex.
const SUPERSEDES_HEX_LENGTH: usize = 64;

/// Parse a `supersedes` value into the 32-byte transaction hash the record
/// carries, or `None` when it is not exactly 64 hex characters. Shared by every
/// producer path so `supersedes` validation is identical across the SDK.
pub(crate) fn parse_supersedes_hex(value: &str) -> Option<Vec<u8>> {
    if value.len() != SUPERSEDES_HEX_LENGTH {
        return None;
    }
    hex::decode(value).ok()
}

/// Validate an optional URI list against the fetch set, returning it unchanged
/// when every entry is well-formed. The per-URI grammar is the SAME strict
/// [`crate::poe_standard::is_fetch_set_uri`] the canonical record validator
/// enforces, so a producer can never emit a record a verifier would reject on
/// its content URIs.
fn validate_uris(uris: Option<&Vec<String>>) -> Result<Option<Vec<String>>, PublishError> {
    let Some(uris) = uris else {
        return Ok(None);
    };
    if uris
        .iter()
        .any(|uri| !crate::poe_standard::is_fetch_set_uri(uri))
    {
        return Err(PublishError::InvalidUri);
    }
    Ok(Some(uris.clone()))
}

/// Parse an optional `supersedes` value into record bytes, mapping a malformed
/// value to [`PublishError::InvalidSupersedes`].
fn resolve_supersedes(supersedes: Option<&str>) -> Result<Option<Vec<u8>>, PublishError> {
    supersedes
        .map(|value| parse_supersedes_hex(value).ok_or(PublishError::InvalidSupersedes))
        .transpose()
}

/// The error a high-level publish helper returns.
#[derive(Debug, thiserror::Error)]
pub enum PublishHelperError {
    /// Client-side validation failed before any request was sent.
    #[error(transparent)]
    Validation(#[from] PublishError),
    /// The off-host signer failed.
    #[error(transparent)]
    Signer(#[from] SignerError),
    /// A `/uploads` call came back with at least one failed file.
    #[error(transparent)]
    PartialUpload(#[from] PartialUploadError),
    /// An HTTP/transport error from the gateway.
    #[error(transparent)]
    Http(#[from] ClientError),
    /// The sealed-PoE wrap or another crypto step failed.
    #[error("crypto failure: {0}")]
    Crypto(String),
    /// A sealed prepare or record-assembly step failed
    /// (see [`crate::client::sealed`]).
    #[error(transparent)]
    Prepare(#[from] SealPrepareError),
    /// The quoted price exceeds the caller's price cap; nothing was spent.
    #[error(
        "MAX_USD_EXCEEDED: quoted price {quoted_usd_micros} micro-USD exceeds the \
         {max_usd_micros} micro-USD cap"
    )]
    MaxUsdExceeded {
        /// The quoted total, as the gateway's decimal micro-USD string.
        quoted_usd_micros: String,
        /// The caller's cap in USD micro-cents.
        max_usd_micros: u64,
    },
    /// An upload receipt passed for resume did not match the prepared
    /// material it claims to cover.
    #[error("INVALID_UPLOAD_RECEIPT: {detail}")]
    InvalidUploadReceipt {
        /// What failed to match.
        detail: String,
    },
}

/// Raised when one or more files in a `/uploads` response came back `ok: false`.
///
/// The high-level helpers (`publish_sealed`, `publish_merkle`) escalate any
/// per-file failure into this error so the caller can retry only the failed
/// indices; the low-level `poe.uploads()` returns the mixed response verbatim.
#[derive(Debug, Clone, thiserror::Error)]
#[error("{} of {} upload(s) failed", .failed.len(), .response.uploads.len())]
pub struct PartialUploadError {
    /// The full uploads response (the successful URIs remain valid).
    pub response: UploadsResponse,
    /// The failed entries.
    pub failed: Vec<UploadEntry>,
}

impl PartialUploadError {
    /// Construct the error from a response carrying at least one failure.
    #[must_use]
    pub fn new(response: UploadsResponse) -> Self {
        let failed = response
            .uploads
            .iter()
            .filter(|u| !u.is_ok())
            .cloned()
            .collect();
        Self { response, failed }
    }

    /// The `idx` of every failed entry, in input order.
    #[must_use]
    pub fn failed_indices(&self) -> Vec<u64> {
        self.failed.iter().map(UploadEntry::idx).collect()
    }
}

/// Hash content under the chosen algorithm.
pub(crate) fn hash_content(bytes: &[u8], alg: SupportedHashAlg) -> Vec<u8> {
    match alg {
        SupportedHashAlg::Sha2_256 => sha256(bytes).to_vec(),
        SupportedHashAlg::Blake2b256 => blake2b256(bytes).to_vec(),
    }
}

/// Resolve the effective co-hash algorithm set from a primary choice plus any
/// extra algorithms: the union in first-seen order, deduplicated by wire id,
/// defaulting to a single SHA-256 when both are empty. A single algorithm
/// therefore encodes identically to the pre-co-hash behaviour.
pub(crate) fn resolve_hash_algs(
    primary: Option<SupportedHashAlg>,
    extra: &[SupportedHashAlg],
) -> Vec<SupportedHashAlg> {
    let mut out: Vec<SupportedHashAlg> = Vec::new();
    for alg in primary.into_iter().chain(extra.iter().copied()) {
        if !out.iter().any(|a| a.as_str() == alg.as_str()) {
            out.push(alg);
        }
    }
    if out.is_empty() {
        out.push(SupportedHashAlg::Sha2_256);
    }
    out
}

/// Validate a signer's public key shape before use.
pub(crate) fn assert_signer(signer: &dyn Signer) -> Result<(), PublishError> {
    if signer.signer_pubkey().len() != ED25519_PUBLIC_KEY_LENGTH {
        return Err(PublishError::InvalidSignerPubkey);
    }
    Ok(())
}

/// Encode a record, optionally signing it path-1 first.
pub(crate) fn encode_record(
    record: &PoeRecord,
    signer: Option<&dyn Signer>,
) -> Result<Vec<u8>, PublishHelperError> {
    let Some(signer) = signer else {
        return encode_poe_record(record).map_err(|e| PublishHelperError::Crypto(e.to_string()));
    };
    let pubkey = signer.signer_pubkey();
    let prepared =
        prepare_sig_structure(record, &pubkey).map_err(|_| PublishError::InvalidSignerPubkey)?;
    let signature = signer.sign(&prepared.sig_structure_bytes)?;
    if signature.len() != ED25519_SIGNATURE_LENGTH {
        return Err(PublishError::InvalidSignerSignature.into());
    }
    let assembled = assemble_cose_sign1(record, &pubkey, &signature)
        .map_err(|_| PublishError::InvalidSignerSignature)?;
    let mut signed = record.clone();
    signed.sigs = Some(vec![assembled.sig_entry]);
    encode_poe_record(&signed).map_err(|e| PublishHelperError::Crypto(e.to_string()))
}

/// POST a quote request and return the price lock.
pub(crate) fn post_quote(
    config: &NamespaceConfig<'_>,
    input: &QuoteInput,
) -> Result<QuoteResponse, ClientError> {
    let body = serde_json::json!({
        "record_bytes": input.record_bytes,
        "recipient_count": input.recipient_count,
        "file_bytes_total": input.file_bytes_total,
    });
    let url = format!("{}/poe/quote", config.base_url);
    let headers = crate::client::http::json_headers(config.api_key.as_deref(), None);
    let response = crate::client::http::send(
        config.transport,
        &url,
        HttpMethod::Post,
        &headers,
        &RequestBody::Json(serde_json::to_string(&body).expect("quote body serialises")),
    )?;
    crate::client::http::decode(&response.body)
}

/// POST a finalised record to `/publish` and return the response.
pub(crate) fn post_publish(
    config: &NamespaceConfig<'_>,
    record_bytes: &[u8],
    quote_id: &str,
    idempotency_key: Option<&str>,
) -> Result<PublishResponse, PublishHelperError> {
    let body = serde_json::json!({
        "record": hex::encode(record_bytes),
        "quote_id": quote_id,
    });
    let headers = crate::client::http::json_headers(config.api_key.as_deref(), idempotency_key);
    let url = format!("{}/poe/publish", config.base_url);
    let response = crate::client::http::send(
        config.transport,
        &url,
        HttpMethod::Post,
        &headers,
        &RequestBody::Json(serde_json::to_string(&body).expect("publish body serialises")),
    )?;
    let dedup_hit = response.status == 200;
    let mut parsed: PublishResponse = crate::client::http::decode(&response.body)?;
    parsed.dedup_hit = dedup_hit;
    Ok(parsed)
}

/// Upload one storage blob and return its `ar://` URI.
///
/// The blob is driven through the resumable helper, which is size-gated: a blob
/// at or under the resumable threshold rides the byte-stable single-shot
/// multipart `/uploads` path; a larger blob (e.g. a multi-GB sealed ciphertext)
/// uploads in resumable chunks, so an interrupted transfer resumes from the
/// server's `missing` set rather than restarting. `chunk_bytes` tunes the
/// client's intended chunk size; the server's `max_chunk_bytes` always clamps it
/// down when tighter.
///
/// A resumable failure is projected back onto the publish-helper error contract:
/// a terminal upload failure becomes a single-entry [`PartialUploadError`] (the
/// helpers upload exactly one blob, so the failed index is always `0`) so callers
/// can retry; a create-time funding rejection and any HTTP/transport error flow
/// through as [`PublishHelperError::Http`]; a read or protocol failure surfaces as
/// [`PublishHelperError::Crypto`].
pub(crate) fn upload_blob(
    config: &NamespaceConfig<'_>,
    blob: Vec<u8>,
    chunk_bytes: Option<u64>,
    idempotency_key: Option<&str>,
) -> Result<String, PublishHelperError> {
    let input = ResumableUploadInput {
        target: STORAGE_TARGET_ARWEAVE.to_string(),
        source: ResumableSource::Bytes(blob),
        content_type: Some("application/octet-stream".to_string()),
        threshold_bytes: None,
        chunk_bytes,
        resume_session_id: None,
        idempotency_key: idempotency_key.map(str::to_string),
        // The publish helpers upload internally with no caller-facing progress /
        // cancel surface; those ergonomics are exposed on the direct
        // `upload_resumable` call instead.
        on_progress: None,
        cancel: None,
        on_session_created: None,
    };
    match upload_resumable(config, &input) {
        Ok(result) => Ok(result.uri),
        Err(err) => Err(map_resumable_error(err)),
    }
}

/// Project a [`ResumableUploadError`] onto the publish-helper error contract.
///
/// The single most important mapping: an upload failure becomes a single-entry
/// [`PartialUploadError`] so the existing caller contract (retry the failed
/// indices) is preserved even though a single-blob resumable upload has at most
/// one failure. A single-shot per-file rejection carries its verbatim `code` +
/// `detail` through unchanged, so `publish_sealed` / `publish_merkle` surface the
/// exact same diagnostic the single-shot `/uploads` route emitted. A terminal
/// chunked-attempt release (whose only diagnostic on the wire is a free-text
/// reason) maps to the synthetic `upload-failed` code carrying that reason.
fn map_resumable_error(err: ResumableUploadError) -> PublishHelperError {
    match err {
        // The single-shot path's per-file rejection: preserve code + detail.
        ResumableUploadError::UploadRejected(error) => {
            PartialUploadError::new(single_failed_upload(error)).into()
        }
        // A released chunked attempt: the wire carries only a free-text reason.
        ResumableUploadError::Failed(detail) => {
            PartialUploadError::new(single_failed_upload(UploadError {
                code: "upload-failed".to_string(),
                detail,
            }))
            .into()
        }
        ResumableUploadError::InsufficientFunds(boxed) => ClientError::Http(boxed).into(),
        ResumableUploadError::Http(client) => client.into(),
        ResumableUploadError::Source(detail) => {
            PublishHelperError::Crypto(format!("upload source could not be read: {detail}"))
        }
        // A source shorter than the server-declared grid is a read-side problem
        // the caller must fix (pass the full source), not a gateway failure.
        err @ ResumableUploadError::SourceTruncated { .. } => {
            PublishHelperError::Crypto(format!("upload source could not be read: {err}"))
        }
        ResumableUploadError::Decode(detail) | ResumableUploadError::Protocol(detail) => {
            PublishHelperError::Crypto(format!("upload protocol error: {detail}"))
        }
        // The publish helpers never wire a cancel predicate, so cancellation
        // cannot originate here; surface it as a protocol error if it somehow
        // does rather than silently dropping it.
        ResumableUploadError::Cancelled => {
            PublishHelperError::Crypto("upload protocol error: unexpected cancellation".to_string())
        }
        ResumableUploadError::AbandonFailed { session_id, source } => PublishHelperError::Crypto(
            format!("upload protocol error: failed to abandon session {session_id}: {source}"),
        ),
    }
}

/// A synthetic single-file uploads response carrying one failure at index `0`, so
/// a terminal single-blob upload escalates through the established
/// [`PartialUploadError`] shape the CLI relies on (`failed[0]`).
fn single_failed_upload(error: UploadError) -> UploadsResponse {
    UploadsResponse {
        uploads: vec![UploadEntry::Failure {
            idx: 0,
            ok: false,
            error,
        }],
    }
}

// ---------------------------------------------------------------------------
// Quote freshness and the price cap
// ---------------------------------------------------------------------------

/// A worst-case-width stand-in for a not-yet-minted `ar://<tx>` URI, used in
/// pre-upload record-size estimates ([`ARWEAVE_TX_ID_CHARS`]).
pub(crate) fn arweave_uri_placeholder() -> String {
    format!("ar://{}", "A".repeat(ARWEAVE_TX_ID_CHARS))
}

/// The quote-expiry safety margin: a quote expiring within this window is
/// refreshed rather than raced against the gateway's TTL check at consume
/// time.
const QUOTE_EXPIRY_SKEW_SECONDS: i64 = 30;

/// Whether the price lock is still comfortably inside its TTL. An
/// unparseable `expires_at` reads as fresh: the client cannot assess it, a
/// re-quote would carry an equally unparseable one, and the gateway stays
/// the authority at consume time.
pub(crate) fn quote_is_fresh(quote: &QuoteResponse) -> bool {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    quote_is_fresh_at(quote, now)
}

/// The clock-injected core of [`quote_is_fresh`].
pub(crate) fn quote_is_fresh_at(quote: &QuoteResponse, now: i64) -> bool {
    let Some(expires) = rfc3339_to_epoch_seconds(&quote.expires_at) else {
        return true;
    };
    now + QUOTE_EXPIRY_SKEW_SECONDS < expires
}

/// Refuse to proceed when the quoted price exceeds the caller's cap in USD
/// micro-cents. Money stays an integer in-process and a decimal string on
/// the wire, so the comparison parses the gateway's `amount` string exactly.
pub(crate) fn enforce_max_usd_micros(
    max_usd_micros: Option<u64>,
    quote: &QuoteResponse,
) -> Result<(), PublishHelperError> {
    let Some(cap) = max_usd_micros else {
        return Ok(());
    };
    let quoted: u128 = quote.amount.parse().map_err(|_| {
        PublishHelperError::Http(ClientError::Decode(format!(
            "quote amount {:?} is not a decimal micro-USD string",
            quote.amount
        )))
    })?;
    if quoted > u128::from(cap) {
        return Err(PublishHelperError::MaxUsdExceeded {
            quoted_usd_micros: quote.amount.clone(),
            max_usd_micros: cap,
        });
    }
    Ok(())
}

/// Re-establish the price lock when a slow step (a storage upload) outlived
/// the quote's TTL: fetch a fresh quote for the same shape and re-enforce
/// the price cap against the NEW price — FX may have moved while the upload
/// ran, and the cap is a promise about what gets spent.
pub(crate) fn refresh_quote_if_stale(
    config: &NamespaceConfig<'_>,
    quote: QuoteResponse,
    input: &QuoteInput,
    max_usd_micros: Option<u64>,
) -> Result<QuoteResponse, PublishHelperError> {
    if quote_is_fresh(&quote) {
        return Ok(quote);
    }
    let fresh = post_quote(config, input)?;
    enforce_max_usd_micros(max_usd_micros, &fresh)?;
    Ok(fresh)
}

/// Parse an RFC 3339 timestamp (`YYYY-MM-DDTHH:MM:SS`, optional fractional
/// seconds, a `Z` or `±HH:MM` offset) to POSIX seconds, without a date-time
/// dependency. Returns `None` for anything malformed — the freshness check
/// treats that as "cannot assess", never as an error.
fn rfc3339_to_epoch_seconds(text: &str) -> Option<i64> {
    let bytes = text.trim().as_bytes();
    if bytes.len() < 20 {
        return None;
    }
    let digits = |range: std::ops::Range<usize>| -> Option<i64> {
        let slice = &bytes[range];
        if !slice.iter().all(u8::is_ascii_digit) {
            return None;
        }
        Some(
            slice
                .iter()
                .fold(0i64, |acc, b| acc * 10 + i64::from(b - b'0')),
        )
    };
    let expect = |index: usize, expected: &[u8]| expected.contains(&bytes[index]).then_some(());

    let year = digits(0..4)?;
    expect(4, b"-")?;
    let month = digits(5..7)?;
    expect(7, b"-")?;
    let day = digits(8..10)?;
    expect(10, b"Tt ")?;
    let hour = digits(11..13)?;
    expect(13, b":")?;
    let minute = digits(14..16)?;
    expect(16, b":")?;
    let second = digits(17..19)?;

    if !(1..=12).contains(&month) || !(1..=days_in_month(year, month)).contains(&day) {
        return None;
    }
    // Second 60 (a leap second) is accepted and clamped by the arithmetic.
    if hour > 23 || minute > 59 || second > 60 {
        return None;
    }

    // Skip an optional fractional-seconds part (whole-second precision is
    // enough for a 30-second skew window).
    let mut i = 19;
    if bytes[i] == b'.' {
        i += 1;
        let start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == start {
            return None;
        }
    }

    let offset_seconds: i64 = match bytes.get(i) {
        Some(b'Z' | b'z') if i + 1 == bytes.len() => 0,
        Some(sign @ (b'+' | b'-')) if i + 6 == bytes.len() && bytes[i + 3] == b':' => {
            let oh = digits(i + 1..i + 3)?;
            let om = digits(i + 4..i + 6)?;
            if oh > 23 || om > 59 {
                return None;
            }
            let magnitude = oh * 3600 + om * 60;
            if *sign == b'+' {
                magnitude
            } else {
                -magnitude
            }
        }
        _ => return None,
    };

    let days = days_from_civil(year, month, day);
    Some(days * 86_400 + hour * 3600 + minute * 60 + second - offset_seconds)
}

/// Days since 1970-01-01 for a proleptic-Gregorian civil date (the standard
/// days-from-civil algorithm).
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400; // [0, 399]
    let mp = (month + 9) % 12; // March = 0
    let doy = (153 * mp + 2) / 5 + day - 1; // [0, 365]
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy; // [0, 146096]
    era * 146_097 + doe - 719_468
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ => {
            let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
            if leap {
                29
            } else {
                28
            }
        }
    }
}

/// Anchor a single content blob by its digest (hash-only).
///
/// # Errors
///
/// Validation, signer, or HTTP failures surface as [`PublishHelperError`].
pub fn publish_content(
    config: &NamespaceConfig<'_>,
    input: &PublishContentInput<'_>,
) -> Result<PublishResponse, PublishHelperError> {
    if let Some(signer) = input.signer {
        assert_signer(signer)?;
    }
    let uris = validate_uris(input.uris.as_ref())?;
    let supersedes = resolve_supersedes(input.supersedes.as_deref())?;
    let hashes: Vec<(String, Vec<u8>)> = resolve_hash_algs(input.hash_alg, &input.hash_algs)
        .into_iter()
        .map(|alg| (alg.as_str().to_string(), hash_content(&input.content, alg)))
        .collect();
    let record = PoeRecord {
        v: 1,
        items: Some(vec![ItemEntry {
            hashes,
            uris,
            enc: None,
        }]),
        supersedes,
        ..PoeRecord::default()
    };
    let record_bytes = encode_record(&record, input.signer)?;
    post_publish(
        config,
        &record_bytes,
        &input.quote_id,
        input.idempotency_key.as_deref(),
    )
}

/// Anchor a precomputed content digest (the caller already holds it).
///
/// # Errors
///
/// Validation, signer, or HTTP failures surface as [`PublishHelperError`].
pub fn publish_prehashed(
    config: &NamespaceConfig<'_>,
    input: &PublishPrehashedInput<'_>,
) -> Result<PublishResponse, PublishHelperError> {
    if let Some(signer) = input.signer {
        assert_signer(signer)?;
    }
    let uris = validate_uris(input.uris.as_ref())?;
    let supersedes = resolve_supersedes(input.supersedes.as_deref())?;
    let present: Vec<&(SupportedHashAlg, String)> = input
        .hashes
        .iter()
        .filter(|(_, hex)| !hex.is_empty())
        .collect();
    if present.is_empty() {
        return Err(PublishError::InvalidDigest.into());
    }
    let mut hashes: Vec<(String, Vec<u8>)> = Vec::new();
    for (alg, hex_str) in present {
        let bytes = hex::decode(hex_str).map_err(|_| PublishError::InvalidDigest)?;
        if bytes.len() != DIGEST_BYTE_LENGTH {
            return Err(PublishError::InvalidDigest.into());
        }
        hashes.push((alg.as_str().to_string(), bytes));
    }
    let record = PoeRecord {
        v: 1,
        items: Some(vec![ItemEntry {
            hashes,
            uris,
            enc: None,
        }]),
        supersedes,
        ..PoeRecord::default()
    };
    let record_bytes = encode_record(&record, input.signer)?;
    post_publish(
        config,
        &record_bytes,
        &input.quote_id,
        input.idempotency_key.as_deref(),
    )
}

/// Commit N leaf hashes under one Merkle root, upload the leaves-list, and
/// publish.
///
/// The helper owns the whole priced flow: it quotes internally from the
/// exact-width record-size estimate (the `ar://` URI exists only after the
/// upload, but an Arweave transaction id is fixed-width, so the estimate is
/// exact), enforces [`PublishMerkleInput::max_usd_micros`], uploads the
/// canonical leaves-list under a deterministic idempotency key derived from
/// the leaves-list bytes (a retry of the same batch never pays for its
/// storage twice), refreshes the price lock when the upload outlived it, and
/// publishes. The response carries the exact published record bytes.
///
/// # Errors
///
/// Validation, crypto, signer, partial-upload, price-cap, or HTTP failures
/// surface as [`PublishHelperError`].
pub fn publish_merkle(
    config: &NamespaceConfig<'_>,
    input: &PublishMerkleInput<'_>,
) -> Result<PublishMerkleResponse, PublishHelperError> {
    if let Some(signer) = input.signer {
        assert_signer(signer)?;
    }
    if let Some(alg) = input.hash_alg {
        if alg != SupportedHashAlg::Sha2_256 {
            return Err(PublishError::UnsupportedHashAlg.into());
        }
    }
    if input.leaves.is_empty() {
        return Err(PublishError::InvalidLeaves.into());
    }
    let supersedes = resolve_supersedes(input.supersedes.as_deref())?;

    let mut leaves: Vec<[u8; LEAF_DIGEST_LENGTH]> = Vec::with_capacity(input.leaves.len());
    for leaf in &input.leaves {
        let bytes = match leaf {
            MerkleLeaf::Bytes(b) => b.clone(),
            MerkleLeaf::Hex(h) => hex::decode(h).map_err(|_| PublishError::InvalidLeaves)?,
        };
        let arr: [u8; LEAF_DIGEST_LENGTH] =
            bytes.try_into().map_err(|_| PublishError::InvalidLeaves)?;
        leaves.push(arr);
    }

    let root = merkle_root(&leaves).map_err(|e| PublishHelperError::Crypto(e.to_string()))?;
    let leaves_list = encode_leaves_list(&leaves, &root, input.leaf_alg.as_deref())
        .map_err(|e| PublishHelperError::Crypto(e.to_string()))?;

    // The record side of the quote is the exact-width upper-bound estimate
    // with the fixed-width URI placeholder; the storage side is the exact
    // leaves-list byte count.
    let shape = RecordShape {
        items: vec![],
        signed: input.signer.is_some(),
        supersedes: supersedes.is_some(),
        merkle: Some(MerkleShape {
            alg: MERKLE_ALG_ID.to_string(),
            uris: vec![arweave_uri_placeholder()],
        }),
    };
    let quote_input = QuoteInput {
        record_bytes: shape.estimate_record_bytes(),
        recipient_count: 0,
        file_bytes_total: leaves_list.len() as u64,
    };
    let quote = post_quote(config, &quote_input)?;
    enforce_max_usd_micros(input.max_usd_micros, &quote)?;

    let upload_key = merkle_upload_idempotency_key(&leaves_list);
    let uri = upload_blob(config, leaves_list, input.chunk_bytes, Some(&upload_key))?;

    // A large upload can outlive the price lock; publish only against a live
    // one, re-enforcing the cap against the refreshed price.
    let quote = refresh_quote_if_stale(config, quote, &quote_input, input.max_usd_micros)?;

    let merkle_entry = MerkleCommit {
        alg: MERKLE_ALG_ID.to_string(),
        root: root.to_vec(),
        leaf_count: leaves.len() as u64,
        uris: Some(vec![uri.clone()]),
    };
    let record = PoeRecord {
        v: 1,
        merkle: Some(vec![merkle_entry]),
        supersedes,
        ..PoeRecord::default()
    };
    let record_bytes = encode_record(&record, input.signer)?;
    let published = post_publish(
        config,
        &record_bytes,
        &quote.quote_id,
        input.idempotency_key.as_deref(),
    )?;

    Ok(PublishMerkleResponse {
        id: published.id,
        tx_hash: published.tx_hash,
        status: published.status,
        root: hex::encode(root),
        leaf_count: leaves.len() as u64,
        ar_uri: uri,
        record_bytes,
        balance_after_usd_micros: published.balance_after_usd_micros,
    })
}

/// The deterministic leaves-list upload idempotency key:
/// `"merkle1-" + sha256(leaves_list_bytes)[..32]`. The leaves-list encoding
/// is canonical, so the same batch always presents the same key and a
/// crash-and-retry can never double-pay its storage upload.
fn merkle_upload_idempotency_key(leaves_list: &[u8]) -> String {
    let digest = hex::encode(sha256(leaves_list));
    format!(
        "{MERKLE_UPLOAD_KEY_PREFIX}{}",
        &digest[..MERKLE_UPLOAD_KEY_DIGEST_CHARS]
    )
}
