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
//! What a publish costs is charged in two places: storage when the gateway
//! stores uploaded bytes, and the rest (the network fee and the service's
//! margin) when the record is published. A quote shows the total. Once the
//! bytes are stored, that total is no longer what the publish costs:
//! [`price_after_storing`] is.
//!
//! The sealed-PoE flow lives in [`crate::client::sealed`]: the two-phase
//! [`seal_prepare`](crate::client::sealed::seal_prepare) /
//! [`submit_sealed`](crate::client::sealed::submit_sealed) pair plus the
//! one-shot [`publish_sealed`](crate::client::sealed::publish_sealed) wrapper.
//!
//! The SDK never holds identity keys. A caller passes a [`Signer`] that owns the
//! Ed25519 private key (in-memory, AWS KMS, GCP HSM, YubiHSM, an air-gapped
//! signer, …); the helper builds the canonical `Sig_structure`, hands the bytes
//! to the signer, verifies the returned signature against the signer's public
//! key, and assembles the COSE_Sign1 into `sigs[0]`. When no signer is
//! supplied the record publishes unsigned.

use crate::client::events::PoeStatusSnapshot;
use crate::client::http::{decode, ClientError, NamespaceConfig};
use crate::client::off_host_sign::{assemble_cose_sign1, prepare_sig_structure, OffHostSignError};
use crate::client::resumable::{
    upload_blob, BlobUpload, ResumableUploadError, ResumableUploadErrorKind,
};
use crate::client::sealed::SealPrepareError;
use crate::client::types::{
    MerkleLeaf, PoeStatus, PublishContentInput, PublishMerkleInput, PublishMerkleResponse,
    PublishPrehashedInput, PublishResponse, QuoteInput, QuoteResponse, SupportedHashAlg,
    UploadEntry, UploadError, UploadsResponse,
};
use crate::estimate::{MerkleShape, RecordShape};
use crate::hash::{blake2b256, sha256};
use crate::merkle::{encode_leaves_list, merkle_root, MERKLE_ALG_ID};
use crate::poe_standard::{
    encode_poe_record, EncodeRecordOptions, InvalidRecordError, ItemEntry, MerkleCommit, PoeRecord,
};

const ED25519_PUBLIC_KEY_LENGTH: usize = 32;
const LEAF_DIGEST_LENGTH: usize = 32;
const DIGEST_BYTE_LENGTH: usize = 32;
const QUOTE_ENDPOINT: &str = "/poe/quote";
const PUBLISH_ENDPOINT: &str = "/poe/publish";

/// An Arweave transaction id is always 43 base64url characters, so a not-yet-
/// minted `ar://<tx>` URI has a fixed final width. Charging a placeholder of
/// exactly that width in a pre-upload record-size estimate keeps the quoted
/// `record_bytes` an upper bound of the published record.
const ARWEAVE_TX_ID_CHARS: usize = 43;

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
    /// The signer returned something that is not a 64-byte Ed25519 signature
    /// of the record under its own public key.
    #[error(
        "INVALID_SIGNER_SIGNATURE: signer must return a 64-byte Ed25519 signature that \
         verifies under its public key"
    )]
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
    /// A quote is not in USD, its `amount` is not a decimal count of USD
    /// micro-cents, or an amount in it is too large to count with, so the
    /// price cannot be compared with a price cap.
    #[error("INVALID_QUOTE_AMOUNT: a quote is not a price in USD, given as decimal micro-USD")]
    InvalidQuoteAmount,
    /// The error passed as `retry` to a one-shot sealed publish holds a
    /// prepared seal of the other kind: a passphrase seal for a recipient
    /// publish, or the reverse. It cannot be the error of an earlier call
    /// with the same input.
    #[error("INVALID_RETRY: retry holds a prepared seal of the other kind")]
    InvalidRetry,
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
            PublishError::InvalidQuoteAmount => "INVALID_QUOTE_AMOUNT",
            PublishError::InvalidRetry => "INVALID_RETRY",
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
    /// The record the call describes is one the structural validator rejects,
    /// so it was neither signed nor sent. Carries the validator's issues.
    #[error(transparent)]
    InvalidRecord(#[from] InvalidRecordError),
    /// A sealed prepare or record-assembly step failed
    /// (see [`crate::client::sealed`]).
    #[error(transparent)]
    Prepare(#[from] SealPrepareError),
    /// A publish would cost more than the caller's price cap. Nothing was
    /// spent when the first quote is over the cap; a breach found once the
    /// files are stored comes after their storage was charged.
    #[error(
        "MAX_USD_EXCEEDED: the price of {quoted_usd_micros} micro-USD exceeds the \
         {max_usd_micros} micro-USD cap"
    )]
    MaxUsdExceeded {
        /// The price that was held against the cap, as a decimal micro-USD
        /// string. Before anything is stored it is the total of the gateway's
        /// quote. Once the files are stored it is what their storage was
        /// charged plus what the publish would charge (the network and
        /// service parts of the quote it would consume).
        quoted_usd_micros: String,
        /// The caller's cap in USD micro-cents.
        max_usd_micros: u64,
    },
    /// An upload receipt or an upload session passed for resume did not match
    /// the prepared material it claims to cover, or record bytes were passed
    /// without a receipt for every item. An answer of the gateway that is no
    /// receipt for the bytes it was sent is
    /// [`ResumableUploadErrorKind::InvalidReceipt`].
    #[error("INVALID_UPLOAD_RECEIPT: {detail}")]
    InvalidUploadReceipt {
        /// What failed to match.
        detail: String,
    },
    /// A storage upload stopped in a way the cases above do not cover: it was
    /// interrupted and can be resumed, its source could not be read, or the
    /// gateway was still storing it when the helper stopped waiting. The
    /// error names the session or attempt it concerns.
    #[error(transparent)]
    Upload(#[from] Box<ResumableUploadError>),
    /// The caller's `on_uploaded` callback could not record a finished
    /// upload. Nothing was uploaded or published after it.
    #[error("the on_uploaded callback failed: {0}")]
    UploadedCallback(#[source] Box<dyn std::error::Error + Send + Sync>),
}

impl From<ResumableUploadError> for PublishHelperError {
    /// A refusal keeps the shape callers already handle: a per-file refusal
    /// and a failed storage attempt become a [`PartialUploadError`] for the
    /// one file the helper uploaded, and an HTTP error stays the typed HTTP
    /// error. Everything else is carried whole, with its session and attempt.
    fn from(error: ResumableUploadError) -> Self {
        match error.kind {
            ResumableUploadErrorKind::UploadRejected(rejection) => {
                PartialUploadError::new(single_failed_upload(rejection)).into()
            }
            // The gateway reports a failed attempt as free text only.
            ResumableUploadErrorKind::Failed(detail) => {
                PartialUploadError::new(single_failed_upload(UploadError {
                    code: "upload-failed".to_string(),
                    detail,
                }))
                .into()
            }
            ResumableUploadErrorKind::InsufficientFunds(problem) => {
                ClientError::Http(problem).into()
            }
            ResumableUploadErrorKind::Http(client) => client.into(),
            kind => PublishHelperError::Upload(Box::new(ResumableUploadError { kind, ..error })),
        }
    }
}

/// Raised when one or more files in a `/uploads` response came back `ok: false`.
///
/// The high-level helpers (`publish_sealed`, `publish_merkle`) escalate a
/// per-file failure that a retry did not clear into this error; the low-level
/// `poe.uploads()` returns the mixed response verbatim.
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
            .filter(|u| matches!(u, UploadEntry::Failure { .. }))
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
///
/// The record is one this client assembled, which never names a critical
/// extension, so it is judged with none declared.
pub(crate) fn encode_record(
    record: &PoeRecord,
    signer: Option<&dyn Signer>,
) -> Result<Vec<u8>, PublishHelperError> {
    let options = EncodeRecordOptions::default();
    let Some(signer) = signer else {
        return Ok(encode_poe_record(record, &options)?);
    };
    let off_host = |error: OffHostSignError| match error {
        OffHostSignError::InvalidPubkeyLength => {
            PublishHelperError::Validation(PublishError::InvalidSignerPubkey)
        }
        OffHostSignError::InvalidSignatureLength | OffHostSignError::SignatureInvalid => {
            PublishHelperError::Validation(PublishError::InvalidSignerSignature)
        }
        OffHostSignError::InvalidRecord(invalid) => PublishHelperError::InvalidRecord(invalid),
    };
    let pubkey = signer.signer_pubkey();
    let prepared = prepare_sig_structure(record, &pubkey, &options).map_err(off_host)?;
    let signature = signer.sign(&prepared.sig_structure_bytes)?;
    // The signature is checked against the key and the bytes it was asked to
    // sign before it goes into a record: a record is paid for and permanent.
    let assembled = assemble_cose_sign1(record, &pubkey, &signature, &options).map_err(off_host)?;
    let mut signed = record.clone();
    signed.sigs = Some(vec![assembled.sig_entry]);
    Ok(encode_poe_record(&signed, &options)?)
}

/// The most files a quote request may list one by one.
const MAX_LISTED_FILES: usize = 500;

/// POST a quote request and return the price lock.
///
/// The sizes are listed when there are several files: a gateway takes a bare
/// total for one file, so for one file the list says nothing new. Past the
/// limit only the total is sent, which prices the files as one and never below
/// what storing them costs.
pub(crate) fn post_quote(
    config: &NamespaceConfig<'_>,
    input: &QuoteInput,
) -> Result<QuoteResponse, ClientError> {
    let total = input
        .file_sizes
        .iter()
        .fold(0_u64, |total, size| total.saturating_add(*size));
    let mut body = serde_json::json!({
        "record_bytes": input.record_bytes,
        "recipient_count": input.recipient_count,
        "file_bytes_total": total,
    });
    if (2..=MAX_LISTED_FILES).contains(&input.file_sizes.len()) {
        body["file_sizes"] = input.file_sizes.as_slice().into();
    }
    let response = config.post_json(QUOTE_ENDPOINT, &body, None)?;
    decode(&response, QUOTE_ENDPOINT)
}

/// POST a finalised record to `/publish` and return the response.
///
/// A response whose status says the record failed for good is an error: the
/// gateway answers a publish of bytes it has seen before with the stored
/// record, and when that record failed, nothing new was submitted.
pub(crate) fn post_publish(
    config: &NamespaceConfig<'_>,
    record_bytes: &[u8],
    quote_id: &str,
    idempotency_key: Option<&str>,
) -> Result<PublishResponse, ClientError> {
    let body = serde_json::json!({
        "record": hex::encode(record_bytes),
        "quote_id": quote_id,
    });
    let response = config.post_json(PUBLISH_ENDPOINT, &body, idempotency_key)?;
    let mut parsed: PublishResponse = decode(&response, PUBLISH_ENDPOINT)?;
    parsed.dedup_hit = response.status == 200;
    if parsed.status.clone().normalized() == PoeStatus::Failed {
        return Err(ClientError::PoeFailed(Box::new(PoeStatusSnapshot {
            id: parsed.id,
            status: Some(PoeStatus::Failed),
            tx_hash: parsed.tx_hash,
            block_height: None,
            block_time: None,
            num_confirmations: 0,
            request_id: response.headers.request_id,
        })));
    }
    Ok(parsed)
}

/// A synthetic single-file uploads response carrying one failure at index `0`:
/// the helpers upload exactly one blob per request.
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

/// A run of decimal digits as a number: the only form money has on the wire.
/// `None` for anything else (a sign, a fraction, an exponent). A number too
/// large to count with is an error rather than `None`, so that it is never
/// mistaken for a part that is merely not known.
fn decimal_usd_micros(text: &str) -> Result<Option<u128>, PublishError> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Ok(None);
    }
    text.parse()
        .map(Some)
        .map_err(|_| PublishError::InvalidQuoteAmount)
}

/// A sum of money that fails instead of wrapping around.
fn add_usd_micros(a: u128, b: u128) -> Result<u128, PublishError> {
    a.checked_add(b).ok_or(PublishError::InvalidQuoteAmount)
}

/// Every number read from a quote is held against USD micro-cents: the
/// caller's cap, a price shown before, a charge. A quote in another currency
/// has no such number, however its amounts look.
fn assert_in_usd(quote: &QuoteResponse) -> Result<(), PublishError> {
    if quote.currency == "USD" {
        Ok(())
    } else {
        Err(PublishError::InvalidQuoteAmount)
    }
}

/// A quote's price as a number. A price that is not a decimal number cannot
/// be compared with a cap, and publishing without the comparison would break
/// the cap's promise.
fn quoted_usd_micros(quote: &QuoteResponse) -> Result<u128, PublishError> {
    assert_in_usd(quote)?;
    decimal_usd_micros(&quote.amount)?.ok_or(PublishError::InvalidQuoteAmount)
}

/// The two things a quote is made of for a publish whose files are stored
/// first: the storage of the files, charged as each file arrives, and what
/// the publish itself charges (network and service).
struct QuoteParts {
    storage: u128,
    publish: u128,
}

/// The parts of a quote, or `None` when it does not carry them as plain
/// decimal integers.
fn quote_parts(quote: &QuoteResponse) -> Result<Option<QuoteParts>, PublishError> {
    assert_in_usd(quote)?;
    let Some(breakdown) = &quote.breakdown else {
        return Ok(None);
    };
    let mut parts = [0u128; 3];
    let texts = [
        &breakdown.storage_usd_micros,
        &breakdown.network_usd_micros,
        &breakdown.service_usd_micros,
    ];
    for (part, text) in parts.iter_mut().zip(texts) {
        match decimal_usd_micros(text)? {
            Some(value) => *part = value,
            None => return Ok(None),
        }
    }
    let [storage, network, service] = parts;
    Ok(Some(QuoteParts {
        storage,
        publish: add_usd_micros(network, service)?,
    }))
}

/// The charges the gateway named, added up. A sum of 64-bit amounts cannot
/// leave 128 bits.
fn named_charges(charges: &[Option<u64>]) -> u128 {
    charges.iter().flatten().copied().map(u128::from).sum()
}

/// The price of a quote for files that are all stored: its total, or, when
/// that is more, what is already known to be spent with it. That is every
/// charge named for a file, plus the parts the publish charges.
fn quote_price(quote: &QuoteResponse, charges: &[Option<u64>]) -> Result<u128, PublishError> {
    let total = quoted_usd_micros(quote)?;
    let publish = quote_parts(quote)?.map_or(0, |parts| parts.publish);
    Ok(total.max(add_usd_micros(named_charges(charges), publish)?))
}

fn refuse_above(max_usd_micros: u64, price: u128) -> Result<(), PublishHelperError> {
    if price > u128::from(max_usd_micros) {
        return Err(PublishHelperError::MaxUsdExceeded {
            quoted_usd_micros: price.to_string(),
            max_usd_micros,
        });
    }
    Ok(())
}

/// A file of a publish whose files are stored one after the other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileToStore {
    /// The size of the file in bytes.
    pub bytes: u64,
    /// What the gateway charged for storing it, once it is stored and the
    /// answer said so
    /// ([`ResumableUploadResult::charged_usd_micros`](crate::client::ResumableUploadResult::charged_usd_micros)).
    pub charged_usd_micros: Option<u64>,
}

/// What is known about a publish while its files are being stored.
#[derive(Debug, Clone, Copy)]
pub struct StoringForPublish<'a> {
    /// A quote for the whole publish: all of its files and its record.
    pub quote: &'a QuoteResponse,
    /// Every file of the publish, stored or not.
    pub files: &'a [FileToStore],
}

/// What a publish comes to in total, in USD micro-cents, while its files are
/// being stored. For a caller who stores several files with
/// [`upload_resumable`](crate::client::PoeNamespace::upload_resumable) and
/// publishes them in one record: hold this against the price you agreed to
/// before every upload, and [`price_after_storing`] before the publish. The
/// sealed helpers do both with their `max_usd_micros`.
///
/// It is what was charged so far, plus a forecast for the other files, plus
/// what the publish charges. The forecast for a file is its share, by size, of
/// the storage part of the quote. A file stored with no charge named, or with a
/// charge of zero, was stored before: its answer does not say what that cost,
/// so it counts with its forecast too. A quote that does not name its parts is
/// shared out as a whole, and the price is then never less than its total.
///
/// # Errors
///
/// Returns [`PublishError::InvalidQuoteAmount`] for a quote that is not in USD,
/// whose `amount` is not a decimal number, or whose amounts are too large to
/// count with.
pub fn price_while_storing(storing: &StoringForPublish<'_>) -> Result<u128, PublishError> {
    let total = quoted_usd_micros(storing.quote)?;
    let parts = quote_parts(storing.quote)?;
    let (storage, publish) = parts
        .as_ref()
        .map_or((total, 0), |parts| (parts.storage, parts.publish));
    let mut charged = 0u128;
    let mut all_bytes = 0u128;
    let mut forecast_bytes = 0u128;
    for file in storing.files {
        let bytes = u128::from(file.bytes);
        all_bytes += bytes;
        match file.charged_usd_micros {
            None | Some(0) => forecast_bytes += bytes,
            Some(charge) => charged += u128::from(charge),
        }
    }
    // Rounded down: a forecast that is a fraction too high would refuse a
    // publish that costs exactly what was agreed to.
    // Without a byte to share it by, the storage part stands as it is.
    let forecast = storage
        .checked_mul(forecast_bytes)
        .ok_or(PublishError::InvalidQuoteAmount)?
        .checked_div(all_bytes)
        .unwrap_or(storage);
    let price = add_usd_micros(add_usd_micros(charged, forecast)?, publish)?;
    Ok(if parts.is_none() || charged == 0 {
        price.max(total)
    } else {
        price
    })
}

/// Refuse to go on when what a publish comes to exceeds the caller's cap.
pub(crate) fn enforce_max_usd_micros(
    max_usd_micros: Option<u64>,
    storing: &StoringForPublish<'_>,
) -> Result<(), PublishHelperError> {
    match max_usd_micros {
        Some(cap) => refuse_above(cap, price_while_storing(storing)?),
        None => Ok(()),
    }
}

/// The most a submit may spend. An explicit cap decides. Without one, a quote
/// the caller passed in is a price the user has seen, so its amount is the
/// cap: should that quote have to be replaced by a dearer one, the submit
/// fails instead of spending more than was shown.
///
/// A quote passed in is read here either way, so one whose amount is not a
/// price fails the submit before any request is made.
pub(crate) fn price_cap(
    max_usd_micros: Option<u64>,
    shown: Option<&QuoteResponse>,
) -> Result<Option<u64>, PublishError> {
    let shown = shown.map(quoted_usd_micros).transpose()?;
    match (max_usd_micros, shown) {
        (Some(cap), _) => Ok(Some(cap)),
        (None, None) => Ok(None),
        (None, Some(shown)) => u64::try_from(shown)
            .map(Some)
            .map_err(|_| PublishError::InvalidQuoteAmount),
    }
}

/// What storing the files cost. A charge the gateway named for a file counts
/// as it is. A file without one, or with a charge of zero, was stored before:
/// the answer does not say what that cost, so the storage part of the quote
/// the uploads ran under stands in for the whole set unless the named charges
/// already exceed it. `None` when that part is needed and not known.
fn storage_spent(
    charges: &[Option<u64>],
    uploaded_under: &QuoteResponse,
) -> Result<Option<u128>, PublishError> {
    let named = named_charges(charges);
    if charges.iter().all(|charge| charge.is_some_and(|c| c > 0)) {
        return Ok(Some(named));
    }
    Ok(quote_parts(uploaded_under)?.map(|parts| named.max(parts.storage)))
}

/// What is known about a publish whose files are stored.
#[derive(Debug, Clone, Copy)]
pub struct StoredForPublish<'a> {
    /// The quote the uploads ran under.
    pub uploaded_under: &'a QuoteResponse,
    /// The quote the publish is about to consume; the same one while it is
    /// live.
    pub to_consume: &'a QuoteResponse,
    /// What the gateway charged for each stored file, where it said
    /// ([`ResumableUploadResult::charged_usd_micros`](crate::client::ResumableUploadResult::charged_usd_micros)).
    pub charges: &'a [Option<u64>],
}

/// What a publish costs in total, in USD micro-cents, once its files are
/// stored. For a caller who stores content with
/// [`upload_resumable`](crate::client::PoeNamespace::upload_resumable) and
/// publishes it in a second call: hold this against the price you agreed to
/// before you publish. [`publish_merkle`] and the sealed helpers do so with
/// their `max_usd_micros`.
///
/// The total of the quote about to be consumed is not the answer: storage was
/// charged when the bytes arrived, at the price of that moment, and the
/// publish charges only the network and service parts of its quote. So the
/// price is what storage was charged plus those two parts. Where one of them
/// is not known, the total of the quote stands in for the sum, and never less
/// than what is known.
///
/// # Errors
///
/// Returns [`PublishError::InvalidQuoteAmount`] for a quote that is not in
/// USD, when the total is needed and the quote's `amount` is not a decimal
/// number, or when an amount is too large to count with.
pub fn price_after_storing(stored: &StoredForPublish<'_>) -> Result<u128, PublishError> {
    let Some(publish) = quote_parts(stored.to_consume)?.map(|parts| parts.publish) else {
        return quote_price(stored.to_consume, stored.charges);
    };
    match storage_spent(stored.charges, stored.uploaded_under)? {
        Some(storage) => add_usd_micros(storage, publish),
        None => quote_price(stored.to_consume, stored.charges),
    }
}

/// The quote to publish with, once the files are stored: the one the uploads
/// ran under while its price lock is still live, a new one for the same shape
/// when a slow upload outlived it. Either way the publish is held to the cap
/// first ([`price_after_storing`]): the price may have moved while an upload
/// ran, and the cap is a promise about what gets spent.
pub(crate) fn quote_to_publish_with(
    config: &NamespaceConfig<'_>,
    uploaded_under: QuoteResponse,
    input: &QuoteInput,
    max_usd_micros: Option<u64>,
    charges: &[Option<u64>],
) -> Result<QuoteResponse, PublishHelperError> {
    let replacement = if quote_is_fresh(&uploaded_under) {
        None
    } else {
        Some(post_quote(config, input)?)
    };
    if let Some(cap) = max_usd_micros {
        let price = price_after_storing(&StoredForPublish {
            uploaded_under: &uploaded_under,
            to_consume: replacement.as_ref().unwrap_or(&uploaded_under),
            charges,
        })?;
        refuse_above(cap, price)?;
    }
    Ok(replacement.unwrap_or(uploaded_under))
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
    Ok(post_publish(
        config,
        &record_bytes,
        &input.quote_id,
        input.idempotency_key.as_deref(),
    )?)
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
    Ok(post_publish(
        config,
        &record_bytes,
        &input.quote_id,
        input.idempotency_key.as_deref(),
    )?)
}

/// Commit N leaf hashes under one Merkle root, upload the leaves-list, and
/// publish.
///
/// The helper owns the whole priced flow: it quotes internally from the
/// exact-width record-size estimate (the `ar://` URI exists only after the
/// upload, but an Arweave transaction id is fixed-width, so the estimate is
/// exact), enforces [`PublishMerkleInput::max_usd_micros`], uploads the
/// canonical leaves-list, refreshes the price lock when the upload outlived
/// it, holds what the storage was charged plus what the publish will charge
/// to the cap once more ([`price_after_storing`]), and publishes. The
/// response carries the exact published record bytes.
///
/// A retry of the same batch does not pay for its storage twice: the
/// leaves-list encoding is canonical and the gateway stores content under its
/// hash, so the second upload finds the first.
///
/// # Errors
///
/// Validation, crypto, signer, upload, price-cap, or HTTP failures surface as
/// [`PublishHelperError`].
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
        file_sizes: vec![leaves_list.len() as u64],
    };
    let quote = post_quote(config, &quote_input)?;
    enforce_max_usd_micros(
        input.max_usd_micros,
        &StoringForPublish {
            quote: &quote,
            files: &[FileToStore {
                bytes: leaves_list.len() as u64,
                charged_usd_micros: None,
            }],
        },
    )?;

    let stored = upload_blob(
        config,
        &BlobUpload {
            bytes: &leaves_list,
            chunk_bytes: input.chunk_bytes,
            resume_session_id: None,
            expected_sha256: None,
            on_session_created: None,
        },
    )?;
    let uri = stored.uri;

    // A large upload can outlive the price lock; publish only against a live
    // one, and only when storage plus the publish stay under the cap.
    let quote = quote_to_publish_with(
        config,
        quote,
        &quote_input,
        input.max_usd_micros,
        &[stored.charged_usd_micros],
    )?;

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
    let published = post_publish(config, &record_bytes, &quote.quote_id, None)?;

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
