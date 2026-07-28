//! Two-phase sealed-PoE publishing.
//!
//! Sealing is randomized by design (a fresh content key, nonce, and per-slot
//! KEM material on every wrap), so any helper that couples encryption to the
//! network round-trips makes a failed publish expensive to retry: the retry
//! re-encrypts, pays for a second ciphertext upload, and produces different
//! record bytes that can never deduplicate gateway-side. This module splits
//! the flow at that seam:
//!
//! - [`seal_prepare`] — phase 1, pure and offline: hash and encrypt every
//!   item to a shared recipient set under one KEM, returning a
//!   [`PreparedSeal`]. The artifact serializes to the versioned portable
//!   `prepared_seal_json_v1` format ([`PreparedSeal::to_json`] /
//!   [`PreparedSeal::from_json`]), so a caller can persist it and retry a
//!   publish without ever re-encrypting.
//! - [`quote_prepared_seal`] — a price preview for a prepared seal. Nothing
//!   is uploaded; UIs surface the price before committing to storage.
//! - [`sealed_record`] / [`encode_sealed_record`] — pure assembly seams:
//!   prepared material + one uploaded URI per item → the Label 309 record
//!   (object form or canonical bytes). Air-gapped flows sign and archive
//!   these bytes without a network connection.
//! - [`submit_sealed`] — phase 2, the online orchestrator: exact-size quote
//!   (Arweave transaction ids are fixed-width, so the record size is known
//!   before any upload) → price-cap check → per-item ciphertext upload under
//!   a deterministic idempotency key → quote refresh when a slow upload
//!   outlived the price lock → encode (optionally sign) → publish. Every
//!   error raised after a completed upload carries the finished
//!   [`UploadReceipt`]s ([`SubmitSealedError::uploads`]), so a retry resumes
//!   from persisted receipts instead of re-paying storage.
//! - [`publish_sealed`] — the one-shot convenience wrapper: [`seal_prepare`]
//!   followed by [`submit_sealed`] in a single call.
//!
//! # The portable artifact: `prepared_seal_json_v1`
//!
//! The serialized form is deliberately rigid so every SDK produces identical
//! bytes for identical prepared material:
//!
//! - snake_case keys; byte fields are base64url **without padding**; integers
//!   are JSON numbers; no floats, no timestamps.
//! - The canonical form is compact UTF-8 JSON (no insignificant whitespace)
//!   with object keys sorted lexicographically by byte order at every nesting
//!   level.
//! - `prepared_sha256` is the lowercase-hex SHA-256 of the canonical form
//!   with the `prepared_sha256` member itself omitted. [`PreparedSeal::from_json`]
//!   recomputes and verifies it, rejecting a corrupted artifact.
//! - The canonical form is the only accepted form: [`PreparedSeal::from_json`]
//!   re-serializes what it parsed and requires byte equality with its input,
//!   so a non-canonical encoding of otherwise-valid content (an explicit
//!   `null` optional member, a duplicate object key, reordered keys, added
//!   whitespace, a non-minimal number) is rejected and every SDK accepts
//!   exactly the same bytes.
//! - Each `item_id` is the lowercase-hex SHA-256 of that item's ciphertext.
//! - The deterministic per-item upload idempotency key is
//!   `"seal1-" + prepared_sha256[..32] + "-" + <item index>`, so a
//!   crash-and-retry can never double-pay for the same ciphertext upload.

use std::collections::BTreeMap;

use crate::client::http::NamespaceConfig;
use crate::client::publish::{
    arweave_uri_placeholder, assert_signer, encode_record, enforce_max_usd_micros, hash_content,
    parse_supersedes_hex as parse_supersedes_bytes, post_publish, post_quote, quote_is_fresh,
    refresh_quote_if_stale, resolve_hash_algs, upload_blob, PublishHelperError, Signer,
};
use crate::client::types::{
    PublishResponse, PublishSealedInput, QuoteInput, QuoteResponse, SealedKemChoice,
    SupportedHashAlg,
};
use crate::estimate::{EncShape, ItemShape, RecordShape, COSE_SIGN1_PATH1_BYTES};
use crate::hash::sha256;
use crate::poe_standard::{
    encode_poe_record, EncScheme1, EncryptionEnvelope, ItemEntry, PassphraseBlock, PoeRecord,
    SigEntry, Slot,
};
use crate::sealed_poe::{
    ecies_sealed_poe_wrap_secure, ecies_sealed_poe_wrap_with_rng, passphrase_sealed_poe_seal,
    Mlkem768X25519Slot, PassphraseSealArgs, RandomSource, SealedEnvelope, SealedKem, SealedSlots,
    WrapArgs, X25519Slot, AEAD_CHACHA20_POLY1305_STREAM64K, PASSPHRASE_KDF_ARGON2ID,
};

/// The version literal of the portable prepared-seal serialization.
pub const PREPARED_SEAL_JSON_VERSION: &str = "prepared_seal_json_v1";

/// The prefix of the deterministic per-item upload idempotency key.
const SEAL_UPLOAD_KEY_PREFIX: &str = "seal1-";
/// How many leading hex characters of `prepared_sha256` the upload key carries.
const UPLOAD_KEY_FINGERPRINT_CHARS: usize = 32;

const X25519_PUBLIC_KEY_LENGTH: usize = 32;
const MLKEM768X25519_PUBLIC_KEY_LENGTH: usize = 1216;
const ENVELOPE_NONCE_LENGTH: usize = 24;
const SLOTS_MAC_LENGTH: usize = 32;
const SLOT_WRAP_LENGTH: usize = 48;
const SLOT_EPK_LENGTH: usize = 32;
const SLOT_KEM_CT_LENGTH: usize = 1120;
const DIGEST_LENGTH: usize = 32;

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// A failure of the pure sealed phases: [`seal_prepare`] or the
/// [`sealed_record`] assembly seam.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SealPrepareError {
    /// The input carried no items.
    #[error("NO_ITEMS: at least one item is required")]
    NoItems,
    /// The recipient set was empty or a recipient public key was the wrong
    /// length for the chosen KEM (32 bytes for x25519, 1216 bytes for the
    /// X-Wing hybrid).
    #[error("INVALID_RECIPIENT: a recipient public key is the wrong length for the chosen KEM")]
    InvalidRecipient,
    /// The URI list does not carry exactly one storage URI per prepared item.
    #[error("URI_COUNT_MISMATCH: expected {expected} storage uri(s), one per item, got {got}")]
    UriCountMismatch {
        /// The number of prepared items.
        expected: usize,
        /// The number of URIs supplied.
        got: usize,
    },
    /// `supersedes` was not the 64-hex hash of the superseded transaction.
    #[error("INVALID_SUPERSEDES: supersedes must be the 64-hex transaction hash")]
    InvalidSupersedes,
    /// A storage URI is not a well-formed member of the record's fetch set —
    /// the same `ar://<43-char txid>` / `ipfs://<CID>` grammar the canonical
    /// record validator enforces. Validated at assembly so a producer never
    /// emits a record local validation would reject on its content URIs.
    #[error("INVALID_URI: {uri} is not a valid ar:// or ipfs:// fetch-set uri")]
    InvalidUri {
        /// The rejected URI.
        uri: String,
    },
    /// The sealed-PoE wrap or another cryptographic step failed.
    #[error("CRYPTO_FAILURE: {0}")]
    Crypto(String),
}

impl SealPrepareError {
    /// The stable discriminator code for this error.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            SealPrepareError::NoItems => "NO_ITEMS",
            SealPrepareError::InvalidRecipient => "INVALID_RECIPIENT",
            SealPrepareError::UriCountMismatch { .. } => "URI_COUNT_MISMATCH",
            SealPrepareError::InvalidSupersedes => "INVALID_SUPERSEDES",
            SealPrepareError::InvalidUri { .. } => "INVALID_URI",
            SealPrepareError::Crypto(_) => "CRYPTO_FAILURE",
        }
    }
}

/// A failure to parse or verify a `prepared_seal_json_v1` document.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PreparedSealJsonError {
    /// The document is not valid JSON for the schema (including unknown keys).
    #[error("PARSE: {0}")]
    Parse(String),
    /// The document declares a version this SDK does not implement.
    #[error("UNSUPPORTED_VERSION: {0:?} (expected \"prepared_seal_json_v1\")")]
    UnsupportedVersion(String),
    /// A field violates the format's structural rules (bad base64url, a
    /// wrong-length component, an `item_id` that does not hash its
    /// ciphertext, an inconsistent KEM, …).
    #[error("INVALID: {0}")]
    Invalid(String),
    /// The stored `prepared_sha256` does not match the recomputed fingerprint
    /// of the canonical form — the artifact was corrupted in transit.
    #[error("FINGERPRINT_MISMATCH: stored {stored} != computed {computed}")]
    FingerprintMismatch {
        /// The fingerprint the document carries.
        stored: String,
        /// The fingerprint recomputed from the document's content.
        computed: String,
    },
    /// The document authenticated — schema, structure, and fingerprint all
    /// hold — but its exact bytes are not the canonical serialization: an
    /// explicit `null` optional member, a duplicate object key, reordered
    /// keys, insignificant whitespace, or a non-minimal number. The canonical
    /// form is the only accepted form, so every SDK reaches the same
    /// accept/reject verdict for a shared artifact.
    #[error("NON_CANONICAL: input is not the canonical prepared_seal_json_v1 serialization")]
    NonCanonical,
}

/// The terminal error of [`submit_sealed`] / [`publish_sealed`].
///
/// Storage uploads are paid work, so an error raised after any upload
/// completed carries the finished [`UploadReceipt`]s: persist them and pass
/// them back via [`SubmitSealedInput::uploaded`] on the retry, and the
/// already-uploaded ciphertexts are never paid for again.
#[derive(Debug, thiserror::Error)]
#[error("sealed submit failed with {} completed upload receipt(s): {source}", .uploads.len())]
pub struct SubmitSealedError {
    /// Receipts for every ciphertext durably uploaded before the failure —
    /// the caller-passed receipts that validated plus those completed during
    /// this call, in item order.
    pub uploads: Vec<UploadReceipt>,
    /// The underlying failure.
    #[source]
    pub source: PublishHelperError,
}

// ---------------------------------------------------------------------------
// Inputs
// ---------------------------------------------------------------------------

/// One plaintext item of a [`SealPrepareInput`].
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct SealPrepareItem<'a> {
    /// The plaintext bytes to seal. Hashed for the on-chain claim and
    /// encrypted for storage; never uploaded in the clear.
    pub content: &'a [u8],
}

impl<'a> SealPrepareItem<'a> {
    /// Construct an item over its plaintext bytes.
    #[must_use]
    pub const fn new(content: &'a [u8]) -> Self {
        Self { content }
    }
}

/// Input to [`seal_prepare`].
#[non_exhaustive]
pub struct SealPrepareInput<'a> {
    /// The plaintext items to seal (1..=N). Every item is sealed to the same
    /// recipient set under the same KEM.
    pub items: Vec<SealPrepareItem<'a>>,
    /// The shared recipient public keys (32 bytes for x25519, 1216 bytes for
    /// the X-Wing hybrid).
    pub recipients: Vec<Vec<u8>>,
    /// The KEM every item's envelope is built under (one KEM for the whole
    /// prepared set — mixing is forbidden). Defaults to the X-Wing hybrid.
    pub kem: Option<SealedKemChoice>,
    /// The plaintext-bind hash algorithms. Empty defaults to a single SHA-256
    /// entry; several algorithms co-hash each item into a multi-entry `hashes`
    /// map, bound into the envelope's slots MAC.
    pub hash_algs: Vec<SupportedHashAlg>,
}

impl<'a> SealPrepareInput<'a> {
    /// Construct the input over its required fields; the KEM and hash
    /// algorithm keep their defaults until set.
    #[must_use]
    pub fn new(items: Vec<SealPrepareItem<'a>>, recipients: Vec<Vec<u8>>) -> Self {
        Self {
            items,
            recipients,
            kem: None,
            hash_algs: Vec::new(),
        }
    }

    /// Select the KEM the envelopes are built under.
    #[must_use]
    pub fn with_kem(mut self, kem: SealedKemChoice) -> Self {
        self.kem = Some(kem);
        self
    }

    /// Add a plaintext-bind hash algorithm (repeatable: each call co-hashes one
    /// more algorithm into every item's `hashes` map).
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
}

/// Input to [`quote_prepared_seal`].
#[non_exhaustive]
pub struct QuotePreparedSealInput<'a> {
    /// The prepared seal to price.
    pub prepared: &'a PreparedSeal,
    /// The record-level signer the eventual submit will use, when any. Only
    /// its presence affects the price (a signed record is larger); the signer
    /// is not invoked.
    pub signer: Option<&'a dyn Signer>,
    /// The 64-hex transaction hash the eventual record will supersede, when
    /// any. Only its presence affects the price.
    pub supersedes: Option<String>,
}

impl<'a> QuotePreparedSealInput<'a> {
    /// Construct the input over the prepared seal.
    #[must_use]
    pub fn new(prepared: &'a PreparedSeal) -> Self {
        Self {
            prepared,
            signer: None,
            supersedes: None,
        }
    }

    /// Price for a record carrying a signature from this signer.
    #[must_use]
    pub fn with_signer(mut self, signer: &'a dyn Signer) -> Self {
        self.signer = Some(signer);
        self
    }

    /// Price for a record carrying a `supersedes` link.
    #[must_use]
    pub fn with_supersedes(mut self, supersedes: impl Into<String>) -> Self {
        self.supersedes = Some(supersedes.into());
        self
    }
}

/// Input to [`submit_sealed`].
#[non_exhaustive]
pub struct SubmitSealedInput<'a> {
    /// The prepared seal to submit.
    pub prepared: &'a PreparedSeal,
    /// The optional record-level signer.
    pub signer: Option<&'a dyn Signer>,
    /// Refuse to publish when the quoted price exceeds this many USD
    /// micro-cents (1 USD = 1,000,000). Enforced against the initial quote
    /// and again against any refreshed quote — FX may move while an upload
    /// runs, and the cap is a promise about what gets spent.
    pub max_usd_micros: Option<u64>,
    /// An optional prior price preview (from [`quote_prepared_seal`]). A
    /// still-fresh preview is consumed as the price lock; a stale one is
    /// silently replaced by a fresh internal quote.
    pub quote: Option<&'a QuoteResponse>,
    /// The 64-hex transaction hash of the record this one supersedes.
    pub supersedes: Option<String>,
    /// Optional idempotency key for the publish call.
    pub idempotency_key: Option<String>,
    /// The intended chunk size in bytes for the ciphertext uploads. `None`
    /// uses the resumable helper's default; the server's `max_chunk_bytes`
    /// always clamps it down when tighter.
    pub chunk_bytes: Option<u64>,
    /// Receipts from a previous attempt's completed uploads. Each is
    /// validated against the prepared material (its `item_id` must belong to
    /// the prepared set, its `ciphertext_sha256` and `bytes` must match the
    /// prepared ciphertext); a validated receipt's item skips the upload.
    pub uploaded: Vec<UploadReceipt>,
}

impl<'a> SubmitSealedInput<'a> {
    /// Construct the input over the prepared seal; every option keeps its
    /// default until set.
    #[must_use]
    pub fn new(prepared: &'a PreparedSeal) -> Self {
        Self {
            prepared,
            signer: None,
            max_usd_micros: None,
            quote: None,
            supersedes: None,
            idempotency_key: None,
            chunk_bytes: None,
            uploaded: Vec::new(),
        }
    }

    /// Sign the record with this signer.
    #[must_use]
    pub fn with_signer(mut self, signer: &'a dyn Signer) -> Self {
        self.signer = Some(signer);
        self
    }

    /// Set the price cap in USD micro-cents.
    #[must_use]
    pub fn with_max_usd_micros(mut self, max_usd_micros: u64) -> Self {
        self.max_usd_micros = Some(max_usd_micros);
        self
    }

    /// Consume a prior price preview when it is still fresh.
    #[must_use]
    pub fn with_quote(mut self, quote: &'a QuoteResponse) -> Self {
        self.quote = Some(quote);
        self
    }

    /// Mark the record as superseding an earlier transaction.
    #[must_use]
    pub fn with_supersedes(mut self, supersedes: impl Into<String>) -> Self {
        self.supersedes = Some(supersedes.into());
        self
    }

    /// Set the publish idempotency key.
    #[must_use]
    pub fn with_idempotency_key(mut self, idempotency_key: impl Into<String>) -> Self {
        self.idempotency_key = Some(idempotency_key.into());
        self
    }

    /// Set the intended upload chunk size in bytes.
    #[must_use]
    pub fn with_chunk_bytes(mut self, chunk_bytes: u64) -> Self {
        self.chunk_bytes = Some(chunk_bytes);
        self
    }

    /// Resume from a previous attempt's upload receipts.
    #[must_use]
    pub fn with_uploaded(mut self, uploaded: Vec<UploadReceipt>) -> Self {
        self.uploaded = uploaded;
        self
    }
}

// ---------------------------------------------------------------------------
// The prepared artifact
// ---------------------------------------------------------------------------

/// One prepared item: the sealed form of one plaintext.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedSealItem {
    /// Lowercase-hex SHA-256 of the ciphertext — the item's stable identity
    /// across persistence and resume.
    item_id: String,
    /// The segmented-STREAM ciphertext destined for off-chain storage.
    ciphertext: Vec<u8>,
    /// The item's content-hash map (algorithm identifier → digest bytes),
    /// bound into the envelope's slots MAC.
    hashes: BTreeMap<String, Vec<u8>>,
    /// The sealed envelope (the on-chain header material).
    envelope: SealedEnvelope,
}

impl PreparedSealItem {
    /// The item's stable identity: lowercase-hex SHA-256 of its ciphertext.
    #[must_use]
    pub fn item_id(&self) -> &str {
        &self.item_id
    }

    /// The ciphertext destined for off-chain storage.
    #[must_use]
    pub fn ciphertext(&self) -> &[u8] {
        &self.ciphertext
    }

    /// The item's content-hash map (algorithm identifier → digest bytes).
    #[must_use]
    pub fn hashes(&self) -> &BTreeMap<String, Vec<u8>> {
        &self.hashes
    }

    /// The sealed envelope (the on-chain header material).
    #[must_use]
    pub fn envelope(&self) -> &SealedEnvelope {
        &self.envelope
    }
}

/// The phase-1 artifact: every item sealed, nothing uploaded.
///
/// Serializable via the versioned portable `prepared_seal_json_v1` format
/// ([`to_json`](Self::to_json) / [`from_json`](Self::from_json)); see the
/// module docs for the format's rules. The fields are read-only so an
/// in-memory artifact can never drift from its fingerprint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedSeal {
    /// The KEM every item is sealed under.
    kem: SealedKemChoice,
    /// The prepared items, in input order.
    items: Vec<PreparedSealItem>,
    /// Lowercase-hex SHA-256 fingerprint of the canonical serialized form.
    prepared_sha256: String,
}

impl PreparedSeal {
    /// The KEM every item is sealed under.
    #[must_use]
    pub fn kem(&self) -> SealedKemChoice {
        self.kem
    }

    /// The prepared items, in input order.
    #[must_use]
    pub fn items(&self) -> &[PreparedSealItem] {
        &self.items
    }

    /// The lowercase-hex SHA-256 fingerprint of the canonical serialized form
    /// (with the fingerprint member itself omitted).
    #[must_use]
    pub fn prepared_sha256(&self) -> &str {
        &self.prepared_sha256
    }

    /// The deterministic idempotency key for the item's ciphertext upload:
    /// `"seal1-" + prepared_sha256[..32] + "-" + item_index`.
    ///
    /// Deriving the key from the artifact (not from randomness at upload
    /// time) closes the crash-before-persist window: a retry of the same
    /// prepared item always presents the same key, so the gateway's
    /// idempotency layer replays the original upload instead of charging for
    /// a second one.
    ///
    /// # Panics
    ///
    /// Panics if `item_index` is out of range for [`items`](Self::items).
    #[must_use]
    pub fn upload_idempotency_key(&self, item_index: usize) -> String {
        assert!(
            item_index < self.items.len(),
            "item_index {item_index} out of range for {} prepared item(s)",
            self.items.len()
        );
        format!(
            "{SEAL_UPLOAD_KEY_PREFIX}{}-{item_index}",
            &self.prepared_sha256[..UPLOAD_KEY_FINGERPRINT_CHARS]
        )
    }

    /// Serialize to the portable `prepared_seal_json_v1` form (canonical:
    /// compact, byte-order-sorted keys, `prepared_sha256` included).
    #[must_use]
    pub fn to_json(&self) -> String {
        let mut document = self.to_document();
        document.prepared_sha256 = Some(self.prepared_sha256.clone());
        canonical_json(&document)
    }

    /// Parse and verify a portable `prepared_seal_json_v1` document.
    ///
    /// The stored `prepared_sha256` is recomputed over the canonical form and
    /// must match; every structural rule of the format (component lengths,
    /// `item_id` = SHA-256 of the ciphertext, one consistent KEM) is
    /// re-validated, so a document that parses is safe to submit. As a final
    /// gate the input must be the exact canonical serialization
    /// ([`to_json`](Self::to_json) of the reconstructed artifact): a document
    /// that authenticates but is not byte-for-byte canonical (an explicit
    /// `null` optional member, a duplicate key, reordered keys, added
    /// whitespace, a non-minimal number) is rejected, so every SDK accepts
    /// exactly the same set of bytes.
    ///
    /// # Errors
    ///
    /// Returns [`PreparedSealJsonError`] on malformed JSON, an unsupported
    /// version, a structural violation, a fingerprint mismatch, or input that
    /// is not the canonical serialization.
    pub fn from_json(json: &str) -> Result<Self, PreparedSealJsonError> {
        let mut document: PreparedSealDocument =
            serde_json::from_str(json).map_err(|e| PreparedSealJsonError::Parse(e.to_string()))?;
        if document.version != PREPARED_SEAL_JSON_VERSION {
            return Err(PreparedSealJsonError::UnsupportedVersion(document.version));
        }
        let stored = document.prepared_sha256.take().ok_or_else(|| {
            PreparedSealJsonError::Invalid("prepared_sha256 is required".to_string())
        })?;
        if !is_lowercase_hex(&stored, 64) {
            return Err(PreparedSealJsonError::Invalid(
                "prepared_sha256 must be 64 lowercase-hex characters".to_string(),
            ));
        }
        let computed = fingerprint(&document);
        if computed != stored {
            return Err(PreparedSealJsonError::FingerprintMismatch { stored, computed });
        }

        let kem = match document.kem.as_str() {
            "x25519" => SealedKemChoice::X25519,
            "mlkem768x25519" => SealedKemChoice::Mlkem768X25519,
            other => {
                return Err(PreparedSealJsonError::Invalid(format!(
                    "unknown kem {other:?}"
                )))
            }
        };
        if document.items.is_empty() {
            return Err(PreparedSealJsonError::Invalid(
                "items must be non-empty".to_string(),
            ));
        }
        let items = document
            .items
            .iter()
            .enumerate()
            .map(|(index, item)| decode_item(index, item, kem))
            .collect::<Result<Vec<_>, _>>()?;

        let reconstructed = Self {
            kem,
            items,
            prepared_sha256: stored,
        };

        // Final gate: the canonical serialization is the only accepted form.
        // The checks above authenticate the artifact's CONTENT; this one
        // authenticates its exact ENCODING. serde is lenient in ways that
        // would otherwise diverge across languages — it maps an explicit
        // `null` optional member to an absent one and collapses a duplicate
        // object key to its last value — and it also accepts reordered keys,
        // insignificant whitespace, and non-minimal numbers. Re-serializing
        // the reconstructed artifact and requiring byte equality rejects every
        // such variant, so the accept/reject verdict is identical in every SDK.
        if json != reconstructed.to_json() {
            return Err(PreparedSealJsonError::NonCanonical);
        }
        Ok(reconstructed)
    }

    /// Lower the in-memory artifact to its serialization document, without
    /// the fingerprint member (the form the fingerprint is computed over).
    fn to_document(&self) -> PreparedSealDocument {
        PreparedSealDocument {
            version: PREPARED_SEAL_JSON_VERSION.to_string(),
            kem: kem_wire_id(self.kem).to_string(),
            items: self.items.iter().map(encode_item).collect(),
            prepared_sha256: None,
        }
    }
}

/// The on-wire KEM identifier for a [`SealedKemChoice`].
fn kem_wire_id(kem: SealedKemChoice) -> &'static str {
    sealed_kem(kem).as_str()
}

/// The crypto-layer KEM for a [`SealedKemChoice`].
fn sealed_kem(kem: SealedKemChoice) -> SealedKem {
    match kem {
        SealedKemChoice::X25519 => SealedKem::X25519,
        SealedKemChoice::Mlkem768X25519 => SealedKem::Mlkem768X25519,
    }
}

// ---------------------------------------------------------------------------
// prepared_seal_json_v1 serialization
// ---------------------------------------------------------------------------

/// The serde shadow of the `prepared_seal_json_v1` document. Deserialization
/// is strict (`deny_unknown_fields`); serialization always routes through
/// [`canonical_json`] so key order and whitespace are pinned.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PreparedSealDocument {
    version: String,
    kem: String,
    items: Vec<PreparedItemDocument>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    prepared_sha256: Option<String>,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PreparedItemDocument {
    item_id: String,
    ciphertext: String,
    hashes: BTreeMap<String, String>,
    envelope: PreparedEnvelopeDocument,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PreparedEnvelopeDocument {
    scheme: u64,
    aead: String,
    kem: String,
    nonce: String,
    slots: Vec<PreparedSlotDocument>,
    slots_mac: String,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PreparedSlotDocument {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    epk: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    kem_ct: Option<String>,
    wrap: String,
}

/// The canonical serialization: compact JSON with keys sorted by byte order
/// at every nesting level.
///
/// Routing through [`serde_json::Value`] (whose object map is a `BTreeMap`)
/// is what performs the sort; serializing the structs directly would emit
/// declaration order instead.
fn canonical_json(document: &PreparedSealDocument) -> String {
    let value = serde_json::to_value(document).expect("prepared-seal document serialises");
    serde_json::to_string(&value).expect("canonical JSON serialises")
}

/// Lowercase-hex SHA-256 of the canonical form without the fingerprint
/// member. The caller must pass a document whose `prepared_sha256` is `None`.
fn fingerprint(document: &PreparedSealDocument) -> String {
    debug_assert!(document.prepared_sha256.is_none());
    hex::encode(sha256(canonical_json(document).as_bytes()))
}

/// Lower one in-memory item to its serialization document.
fn encode_item(item: &PreparedSealItem) -> PreparedItemDocument {
    let slots = match &item.envelope.slots {
        SealedSlots::X25519(slots) => slots
            .iter()
            .map(|slot| PreparedSlotDocument {
                epk: Some(base64url_encode(&slot.epk)),
                kem_ct: None,
                wrap: base64url_encode(&slot.wrap),
            })
            .collect(),
        SealedSlots::Mlkem768X25519(slots) => slots
            .iter()
            .map(|slot| PreparedSlotDocument {
                epk: None,
                kem_ct: Some(base64url_encode(&slot.kem_ct)),
                wrap: base64url_encode(&slot.wrap),
            })
            .collect(),
    };
    PreparedItemDocument {
        item_id: item.item_id.clone(),
        ciphertext: base64url_encode(&item.ciphertext),
        hashes: item
            .hashes
            .iter()
            .map(|(alg, digest)| (alg.clone(), base64url_encode(digest)))
            .collect(),
        envelope: PreparedEnvelopeDocument {
            scheme: u64::try_from(item.envelope.scheme).expect("envelope scheme is 1"),
            aead: item.envelope.aead.clone(),
            kem: item.envelope.kem.clone(),
            nonce: base64url_encode(&item.envelope.nonce),
            slots,
            slots_mac: base64url_encode(&item.envelope.slots_mac),
        },
    }
}

/// Decode and structurally validate one serialized item.
fn decode_item(
    index: usize,
    item: &PreparedItemDocument,
    kem: SealedKemChoice,
) -> Result<PreparedSealItem, PreparedSealJsonError> {
    let invalid =
        |detail: String| PreparedSealJsonError::Invalid(format!("items[{index}]: {detail}"));

    let ciphertext = base64url_decode(&item.ciphertext)
        .ok_or_else(|| invalid("ciphertext is not unpadded base64url".to_string()))?;
    if !is_lowercase_hex(&item.item_id, 64) {
        return Err(invalid(
            "item_id must be 64 lowercase-hex characters".to_string(),
        ));
    }
    if item.item_id != hex::encode(sha256(&ciphertext)) {
        return Err(invalid(
            "item_id is not the SHA-256 of the ciphertext".to_string(),
        ));
    }
    if item.hashes.is_empty() {
        return Err(invalid("hashes must be non-empty".to_string()));
    }
    let mut hashes = BTreeMap::new();
    for (alg, digest) in &item.hashes {
        let bytes = base64url_decode(digest)
            .ok_or_else(|| invalid(format!("hashes[{alg:?}] is not unpadded base64url")))?;
        if bytes.len() != DIGEST_LENGTH {
            return Err(invalid(format!(
                "hashes[{alg:?}] must be {DIGEST_LENGTH} bytes"
            )));
        }
        hashes.insert(alg.clone(), bytes);
    }

    let envelope = &item.envelope;
    if envelope.scheme != 1 {
        return Err(invalid(format!(
            "envelope.scheme must be 1, got {}",
            envelope.scheme
        )));
    }
    if envelope.aead != AEAD_CHACHA20_POLY1305_STREAM64K {
        return Err(invalid(format!(
            "envelope.aead must be {AEAD_CHACHA20_POLY1305_STREAM64K:?}"
        )));
    }
    if envelope.kem != kem_wire_id(kem) {
        return Err(invalid(
            "envelope.kem must match the document's kem".to_string(),
        ));
    }
    let nonce = base64url_decode(&envelope.nonce)
        .filter(|b| b.len() == ENVELOPE_NONCE_LENGTH)
        .ok_or_else(|| {
            invalid(format!(
                "envelope.nonce must be {ENVELOPE_NONCE_LENGTH} bytes of unpadded base64url"
            ))
        })?;
    let slots_mac = base64url_decode(&envelope.slots_mac)
        .filter(|b| b.len() == SLOTS_MAC_LENGTH)
        .ok_or_else(|| {
            invalid(format!(
                "envelope.slots_mac must be {SLOTS_MAC_LENGTH} bytes of unpadded base64url"
            ))
        })?;
    if envelope.slots.is_empty() {
        return Err(invalid("envelope.slots must be non-empty".to_string()));
    }
    let slots = decode_slots(&envelope.slots, kem).map_err(invalid)?;

    Ok(PreparedSealItem {
        item_id: item.item_id.clone(),
        ciphertext,
        hashes,
        envelope: SealedEnvelope {
            scheme: 1,
            aead: envelope.aead.clone(),
            kem: envelope.kem.clone(),
            nonce,
            slots,
            slots_mac,
        },
    })
}

/// Decode the per-KEM slot array, enforcing the KEM-relevant field per slot.
fn decode_slots(
    slots: &[PreparedSlotDocument],
    kem: SealedKemChoice,
) -> Result<SealedSlots, String> {
    let wrap_of = |slot: &PreparedSlotDocument, index: usize| {
        base64url_decode(&slot.wrap)
            .filter(|b| b.len() == SLOT_WRAP_LENGTH)
            .ok_or(format!(
                "envelope.slots[{index}].wrap must be {SLOT_WRAP_LENGTH} bytes of unpadded base64url"
            ))
    };
    match kem {
        SealedKemChoice::X25519 => {
            let mut out = Vec::with_capacity(slots.len());
            for (index, slot) in slots.iter().enumerate() {
                if slot.kem_ct.is_some() {
                    return Err(format!(
                        "envelope.slots[{index}] carries kem_ct on an x25519 envelope"
                    ));
                }
                let epk = slot
                    .epk
                    .as_deref()
                    .and_then(base64url_decode)
                    .filter(|b| b.len() == SLOT_EPK_LENGTH)
                    .ok_or(format!(
                        "envelope.slots[{index}].epk must be {SLOT_EPK_LENGTH} bytes of unpadded base64url"
                    ))?;
                out.push(X25519Slot {
                    epk,
                    wrap: wrap_of(slot, index)?,
                });
            }
            Ok(SealedSlots::X25519(out))
        }
        SealedKemChoice::Mlkem768X25519 => {
            let mut out = Vec::with_capacity(slots.len());
            for (index, slot) in slots.iter().enumerate() {
                if slot.epk.is_some() {
                    return Err(format!(
                        "envelope.slots[{index}] carries epk on an mlkem768x25519 envelope"
                    ));
                }
                let kem_ct = slot
                    .kem_ct
                    .as_deref()
                    .and_then(base64url_decode)
                    .filter(|b| b.len() == SLOT_KEM_CT_LENGTH)
                    .ok_or(format!(
                        "envelope.slots[{index}].kem_ct must be {SLOT_KEM_CT_LENGTH} bytes of unpadded base64url"
                    ))?;
                out.push(Mlkem768X25519Slot {
                    kem_ct,
                    wrap: wrap_of(slot, index)?,
                });
            }
            Ok(SealedSlots::Mlkem768X25519(out))
        }
    }
}

// ---------------------------------------------------------------------------
// Receipts and results
// ---------------------------------------------------------------------------

/// A validated resume token for one completed ciphertext upload — never a
/// bare URI.
///
/// Plainly constructible: a caller persists the fields (e.g. as JSON of its
/// own shape) and rebuilds the receipt on retry. [`submit_sealed`] validates
/// every field against the prepared material before honouring it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UploadReceipt {
    /// The prepared item this receipt covers ([`PreparedSealItem::item_id`]).
    pub item_id: String,
    /// The storage URI the upload committed (e.g. `ar://<tx>`).
    pub uri: String,
    /// The SHA-256 of the uploaded ciphertext.
    pub ciphertext_sha256: [u8; 32],
    /// The uploaded byte count.
    pub bytes: u64,
}

/// The result of a successful [`submit_sealed`] / [`publish_sealed`].
#[derive(Debug, Clone, PartialEq)]
pub struct SealedSubmission {
    /// The gateway's publish response.
    pub response: PublishResponse,
    /// The exact canonical-CBOR record bytes that were published — archive
    /// them (e.g. as `record_hex` in a receipt).
    pub record_bytes: Vec<u8>,
    /// The storage URI of each item's ciphertext, in item order.
    pub uris: Vec<String>,
    /// The upload receipts, in item order. Persist them: a retry after a
    /// later failure resumes from them via [`SubmitSealedInput::uploaded`].
    pub uploads: Vec<UploadReceipt>,
    /// The price lock the publish consumed.
    pub quote: QuoteResponse,
}

// ---------------------------------------------------------------------------
// Phase 1 — seal_prepare
// ---------------------------------------------------------------------------

/// Seal every item to the shared recipient set, drawing every secret from
/// the operating-system CSPRNG. Pure and offline: no I/O, no network.
///
/// One KEM covers the whole prepared set (mixing KEMs across slots is
/// forbidden by the standard, and mixing them across the items of one record
/// would silently weaken the strongest envelope to the weakest).
///
/// # Errors
///
/// Returns [`SealPrepareError`] when the input carries no items, the
/// recipient set is empty or a key is the wrong length for the chosen KEM,
/// or the cryptographic wrap fails.
pub fn seal_prepare(input: &SealPrepareInput<'_>) -> Result<PreparedSeal, SealPrepareError> {
    prepare(input, None)
}

/// Deterministic twin of [`seal_prepare`] for known-answer tests and
/// reproducible vectors: every secret (content keys, nonces, per-slot KEM
/// material, shuffle draws) is drawn from the caller-supplied `rng`, in item
/// order.
///
/// # Security
///
/// `rng` carries the entire confidentiality guarantee — a weak source yields
/// predictable content keys with no error. Production code calls
/// [`seal_prepare`], which pins the OS CSPRNG.
///
/// # Errors
///
/// Returns the same [`SealPrepareError`] cases as [`seal_prepare`].
pub fn seal_prepare_with_rng(
    input: &SealPrepareInput<'_>,
    rng: RandomSource<'_>,
) -> Result<PreparedSeal, SealPrepareError> {
    prepare(input, Some(rng))
}

/// The shared prepare path: `rng: None` sources secrets from the OS CSPRNG.
fn prepare(
    input: &SealPrepareInput<'_>,
    mut rng: Option<RandomSource<'_>>,
) -> Result<PreparedSeal, SealPrepareError> {
    if input.items.is_empty() {
        return Err(SealPrepareError::NoItems);
    }
    if input.recipients.is_empty() {
        return Err(SealPrepareError::InvalidRecipient);
    }
    let kem = input.kem.unwrap_or(SealedKemChoice::Mlkem768X25519);
    let expected_len = match kem {
        SealedKemChoice::X25519 => X25519_PUBLIC_KEY_LENGTH,
        SealedKemChoice::Mlkem768X25519 => MLKEM768X25519_PUBLIC_KEY_LENGTH,
    };
    if input.recipients.iter().any(|r| r.len() != expected_len) {
        return Err(SealPrepareError::InvalidRecipient);
    }
    let hash_algs = resolve_hash_algs(None, &input.hash_algs);

    let mut items = Vec::with_capacity(input.items.len());
    for item in &input.items {
        // The item's hash claim is an input to the wrap: every digest is bound
        // into the slot-set MAC, so the envelope commits to exactly the
        // `hashes` map this record will carry. A single algorithm produces the
        // same one-entry map (and identical bytes) as before co-hashing.
        let hashes: BTreeMap<String, Vec<u8>> = hash_algs
            .iter()
            .map(|alg| (alg.as_str().to_string(), hash_content(item.content, *alg)))
            .collect();
        let args = WrapArgs {
            plaintext: item.content,
            recipient_public_keys: &input.recipients,
            hashes: &hashes,
            kem: Some(sealed_kem(kem)),
            ..WrapArgs::default()
        };
        let sealed = match rng.as_mut() {
            None => ecies_sealed_poe_wrap_secure(args),
            Some(rng) => ecies_sealed_poe_wrap_with_rng(args, &mut **rng),
        }
        .map_err(|e| SealPrepareError::Crypto(e.to_string()))?;
        items.push(PreparedSealItem {
            item_id: hex::encode(sha256(&sealed.ciphertext)),
            ciphertext: sealed.ciphertext,
            hashes,
            envelope: sealed.envelope,
        });
    }

    let mut prepared = PreparedSeal {
        kem,
        items,
        prepared_sha256: String::new(),
    };
    prepared.prepared_sha256 = fingerprint(&prepared.to_document());
    Ok(prepared)
}

// ---------------------------------------------------------------------------
// Pure assembly seams
// ---------------------------------------------------------------------------

/// Assemble the Label 309 record from prepared material and the uploaded
/// storage URIs — the pure seam air-gapped flows build on.
///
/// `uris` must carry exactly one storage URI per prepared item, in item
/// order. `supersedes` is the 64-hex hash of the transaction this record
/// replaces, when any.
///
/// # Errors
///
/// Returns [`SealPrepareError::UriCountMismatch`] on a wrong URI count and
/// [`SealPrepareError::InvalidSupersedes`] on a malformed supersedes hash.
pub fn sealed_record(
    prepared: &PreparedSeal,
    uris: &[String],
    supersedes: Option<&str>,
) -> Result<PoeRecord, SealPrepareError> {
    if uris.len() != prepared.items.len() {
        return Err(SealPrepareError::UriCountMismatch {
            expected: prepared.items.len(),
            got: uris.len(),
        });
    }
    validate_fetch_set_uris(uris)?;
    let supersedes = supersedes.map(parse_supersedes_hex).transpose()?;
    let items = prepared
        .items
        .iter()
        .zip(uris)
        .map(|(item, uri)| ItemEntry {
            hashes: item
                .hashes
                .iter()
                .map(|(alg, digest)| (alg.clone(), digest.clone()))
                .collect(),
            uris: Some(vec![uri.clone()]),
            enc: Some(build_envelope(&item.envelope)),
        })
        .collect();
    Ok(PoeRecord {
        v: 1,
        items: Some(items),
        supersedes,
        ..PoeRecord::default()
    })
}

/// Reject any storage URI that is not a well-formed fetch-set member before it
/// is embedded as a record URI. This is the one seam every sealed URI — a fresh
/// gateway upload, a resumed receipt, or an air-gapped caller's out-of-band
/// URI — flows through on its way into the record, and it enforces the exact
/// grammar the canonical validator uses, so no assembled record can carry a URI
/// a downstream verifier would reject.
fn validate_fetch_set_uris(uris: &[String]) -> Result<(), SealPrepareError> {
    for uri in uris {
        if !crate::poe_standard::is_fetch_set_uri(uri) {
            return Err(SealPrepareError::InvalidUri { uri: uri.clone() });
        }
    }
    Ok(())
}

/// Canonical-bytes twin of [`sealed_record`]: assemble the record and encode
/// it, attaching a path-1 COSE_Sign1 first when a signer is supplied.
/// Air-gapped flows archive these exact bytes.
///
/// # Errors
///
/// Returns [`PublishHelperError`] on an assembly, signer, or encoding
/// failure.
pub fn encode_sealed_record(
    prepared: &PreparedSeal,
    uris: &[String],
    supersedes: Option<&str>,
    signer: Option<&dyn Signer>,
) -> Result<Vec<u8>, PublishHelperError> {
    if let Some(signer) = signer {
        assert_signer(signer)?;
    }
    let record = sealed_record(prepared, uris, supersedes)?;
    encode_record(&record, signer)
}

/// Lower an in-memory sealed envelope to the record `enc` shape.
fn build_envelope(env: &SealedEnvelope) -> EncryptionEnvelope {
    let slots = match &env.slots {
        SealedSlots::X25519(slots) => slots
            .iter()
            .map(|s| Slot {
                epk: Some(s.epk.clone()),
                kem_ct: None,
                wrap: Some(s.wrap.clone()),
            })
            .collect(),
        SealedSlots::Mlkem768X25519(slots) => slots
            .iter()
            .map(|s| Slot {
                epk: None,
                // The record carries `kem_ct` as the single 1120-byte X-Wing
                // encapsulation, exactly as the crypto layer holds it.
                kem_ct: Some(s.kem_ct.clone()),
                wrap: Some(s.wrap.clone()),
            })
            .collect(),
    };
    EncryptionEnvelope::Scheme1(EncScheme1 {
        scheme: u64::try_from(env.scheme).unwrap_or(1),
        aead: env.aead.clone(),
        nonce: env.nonce.clone(),
        kem: Some(env.kem.clone()),
        slots: Some(slots),
        slots_mac: Some(env.slots_mac.clone()),
        passphrase: None,
    })
}

/// Parse a supersedes value into the 32-byte transaction hash the record
/// carries, mapping a malformed value to [`SealPrepareError::InvalidSupersedes`].
fn parse_supersedes_hex(value: &str) -> Result<Vec<u8>, SealPrepareError> {
    parse_supersedes_bytes(value).ok_or(SealPrepareError::InvalidSupersedes)
}

// ---------------------------------------------------------------------------
// Quoting
// ---------------------------------------------------------------------------

/// The byte counts a prepared seal is priced against.
///
/// The record side is the exact-width upper-bound estimate over the prepared
/// shape with a fixed-width Arweave URI placeholder per item (a real `ar://`
/// URI is always 5 + 43 characters, so the estimate is exact before any
/// upload); the storage side is the exact ciphertext total.
fn prepared_quote_input(prepared: &PreparedSeal, signed: bool, supersedes: bool) -> QuoteInput {
    let kem = sealed_kem(prepared.kem);
    let shape = RecordShape {
        items: prepared
            .items
            .iter()
            .map(|item| ItemShape {
                hash_algs: item.hashes.keys().cloned().collect(),
                uris: vec![arweave_uri_placeholder()],
                enc: Some(EncShape::Kem {
                    kem,
                    recipient_count: item.envelope.slots.len() as u64,
                }),
            })
            .collect(),
        signed,
        supersedes,
        merkle: None,
    };
    QuoteInput {
        record_bytes: shape.estimate_record_bytes(),
        recipient_count: prepared
            .items
            .iter()
            .map(|item| item.envelope.slots.len() as u64)
            .sum(),
        file_bytes_total: prepared
            .items
            .iter()
            .map(|item| item.ciphertext.len() as u64)
            .sum(),
    }
}

/// Price a prepared seal without uploading anything — the preview UIs show
/// before the user commits to storage. The returned quote may later be
/// passed to [`submit_sealed`] via [`SubmitSealedInput::quote`].
///
/// # Errors
///
/// Returns [`PublishHelperError`] on a signer-shape or HTTP failure.
pub fn quote_prepared_seal(
    config: &NamespaceConfig<'_>,
    input: &QuotePreparedSealInput<'_>,
) -> Result<QuoteResponse, PublishHelperError> {
    if let Some(signer) = input.signer {
        assert_signer(signer)?;
    }
    let quote_input = prepared_quote_input(
        input.prepared,
        input.signer.is_some(),
        input.supersedes.is_some(),
    );
    Ok(post_quote(config, &quote_input)?)
}

// ---------------------------------------------------------------------------
// Phase 2 — submit_sealed
// ---------------------------------------------------------------------------

/// Submit a prepared seal: quote → price-cap check → per-item ciphertext
/// upload (skipping items covered by validated receipts) → quote refresh if
/// an upload outlived the price lock → encode (optionally sign) → publish.
///
/// Uploads carry the deterministic per-item idempotency key
/// ([`PreparedSeal::upload_idempotency_key`]), so a crash-and-retry of the
/// same prepared item can never pay for its storage twice.
///
/// # Errors
///
/// Returns [`SubmitSealedError`]; when the failure happened after any upload
/// completed, [`SubmitSealedError::uploads`] carries the finished receipts —
/// persist them and resume via [`SubmitSealedInput::uploaded`].
pub fn submit_sealed(
    config: &NamespaceConfig<'_>,
    input: &SubmitSealedInput<'_>,
) -> Result<SealedSubmission, SubmitSealedError> {
    let fail_early = |source: PublishHelperError| SubmitSealedError {
        uploads: Vec::new(),
        source,
    };

    // Everything that can be validated without the network fails before the
    // quote is spent: the signer shape, the supersedes format, the receipts.
    if let Some(signer) = input.signer {
        assert_signer(signer).map_err(|e| fail_early(e.into()))?;
    }
    if let Some(supersedes) = input.supersedes.as_deref() {
        parse_supersedes_hex(supersedes).map_err(|e| fail_early(e.into()))?;
    }
    let mut resumed = validate_receipts(input.prepared, &input.uploaded).map_err(fail_early)?;

    let carry = |receipts: Vec<UploadReceipt>, source: PublishHelperError| SubmitSealedError {
        uploads: receipts,
        source,
    };
    let resumed_receipts =
        |resumed: &BTreeMap<usize, UploadReceipt>| resumed.values().cloned().collect::<Vec<_>>();

    let quote_input = prepared_quote_input(
        input.prepared,
        input.signer.is_some(),
        input.supersedes.is_some(),
    );
    // A caller-passed preview is consumed only while it is still comfortably
    // inside its TTL; anything else re-quotes so the publish never races the
    // gateway's expiry check.
    let quote = match input.quote {
        Some(preview) if quote_is_fresh(preview) => preview.clone(),
        _ => post_quote(config, &quote_input)
            .map_err(|e| carry(resumed_receipts(&resumed), e.into()))?,
    };
    enforce_max_usd_micros(input.max_usd_micros, &quote)
        .map_err(|e| carry(resumed_receipts(&resumed), e))?;

    let mut uploads: Vec<UploadReceipt> = Vec::with_capacity(input.prepared.items.len());
    for (index, item) in input.prepared.items.iter().enumerate() {
        if let Some(receipt) = resumed.remove(&index) {
            uploads.push(receipt);
            continue;
        }
        let key = input.prepared.upload_idempotency_key(index);
        match upload_blob(
            config,
            item.ciphertext.clone(),
            input.chunk_bytes,
            Some(&key),
        ) {
            Ok(uri) => uploads.push(UploadReceipt {
                item_id: item.item_id.clone(),
                uri,
                ciphertext_sha256: sha256(&item.ciphertext),
                bytes: item.ciphertext.len() as u64,
            }),
            Err(source) => {
                // Receipts for later items were validated but not yet folded
                // into the ordered list; return every completed upload.
                uploads.extend(resumed.into_values());
                return Err(carry(uploads, source));
            }
        }
    }

    // A large upload can outlive the price lock; publish only against a live
    // one, re-enforcing the cap against the refreshed price.
    let quote = refresh_quote_if_stale(config, quote, &quote_input, input.max_usd_micros)
        .map_err(|e| carry(uploads.clone(), e))?;

    let uris: Vec<String> = uploads.iter().map(|r| r.uri.clone()).collect();
    let record_bytes = encode_sealed_record(
        input.prepared,
        &uris,
        input.supersedes.as_deref(),
        input.signer,
    )
    .map_err(|e| carry(uploads.clone(), e))?;
    let response = post_publish(
        config,
        &record_bytes,
        &quote.quote_id,
        input.idempotency_key.as_deref(),
    )
    .map_err(|e| carry(uploads.clone(), e))?;

    Ok(SealedSubmission {
        response,
        record_bytes,
        uris,
        uploads,
        quote,
    })
}

/// Validate resume receipts against the prepared material, keyed by item
/// index. Every field must match — an unknown `item_id`, a digest or byte
/// count that differs from the prepared ciphertext, a URI that is not a valid
/// Arweave `ar://<43-char txid>` (a sealed ciphertext is always stored on
/// Arweave, so the receipt URI is fixed-width — this both rejects a
/// hand-crafted URI that would fail canonical validation and keeps the
/// pre-upload exact-size quote exact), or a duplicate receipt is rejected
/// outright rather than skipped.
fn validate_receipts(
    prepared: &PreparedSeal,
    uploaded: &[UploadReceipt],
) -> Result<BTreeMap<usize, UploadReceipt>, PublishHelperError> {
    let mut by_index = BTreeMap::new();
    for receipt in uploaded {
        let invalid = |detail: String| PublishHelperError::InvalidUploadReceipt { detail };
        let Some(index) = prepared
            .items
            .iter()
            .position(|item| item.item_id == receipt.item_id)
        else {
            return Err(invalid(format!(
                "item_id {} does not belong to the prepared seal",
                receipt.item_id
            )));
        };
        let item = &prepared.items[index];
        if receipt.ciphertext_sha256 != sha256(&item.ciphertext) {
            return Err(invalid(format!(
                "receipt for {} has a ciphertext_sha256 that does not match the prepared ciphertext",
                receipt.item_id
            )));
        }
        if receipt.bytes != item.ciphertext.len() as u64 {
            return Err(invalid(format!(
                "receipt for {} declares {} byte(s), prepared ciphertext is {}",
                receipt.item_id,
                receipt.bytes,
                item.ciphertext.len()
            )));
        }
        if !crate::poe_standard::is_arweave_tx_uri(&receipt.uri) {
            return Err(invalid(format!(
                "receipt for {} carries {:?}, not a valid Arweave ar://<43-char txid> uri",
                receipt.item_id, receipt.uri
            )));
        }
        if by_index.insert(index, receipt.clone()).is_some() {
            return Err(invalid(format!(
                "duplicate receipt for {}",
                receipt.item_id
            )));
        }
    }
    Ok(by_index)
}

// ---------------------------------------------------------------------------
// One-shot wrapper
// ---------------------------------------------------------------------------

/// One-shot sealed publish: [`seal_prepare`] followed by [`submit_sealed`].
///
/// Convenient when nothing needs to survive a process crash; a flow that
/// must resume (CI jobs, large ciphertexts) runs the two phases itself and
/// persists the [`PreparedSeal`] and the [`UploadReceipt`]s.
///
/// # Errors
///
/// Returns [`SubmitSealedError`]; see [`submit_sealed`].
pub fn publish_sealed(
    config: &NamespaceConfig<'_>,
    input: &PublishSealedInput<'_>,
) -> Result<SealedSubmission, SubmitSealedError> {
    let mut prepare_input = SealPrepareInput::new(input.items.clone(), input.recipients.clone());
    prepare_input.kem = input.kem;
    prepare_input.hash_algs = input.hash_algs.clone();
    let prepared = seal_prepare(&prepare_input).map_err(|e| SubmitSealedError {
        uploads: Vec::new(),
        source: e.into(),
    })?;

    let mut submit_input = SubmitSealedInput::new(&prepared);
    submit_input.signer = input.signer;
    submit_input.max_usd_micros = input.max_usd_micros;
    submit_input.supersedes = input.supersedes.clone();
    submit_input.idempotency_key = input.idempotency_key.clone();
    submit_input.chunk_bytes = input.chunk_bytes;
    submit_sealed(config, &submit_input)
}

// ===========================================================================
// Passphrase sealed publishing (the shared-secret key path)
// ===========================================================================
//
// A passphrase seal delivers the content key through an Argon2id-stretched
// passphrase instead of per-recipient KEM slots, so its envelope carries a
// `passphrase` block (`{alg, salt, params}`) and no `slots` / `slots_mac` /
// `kem`; the key commitment lives inside the ciphertext blob. The two-phase
// shape mirrors the recipient path exactly — a pure offline
// [`passphrase_seal_prepare`], a [`quote_prepared_passphrase_seal`] price
// preview, and an online [`submit_passphrase_sealed`] with resumable
// [`UploadReceipt`]s — so a caller prepares and publishes a passphrase-sealed
// record the same way it does a recipient-sealed one.

/// The 16-byte Argon2id salt drawn per passphrase envelope — the registry
/// floor, and the product default. A fresh salt per envelope is the sole
/// cross-record separator for a reused passphrase.
const PASSPHRASE_SALT_BYTES: usize = 16;
/// The 24-byte content nonce drawn per passphrase envelope.
const PASSPHRASE_NONCE_BYTES: usize = 24;
/// The prefix of the deterministic per-item passphrase upload idempotency key.
const PASSPHRASE_UPLOAD_KEY_PREFIX: &str = "pwseal1-";
/// The domain tag the passphrase-seal fingerprint is computed over.
const PASSPHRASE_FINGERPRINT_DOMAIN: &[u8] = b"prepared_passphrase_seal_v1";

/// The Argon2id cost parameters a passphrase seal is built under.
///
/// The default is the product's producer default: the registry floors for
/// memory (`m = 65536` KiB) and iterations (`t = 3`) plus the RFC 9106 §4
/// recommended parallelism (`p = 4`). Every SDK uses the same default so a
/// CLI-sealed passphrase record and a web-sealed one share work factors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PassphraseKdfParams {
    /// Argon2id memory cost in KiB (`>= 65536`).
    pub m: u64,
    /// Argon2id iteration count (`>= 3`).
    pub t: u64,
    /// Argon2id parallelism (`>= 1`).
    pub p: u64,
}

impl Default for PassphraseKdfParams {
    fn default() -> Self {
        Self {
            m: 65536,
            t: 3,
            p: 4,
        }
    }
}

/// Input to [`passphrase_seal_prepare`].
#[non_exhaustive]
pub struct PassphraseSealPrepareInput<'a> {
    /// The plaintext items to seal (1..=N). Every item is sealed under the same
    /// passphrase; the published record carries one content item per input item.
    pub items: Vec<SealPrepareItem<'a>>,
    /// The shared passphrase. Normalized under the pinned profile before the KDF.
    pub passphrase: String,
    /// The plaintext-bind hash algorithms. Empty defaults to a single SHA-256
    /// entry; several algorithms co-hash each item into a multi-entry `hashes`
    /// map, bound into the in-ciphertext key commitment.
    pub hash_algs: Vec<SupportedHashAlg>,
    /// The Argon2id cost parameters (defaults to [`PassphraseKdfParams::default`]).
    pub params: PassphraseKdfParams,
}

impl<'a> PassphraseSealPrepareInput<'a> {
    /// Construct the input over the items and shared passphrase; every option
    /// keeps its default until set.
    #[must_use]
    pub fn new(items: Vec<SealPrepareItem<'a>>, passphrase: impl Into<String>) -> Self {
        Self {
            items,
            passphrase: passphrase.into(),
            hash_algs: Vec::new(),
            params: PassphraseKdfParams::default(),
        }
    }

    /// Add a plaintext-bind hash algorithm (repeatable: each call co-hashes one
    /// more algorithm into every item's `hashes` map).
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

    /// Set the Argon2id cost parameters.
    #[must_use]
    pub fn with_params(mut self, params: PassphraseKdfParams) -> Self {
        self.params = params;
        self
    }
}

/// One prepared passphrase item: the sealed form of one plaintext.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedPassphraseItem {
    /// Lowercase-hex SHA-256 of the ciphertext — the item's stable identity.
    item_id: String,
    /// The `commitment(32) || STREAM` ciphertext blob destined for storage.
    ciphertext: Vec<u8>,
    /// The item's content-hash map (algorithm identifier → digest bytes).
    hashes: BTreeMap<String, Vec<u8>>,
    /// The per-item Argon2id salt carried in the on-chain `passphrase` block.
    salt: Vec<u8>,
    /// The per-item 24-byte content nonce.
    nonce: Vec<u8>,
    /// The Argon2id cost parameters carried in the `passphrase` block.
    params: PassphraseKdfParams,
}

impl PreparedPassphraseItem {
    /// The item's stable identity: lowercase-hex SHA-256 of its ciphertext.
    #[must_use]
    pub fn item_id(&self) -> &str {
        &self.item_id
    }

    /// The ciphertext blob destined for off-chain storage.
    #[must_use]
    pub fn ciphertext(&self) -> &[u8] {
        &self.ciphertext
    }

    /// The item's content-hash map (algorithm identifier → digest bytes).
    #[must_use]
    pub fn hashes(&self) -> &BTreeMap<String, Vec<u8>> {
        &self.hashes
    }
}

/// The phase-1 artifact of a passphrase seal: every item sealed, nothing
/// uploaded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedPassphraseSeal {
    /// The prepared items, in input order.
    items: Vec<PreparedPassphraseItem>,
    /// Lowercase-hex SHA-256 fingerprint over the prepared items' identities.
    prepared_sha256: String,
}

impl PreparedPassphraseSeal {
    /// The prepared items, in input order.
    #[must_use]
    pub fn items(&self) -> &[PreparedPassphraseItem] {
        &self.items
    }

    /// The lowercase-hex SHA-256 fingerprint over the prepared items — a stable
    /// identity for the whole prepared set that seeds the upload keys.
    #[must_use]
    pub fn prepared_sha256(&self) -> &str {
        &self.prepared_sha256
    }

    /// The deterministic idempotency key for the item's ciphertext upload:
    /// `"pwseal1-" + prepared_sha256[..32] + "-" + item_index`. Deriving the key
    /// from the artifact (not from upload-time randomness) lets a crash-and-retry
    /// replay the original upload instead of paying for a second one.
    ///
    /// # Panics
    ///
    /// Panics if `item_index` is out of range for [`items`](Self::items).
    #[must_use]
    pub fn upload_idempotency_key(&self, item_index: usize) -> String {
        assert!(
            item_index < self.items.len(),
            "item_index {item_index} out of range for {} prepared item(s)",
            self.items.len()
        );
        format!(
            "{PASSPHRASE_UPLOAD_KEY_PREFIX}{}-{item_index}",
            &self.prepared_sha256[..UPLOAD_KEY_FINGERPRINT_CHARS]
        )
    }
}

/// Input to [`quote_prepared_passphrase_seal`].
#[non_exhaustive]
pub struct QuotePreparedPassphraseSealInput<'a> {
    /// The prepared passphrase seal to price.
    pub prepared: &'a PreparedPassphraseSeal,
    /// The record-level signer the eventual submit will use, when any. Only its
    /// presence affects the price.
    pub signer: Option<&'a dyn Signer>,
    /// The 64-hex transaction hash the eventual record will supersede, when any.
    pub supersedes: Option<String>,
}

impl<'a> QuotePreparedPassphraseSealInput<'a> {
    /// Construct the input over the prepared seal.
    #[must_use]
    pub fn new(prepared: &'a PreparedPassphraseSeal) -> Self {
        Self {
            prepared,
            signer: None,
            supersedes: None,
        }
    }

    /// Price for a record carrying a signature from this signer.
    #[must_use]
    pub fn with_signer(mut self, signer: &'a dyn Signer) -> Self {
        self.signer = Some(signer);
        self
    }

    /// Price for a record carrying a `supersedes` link.
    #[must_use]
    pub fn with_supersedes(mut self, supersedes: impl Into<String>) -> Self {
        self.supersedes = Some(supersedes.into());
        self
    }
}

/// Input to [`submit_passphrase_sealed`].
#[non_exhaustive]
pub struct SubmitPassphraseSealedInput<'a> {
    /// The prepared passphrase seal to submit.
    pub prepared: &'a PreparedPassphraseSeal,
    /// The optional record-level signer.
    pub signer: Option<&'a dyn Signer>,
    /// Refuse to publish when the quoted price exceeds this many USD micro-cents
    /// (enforced against the initial and any refreshed quote).
    pub max_usd_micros: Option<u64>,
    /// An optional prior price preview (from [`quote_prepared_passphrase_seal`]);
    /// a still-fresh preview is consumed as the price lock, a stale one replaced.
    pub quote: Option<&'a QuoteResponse>,
    /// The 64-hex transaction hash of the record this one supersedes.
    pub supersedes: Option<String>,
    /// Optional idempotency key for the publish call.
    pub idempotency_key: Option<String>,
    /// The intended chunk size in bytes for the ciphertext uploads. `None` uses
    /// the resumable helper's default; the server's `max_chunk_bytes` clamps it.
    pub chunk_bytes: Option<u64>,
    /// Receipts from a previous attempt's completed uploads; a validated
    /// receipt's item skips the upload.
    pub uploaded: Vec<UploadReceipt>,
}

impl<'a> SubmitPassphraseSealedInput<'a> {
    /// Construct the input over the prepared seal; every option keeps its
    /// default until set.
    #[must_use]
    pub fn new(prepared: &'a PreparedPassphraseSeal) -> Self {
        Self {
            prepared,
            signer: None,
            max_usd_micros: None,
            quote: None,
            supersedes: None,
            idempotency_key: None,
            chunk_bytes: None,
            uploaded: Vec::new(),
        }
    }

    /// Sign the record with this signer.
    #[must_use]
    pub fn with_signer(mut self, signer: &'a dyn Signer) -> Self {
        self.signer = Some(signer);
        self
    }

    /// Set the price cap in USD micro-cents.
    #[must_use]
    pub fn with_max_usd_micros(mut self, max_usd_micros: u64) -> Self {
        self.max_usd_micros = Some(max_usd_micros);
        self
    }

    /// Consume a prior price preview when it is still fresh.
    #[must_use]
    pub fn with_quote(mut self, quote: &'a QuoteResponse) -> Self {
        self.quote = Some(quote);
        self
    }

    /// Mark the record as superseding an earlier transaction.
    #[must_use]
    pub fn with_supersedes(mut self, supersedes: impl Into<String>) -> Self {
        self.supersedes = Some(supersedes.into());
        self
    }

    /// Set the publish idempotency key.
    #[must_use]
    pub fn with_idempotency_key(mut self, idempotency_key: impl Into<String>) -> Self {
        self.idempotency_key = Some(idempotency_key.into());
        self
    }

    /// Set the intended upload chunk size in bytes.
    #[must_use]
    pub fn with_chunk_bytes(mut self, chunk_bytes: u64) -> Self {
        self.chunk_bytes = Some(chunk_bytes);
        self
    }

    /// Resume from a previous attempt's upload receipts.
    #[must_use]
    pub fn with_uploaded(mut self, uploaded: Vec<UploadReceipt>) -> Self {
        self.uploaded = uploaded;
        self
    }
}

/// Input to [`publish_passphrase_sealed`] — the one-shot passphrase publish
/// ([`passphrase_seal_prepare`] + [`submit_passphrase_sealed`] in one call).
#[non_exhaustive]
pub struct PublishPassphraseSealedInput<'a> {
    /// The plaintext items to seal (1..=N).
    pub items: Vec<SealPrepareItem<'a>>,
    /// The shared passphrase.
    pub passphrase: String,
    /// The plaintext-bind hash algorithms (empty defaults to a single SHA-256).
    pub hash_algs: Vec<SupportedHashAlg>,
    /// The Argon2id cost parameters (defaults to [`PassphraseKdfParams::default`]).
    pub params: PassphraseKdfParams,
    /// The optional record-level signer.
    pub signer: Option<&'a dyn Signer>,
    /// Refuse to publish when the quoted price exceeds this many USD micro-cents.
    pub max_usd_micros: Option<u64>,
    /// The 64-hex transaction hash of the record this one supersedes.
    pub supersedes: Option<String>,
    /// Optional idempotency key for the publish call.
    pub idempotency_key: Option<String>,
    /// The intended chunk size in bytes for the ciphertext uploads.
    pub chunk_bytes: Option<u64>,
}

impl<'a> PublishPassphraseSealedInput<'a> {
    /// Construct the input over the items and shared passphrase; every option
    /// keeps its default until set.
    #[must_use]
    pub fn new(items: Vec<SealPrepareItem<'a>>, passphrase: impl Into<String>) -> Self {
        Self {
            items,
            passphrase: passphrase.into(),
            hash_algs: Vec::new(),
            params: PassphraseKdfParams::default(),
            signer: None,
            max_usd_micros: None,
            supersedes: None,
            idempotency_key: None,
            chunk_bytes: None,
        }
    }

    /// Add a plaintext-bind hash algorithm (repeatable).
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

    /// Set the Argon2id cost parameters.
    #[must_use]
    pub fn with_params(mut self, params: PassphraseKdfParams) -> Self {
        self.params = params;
        self
    }

    /// Sign the record with this signer.
    #[must_use]
    pub fn with_signer(mut self, signer: &'a dyn Signer) -> Self {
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

    /// Set the publish idempotency key.
    #[must_use]
    pub fn with_idempotency_key(mut self, idempotency_key: impl Into<String>) -> Self {
        self.idempotency_key = Some(idempotency_key.into());
        self
    }

    /// Set the intended upload chunk size in bytes.
    #[must_use]
    pub fn with_chunk_bytes(mut self, chunk_bytes: u64) -> Self {
        self.chunk_bytes = Some(chunk_bytes);
        self
    }
}

// ---------------------------------------------------------------------------
// Phase 1 — passphrase_seal_prepare
// ---------------------------------------------------------------------------

/// Seal every item under the shared passphrase, drawing every salt and nonce
/// from the operating-system CSPRNG. Pure and offline: no I/O, no network.
///
/// # Errors
///
/// Returns [`SealPrepareError`] when the input carries no items or the
/// cryptographic seal fails (a passphrase that normalizes to the empty string,
/// below-floor Argon2id parameters, or an unavailable OS CSPRNG).
pub fn passphrase_seal_prepare(
    input: &PassphraseSealPrepareInput<'_>,
) -> Result<PreparedPassphraseSeal, SealPrepareError> {
    prepare_passphrase(input, None)
}

/// Deterministic twin of [`passphrase_seal_prepare`] for known-answer tests:
/// every salt and nonce is drawn from the caller-supplied `rng`, in item order
/// (salt before nonce per item).
///
/// # Security
///
/// `rng` carries the salt/nonce separation guarantee — a weak source yields
/// predictable salts with no error. Production code calls
/// [`passphrase_seal_prepare`].
///
/// # Errors
///
/// Returns the same [`SealPrepareError`] cases as [`passphrase_seal_prepare`].
pub fn passphrase_seal_prepare_with_rng(
    input: &PassphraseSealPrepareInput<'_>,
    rng: RandomSource<'_>,
) -> Result<PreparedPassphraseSeal, SealPrepareError> {
    prepare_passphrase(input, Some(rng))
}

/// Fill `buf` from the supplied RNG, or the OS CSPRNG when none is given.
fn draw_random(rng: &mut Option<RandomSource<'_>>, buf: &mut [u8]) -> Result<(), SealPrepareError> {
    match rng.as_mut() {
        Some(fill) => {
            let f: &mut dyn FnMut(&mut [u8]) = &mut **fill;
            f(buf);
            Ok(())
        }
        None => getrandom::fill(buf).map_err(|e| {
            SealPrepareError::Crypto(format!("operating-system CSPRNG is unavailable: {e}"))
        }),
    }
}

/// The shared passphrase-prepare path: `rng: None` sources secrets from the OS
/// CSPRNG.
fn prepare_passphrase(
    input: &PassphraseSealPrepareInput<'_>,
    mut rng: Option<RandomSource<'_>>,
) -> Result<PreparedPassphraseSeal, SealPrepareError> {
    if input.items.is_empty() {
        return Err(SealPrepareError::NoItems);
    }
    let hash_algs = resolve_hash_algs(None, &input.hash_algs);
    let params = input.params;

    let mut items = Vec::with_capacity(input.items.len());
    for item in &input.items {
        let mut salt = vec![0u8; PASSPHRASE_SALT_BYTES];
        let mut nonce = vec![0u8; PASSPHRASE_NONCE_BYTES];
        draw_random(&mut rng, &mut salt)?;
        draw_random(&mut rng, &mut nonce)?;
        // Every digest is bound into the in-ciphertext key commitment, so the
        // envelope commits to exactly the `hashes` map this record will carry.
        let hashes: BTreeMap<String, Vec<u8>> = hash_algs
            .iter()
            .map(|alg| (alg.as_str().to_string(), hash_content(item.content, *alg)))
            .collect();
        let blob = passphrase_sealed_poe_seal(PassphraseSealArgs {
            plaintext: item.content,
            passphrase: &input.passphrase,
            salt: &salt,
            m: params.m,
            t: params.t,
            p: params.p,
            nonce: &nonce,
            hashes: &hashes,
        })
        .map_err(|e| SealPrepareError::Crypto(e.to_string()))?;
        items.push(PreparedPassphraseItem {
            item_id: hex::encode(sha256(&blob)),
            ciphertext: blob,
            hashes,
            salt,
            nonce,
            params,
        });
    }

    let prepared_sha256 = passphrase_fingerprint(&items);
    Ok(PreparedPassphraseSeal {
        items,
        prepared_sha256,
    })
}

/// The lowercase-hex SHA-256 fingerprint over the prepared items: the domain
/// tag followed by each item's `item_id` in order. Each ciphertext (and thus
/// its `item_id`) already binds the passphrase, salt, params, nonce, and
/// hashes, so this is a complete content fingerprint of the prepared set.
fn passphrase_fingerprint(items: &[PreparedPassphraseItem]) -> String {
    let mut buf = Vec::with_capacity(PASSPHRASE_FINGERPRINT_DOMAIN.len() + items.len() * 64);
    buf.extend_from_slice(PASSPHRASE_FINGERPRINT_DOMAIN);
    for item in items {
        buf.extend_from_slice(item.item_id.as_bytes());
    }
    hex::encode(sha256(&buf))
}

// ---------------------------------------------------------------------------
// Pure assembly seams
// ---------------------------------------------------------------------------

/// Assemble the Label 309 record from prepared passphrase material and the
/// uploaded storage URIs.
///
/// `uris` must carry exactly one storage URI per prepared item, in item order.
/// `supersedes` is the 64-hex hash of the transaction this record replaces.
///
/// # Errors
///
/// Returns [`SealPrepareError::UriCountMismatch`] on a wrong URI count and
/// [`SealPrepareError::InvalidSupersedes`] on a malformed supersedes hash.
pub fn passphrase_sealed_record(
    prepared: &PreparedPassphraseSeal,
    uris: &[String],
    supersedes: Option<&str>,
) -> Result<PoeRecord, SealPrepareError> {
    if uris.len() != prepared.items.len() {
        return Err(SealPrepareError::UriCountMismatch {
            expected: prepared.items.len(),
            got: uris.len(),
        });
    }
    validate_fetch_set_uris(uris)?;
    let supersedes = supersedes.map(parse_supersedes_hex).transpose()?;
    let items = prepared
        .items
        .iter()
        .zip(uris)
        .map(|(item, uri)| ItemEntry {
            hashes: item
                .hashes
                .iter()
                .map(|(alg, digest)| (alg.clone(), digest.clone()))
                .collect(),
            uris: Some(vec![uri.clone()]),
            enc: Some(EncryptionEnvelope::Scheme1(EncScheme1 {
                scheme: 1,
                aead: AEAD_CHACHA20_POLY1305_STREAM64K.to_string(),
                nonce: item.nonce.clone(),
                kem: None,
                slots: None,
                slots_mac: None,
                passphrase: Some(PassphraseBlock {
                    alg: PASSPHRASE_KDF_ARGON2ID.to_string(),
                    salt: item.salt.clone(),
                    params: vec![
                        ("m".to_string(), item.params.m),
                        ("t".to_string(), item.params.t),
                        ("p".to_string(), item.params.p),
                    ],
                }),
            })),
        })
        .collect();
    Ok(PoeRecord {
        v: 1,
        items: Some(items),
        supersedes,
        ..PoeRecord::default()
    })
}

/// Canonical-bytes twin of [`passphrase_sealed_record`]: assemble and encode
/// the record, attaching a path-1 COSE_Sign1 first when a signer is supplied.
///
/// # Errors
///
/// Returns [`PublishHelperError`] on an assembly, signer, or encoding failure.
pub fn encode_passphrase_sealed_record(
    prepared: &PreparedPassphraseSeal,
    uris: &[String],
    supersedes: Option<&str>,
    signer: Option<&dyn Signer>,
) -> Result<Vec<u8>, PublishHelperError> {
    if let Some(signer) = signer {
        assert_signer(signer)?;
    }
    let record = passphrase_sealed_record(prepared, uris, supersedes)?;
    encode_record(&record, signer)
}

/// The byte counts a prepared passphrase seal is priced against.
///
/// Unlike the recipient path (whose slot count feeds a size estimate), a
/// passphrase envelope is fixed-shape, so the record side is measured exactly:
/// assemble the record over fixed-width `ar://` URI placeholders — plus a
/// fixed-width path-1 signature placeholder when signed — and canonically
/// encode it. A real `ar://` URI and a real path-1 COSE_Sign1 are both
/// fixed-width, so the measured length is the exact published `record_bytes`.
fn passphrase_quote_input(
    prepared: &PreparedPassphraseSeal,
    signed: bool,
    supersedes: Option<&str>,
) -> Result<QuoteInput, SealPrepareError> {
    let placeholders: Vec<String> = prepared
        .items
        .iter()
        .map(|_| arweave_uri_placeholder())
        .collect();
    let mut record = passphrase_sealed_record(prepared, &placeholders, supersedes)?;
    if signed {
        record.sigs = Some(vec![SigEntry {
            cose_sign1: vec![0u8; COSE_SIGN1_PATH1_BYTES as usize],
            cose_key: None,
        }]);
    }
    let record_bytes = encode_poe_record(&record)
        .map(|bytes| bytes.len() as u64)
        .expect("a placeholder passphrase record always encodes");
    Ok(QuoteInput {
        record_bytes,
        recipient_count: 0,
        file_bytes_total: prepared
            .items
            .iter()
            .map(|item| item.ciphertext.len() as u64)
            .sum(),
    })
}

// ---------------------------------------------------------------------------
// Quoting
// ---------------------------------------------------------------------------

/// Price a prepared passphrase seal without uploading anything — the preview
/// UIs show before the user commits to storage.
///
/// # Errors
///
/// Returns [`PublishHelperError`] on a signer-shape, supersedes, or HTTP failure.
pub fn quote_prepared_passphrase_seal(
    config: &NamespaceConfig<'_>,
    input: &QuotePreparedPassphraseSealInput<'_>,
) -> Result<QuoteResponse, PublishHelperError> {
    if let Some(signer) = input.signer {
        assert_signer(signer)?;
    }
    let quote_input = passphrase_quote_input(
        input.prepared,
        input.signer.is_some(),
        input.supersedes.as_deref(),
    )?;
    Ok(post_quote(config, &quote_input)?)
}

// ---------------------------------------------------------------------------
// Phase 2 — submit_passphrase_sealed
// ---------------------------------------------------------------------------

/// Submit a prepared passphrase seal: quote → price-cap check → per-item
/// ciphertext upload (skipping items covered by validated receipts) → quote
/// refresh if an upload outlived the price lock → encode (optionally sign) →
/// publish.
///
/// # Errors
///
/// Returns [`SubmitSealedError`]; a failure after any upload completed carries
/// the finished receipts for resume via [`SubmitPassphraseSealedInput::uploaded`].
pub fn submit_passphrase_sealed(
    config: &NamespaceConfig<'_>,
    input: &SubmitPassphraseSealedInput<'_>,
) -> Result<SealedSubmission, SubmitSealedError> {
    let fail_early = |source: PublishHelperError| SubmitSealedError {
        uploads: Vec::new(),
        source,
    };

    // Everything that can be validated without the network fails before the
    // quote is spent: the signer shape, the supersedes format, the receipts.
    if let Some(signer) = input.signer {
        assert_signer(signer).map_err(|e| fail_early(e.into()))?;
    }
    if let Some(supersedes) = input.supersedes.as_deref() {
        parse_supersedes_hex(supersedes).map_err(|e| fail_early(e.into()))?;
    }
    let mut resumed =
        validate_passphrase_receipts(input.prepared, &input.uploaded).map_err(fail_early)?;

    let carry = |receipts: Vec<UploadReceipt>, source: PublishHelperError| SubmitSealedError {
        uploads: receipts,
        source,
    };
    let resumed_receipts =
        |resumed: &BTreeMap<usize, UploadReceipt>| resumed.values().cloned().collect::<Vec<_>>();

    let quote_input = passphrase_quote_input(
        input.prepared,
        input.signer.is_some(),
        input.supersedes.as_deref(),
    )
    .map_err(|e| fail_early(e.into()))?;
    let quote = match input.quote {
        Some(preview) if quote_is_fresh(preview) => preview.clone(),
        _ => post_quote(config, &quote_input)
            .map_err(|e| carry(resumed_receipts(&resumed), e.into()))?,
    };
    enforce_max_usd_micros(input.max_usd_micros, &quote)
        .map_err(|e| carry(resumed_receipts(&resumed), e))?;

    let mut uploads: Vec<UploadReceipt> = Vec::with_capacity(input.prepared.items.len());
    for (index, item) in input.prepared.items.iter().enumerate() {
        if let Some(receipt) = resumed.remove(&index) {
            uploads.push(receipt);
            continue;
        }
        let key = input.prepared.upload_idempotency_key(index);
        match upload_blob(
            config,
            item.ciphertext.clone(),
            input.chunk_bytes,
            Some(&key),
        ) {
            Ok(uri) => uploads.push(UploadReceipt {
                item_id: item.item_id.clone(),
                uri,
                ciphertext_sha256: sha256(&item.ciphertext),
                bytes: item.ciphertext.len() as u64,
            }),
            Err(source) => {
                uploads.extend(resumed.into_values());
                return Err(carry(uploads, source));
            }
        }
    }

    let quote = refresh_quote_if_stale(config, quote, &quote_input, input.max_usd_micros)
        .map_err(|e| carry(uploads.clone(), e))?;

    let uris: Vec<String> = uploads.iter().map(|r| r.uri.clone()).collect();
    let record_bytes = encode_passphrase_sealed_record(
        input.prepared,
        &uris,
        input.supersedes.as_deref(),
        input.signer,
    )
    .map_err(|e| carry(uploads.clone(), e))?;
    let response = post_publish(
        config,
        &record_bytes,
        &quote.quote_id,
        input.idempotency_key.as_deref(),
    )
    .map_err(|e| carry(uploads.clone(), e))?;

    Ok(SealedSubmission {
        response,
        record_bytes,
        uris,
        uploads,
        quote,
    })
}

/// Validate resume receipts against the prepared passphrase material, keyed by
/// item index. Every field must match — an unknown `item_id`, a digest or byte
/// count that differs from the prepared ciphertext, a URI that is not a valid
/// Arweave `ar://<43-char txid>` (a sealed ciphertext is always stored on
/// Arweave, so the receipt URI is fixed-width — this both rejects a
/// hand-crafted URI that would fail canonical validation and keeps the
/// pre-upload exact-size quote exact), or a duplicate receipt is rejected
/// outright rather than skipped.
fn validate_passphrase_receipts(
    prepared: &PreparedPassphraseSeal,
    uploaded: &[UploadReceipt],
) -> Result<BTreeMap<usize, UploadReceipt>, PublishHelperError> {
    let mut by_index = BTreeMap::new();
    for receipt in uploaded {
        let invalid = |detail: String| PublishHelperError::InvalidUploadReceipt { detail };
        let Some(index) = prepared
            .items
            .iter()
            .position(|item| item.item_id == receipt.item_id)
        else {
            return Err(invalid(format!(
                "item_id {} does not belong to the prepared passphrase seal",
                receipt.item_id
            )));
        };
        let item = &prepared.items[index];
        if receipt.ciphertext_sha256 != sha256(&item.ciphertext) {
            return Err(invalid(format!(
                "receipt for {} has a ciphertext_sha256 that does not match the prepared ciphertext",
                receipt.item_id
            )));
        }
        if receipt.bytes != item.ciphertext.len() as u64 {
            return Err(invalid(format!(
                "receipt for {} declares {} byte(s), prepared ciphertext is {}",
                receipt.item_id,
                receipt.bytes,
                item.ciphertext.len()
            )));
        }
        if !crate::poe_standard::is_arweave_tx_uri(&receipt.uri) {
            return Err(invalid(format!(
                "receipt for {} carries {:?}, not a valid Arweave ar://<43-char txid> uri",
                receipt.item_id, receipt.uri
            )));
        }
        if by_index.insert(index, receipt.clone()).is_some() {
            return Err(invalid(format!(
                "duplicate receipt for {}",
                receipt.item_id
            )));
        }
    }
    Ok(by_index)
}

// ---------------------------------------------------------------------------
// One-shot wrapper
// ---------------------------------------------------------------------------

/// One-shot passphrase publish: [`passphrase_seal_prepare`] followed by
/// [`submit_passphrase_sealed`].
///
/// # Errors
///
/// Returns [`SubmitSealedError`]; see [`submit_passphrase_sealed`].
pub fn publish_passphrase_sealed(
    config: &NamespaceConfig<'_>,
    input: &PublishPassphraseSealedInput<'_>,
) -> Result<SealedSubmission, SubmitSealedError> {
    let mut prepare_input =
        PassphraseSealPrepareInput::new(input.items.clone(), input.passphrase.clone());
    prepare_input.hash_algs = input.hash_algs.clone();
    prepare_input.params = input.params;
    let prepared = passphrase_seal_prepare(&prepare_input).map_err(|e| SubmitSealedError {
        uploads: Vec::new(),
        source: e.into(),
    })?;

    let mut submit_input = SubmitPassphraseSealedInput::new(&prepared);
    submit_input.signer = input.signer;
    submit_input.max_usd_micros = input.max_usd_micros;
    submit_input.supersedes = input.supersedes.clone();
    submit_input.idempotency_key = input.idempotency_key.clone();
    submit_input.chunk_bytes = input.chunk_bytes;
    submit_passphrase_sealed(config, &submit_input)
}

// ---------------------------------------------------------------------------
// base64url (RFC 4648 §5, unpadded)
// ---------------------------------------------------------------------------

const BASE64URL_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Unpadded base64url of a byte slice.
///
/// Hand-rolled rather than pulling a base64 crate into the dependency graph:
/// the portable prepared-seal format is the only base64url the SDK emits,
/// and a self-contained ~40-line codec is cheaper than a new supply-chain
/// edge.
fn base64url_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(BASE64URL_ALPHABET[(triple >> 18) as usize & 0x3f] as char);
        out.push(BASE64URL_ALPHABET[(triple >> 12) as usize & 0x3f] as char);
        if chunk.len() > 1 {
            out.push(BASE64URL_ALPHABET[(triple >> 6) as usize & 0x3f] as char);
        }
        if chunk.len() > 2 {
            out.push(BASE64URL_ALPHABET[triple as usize & 0x3f] as char);
        }
    }
    out
}

/// Strict unpadded-base64url decode: rejects padding, characters outside the
/// alphabet, an impossible remainder length, and non-zero trailing bits (so
/// every byte string has exactly one accepted encoding).
fn base64url_decode(text: &str) -> Option<Vec<u8>> {
    fn value_of(byte: u8) -> Option<u32> {
        match byte {
            b'A'..=b'Z' => Some(u32::from(byte - b'A')),
            b'a'..=b'z' => Some(u32::from(byte - b'a') + 26),
            b'0'..=b'9' => Some(u32::from(byte - b'0') + 52),
            b'-' => Some(62),
            b'_' => Some(63),
            _ => None,
        }
    }
    let bytes = text.as_bytes();
    if bytes.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3 + 2);
    for chunk in bytes.chunks(4) {
        let mut acc: u32 = 0;
        for &byte in chunk {
            acc = (acc << 6) | value_of(byte)?;
        }
        match chunk.len() {
            4 => out.extend_from_slice(&[(acc >> 16) as u8, (acc >> 8) as u8, acc as u8]),
            3 => {
                // 18 significant bits carry 2 bytes; the low 2 bits must be 0.
                if acc & 0b11 != 0 {
                    return None;
                }
                out.extend_from_slice(&[(acc >> 10) as u8, (acc >> 2) as u8]);
            }
            2 => {
                // 12 significant bits carry 1 byte; the low 4 bits must be 0.
                if acc & 0b1111 != 0 {
                    return None;
                }
                out.push((acc >> 4) as u8);
            }
            _ => return None,
        }
    }
    Some(out)
}

/// Whether `text` is exactly `len` lowercase-hex characters.
fn is_lowercase_hex(text: &str, len: usize) -> bool {
    text.len() == len
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64url_matches_rfc4648_vectors_without_padding() {
        // RFC 4648 §10 vectors, with padding stripped.
        let cases: &[(&[u8], &str)] = &[
            (b"", ""),
            (b"f", "Zg"),
            (b"fo", "Zm8"),
            (b"foo", "Zm9v"),
            (b"foob", "Zm9vYg"),
            (b"fooba", "Zm9vYmE"),
            (b"foobar", "Zm9vYmFy"),
        ];
        for (bytes, encoded) in cases {
            assert_eq!(base64url_encode(bytes), *encoded);
            assert_eq!(base64url_decode(encoded).as_deref(), Some(*bytes));
        }
        // The url-safe alphabet: high bytes encode to '-' and '_' characters.
        assert_eq!(base64url_encode(&[0xfb, 0xef, 0xff]), "--__");
        assert_eq!(
            base64url_decode("--__").as_deref(),
            Some(&[0xfb, 0xef, 0xff][..])
        );
    }

    #[test]
    fn base64url_decode_rejects_padding_and_noncanonical_forms() {
        // Padding is forbidden in the unpadded profile.
        assert_eq!(base64url_decode("Zg=="), None);
        // The standard alphabet's '+' and '/' are not url-safe.
        assert_eq!(base64url_decode("+/"), None);
        // A remainder of one character can never carry a whole byte.
        assert_eq!(base64url_decode("A"), None);
        // Non-zero trailing bits: "Zh" carries the same byte as "Zg" plus a
        // set trailing bit, so only the all-zero-trailing-bits form decodes.
        assert_eq!(base64url_decode("Zh"), None);
        assert_eq!(base64url_decode("Zm8"), Some(vec![0x66, 0x6f]));
        assert_eq!(base64url_decode("Zm9"), None);
        assert_eq!(base64url_decode("Zm8="), None);
    }

    #[test]
    fn lowercase_hex_gate_rejects_uppercase_and_wrong_lengths() {
        assert!(is_lowercase_hex(&"ab".repeat(32), 64));
        assert!(!is_lowercase_hex(&"AB".repeat(32), 64));
        assert!(!is_lowercase_hex("abc", 64));
        assert!(!is_lowercase_hex(&"zz".repeat(32), 64));
    }
}
