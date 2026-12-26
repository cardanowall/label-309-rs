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
//!   before any upload) → price-cap check → per-item ciphertext upload →
//!   quote refresh when a slow upload outlived the price lock → price-cap
//!   check against what was charged → encode (optionally sign) → publish.
//! - [`publish_sealed`] — the one-shot convenience wrapper: [`seal_prepare`]
//!   followed by [`submit_sealed`] in a single call. Its error carries the
//!   same material, prepared seal included, and the retry is the same call
//!   with that error added (`retry`), so it never encrypts twice.
//!
//! The passphrase path has the same two phases
//! ([`passphrase_seal_prepare`], [`quote_prepared_passphrase_seal`],
//! [`submit_passphrase_sealed`], [`publish_passphrase_sealed`]) and goes
//! through the same submit code; only the envelope differs.
//!
//! # A failed submit keeps what was paid for
//!
//! Every failure of a submit is a [`SubmitSealedError`] that holds what the
//! retry needs: the prepared seal, a receipt for each ciphertext already
//! stored, the session of a chunked upload that was interrupted, and the
//! record bytes once they existed.
//!
//! A retry must not turn one publish into two. Two rules keep it from doing
//! so, and the inputs are shaped so that following them takes no thought:
//!
//! - Once the record bytes exist ([`SubmitSealedError::record_bytes`]), the
//!   retry publishes exactly those bytes. A gateway recognises record bytes
//!   it has accepted before, so a publish that did get through the first
//!   time, with only its answer lost, is not made or paid for again.
//!   Assembling the record a second time is not the same thing: a signer may
//!   sign differently each time, and then the bytes differ.
//! - Until they exist, the retry runs with the same signer, `supersedes` and
//!   price cap as the first call, or it would publish another record.
//!
//! [`submit_sealed`] takes the three things the error holds as
//! [`uploaded`](SubmitSealedInput::uploaded),
//! [`upload_session`](SubmitSealedInput::upload_session) and
//! [`record_bytes`](SubmitSealedInput::record_bytes), next to the unchanged
//! rest of its input. The one-shot calls take the error itself, as
//! [`retry`](PublishSealedInput::retry), next to their unchanged input.
//!
//! No idempotency key takes part in this. The gateway stores content under
//! its hash, so a ciphertext sent a second time is found rather than charged
//! again, and a record whose exact bytes were already published is answered
//! with the stored record.
//!
//! # The portable artifacts
//!
//! A prepared seal serializes to `prepared_seal_json_v1`, a prepared
//! passphrase seal to `prepared_passphrase_seal_json_v1`
//! ([`PreparedPassphraseSeal::to_json`] /
//! [`PreparedPassphraseSeal::from_json`]). Neither holds a secret: no content
//! key, no passphrase, no plaintext. Both are deliberately rigid so every SDK
//! produces identical bytes for identical prepared material:
//!
//! - snake_case keys; byte fields are base64url **without padding**; integers
//!   are JSON numbers; no floats, no timestamps.
//! - The canonical form is compact UTF-8 JSON (no insignificant whitespace)
//!   with object keys sorted lexicographically by byte order at every nesting
//!   level.
//! - `prepared_sha256` is the lowercase-hex SHA-256 of the canonical form
//!   with the `prepared_sha256` member itself omitted. Parsing recomputes and
//!   verifies it, rejecting a corrupted artifact.
//! - The canonical form is the only accepted form: parsing re-serializes what
//!   it read and requires byte equality with its input, so a non-canonical
//!   encoding of otherwise-valid content (an explicit `null` optional member,
//!   a duplicate object key, reordered keys, added whitespace, a non-minimal
//!   number) is rejected and every SDK accepts exactly the same bytes.
//! - Each `item_id` is the lowercase-hex SHA-256 of that item's ciphertext.

use std::collections::BTreeMap;
use std::sync::Arc;

use serde_json::Value;

use crate::cbor::encode_canonical_cbor;
use crate::client::http::NamespaceConfig;
use crate::client::publish::{
    arweave_uri_placeholder, assert_signer, encode_record, enforce_max_usd_micros, hash_content,
    parse_supersedes_hex as parse_supersedes_bytes, post_publish, post_quote, price_cap,
    quote_is_fresh, quote_to_publish_with, resolve_hash_algs, FileToStore, PublishError,
    PublishHelperError, Signer, StoringForPublish,
};
use crate::client::resumable::{upload_blob, BlobUpload, SessionCallback};
use crate::client::types::{
    PublishResponse, PublishSealedInput, QuoteInput, QuoteResponse, SealedKemChoice,
    SupportedHashAlg,
};
use crate::estimate::{EncShape, ItemShape, RecordShape, COSE_SIGN1_PATH1_BYTES};
use crate::hash::sha256;
use crate::poe_standard::{
    EncScheme1, EncryptionEnvelope, ItemEntry, PassphraseBlock, PoeRecord, SigEntry, Slot,
};
use crate::sealed_poe::envelope_size::sealed_envelope_length_for;
use crate::sealed_poe::passphrase::{assert_sealable_params, MIN_PASSPHRASE_BLOB_LENGTH};
use crate::sealed_poe::testing::{
    ecies_sealed_poe_wrap_with_rng, passphrase_sealed_poe_seal_deterministic,
    FixedPassphraseSecrets, RandomSource,
};
use crate::sealed_poe::{
    ecies_sealed_poe_wrap, passphrase_sealed_poe_seal, Mlkem768X25519Slot, PassphraseParams,
    PassphraseSealArgs, SealedEnvelope, SealedKem, SealedSlots, WrapArgs, X25519Slot,
    AEAD_CHACHA20_POLY1305_STREAM64K, MAX_DECODED_ENVELOPE_BYTES, MAX_SLOTS,
    PASSPHRASE_KDF_ARGON2ID,
};

/// The version literal of the portable prepared-seal serialization.
pub const PREPARED_SEAL_JSON_VERSION: &str = "prepared_seal_json_v1";

/// The version literal of the portable prepared-passphrase-seal serialization.
pub const PREPARED_PASSPHRASE_SEAL_JSON_VERSION: &str = "prepared_passphrase_seal_json_v1";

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

/// A failure to parse or verify a `prepared_seal_json_v1` or
/// `prepared_passphrase_seal_json_v1` document.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PreparedSealJsonError {
    /// The document is not valid JSON for the schema (including unknown keys
    /// and members of the wrong type).
    #[error("PARSE: {0}")]
    Parse(String),
    /// The document declares a version other than the one being read.
    #[error("UNSUPPORTED_VERSION: {0:?}")]
    UnsupportedVersion(String),
    /// A field violates the format's structural rules (bad base64url, a
    /// wrong-length component, an `item_id` that does not hash its
    /// ciphertext, an inconsistent KEM, cost parameters outside the sealing
    /// limits, …).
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
    #[error("NON_CANONICAL: input is not the canonical serialization of the document")]
    NonCanonical,
}

/// A prepared seal of either kind, as a failed submit hands it back.
///
/// Cloning is cheap: the sealed items are shared, not copied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnyPreparedSeal {
    /// Sealed to recipient public keys.
    Recipient(PreparedSeal),
    /// Sealed under a shared passphrase.
    Passphrase(PreparedPassphraseSeal),
}

impl AnyPreparedSeal {
    /// The recipient seal, when this is one.
    #[must_use]
    pub fn as_recipient(&self) -> Option<&PreparedSeal> {
        match self {
            AnyPreparedSeal::Recipient(prepared) => Some(prepared),
            AnyPreparedSeal::Passphrase(_) => None,
        }
    }

    /// The passphrase seal, when this is one.
    #[must_use]
    pub fn as_passphrase(&self) -> Option<&PreparedPassphraseSeal> {
        match self {
            AnyPreparedSeal::Recipient(_) => None,
            AnyPreparedSeal::Passphrase(prepared) => Some(prepared),
        }
    }
}

/// A chunked ciphertext upload that stopped before its end and is still on
/// the gateway with the chunks sent so far.
///
/// Plainly constructible, like [`UploadReceipt`]: persist the two fields and
/// pass the value back via [`SubmitSealedInput::upload_session`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedUploadSession {
    /// The prepared item the session uploads ([`PreparedSealItem::item_id`]).
    pub item_id: String,
    /// The gateway's upload session.
    pub session_id: String,
}

/// The terminal error of the sealed submit path: [`submit_sealed`],
/// [`submit_passphrase_sealed`] and the one-shot wrappers.
///
/// It holds everything a retry needs, so nothing sealed or paid for is lost
/// with the error. A two-phase caller repeats its call with `uploads`,
/// `upload_session` and `record_bytes` added (as
/// [`uploaded`](SubmitSealedInput::uploaded),
/// [`upload_session`](SubmitSealedInput::upload_session) and
/// [`record_bytes`](SubmitSealedInput::record_bytes)); a one-shot caller
/// repeats its call with the error added (as
/// [`retry`](PublishSealedInput::retry)). Nothing is encrypted again,
/// finished uploads are skipped, an interrupted one continues, and a record
/// that was already assembled is published as it is.
///
/// ```no_run
/// # use cardanowall::client::{Label309Client, PreparedSeal, SubmitSealedInput};
/// # fn run(client: &Label309Client, prepared: &PreparedSeal) -> Result<(), Box<dyn std::error::Error>> {
/// let mut input = SubmitSealedInput::new(prepared).with_max_usd_micros(2_000_000);
/// let submission = match client.poe().submit_sealed(&input) {
///     Ok(submission) => submission,
///     Err(error) => {
///         input.uploaded = error.uploads;
///         input.upload_session = error.upload_session;
///         input.record_bytes = error.record_bytes;
///         client.poe().submit_sealed(&input)?
///     }
/// };
/// # let _ = submission;
/// # Ok(())
/// # }
/// ```
#[derive(Debug)]
pub struct SubmitSealedError {
    /// The prepared seal the call worked on. `None` only when preparing
    /// itself failed (a one-shot call whose input could not be sealed), in
    /// which case nothing was sent anywhere.
    pub prepared: Option<AnyPreparedSeal>,
    /// Receipts for every ciphertext stored before the failure: the
    /// caller-passed receipts that validated plus those completed during
    /// this call, in item order.
    pub uploads: Vec<UploadReceipt>,
    /// The chunked upload that is still unfinished on the gateway, when there
    /// is one: the session this call left, or the one it was given and did
    /// not get to (a call that fails before its uploads hands the session
    /// back as it came).
    pub upload_session: Option<SealedUploadSession>,
    /// The exact record bytes the call was about to publish, once they
    /// existed (every item stored, the record assembled and, if asked,
    /// signed), or the bytes it was given to publish. A retry publishes these
    /// and assembles nothing.
    pub record_bytes: Option<Vec<u8>>,
    /// The underlying failure.
    pub source: PublishHelperError,
}

impl std::fmt::Display for SubmitSealedError {
    /// Names only what the error holds, so a log line never suggests a
    /// receipt or a session that is not there.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "sealed submit failed: {}", self.source)?;
        let mut held: Vec<String> = Vec::new();
        if self.prepared.is_some() {
            held.push("the prepared seal".to_string());
        }
        if !self.uploads.is_empty() {
            held.push(format!("{} upload receipt(s)", self.uploads.len()));
        }
        if self.upload_session.is_some() {
            held.push("one unfinished upload session".to_string());
        }
        if self.record_bytes.is_some() {
            held.push("the record bytes".to_string());
        }
        if held.is_empty() {
            write!(f, " (nothing to resume from)")
        } else {
            write!(f, " (carries {})", held.join(", "))
        }
    }
}

impl std::error::Error for SubmitSealedError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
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

/// Input to [`quote_prepared_seal`] and, as
/// [`QuotePreparedPassphraseSealInput`], to
/// [`quote_prepared_passphrase_seal`].
#[non_exhaustive]
pub struct QuotePreparedSealInput<'a, P = PreparedSeal> {
    /// The prepared seal to price.
    pub prepared: &'a P,
    /// The record-level signer the eventual submit will use, when any. Only
    /// its presence affects the price (a signed record is larger); the signer
    /// is not invoked.
    pub signer: Option<&'a dyn Signer>,
    /// The 64-hex transaction hash the eventual record will supersede, when
    /// any. Only its presence affects the price.
    pub supersedes: Option<String>,
}

/// Input to [`quote_prepared_passphrase_seal`].
pub type QuotePreparedPassphraseSealInput<'a> = QuotePreparedSealInput<'a, PreparedPassphraseSeal>;

impl<'a, P> QuotePreparedSealInput<'a, P> {
    /// Construct the input over the prepared seal.
    #[must_use]
    pub fn new(prepared: &'a P) -> Self {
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

/// What an [`on_uploaded`](SubmitSealedInput::on_uploaded) or
/// [`on_upload_session`](SubmitSealedInput::on_upload_session) callback returns
/// when it could not record what it was told.
pub type UploadedCallbackError = Box<dyn std::error::Error + Send + Sync>;

/// The callback a submit hands each finished upload to
/// ([`SubmitSealedInput::on_uploaded`]).
pub type UploadedCallback<'a> = dyn Fn(&UploadReceipt) -> Result<(), UploadedCallbackError> + 'a;

/// The callback a submit tells the upload session of a ciphertext that travels
/// in chunks ([`SubmitSealedInput::on_upload_session`]).
pub type UploadSessionCallback<'a> =
    dyn Fn(&SealedUploadSession) -> Result<(), UploadedCallbackError> + 'a;

/// Input to [`submit_sealed`] and, as [`SubmitPassphraseSealedInput`], to
/// [`submit_passphrase_sealed`].
#[non_exhaustive]
pub struct SubmitSealedInput<'a, P = PreparedSeal> {
    /// The prepared seal to submit.
    pub prepared: &'a P,
    /// The optional record-level signer.
    pub signer: Option<&'a dyn Signer>,
    /// Refuse to publish when the price exceeds this many USD micro-cents
    /// (1 USD = 1,000,000). The cap is a promise about what gets spent, and
    /// it is checked before each step that spends. Before each ciphertext,
    /// against what storage was charged so far, plus a forecast for the
    /// ciphertexts still to come (their share, by size, of the storage part of
    /// the quote), plus what the publish will charge (the network and service
    /// parts of the quote it consumes): see
    /// [`price_while_storing`](crate::client::price_while_storing). And before
    /// the publish, against what storing every item was charged plus what the
    /// publish charges: see
    /// [`price_after_storing`](crate::client::price_after_storing). One upload
    /// can still cost more than was forecast for it: the gateway names its
    /// charge only afterwards, and nothing further is spent.
    pub max_usd_micros: Option<u64>,
    /// An optional prior price preview (from [`quote_prepared_seal`]). A
    /// still-fresh preview is consumed as the price lock; a stale one is
    /// replaced by a fresh quote. Either way the preview is a price the user
    /// has seen, so without [`max_usd_micros`](Self::max_usd_micros) its
    /// amount is the cap: a replacement that costs more fails the submit
    /// instead of spending more than was shown.
    pub quote: Option<&'a QuoteResponse>,
    /// The 64-hex transaction hash of the record this one supersedes.
    pub supersedes: Option<String>,
    /// The intended chunk size in bytes for the ciphertext uploads. `None`
    /// uses the resumable helper's default; the server's `max_chunk_bytes`
    /// always clamps it down when tighter.
    pub chunk_bytes: Option<u64>,
    /// Receipts from a previous attempt's completed uploads. Each is
    /// validated against the prepared material (its `item_id` must belong to
    /// the prepared set, its `ciphertext_sha256` and `bytes` must match the
    /// prepared ciphertext); a validated receipt's item skips the upload.
    pub uploaded: Vec<UploadReceipt>,
    /// The record bytes a previous attempt had assembled and could not
    /// publish ([`SubmitSealedError::record_bytes`]). When given, exactly
    /// these bytes are published: nothing is uploaded, assembled or signed,
    /// and `signer` and `supersedes` are not consulted. Every item needs its
    /// receipt in [`uploaded`](Self::uploaded), since the record already
    /// names where each ciphertext is. A new quote is taken for the bytes and
    /// held to the same cap. Passing them is what keeps a retry from
    /// publishing a second, different record when the first publish got
    /// through and only its answer was lost.
    pub record_bytes: Option<Vec<u8>>,
    /// The chunked upload a previous attempt left unfinished
    /// ([`SubmitSealedError::upload_session`]). Its item continues from the
    /// chunks the gateway already holds. A session the gateway no longer has,
    /// or one that ended without storing the bytes, is not an error: the item
    /// is uploaded afresh. A session for an item the prepared seal does not
    /// contain is refused, like a foreign receipt. A session that turns out
    /// to have been opened for other bytes is an error, and nothing is sent
    /// to it.
    pub upload_session: Option<SealedUploadSession>,
    /// Called with the receipt of each upload this submit makes, right after
    /// the upload is final and before the next upload or the publish starts,
    /// in item order. It is how a caller stores paid work as it happens, so
    /// that a process killed mid-submit loses none of it. Receipts passed in
    /// through [`uploaded`](Self::uploaded) are not reported back.
    ///
    /// If the callback returns an error, nothing more is uploaded and nothing
    /// is published: the submit fails with
    /// [`PublishHelperError::UploadedCallback`] as the cause, and the error
    /// carries every receipt so far, the one just reported included.
    pub on_uploaded: Option<&'a UploadedCallback<'a>>,
    /// Called when a ciphertext large enough to travel in chunks has its
    /// upload session on the gateway, before the first chunk is sent. It is
    /// how a caller stores the session, so that a process killed in the middle
    /// of a long upload can continue it, by passing it back as
    /// [`upload_session`](Self::upload_session). It has served its purpose
    /// once [`on_uploaded`](Self::on_uploaded) reports the same `item_id`. Not
    /// called for a ciphertext sent in one request, nor for the session passed
    /// in.
    ///
    /// If the callback returns an error, nothing more is sent: the submit
    /// fails with
    /// [`ResumableUploadErrorKind::SessionCallback`](crate::client::ResumableUploadErrorKind::SessionCallback)
    /// inside the interrupted upload that is its cause, and the error names
    /// the session.
    pub on_upload_session: Option<&'a UploadSessionCallback<'a>>,
}

/// Input to [`submit_passphrase_sealed`].
pub type SubmitPassphraseSealedInput<'a> = SubmitSealedInput<'a, PreparedPassphraseSeal>;

impl<'a, P> SubmitSealedInput<'a, P> {
    /// Construct the input over the prepared seal; every option keeps its
    /// default until set.
    #[must_use]
    pub fn new(prepared: &'a P) -> Self {
        Self {
            prepared,
            signer: None,
            max_usd_micros: None,
            quote: None,
            supersedes: None,
            chunk_bytes: None,
            uploaded: Vec::new(),
            record_bytes: None,
            upload_session: None,
            on_uploaded: None,
            on_upload_session: None,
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

    /// Pass the price preview the user was shown.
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

    /// Publish the record bytes a previous attempt had assembled, as they
    /// are.
    #[must_use]
    pub fn with_record_bytes(mut self, record_bytes: Vec<u8>) -> Self {
        self.record_bytes = Some(record_bytes);
        self
    }

    /// Continue the chunked upload a previous attempt left unfinished.
    #[must_use]
    pub fn with_upload_session(mut self, upload_session: SealedUploadSession) -> Self {
        self.upload_session = Some(upload_session);
        self
    }

    /// Hand each finished upload's receipt to `on_uploaded` as it happens.
    #[must_use]
    pub fn with_on_uploaded(mut self, on_uploaded: &'a UploadedCallback<'a>) -> Self {
        self.on_uploaded = Some(on_uploaded);
        self
    }

    /// Tell `on_upload_session` the session of an upload that travels in
    /// chunks, before its first chunk is sent.
    #[must_use]
    pub fn with_on_upload_session(
        mut self,
        on_upload_session: &'a UploadSessionCallback<'a>,
    ) -> Self {
        self.on_upload_session = Some(on_upload_session);
        self
    }
}

// ---------------------------------------------------------------------------
// The prepared artifact
// ---------------------------------------------------------------------------

/// One prepared item: the sealed form of one plaintext.
#[derive(Clone, PartialEq, Eq)]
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

impl std::fmt::Debug for PreparedSealItem {
    /// The ciphertext is shown as its length: it can be gigabytes, and an
    /// error that carries the seal must stay printable.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreparedSealItem")
            .field("item_id", &self.item_id)
            .field("ciphertext_bytes", &self.ciphertext.len())
            .field("hashes", &self.hashes)
            .field("envelope", &self.envelope)
            .finish()
    }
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
/// in-memory artifact can never drift from its fingerprint, and the items are
/// shared between clones, so handing the artifact to an error costs nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedSeal {
    /// The KEM every item is sealed under.
    kem: SealedKemChoice,
    /// The prepared items, in input order.
    items: Arc<[PreparedSealItem]>,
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

    /// Serialize to the portable `prepared_seal_json_v1` form (canonical:
    /// compact, byte-order-sorted keys, `prepared_sha256` included).
    #[must_use]
    pub fn to_json(&self) -> String {
        let mut document = self.to_document();
        document.prepared_sha256 = Some(self.prepared_sha256.clone());
        document.canonical_json()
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
        let stored = document.prepared_sha256.take();
        let stored = verified_fingerprint(stored, &document.canonical_json())?;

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
            .collect::<Result<Arc<[_]>, _>>()?;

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
// Serialization shared by both documents
// ---------------------------------------------------------------------------

/// A JSON object built member by member. Every caller inserts its members in
/// byte order of their names, which is what makes the output canonical
/// whatever map type the JSON library is built with.
fn json_object<const N: usize>(members: [(&str, Value); N]) -> Value {
    Value::Object(
        members
            .into_iter()
            .map(|(name, value)| (name.to_string(), value))
            .collect(),
    )
}

/// The `hashes` member: algorithm identifier → base64url digest. A `BTreeMap`
/// iterates in byte order of its keys.
fn hashes_value(hashes: &BTreeMap<String, String>) -> Value {
    Value::Object(
        hashes
            .iter()
            .map(|(alg, digest)| (alg.clone(), Value::String(digest.clone())))
            .collect(),
    )
}

/// The fingerprint a parsed document must carry: take the stored one, check
/// its shape, and compare it with the SHA-256 of `canonical_without`, the
/// canonical form of the document without the fingerprint member.
fn verified_fingerprint(
    stored: Option<String>,
    canonical_without: &str,
) -> Result<String, PreparedSealJsonError> {
    let stored = stored
        .ok_or_else(|| PreparedSealJsonError::Invalid("prepared_sha256 is required".to_string()))?;
    if !is_lowercase_hex(&stored, 64) {
        return Err(PreparedSealJsonError::Invalid(
            "prepared_sha256 must be 64 lowercase-hex characters".to_string(),
        ));
    }
    let computed = hex::encode(sha256(canonical_without.as_bytes()));
    if computed != stored {
        return Err(PreparedSealJsonError::FingerprintMismatch { stored, computed });
    }
    Ok(stored)
}

/// The decoded members both kinds of item share.
struct StoredParts {
    ciphertext: Vec<u8>,
    hashes: BTreeMap<String, Vec<u8>>,
}

/// Decode the members both kinds of item share, enforcing their rules: the
/// ciphertext is unpadded base64url, `item_id` is its SHA-256, and every
/// digest in `hashes` is 32 bytes.
fn decode_stored_item(
    item_id: &str,
    ciphertext: &str,
    hashes: &BTreeMap<String, String>,
) -> Result<StoredParts, String> {
    let ciphertext = base64url_decode(ciphertext)
        .ok_or_else(|| "ciphertext is not unpadded base64url".to_string())?;
    if !is_lowercase_hex(item_id, 64) {
        return Err("item_id must be 64 lowercase-hex characters".to_string());
    }
    if item_id != hex::encode(sha256(&ciphertext)) {
        return Err("item_id is not the SHA-256 of the ciphertext".to_string());
    }
    if hashes.is_empty() {
        return Err("hashes must be non-empty".to_string());
    }
    let mut decoded = BTreeMap::new();
    for (alg, digest) in hashes {
        let bytes = base64url_decode(digest)
            .ok_or_else(|| format!("hashes[{alg:?}] is not unpadded base64url"))?;
        if bytes.len() != DIGEST_LENGTH {
            return Err(format!("hashes[{alg:?}] must be {DIGEST_LENGTH} bytes"));
        }
        decoded.insert(alg.clone(), bytes);
    }
    Ok(StoredParts {
        ciphertext,
        hashes: decoded,
    })
}

/// Encode a content-hash map for a document.
fn encode_hashes(hashes: &BTreeMap<String, Vec<u8>>) -> BTreeMap<String, String> {
    hashes
        .iter()
        .map(|(alg, digest)| (alg.clone(), base64url_encode(digest)))
        .collect()
}

// ---------------------------------------------------------------------------
// prepared_seal_json_v1 serialization
// ---------------------------------------------------------------------------

/// The parsed shape of the `prepared_seal_json_v1` document. Deserialization
/// is strict (`deny_unknown_fields`); serialization goes through
/// [`canonical_json`](Self::canonical_json) so key order and whitespace are
/// pinned.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PreparedSealDocument {
    version: String,
    kem: String,
    items: Vec<PreparedItemDocument>,
    #[serde(default)]
    prepared_sha256: Option<String>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PreparedItemDocument {
    item_id: String,
    ciphertext: String,
    hashes: BTreeMap<String, String>,
    envelope: PreparedEnvelopeDocument,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PreparedEnvelopeDocument {
    scheme: u64,
    aead: String,
    kem: String,
    nonce: String,
    slots: Vec<PreparedSlotDocument>,
    slots_mac: String,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PreparedSlotDocument {
    #[serde(default)]
    epk: Option<String>,
    #[serde(default)]
    kem_ct: Option<String>,
    wrap: String,
}

impl PreparedSealDocument {
    /// The canonical serialization: compact JSON with keys in byte order at
    /// every level, and the fingerprint member only when it is set.
    fn canonical_json(&self) -> String {
        let items = Value::Array(self.items.iter().map(|item| item.to_value()).collect());
        let kem = Value::String(self.kem.clone());
        let version = Value::String(self.version.clone());
        match &self.prepared_sha256 {
            Some(fingerprint) => json_object([
                ("items", items),
                ("kem", kem),
                ("prepared_sha256", Value::String(fingerprint.clone())),
                ("version", version),
            ]),
            None => json_object([("items", items), ("kem", kem), ("version", version)]),
        }
        .to_string()
    }
}

impl PreparedItemDocument {
    fn to_value(&self) -> Value {
        let envelope = &self.envelope;
        let slots = envelope
            .slots
            .iter()
            .map(|slot| {
                // A slot carries the one member its KEM uses; the other is
                // absent, never `null`.
                let mut members = serde_json::Map::new();
                if let Some(epk) = &slot.epk {
                    members.insert("epk".to_string(), Value::String(epk.clone()));
                }
                if let Some(kem_ct) = &slot.kem_ct {
                    members.insert("kem_ct".to_string(), Value::String(kem_ct.clone()));
                }
                members.insert("wrap".to_string(), Value::String(slot.wrap.clone()));
                Value::Object(members)
            })
            .collect();
        json_object([
            ("ciphertext", Value::String(self.ciphertext.clone())),
            (
                "envelope",
                json_object([
                    ("aead", Value::String(envelope.aead.clone())),
                    ("kem", Value::String(envelope.kem.clone())),
                    ("nonce", Value::String(envelope.nonce.clone())),
                    ("scheme", Value::from(envelope.scheme)),
                    ("slots", Value::Array(slots)),
                    ("slots_mac", Value::String(envelope.slots_mac.clone())),
                ]),
            ),
            ("hashes", hashes_value(&self.hashes)),
            ("item_id", Value::String(self.item_id.clone())),
        ])
    }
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
        hashes: encode_hashes(&item.hashes),
        envelope: PreparedEnvelopeDocument {
            // Scheme 1 is the only envelope a prepared item can hold: the wrap
            // produces it and the parser refuses any other.
            scheme: 1,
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

    let StoredParts { ciphertext, hashes } =
        decode_stored_item(&item.item_id, &item.ciphertext, &item.hashes).map_err(invalid)?;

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
    // The bounds a fresh seal keeps: a restored one that is above them would
    // be refused only as a record, after its ciphertexts were stored.
    if envelope.slots.len() > MAX_SLOTS {
        return Err(invalid(format!(
            "envelope.slots must hold at most {MAX_SLOTS} slots"
        )));
    }
    let slots = decode_slots(&envelope.slots, kem).map_err(invalid)?;
    if sealed_envelope_length_for(sealed_kem(kem), envelope.slots.len())
        > MAX_DECODED_ENVELOPE_BYTES
    {
        return Err(invalid(format!(
            "envelope must be at most {MAX_DECODED_ENVELOPE_BYTES} bytes of canonical CBOR"
        )));
    }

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
    /// What the gateway charged for storing the ciphertext, in USD
    /// micro-cents, when it said. A retry counts it against the price cap;
    /// without it the storage part of the retry's quote stands in.
    pub charged_usd_micros: Option<u64>,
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

/// The shared prepare path: `rng: None` sources secrets from the OS CSPRNG.
pub(super) fn prepare(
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
            hashes: &hashes,
            recipient_public_keys: &input.recipients,
            kem: sealed_kem(kem),
        };
        let sealed = match rng.as_mut() {
            None => ecies_sealed_poe_wrap(args),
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
        items: items.into(),
        prepared_sha256: String::new(),
    };
    prepared.prepared_sha256 =
        hex::encode(sha256(prepared.to_document().canonical_json().as_bytes()));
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
        file_sizes: prepared
            .items
            .iter()
            .map(|item| item.ciphertext.len() as u64)
            .collect(),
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
    quote(config, input)
}

/// The quote path both kinds of seal share.
fn quote<P: PreparedMaterial>(
    config: &NamespaceConfig<'_>,
    input: &QuotePreparedSealInput<'_, P>,
) -> Result<QuoteResponse, PublishHelperError> {
    if let Some(signer) = input.signer {
        assert_signer(signer)?;
    }
    let quote_input = input
        .prepared
        .quote_input(input.signer.is_some(), input.supersedes.as_deref())?;
    Ok(post_quote(config, &quote_input)?)
}

// ---------------------------------------------------------------------------
// Phase 2 — the submit path both kinds of seal share
// ---------------------------------------------------------------------------

/// One prepared item as storage sees it.
struct StoredItem<'a> {
    item_id: &'a str,
    ciphertext: &'a [u8],
}

/// What the submit path needs of a prepared seal, whichever way its content
/// key reaches the reader.
trait PreparedMaterial {
    /// Every item's identity and ciphertext, in item order.
    fn stored_items(&self) -> Vec<StoredItem<'_>>;

    /// The byte counts the seal is priced against.
    fn quote_input(
        &self,
        signed: bool,
        supersedes: Option<&str>,
    ) -> Result<QuoteInput, SealPrepareError>;

    /// The canonical record bytes over one storage URI per item.
    fn encode_record(
        &self,
        uris: &[String],
        supersedes: Option<&str>,
        signer: Option<&dyn Signer>,
    ) -> Result<Vec<u8>, PublishHelperError>;

    /// The seal as a failed submit hands it back.
    fn to_any(&self) -> AnyPreparedSeal;
}

impl PreparedMaterial for PreparedSeal {
    fn stored_items(&self) -> Vec<StoredItem<'_>> {
        self.items
            .iter()
            .map(|item| StoredItem {
                item_id: &item.item_id,
                ciphertext: &item.ciphertext,
            })
            .collect()
    }

    fn quote_input(
        &self,
        signed: bool,
        supersedes: Option<&str>,
    ) -> Result<QuoteInput, SealPrepareError> {
        Ok(prepared_quote_input(self, signed, supersedes.is_some()))
    }

    fn encode_record(
        &self,
        uris: &[String],
        supersedes: Option<&str>,
        signer: Option<&dyn Signer>,
    ) -> Result<Vec<u8>, PublishHelperError> {
        encode_sealed_record(self, uris, supersedes, signer)
    }

    fn to_any(&self) -> AnyPreparedSeal {
        AnyPreparedSeal::Recipient(self.clone())
    }
}

/// Submit a prepared seal: quote → per item a price-cap check and the upload of
/// its ciphertext (skipping items covered by validated receipts, continuing an
/// unfinished session, handing each new receipt to `on_uploaded`) → quote
/// refresh if an upload outlived the price lock → price-cap check against
/// what was charged → encode (optionally sign), or take the record bytes the
/// caller passed → publish.
///
/// # Errors
///
/// Returns [`SubmitSealedError`], which holds the prepared seal and the work
/// done so far. The retry is this same input with the error's `uploads`,
/// `upload_session` and `record_bytes` added, as
/// [`SubmitSealedInput::uploaded`], [`SubmitSealedInput::upload_session`]
/// and [`SubmitSealedInput::record_bytes`].
pub fn submit_sealed(
    config: &NamespaceConfig<'_>,
    input: &SubmitSealedInput<'_>,
) -> Result<SealedSubmission, Box<SubmitSealedError>> {
    submit(config, input)
}

/// What a submit has to show for itself at the point it fails.
#[derive(Default)]
struct Held {
    uploads: Vec<UploadReceipt>,
    upload_session: Option<SealedUploadSession>,
    record_bytes: Option<Vec<u8>>,
}

/// What every failure of one submit hands back, whatever the step it fails
/// at.
struct Failing<'a, P> {
    prepared: &'a P,
    /// The record bytes the caller passed in to be published.
    given_record_bytes: Option<&'a [u8]>,
    /// The session the caller passed in, for as long as it is still the way
    /// to finish its item: until that item is stored, or the gateway says
    /// the session is gone. Every failure before that hands it back, also
    /// one that happens long before the first upload.
    passed_session: Option<SealedUploadSession>,
}

impl<P: PreparedMaterial> Failing<'_, P> {
    fn with(&self, held: Held, source: PublishHelperError) -> Box<SubmitSealedError> {
        Box::new(SubmitSealedError {
            prepared: Some(self.prepared.to_any()),
            uploads: held.uploads,
            upload_session: self.passed_session.clone().or(held.upload_session),
            record_bytes: held
                .record_bytes
                .or_else(|| self.given_record_bytes.map(<[u8]>::to_vec)),
            source,
        })
    }
}

fn submit<P: PreparedMaterial>(
    config: &NamespaceConfig<'_>,
    input: &SubmitSealedInput<'_, P>,
) -> Result<SealedSubmission, Box<SubmitSealedError>> {
    let prepared = input.prepared;
    let items = prepared.stored_items();
    let mut failing = Failing {
        prepared,
        given_record_bytes: input.record_bytes.as_deref(),
        passed_session: None,
    };
    let receipts_held = |resumed: &BTreeMap<usize, UploadReceipt>| Held {
        uploads: resumed.values().cloned().collect(),
        ..Held::default()
    };

    // Everything that can be checked without the network fails before a
    // quote is requested: the session and the receipts first, so that a
    // fault in the rest still hands them back, then the signer shape, the
    // supersedes format, the price cap, and that record bytes come with a
    // receipt for every item.
    let session = locate_upload_session(&items, input.upload_session.as_ref())
        .map_err(|source| failing.with(Held::default(), source))?;
    if session.is_some() {
        failing.passed_session.clone_from(&input.upload_session);
    }
    let mut resumed = validate_receipts(&items, &input.uploaded)
        .map_err(|source| failing.with(Held::default(), source))?;
    // An item that has its receipt is stored: its session has nothing left
    // to do.
    if session.is_some_and(|(index, _)| resumed.contains_key(&index)) {
        failing.passed_session = None;
    }
    let checked = (|| {
        if let Some(signer) = input.signer {
            assert_signer(signer)?;
        }
        if let Some(supersedes) = input.supersedes.as_deref() {
            parse_supersedes_hex(supersedes)?;
        }
        let cap = price_cap(input.max_usd_micros, input.quote)?;
        let quote_input = match input.record_bytes.as_deref() {
            None => prepared.quote_input(input.signer.is_some(), input.supersedes.as_deref())?,
            Some(record_bytes) => {
                if resumed.len() < items.len() {
                    return Err(PublishHelperError::InvalidUploadReceipt {
                        detail: "record bytes are published as they are, which takes a \
                                 receipt for every item"
                            .to_string(),
                    });
                }
                // Record bytes that already exist are priced by their own
                // length.
                QuoteInput {
                    record_bytes: record_bytes.len() as u64,
                    ..prepared.quote_input(false, None)?
                }
            }
        };
        Ok::<_, PublishHelperError>((cap, quote_input))
    })();
    let (cap, quote_input) =
        checked.map_err(|source| failing.with(receipts_held(&resumed), source))?;

    // A caller-passed preview is consumed only while it is still comfortably
    // inside its TTL; anything else re-quotes so the publish never races the
    // gateway's expiry check. The cap applies to whichever quote is used:
    // before each upload, together with what the uploads so far were charged,
    // and once more before the publish.
    let quote = match input.quote {
        Some(preview) if quote_is_fresh(preview) => preview.clone(),
        _ => post_quote(config, &quote_input)
            .map_err(|source| failing.with(receipts_held(&resumed), source.into()))?,
    };

    let mut uploads: Vec<UploadReceipt> = Vec::with_capacity(items.len());
    for (index, item) in items.iter().enumerate() {
        if let Some(receipt) = resumed.remove(&index) {
            uploads.push(receipt);
            continue;
        }
        // What the uploads before this one were charged may leave no room for
        // the files still to come and the publish. Nothing further is stored
        // for one that cannot happen.
        let files: Vec<FileToStore> = items
            .iter()
            .enumerate()
            .map(|(at, item)| FileToStore {
                bytes: item.ciphertext.len() as u64,
                charged_usd_micros: uploads
                    .get(at)
                    .or_else(|| resumed.get(&at))
                    .and_then(|receipt| receipt.charged_usd_micros),
            })
            .collect();
        let storing = StoringForPublish {
            quote: &quote,
            files: &files,
        };
        if let Err(source) = enforce_max_usd_micros(cap, &storing) {
            uploads.extend(resumed.into_values());
            return Err(failing.with(
                Held {
                    uploads,
                    ..Held::default()
                },
                source,
            ));
        }
        let continued = session
            .filter(|(session_index, _)| *session_index == index)
            .map(|(_, session_id)| session_id);
        let tell_session = input.on_upload_session.map(|on_upload_session| {
            move |session_id: &str| {
                on_upload_session(&SealedUploadSession {
                    item_id: item.item_id.to_string(),
                    session_id: session_id.to_string(),
                })
            }
        });
        let blob = BlobUpload {
            bytes: item.ciphertext,
            chunk_bytes: input.chunk_bytes,
            resume_session_id: continued,
            // An item's id is the digest of its ciphertext, so a session that
            // was opened for other bytes is refused before it is touched.
            expected_sha256: Some(item.item_id),
            on_session_created: tell_session
                .as_ref()
                .map(|callback| callback as &SessionCallback<'_>),
        };
        let outcome = upload_blob(config, &blob);
        // What became of the passed-in session is now what its upload says.
        if continued.is_some() {
            failing.passed_session = None;
        }
        match outcome {
            Ok(stored) => {
                let receipt = UploadReceipt {
                    item_id: item.item_id.to_string(),
                    uri: stored.uri,
                    ciphertext_sha256: sha256(item.ciphertext),
                    bytes: item.ciphertext.len() as u64,
                    charged_usd_micros: stored.charged_usd_micros,
                };
                // The caller records the receipt before anything else is
                // spent. If it cannot, going on would only add paid work that
                // nothing has a record of.
                let recorded = input
                    .on_uploaded
                    .map_or(Ok(()), |on_uploaded| on_uploaded(&receipt));
                uploads.push(receipt);
                if let Err(error) = recorded {
                    uploads.extend(resumed.into_values());
                    return Err(failing.with(
                        Held {
                            uploads,
                            ..Held::default()
                        },
                        PublishHelperError::UploadedCallback(error),
                    ));
                }
            }
            Err(error) => {
                let upload_session =
                    error
                        .resumable_session()
                        .map(|session_id| SealedUploadSession {
                            item_id: item.item_id.to_string(),
                            session_id: session_id.to_string(),
                        });
                // Receipts for later items were validated but not yet folded
                // into the ordered list; hand back every completed upload.
                uploads.extend(resumed.into_values());
                return Err(failing.with(
                    Held {
                        uploads,
                        upload_session,
                        record_bytes: None,
                    },
                    error.into(),
                ));
            }
        }
    }
    let uploads_held = |uploads: &[UploadReceipt]| Held {
        uploads: uploads.to_vec(),
        ..Held::default()
    };

    // A large upload can outlive the price lock; publish only against a live
    // one, and only when storage plus the publish stay under the cap.
    let charges: Vec<Option<u64>> = uploads
        .iter()
        .map(|receipt| receipt.charged_usd_micros)
        .collect();
    let quote = quote_to_publish_with(config, quote, &quote_input, cap, &charges)
        .map_err(|source| failing.with(uploads_held(&uploads), source))?;

    let uris: Vec<String> = uploads.iter().map(|r| r.uri.clone()).collect();
    // Bytes that were assembled before are published as they are. Assembling
    // them again could give other bytes (a signer need not sign the same way
    // twice), and with them a second record.
    let record_bytes = match input.record_bytes.as_deref() {
        Some(record_bytes) => record_bytes.to_vec(),
        None => prepared
            .encode_record(&uris, input.supersedes.as_deref(), input.signer)
            .map_err(|source| failing.with(uploads_held(&uploads), source))?,
    };
    let response = match post_publish(config, &record_bytes, &quote.quote_id, None) {
        Ok(response) => response,
        Err(source) => {
            return Err(failing.with(
                Held {
                    uploads,
                    upload_session: None,
                    record_bytes: Some(record_bytes),
                },
                source.into(),
            ));
        }
    };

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
    items: &[StoredItem<'_>],
    uploaded: &[UploadReceipt],
) -> Result<BTreeMap<usize, UploadReceipt>, PublishHelperError> {
    let mut by_index = BTreeMap::new();
    for receipt in uploaded {
        let invalid = |detail: String| PublishHelperError::InvalidUploadReceipt { detail };
        let Some((index, item)) = items
            .iter()
            .enumerate()
            .find(|(_, item)| item.item_id == receipt.item_id)
        else {
            return Err(invalid(format!(
                "item_id {} does not belong to the prepared seal",
                receipt.item_id
            )));
        };
        if receipt.ciphertext_sha256 != sha256(item.ciphertext) {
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

/// Find the item an unfinished upload session belongs to. A session for an
/// item the prepared seal does not contain is refused for the same reason a
/// foreign receipt is: continuing it would store bytes this record never
/// references.
fn locate_upload_session<'s>(
    items: &[StoredItem<'_>],
    session: Option<&'s SealedUploadSession>,
) -> Result<Option<(usize, &'s str)>, PublishHelperError> {
    let Some(session) = session else {
        return Ok(None);
    };
    let invalid = |detail: String| PublishHelperError::InvalidUploadReceipt { detail };
    let Some(index) = items
        .iter()
        .position(|item| item.item_id == session.item_id)
    else {
        return Err(invalid(format!(
            "upload session names item_id {}, which does not belong to the prepared seal",
            session.item_id
        )));
    };
    if session.session_id.is_empty() {
        return Err(invalid(format!(
            "upload session for {} carries no session id",
            session.item_id
        )));
    }
    Ok(Some((index, &session.session_id)))
}

/// The error of a one-shot call whose input could not be sealed: nothing was
/// prepared and nothing was sent.
fn prepare_failed(source: SealPrepareError) -> Box<SubmitSealedError> {
    Box::new(SubmitSealedError {
        prepared: None,
        uploads: Vec::new(),
        upload_session: None,
        record_bytes: None,
        source: source.into(),
    })
}

// ---------------------------------------------------------------------------
// One-shot wrapper
// ---------------------------------------------------------------------------

/// The submit a one-shot call goes on with when it retries a failed call:
/// over the seal that call made, with everything it had stored. `None` when
/// this is the first try, or when the earlier call failed before it had
/// sealed.
///
/// A seal of the other kind cannot be this call's, and is refused with
/// everything the error held still attached.
fn continued_submit<'r, P>(
    retry: Option<&'r SubmitSealedError>,
    own: fn(&'r AnyPreparedSeal) -> Option<&'r P>,
) -> Result<Option<SubmitSealedInput<'r, P>>, Box<SubmitSealedError>> {
    let Some(retry) = retry else {
        return Ok(None);
    };
    let Some(sealed) = retry.prepared.as_ref() else {
        return Ok(None);
    };
    let Some(prepared) = own(sealed) else {
        return Err(Box::new(SubmitSealedError {
            prepared: Some(sealed.clone()),
            uploads: retry.uploads.clone(),
            upload_session: retry.upload_session.clone(),
            record_bytes: retry.record_bytes.clone(),
            source: PublishError::InvalidRetry.into(),
        }));
    };
    let mut input = SubmitSealedInput::new(prepared);
    input.uploaded.clone_from(&retry.uploads);
    input.upload_session.clone_from(&retry.upload_session);
    input.record_bytes.clone_from(&retry.record_bytes);
    Ok(Some(input))
}

/// One-shot sealed publish: [`seal_prepare`] followed by [`submit_sealed`].
///
/// The prepared seal exists only inside this call, so a failed call hands it
/// back in the error, and the retry is the same call with that error added
/// ([`PublishSealedInput::retry`]):
///
/// ```no_run
/// # use cardanowall::client::{Label309Client, PublishSealedInput, SealedSubmission, SubmitSealedError};
/// # fn run(
/// #     client: &Label309Client,
/// #     mut input: PublishSealedInput<'_>,
/// # ) -> Result<SealedSubmission, Box<SubmitSealedError>> {
/// let submission = match client.poe().publish_sealed(&input) {
///     Ok(submission) => submission,
///     Err(error) => {
///         input.retry = Some(error);
///         client.poe().publish_sealed(&input)?
///     }
/// };
/// # Ok(submission)
/// # }
/// ```
///
/// Calling it again without `retry` would seal anew and pay for the storage
/// of a second ciphertext.
///
/// # Errors
///
/// Returns [`SubmitSealedError`]; see [`submit_sealed`].
pub fn publish_sealed(
    config: &NamespaceConfig<'_>,
    input: &PublishSealedInput<'_>,
) -> Result<SealedSubmission, Box<SubmitSealedError>> {
    let sealed;
    let earlier = continued_submit(input.retry.as_deref(), AnyPreparedSeal::as_recipient)?;
    let mut submit_input = match earlier {
        Some(continued) => continued,
        None => {
            let mut prepare_input =
                SealPrepareInput::new(input.items.clone(), input.recipients.clone());
            prepare_input.kem = input.kem;
            prepare_input.hash_algs = input.hash_algs.clone();
            sealed = seal_prepare(&prepare_input).map_err(prepare_failed)?;
            SubmitSealedInput::new(&sealed)
        }
    };
    submit_input.signer = input.signer;
    submit_input.max_usd_micros = input.max_usd_micros;
    submit_input.supersedes = input.supersedes.clone();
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
// preview, and an online [`submit_passphrase_sealed`] — and the two share one
// submit path, so a caller prepares, persists and publishes a
// passphrase-sealed record the same way it does a recipient-sealed one.

/// The 16-byte Argon2id salt drawn per passphrase envelope — the registry
/// floor, and the product default. A fresh salt per envelope is the sole
/// cross-record separator for a reused passphrase.
const PASSPHRASE_SALT_BYTES: usize = 16;
/// The 24-byte content nonce drawn per passphrase envelope.
const PASSPHRASE_NONCE_BYTES: usize = 24;

/// The Argon2id cost parameters a passphrase seal is built under: the
/// parameters of the crypto layer, whose default is the producer default
/// (`m = 65536` KiB, `t = 3`, `p = 4`).
pub type PassphraseKdfParams = PassphraseParams;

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
#[derive(Clone, PartialEq, Eq)]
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

impl std::fmt::Debug for PreparedPassphraseItem {
    /// The ciphertext is shown as its length: it can be gigabytes, and an
    /// error that carries the seal must stay printable.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreparedPassphraseItem")
            .field("item_id", &self.item_id)
            .field("ciphertext_bytes", &self.ciphertext.len())
            .field("hashes", &self.hashes)
            .field("salt", &self.salt)
            .field("nonce", &self.nonce)
            .field("params", &self.params)
            .finish()
    }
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
///
/// Serializable via the versioned portable `prepared_passphrase_seal_json_v1`
/// format ([`to_json`](Self::to_json) / [`from_json`](Self::from_json)); see
/// the module docs for the format's rules. The document holds no secret: the
/// passphrase is not part of the artifact. The items are shared between
/// clones, so handing the artifact to an error costs nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedPassphraseSeal {
    /// The prepared items, in input order.
    items: Arc<[PreparedPassphraseItem]>,
    /// Lowercase-hex SHA-256 fingerprint of the canonical serialized form.
    prepared_sha256: String,
}

impl PreparedPassphraseSeal {
    /// The prepared items, in input order.
    #[must_use]
    pub fn items(&self) -> &[PreparedPassphraseItem] {
        &self.items
    }

    /// The lowercase-hex SHA-256 fingerprint of the canonical serialized form
    /// (with the fingerprint member itself omitted). It covers every item's
    /// ciphertext, hashes, salt, nonce and cost parameters.
    #[must_use]
    pub fn prepared_sha256(&self) -> &str {
        &self.prepared_sha256
    }

    /// Serialize to the portable `prepared_passphrase_seal_json_v1` form
    /// (canonical: compact, byte-order-sorted keys, `prepared_sha256`
    /// included).
    #[must_use]
    pub fn to_json(&self) -> String {
        let mut document = passphrase_document(&self.items);
        document.prepared_sha256 = Some(self.prepared_sha256.clone());
        document.canonical_json()
    }

    /// Parse and verify a portable `prepared_passphrase_seal_json_v1`
    /// document.
    ///
    /// As strict as [`PreparedSeal::from_json`], with the same errors: unknown
    /// members are refused, the stored `prepared_sha256` is recomputed and
    /// must match, every structural rule is re-validated (component lengths,
    /// `item_id` = SHA-256 of the ciphertext, the seal's AEAD and KDF, cost
    /// parameters within the sealing limits, a ciphertext long enough to hold
    /// a key commitment and one authentication tag), and only the canonical
    /// serialization is accepted.
    ///
    /// # Errors
    ///
    /// Returns [`PreparedSealJsonError`] on malformed JSON, an unsupported
    /// version, a structural violation, a fingerprint mismatch, or input that
    /// is not the canonical serialization.
    pub fn from_json(json: &str) -> Result<Self, PreparedSealJsonError> {
        let mut document: PreparedPassphraseSealDocument =
            serde_json::from_str(json).map_err(|e| PreparedSealJsonError::Parse(e.to_string()))?;
        if document.version != PREPARED_PASSPHRASE_SEAL_JSON_VERSION {
            return Err(PreparedSealJsonError::UnsupportedVersion(document.version));
        }
        let stored = document.prepared_sha256.take();
        let stored = verified_fingerprint(stored, &document.canonical_json())?;

        if document.items.is_empty() {
            return Err(PreparedSealJsonError::Invalid(
                "items must be non-empty".to_string(),
            ));
        }
        let items = document
            .items
            .iter()
            .enumerate()
            .map(|(index, item)| decode_passphrase_item(index, item))
            .collect::<Result<Arc<[_]>, _>>()?;
        let reconstructed = Self {
            items,
            prepared_sha256: stored,
        };

        // Only the canonical serialization is accepted, for the reason given
        // in `PreparedSeal::from_json`: one artifact, one verdict in every SDK.
        if json != reconstructed.to_json() {
            return Err(PreparedSealJsonError::NonCanonical);
        }
        Ok(reconstructed)
    }
}

// ---------------------------------------------------------------------------
// prepared_passphrase_seal_json_v1 serialization
// ---------------------------------------------------------------------------

/// The parsed shape of the `prepared_passphrase_seal_json_v1` document,
/// strict like its recipient twin.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PreparedPassphraseSealDocument {
    version: String,
    items: Vec<PreparedPassphraseItemDocument>,
    #[serde(default)]
    prepared_sha256: Option<String>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PreparedPassphraseItemDocument {
    item_id: String,
    ciphertext: String,
    hashes: BTreeMap<String, String>,
    envelope: PassphraseEnvelopeDocument,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PassphraseEnvelopeDocument {
    scheme: u64,
    aead: String,
    nonce: String,
    passphrase: PassphraseBlockDocument,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PassphraseBlockDocument {
    alg: String,
    params: PassphraseParamsDocument,
    salt: String,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PassphraseParamsDocument {
    m: u64,
    t: u64,
    p: u64,
}

impl PreparedPassphraseSealDocument {
    /// The canonical serialization: compact JSON with keys in byte order at
    /// every level, and the fingerprint member only when it is set.
    fn canonical_json(&self) -> String {
        let items = Value::Array(self.items.iter().map(|item| item.to_value()).collect());
        let version = Value::String(self.version.clone());
        match &self.prepared_sha256 {
            Some(fingerprint) => json_object([
                ("items", items),
                ("prepared_sha256", Value::String(fingerprint.clone())),
                ("version", version),
            ]),
            None => json_object([("items", items), ("version", version)]),
        }
        .to_string()
    }
}

impl PreparedPassphraseItemDocument {
    fn to_value(&self) -> Value {
        let envelope = &self.envelope;
        let block = &envelope.passphrase;
        json_object([
            ("ciphertext", Value::String(self.ciphertext.clone())),
            (
                "envelope",
                json_object([
                    ("aead", Value::String(envelope.aead.clone())),
                    ("nonce", Value::String(envelope.nonce.clone())),
                    (
                        "passphrase",
                        json_object([
                            ("alg", Value::String(block.alg.clone())),
                            (
                                "params",
                                json_object([
                                    ("m", Value::from(block.params.m)),
                                    ("p", Value::from(block.params.p)),
                                    ("t", Value::from(block.params.t)),
                                ]),
                            ),
                            ("salt", Value::String(block.salt.clone())),
                        ]),
                    ),
                    ("scheme", Value::from(envelope.scheme)),
                ]),
            ),
            ("hashes", hashes_value(&self.hashes)),
            ("item_id", Value::String(self.item_id.clone())),
        ])
    }
}

/// Lower prepared passphrase items to their serialization document, without
/// the fingerprint member (the form the fingerprint is computed over).
fn passphrase_document(items: &[PreparedPassphraseItem]) -> PreparedPassphraseSealDocument {
    PreparedPassphraseSealDocument {
        version: PREPARED_PASSPHRASE_SEAL_JSON_VERSION.to_string(),
        items: items
            .iter()
            .map(|item| PreparedPassphraseItemDocument {
                item_id: item.item_id.clone(),
                ciphertext: base64url_encode(&item.ciphertext),
                hashes: encode_hashes(&item.hashes),
                envelope: PassphraseEnvelopeDocument {
                    scheme: 1,
                    aead: AEAD_CHACHA20_POLY1305_STREAM64K.to_string(),
                    nonce: base64url_encode(&item.nonce),
                    passphrase: PassphraseBlockDocument {
                        alg: PASSPHRASE_KDF_ARGON2ID.to_string(),
                        params: PassphraseParamsDocument {
                            m: item.params.m,
                            t: item.params.t,
                            p: item.params.p,
                        },
                        salt: base64url_encode(&item.salt),
                    },
                },
            })
            .collect(),
        prepared_sha256: None,
    }
}

/// Decode and structurally validate one serialized passphrase item.
fn decode_passphrase_item(
    index: usize,
    item: &PreparedPassphraseItemDocument,
) -> Result<PreparedPassphraseItem, PreparedSealJsonError> {
    let invalid =
        |detail: String| PreparedSealJsonError::Invalid(format!("items[{index}]: {detail}"));

    let StoredParts { ciphertext, hashes } =
        decode_stored_item(&item.item_id, &item.ciphertext, &item.hashes).map_err(invalid)?;
    if ciphertext.len() < MIN_PASSPHRASE_BLOB_LENGTH {
        return Err(invalid(format!(
            "ciphertext must be at least {MIN_PASSPHRASE_BLOB_LENGTH} bytes (a key commitment and one authentication tag)"
        )));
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
    let nonce = base64url_decode(&envelope.nonce)
        .filter(|b| b.len() == PASSPHRASE_NONCE_BYTES)
        .ok_or_else(|| {
            invalid(format!(
                "envelope.nonce must be {PASSPHRASE_NONCE_BYTES} bytes of unpadded base64url"
            ))
        })?;
    let block = &envelope.passphrase;
    if block.alg != PASSPHRASE_KDF_ARGON2ID {
        return Err(invalid(format!(
            "envelope.passphrase.alg must be {PASSPHRASE_KDF_ARGON2ID:?}"
        )));
    }
    let salt = base64url_decode(&block.salt)
        .filter(|b| b.len() == PASSPHRASE_SALT_BYTES)
        .ok_or_else(|| {
            invalid(format!(
                "envelope.passphrase.salt must be {PASSPHRASE_SALT_BYTES} bytes of unpadded base64url"
            ))
        })?;
    // The bounds a seal is made under, floors and reference ceiling alike, in
    // the one function sealing uses. A stored seal above the ceiling would
    // have its ciphertexts uploaded and paid for before the record encoder
    // refused the record, so it is refused here, when it is read.
    let params = PassphraseKdfParams {
        m: block.params.m,
        t: block.params.t,
        p: block.params.p,
    };
    assert_sealable_params(params)
        .map_err(|e| invalid(format!("envelope.passphrase.params: {e}")))?;

    Ok(PreparedPassphraseItem {
        item_id: item.item_id.clone(),
        ciphertext,
        hashes,
        salt,
        nonce,
        params,
    })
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
    /// Refuse to publish when the price exceeds this many USD micro-cents;
    /// see [`SubmitSealedInput::max_usd_micros`] for what is compared.
    pub max_usd_micros: Option<u64>,
    /// The 64-hex transaction hash of the record this one supersedes.
    pub supersedes: Option<String>,
    /// The intended chunk size in bytes for the ciphertext uploads.
    pub chunk_bytes: Option<u64>,
    /// The error an earlier call with this same input failed with; see
    /// [`PublishSealedInput::retry`].
    pub retry: Option<Box<SubmitSealedError>>,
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
            chunk_bytes: None,
            retry: None,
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

    /// Set the intended upload chunk size in bytes.
    #[must_use]
    pub fn with_chunk_bytes(mut self, chunk_bytes: u64) -> Self {
        self.chunk_bytes = Some(chunk_bytes);
        self
    }

    /// Go on from where an earlier call with this same input failed.
    #[must_use]
    pub fn with_retry(mut self, retry: Box<SubmitSealedError>) -> Self {
        self.retry = Some(retry);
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

/// The shared passphrase-prepare path: `rng: None` lets the crypto layer draw
/// each salt and nonce from the OS CSPRNG.
pub(super) fn prepare_passphrase(
    input: &PassphraseSealPrepareInput<'_>,
    mut rng: Option<RandomSource<'_>>,
) -> Result<PreparedPassphraseSeal, SealPrepareError> {
    if input.items.is_empty() {
        return Err(SealPrepareError::NoItems);
    }
    let hash_algs = resolve_hash_algs(None, &input.hash_algs);

    let mut items = Vec::with_capacity(input.items.len());
    for item in &input.items {
        // Every digest is bound into the in-ciphertext key commitment, so the
        // envelope commits to exactly the `hashes` map this record will carry.
        let hashes: BTreeMap<String, Vec<u8>> = hash_algs
            .iter()
            .map(|alg| (alg.as_str().to_string(), hash_content(item.content, *alg)))
            .collect();
        let args = PassphraseSealArgs {
            plaintext: item.content,
            hashes: &hashes,
            passphrase: &input.passphrase,
            params: Some(input.params),
        };
        let sealed = match rng.as_mut() {
            None => passphrase_sealed_poe_seal(args),
            Some(rng) => {
                let mut salt = [0u8; PASSPHRASE_SALT_BYTES];
                let mut nonce = [0u8; PASSPHRASE_NONCE_BYTES];
                (**rng)(&mut salt);
                (**rng)(&mut nonce);
                passphrase_sealed_poe_seal_deterministic(
                    args,
                    FixedPassphraseSecrets {
                        salt: &salt,
                        nonce: &nonce,
                    },
                )
            }
        }
        .map_err(|e| SealPrepareError::Crypto(e.to_string()))?;
        items.push(PreparedPassphraseItem {
            item_id: hex::encode(sha256(&sealed.blob)),
            ciphertext: sealed.blob,
            hashes,
            salt: sealed.envelope.passphrase.salt,
            nonce: sealed.envelope.nonce,
            params: sealed.envelope.passphrase.params,
        });
    }

    let prepared_sha256 = hex::encode(sha256(
        passphrase_document(&items).canonical_json().as_bytes(),
    ));
    Ok(PreparedPassphraseSeal {
        items: items.into(),
        prepared_sha256,
    })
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
/// assemble the record over fixed-width `ar://` URI placeholders (plus a
/// fixed-width path-1 signature placeholder when signed) and canonically
/// encode it. A real `ar://` URI and a real path-1 COSE_Sign1 are both
/// fixed-width, so the measured length is the exact published `record_bytes`.
///
/// Measuring is not publishing: the placeholders are no real URI and no real
/// signature, so the bytes go through the canonical CBOR encoder alone, not
/// through the record encoder that refuses what a verifier would reject.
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
    let record_bytes = encode_canonical_cbor(&record.to_cbor())
        .map(|bytes| bytes.len() as u64)
        .map_err(|e| SealPrepareError::Crypto(e.to_string()))?;
    Ok(QuoteInput {
        record_bytes,
        recipient_count: 0,
        file_sizes: prepared
            .items
            .iter()
            .map(|item| item.ciphertext.len() as u64)
            .collect(),
    })
}

impl PreparedMaterial for PreparedPassphraseSeal {
    fn stored_items(&self) -> Vec<StoredItem<'_>> {
        self.items
            .iter()
            .map(|item| StoredItem {
                item_id: &item.item_id,
                ciphertext: &item.ciphertext,
            })
            .collect()
    }

    fn quote_input(
        &self,
        signed: bool,
        supersedes: Option<&str>,
    ) -> Result<QuoteInput, SealPrepareError> {
        passphrase_quote_input(self, signed, supersedes)
    }

    fn encode_record(
        &self,
        uris: &[String],
        supersedes: Option<&str>,
        signer: Option<&dyn Signer>,
    ) -> Result<Vec<u8>, PublishHelperError> {
        encode_passphrase_sealed_record(self, uris, supersedes, signer)
    }

    fn to_any(&self) -> AnyPreparedSeal {
        AnyPreparedSeal::Passphrase(self.clone())
    }
}

// ---------------------------------------------------------------------------
// Quoting, phase 2 and the one-shot wrapper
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
    quote(config, input)
}

/// Submit a prepared passphrase seal, exactly as [`submit_sealed`] submits a
/// recipient one: quote → price-cap check → per-item ciphertext upload
/// (skipping items covered by validated receipts, continuing an unfinished
/// session) → quote refresh if an upload outlived the price lock → price-cap
/// check against what was charged → encode (optionally sign), or take the
/// record bytes the caller passed → publish.
///
/// # Errors
///
/// Returns [`SubmitSealedError`], which holds the prepared seal and the work
/// done so far; see [`submit_sealed`] for the retry.
pub fn submit_passphrase_sealed(
    config: &NamespaceConfig<'_>,
    input: &SubmitPassphraseSealedInput<'_>,
) -> Result<SealedSubmission, Box<SubmitSealedError>> {
    submit(config, input)
}

/// One-shot passphrase publish: [`passphrase_seal_prepare`] followed by
/// [`submit_passphrase_sealed`].
///
/// As with [`publish_sealed`], a failed call hands the prepared seal back in
/// the error, and the retry is the same input with that error put into
/// [`retry`](PublishPassphraseSealedInput::retry), so nothing is sealed,
/// stored or published twice. Calling it again without `retry` would seal
/// anew and pay to store a second ciphertext.
///
/// # Errors
///
/// Returns [`SubmitSealedError`]; see [`submit_passphrase_sealed`].
pub fn publish_passphrase_sealed(
    config: &NamespaceConfig<'_>,
    input: &PublishPassphraseSealedInput<'_>,
) -> Result<SealedSubmission, Box<SubmitSealedError>> {
    let sealed;
    let earlier = continued_submit(input.retry.as_deref(), AnyPreparedSeal::as_passphrase)?;
    let mut submit_input = match earlier {
        Some(continued) => continued,
        None => {
            let mut prepare_input =
                PassphraseSealPrepareInput::new(input.items.clone(), input.passphrase.clone());
            prepare_input.hash_algs = input.hash_algs.clone();
            prepare_input.params = input.params;
            sealed = passphrase_seal_prepare(&prepare_input).map_err(prepare_failed)?;
            SubmitPassphraseSealedInput::new(&sealed)
        }
    };
    submit_input.signer = input.signer;
    submit_input.max_usd_micros = input.max_usd_micros;
    submit_input.supersedes = input.supersedes.clone();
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
