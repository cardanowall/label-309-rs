//! Sealed-PoE wire-shape and input-validation error taxonomy.
//!
//! These are the typed failures the wrap, unwrap, trial-decrypt, and
//! passphrase seal/open paths raise *before* (and around) the cryptographic
//! core: a bad recipient-key length, an unsupported algorithm identifier, a
//! slot field that is the wrong size. They map one-to-one onto the
//! `EciesSealedPoeError` codes the TypeScript and Python SDKs raise, so
//! cross-implementation tests can assert the exact same `code` string. Codes
//! that name a condition the wire-format registry also names reuse the
//! registry string verbatim; conditions with no wire counterpart (RNG
//! failures, raw input length errors) carry construction-only names.
//!
//! A failed *decryption* (wrong recipient key, a tampered MAC, a tampered
//! ciphertext, a wrong passphrase, content that is not the one the item's
//! hashes name) is NOT one of these errors: it is a
//! [`SealedOpenFailureReason`], returned as a non-match by the buffered openers
//! and carried by a [`SealedStreamError`] from the streaming ones. The codes
//! below are reserved for malformed input and unsupported-algorithm conditions
//! the caller can fix.

use std::io;

use thiserror::Error;

/// A sealed-PoE input-validation or wire-shape failure.
///
/// The `code()` accessor yields the stable SCREAMING_SNAKE_CASE string shared
/// with the reference SDKs; the `Display` form adds a human-readable message.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{code}: {message}")]
pub struct EciesSealedPoeError {
    /// The stable error code, identical across the TypeScript, Python, and Rust
    /// SDKs.
    pub code: EciesSealedPoeErrorCode,
    /// A human-readable description of the specific failure.
    pub message: String,
    /// For [`EciesSealedPoeErrorCode::InvalidRecipientKey`]: the position of the
    /// key in the list it came in.
    pub index: Option<usize>,
}

impl EciesSealedPoeError {
    /// Construct an error with the given code and message.
    pub(crate) fn new(code: EciesSealedPoeErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            index: None,
        }
    }

    /// An `INVALID_RECIPIENT_KEY` naming the position of the refused key.
    pub(crate) fn invalid_recipient_key(index: usize, message: impl Into<String>) -> Self {
        Self {
            code: EciesSealedPoeErrorCode::InvalidRecipientKey,
            message: message.into(),
            index: Some(index),
        }
    }

    /// The stable code string for this error.
    #[must_use]
    pub fn code(&self) -> &'static str {
        self.code.as_str()
    }
}

/// The closed set of sealed-PoE error codes.
///
/// Every variant but [`RngUnavailable`](Self::RngUnavailable) corresponds to a
/// named code in the TypeScript and Python `EciesSealedPoeErrorCode` union.
/// The verdicts of an open that depend on keys or content are deliberately
/// absent: they are a [`SealedOpenFailureReason`], not an error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EciesSealedPoeErrorCode {
    /// The recipient/slot count was zero; at least one recipient is required.
    EncSlotsEmpty,
    /// The `slots_mac` was present but not exactly 32 bytes.
    EncSlotsMacInvalidLength,
    /// A classical slot's `epk` was not exactly 32 bytes.
    KemEpkLengthMismatch,
    /// A hybrid slot's `kem_ct` was not exactly the 1120-byte X-Wing
    /// ciphertext.
    KemCtLengthMismatch,
    /// The content-encryption key was not exactly 32 bytes.
    InvalidCekLength,
    /// The envelope nonce was not exactly 24 bytes.
    NonceLengthMismatch,
    /// A supplied ephemeral secret / `eseed` was the wrong length.
    InvalidEphemeralSecretLength,
    /// The count of supplied ephemeral secrets / `eseed`s did not match the
    /// recipient count, or an override was supplied for the wrong KEM.
    EphemeralSecretsCountMismatch,
    /// The envelope `scheme` was not the supported value `1`.
    UnsupportedEnvelopeScheme,
    /// The envelope `aead` was not `chacha20-poly1305-stream64k`.
    UnsupportedAeadAlg,
    /// The envelope `kem` was not `x25519` or `mlkem768x25519`.
    UnsupportedKemAlg,
    /// A recipient key was unusable: a public key refused at seal time (a wrong
    /// length for the KEM, a small-order X25519 point, an ML-KEM modulus
    /// failure), a secret key of the wrong length at open time, or an empty
    /// list of secret keys. The error's `index` names the key when one key of a
    /// list is at fault.
    InvalidRecipientKey,
    /// A per-slot `wrap` field was not exactly 48 bytes.
    WrapLengthMismatch,
    /// Two slots carry identical per-slot KEM material (a duplicate `epk` for
    /// x25519, or a duplicate `kem_ct` for the hybrid path). The zero-nonce
    /// per-slot wrap is sound only under per-slot KEK uniqueness; repeated KEM
    /// material derives the same KEK and so repeats the (KEK, nonce) pair.
    /// Rejected on both the producer side (before committing to the wire) and
    /// the verifier side (before any decapsulation).
    EncSlotsDuplicateKemMaterial,
    /// The envelope carried more than `MAX_SLOTS` slots. A resource bound a
    /// public parser enforces before any KEM/AEAD primitive, so a malformed
    /// record cannot drive unbounded per-slot work.
    EncSlotsTooMany,
    /// The decoded envelope's aggregate byte size exceeded
    /// `MAX_DECODED_ENVELOPE_BYTES`. A resource backstop enforced before any
    /// KEM/AEAD primitive.
    EncEnvelopeTooLarge,
    /// An `enc`-bearing item's `hashes` map was empty. The construction binds
    /// the ciphertext to the plaintext only through the item's content-hash
    /// claim, so there must be at least one entry to bind.
    EncRequiresContentHash,
    /// The item's `hashes` map names an algorithm outside the content-hash
    /// registry. Sealed content is checked against every entry, so an entry
    /// that cannot be recomputed is refused instead of skipped.
    UnsupportedHashAlg,
    /// A digest in the item's `hashes` map is not the length its algorithm
    /// produces.
    HashDigestLengthMismatch,
    /// The plaintext handed to a seal is not the one the item's `hashes` name.
    /// Refused before the ciphertext is complete: a record sealed over other
    /// content would never open for its recipients.
    ContentHashMismatch,
    /// The passphrase KDF identifier was not `argon2id` (the sole registered
    /// passphrase KDF).
    EncPassphraseAlgUnsupported,
    /// The passphrase salt was shorter than 16 bytes.
    EncPassphraseSaltTooShort,
    /// The passphrase salt was longer than 64 bytes.
    EncPassphraseSaltTooLong,
    /// The Argon2id parameters were below the registry floors (`m >= 65536`
    /// KiB, `t >= 3`, `p >= 1`). Enforced at both seal and open, before any
    /// KDF work, so a below-floor passphrase envelope is categorically
    /// outside the construction.
    EncPassphraseArgon2ParamsTooLow,
    /// The Argon2id parameters exceed the ceiling in force: the reference
    /// ceiling when sealing, the caller's limits (the reference ceiling by
    /// default) when opening. Refused before any KDF work, so a record cannot
    /// make its reader allocate without bound.
    EncPassphraseParamsExceedPolicy,
    /// An Argon2id parameter, or a limit given to an open, was outside
    /// `1..2^32-1` (a raw caller-input error with no wire counterpart).
    InvalidPassphraseParams,
    /// The supplied passphrase normalized to the empty string under the
    /// pinned normalization profile — a whitespace-only or otherwise vacuous
    /// passphrase, which would key the record to a CEK any party can derive.
    EncPassphraseEmpty,
    /// The supplied passphrase contains a code point that Unicode 16.0 leaves
    /// unassigned, refused before any normalization step runs: normalization
    /// of an unassigned code point is not stable across Unicode versions, so
    /// accepting one could silently change the derived key later.
    EncPassphraseUnnormalizable,
    /// The raw passphrase exceeded `MAX_PASSPHRASE_INPUT_BYTES` UTF-8 bytes,
    /// rejected before any normalization or KDF work (a pre-KDF
    /// denial-of-service bound on caller input; no wire counterpart).
    PassphraseInputTooLong,
    /// The passphrase KDF (Argon2id) rejected its inputs at runtime — a
    /// derivation failure distinct from structural parameter checks.
    KdfDerivationFailed,
    /// The operating-system CSPRNG could not be read while drawing the CEK,
    /// content nonce, or per-recipient ephemeral material for a secure wrap.
    /// This is reported, never panicked: a wrap with no entropy must fail
    /// loudly rather than emit a zeroed (globally known) content key.
    ///
    /// This code has no counterpart in the TypeScript / Python SDKs, whose
    /// host runtimes expose an infallible CSPRNG.
    RngUnavailable,
}

impl EciesSealedPoeErrorCode {
    /// The stable wire string for this code.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EncSlotsEmpty => "ENC_SLOTS_EMPTY",
            Self::EncSlotsMacInvalidLength => "ENC_SLOTS_MAC_INVALID_LENGTH",
            Self::KemEpkLengthMismatch => "KEM_EPK_LENGTH_MISMATCH",
            Self::KemCtLengthMismatch => "KEM_CT_LENGTH_MISMATCH",
            Self::InvalidCekLength => "INVALID_CEK_LENGTH",
            Self::NonceLengthMismatch => "NONCE_LENGTH_MISMATCH",
            Self::InvalidEphemeralSecretLength => "INVALID_EPHEMERAL_SECRET_LENGTH",
            Self::EphemeralSecretsCountMismatch => "EPHEMERAL_SECRETS_COUNT_MISMATCH",
            Self::UnsupportedEnvelopeScheme => "UNSUPPORTED_ENVELOPE_SCHEME",
            Self::UnsupportedAeadAlg => "UNSUPPORTED_AEAD_ALG",
            Self::UnsupportedKemAlg => "UNSUPPORTED_KEM_ALG",
            Self::InvalidRecipientKey => "INVALID_RECIPIENT_KEY",
            Self::WrapLengthMismatch => "WRAP_LENGTH_MISMATCH",
            Self::EncSlotsDuplicateKemMaterial => "ENC_SLOTS_DUPLICATE_KEM_MATERIAL",
            Self::EncSlotsTooMany => "ENC_SLOTS_TOO_MANY",
            Self::EncEnvelopeTooLarge => "ENC_ENVELOPE_TOO_LARGE",
            Self::EncRequiresContentHash => "ENC_REQUIRES_CONTENT_HASH",
            Self::UnsupportedHashAlg => "UNSUPPORTED_HASH_ALG",
            Self::HashDigestLengthMismatch => "HASH_DIGEST_LENGTH_MISMATCH",
            Self::ContentHashMismatch => "CONTENT_HASH_MISMATCH",
            Self::EncPassphraseAlgUnsupported => "ENC_PASSPHRASE_ALG_UNSUPPORTED",
            Self::EncPassphraseSaltTooShort => "ENC_PASSPHRASE_SALT_TOO_SHORT",
            Self::EncPassphraseSaltTooLong => "ENC_PASSPHRASE_SALT_TOO_LONG",
            Self::EncPassphraseArgon2ParamsTooLow => "ENC_PASSPHRASE_ARGON2_PARAMS_TOO_LOW",
            Self::EncPassphraseParamsExceedPolicy => "ENC_PASSPHRASE_PARAMS_EXCEED_POLICY",
            Self::InvalidPassphraseParams => "INVALID_PASSPHRASE_PARAMS",
            Self::EncPassphraseEmpty => "ENC_PASSPHRASE_EMPTY",
            Self::EncPassphraseUnnormalizable => "ENC_PASSPHRASE_UNNORMALIZABLE",
            Self::PassphraseInputTooLong => "PASSPHRASE_INPUT_TOO_LONG",
            Self::KdfDerivationFailed => "KDF_DERIVATION_FAILED",
            Self::RngUnavailable => "RNG_UNAVAILABLE",
        }
    }
}

impl std::fmt::Display for EciesSealedPoeErrorCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Why a sealed item did not open.
///
/// These are diagnostics for the holder of the key or passphrase. A service
/// answering callers it does not trust gives them one generic failure,
/// whichever of these fired.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SealedOpenFailureReason {
    /// No slot opens under any supplied key.
    WrongRecipientKey,
    /// A slot opens, but the header does not hold together.
    TamperedHeader,
    /// The ciphertext is cut, altered or extended, or (on the passphrase path)
    /// the passphrase is wrong.
    TamperedCiphertext,
    /// Everything authenticated, and the plaintext is not the one the item's
    /// `hashes` name.
    ContentHashMismatch,
}

impl SealedOpenFailureReason {
    /// The stable string for this reason, shared with the TypeScript and Python
    /// SDKs.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WrongRecipientKey => "WRONG_RECIPIENT_KEY",
            Self::TamperedHeader => "TAMPERED_HEADER",
            Self::TamperedCiphertext => "TAMPERED_CIPHERTEXT",
            Self::ContentHashMismatch => "CONTENT_HASH_MISMATCH",
        }
    }
}

impl std::fmt::Display for SealedOpenFailureReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Why a streaming seal or open stopped before its normal end.
///
/// A streaming call that returns `Ok` handled the whole item: a seal wrote the
/// complete ciphertext of the content its `hashes` name, an open wrote the
/// complete plaintext and that plaintext matched every hash. Any other end is
/// one of these, and whatever reached the target before it is not a result:
/// discard it.
#[derive(Debug, Error)]
#[must_use = "a stream that did not end normally has not handled the item"]
pub enum SealedStreamError {
    /// The arguments or the envelope were refused. On a seal this includes
    /// content that is not the one the item's `hashes` name
    /// (`CONTENT_HASH_MISMATCH`).
    #[error(transparent)]
    Refused(#[from] EciesSealedPoeError),
    /// The item did not open.
    #[error("the sealed item did not open: {0}")]
    NotOpened(SealedOpenFailureReason),
    /// Reading the source failed. The source's own error is kept as it is.
    #[error("reading the source failed: {0}")]
    Source(#[source] io::Error),
    /// Writing the target failed. The target's own error is kept as it is.
    #[error("writing the target failed: {0}")]
    Target(#[source] io::Error),
    /// The caller's `cancel` closure returned `true`. Checked once per chunk.
    #[error("the stream was cancelled")]
    Cancelled,
}

impl SealedStreamError {
    /// The reason an item did not open, when that is why the stream stopped.
    #[must_use]
    pub fn reason(&self) -> Option<SealedOpenFailureReason> {
        match self {
            Self::NotOpened(reason) => Some(*reason),
            _ => None,
        }
    }
}
