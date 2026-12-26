//! Label 309 v1 Proof-of-Existence record wire format.
//!
//! This module is the wire-format core: the typed record model, the canonical
//! CBOR encoder, the structural validator, and the error-code catalogue. It is a
//! byte-parity twin of the TypeScript (`@cardanowall/poe-standard`) and Python
//! (`cardanowall.poe_standard`) implementations: it reproduces their exact
//! canonical-CBOR bytes and their exact validation verdicts against the same
//! shared cross-implementation conformance vectors.
//!
//! The encoders emit RFC 8949 §4.2.1 canonical CBOR (the [`crate::cbor`] layer
//! does the deterministic ordering and shortest-form work):
//!
//! - [`encode_poe_record`]: the full record map, for chain submission.
//! - [`encode_record_body_for_signing`]: the same map without the `sigs` key,
//!   which is what a producer is about to sign.
//! - [`encode_signed_record_body`]: the same bytes for a verifier, which has
//!   already validated the record.
//!
//! The two encoders that produce bytes for publication check what they wrote:
//! the result is read back by the structural validator, and a record it would
//! reject never leaves as bytes ([`InvalidRecordError`]).
//!
//! Every logical byte string in the record body is a SINGLE CBOR byte string
//! and every URI is a SINGLE text string: `kem_ct` is one 1120-byte string,
//! `cose_sign1` / `cose_key` are single strings, and `uris[]` entries are plain
//! absolute URIs. The Cardano ledger's 64-byte metadata-string cap is satisfied
//! by the whole-body transport chunk array alone, which is reassembled before
//! the record body ever reaches this layer — record fields carry no chunk
//! wrappers of their own.
//!
//! [`validate_poe_record`] is a pure function over CBOR bytes that performs no
//! I/O, runs no cryptographic signature verification, and decrypts nothing. It
//! returns the same verdict, the same [`ErrorCode`] set, the same per-issue
//! severity, and the same sorted issue order as the other two SDKs for any
//! given `(bytes, options)` pair.

use std::collections::BTreeSet;

use crate::cbor::{decode_canonical_cbor, encode_canonical_cbor, CborValue};
use crate::cose::decode_cose_sign1;
// The verifier resource bounds the sealed-PoE unwrap layer enforces. Importing
// the same constants here, rather than re-declaring them, makes the structural
// validator and the unwrap layer default to identical thresholds. Both are
// deployment-pinned reference values, not wire fields — `ValidatorOptions`
// overrides them per deployment.
use crate::sealed_poe::{
    PassphraseKdf, PassphraseParams, PassphraseSealedEnvelope, MAX_DECODED_ENVELOPE_BYTES,
    MAX_SLOTS, PASSPHRASE_ARGON2_CEILING,
};

mod cid;
mod quote;

pub use cid::{parse_cid, validate_cid_profile, ParsedCid};
pub use quote::quote_for_message;

// ===========================================================================
// Error-code catalogue
// ===========================================================================

/// One code from the Label 309 error-code registry.
///
/// The variants are declared in the registry's entry order, and that order is
/// load-bearing: issues sharing an identical path tie-break by registry
/// position ([`ErrorCode::registry_index`]), so every implementation sorts an
/// issue list identically.
///
/// Three layers emit these codes:
///
/// - **Part A** — the structural validator ([`validate_poe_record`]); these are
///   the only codes it ever emits.
/// - **carriage** — the pre-validator transport step that reassembles the
///   label-309 chunk array (`CHUNK_TOO_LARGE`).
/// - **Part B** — the public / recipient verifier (chain resolution, signature
///   verification, content fetch, decryption), included so downstream verifiers
///   dispatch on a single union.
///
/// Each variant's [`code`](ErrorCode::code) string matches the canonical
/// `SCREAMING_SNAKE_CASE` spelling byte-for-byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ErrorCode {
    /// Every canonical-CBOR decode failure: malformed/truncated bytes,
    /// indefinite-length encodings, non-canonical (unsorted) map keys, duplicate
    /// map keys, non-minimal integers, invalid UTF-8. One code, no finer grain.
    MalformedCbor,
    /// A field has the wrong CBOR type for its position (including a map
    /// carrying a non-text key where a text-keyed map is required).
    SchemaTypeMismatch,
    /// A required field is absent.
    SchemaMissingRequired,
    /// A map carries a key outside its closed set (and not a valid extension).
    SchemaUnknownField,
    /// A literal-valued field (e.g. `v`) holds a value other than the one
    /// permitted literal.
    SchemaInvalidLiteral,
    /// The record commits to no content — neither a non-empty `items` nor a
    /// non-empty `merkle`.
    SchemaEmptyRecord,
    /// A hash digest's byte length does not match its algorithm's registry value.
    HashDigestLengthMismatch,
    /// A hash algorithm identifier is not in the v1 registry.
    UnsupportedHashAlg,
    /// A Merkle list-commitment algorithm identifier is not in the v1 registry.
    UnsupportedMerkleCommitAlg,
    /// `merkle[i].leaf_count` is outside the pinned range `1 .. 2^32 - 1`.
    SchemaMerkleLeafCountInvalid,
    /// A URI is not a well-formed absolute `ar://` / `ipfs://` URI.
    InvalidUri,
    /// A transport chunk's byte length exceeds the ledger's 64-byte cap
    /// (carriage layer; never emitted by the structural validator).
    ChunkTooLarge,
    /// `enc.aead` names a forbidden unauthenticated cipher family member.
    UnauthenticatedCipherForbidden,
    /// `enc.aead` is not in the v1 content-format registry.
    UnsupportedAeadAlg,
    /// `enc.nonce` length does not match the content format's registered length.
    NonceLengthMismatch,
    /// `enc.scheme` is not a supported envelope scheme.
    UnsupportedEnvelopeScheme,
    /// The envelope uses identifiers this implementation does not support and
    /// degrades to the opaque reading. Dual severity: `info` in the public
    /// reading, `error` in the recipient role / strict sealed-crypto mode.
    EncUnsupported,
    /// `enc.slots` is an empty array.
    EncSlotsEmpty,
    /// A recipient slot is not the closed 2-key map its KEM requires.
    EncSlotInvalidShape,
    /// `enc.kem` is not in the v1 KEM registry.
    UnsupportedKemAlg,
    /// `enc.slots` is present but `enc.kem` is absent.
    EncKemRequired,
    /// A classical slot's `epk` is not 32 bytes.
    KemEpkLengthMismatch,
    /// A hybrid slot's `kem_ct` is not the X-Wing 1120-byte encapsulation.
    KemCtLengthMismatch,
    /// A slot's `wrap` is not 48 bytes.
    WrapLengthMismatch,
    /// `enc.slots_mac` is not 32 bytes.
    EncSlotsMacInvalidLength,
    /// `enc.slots` is present but `enc.slots_mac` is absent.
    EncSlotsMacRequired,
    /// `enc.slots_mac` is present but `enc.slots` is absent.
    EncSlotsRequired,
    /// Two slots in one `enc.slots` carry identical encapsulation material,
    /// breaking per-slot KEK uniqueness.
    EncSlotsDuplicateKemMaterial,
    /// `enc.slots` exceeds the slot-count resource bound.
    EncSlotsTooMany,
    /// The decoded `enc` envelope exceeds the byte-size resource bound.
    EncEnvelopeTooLarge,
    /// `enc` combines `passphrase` with the slots key path; the two are exclusive.
    EncExclusivityViolation,
    /// `enc` carries neither a `slots` nor a `passphrase` key path.
    EncNoKeyPath,
    /// An `enc`-bearing item's `hashes` carries no registered content-hash entry.
    EncRequiresContentHash,
    /// `enc.passphrase.alg` is not in the v1 passphrase-KDF registry.
    EncPassphraseAlgUnsupported,
    /// `enc.passphrase.salt` is shorter than 16 bytes.
    EncPassphraseSaltTooShort,
    /// `enc.passphrase.salt` is longer than 64 bytes.
    EncPassphraseSaltTooLong,
    /// An Argon2id parameter is below the v1 floor.
    EncPassphraseArgon2ParamsTooLow,
    /// An Argon2id parameter exceeds the deployment policy ceiling.
    EncPassphraseParamsExceedPolicy,
    /// A `sigs[i].cose_sign1` (or `cose_key`) blob is not a well-formed COSE
    /// structure, or the COSE_Sign1 carries an attached (non-null) payload.
    MalformedSigCoseSign1,
    /// A signature's protected `alg` is not in the known set; info-severity.
    SignatureUnsupported,
    /// A `sigs[i]` entry is not the closed `{cose_sign1, ? cose_key}` map.
    SigEntryInvalidShape,
    /// A `sigs[i]` entry carries both a 32-byte protected `kid` and a `cose_key`.
    SigEntryKidCoseKeyConflict,
    /// A `sigs[i].cose_key` carries private-key material (COSE_Key label `-4`).
    SigPrivateKeyLeaked,
    /// `supersedes` is not a 32-byte transaction hash.
    SupersedesTxInvalidLength,
    /// A `crit` entry names an extension this validator does not implement.
    ExtensionUnsupportedCritical,
    /// A `crit` entry violates the `crit[]` shape rules.
    CritShapeInvalid,
    /// The referenced transaction could not be found on chain.
    TxNotFound,
    /// No chain/storage provider was reachable.
    ProviderUnavailable,
    /// The transaction bytes failed the tx-hash / auxiliary-data-hash binding.
    TxIntegrityMismatch,
    /// The transaction exists but carries no label-309 metadata.
    MetadataNotFound,
    /// The transaction has fewer confirmations than required; info-severity.
    InsufficientConfirmations,
    /// A record signature failed cryptographic verification.
    SignatureInvalid,
    /// A signer key could not be resolved.
    SignerKeyUnresolved,
    /// The signer wallet address did not match.
    WalletAddressMismatch,
    /// A URI target is outside the permitted fetch set.
    UriTargetForbidden,
    /// Fetched (attributable) bytes did not match the committed hash.
    UriIntegrityMismatch,
    /// Unattributable fetched bytes mismatched; warning-severity.
    UriProviderIntegrityMismatch,
    /// A URI fetch failed at runtime; warning-severity.
    UriFetchFailed,
    /// The committed content is unavailable.
    ContentUnavailable,
    /// The verifier's content-fetch budget was exhausted.
    ContentFetchLimitExceeded,
    /// The committed ciphertext is unavailable.
    CiphertextUnavailable,
    /// A service-independence invariant was violated.
    ServiceIndependenceViolation,
    /// Decryption input had the wrong shape for the envelope's key path.
    WrongDecryptionInputShape,
    /// The recipient key did not match any slot.
    WrongRecipientKey,
    /// The sealed header failed its authentication.
    TamperedHeader,
    /// The ciphertext failed its authentication.
    TamperedCiphertext,
    /// A key-derivation step failed.
    KdfDerivationFailed,
    /// A passphrase contained codepoints outside the pinned normalization profile.
    EncPassphraseUnnormalizable,
    /// A passphrase normalized to the empty string.
    EncPassphraseEmpty,
    /// A fetched leaves-list's leaf count did not match the commitment.
    SchemaMerkleLeafCountMismatch,
    /// A Merkle leaves payload used an unsupported format.
    SchemaMerkleLeavesFormatUnsupported,
    /// A Merkle leaves payload was structurally malformed.
    SchemaMerkleLeavesMalformed,
    /// A recomputed Merkle root did not match the committed root.
    MerkleRootMismatch,
    /// The Merkle leaves payload was unavailable; warning-severity (dual).
    MerkleLeavesUnavailable,
    /// A Merkle commitment used an unsupported feature; info-severity (dual).
    MerkleUnsupported,
    /// A check was skipped because it was outside the active verifier profile;
    /// info-severity (dual).
    OutOfProfileSkipped,
}

/// The severity classification of a validation issue.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Severity {
    /// A fatal defect: any error-severity issue fails the record.
    Error,
    /// A non-fatal runtime anomaly that did not invalidate the record.
    Warning,
    /// A deliberate non-failing disposition.
    Info,
}

/// The layer that emits a code (the registry's `part` column).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ErrorCodePart {
    /// The structural validator.
    A,
    /// The verifier layer.
    B,
    /// The transport (chunk-array) reassembly step.
    Carriage,
}

/// The complete error-code registry, in canonical entry order.
pub const ERROR_CODES: &[ErrorCode] = &[
    ErrorCode::MalformedCbor,
    ErrorCode::SchemaTypeMismatch,
    ErrorCode::SchemaMissingRequired,
    ErrorCode::SchemaUnknownField,
    ErrorCode::SchemaInvalidLiteral,
    ErrorCode::SchemaEmptyRecord,
    ErrorCode::HashDigestLengthMismatch,
    ErrorCode::UnsupportedHashAlg,
    ErrorCode::UnsupportedMerkleCommitAlg,
    ErrorCode::SchemaMerkleLeafCountInvalid,
    ErrorCode::InvalidUri,
    ErrorCode::ChunkTooLarge,
    ErrorCode::UnauthenticatedCipherForbidden,
    ErrorCode::UnsupportedAeadAlg,
    ErrorCode::NonceLengthMismatch,
    ErrorCode::UnsupportedEnvelopeScheme,
    ErrorCode::EncUnsupported,
    ErrorCode::EncSlotsEmpty,
    ErrorCode::EncSlotInvalidShape,
    ErrorCode::UnsupportedKemAlg,
    ErrorCode::EncKemRequired,
    ErrorCode::KemEpkLengthMismatch,
    ErrorCode::KemCtLengthMismatch,
    ErrorCode::WrapLengthMismatch,
    ErrorCode::EncSlotsMacInvalidLength,
    ErrorCode::EncSlotsMacRequired,
    ErrorCode::EncSlotsRequired,
    ErrorCode::EncSlotsDuplicateKemMaterial,
    ErrorCode::EncSlotsTooMany,
    ErrorCode::EncEnvelopeTooLarge,
    ErrorCode::EncExclusivityViolation,
    ErrorCode::EncNoKeyPath,
    ErrorCode::EncRequiresContentHash,
    ErrorCode::EncPassphraseAlgUnsupported,
    ErrorCode::EncPassphraseSaltTooShort,
    ErrorCode::EncPassphraseSaltTooLong,
    ErrorCode::EncPassphraseArgon2ParamsTooLow,
    ErrorCode::EncPassphraseParamsExceedPolicy,
    ErrorCode::MalformedSigCoseSign1,
    ErrorCode::SignatureUnsupported,
    ErrorCode::SigEntryInvalidShape,
    ErrorCode::SigEntryKidCoseKeyConflict,
    ErrorCode::SigPrivateKeyLeaked,
    ErrorCode::SupersedesTxInvalidLength,
    ErrorCode::ExtensionUnsupportedCritical,
    ErrorCode::CritShapeInvalid,
    ErrorCode::TxNotFound,
    ErrorCode::ProviderUnavailable,
    ErrorCode::TxIntegrityMismatch,
    ErrorCode::MetadataNotFound,
    ErrorCode::InsufficientConfirmations,
    ErrorCode::SignatureInvalid,
    ErrorCode::SignerKeyUnresolved,
    ErrorCode::WalletAddressMismatch,
    ErrorCode::UriTargetForbidden,
    ErrorCode::UriIntegrityMismatch,
    ErrorCode::UriProviderIntegrityMismatch,
    ErrorCode::UriFetchFailed,
    ErrorCode::ContentUnavailable,
    ErrorCode::ContentFetchLimitExceeded,
    ErrorCode::CiphertextUnavailable,
    ErrorCode::ServiceIndependenceViolation,
    ErrorCode::WrongDecryptionInputShape,
    ErrorCode::WrongRecipientKey,
    ErrorCode::TamperedHeader,
    ErrorCode::TamperedCiphertext,
    ErrorCode::KdfDerivationFailed,
    ErrorCode::EncPassphraseUnnormalizable,
    ErrorCode::EncPassphraseEmpty,
    ErrorCode::SchemaMerkleLeafCountMismatch,
    ErrorCode::SchemaMerkleLeavesFormatUnsupported,
    ErrorCode::SchemaMerkleLeavesMalformed,
    ErrorCode::MerkleRootMismatch,
    ErrorCode::MerkleLeavesUnavailable,
    ErrorCode::MerkleUnsupported,
    ErrorCode::OutOfProfileSkipped,
];

impl ErrorCode {
    /// The stable `SCREAMING_SNAKE_CASE` code string.
    ///
    /// Matches the TypeScript `ErrorCode` union member and the Python
    /// `ErrorCode` literal byte-for-byte.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            ErrorCode::MalformedCbor => "MALFORMED_CBOR",
            ErrorCode::SchemaTypeMismatch => "SCHEMA_TYPE_MISMATCH",
            ErrorCode::SchemaMissingRequired => "SCHEMA_MISSING_REQUIRED",
            ErrorCode::SchemaUnknownField => "SCHEMA_UNKNOWN_FIELD",
            ErrorCode::SchemaInvalidLiteral => "SCHEMA_INVALID_LITERAL",
            ErrorCode::SchemaEmptyRecord => "SCHEMA_EMPTY_RECORD",
            ErrorCode::HashDigestLengthMismatch => "HASH_DIGEST_LENGTH_MISMATCH",
            ErrorCode::UnsupportedHashAlg => "UNSUPPORTED_HASH_ALG",
            ErrorCode::UnsupportedMerkleCommitAlg => "UNSUPPORTED_MERKLE_COMMIT_ALG",
            ErrorCode::SchemaMerkleLeafCountInvalid => "SCHEMA_MERKLE_LEAF_COUNT_INVALID",
            ErrorCode::InvalidUri => "INVALID_URI",
            ErrorCode::ChunkTooLarge => "CHUNK_TOO_LARGE",
            ErrorCode::UnauthenticatedCipherForbidden => "UNAUTHENTICATED_CIPHER_FORBIDDEN",
            ErrorCode::UnsupportedAeadAlg => "UNSUPPORTED_AEAD_ALG",
            ErrorCode::NonceLengthMismatch => "NONCE_LENGTH_MISMATCH",
            ErrorCode::UnsupportedEnvelopeScheme => "UNSUPPORTED_ENVELOPE_SCHEME",
            ErrorCode::EncUnsupported => "ENC_UNSUPPORTED",
            ErrorCode::EncSlotsEmpty => "ENC_SLOTS_EMPTY",
            ErrorCode::EncSlotInvalidShape => "ENC_SLOT_INVALID_SHAPE",
            ErrorCode::UnsupportedKemAlg => "UNSUPPORTED_KEM_ALG",
            ErrorCode::EncKemRequired => "ENC_KEM_REQUIRED",
            ErrorCode::KemEpkLengthMismatch => "KEM_EPK_LENGTH_MISMATCH",
            ErrorCode::KemCtLengthMismatch => "KEM_CT_LENGTH_MISMATCH",
            ErrorCode::WrapLengthMismatch => "WRAP_LENGTH_MISMATCH",
            ErrorCode::EncSlotsMacInvalidLength => "ENC_SLOTS_MAC_INVALID_LENGTH",
            ErrorCode::EncSlotsMacRequired => "ENC_SLOTS_MAC_REQUIRED",
            ErrorCode::EncSlotsRequired => "ENC_SLOTS_REQUIRED",
            ErrorCode::EncSlotsDuplicateKemMaterial => "ENC_SLOTS_DUPLICATE_KEM_MATERIAL",
            ErrorCode::EncSlotsTooMany => "ENC_SLOTS_TOO_MANY",
            ErrorCode::EncEnvelopeTooLarge => "ENC_ENVELOPE_TOO_LARGE",
            ErrorCode::EncExclusivityViolation => "ENC_EXCLUSIVITY_VIOLATION",
            ErrorCode::EncNoKeyPath => "ENC_NO_KEY_PATH",
            ErrorCode::EncRequiresContentHash => "ENC_REQUIRES_CONTENT_HASH",
            ErrorCode::EncPassphraseAlgUnsupported => "ENC_PASSPHRASE_ALG_UNSUPPORTED",
            ErrorCode::EncPassphraseSaltTooShort => "ENC_PASSPHRASE_SALT_TOO_SHORT",
            ErrorCode::EncPassphraseSaltTooLong => "ENC_PASSPHRASE_SALT_TOO_LONG",
            ErrorCode::EncPassphraseArgon2ParamsTooLow => "ENC_PASSPHRASE_ARGON2_PARAMS_TOO_LOW",
            ErrorCode::EncPassphraseParamsExceedPolicy => "ENC_PASSPHRASE_PARAMS_EXCEED_POLICY",
            ErrorCode::MalformedSigCoseSign1 => "MALFORMED_SIG_COSE_SIGN1",
            ErrorCode::SignatureUnsupported => "SIGNATURE_UNSUPPORTED",
            ErrorCode::SigEntryInvalidShape => "SIG_ENTRY_INVALID_SHAPE",
            ErrorCode::SigEntryKidCoseKeyConflict => "SIG_ENTRY_KID_COSE_KEY_CONFLICT",
            ErrorCode::SigPrivateKeyLeaked => "SIG_PRIVATE_KEY_LEAKED",
            ErrorCode::SupersedesTxInvalidLength => "SUPERSEDES_TX_INVALID_LENGTH",
            ErrorCode::ExtensionUnsupportedCritical => "EXTENSION_UNSUPPORTED_CRITICAL",
            ErrorCode::CritShapeInvalid => "CRIT_SHAPE_INVALID",
            ErrorCode::TxNotFound => "TX_NOT_FOUND",
            ErrorCode::ProviderUnavailable => "PROVIDER_UNAVAILABLE",
            ErrorCode::TxIntegrityMismatch => "TX_INTEGRITY_MISMATCH",
            ErrorCode::MetadataNotFound => "METADATA_NOT_FOUND",
            ErrorCode::InsufficientConfirmations => "INSUFFICIENT_CONFIRMATIONS",
            ErrorCode::SignatureInvalid => "SIGNATURE_INVALID",
            ErrorCode::SignerKeyUnresolved => "SIGNER_KEY_UNRESOLVED",
            ErrorCode::WalletAddressMismatch => "WALLET_ADDRESS_MISMATCH",
            ErrorCode::UriTargetForbidden => "URI_TARGET_FORBIDDEN",
            ErrorCode::UriIntegrityMismatch => "URI_INTEGRITY_MISMATCH",
            ErrorCode::UriProviderIntegrityMismatch => "URI_PROVIDER_INTEGRITY_MISMATCH",
            ErrorCode::UriFetchFailed => "URI_FETCH_FAILED",
            ErrorCode::ContentUnavailable => "CONTENT_UNAVAILABLE",
            ErrorCode::ContentFetchLimitExceeded => "CONTENT_FETCH_LIMIT_EXCEEDED",
            ErrorCode::CiphertextUnavailable => "CIPHERTEXT_UNAVAILABLE",
            ErrorCode::ServiceIndependenceViolation => "SERVICE_INDEPENDENCE_VIOLATION",
            ErrorCode::WrongDecryptionInputShape => "WRONG_DECRYPTION_INPUT_SHAPE",
            ErrorCode::WrongRecipientKey => "WRONG_RECIPIENT_KEY",
            ErrorCode::TamperedHeader => "TAMPERED_HEADER",
            ErrorCode::TamperedCiphertext => "TAMPERED_CIPHERTEXT",
            ErrorCode::KdfDerivationFailed => "KDF_DERIVATION_FAILED",
            ErrorCode::EncPassphraseUnnormalizable => "ENC_PASSPHRASE_UNNORMALIZABLE",
            ErrorCode::EncPassphraseEmpty => "ENC_PASSPHRASE_EMPTY",
            ErrorCode::SchemaMerkleLeafCountMismatch => "SCHEMA_MERKLE_LEAF_COUNT_MISMATCH",
            ErrorCode::SchemaMerkleLeavesFormatUnsupported => {
                "SCHEMA_MERKLE_LEAVES_FORMAT_UNSUPPORTED"
            }
            ErrorCode::SchemaMerkleLeavesMalformed => "SCHEMA_MERKLE_LEAVES_MALFORMED",
            ErrorCode::MerkleRootMismatch => "MERKLE_ROOT_MISMATCH",
            ErrorCode::MerkleLeavesUnavailable => "MERKLE_LEAVES_UNAVAILABLE",
            ErrorCode::MerkleUnsupported => "MERKLE_UNSUPPORTED",
            ErrorCode::OutOfProfileSkipped => "OUT_OF_PROFILE_SKIPPED",
        }
    }

    /// The default severity for this code.
    ///
    /// The four dual-severity codes ([`is_dual_severity`](Self::is_dual_severity))
    /// record their default reading here; a promoting context escalates them to
    /// [`Severity::Error`] (the validator does this for `ENC_UNSUPPORTED` under
    /// the recipient role).
    #[must_use]
    pub const fn severity(self) -> Severity {
        match self {
            ErrorCode::EncUnsupported
            | ErrorCode::SignatureUnsupported
            | ErrorCode::InsufficientConfirmations
            | ErrorCode::MerkleUnsupported
            | ErrorCode::OutOfProfileSkipped => Severity::Info,
            ErrorCode::UriProviderIntegrityMismatch
            | ErrorCode::UriFetchFailed
            | ErrorCode::MerkleLeavesUnavailable => Severity::Warning,
            _ => Severity::Error,
        }
    }

    /// The emitting layer (the registry's `part` column).
    #[must_use]
    pub const fn part(self) -> ErrorCodePart {
        match self {
            ErrorCode::ChunkTooLarge => ErrorCodePart::Carriage,
            ErrorCode::MalformedCbor
            | ErrorCode::SchemaTypeMismatch
            | ErrorCode::SchemaMissingRequired
            | ErrorCode::SchemaUnknownField
            | ErrorCode::SchemaInvalidLiteral
            | ErrorCode::SchemaEmptyRecord
            | ErrorCode::HashDigestLengthMismatch
            | ErrorCode::UnsupportedHashAlg
            | ErrorCode::UnsupportedMerkleCommitAlg
            | ErrorCode::SchemaMerkleLeafCountInvalid
            | ErrorCode::InvalidUri
            | ErrorCode::UnauthenticatedCipherForbidden
            | ErrorCode::UnsupportedAeadAlg
            | ErrorCode::NonceLengthMismatch
            | ErrorCode::UnsupportedEnvelopeScheme
            | ErrorCode::EncUnsupported
            | ErrorCode::EncSlotsEmpty
            | ErrorCode::EncSlotInvalidShape
            | ErrorCode::UnsupportedKemAlg
            | ErrorCode::EncKemRequired
            | ErrorCode::KemEpkLengthMismatch
            | ErrorCode::KemCtLengthMismatch
            | ErrorCode::WrapLengthMismatch
            | ErrorCode::EncSlotsMacInvalidLength
            | ErrorCode::EncSlotsMacRequired
            | ErrorCode::EncSlotsRequired
            | ErrorCode::EncSlotsDuplicateKemMaterial
            | ErrorCode::EncSlotsTooMany
            | ErrorCode::EncEnvelopeTooLarge
            | ErrorCode::EncExclusivityViolation
            | ErrorCode::EncNoKeyPath
            | ErrorCode::EncRequiresContentHash
            | ErrorCode::EncPassphraseAlgUnsupported
            | ErrorCode::EncPassphraseSaltTooShort
            | ErrorCode::EncPassphraseSaltTooLong
            | ErrorCode::EncPassphraseArgon2ParamsTooLow
            | ErrorCode::EncPassphraseParamsExceedPolicy
            | ErrorCode::MalformedSigCoseSign1
            | ErrorCode::SignatureUnsupported
            | ErrorCode::SigEntryInvalidShape
            | ErrorCode::SigEntryKidCoseKeyConflict
            | ErrorCode::SigPrivateKeyLeaked
            | ErrorCode::SupersedesTxInvalidLength
            | ErrorCode::ExtensionUnsupportedCritical
            | ErrorCode::CritShapeInvalid => ErrorCodePart::A,
            _ => ErrorCodePart::B,
        }
    }

    /// Whether this code carries context-dependent (dual) severity.
    #[must_use]
    pub const fn is_dual_severity(self) -> bool {
        matches!(
            self,
            ErrorCode::EncUnsupported
                | ErrorCode::MerkleLeavesUnavailable
                | ErrorCode::MerkleUnsupported
                | ErrorCode::OutOfProfileSkipped
        )
    }

    /// The position of this code in the canonical registry.
    ///
    /// Issues carrying an identical path are ordered by this index, so every
    /// implementation sorts an issue list identically.
    #[must_use]
    pub const fn registry_index(self) -> usize {
        self as usize
    }
}

/// The Part A (structural-validator) codes, in registry order.
pub const STRUCTURAL_ERROR_CODES: &[ErrorCode] = &[
    ErrorCode::MalformedCbor,
    ErrorCode::SchemaTypeMismatch,
    ErrorCode::SchemaMissingRequired,
    ErrorCode::SchemaUnknownField,
    ErrorCode::SchemaInvalidLiteral,
    ErrorCode::SchemaEmptyRecord,
    ErrorCode::HashDigestLengthMismatch,
    ErrorCode::UnsupportedHashAlg,
    ErrorCode::UnsupportedMerkleCommitAlg,
    ErrorCode::SchemaMerkleLeafCountInvalid,
    ErrorCode::InvalidUri,
    ErrorCode::UnauthenticatedCipherForbidden,
    ErrorCode::UnsupportedAeadAlg,
    ErrorCode::NonceLengthMismatch,
    ErrorCode::UnsupportedEnvelopeScheme,
    ErrorCode::EncUnsupported,
    ErrorCode::EncSlotsEmpty,
    ErrorCode::EncSlotInvalidShape,
    ErrorCode::UnsupportedKemAlg,
    ErrorCode::EncKemRequired,
    ErrorCode::KemEpkLengthMismatch,
    ErrorCode::KemCtLengthMismatch,
    ErrorCode::WrapLengthMismatch,
    ErrorCode::EncSlotsMacInvalidLength,
    ErrorCode::EncSlotsMacRequired,
    ErrorCode::EncSlotsRequired,
    ErrorCode::EncSlotsDuplicateKemMaterial,
    ErrorCode::EncSlotsTooMany,
    ErrorCode::EncEnvelopeTooLarge,
    ErrorCode::EncExclusivityViolation,
    ErrorCode::EncNoKeyPath,
    ErrorCode::EncRequiresContentHash,
    ErrorCode::EncPassphraseAlgUnsupported,
    ErrorCode::EncPassphraseSaltTooShort,
    ErrorCode::EncPassphraseSaltTooLong,
    ErrorCode::EncPassphraseArgon2ParamsTooLow,
    ErrorCode::EncPassphraseParamsExceedPolicy,
    ErrorCode::MalformedSigCoseSign1,
    ErrorCode::SignatureUnsupported,
    ErrorCode::SigEntryInvalidShape,
    ErrorCode::SigEntryKidCoseKeyConflict,
    ErrorCode::SigPrivateKeyLeaked,
    ErrorCode::SupersedesTxInvalidLength,
    ErrorCode::ExtensionUnsupportedCritical,
    ErrorCode::CritShapeInvalid,
];

/// The carriage (transport) codes, in registry order.
pub const CARRIAGE_ERROR_CODES: &[ErrorCode] = &[ErrorCode::ChunkTooLarge];

/// The Part B (verifier-layer) codes, in registry order.
///
/// Included so a downstream verifier can dispatch on the single [`ErrorCode`]
/// union; the structural validator never emits these.
pub const VERIFIER_ERROR_CODES: &[ErrorCode] = &[
    ErrorCode::TxNotFound,
    ErrorCode::ProviderUnavailable,
    ErrorCode::TxIntegrityMismatch,
    ErrorCode::MetadataNotFound,
    ErrorCode::InsufficientConfirmations,
    ErrorCode::SignatureInvalid,
    ErrorCode::SignerKeyUnresolved,
    ErrorCode::WalletAddressMismatch,
    ErrorCode::UriTargetForbidden,
    ErrorCode::UriIntegrityMismatch,
    ErrorCode::UriProviderIntegrityMismatch,
    ErrorCode::UriFetchFailed,
    ErrorCode::ContentUnavailable,
    ErrorCode::ContentFetchLimitExceeded,
    ErrorCode::CiphertextUnavailable,
    ErrorCode::ServiceIndependenceViolation,
    ErrorCode::WrongDecryptionInputShape,
    ErrorCode::WrongRecipientKey,
    ErrorCode::TamperedHeader,
    ErrorCode::TamperedCiphertext,
    ErrorCode::KdfDerivationFailed,
    ErrorCode::EncPassphraseUnnormalizable,
    ErrorCode::EncPassphraseEmpty,
    ErrorCode::SchemaMerkleLeafCountMismatch,
    ErrorCode::SchemaMerkleLeavesFormatUnsupported,
    ErrorCode::SchemaMerkleLeavesMalformed,
    ErrorCode::MerkleRootMismatch,
    ErrorCode::MerkleLeavesUnavailable,
    ErrorCode::MerkleUnsupported,
    ErrorCode::OutOfProfileSkipped,
];

// ===========================================================================
// Record model
// ===========================================================================

/// A Label 309 v1 Proof-of-Existence record (the encoder's input).
///
/// The base keys mirror the wire format: `v`, `items`, `merkle`, `supersedes`,
/// `sigs`, `crit`. Every key not in that base set is an extension key, retained
/// verbatim in [`extensions`](PoeRecord::extensions) as a `(name, CborValue)`
/// pair. Extension keys are part of the canonical map AND of the signed body,
/// so they round-trip byte-identically through both encoders — the canonical
/// layer sorts them into key order.
///
/// Absent optional fields are encoded by omission (never as `null`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PoeRecord {
    /// Format version. MUST equal `1` on the wire.
    pub v: u64,
    /// Content items: each commits one logical object via its `hashes` map, with
    /// optional storage URIs and an optional sealed envelope.
    pub items: Option<Vec<ItemEntry>>,
    /// Top-level Merkle list commitments, peers of `items`.
    pub merkle: Option<Vec<MerkleCommit>>,
    /// The 32-byte transaction hash of a record this one supersedes.
    pub supersedes: Option<Vec<u8>>,
    /// Record-level detached COSE_Sign1 signatures.
    pub sigs: Option<Vec<SigEntry>>,
    /// Forward-compatibility "critical" extension names.
    pub crit: Option<Vec<String>>,
    /// Extension keys preserved verbatim, in insertion order. Each is a
    /// `(name, value)` pair; the canonical encoder re-sorts by key.
    pub extensions: Vec<(String, CborValue)>,
}

/// A single content item (`items[i]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ItemEntry {
    /// Content-hash map: algorithm identifier → digest bytes. Non-empty.
    pub hashes: Vec<(String, Vec<u8>)>,
    /// Storage URIs, each one absolute URI in a single text string.
    pub uris: Option<Vec<String>>,
    /// Optional encryption envelope.
    pub enc: Option<EncryptionEnvelope>,
}

/// A Merkle list commitment (`merkle[i]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MerkleCommit {
    /// List-commitment algorithm identifier.
    pub alg: String,
    /// The Merkle root digest bytes.
    pub root: Vec<u8>,
    /// The number of committed leaves (`1 .. 2^32 - 1`).
    pub leaf_count: u64,
    /// Optional storage URIs for the leaves payload.
    pub uris: Option<Vec<String>>,
}

/// The `items[i].enc` value: a choice between the typed scheme-1 envelope and
/// the opaque reading.
///
/// Mirrors the grammar's `enc = enc-scheme-1 / enc-opaque`. The opaque arm
/// preserves an envelope under identifiers this implementation does not support
/// verbatim, so an accepted record re-encodes byte-identically regardless of
/// which reading applied. Producers construct [`Scheme1`](Self::Scheme1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EncryptionEnvelope {
    /// The typed scheme-1 envelope this revision defines.
    Scheme1(EncScheme1),
    /// An envelope under unsupported identifiers, preserved as bounded CBOR
    /// metadata. A verifier escape hatch, never a producer surface.
    Opaque(CborValue),
}

/// The typed scheme-1 encryption envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncScheme1 {
    /// Envelope scheme. MUST equal `1`.
    pub scheme: u64,
    /// Content-format (AEAD) identifier.
    pub aead: String,
    /// The record-unique content nonce.
    pub nonce: Vec<u8>,
    /// KEM identifier (required when `slots` is present).
    pub kem: Option<String>,
    /// Recipient slots (exclusive with `passphrase`).
    pub slots: Option<Vec<Slot>>,
    /// MAC over the recipient slot set (required iff `slots` is present).
    pub slots_mac: Option<Vec<u8>>,
    /// Passphrase key-derivation block (exclusive with `slots`).
    pub passphrase: Option<PassphraseBlock>,
}

impl EncScheme1 {
    /// The passphrase-path envelope this block describes, in the form the
    /// crypto layer opens. `None` when the block has no `passphrase` map, when
    /// that map lacks one of the Argon2id parameters `m`, `t`, `p`, or when
    /// `scheme` is beyond the signed range; a block that passed the structural
    /// validator on the passphrase path always gives an envelope.
    #[must_use]
    pub fn passphrase_envelope(&self) -> Option<PassphraseSealedEnvelope> {
        let block = self.passphrase.as_ref()?;
        let param = |name: &str| {
            block
                .params
                .iter()
                .find(|(key, _)| key == name)
                .map(|(_, value)| *value)
        };
        Some(PassphraseSealedEnvelope {
            scheme: i64::try_from(self.scheme).ok()?,
            aead: self.aead.clone(),
            nonce: self.nonce.clone(),
            passphrase: PassphraseKdf {
                alg: block.alg.clone(),
                salt: block.salt.clone(),
                params: PassphraseParams {
                    m: param("m")?,
                    t: param("t")?,
                    p: param("p")?,
                },
            },
        })
    }
}

/// A recipient slot (`enc.slots[j]`).
///
/// The slot carries exactly one ciphertext-bearing field for its KEM (`epk` for
/// x25519, `kem_ct` for the X-Wing hybrid) plus `wrap`. The KEM-foreign field
/// MUST be absent; the encoder emits only the fields that are set.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Slot {
    /// Classical ephemeral X25519 public key (x25519 KEM; 32 bytes).
    pub epk: Option<Vec<u8>>,
    /// Hybrid X-Wing encapsulation (mlkem768x25519 KEM; a single 1120-byte
    /// byte string).
    pub kem_ct: Option<Vec<u8>>,
    /// Wrapped CEK + AEAD tag (48 bytes).
    pub wrap: Option<Vec<u8>>,
}

/// A passphrase key-derivation block (`enc.passphrase`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PassphraseBlock {
    /// Passphrase-KDF identifier.
    pub alg: String,
    /// KDF salt (16..64 bytes).
    pub salt: Vec<u8>,
    /// KDF parameters (`m`, `t`, `p` for Argon2id), as ordered `(name, value)`.
    pub params: Vec<(String, u64)>,
}

/// A record-level signature entry (`sigs[i]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigEntry {
    /// The detached COSE_Sign1 structure, a single byte string.
    pub cose_sign1: Vec<u8>,
    /// The optional path-2 `cbor<COSE_Key>` sidecar, a single byte string.
    pub cose_key: Option<Vec<u8>>,
}

// ===========================================================================
// Encoder
// ===========================================================================

/// Options of the encoders that check their output.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EncodeRecordOptions {
    /// Names of the critical extensions the publisher implements. A record
    /// whose `crit` lists any other name is refused, as every verifier would
    /// refuse it that does not know the extension. Default: none.
    pub supported_critical_extensions: BTreeSet<String>,
}

/// A record that the structural validator rejects; `issues` is its full list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidRecordError {
    /// Every issue the validator collected, of every severity, sorted.
    pub issues: Vec<ValidationIssue>,
}

impl std::fmt::Display for InvalidRecordError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        const SHOWN: usize = 5;
        let errors: Vec<&ValidationIssue> = self
            .issues
            .iter()
            .filter(|issue| issue.severity == Severity::Error)
            .collect();
        f.write_str("not a valid Label 309 record: ")?;
        for (i, issue) in errors.iter().take(SHOWN).enumerate() {
            if i > 0 {
                f.write_str(", ")?;
            }
            write!(f, "{} at ", issue.code.code())?;
            if issue.path.is_empty() {
                f.write_str("the record")?;
            }
            for (j, segment) in issue.path.iter().enumerate() {
                if j > 0 {
                    f.write_str(".")?;
                }
                write!(f, "{segment}")?;
            }
        }
        if errors.len() > SHOWN {
            write!(f, ", and {} more", errors.len() - SHOWN)?;
        }
        Ok(())
    }
}

impl std::error::Error for InvalidRecordError {}

/// Encode a record map and read the bytes back as a public verifier with the
/// reference resource bounds would.
fn encode_checked(
    record: &CborValue,
    options: &EncodeRecordOptions,
) -> Result<Vec<u8>, InvalidRecordError> {
    // A typed record can name one key twice (an extension next to itself or to
    // a base field). Such a map has no canonical encoding, and a reader would
    // refuse its bytes as malformed CBOR: it is refused the same way here.
    let bytes = encode_canonical_cbor(record).map_err(|cause| InvalidRecordError {
        issues: vec![issue(
            ErrorCode::MalformedCbor,
            Vec::new(),
            format!("the record has no canonical CBOR encoding: {cause}"),
        )],
    })?;
    let validator_options = ValidatorOptions {
        supported_critical_extensions: options.supported_critical_extensions.clone(),
        ..ValidatorOptions::default()
    };
    match validate_poe_record(&bytes, &validator_options) {
        ValidateResult::Ok { .. } => Ok(bytes),
        ValidateResult::Fail { issues } => Err(InvalidRecordError { issues }),
    }
}

/// Encode a record to canonical CBOR for chain submission.
///
/// The full record map, including `sigs` when present, plus every extension key.
/// Absent optional fields are omitted. The result reproduces the TypeScript
/// `encodePoeRecord` / Python `encode_poe_record` bytes exactly.
///
/// The bytes are validated as a public verifier with the reference resource
/// bounds would validate them, so that nothing a verifier rejects is
/// published. To encode anything else (a record with a placeholder in it, to
/// learn its size), give [`PoeRecord::to_cbor`] to the canonical CBOR encoder.
///
/// # Errors
///
/// [`InvalidRecordError`], carrying the validator's issues, for a record that
/// does not pass.
pub fn encode_poe_record(
    record: &PoeRecord,
    options: &EncodeRecordOptions,
) -> Result<Vec<u8>, InvalidRecordError> {
    encode_checked(&record_to_cbor(record, true), options)
}

/// Encode the record body that record-level signatures cover, for a producer
/// about to sign it.
///
/// Identical to [`encode_poe_record`] except the `sigs` key is excluded; `crit`,
/// `supersedes`, and every extension key are preserved. Reproduces the
/// TypeScript `encodeRecordBodyForSigning` / Python
/// `encode_record_body_for_signing` bytes exactly.
///
/// Checked like [`encode_poe_record`], so that an invalid body is never handed
/// out to sign. Signatures already on the record are not judged, since they
/// are not part of the body.
///
/// # Errors
///
/// Same as [`encode_poe_record`].
pub fn encode_record_body_for_signing(
    record: &PoeRecord,
    options: &EncodeRecordOptions,
) -> Result<Vec<u8>, InvalidRecordError> {
    encode_checked(&record_to_cbor(record, false), options)
}

/// The same bytes as [`encode_record_body_for_signing`], without the check:
/// the body that the signatures of a record cover, for a verifier. A verifier
/// has already validated the record under its own options, and a second
/// judgement here could only disagree with the first.
///
/// # Errors
///
/// Returns the canonical-encoder error when the record names one key twice,
/// which a record read from validated bytes never does.
pub fn encode_signed_record_body(
    record: &PoeRecord,
) -> Result<Vec<u8>, crate::cbor::CanonicalCborError> {
    encode_canonical_cbor(&record_to_cbor(record, false))
}

impl PoeRecord {
    /// The record as the CBOR map it is on the wire: every present field under
    /// its key, extension keys included. Nothing is judged. The canonical CBOR
    /// encoder turns it into bytes.
    #[must_use]
    pub fn to_cbor(&self) -> CborValue {
        record_to_cbor(self, true)
    }
}

/// Build the canonical-CBOR map value for a record.
///
/// Inserts every present base key plus every extension key as map pairs; the
/// canonical encoder sorts them. Insertion order here is irrelevant to the wire
/// bytes.
fn record_to_cbor(record: &PoeRecord, include_sigs: bool) -> CborValue {
    let mut pairs: Vec<(CborValue, CborValue)> = Vec::new();
    pairs.push((CborValue::text("v"), CborValue::Unsigned(record.v)));
    if let Some(items) = &record.items {
        pairs.push((
            CborValue::text("items"),
            CborValue::Array(items.iter().map(item_to_cbor).collect()),
        ));
    }
    if let Some(merkle) = &record.merkle {
        pairs.push((
            CborValue::text("merkle"),
            CborValue::Array(merkle.iter().map(merkle_to_cbor).collect()),
        ));
    }
    if let Some(supersedes) = &record.supersedes {
        pairs.push((
            CborValue::text("supersedes"),
            CborValue::Bytes(supersedes.clone()),
        ));
    }
    if include_sigs {
        if let Some(sigs) = &record.sigs {
            pairs.push((
                CborValue::text("sigs"),
                CborValue::Array(sigs.iter().map(sig_entry_to_cbor).collect()),
            ));
        }
    }
    if let Some(crit) = &record.crit {
        pairs.push((
            CborValue::text("crit"),
            CborValue::Array(crit.iter().map(CborValue::text).collect()),
        ));
    }
    for (key, value) in &record.extensions {
        pairs.push((CborValue::text(key.clone()), value.clone()));
    }
    CborValue::Map(pairs)
}

fn item_to_cbor(item: &ItemEntry) -> CborValue {
    let mut pairs: Vec<(CborValue, CborValue)> = Vec::new();
    let hashes = item
        .hashes
        .iter()
        .map(|(alg, digest)| {
            (
                CborValue::text(alg.clone()),
                CborValue::Bytes(digest.clone()),
            )
        })
        .collect();
    pairs.push((CborValue::text("hashes"), CborValue::Map(hashes)));
    if let Some(uris) = &item.uris {
        pairs.push((CborValue::text("uris"), uris_to_cbor(uris)));
    }
    if let Some(enc) = &item.enc {
        pairs.push((CborValue::text("enc"), envelope_to_cbor(enc)));
    }
    CborValue::Map(pairs)
}

fn merkle_to_cbor(commit: &MerkleCommit) -> CborValue {
    let mut pairs: Vec<(CborValue, CborValue)> = vec![
        (CborValue::text("alg"), CborValue::text(commit.alg.clone())),
        (
            CborValue::text("root"),
            CborValue::Bytes(commit.root.clone()),
        ),
        (
            CborValue::text("leaf_count"),
            CborValue::Unsigned(commit.leaf_count),
        ),
    ];
    if let Some(uris) = &commit.uris {
        pairs.push((CborValue::text("uris"), uris_to_cbor(uris)));
    }
    CborValue::Map(pairs)
}

fn uris_to_cbor(uris: &[String]) -> CborValue {
    CborValue::Array(uris.iter().map(CborValue::text).collect())
}

fn envelope_to_cbor(enc: &EncryptionEnvelope) -> CborValue {
    match enc {
        EncryptionEnvelope::Scheme1(typed) => scheme1_to_cbor(typed),
        // The opaque reading is preserved verbatim, so an accepted record
        // re-encodes to its original bytes (and a signed body re-signs over
        // the exact bytes the producer covered).
        EncryptionEnvelope::Opaque(value) => value.clone(),
    }
}

fn scheme1_to_cbor(enc: &EncScheme1) -> CborValue {
    let mut pairs: Vec<(CborValue, CborValue)> = vec![
        (CborValue::text("scheme"), CborValue::Unsigned(enc.scheme)),
        (CborValue::text("aead"), CborValue::text(enc.aead.clone())),
        (
            CborValue::text("nonce"),
            CborValue::Bytes(enc.nonce.clone()),
        ),
    ];
    if let Some(kem) = &enc.kem {
        pairs.push((CborValue::text("kem"), CborValue::text(kem.clone())));
    }
    if let Some(slots) = &enc.slots {
        pairs.push((
            CborValue::text("slots"),
            CborValue::Array(slots.iter().map(slot_to_cbor).collect()),
        ));
    }
    if let Some(slots_mac) = &enc.slots_mac {
        pairs.push((
            CborValue::text("slots_mac"),
            CborValue::Bytes(slots_mac.clone()),
        ));
    }
    if let Some(passphrase) = &enc.passphrase {
        pairs.push((
            CborValue::text("passphrase"),
            passphrase_to_cbor(passphrase),
        ));
    }
    CborValue::Map(pairs)
}

fn slot_to_cbor(slot: &Slot) -> CborValue {
    // KEM-driven slot serialization. A recipient slot is a closed 2-field map
    // selected by which ciphertext-bearing field the KEM uses: a hybrid
    // (X-Wing) slot is `{kem_ct, wrap}` and a classical (X25519) slot is
    // `{epk, wrap}`. The presence of `kem_ct` selects the hybrid shape and
    // drops any `epk`; otherwise the classical shape is emitted and any stray
    // `kem_ct` is dropped. Emitting both fields would produce a 3-key map the
    // validator rejects, so the selection here keeps the encoder and validator
    // in agreement.
    let wrap = CborValue::Bytes(slot.wrap.clone().unwrap_or_default());
    if let Some(kem_ct) = &slot.kem_ct {
        return CborValue::Map(vec![
            (CborValue::text("kem_ct"), CborValue::Bytes(kem_ct.clone())),
            (CborValue::text("wrap"), wrap),
        ]);
    }
    CborValue::Map(vec![
        (
            CborValue::text("epk"),
            CborValue::Bytes(slot.epk.clone().unwrap_or_default()),
        ),
        (CborValue::text("wrap"), wrap),
    ])
}

fn passphrase_to_cbor(pp: &PassphraseBlock) -> CborValue {
    let params = pp
        .params
        .iter()
        .map(|(name, value)| (CborValue::text(name.clone()), CborValue::Unsigned(*value)))
        .collect();
    CborValue::Map(vec![
        (CborValue::text("alg"), CborValue::text(pp.alg.clone())),
        (CborValue::text("salt"), CborValue::Bytes(pp.salt.clone())),
        (CborValue::text("params"), CborValue::Map(params)),
    ])
}

fn sig_entry_to_cbor(entry: &SigEntry) -> CborValue {
    let mut pairs: Vec<(CborValue, CborValue)> = vec![(
        CborValue::text("cose_sign1"),
        CborValue::Bytes(entry.cose_sign1.clone()),
    )];
    if let Some(cose_key) = &entry.cose_key {
        pairs.push((
            CborValue::text("cose_key"),
            CborValue::Bytes(cose_key.clone()),
        ));
    }
    CborValue::Map(pairs)
}

// ===========================================================================
// Validator — options and result types
// ===========================================================================

/// The validation reading for dual-severity envelope dispositions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ValidatorRole {
    /// The default public reading: an envelope under an unsupported `scheme` /
    /// `kem` / `aead` degrades to opaque and `ENC_UNSUPPORTED` is informational.
    #[default]
    Public,
    /// The recipient verifier and strict sealed-crypto mode: the same condition
    /// is a hard reject — `ENC_UNSUPPORTED` escalates to `error` and co-fires
    /// with the identifier-specific `UNSUPPORTED_*` code.
    RecipientOrStrict,
}

/// Options for [`validate_poe_record`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatorOptions {
    /// Names of the critical extensions this validator implements. Default: the
    /// empty set — a default-configured validator therefore fails every
    /// `crit`-bearing record with `EXTENSION_UNSUPPORTED_CRITICAL`, by design.
    pub supported_critical_extensions: BTreeSet<String>,
    /// The validation reading for dual-severity envelope dispositions.
    pub role: ValidatorRole,
    /// Slot-count resource bound (reference bound 1024; deployments MAY tighten).
    pub max_slots: usize,
    /// Decoded-envelope byte resource bound (reference bound 65536), measured by
    /// re-encoding the decoded `enc` subtree canonically.
    pub max_enc_envelope_bytes: usize,
    /// Upper policy ceiling on Argon2id parameters
    /// (`ENC_PASSPHRASE_PARAMS_EXCEED_POLICY`): a guard against a record that
    /// asks a reader for gigabytes of memory, distinct from the normative
    /// floors. Defaults to the reference ceiling that sealing and opening
    /// enforce, [`PASSPHRASE_ARGON2_CEILING`]; `None` disables it.
    pub passphrase_params_ceiling: Option<PassphraseParams>,
}

impl Default for ValidatorOptions {
    fn default() -> Self {
        Self {
            supported_critical_extensions: BTreeSet::new(),
            role: ValidatorRole::Public,
            max_slots: MAX_SLOTS,
            max_enc_envelope_bytes: MAX_DECODED_ENVELOPE_BYTES,
            passphrase_params_ceiling: Some(PASSPHRASE_ARGON2_CEILING),
        }
    }
}

/// One segment of an issue path: a text map key or an integer array index.
///
/// The segment list is the API form; a dotted string (e.g.
/// `items.0.hashes.sha2-256`) is a display rendering only, so map keys
/// containing `.` need no escaping.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum PathSegment {
    /// A text map key.
    Key(String),
    /// An integer array index.
    Index(usize),
}

impl PathSegment {
    fn key(s: impl Into<String>) -> Self {
        PathSegment::Key(s.into())
    }
}

impl std::fmt::Display for PathSegment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PathSegment::Key(k) => f.write_str(k),
            PathSegment::Index(i) => write!(f, "{i}"),
        }
    }
}

/// One entry in the validator's result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationIssue {
    /// Segments from the record root: text map keys and integer array indices.
    pub path: Vec<PathSegment>,
    /// The canonical taxonomy code.
    pub code: ErrorCode,
    /// The issue's severity.
    pub severity: Severity,
    /// A human-readable explanation. Not part of the parity contract.
    pub message: String,
}

/// The result of structural validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValidateResult {
    /// The record passed: zero error-severity issues. `warning` and `info`
    /// issues (which never fail a record) are carried for inspection.
    Ok {
        /// The decoded record.
        record: Box<PoeRecord>,
        /// Warning-severity issues, sorted.
        warnings: Vec<ValidationIssue>,
        /// Info-severity issues, sorted.
        info: Vec<ValidationIssue>,
    },
    /// The record failed: at least one error-severity issue. The list carries
    /// every collected issue of every severity, sorted.
    Fail {
        /// The full sorted issue list (all severities).
        issues: Vec<ValidationIssue>,
    },
}

impl ValidateResult {
    /// Whether the record passed structural validation.
    #[must_use]
    pub fn is_ok(&self) -> bool {
        matches!(self, ValidateResult::Ok { .. })
    }

    /// The distinct error-severity codes, sorted by registry order.
    #[must_use]
    pub fn error_codes(&self) -> BTreeSet<ErrorCode> {
        match self {
            ValidateResult::Ok { .. } => BTreeSet::new(),
            ValidateResult::Fail { issues } => issues
                .iter()
                .filter(|i| i.severity == Severity::Error)
                .map(|i| i.code)
                .collect(),
        }
    }

    /// The distinct info-severity codes, sorted by registry order.
    #[must_use]
    pub fn info_codes(&self) -> BTreeSet<ErrorCode> {
        match self {
            ValidateResult::Ok { info, .. } => info.iter().map(|i| i.code).collect(),
            ValidateResult::Fail { issues } => issues
                .iter()
                .filter(|i| i.severity == Severity::Info)
                .map(|i| i.code)
                .collect(),
        }
    }
}

// ===========================================================================
// Registries (closed catalogue of this implementation)
// ===========================================================================

// Content-hash algorithm registry. Value = digest length.
const HASH_ALG_LENGTHS: &[(&str, usize)] = &[("sha2-256", 32), ("blake2b-256", 32)];

// Merkle list-commitment algorithm registry. Value = root length.
const MERKLE_COMMIT_ALG_LENGTHS: &[(&str, usize)] = &[("rfc9162-sha256", 32)];

// Content-format (AEAD) registry. Value = the registered `enc.nonce` length.
const AEAD_NONCE_LENGTHS: &[(&str, usize)] = &[("chacha20-poly1305-stream64k", 24)];

// Passphrase KDF registry.
const PASSPHRASE_KDF_ALGS: &[&str] = &["argon2id"];

// Signature-algorithm registry: COSE `alg` labels. `-8` (EdDSA, pinned to
// Ed25519) is the mandatory baseline; `-19` (Ed25519 fully-specified) is
// verified identically when accepted. Anything else is tagged
// `SIGNATURE_UNSUPPORTED` (info-severity) — signatures are optional, so an
// unrecognised algorithm never fails the record by itself.
const KNOWN_SIG_ALG_IDS: &[i64] = &[-8, -19];

// Closed top-level base-key set; everything else is extension namespace.
const TOP_LEVEL_BASE_KEYS: &[&str] = &["v", "items", "merkle", "supersedes", "sigs", "crit"];

// Every numeric wire field is a CBOR unsigned integer pinned to this range and
// handled as an exact integer (the `u64` CBOR argument carries the full wire
// range, so no precision is ever lost before the range check rejects).
const UINT32_MAX: u64 = 0xffff_ffff;

// Argon2id parameter floors.
const ARGON2_FLOORS: [(&str, u64); 3] = [("m", 65_536), ("t", 3), ("p", 1)];

/// Which ciphertext-bearing field a KEM uses, plus its exact lengths.
///
/// A descriptor declares the slot's ciphertext-bearing field and its exact byte
/// length; `wrap` is 48 bytes for every KEM (32-byte CEK + 16-byte AEAD tag).
/// The validator branches on the descriptor so adding a future KEM is a
/// registry edit, not a new code path.
#[derive(Debug, Clone, Copy)]
struct KemSlotDescriptor {
    /// `"epk"` for the classical KEM, `"kem_ct"` for the hybrid KEM.
    field: &'static str,
    /// Exact length of the ciphertext-bearing field.
    field_length: usize,
    /// `wrap` length — 32-byte CEK + 16-byte AEAD tag.
    wrap_length: usize,
    /// The length-mismatch code for the ciphertext-bearing field.
    field_length_code: ErrorCode,
}

fn kem_slot_descriptor(kem: &str) -> Option<KemSlotDescriptor> {
    match kem {
        "x25519" => Some(KemSlotDescriptor {
            field: "epk",
            field_length: 32,
            wrap_length: 48,
            field_length_code: ErrorCode::KemEpkLengthMismatch,
        }),
        "mlkem768x25519" => Some(KemSlotDescriptor {
            field: "kem_ct",
            field_length: 1120,
            wrap_length: 48,
            field_length_code: ErrorCode::KemCtLengthMismatch,
        }),
        _ => None,
    }
}

const SLOT_KEY_UNIVERSE: &[&str] = &["epk", "kem_ct", "wrap"];

fn registry_lookup(registry: &[(&str, usize)], key: &str) -> Option<usize> {
    registry
        .iter()
        .find(|(k, _)| *k == key)
        .map(|(_, len)| *len)
}

/// Whether a key is a vendor (`x-…`) or companion (`<ns>-…`) extension key.
///
/// Vendor form: literal `x-` followed by at least one character. Companion
/// form: one or more ASCII-lowercase letters, a hyphen, then at least one
/// character. In both forms a control character (U+0000–U+001F,
/// U+007F–U+009F) anywhere in the key — including a trailing newline — puts
/// the key outside the namespace.
fn is_extension_key(key: &str) -> bool {
    if key
        .chars()
        .any(|c| matches!(c, '\u{0000}'..='\u{001f}' | '\u{007f}'..='\u{009f}'))
    {
        return false;
    }
    if let Some(rest) = key.strip_prefix("x-") {
        return !rest.is_empty();
    }
    let bytes = key.as_bytes();
    let mut i = 0;
    while i < bytes.len() && bytes[i].is_ascii_lowercase() {
        i += 1;
    }
    i >= 1 && i < bytes.len() && bytes[i] == b'-' && i + 1 < bytes.len()
}

/// Whether an AEAD identifier names a forbidden unauthenticated cipher.
///
/// Reproduces the reference pattern
/// `(?:^|[-_])(?:cbc|ctr|ecb|cfb|ofb)(?:[-_]|$)|^(?:rc4|des|3des)(?:[-_]|$)`
/// (ASCII case-insensitive): a delimited block-cipher mode token in any
/// key-size spelling (`aes-cbc`, `aes-256-cbc`, `des-ede3-cbc`, …), or a
/// leading legacy stream/block cipher. The token delimiters keep authenticated
/// AEADs (`aes-256-gcm`, `chacha20-poly1305-stream64k`) from matching.
fn is_unauthenticated_cipher(aead: &str) -> bool {
    let lower = aead.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let is_delim = |b: u8| b == b'-' || b == b'_';

    // Arm 1: a delimited mode token anywhere.
    for mode in ["cbc", "ctr", "ecb", "cfb", "ofb"] {
        let m = mode.as_bytes();
        let mut start = 0;
        while let Some(rel) = find_subslice(&bytes[start..], m) {
            let idx = start + rel;
            let before_ok = idx == 0 || is_delim(bytes[idx - 1]);
            let after = idx + m.len();
            let after_ok = after == bytes.len() || is_delim(bytes[after]);
            if before_ok && after_ok {
                return true;
            }
            start = idx + 1;
        }
    }

    // Arm 2: a leading legacy cipher token.
    for legacy in ["rc4", "des", "3des"] {
        let l = legacy.as_bytes();
        if bytes.starts_with(l) {
            let after = l.len();
            if after == bytes.len() || is_delim(bytes[after]) {
                return true;
            }
        }
    }
    false
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

// ===========================================================================
// Validator — public entry point
// ===========================================================================

/// Structural validator over canonical-CBOR record-body bytes.
///
/// A pure function: no I/O, no cryptographic signature verification, no
/// decryption, deterministic output for any given `(bytes, options)` pair.
/// Returns the same verdict, the same code set, and the same sorted issue list
/// as the TypeScript and Python SDKs. The record passes iff it emits zero
/// error-severity issues; warning and info issues never fail it.
///
/// Pipeline:
///
/// 1. **Canonical CBOR decode** — every decode failure (malformed bytes,
///    indefinite-length, unsorted/duplicate map keys, non-minimal integers,
///    invalid UTF-8) surfaces as the single `MALFORMED_CBOR` code.
/// 2. **Schema parse** — closed shapes and per-field CBOR types. An entry of
///    `items`, `merkle` or `sigs`, or an envelope, that fails is reported for its
///    shape alone; everything else in the record is still checked.
/// 3. **Domain checks** — cross-field rules, registry membership, URI shape,
///    the encryption-envelope union (typed scheme-1 vs the degrade-to-opaque
///    reading), `sigs[i]` COSE structural decode, `crit[]` shape, exact-integer
///    ranges.
/// 4. **Result emission** — issues sorted path segment-wise (integer segments
///    before text, text by UTF-8 bytes, prefix first, same-path tie-break by
///    registry order); valid iff no error-severity issue.
///
/// This implementation never panics: every failure mode maps to an issue.
#[must_use]
pub fn validate_poe_record(bytes: &[u8], options: &ValidatorOptions) -> ValidateResult {
    // Step 1 — canonical CBOR decode.
    let decoded = match decode_canonical_cbor(bytes) {
        Ok(value) => value,
        Err(cause) => {
            return ValidateResult::Fail {
                issues: vec![issue(
                    ErrorCode::MalformedCbor,
                    Vec::new(),
                    format!("cbor decode failed: {cause}"),
                )],
            };
        }
    };

    // Step 2 — schema parse. An entry or an envelope of the wrong shape is
    // reported for its shape alone; everything else is still checked.
    let mut issues: Vec<ValidationIssue> = Vec::new();
    let Some(record_map) = text_keyed_map(
        &decoded,
        &[],
        ErrorCode::SchemaTypeMismatch,
        "top-level value must be a CBOR map",
        &mut issues,
    ) else {
        return ValidateResult::Fail { issues };
    };
    schema_issues(record_map, &mut issues);
    let items = well_shaped_entries(record_map, "items", &issues);
    let merkle = well_shaped_entries(record_map, "merkle", &issues);
    let sigs = well_shaped_entries(record_map, "sigs", &issues);

    // Step 3 — domain checks. Issues of every severity are collected together;
    // no error-severity issue stops the walk.
    check_cardinality(record_map, &mut issues);
    check_crit(record_map, options, &mut issues);

    // Unknown top-level fields: keys outside the base set that match neither
    // extension-key namespace (typos, control-character keys).
    for key in text_keys(record_map) {
        if TOP_LEVEL_BASE_KEYS.contains(&key) || is_extension_key(key) {
            continue;
        }
        issues.push(issue(
            ErrorCode::SchemaUnknownField,
            vec![PathSegment::key(key)],
            format!("unknown top-level field: {}", quote_for_message(key)),
        ));
    }

    for (i, item) in items {
        check_item(item, i, options, &mut issues);
    }
    for (i, commit) in merkle {
        check_merkle_commit(commit, i, &mut issues);
    }
    for (i, entry) in sigs {
        check_sig_entry(entry, i, &mut issues);
    }

    // Step 4 — result emission.
    let sorted = sort_issues(issues);
    if sorted.iter().any(|i| i.severity == Severity::Error) {
        return ValidateResult::Fail { issues: sorted };
    }
    let warnings = sorted
        .iter()
        .filter(|i| i.severity == Severity::Warning)
        .cloned()
        .collect();
    let info = sorted
        .iter()
        .filter(|i| i.severity == Severity::Info)
        .cloned()
        .collect();
    match record_from_cbor(&decoded) {
        Some(record) => ValidateResult::Ok {
            record: Box::new(record),
            warnings,
            info,
        },
        // record_from_cbor only fails on a shape the schema pass already
        // rejects, so this branch is unreachable for an issue-free record;
        // surface it as a type mismatch rather than panicking.
        None => ValidateResult::Fail {
            issues: vec![issue(
                ErrorCode::SchemaTypeMismatch,
                Vec::new(),
                "record decode produced an unexpected shape".to_string(),
            )],
        },
    }
}

fn issue(code: ErrorCode, path: Vec<PathSegment>, message: String) -> ValidationIssue {
    ValidationIssue {
        path,
        code,
        severity: code.severity(),
        message,
    }
}

// ===========================================================================
// CBOR map accessors
// ===========================================================================

fn as_map(value: &CborValue) -> Option<&[(CborValue, CborValue)]> {
    match value {
        CborValue::Map(pairs) => Some(pairs),
        _ => None,
    }
}

fn map_get<'a>(pairs: &'a [(CborValue, CborValue)], key: &str) -> Option<&'a CborValue> {
    pairs.iter().find_map(|(k, v)| match k {
        CborValue::Text(t) if t == key => Some(v),
        _ => None,
    })
}

fn map_has(pairs: &[(CborValue, CborValue)], key: &str) -> bool {
    map_get(pairs, key).is_some()
}

fn as_bytes(value: &CborValue) -> Option<&[u8]> {
    match value {
        CborValue::Bytes(b) => Some(b),
        _ => None,
    }
}

fn as_text(value: &CborValue) -> Option<&str> {
    match value {
        CborValue::Text(t) => Some(t),
        _ => None,
    }
}

/// The map's text keys, in decoded (canonical) order.
fn text_keys(pairs: &[(CborValue, CborValue)]) -> impl Iterator<Item = &str> {
    pairs.iter().filter_map(|(k, _)| match k {
        CborValue::Text(t) => Some(t.as_str()),
        _ => None,
    })
}

/// The map at a typed grammar position, or `None` after reporting why it is not
/// one. A map with any non-text key has no readable fields, so it is one issue at
/// its own position. Extension values and opaque envelopes admit any CBOR value
/// and never come through here.
fn text_keyed_map<'a>(
    value: &'a CborValue,
    path: &[PathSegment],
    code: ErrorCode,
    message: &str,
    issues: &mut Vec<ValidationIssue>,
) -> Option<&'a [(CborValue, CborValue)]> {
    let Some(pairs) = as_map(value) else {
        issues.push(issue(code, path.to_vec(), message.to_string()));
        return None;
    };
    if pairs.iter().any(|(k, _)| !matches!(k, CborValue::Text(_))) {
        issues.push(issue(
            ErrorCode::SchemaTypeMismatch,
            path.to_vec(),
            "CBOR map carries a non-text key where a text-keyed map is required".to_string(),
        ));
        return None;
    }
    Some(pairs)
}

/// The entries of an array field in which the schema parse found nothing.
fn well_shaped_entries<'a>(
    record_map: &'a [(CborValue, CborValue)],
    field: &str,
    schema_issues: &[ValidationIssue],
) -> Vec<(usize, &'a CborValue)> {
    let Some(CborValue::Array(entries)) = map_get(record_map, field) else {
        return Vec::new();
    };
    let misshapen: BTreeSet<usize> = schema_issues
        .iter()
        .filter_map(|issue| match issue.path.as_slice() {
            [PathSegment::Key(key), PathSegment::Index(i), ..] if key == field => Some(*i),
            _ => None,
        })
        .collect();
    entries
        .iter()
        .enumerate()
        .filter(|(i, _)| !misshapen.contains(i))
        .collect()
}

// ===========================================================================
// Step 2 — schema parse
// ===========================================================================

// The closed-shape gate over the decoded record map. Mirrors the reference
// schema layer exactly: per-field CBOR types, the fixed byte lengths a field
// can assert in isolation (32-byte `supersedes`), the `v == 1` literal, and
// closed-map strictness for `items[i]` / `merkle[i]` / `sigs[i]`. Every issue
// is collected (the walk never stops at the first). Cross-field rules, registry
// membership, URI shape, non-empty-array rules, and integer ranges are domain
// checks so each emits its precise canonical code.
fn schema_issues(record_map: &[(CborValue, CborValue)], out: &mut Vec<ValidationIssue>) {
    // `v == 1` literal.
    match map_get(record_map, "v") {
        None => out.push(issue(
            ErrorCode::SchemaMissingRequired,
            vec![PathSegment::key("v")],
            "missing required field 'v'".to_string(),
        )),
        Some(CborValue::Unsigned(1)) => {}
        Some(_) => out.push(issue(
            ErrorCode::SchemaInvalidLiteral,
            vec![PathSegment::key("v")],
            "v must be the literal 1".to_string(),
        )),
    }

    if let Some(items_raw) = map_get(record_map, "items") {
        match items_raw {
            CborValue::Array(items) => {
                for (i, entry) in items.iter().enumerate() {
                    schema_item_issues(entry, i, out);
                }
            }
            _ => out.push(issue(
                ErrorCode::SchemaTypeMismatch,
                vec![PathSegment::key("items")],
                "items must be a CBOR array".to_string(),
            )),
        }
    }

    if let Some(merkle_raw) = map_get(record_map, "merkle") {
        match merkle_raw {
            CborValue::Array(commits) => {
                for (i, entry) in commits.iter().enumerate() {
                    schema_merkle_issues(entry, i, out);
                }
            }
            _ => out.push(issue(
                ErrorCode::SchemaTypeMismatch,
                vec![PathSegment::key("merkle")],
                "merkle must be a CBOR array".to_string(),
            )),
        }
    }

    if let Some(supersedes) = map_get(record_map, "supersedes") {
        match supersedes {
            CborValue::Bytes(b) if b.len() == 32 => {}
            CborValue::Bytes(b) => out.push(issue(
                ErrorCode::SupersedesTxInvalidLength,
                vec![PathSegment::key("supersedes")],
                format!("supersedes length {} != 32", b.len()),
            )),
            _ => out.push(issue(
                ErrorCode::SchemaTypeMismatch,
                vec![PathSegment::key("supersedes")],
                "supersedes must be a CBOR byte string".to_string(),
            )),
        }
    }

    if let Some(sigs_raw) = map_get(record_map, "sigs") {
        match sigs_raw {
            CborValue::Array(entries) => {
                for (i, entry) in entries.iter().enumerate() {
                    schema_sig_issues(entry, i, out);
                }
            }
            _ => out.push(issue(
                ErrorCode::SchemaTypeMismatch,
                vec![PathSegment::key("sigs")],
                "sigs must be a CBOR array".to_string(),
            )),
        }
    }

    if let Some(crit_raw) = map_get(record_map, "crit") {
        match crit_raw {
            CborValue::Array(entries) => {
                for (i, entry) in entries.iter().enumerate() {
                    if !matches!(entry, CborValue::Text(_)) {
                        out.push(issue(
                            ErrorCode::SchemaTypeMismatch,
                            vec![PathSegment::key("crit"), PathSegment::Index(i)],
                            "crit entry must be a text string".to_string(),
                        ));
                    }
                }
            }
            _ => out.push(issue(
                ErrorCode::SchemaTypeMismatch,
                vec![PathSegment::key("crit")],
                "crit must be a CBOR array of text strings".to_string(),
            )),
        }
    }
}

const ITEM_KEYS: &[&str] = &["hashes", "uris", "enc"];

fn schema_item_issues(entry: &CborValue, i: usize, out: &mut Vec<ValidationIssue>) {
    let base = vec![PathSegment::key("items"), PathSegment::Index(i)];
    let Some(item_map) = text_keyed_map(
        entry,
        &base,
        ErrorCode::SchemaTypeMismatch,
        "items[] entry must be a CBOR map",
        out,
    ) else {
        return;
    };

    match map_get(item_map, "hashes") {
        None => out.push(issue(
            ErrorCode::SchemaMissingRequired,
            with(&base, PathSegment::key("hashes")),
            "item is missing required 'hashes'".to_string(),
        )),
        Some(hashes) => {
            let hashes_path = with(&base, PathSegment::key("hashes"));
            let pairs = text_keyed_map(
                hashes,
                &hashes_path,
                ErrorCode::SchemaTypeMismatch,
                "hashes must be a CBOR map",
                out,
            );
            for (alg, digest) in pairs.unwrap_or_default() {
                if let (CborValue::Text(alg), false) = (alg, matches!(digest, CborValue::Bytes(_)))
                {
                    out.push(issue(
                        ErrorCode::SchemaTypeMismatch,
                        with(&hashes_path, PathSegment::key(alg.clone())),
                        format!(
                            "the digest under hashes key {} must be a CBOR byte string",
                            quote_for_message(alg)
                        ),
                    ));
                }
            }
        }
    }

    if let Some(uris_raw) = map_get(item_map, "uris") {
        schema_uris_issues(uris_raw, &with(&base, PathSegment::key("uris")), out);
    }

    // `enc` is held opaque at the item layer: the typed-vs-opaque dispatch in
    // the domain pass narrows it.

    for key in text_keys(item_map) {
        if !ITEM_KEYS.contains(&key) {
            out.push(issue(
                ErrorCode::SchemaUnknownField,
                with(&base, PathSegment::key(key)),
                format!(
                    "unrecognized key {} in items[] entry",
                    quote_for_message(key)
                ),
            ));
        }
    }
}

fn schema_uris_issues(raw: &CborValue, base: &[PathSegment], out: &mut Vec<ValidationIssue>) {
    match raw {
        CborValue::Array(uris) => {
            for (j, uri) in uris.iter().enumerate() {
                if !matches!(uri, CborValue::Text(_)) {
                    out.push(issue(
                        ErrorCode::SchemaTypeMismatch,
                        with(base, PathSegment::Index(j)),
                        "uris[] entry must be a single text string".to_string(),
                    ));
                }
            }
        }
        _ => out.push(issue(
            ErrorCode::SchemaTypeMismatch,
            base.to_vec(),
            "uris must be a CBOR array of text strings".to_string(),
        )),
    }
}

const MERKLE_KEYS: &[&str] = &["alg", "root", "leaf_count", "uris"];

fn schema_merkle_issues(entry: &CborValue, i: usize, out: &mut Vec<ValidationIssue>) {
    let base = vec![PathSegment::key("merkle"), PathSegment::Index(i)];
    let Some(commit_map) = text_keyed_map(
        entry,
        &base,
        ErrorCode::SchemaTypeMismatch,
        "merkle[] entry must be a CBOR map",
        out,
    ) else {
        return;
    };

    match map_get(commit_map, "alg") {
        None => out.push(issue(
            ErrorCode::SchemaMissingRequired,
            with(&base, PathSegment::key("alg")),
            "merkle entry is missing required 'alg'".to_string(),
        )),
        Some(CborValue::Text(_)) => {}
        Some(_) => out.push(issue(
            ErrorCode::SchemaTypeMismatch,
            with(&base, PathSegment::key("alg")),
            "merkle entry 'alg' must be a text string".to_string(),
        )),
    }

    match map_get(commit_map, "root") {
        None => out.push(issue(
            ErrorCode::SchemaMissingRequired,
            with(&base, PathSegment::key("root")),
            "merkle entry is missing required 'root'".to_string(),
        )),
        Some(CborValue::Bytes(_)) => {}
        Some(_) => out.push(issue(
            ErrorCode::SchemaTypeMismatch,
            with(&base, PathSegment::key("root")),
            "merkle entry 'root' must be a CBOR byte string".to_string(),
        )),
    }

    // `leaf_count` admits any CBOR integer at the schema layer; the domain pass
    // enforces the unsigned type and the `1 .. 2^32 - 1` range with their
    // precise codes.
    match map_get(commit_map, "leaf_count") {
        Some(CborValue::Unsigned(_) | CborValue::Negative(_)) => {}
        None => out.push(issue(
            ErrorCode::SchemaMissingRequired,
            with(&base, PathSegment::key("leaf_count")),
            "merkle entry is missing required 'leaf_count'".to_string(),
        )),
        Some(_) => out.push(issue(
            ErrorCode::SchemaTypeMismatch,
            with(&base, PathSegment::key("leaf_count")),
            "merkle entry 'leaf_count' must be a CBOR integer".to_string(),
        )),
    }

    if let Some(uris_raw) = map_get(commit_map, "uris") {
        schema_uris_issues(uris_raw, &with(&base, PathSegment::key("uris")), out);
    }

    for key in text_keys(commit_map) {
        if !MERKLE_KEYS.contains(&key) {
            out.push(issue(
                ErrorCode::SchemaUnknownField,
                with(&base, PathSegment::key(key)),
                format!(
                    "unrecognized key {} in merkle[] entry",
                    quote_for_message(key)
                ),
            ));
        }
    }
}

const SIG_ENTRY_KEYS: &[&str] = &["cose_sign1", "cose_key"];

fn schema_sig_issues(entry: &CborValue, i: usize, out: &mut Vec<ValidationIssue>) {
    let base = vec![PathSegment::key("sigs"), PathSegment::Index(i)];
    let Some(entry_map) = text_keyed_map(
        entry,
        &base,
        ErrorCode::SigEntryInvalidShape,
        "sigs[] entry must be the closed map {cose_sign1, ? cose_key}",
        out,
    ) else {
        return;
    };

    match map_get(entry_map, "cose_sign1") {
        None => out.push(issue(
            ErrorCode::SigEntryInvalidShape,
            with(&base, PathSegment::key("cose_sign1")),
            "sigs[] entry is missing required 'cose_sign1'".to_string(),
        )),
        Some(CborValue::Bytes(_)) => {}
        Some(_) => out.push(issue(
            ErrorCode::SigEntryInvalidShape,
            with(&base, PathSegment::key("cose_sign1")),
            "sigs[i].cose_sign1 must be a single CBOR byte string".to_string(),
        )),
    }

    if let Some(cose_key) = map_get(entry_map, "cose_key") {
        if !matches!(cose_key, CborValue::Bytes(_)) {
            out.push(issue(
                ErrorCode::SigEntryInvalidShape,
                with(&base, PathSegment::key("cose_key")),
                "sigs[i].cose_key must be a single CBOR byte string".to_string(),
            ));
        }
    }

    for key in text_keys(entry_map) {
        if !SIG_ENTRY_KEYS.contains(&key) {
            out.push(issue(
                ErrorCode::SigEntryInvalidShape,
                with(&base, PathSegment::key(key)),
                format!(
                    "sigs[] entry carries unrecognized key {}",
                    quote_for_message(key)
                ),
            ));
        }
    }
}

fn with(base: &[PathSegment], seg: PathSegment) -> Vec<PathSegment> {
    let mut path = base.to_vec();
    path.push(seg);
    path
}

// ===========================================================================
// Step 3 — domain checks
// ===========================================================================

// Cardinality: a record commits to at least one item or Merkle root
// (SCHEMA_EMPTY_RECORD at the root otherwise), and an array that is present is
// not empty. A record that commits to nothing is reported once, not again at its
// empty arrays. A field that is no array has no count to check.
fn check_cardinality(record_map: &[(CborValue, CborValue)], issues: &mut Vec<ValidationIssue>) {
    let is_empty = |field: &str| matches!(map_get(record_map, field), Some(CborValue::Array(a)) if a.is_empty());
    let commits_to_nothing = ["items", "merkle"]
        .iter()
        .all(|field| !map_has(record_map, field) || is_empty(field));
    if commits_to_nothing {
        issues.push(issue(
            ErrorCode::SchemaEmptyRecord,
            Vec::new(),
            "record must carry at least one of items[] or merkle[] non-empty".to_string(),
        ));
    }
    let fields: &[&str] = if commits_to_nothing {
        &["sigs"]
    } else {
        &["items", "merkle", "sigs"]
    };
    for field in fields.iter().filter(|field| is_empty(field)) {
        issues.push(issue(
            ErrorCode::SchemaTypeMismatch,
            vec![PathSegment::key(*field)],
            format!("{field}[] must be non-empty when present"),
        ));
    }
}

// `crit[]` shape rules plus the per-entry critical-extension support check.
fn check_crit(
    record_map: &[(CborValue, CborValue)],
    options: &ValidatorOptions,
    issues: &mut Vec<ValidationIssue>,
) {
    let Some(CborValue::Array(crit)) = map_get(record_map, "crit") else {
        return;
    };
    // `crit` has `1*` cardinality: an empty array is a malformed shape.
    if crit.is_empty() {
        issues.push(issue(
            ErrorCode::SchemaTypeMismatch,
            vec![PathSegment::key("crit")],
            "crit[] must carry at least one entry when present".to_string(),
        ));
        return;
    }
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    for (i, entry) in crit.iter().enumerate() {
        let Some(name) = as_text(entry) else {
            continue; // already reported by the schema pass
        };
        let path = vec![PathSegment::key("crit"), PathSegment::Index(i)];
        let reason = if TOP_LEVEL_BASE_KEYS.contains(&name) {
            Some(format!(
                "'{name}' is a base key and MUST NOT appear in crit[]"
            ))
        } else if !is_extension_key(name) {
            Some(format!(
                "{} does not match the extension-key form (^x-… or ^[a-z]+-…, no control characters)",
                quote_for_message(name)
            ))
        } else if !map_has(record_map, name) {
            Some(format!(
                "{} is named in crit but absent from the record map",
                quote_for_message(name)
            ))
        } else if seen.contains(name) {
            Some(format!(
                "{} appears more than once in crit[]",
                quote_for_message(name)
            ))
        } else {
            None
        };
        seen.insert(name);
        if let Some(reason) = reason {
            issues.push(issue(ErrorCode::CritShapeInvalid, path, reason));
            continue;
        }
        // Shape-valid entry: accepted iff this validator implements the named
        // extension. The default supported set is empty, so a default-configured
        // validator fails every `crit`-bearing record — by design.
        if !options.supported_critical_extensions.contains(name) {
            issues.push(issue(
                ErrorCode::ExtensionUnsupportedCritical,
                path,
                format!(
                    "crit lists extension {} that this validator does not implement",
                    quote_for_message(name)
                ),
            ));
        }
    }
}

fn check_item(
    item: &CborValue,
    idx: usize,
    options: &ValidatorOptions,
    issues: &mut Vec<ValidationIssue>,
) {
    let Some(item_map) = as_map(item) else {
        return; // unreachable: the schema pass rejected non-map entries
    };
    check_item_hashes(item_map, idx, issues);
    if let Some(uris_raw) = map_get(item_map, "uris") {
        check_uris(
            uris_raw,
            &[
                PathSegment::key("items"),
                PathSegment::Index(idx),
                PathSegment::key("uris"),
            ],
            issues,
        );
    }
    if let Some(enc_raw) = map_get(item_map, "enc") {
        check_item_enc(item_map, enc_raw, idx, options, issues);
    }
}

// Hash-map: non-empty, registry membership, per-algorithm digest length.
fn check_item_hashes(
    item_map: &[(CborValue, CborValue)],
    idx: usize,
    issues: &mut Vec<ValidationIssue>,
) {
    let base = vec![
        PathSegment::key("items"),
        PathSegment::Index(idx),
        PathSegment::key("hashes"),
    ];
    let Some(CborValue::Map(entries)) = map_get(item_map, "hashes") else {
        return; // unreachable: the schema pass pinned hashes to a map
    };
    if entries.is_empty() {
        issues.push(issue(
            ErrorCode::SchemaTypeMismatch,
            base,
            "hashes must be a non-empty CBOR map of <alg-id> -> <digest>".to_string(),
        ));
        return;
    }
    for (alg_key, digest) in entries {
        let (Some(alg), Some(digest)) = (as_text(alg_key), as_bytes(digest)) else {
            continue; // unreachable past the pre-guard + schema pass
        };
        let path = with(&base, PathSegment::key(alg));
        match registry_lookup(HASH_ALG_LENGTHS, alg) {
            None => issues.push(issue(
                ErrorCode::UnsupportedHashAlg,
                path,
                format!("unknown hash alg: {}", quote_for_message(alg)),
            )),
            Some(expected) => {
                if digest.len() != expected {
                    issues.push(issue(
                        ErrorCode::HashDigestLengthMismatch,
                        path,
                        format!(
                            "hashes['{alg}'] digest length {} != {expected}",
                            digest.len()
                        ),
                    ));
                }
            }
        }
    }
}

// URI shape: each entry is one absolute URI in a single text string.
fn check_uris(raw: &CborValue, base: &[PathSegment], issues: &mut Vec<ValidationIssue>) {
    let CborValue::Array(uris) = raw else {
        return; // unreachable: the schema pass pinned uris to an array
    };
    if uris.is_empty() {
        issues.push(issue(
            ErrorCode::SchemaTypeMismatch,
            base.to_vec(),
            "uris[] must be non-empty when present".to_string(),
        ));
        return;
    }
    for (j, uri) in uris.iter().enumerate() {
        if let Some(uri) = as_text(uri) {
            check_one_uri(uri, with(base, PathSegment::Index(j)), issues);
        }
    }
}

fn check_one_uri(uri: &str, path: Vec<PathSegment>, issues: &mut Vec<ValidationIssue>) {
    if let Some(reason) = fetch_set_uri_rejection(uri) {
        issues.push(issue(ErrorCode::InvalidUri, path, reason.to_string()));
    }
}

/// The specific reason `uri` is not a well-formed member of a record's fetch
/// set, or `None` when it is. This is the single source of truth for the
/// fetch-set URI grammar: an absolute URI with no fragment, a scheme in
/// `{ar://, ipfs://}`, an `ar://` body of exactly 43 base64url characters (an
/// Arweave txid), or an `ipfs://` body whose first path segment is a CID valid
/// under the Label 309 profile. RFC 3986 §3.1: the scheme is case-insensitive,
/// so the SCHEME alone is case-folded; the body is matched verbatim — a
/// base64url Arweave txid and a base58btc CID are both case-significant.
///
/// The canonical record validator and every producer-side pre-check delegate
/// here, so a producer can never emit a URI a downstream verifier would reject.
fn fetch_set_uri_rejection(uri: &str) -> Option<&'static str> {
    if uri.contains('#') {
        return Some("URI contains a fragment identifier ('#'), which is forbidden");
    }
    let Some(sep_idx) = uri.find("://") else {
        return Some("URI is not absolute (missing scheme://hierarchical-part)");
    };
    if sep_idx == 0 || !is_uri_scheme(&uri[..sep_idx]) {
        return Some("URI is not absolute (missing scheme://hierarchical-part)");
    }
    let scheme = uri[..sep_idx].to_ascii_lowercase();
    let rest = &uri[sep_idx + "://".len()..];
    match scheme.as_str() {
        "ar" => {
            if is_arweave_txid(rest) {
                None
            } else {
                Some(
                    "ar:// URI does not match `^ar://[A-Za-z0-9_-]{43}$` \
                     (43-char base64url txid, no path/query/fragment)",
                )
            }
        }
        "ipfs" => {
            let (authority, has_path) = match rest.split_once('/') {
                Some((authority, _)) => (authority, true),
                None => (rest, false),
            };
            match parse_cid(authority) {
                None => Some("ipfs:// URI is not a valid CID under the Label 309 profile"),
                Some(ParsedCid { version: 0, .. }) if has_path => Some(
                    "a CIDv0 takes no path under the Label 309 profile; write the CID as CIDv1",
                ),
                Some(_) => None,
            }
        }
        _ => Some("unsupported URI scheme; v1 PoE URI set is {ar://, ipfs://}"),
    }
}

/// Whether `body` is a valid Arweave transaction id: exactly 43 unpadded
/// base64url characters (`[A-Za-z0-9_-]`).
fn is_arweave_txid(body: &str) -> bool {
    body.len() == 43
        && body
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Whether `uri` is a well-formed member of a record's fetch set under the
/// strict Label 309 grammar. Producer helpers call this to reject a malformed
/// content or mirror URI early, using the exact grammar the canonical record
/// validator enforces — the early check and the canonical check can never
/// diverge because they are the same function.
#[must_use]
pub fn is_fetch_set_uri(uri: &str) -> bool {
    fetch_set_uri_rejection(uri).is_none()
}

/// Whether `uri` is an absolute Arweave transaction URI: `ar://` followed by a
/// valid 43-character base64url txid, with no fragment, path, or query.
///
/// This is the exact form a sealed-ciphertext upload receipt carries — the
/// gateway is the only Arweave writer and every sealed ciphertext is stored on
/// Arweave — so the sealed submit path constrains resume-receipt URIs to it.
/// A URI accepted here is always a valid fetch-set member (so the assembled
/// record still passes canonical validation), and its encoded width is fixed at
/// `5 + 43` bytes, which is what keeps the pre-upload exact-size quote exact.
#[must_use]
pub fn is_arweave_tx_uri(uri: &str) -> bool {
    match uri.strip_prefix("ar://") {
        Some(body) => is_arweave_txid(body),
        None => false,
    }
}

/// `^[a-z][a-z0-9+.-]*$`, case-insensitive (RFC 3986 §3.1 scheme grammar).
fn is_uri_scheme(scheme: &str) -> bool {
    let bytes = scheme.as_bytes();
    match bytes.first() {
        Some(b) if b.is_ascii_alphabetic() => {}
        _ => return false,
    }
    bytes[1..]
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || b == b'+' || b == b'.' || b == b'-')
}

// ===========================================================================
// Encryption envelope — the typed-vs-opaque union
// ===========================================================================
//
// `enc = enc-scheme-1 / enc-opaque`. The disposition is decided by identifier
// support, never by shape success:
//
//   - When `scheme`, `kem`, and `aead` are ALL supported identifiers, the
//     envelope is held to the full scheme-1 shape and key-path rules; an
//     envelope that fails them is rejected with its typed code, never
//     reclassified as opaque.
//   - When any of the three names an identifier this implementation does not
//     support, the envelope becomes OPAQUE: no shape, length, or key-path rule
//     is applied against an unknown identifier; the item is tagged
//     ENC_UNSUPPORTED (info in the public reading; error co-firing with the
//     identifier-specific UNSUPPORTED_* code in the recipient role / strict
//     sealed-crypto mode).
//   - Carve-out: an `aead` naming a forbidden unauthenticated cipher family is
//     rejected UNAUTHENTICATED_CIPHER_FORBIDDEN in every role — a recognised
//     hazard, not an unknown identifier.
//
// The content-hash binding (ENC_REQUIRES_CONTENT_HASH) inspects the item's
// `hashes` map, not the envelope, so it applies even under an opaque envelope.

fn check_item_enc(
    item_map: &[(CborValue, CborValue)],
    raw_enc: &CborValue,
    idx: usize,
    options: &ValidatorOptions,
    issues: &mut Vec<ValidationIssue>,
) {
    let enc_path = vec![
        PathSegment::key("items"),
        PathSegment::Index(idx),
        PathSegment::key("enc"),
    ];

    // Content-hash binding: an `enc`-bearing item MUST commit to at least one
    // REGISTERED content hash — the ciphertext is otherwise bound to no
    // plaintext digest. A presence check, not a non-empty check: `{md5: …}`
    // fails it (and MAY co-fire with UNSUPPORTED_HASH_ALG on the same item).
    let has_content_hash = matches!(map_get(item_map, "hashes"), Some(CborValue::Map(pairs))
        if pairs.iter().any(|(k, _)| matches!(k, CborValue::Text(alg)
            if registry_lookup(HASH_ALG_LENGTHS, alg).is_some())));
    if !has_content_hash {
        issues.push(issue(
            ErrorCode::EncRequiresContentHash,
            enc_path.clone(),
            "item carries `enc` but `hashes` has no registered content-hash entry \
             (sha2-256 or blake2b-256)"
                .to_string(),
        ));
    }

    let Some(enc_map) = text_keyed_map(
        raw_enc,
        &enc_path,
        ErrorCode::SchemaTypeMismatch,
        "enc must be a CBOR map",
        issues,
    ) else {
        return;
    };

    // Decoded-envelope byte resource bound — a generic decode limit that
    // applies in every reading, opaque included. Canonical decode → canonical
    // encode is byte-identical, so re-encoding the decoded envelope measures
    // exactly the wire bytes of the `enc` subtree.
    if let Ok(envelope_bytes) = encode_canonical_cbor(raw_enc) {
        if envelope_bytes.len() > options.max_enc_envelope_bytes {
            issues.push(issue(
                ErrorCode::EncEnvelopeTooLarge,
                enc_path.clone(),
                format!(
                    "decoded envelope is {} bytes; the resource bound is {}",
                    envelope_bytes.len(),
                    options.max_enc_envelope_bytes
                ),
            ));
        }
    }

    // `scheme` is structurally required in BOTH readings, as a CBOR unsigned
    // integer (the opaque grammar admits any uint; the typed grammar pins 1).
    let scheme = match map_get(enc_map, "scheme") {
        None => {
            issues.push(issue(
                ErrorCode::SchemaMissingRequired,
                with(&enc_path, PathSegment::key("scheme")),
                "enc.scheme is required".to_string(),
            ));
            return;
        }
        Some(CborValue::Unsigned(n)) => *n,
        Some(_) => {
            issues.push(issue(
                ErrorCode::SchemaTypeMismatch,
                with(&enc_path, PathSegment::key("scheme")),
                "enc.scheme must be a CBOR unsigned integer".to_string(),
            ));
            return;
        }
    };

    // Forbidden-cipher carve-out: rejected in every role, never opaque.
    let aead = map_get(enc_map, "aead");
    if let Some(CborValue::Text(aead)) = aead {
        if is_unauthenticated_cipher(aead) {
            issues.push(issue(
                ErrorCode::UnauthenticatedCipherForbidden,
                with(&enc_path, PathSegment::key("aead")),
                format!(
                    "{} is an unauthenticated cipher; \
                     Label 309 mandates an authenticated (AEAD) cipher",
                    quote_for_message(aead)
                ),
            ));
            return;
        }
    }

    // Unknown-envelope rule: collect every identifier outside the implemented
    // set. A non-text `kem` / `aead` is not an identifier at all — it is a type
    // violation of whichever reading applies, handled by the typed pass below.
    let kem = map_get(enc_map, "kem");
    let mut unsupported: Vec<(&'static str, ErrorCode, String)> = Vec::new();
    if scheme != 1 {
        unsupported.push((
            "scheme",
            ErrorCode::UnsupportedEnvelopeScheme,
            scheme.to_string(),
        ));
    }
    if let Some(CborValue::Text(kem)) = kem {
        if kem_slot_descriptor(kem).is_none() {
            unsupported.push(("kem", ErrorCode::UnsupportedKemAlg, kem.clone()));
        }
    }
    if let Some(CborValue::Text(aead)) = aead {
        if registry_lookup(AEAD_NONCE_LENGTHS, aead).is_none() {
            unsupported.push(("aead", ErrorCode::UnsupportedAeadAlg, aead.clone()));
        }
    }
    if !unsupported.is_empty() {
        // Degrade to opaque: the envelope is bounded metadata only. No shape,
        // length, nonce, slot, or key-path rule may be applied against an
        // unknown identifier.
        let named = unsupported
            .iter()
            .map(|(field, _, id)| format!("{field}={}", quote_for_message(id)))
            .collect::<Vec<_>>()
            .join(", ");
        let message = format!(
            "envelope uses identifiers this implementation does not support ({named}); \
             the envelope is opaque and only the content-hash claim is validated"
        );
        match options.role {
            ValidatorRole::RecipientOrStrict => {
                issues.push(ValidationIssue {
                    path: enc_path.clone(),
                    code: ErrorCode::EncUnsupported,
                    severity: Severity::Error,
                    message,
                });
                for (field, code, id) in unsupported {
                    issues.push(issue(
                        code,
                        with(&enc_path, PathSegment::key(field)),
                        format!("enc.{field} {} is not supported", quote_for_message(&id)),
                    ));
                }
            }
            ValidatorRole::Public => issues.push(ValidationIssue {
                path: enc_path.clone(),
                code: ErrorCode::EncUnsupported,
                severity: Severity::Info,
                message,
            }),
        }
        return;
    }

    // Fully supported identifiers → the typed scheme-1 pass is mandatory. An
    // envelope that fails its shape is not judged further.
    let parse = enc_scheme1_schema_issues(enc_map, &enc_path);
    if !parse.is_empty() {
        issues.extend(parse);
        return;
    }
    check_scheme1_envelope(enc_map, &enc_path, options, issues);
}

const ENC_KEYS: &[&str] = &[
    "scheme",
    "aead",
    "kem",
    "nonce",
    "slots",
    "slots_mac",
    "passphrase",
];
const PASSPHRASE_KEYS: &[&str] = &["alg", "salt", "params"];

// The closed scheme-1 envelope shape, applied only when `scheme` / `kem` /
// `aead` are all supported identifiers. Every issue is collected; any issue
// forecloses the key-path / length / registry domain rules below.
fn enc_scheme1_schema_issues(
    enc_map: &[(CborValue, CborValue)],
    enc_path: &[PathSegment],
) -> Vec<ValidationIssue> {
    let mut out = Vec::new();

    // `scheme` is the literal 1 — guaranteed by the dispatch.

    match map_get(enc_map, "aead") {
        None => out.push(issue(
            ErrorCode::SchemaMissingRequired,
            with(enc_path, PathSegment::key("aead")),
            "enc.aead is required".to_string(),
        )),
        Some(CborValue::Text(_)) => {}
        Some(_) => out.push(issue(
            ErrorCode::SchemaTypeMismatch,
            with(enc_path, PathSegment::key("aead")),
            "enc.aead must be a text string".to_string(),
        )),
    }

    if let Some(kem) = map_get(enc_map, "kem") {
        if !matches!(kem, CborValue::Text(_)) {
            out.push(issue(
                ErrorCode::SchemaTypeMismatch,
                with(enc_path, PathSegment::key("kem")),
                "enc.kem must be a text string".to_string(),
            ));
        }
    }

    match map_get(enc_map, "nonce") {
        None => out.push(issue(
            ErrorCode::SchemaMissingRequired,
            with(enc_path, PathSegment::key("nonce")),
            "enc.nonce is required".to_string(),
        )),
        Some(CborValue::Bytes(_)) => {}
        Some(_) => out.push(issue(
            ErrorCode::SchemaTypeMismatch,
            with(enc_path, PathSegment::key("nonce")),
            "enc.nonce must be a CBOR byte string".to_string(),
        )),
    }

    if let Some(slots_raw) = map_get(enc_map, "slots") {
        match slots_raw {
            CborValue::Array(slots) => {
                let slots_base = with(enc_path, PathSegment::key("slots"));
                for (j, slot) in slots.iter().enumerate() {
                    let slot_path = with(&slots_base, PathSegment::Index(j));
                    let Some(slot_map) = text_keyed_map(
                        slot,
                        &slot_path,
                        ErrorCode::EncSlotInvalidShape,
                        "recipient slot must be a CBOR map",
                        &mut out,
                    ) else {
                        continue;
                    };
                    // The slot shape here is deliberately PERMISSIVE: which
                    // ciphertext-bearing field is required depends on the
                    // envelope-level `kem`, so the KEM-driven domain gate emits
                    // the precise codes. Only per-field CBOR types are pinned.
                    for field in SLOT_KEY_UNIVERSE {
                        if let Some(value) = map_get(slot_map, field) {
                            if !matches!(value, CborValue::Bytes(_)) {
                                out.push(issue(
                                    ErrorCode::EncSlotInvalidShape,
                                    with(&slot_path, PathSegment::key(*field)),
                                    format!("slot.{field} must be a CBOR byte string"),
                                ));
                            }
                        }
                    }
                }
            }
            _ => out.push(issue(
                ErrorCode::SchemaTypeMismatch,
                with(enc_path, PathSegment::key("slots")),
                "enc.slots must be a CBOR array".to_string(),
            )),
        }
    }

    if let Some(slots_mac) = map_get(enc_map, "slots_mac") {
        match slots_mac {
            CborValue::Bytes(mac) => {
                if mac.len() != 32 {
                    out.push(issue(
                        ErrorCode::EncSlotsMacInvalidLength,
                        with(enc_path, PathSegment::key("slots_mac")),
                        format!("slots_mac length {} != 32", mac.len()),
                    ));
                }
            }
            _ => out.push(issue(
                ErrorCode::SchemaTypeMismatch,
                with(enc_path, PathSegment::key("slots_mac")),
                "enc.slots_mac must be a CBOR byte string".to_string(),
            )),
        }
    }

    if let Some(passphrase) = map_get(enc_map, "passphrase") {
        let pp_path = with(enc_path, PathSegment::key("passphrase"));
        let block = text_keyed_map(
            passphrase,
            &pp_path,
            ErrorCode::SchemaTypeMismatch,
            "enc.passphrase must be a CBOR map",
            &mut out,
        );
        if let Some(pp_map) = block {
            match map_get(pp_map, "alg") {
                None => out.push(issue(
                    ErrorCode::SchemaMissingRequired,
                    with(&pp_path, PathSegment::key("alg")),
                    "passphrase.alg is required".to_string(),
                )),
                Some(CborValue::Text(_)) => {}
                Some(_) => out.push(issue(
                    ErrorCode::SchemaTypeMismatch,
                    with(&pp_path, PathSegment::key("alg")),
                    "passphrase.alg must be a text string".to_string(),
                )),
            }
            match map_get(pp_map, "salt") {
                // An absent salt maps to the same code as a wrong-typed
                // one — the reference schema layer expresses the salt as a
                // byte string carrying its own length refinements, so its
                // absence surfaces as the type violation of that shape.
                None => out.push(issue(
                    ErrorCode::SchemaTypeMismatch,
                    with(&pp_path, PathSegment::key("salt")),
                    "passphrase.salt must be a CBOR byte string of 16..64 bytes".to_string(),
                )),
                Some(CborValue::Bytes(salt)) => {
                    if salt.len() < 16 {
                        out.push(issue(
                            ErrorCode::EncPassphraseSaltTooShort,
                            with(&pp_path, PathSegment::key("salt")),
                            format!("passphrase.salt length {} < 16", salt.len()),
                        ));
                    } else if salt.len() > 64 {
                        out.push(issue(
                            ErrorCode::EncPassphraseSaltTooLong,
                            with(&pp_path, PathSegment::key("salt")),
                            format!("passphrase.salt length {} > 64", salt.len()),
                        ));
                    }
                }
                Some(_) => out.push(issue(
                    ErrorCode::SchemaTypeMismatch,
                    with(&pp_path, PathSegment::key("salt")),
                    "passphrase.salt must be a CBOR byte string".to_string(),
                )),
            }
            match map_get(pp_map, "params") {
                None => out.push(issue(
                    ErrorCode::SchemaMissingRequired,
                    with(&pp_path, PathSegment::key("params")),
                    "passphrase.params is required".to_string(),
                )),
                Some(params) => {
                    text_keyed_map(
                        params,
                        &with(&pp_path, PathSegment::key("params")),
                        ErrorCode::SchemaTypeMismatch,
                        "passphrase.params must be a CBOR map",
                        &mut out,
                    );
                }
            }
            for key in text_keys(pp_map) {
                if !PASSPHRASE_KEYS.contains(&key) {
                    out.push(issue(
                        ErrorCode::SchemaUnknownField,
                        with(&pp_path, PathSegment::key(key)),
                        format!(
                            "unrecognized key {} in passphrase block",
                            quote_for_message(key)
                        ),
                    ));
                }
            }
        }
    }

    for key in text_keys(enc_map) {
        if !ENC_KEYS.contains(&key) {
            out.push(issue(
                ErrorCode::SchemaUnknownField,
                with(enc_path, PathSegment::key(key)),
                format!(
                    "unrecognized key {} in a supported enc envelope",
                    quote_for_message(key)
                ),
            ));
        }
    }

    out
}

fn check_scheme1_envelope(
    enc_map: &[(CborValue, CborValue)],
    enc_path: &[PathSegment],
    options: &ValidatorOptions,
    issues: &mut Vec<ValidationIssue>,
) {
    // The schema sub-pass pinned the field types, so the accessors below see
    // their expected shapes.
    let aead = map_get(enc_map, "aead").and_then(as_text).unwrap_or("");
    let kem = map_get(enc_map, "kem").and_then(as_text);

    // Nonce length is registered per content format. Checked only under a
    // supported `aead` — which is guaranteed on this path.
    if let (Some(expected), Some(nonce)) = (
        registry_lookup(AEAD_NONCE_LENGTHS, aead),
        map_get(enc_map, "nonce").and_then(as_bytes),
    ) {
        if nonce.len() != expected {
            issues.push(issue(
                ErrorCode::NonceLengthMismatch,
                with(enc_path, PathSegment::key("nonce")),
                format!("nonce length {} != {expected} for {aead}", nonce.len()),
            ));
        }
    }

    // Key-path cross-field rules. Exactly one of `slots` / `passphrase` is
    // present; `passphrase` forbids `kem`, `slots`, and `slots_mac`; `slots`
    // requires both `kem` and `slots_mac`; `slots_mac` binds nothing without
    // `slots`. Each independent rule emits its own code — they co-fire where
    // several apply.
    let has_slots = map_has(enc_map, "slots");
    let has_slots_mac = map_has(enc_map, "slots_mac");
    let has_passphrase = map_has(enc_map, "passphrase");
    let has_kem = kem.is_some();

    if has_passphrase && (has_slots || has_slots_mac || has_kem) {
        issues.push(issue(
            ErrorCode::EncExclusivityViolation,
            enc_path.to_vec(),
            "enc.passphrase is mutually exclusive with kem / slots / slots_mac; \
             exactly one key path is allowed"
                .to_string(),
        ));
    }
    if has_slots && !has_slots_mac {
        issues.push(issue(
            ErrorCode::EncSlotsMacRequired,
            enc_path.to_vec(),
            "enc.slots present but enc.slots_mac absent".to_string(),
        ));
    }
    if has_slots_mac && !has_slots {
        issues.push(issue(
            ErrorCode::EncSlotsRequired,
            enc_path.to_vec(),
            "enc.slots_mac present but enc.slots absent".to_string(),
        ));
    }
    if has_slots && !has_kem {
        issues.push(issue(
            ErrorCode::EncKemRequired,
            enc_path.to_vec(),
            "enc.slots present but enc.kem absent".to_string(),
        ));
    }
    if !has_slots && !has_passphrase {
        issues.push(issue(
            ErrorCode::EncNoKeyPath,
            enc_path.to_vec(),
            "enc requires either slots or passphrase — no on-chain key path otherwise".to_string(),
        ));
    }

    if let Some(CborValue::Array(slots)) = map_get(enc_map, "slots") {
        let slots_path = with(enc_path, PathSegment::key("slots"));
        if slots.is_empty() {
            issues.push(issue(
                ErrorCode::EncSlotsEmpty,
                slots_path,
                "slots[] must carry at least one slot".to_string(),
            ));
        } else if slots.len() > options.max_slots {
            // Slot-count resource bound: reject before walking any slot, so a
            // hostile record cannot drive unbounded per-slot work.
            issues.push(issue(
                ErrorCode::EncSlotsTooMany,
                slots_path,
                format!(
                    "slots length {} exceeds the slot-count bound {}",
                    slots.len(),
                    options.max_slots
                ),
            ));
        } else if let Some(descriptor) = kem.and_then(kem_slot_descriptor) {
            // Per-slot KEK uniqueness: the zero-nonce per-slot wrap is safe
            // only because each slot draws fresh KEM randomness; two slots
            // sharing the same encapsulation material would derive the same
            // KEK. Reject the repeat before any cryptographic layer would.
            let mut seen_kem_material: std::collections::HashSet<&[u8]> =
                std::collections::HashSet::new();
            for (j, slot) in slots.iter().enumerate() {
                let slot_path = with(&slots_path, PathSegment::Index(j));
                let Some(slot_map) = as_map(slot) else {
                    continue; // the schema sub-pass already rejected non-map slots
                };
                check_slot_shape(slot_map, descriptor, kem.unwrap_or(""), &slot_path, issues);
                if let Some(material) = map_get(slot_map, descriptor.field).and_then(as_bytes) {
                    if !seen_kem_material.insert(material) {
                        issues.push(issue(
                            ErrorCode::EncSlotsDuplicateKemMaterial,
                            with(&slot_path, PathSegment::key(descriptor.field)),
                            format!(
                                "slot {j} {} duplicates an earlier slot — \
                                 per-slot KEK uniqueness is violated",
                                descriptor.field
                            ),
                        ));
                    }
                }
            }
        }
    }

    if has_passphrase {
        if let Some(pp_map) = map_get(enc_map, "passphrase").and_then(as_map) {
            check_passphrase_block(
                pp_map,
                &with(enc_path, PathSegment::key("passphrase")),
                options,
                issues,
            );
        }
    }
}

// KEM-driven per-slot shape gate. The descriptor for the declared envelope
// `kem` pins which ciphertext-bearing field MUST be present at what exact
// length, and forbids everything else: the other KEM's field, any stray key
// (a slot is a CLOSED 2-key map), and a missing required field all surface as
// ENC_SLOT_INVALID_SHAPE.
fn check_slot_shape(
    slot_map: &[(CborValue, CborValue)],
    descriptor: KemSlotDescriptor,
    kem: &str,
    slot_path: &[PathSegment],
    issues: &mut Vec<ValidationIssue>,
) {
    let foreign_field = if descriptor.field == "epk" {
        "kem_ct"
    } else {
        "epk"
    };
    if map_has(slot_map, foreign_field) {
        issues.push(issue(
            ErrorCode::EncSlotInvalidShape,
            with(slot_path, PathSegment::key(foreign_field)),
            format!(
                "slot carries '{foreign_field}' but kem='{kem}' expects '{}'",
                descriptor.field
            ),
        ));
    }
    for key in text_keys(slot_map) {
        if !SLOT_KEY_UNIVERSE.contains(&key) {
            issues.push(issue(
                ErrorCode::EncSlotInvalidShape,
                with(slot_path, PathSegment::key(key)),
                format!(
                    "slot carries unexpected key {}; a slot is a 2-key map {{{}, wrap}}",
                    quote_for_message(key),
                    descriptor.field
                ),
            ));
        }
    }

    match map_get(slot_map, descriptor.field).and_then(as_bytes) {
        None => issues.push(issue(
            ErrorCode::EncSlotInvalidShape,
            with(slot_path, PathSegment::key(descriptor.field)),
            format!(
                "slot for kem='{kem}' is missing required '{}'",
                descriptor.field
            ),
        )),
        Some(ct_field) => {
            if ct_field.len() != descriptor.field_length {
                issues.push(issue(
                    descriptor.field_length_code,
                    with(slot_path, PathSegment::key(descriptor.field)),
                    format!(
                        "slot.{} length {} != {} for {kem}",
                        descriptor.field,
                        ct_field.len(),
                        descriptor.field_length
                    ),
                ));
            }
        }
    }

    match map_get(slot_map, "wrap").and_then(as_bytes) {
        None => issues.push(issue(
            ErrorCode::EncSlotInvalidShape,
            with(slot_path, PathSegment::key("wrap")),
            format!("slot for kem='{kem}' is missing required 'wrap'"),
        )),
        Some(wrap) => {
            if wrap.len() != descriptor.wrap_length {
                issues.push(issue(
                    ErrorCode::WrapLengthMismatch,
                    with(slot_path, PathSegment::key("wrap")),
                    format!(
                        "slot.wrap length {} != {}",
                        wrap.len(),
                        descriptor.wrap_length
                    ),
                ));
            }
        }
    }
}

// Passphrase block: KDF registry membership, then the registered algorithm's
// CLOSED parameter map with exact-integer range, floors, and the deployment
// ceiling. Salt bounds are schema-layer refinements and have already fired.
fn check_passphrase_block(
    pp_map: &[(CborValue, CborValue)],
    pp_path: &[PathSegment],
    options: &ValidatorOptions,
    issues: &mut Vec<ValidationIssue>,
) {
    let alg = map_get(pp_map, "alg").and_then(as_text).unwrap_or("");
    if !PASSPHRASE_KDF_ALGS.contains(&alg) {
        issues.push(issue(
            ErrorCode::EncPassphraseAlgUnsupported,
            with(pp_path, PathSegment::key("alg")),
            format!("unknown passphrase kdf alg: {}", quote_for_message(alg)),
        ));
        return; // no algorithm-specific params rule can apply
    }

    // argon2id: `params` is the CLOSED map of exactly {m, t, p}.
    let params_path = with(pp_path, PathSegment::key("params"));
    let Some(CborValue::Map(params)) = map_get(pp_map, "params") else {
        return; // unreachable: the schema sub-pass pinned params to a map
    };
    for key in text_keys(params) {
        if !matches!(key, "m" | "t" | "p") {
            issues.push(issue(
                ErrorCode::SchemaUnknownField,
                with(&params_path, PathSegment::key(key)),
                format!("unknown argon2id params field: {}", quote_for_message(key)),
            ));
        }
    }

    let ceiling = options.passphrase_params_ceiling;
    for (name, floor) in ARGON2_FLOORS {
        let path = with(&params_path, PathSegment::key(name));
        let value = match map_get(params, name) {
            None => {
                issues.push(issue(
                    ErrorCode::SchemaMissingRequired,
                    path,
                    format!("argon2id params.{name} is required"),
                ));
                continue;
            }
            Some(CborValue::Unsigned(n)) => *n,
            Some(_) => {
                // Exact-integer discipline: a negative integer is a different
                // CBOR major type and is never a uint.
                issues.push(issue(
                    ErrorCode::SchemaTypeMismatch,
                    path,
                    format!("argon2id params.{name} must be a CBOR unsigned integer"),
                ));
                continue;
            }
        };
        if value > UINT32_MAX {
            issues.push(issue(
                ErrorCode::SchemaTypeMismatch,
                path,
                format!("argon2id params.{name} exceeds the pinned wire range 0 .. 2^32 - 1"),
            ));
            continue;
        }
        if value < floor {
            issues.push(issue(
                ErrorCode::EncPassphraseArgon2ParamsTooLow,
                path,
                format!("argon2id requires {name} >= {floor}"),
            ));
            continue;
        }
        if let Some(ceiling) = ceiling {
            let max = match name {
                "m" => ceiling.m,
                "t" => ceiling.t,
                _ => ceiling.p,
            };
            if value > max {
                issues.push(issue(
                    ErrorCode::EncPassphraseParamsExceedPolicy,
                    path,
                    format!(
                        "argon2id params.{name} = {value} exceeds the deployment ceiling {max}"
                    ),
                ));
            }
        }
    }
}

// ===========================================================================
// Merkle commitments
// ===========================================================================

fn check_merkle_commit(commit: &CborValue, idx: usize, issues: &mut Vec<ValidationIssue>) {
    let base = vec![PathSegment::key("merkle"), PathSegment::Index(idx)];
    let Some(commit_map) = as_map(commit) else {
        return; // unreachable: the schema pass rejected non-map entries
    };

    let alg = map_get(commit_map, "alg").and_then(as_text).unwrap_or("");
    match registry_lookup(MERKLE_COMMIT_ALG_LENGTHS, alg) {
        None => issues.push(issue(
            ErrorCode::UnsupportedMerkleCommitAlg,
            with(&base, PathSegment::key("alg")),
            format!("unknown merkle commitment alg: {}", quote_for_message(alg)),
        )),
        Some(expected) => {
            if let Some(root) = map_get(commit_map, "root").and_then(as_bytes) {
                if root.len() != expected {
                    issues.push(issue(
                        ErrorCode::HashDigestLengthMismatch,
                        with(&base, PathSegment::key("root")),
                        format!(
                            "merkle entry root length {} != {expected} for {alg}",
                            root.len()
                        ),
                    ));
                }
            }
        }
    }

    // `leaf_count` is REQUIRED and pinned to `1 .. 2^32 − 1`, compared as an
    // exact integer (the CBOR argument is exact, so 2^53 + 1 cannot round to a
    // boundary value before rejection). A negative value is a CBOR type
    // violation (nint where uint is required), distinct from an out-of-range
    // unsigned value.
    match map_get(commit_map, "leaf_count") {
        Some(CborValue::Unsigned(n)) => {
            if !(1..=UINT32_MAX).contains(n) {
                issues.push(issue(
                    ErrorCode::SchemaMerkleLeafCountInvalid,
                    with(&base, PathSegment::key("leaf_count")),
                    format!("leaf_count {n} is outside the pinned range 1 .. 2^32 - 1"),
                ));
            }
        }
        Some(CborValue::Negative(_)) => issues.push(issue(
            ErrorCode::SchemaTypeMismatch,
            with(&base, PathSegment::key("leaf_count")),
            "leaf_count must be a CBOR unsigned integer".to_string(),
        )),
        _ => {} // unreachable: the schema pass pinned leaf_count to an integer
    }

    if let Some(uris_raw) = map_get(commit_map, "uris") {
        check_uris(uris_raw, &with(&base, PathSegment::key("uris")), issues);
    }
}

// ===========================================================================
// Record-level signature entries
// ===========================================================================

fn check_sig_entry(entry: &CborValue, idx: usize, issues: &mut Vec<ValidationIssue>) {
    let base = vec![PathSegment::key("sigs"), PathSegment::Index(idx)];
    let Some(entry_map) = as_map(entry) else {
        return; // unreachable: the schema pass rejected non-map entries
    };

    // The `cose_key` checks that hold under any algorithm run FIRST: a leaked
    // private scalar must be named even when the COSE_Sign1 is also malformed.
    let key_path = || with(&base, PathSegment::key("cose_key"));
    let cose_key = match map_get(entry_map, "cose_key").and_then(as_bytes) {
        Some(key_bytes) => match inspect_cose_key(key_bytes, idx, key_path()) {
            Ok(key) => Some(key),
            Err(key_issue) => {
                issues.push(key_issue);
                return;
            }
        },
        None => None,
    };

    let Some(cose_bytes) = map_get(entry_map, "cose_sign1").and_then(as_bytes) else {
        return; // unreachable: the schema pass requires a byte-string cose_sign1
    };
    let cose = match decode_cose_sign1(cose_bytes) {
        Ok(c) => c,
        Err(cause) => {
            issues.push(issue(ErrorCode::MalformedSigCoseSign1, base, cause.detail));
            return;
        }
    };

    // Detached-only: the COSE_Sign1 payload MUST be CBOR null. An attached
    // payload — even zero-length — is rejected; a producer chaining a CIP-30
    // signData result must null the payload before embedding.
    if cose.payload.is_some() {
        issues.push(issue(
            ErrorCode::MalformedSigCoseSign1,
            base,
            "COSE_Sign1 payload must be null (detached); attached form forbidden".to_string(),
        ));
        return;
    }

    // Signature-algorithm registry check (info severity: signatures are
    // optional, so an unrecognised algorithm never fails the record alone). An
    // absent `alg`, or one that is no integer, names no registered algorithm
    // either.
    let names_registered_alg = cose
        .protected_header
        .alg()
        .is_some_and(|a| KNOWN_SIG_ALG_IDS.contains(&a));
    if !names_registered_alg {
        issues.push(issue(
            ErrorCode::SignatureUnsupported,
            base.clone(),
            "COSE_Sign1 protected alg not in {-8, -19}".to_string(),
        ));
    } else if let Some(key) = &cose_key {
        // What an inline key must look like is the algorithm's business: the
        // Ed25519 shape is asked only of a signature that names Ed25519.
        if let Some(key_issue) = inspect_ed25519_cose_key(key, idx, key_path()) {
            issues.push(key_issue);
            return;
        }
    }

    // Path-1 (32-byte protected-header `kid`) and path-2 (`cose_key` sidecar)
    // are mutually exclusive.
    if cose.protected_header.kid().is_some() && cose_key.is_some() {
        issues.push(issue(
            ErrorCode::SigEntryKidCoseKeyConflict,
            base,
            "sigs[i] carries both a 32-byte protected `kid` (path 1) and an inline \
             `cose_key` (path 2); paths are mutually exclusive"
                .to_string(),
        ));
    }
}

/// A CBOR value that can be a COSE label or a COSE key type: an integer or a
/// text string.
fn is_cose_label(value: &CborValue) -> bool {
    matches!(
        value,
        CborValue::Unsigned(_) | CborValue::Negative(_) | CborValue::Text(_)
    )
}

/// The label under which a COSE_Key carries private key material, if it does.
///
/// The labels are those of the IANA COSE Key Type Parameters registry, by key
/// type (label 1): RSA (3) carries the private exponent, the primes and the
/// CRT values under -3 to -12, a symmetric key (4) is its own secret under -1,
/// and an algorithm key pair (7) carries `priv` under -2. OKP (1) and EC2 (2)
/// carry the private scalar `d` under -4.
///
/// Label -4 counts as private under every key type, also one that is absent,
/// unregistered or misshapen: a key that cannot be classified must not slip a
/// private scalar past the guard.
fn private_key_label(key: &[(CborValue, CborValue)]) -> Option<i64> {
    if int_keyed_get(key, -4).is_some() {
        return Some(-4);
    }
    let by_key_type: &[i64] = match int_keyed_get(key, 1).and_then(int_value) {
        Some(3) => &[-3, -5, -6, -7, -8, -9, -10, -11, -12],
        Some(4) => &[-1],
        Some(7) => &[-2],
        _ => &[],
    };
    by_key_type
        .iter()
        .copied()
        .find(|label| int_keyed_get(key, *label).is_some())
}

/// Whether an encoded COSE_Key carries private key material. Bytes that are
/// not a canonical CBOR map carry none that could be read.
pub(crate) fn cose_key_holds_private_material(key_bytes: &[u8]) -> bool {
    match decode_canonical_cbor(key_bytes) {
        Ok(CborValue::Map(key)) => private_key_label(&key).is_some(),
        _ => false,
    }
}

// COSE_Key inspector (path-2 `sigs[i].cose_key` blob): the checks that hold
// whatever algorithm the signature names. Returns the decoded map.
//   1. Private-material guard (FIRST) → SIG_PRIVATE_KEY_LEAKED. Publishing a
//      private key on the permanent ledger is catastrophic and irreversible,
//      so this is a load-bearing producer-side preflight.
//   2. Well-formedness (RFC 9052 section 7): a map whose labels are integers
//      or text strings and that names its key type under label 1. Any failure
//      → MALFORMED_SIG_COSE_SIGN1.
fn inspect_cose_key(
    key_bytes: &[u8],
    i: usize,
    path: Vec<PathSegment>,
) -> Result<Vec<(CborValue, CborValue)>, ValidationIssue> {
    let decoded = match decode_canonical_cbor(key_bytes) {
        Ok(v) => v,
        Err(cause) => {
            return Err(issue(
                ErrorCode::MalformedSigCoseSign1,
                path,
                format!("sigs[{i}].cose_key failed to decode as cbor<COSE_Key>: {cause}"),
            ));
        }
    };
    let CborValue::Map(key) = decoded else {
        return Err(issue(
            ErrorCode::MalformedSigCoseSign1,
            path,
            format!("sigs[{i}].cose_key must be a COSE_Key map with a kty (label 1)"),
        ));
    };

    if let Some(label) = private_key_label(&key) {
        return Err(issue(
            ErrorCode::SigPrivateKeyLeaked,
            path,
            format!(
                "cose_key carries private key material (COSE_Key label {label}); publishing a \
                 private key on the permanent ledger is forbidden"
            ),
        ));
    }

    if !key.iter().all(|(label, _)| is_cose_label(label)) {
        return Err(issue(
            ErrorCode::MalformedSigCoseSign1,
            path,
            format!("sigs[{i}].cose_key COSE_Key labels must be integers or text strings"),
        ));
    }
    if !int_keyed_get(&key, 1).is_some_and(is_cose_label) {
        return Err(issue(
            ErrorCode::MalformedSigCoseSign1,
            path,
            format!(
                "sigs[{i}].cose_key COSE_Key kty (label 1) must be an integer or a text string"
            ),
        ));
    }
    Ok(key)
}

// The shape an Ed25519 signature needs from its inline key: `kty = 1` (OKP),
// `crv = 6` (Ed25519), and a 32-byte `-2` (x). Asked only when the signature
// names an Ed25519 algorithm. Any failure → MALFORMED_SIG_COSE_SIGN1.
fn inspect_ed25519_cose_key(
    key: &[(CborValue, CborValue)],
    i: usize,
    path: Vec<PathSegment>,
) -> Option<ValidationIssue> {
    if int_keyed_get(key, 1) != Some(&CborValue::Unsigned(1)) {
        return Some(issue(
            ErrorCode::MalformedSigCoseSign1,
            path,
            format!("sigs[{i}].cose_key COSE_Key kty (label 1) must be 1 (OKP)"),
        ));
    }
    if int_keyed_get(key, -1) != Some(&CborValue::Unsigned(6)) {
        return Some(issue(
            ErrorCode::MalformedSigCoseSign1,
            path,
            format!("sigs[{i}].cose_key COSE_Key crv (label -1) must be 6 (Ed25519)"),
        ));
    }
    match int_keyed_get(key, -2) {
        Some(CborValue::Bytes(x)) if x.len() == 32 => None,
        _ => Some(issue(
            ErrorCode::MalformedSigCoseSign1,
            path,
            format!(
                "sigs[{i}].cose_key COSE_Key label -2 must be a 32-byte byte string \
                 (Ed25519 public key)"
            ),
        )),
    }
}

// --- int-keyed map helpers (COSE_Key) ---

/// Interpret a CBOR integer value as `i64` (uint or nint within range).
fn int_value(value: &CborValue) -> Option<i64> {
    match value {
        CborValue::Unsigned(n) => i64::try_from(*n).ok(),
        // Negative(m) is -1 - m; reconstruct the signed value.
        CborValue::Negative(m) => i64::try_from(*m).ok().and_then(|m| (-1i64).checked_sub(m)),
        _ => None,
    }
}

/// Look up an integer-labelled entry in a CBOR map.
fn int_keyed_get(map: &[(CborValue, CborValue)], label: i64) -> Option<&CborValue> {
    map.iter().find_map(|(k, v)| {
        if int_value(k) == Some(label) {
            Some(v)
        } else {
            None
        }
    })
}

// ===========================================================================
// Issue ordering
// ===========================================================================

// Segment-wise path order: integer segments compare numerically, text segments
// compare by the bytewise order of their UTF-8 encodings, an integer segment
// orders before a text segment where the kinds differ, and a strict prefix
// orders before its extensions. Issues on an identical path tie-break by the
// position of their code in the canonical error-code registry. No
// locale-dependent collation — the ordering is byte-stable across runs and
// across language implementations.
fn compare_issues(a: &ValidationIssue, b: &ValidationIssue) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    let n = a.path.len().min(b.path.len());
    for i in 0..n {
        let ord = match (&a.path[i], &b.path[i]) {
            (PathSegment::Index(x), PathSegment::Index(y)) => x.cmp(y),
            (PathSegment::Index(_), PathSegment::Key(_)) => Ordering::Less,
            (PathSegment::Key(_), PathSegment::Index(_)) => Ordering::Greater,
            (PathSegment::Key(x), PathSegment::Key(y)) => x.as_bytes().cmp(y.as_bytes()),
        };
        if ord != Ordering::Equal {
            return ord;
        }
    }
    a.path
        .len()
        .cmp(&b.path.len())
        .then_with(|| a.code.registry_index().cmp(&b.code.registry_index()))
}

fn sort_issues(mut issues: Vec<ValidationIssue>) -> Vec<ValidationIssue> {
    issues.sort_by(compare_issues);
    issues
}

// ===========================================================================
// Decode CborValue → PoeRecord (for the validator's Ok branch)
// ===========================================================================

/// Reconstruct a [`PoeRecord`] from a decoded, structurally-valid CBOR map.
///
/// Called only after the domain pass has emitted zero error issues, so every
/// field has its validated shape; a `None` return is therefore unreachable in
/// practice and is mapped to a type-mismatch issue rather than panicking.
fn record_from_cbor(decoded: &CborValue) -> Option<PoeRecord> {
    let map = as_map(decoded)?;
    let mut record = PoeRecord {
        v: match map_get(map, "v")? {
            CborValue::Unsigned(n) => *n,
            _ => return None,
        },
        ..PoeRecord::default()
    };
    if let Some(CborValue::Array(items)) = map_get(map, "items") {
        record.items = Some(
            items
                .iter()
                .map(item_from_cbor)
                .collect::<Option<Vec<_>>>()?,
        );
    }
    if let Some(CborValue::Array(merkle)) = map_get(map, "merkle") {
        record.merkle = Some(
            merkle
                .iter()
                .map(merkle_from_cbor)
                .collect::<Option<Vec<_>>>()?,
        );
    }
    if let Some(CborValue::Bytes(s)) = map_get(map, "supersedes") {
        record.supersedes = Some(s.clone());
    }
    if let Some(CborValue::Array(sigs)) = map_get(map, "sigs") {
        record.sigs = Some(sigs.iter().map(sig_from_cbor).collect::<Option<Vec<_>>>()?);
    }
    if let Some(CborValue::Array(crit)) = map_get(map, "crit") {
        record.crit = Some(
            crit.iter()
                .map(|c| as_text(c).map(str::to_string))
                .collect::<Option<Vec<_>>>()?,
        );
    }
    for (key, value) in map {
        if let CborValue::Text(k) = key {
            if !TOP_LEVEL_BASE_KEYS.contains(&k.as_str()) {
                record.extensions.push((k.clone(), value.clone()));
            }
        }
    }
    Some(record)
}

fn item_from_cbor(value: &CborValue) -> Option<ItemEntry> {
    let map = as_map(value)?;
    let hashes = match map_get(map, "hashes")? {
        CborValue::Map(m) => m
            .iter()
            .map(|(k, v)| Some((as_text(k)?.to_string(), as_bytes(v)?.to_vec())))
            .collect::<Option<Vec<_>>>()?,
        _ => return None,
    };
    let uris = match map_get(map, "uris") {
        Some(CborValue::Array(u)) => Some(
            u.iter()
                .map(|t| as_text(t).map(str::to_string))
                .collect::<Option<Vec<_>>>()?,
        ),
        _ => None,
    };
    let enc = match map_get(map, "enc") {
        Some(enc) => Some(envelope_from_cbor(enc)?),
        None => None,
    };
    Some(ItemEntry { hashes, uris, enc })
}

// The typed-vs-opaque dispatch, replayed for the Ok-branch record: an envelope
// whose `scheme` / `kem` / `aead` are all supported identifiers was validated
// against the scheme-1 shape and lowers to the typed arm; anything else was
// validated as opaque bounded metadata and is preserved verbatim, so the
// record re-encodes to its original bytes.
fn envelope_from_cbor(value: &CborValue) -> Option<EncryptionEnvelope> {
    let map = as_map(value)?;
    let scheme = match map_get(map, "scheme") {
        Some(CborValue::Unsigned(n)) => *n,
        _ => return Some(EncryptionEnvelope::Opaque(value.clone())),
    };
    let kem_supported = match map_get(map, "kem") {
        Some(CborValue::Text(kem)) => kem_slot_descriptor(kem).is_some(),
        None => true,
        Some(_) => false,
    };
    let aead_supported = matches!(map_get(map, "aead"), Some(CborValue::Text(aead))
        if registry_lookup(AEAD_NONCE_LENGTHS, aead).is_some());
    if scheme != 1 || !kem_supported || !aead_supported {
        return Some(EncryptionEnvelope::Opaque(value.clone()));
    }
    Some(EncryptionEnvelope::Scheme1(EncScheme1 {
        scheme,
        aead: as_text(map_get(map, "aead")?)?.to_string(),
        nonce: as_bytes(map_get(map, "nonce")?)?.to_vec(),
        kem: map_get(map, "kem").and_then(as_text).map(str::to_string),
        slots: match map_get(map, "slots") {
            Some(CborValue::Array(slots)) => Some(
                slots
                    .iter()
                    .map(slot_from_cbor)
                    .collect::<Option<Vec<_>>>()?,
            ),
            _ => None,
        },
        slots_mac: map_get(map, "slots_mac")
            .and_then(as_bytes)
            .map(<[u8]>::to_vec),
        passphrase: match map_get(map, "passphrase") {
            Some(pp) => Some(passphrase_from_cbor(pp)?),
            None => None,
        },
    }))
}

fn slot_from_cbor(value: &CborValue) -> Option<Slot> {
    let map = as_map(value)?;
    Some(Slot {
        epk: map_get(map, "epk").and_then(as_bytes).map(<[u8]>::to_vec),
        kem_ct: map_get(map, "kem_ct")
            .and_then(as_bytes)
            .map(<[u8]>::to_vec),
        wrap: map_get(map, "wrap").and_then(as_bytes).map(<[u8]>::to_vec),
    })
}

fn passphrase_from_cbor(value: &CborValue) -> Option<PassphraseBlock> {
    let map = as_map(value)?;
    let params = match map_get(map, "params")? {
        CborValue::Map(m) => m
            .iter()
            .map(|(k, v)| match v {
                CborValue::Unsigned(n) => Some((as_text(k)?.to_string(), *n)),
                _ => None,
            })
            .collect::<Option<Vec<_>>>()?,
        _ => return None,
    };
    Some(PassphraseBlock {
        alg: as_text(map_get(map, "alg")?)?.to_string(),
        salt: as_bytes(map_get(map, "salt")?)?.to_vec(),
        params,
    })
}

fn merkle_from_cbor(value: &CborValue) -> Option<MerkleCommit> {
    let map = as_map(value)?;
    Some(MerkleCommit {
        alg: as_text(map_get(map, "alg")?)?.to_string(),
        root: as_bytes(map_get(map, "root")?)?.to_vec(),
        leaf_count: match map_get(map, "leaf_count")? {
            CborValue::Unsigned(n) => *n,
            _ => return None,
        },
        uris: match map_get(map, "uris") {
            Some(CborValue::Array(u)) => Some(
                u.iter()
                    .map(|t| as_text(t).map(str::to_string))
                    .collect::<Option<Vec<_>>>()?,
            ),
            _ => None,
        },
    })
}

fn sig_from_cbor(value: &CborValue) -> Option<SigEntry> {
    let map = as_map(value)?;
    Some(SigEntry {
        cose_sign1: as_bytes(map_get(map, "cose_sign1")?)?.to_vec(),
        cose_key: map_get(map, "cose_key")
            .and_then(as_bytes)
            .map(<[u8]>::to_vec),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hash32(byte: u8) -> Vec<u8> {
        vec![byte; 32]
    }

    fn minimal_record() -> PoeRecord {
        PoeRecord {
            v: 1,
            items: Some(vec![ItemEntry {
                hashes: vec![("sha2-256".to_string(), hash32(0xab))],
                uris: None,
                enc: None,
            }]),
            ..PoeRecord::default()
        }
    }

    #[test]
    fn body_encoding_strips_sigs_only() {
        let mut with_sigs = minimal_record();
        with_sigs.sigs = Some(vec![SigEntry {
            cose_sign1: vec![0x99u8; 64],
            cose_key: None,
        }]);
        let options = EncodeRecordOptions::default();
        let body = encode_record_body_for_signing(&with_sigs, &options).unwrap();
        let without = encode_poe_record(&minimal_record(), &options).unwrap();
        assert_eq!(body, without);
        assert_eq!(encode_signed_record_body(&with_sigs).unwrap(), without);
    }

    #[test]
    fn extension_key_form() {
        assert!(is_extension_key("x-note"));
        assert!(is_extension_key("seal-foo"));
        assert!(is_extension_key("abc-1"));
        assert!(!is_extension_key("x-"));
        assert!(!is_extension_key("X-note"));
        assert!(!is_extension_key("x9-foo"));
        assert!(!is_extension_key("nohyphen"));
        // Control characters anywhere — including a trailing newline — put the
        // key outside the namespace.
        assert!(!is_extension_key("x-note\n"));
        assert!(!is_extension_key("x-a\nb"));
        assert!(!is_extension_key("x-a\u{007f}"));
    }

    #[test]
    fn unauthenticated_cipher_detection() {
        for aead in [
            "aes-256-cbc",
            "aes-128-cbc",
            "AES-256-CBC",
            "aes-256-ctr",
            "aes-128-ecb",
            "rc4",
            "des-ede3-cbc",
            "3des-cbc",
        ] {
            assert!(is_unauthenticated_cipher(aead), "{aead}");
        }
        for aead in [
            "aes-256-gcm",
            "chacha20-poly1305",
            "chacha20-poly1305-stream64k",
            "aes-256-cbc\n",
        ] {
            assert!(!is_unauthenticated_cipher(aead), "{aead}");
        }
    }

    #[test]
    fn cid_profile_accepts_known_cidv0() {
        assert!(validate_cid_profile(
            "QmbFMke1KXqnYyBBWxB74N4c5SBnJMVAiMNRcGu6x1AwQH"
        ));
        assert!(!validate_cid_profile("mAYIKsomethingbase64"));
    }

    #[test]
    fn fetch_set_and_arweave_predicates_share_the_canonical_grammar() {
        let ar = format!("ar://{}", "A".repeat(43));
        let cid = "ipfs://QmbFMke1KXqnYyBBWxB74N4c5SBnJMVAiMNRcGu6x1AwQH";

        // The fetch set is exactly what the record validator accepts: a 43-char
        // Arweave txid or a real CID, absolute, no fragment.
        assert!(is_fetch_set_uri(&ar));
        assert!(is_fetch_set_uri(cid));
        for bad in [
            "",
            "ar://",
            "ar://tooshort",
            &format!("ar://{}", "A".repeat(44)),
            &format!("{ar}#frag"),
            "https://example.com/x",
            "ipfs://not-a-cid",
        ] {
            assert!(!is_fetch_set_uri(bad), "fetch set accepted {bad:?}");
            // The predicate and the validator's per-URI check are the same
            // function, so a rejection here is a rejection there.
            assert!(
                fetch_set_uri_rejection(bad).is_some(),
                "no rejection reason for {bad:?}"
            );
        }

        // The Arweave-only predicate is a strict subset: it accepts the txid but
        // not a CID (nor any malformed form), which is what keeps a sealed
        // upload receipt's URI fixed-width for the exact-size quote.
        assert!(is_arweave_tx_uri(&ar));
        assert!(!is_arweave_tx_uri(cid));
        assert!(!is_arweave_tx_uri(&format!("{ar}#frag")));
        assert!(!is_arweave_tx_uri("ar://tooshort"));
        assert!(!is_arweave_tx_uri(
            "AR://ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-ABCDE"
        ));
    }

    #[test]
    fn registry_index_is_declaration_order() {
        for (i, code) in ERROR_CODES.iter().enumerate() {
            assert_eq!(code.registry_index(), i);
        }
    }
}
