//! The passphrase key-delivery path: CEK from Argon2id over a normalized
//! passphrase, an in-ciphertext key commitment, and the segmented-STREAM
//! content layer.
//!
//! There is no ephemeral keypair, no per-slot wrap, no trial-decrypt loop, and
//! no on-chain `slots_mac` on this path. The key commitment that `slots_mac`
//! provides on the slots path lives instead in a 32-byte header **inside the
//! ciphertext blob**, prepended before the STREAM chunks:
//!
//! ```text
//! blob = commitment(32) || STREAM chunks
//! ```
//!
//! The commitment is deliberately off-chain: an on-chain commitment would hand
//! every observer a free offline passphrase-test oracle for every passphrase
//! record forever, including records whose ciphertext is withheld. Placing it
//! inside the blob gates guessing on possession of the blob itself.
//!
//! [`passphrase_sealed_poe_open`] verifies the commitment in constant time
//! **before** opening any STREAM chunk; a wrong passphrase, tampered KDF
//! parameters, a tampered header, or a spliced envelope all surface the same
//! single reason, `TAMPERED_CIPHERTEXT`, indistinguishable by design. The one
//! outcome past that layer is `CONTENT_HASH_MISMATCH`: the passphrase was
//! right and the blob intact, and the plaintext is not the one the item's
//! `hashes` name.
//!
//! The Argon2id parameters of an envelope are read from a record anyone can
//! publish, and Argon2id allocates `m` KiB before it computes anything. So
//! every open works under a ceiling ([`PASSPHRASE_ARGON2_CEILING`] unless the
//! caller moves it with [`PassphraseOpenLimits`]), checked before any memory is
//! allocated, and sealing never exceeds the reference ceiling.

use std::collections::BTreeMap;

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::kdf::{argon2id_v13, hkdf_sha256};

use super::content_hashes::content_matches_hashes;
use super::errors::{EciesSealedPoeError, EciesSealedPoeErrorCode, SealedOpenFailureReason};
use super::normalize::normalize_passphrase;
use super::slots::AEAD_CHACHA20_POLY1305_STREAM64K;
use super::stream::{stream_open, stream_seal, TAG_SIZE};
use super::testing::FixedPassphraseSecrets;
use super::transcript::{
    compute_passphrase_hash, item_hashes_hash, passphrase_payload_key,
    CARDANO_POE_HKDF_INFO_PASSPHRASE_MAC,
};
use super::wrap::content_hash_mismatch;

/// The sole registered passphrase-KDF identifier under `enc.scheme: 1`.
pub const PASSPHRASE_KDF_ARGON2ID: &str = "argon2id";

/// The key-commitment header prepended to the passphrase-path ciphertext blob.
pub const PASSPHRASE_COMMITMENT_LENGTH: usize = 32;

/// Minimum `enc.passphrase.salt` length in bytes, and the length of the salt a
/// seal draws.
pub const MIN_PASSPHRASE_SALT_LENGTH: usize = 16;

/// Maximum `enc.passphrase.salt` length in bytes.
pub const MAX_PASSPHRASE_SALT_LENGTH: usize = 64;

/// Every Argon2id parameter is a wire uint in `0..2^32-1`.
const ARGON2_PARAM_MAX: u64 = u32::MAX as u64;

/// Registry floors for the Argon2id cost parameters. Security is dominated by
/// the `m x t` product; `p >= 1` is a deliberate browser-compatibility floor.
/// Crate-visible so the record-size estimator charges the canonical
/// floor-parameter envelope from the same source of truth.
pub(crate) const ARGON2_M_MIN: u64 = 65536;
pub(crate) const ARGON2_T_MIN: u64 = 3;
pub(crate) const ARGON2_P_MIN: u64 = 1;

/// The envelope nonce is always 24 bytes.
const NONCE_LENGTH: usize = 24;

const CEK_LENGTH: usize = 32;

/// The smallest well-formed passphrase-path blob: the 32-byte commitment
/// header plus the lone tag of an empty final STREAM chunk. Shared with the
/// streaming open, whose lookahead enforces the same pre-KDF floor.
pub(crate) const MIN_PASSPHRASE_BLOB_LENGTH: usize = PASSPHRASE_COMMITMENT_LENGTH + TAG_SIZE;

/// Argon2id cost parameters, exactly as `enc.passphrase.params` carries them.
///
/// The default is the producer default: the registry floors for memory
/// (`m = 65536` KiB) and iterations (`t = 3`) plus the RFC 9106 section 4
/// recommended parallelism (`p = 4`). Every implementation seals under the
/// same default, so records sealed by different tools share work factors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PassphraseParams {
    /// Memory cost in KiB (`>= 65536`).
    pub m: u64,
    /// Iteration count (`>= 3`).
    pub t: u64,
    /// Parallelism (`>= 1`).
    pub p: u64,
}

impl Default for PassphraseParams {
    fn default() -> Self {
        Self {
            m: 65536,
            t: 3,
            p: 4,
        }
    }
}

/// The reference ceiling on Argon2id work factors: 2 GiB of memory, 16 passes,
/// 8 lanes.
///
/// Without a ceiling one record makes every reader that tries a passphrase on
/// it allocate whatever its author wrote. This is the one constant behind both
/// the structural validator's default and the check made here before any
/// memory is allocated. It is deployment policy, not a wire rule: a reader may
/// move it with [`PassphraseOpenLimits`]; sealing never exceeds it.
pub const PASSPHRASE_ARGON2_CEILING: PassphraseParams = PassphraseParams {
    m: 2_097_152,
    t: 16,
    p: 8,
};

/// The most Argon2id work a reader accepts from an envelope. A field left
/// `None` keeps its value from [`PASSPHRASE_ARGON2_CEILING`]; a field may be
/// set lower, or higher for a reader that knows its records and has the
/// memory. Each limit is an integer in `1..2^32-1`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PassphraseOpenLimits {
    /// The largest accepted memory cost, in KiB.
    pub max_memory_kib: Option<u64>,
    /// The largest accepted iteration count.
    pub max_iterations: Option<u64>,
    /// The largest accepted parallelism.
    pub max_parallelism: Option<u64>,
}

/// The `enc.passphrase` block of a passphrase-path envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PassphraseKdf {
    /// The passphrase-KDF identifier (`argon2id`).
    pub alg: String,
    /// The KDF salt (16 to 64 bytes).
    pub salt: Vec<u8>,
    /// The Argon2id cost parameters.
    pub params: PassphraseParams,
}

/// The passphrase-path `enc` envelope as carried on chain: no kem, no slots,
/// no slots_mac, because the commitment lives in the ciphertext blob.
///
/// As with [`SealedEnvelope`](super::slots::SealedEnvelope), the identifiers
/// are stored raw so that an envelope read from a record under an unsupported
/// one can be built and then refused with the right typed error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PassphraseSealedEnvelope {
    /// The envelope scheme version. The only supported value is `1`.
    pub scheme: i64,
    /// The content-format identifier (`chacha20-poly1305-stream64k`).
    pub aead: String,
    /// The 24-byte envelope-unique nonce.
    pub nonce: Vec<u8>,
    /// The key-derivation block.
    pub passphrase: PassphraseKdf,
}

/// Inputs to [`passphrase_sealed_poe_seal`].
///
/// The salt (16 bytes) and the nonce are drawn fresh on every call: a fixed or
/// derived salt would make equal passphrases yield equal keys across records.
#[derive(Clone, Copy)]
pub struct PassphraseSealArgs<'a> {
    /// The plaintext to seal. It must be the content `hashes` names.
    pub plaintext: &'a [u8],
    /// The item's content-hash map, bound into the commitment.
    pub hashes: &'a BTreeMap<String, Vec<u8>>,
    /// The passphrase; normalized under `cardano-poe-pw-norm-v1` before the
    /// KDF.
    pub passphrase: &'a str,
    /// The Argon2id cost parameters; `None` is m=65536 KiB, t=3, p=4. Never
    /// above [`PASSPHRASE_ARGON2_CEILING`].
    pub params: Option<PassphraseParams>,
}

/// The output of a passphrase seal: the on-chain envelope plus the ciphertext
/// blob that lands off-chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PassphraseSealedPoeOutput {
    /// The passphrase-path envelope.
    pub envelope: PassphraseSealedEnvelope,
    /// `commitment(32) || STREAM chunks`, published as one object.
    pub blob: Vec<u8>,
}

/// Inputs to [`passphrase_sealed_poe_open`].
///
/// `envelope` is the received `enc` map exactly as carried on the wire;
/// `hashes` is the item's content-hash map. The transcript is recomputed from
/// these, so tampering with any of them fails the commitment check.
#[derive(Clone, Copy)]
pub struct PassphraseOpenArgs<'a> {
    /// The passphrase-path envelope.
    pub envelope: &'a PassphraseSealedEnvelope,
    /// The ciphertext blob: `commitment(32) || STREAM chunks`.
    pub blob: &'a [u8],
    /// The entered passphrase.
    pub passphrase: &'a str,
    /// The item's content-hash map.
    pub hashes: &'a BTreeMap<String, Vec<u8>>,
    /// The most Argon2id work accepted from the envelope.
    pub limits: PassphraseOpenLimits,
}

/// The outcome of [`passphrase_sealed_poe_open`].
#[derive(Clone, PartialEq, Eq)]
pub enum PassphraseOpenResult {
    /// The commitment verified, every STREAM chunk authenticated, and the
    /// plaintext is the content the item's `hashes` name.
    Opened {
        /// The recovered plaintext.
        plaintext: Vec<u8>,
    },
    /// Nothing was recovered. `reason` is `TamperedCiphertext` for every
    /// decryption-layer failure (a wrong passphrase, tampered salt / params /
    /// header fields, a spliced envelope, a malformed or tampered stream: the
    /// causes are indistinguishable by design), or `ContentHashMismatch` when
    /// the passphrase was right, the blob intact, and the plaintext is not the
    /// one `hashes` name.
    NotOpened {
        /// The failure reason.
        reason: SealedOpenFailureReason,
    },
}

// A hand-written `Debug` never prints the recovered plaintext — the confidential
// payload the passphrase envelope exists to protect — showing only its length.
impl std::fmt::Debug for PassphraseOpenResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PassphraseOpenResult::Opened { plaintext } => f
                .debug_struct("PassphraseOpenResult::Opened")
                .field(
                    "plaintext",
                    &format!("<redacted; {} byte(s)>", plaintext.len()),
                )
                .finish(),
            PassphraseOpenResult::NotOpened { reason } => f
                .debug_struct("PassphraseOpenResult::NotOpened")
                .field("reason", reason)
                .finish(),
        }
    }
}

impl PassphraseOpenResult {
    /// Whether the open recovered a plaintext.
    #[must_use]
    pub fn opened(&self) -> bool {
        matches!(self, PassphraseOpenResult::Opened { .. })
    }
}

/// Inputs to [`derive_passphrase_cek`].
#[derive(Clone, Copy)]
pub struct DerivePassphraseCekArgs<'a> {
    /// The passphrase-path envelope.
    pub envelope: &'a PassphraseSealedEnvelope,
    /// The entered passphrase.
    pub passphrase: &'a str,
    /// The most Argon2id work accepted from the envelope.
    pub limits: PassphraseOpenLimits,
}

/// Inputs to [`open_with_passphrase_cek`].
#[derive(Clone, Copy)]
pub struct PassphraseCekOpenArgs<'a> {
    /// The passphrase-path envelope.
    pub envelope: &'a PassphraseSealedEnvelope,
    /// The key [`derive_passphrase_cek`] returned for this envelope.
    pub cek: &'a [u8],
    /// The ciphertext blob: `commitment(32) || STREAM chunks`.
    pub blob: &'a [u8],
    /// The item's content-hash map.
    pub hashes: &'a BTreeMap<String, Vec<u8>>,
}

/// The outcome of [`open_with_passphrase_cek`]: the plaintext, or the stage at
/// which the blob failed under an already derived key.
///
/// The split between the two tampered stages is for the holder of the
/// passphrase. A service that answers callers it does not trust must give them
/// the generic outcome only ([`reason`](Self::reason)).
#[derive(Clone, PartialEq, Eq)]
pub enum PassphraseCekOpenResult {
    /// The blob opened and the plaintext is the content `hashes` name.
    Opened {
        /// The recovered plaintext.
        plaintext: Vec<u8>,
    },
    /// The key does not reproduce the 32-byte header of the blob. A mistyped
    /// passphrase and a changed header look the same here.
    KeyCommitmentFailed,
    /// The blob is too short to be a ciphertext of this path, or its header
    /// matched and a chunk then failed. No passphrase could open it.
    BlobFailed,
    /// The key was right and the blob intact, and the plaintext is not the one
    /// `hashes` name.
    ContentHashMismatch,
}

impl std::fmt::Debug for PassphraseCekOpenResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Opened { plaintext } => f
                .debug_struct("PassphraseCekOpenResult::Opened")
                .field(
                    "plaintext",
                    &format!("<redacted; {} byte(s)>", plaintext.len()),
                )
                .finish(),
            Self::KeyCommitmentFailed => {
                f.write_str("PassphraseCekOpenResult::KeyCommitmentFailed")
            }
            Self::BlobFailed => f.write_str("PassphraseCekOpenResult::BlobFailed"),
            Self::ContentHashMismatch => {
                f.write_str("PassphraseCekOpenResult::ContentHashMismatch")
            }
        }
    }
}

impl PassphraseCekOpenResult {
    /// The generic reason the blob did not open; `None` when it did.
    #[must_use]
    pub fn reason(&self) -> Option<SealedOpenFailureReason> {
        match self {
            Self::Opened { .. } => None,
            Self::KeyCommitmentFailed | Self::BlobFailed => {
                Some(SealedOpenFailureReason::TamperedCiphertext)
            }
            Self::ContentHashMismatch => Some(SealedOpenFailureReason::ContentHashMismatch),
        }
    }
}

/// The lengths of the nonce and the salt, in that order.
fn assert_nonce_and_salt(nonce: &[u8], salt: &[u8]) -> Result<(), EciesSealedPoeError> {
    if nonce.len() != NONCE_LENGTH {
        return Err(EciesSealedPoeError::new(
            EciesSealedPoeErrorCode::NonceLengthMismatch,
            format!(
                "nonce MUST be exactly {NONCE_LENGTH} bytes, got {}",
                nonce.len()
            ),
        ));
    }
    if salt.len() < MIN_PASSPHRASE_SALT_LENGTH {
        return Err(EciesSealedPoeError::new(
            EciesSealedPoeErrorCode::EncPassphraseSaltTooShort,
            format!(
                "passphrase.salt MUST be at least {MIN_PASSPHRASE_SALT_LENGTH} bytes, got {}",
                salt.len()
            ),
        ));
    }
    if salt.len() > MAX_PASSPHRASE_SALT_LENGTH {
        return Err(EciesSealedPoeError::new(
            EciesSealedPoeErrorCode::EncPassphraseSaltTooLong,
            format!(
                "passphrase.salt MUST be at most {MAX_PASSPHRASE_SALT_LENGTH} bytes, got {}",
                salt.len()
            ),
        ));
    }
    Ok(())
}

/// The Argon2id parameters: each a uint within the wire range, then the
/// registry floors (`m >= 65536` KiB, `t >= 3`, `p >= 1`). A below-floor
/// passphrase envelope is categorically outside the construction: it can be
/// neither produced nor opened through this API, so weak-KDF records never
/// enter circulation.
fn assert_params(params: PassphraseParams) -> Result<(), EciesSealedPoeError> {
    for (name, value) in [("m", params.m), ("t", params.t), ("p", params.p)] {
        if value > ARGON2_PARAM_MAX {
            return Err(EciesSealedPoeError::new(
                EciesSealedPoeErrorCode::InvalidPassphraseParams,
                format!("passphrase.params.{name} MUST be a uint in 0..2^32-1, got {value}"),
            ));
        }
    }
    if params.m < ARGON2_M_MIN || params.t < ARGON2_T_MIN || params.p < ARGON2_P_MIN {
        return Err(EciesSealedPoeError::new(
            EciesSealedPoeErrorCode::EncPassphraseArgon2ParamsTooLow,
            format!(
                "passphrase.params MUST satisfy m >= {ARGON2_M_MIN}, t >= {ARGON2_T_MIN}, p >= {ARGON2_P_MIN}; got m={}, t={}, p={}",
                params.m, params.t, params.p
            ),
        ));
    }
    Ok(())
}

/// The ceiling a call works under. A limit outside `1..2^32-1` is a mistake of
/// the caller, reported as one instead of silently switching the ceiling off.
fn resolve_ceiling(limits: PassphraseOpenLimits) -> Result<PassphraseParams, EciesSealedPoeError> {
    let ceiling = PassphraseParams {
        m: limits.max_memory_kib.unwrap_or(PASSPHRASE_ARGON2_CEILING.m),
        t: limits.max_iterations.unwrap_or(PASSPHRASE_ARGON2_CEILING.t),
        p: limits
            .max_parallelism
            .unwrap_or(PASSPHRASE_ARGON2_CEILING.p),
    };
    for value in [ceiling.m, ceiling.t, ceiling.p] {
        if !(1..=ARGON2_PARAM_MAX).contains(&value) {
            return Err(EciesSealedPoeError::new(
                EciesSealedPoeErrorCode::InvalidPassphraseParams,
                format!("each passphrase limit MUST be an integer in 1..2^32-1, got {value}"),
            ));
        }
    }
    Ok(ceiling)
}

/// Checked after the floors and before Argon2id is given anything to allocate.
fn assert_within_ceiling(
    params: PassphraseParams,
    ceiling: PassphraseParams,
) -> Result<(), EciesSealedPoeError> {
    if params.m > ceiling.m || params.t > ceiling.t || params.p > ceiling.p {
        return Err(EciesSealedPoeError::new(
            EciesSealedPoeErrorCode::EncPassphraseParamsExceedPolicy,
            format!(
                "passphrase.params m={}, t={}, p={} exceed the accepted ceiling m={}, t={}, p={}",
                params.m, params.t, params.p, ceiling.m, ceiling.t, ceiling.p
            ),
        ));
    }
    Ok(())
}

/// The parameters a seal may be made under: within the wire range, at or above
/// the registry floors, and at or below the reference ceiling. A seal is held
/// to this when it is made and again when a stored one is read back, so that
/// no ciphertext is stored for a record the record encoder would then refuse.
pub(crate) fn assert_sealable_params(params: PassphraseParams) -> Result<(), EciesSealedPoeError> {
    assert_params(params)?;
    assert_within_ceiling(params, PASSPHRASE_ARGON2_CEILING)
}

/// The identifiers and the shape of an envelope read from a record, checked
/// before any KDF or AEAD work on the open path: scheme, aead, alg, then the
/// passphrase block (nonce, salt, the range of each parameter, the floors).
fn assert_openable_envelope(
    envelope: &PassphraseSealedEnvelope,
) -> Result<(), EciesSealedPoeError> {
    if envelope.scheme != 1 {
        return Err(EciesSealedPoeError::new(
            EciesSealedPoeErrorCode::UnsupportedEnvelopeScheme,
            format!(
                "envelope.scheme={} unsupported (expected 1)",
                envelope.scheme
            ),
        ));
    }
    if envelope.aead != AEAD_CHACHA20_POLY1305_STREAM64K {
        return Err(EciesSealedPoeError::new(
            EciesSealedPoeErrorCode::UnsupportedAeadAlg,
            format!(
                "envelope.aead={} unsupported (expected '{AEAD_CHACHA20_POLY1305_STREAM64K}')",
                envelope.aead
            ),
        ));
    }
    if envelope.passphrase.alg != PASSPHRASE_KDF_ARGON2ID {
        return Err(EciesSealedPoeError::new(
            EciesSealedPoeErrorCode::EncPassphraseAlgUnsupported,
            format!(
                "passphrase.alg={} unsupported (expected '{PASSPHRASE_KDF_ARGON2ID}')",
                envelope.passphrase.alg
            ),
        ));
    }
    assert_nonce_and_salt(&envelope.nonce, &envelope.passphrase.salt)?;
    assert_params(envelope.passphrase.params)
}

/// Derive the 32-byte CEK: `argon2id(password, salt, {m,t,p}, L=32)`, Argon2
/// version pinned at 0x13 (19). `normalized` is the already-normalized
/// passphrase (`cardano-poe-pw-norm-v1` via [`normalize_passphrase`]):
/// normalization is a separate, earlier step so its typed rejections fire
/// before any blob-dependent work on the open path. The parameters are judged
/// before this runs, so they always fit a `u32`.
fn argon2_cek(
    normalized: &str,
    salt: &[u8],
    params: PassphraseParams,
) -> Result<[u8; CEK_LENGTH], EciesSealedPoeError> {
    let kdf_failed = |detail: String| {
        EciesSealedPoeError::new(EciesSealedPoeErrorCode::KdfDerivationFailed, detail)
    };
    let PassphraseParams { m, t, p } = params;
    let m = u32::try_from(m).map_err(|_| kdf_failed(format!("argon2id m={m} out of range")))?;
    let t = u32::try_from(t).map_err(|_| kdf_failed(format!("argon2id t={t} out of range")))?;
    let p = u32::try_from(p).map_err(|_| kdf_failed(format!("argon2id p={p} out of range")))?;
    let mut cek = [0u8; CEK_LENGTH];
    argon2id_v13(normalized.as_bytes(), salt, m, t, p, &mut cek)
        .map_err(|e| kdf_failed(e.to_string()))?;
    Ok(cek)
}

/// The 32-byte key commitment: `HMAC-SHA-256(key = HKDF(CEK, "", passphrase-mac-v1), msg = pw_hash)`.
fn passphrase_commitment(cek: &[u8], pw_hash: &[u8; 32]) -> [u8; 32] {
    let mut mac_key = hkdf_sha256(cek, &[], CARDANO_POE_HKDF_INFO_PASSPHRASE_MAC, 32)
        .expect("32-byte HKDF output is within the RFC 5869 maximum");
    let mut mac =
        <Hmac<Sha256>>::new_from_slice(&mac_key).expect("HMAC accepts a key of any length");
    mac.update(pw_hash);
    let out: [u8; 32] = mac.finalize().into_bytes().into();
    mac_key.zeroize();
    out
}

/// The commitment header a blob of `envelope` carries under `cek`.
fn commitment_for(
    envelope: &PassphraseSealedEnvelope,
    cek: &[u8],
    hashes_hash: &[u8; 32],
) -> [u8; 32] {
    let params = envelope.passphrase.params;
    let pw_hash = compute_passphrase_hash(
        &envelope.aead,
        &envelope.nonce,
        &envelope.passphrase.alg,
        &envelope.passphrase.salt,
        params.m,
        params.t,
        params.p,
        hashes_hash,
    );
    passphrase_commitment(cek, &pw_hash)
}

/// A seal whose inputs have all been judged, with nothing derived yet.
pub(crate) struct PassphraseSealPlan {
    pub(crate) envelope: PassphraseSealedEnvelope,
    password: Zeroizing<String>,
    hashes_hash: [u8; 32],
}

/// Typed rejections of a seal, in a pinned order and all before Argon2id runs:
/// the item's hash claim, passphrase normalization, then the passphrase block
/// (nonce, salt, parameter range, floors) and the reference ceiling. The salt
/// and the nonce are drawn last, from the OS CSPRNG unless `fixed` gives them.
pub(crate) fn plan_passphrase_seal(
    hashes: &BTreeMap<String, Vec<u8>>,
    passphrase: &str,
    params: Option<PassphraseParams>,
    fixed: Option<&FixedPassphraseSecrets<'_>>,
) -> Result<PassphraseSealPlan, EciesSealedPoeError> {
    let hashes_hash = item_hashes_hash(hashes)?;
    let password = Zeroizing::new(normalize_passphrase(passphrase)?);
    let params = params.unwrap_or_default();
    if let Some(fixed) = fixed {
        assert_nonce_and_salt(fixed.nonce, fixed.salt)?;
    }
    assert_sealable_params(params)?;
    let (salt, nonce) = match fixed {
        Some(fixed) => (fixed.salt.to_vec(), fixed.nonce.to_vec()),
        None => {
            let mut salt = vec![0u8; MIN_PASSPHRASE_SALT_LENGTH];
            let mut nonce = vec![0u8; NONCE_LENGTH];
            getrandom::fill(&mut salt)
                .and_then(|()| getrandom::fill(&mut nonce))
                .map_err(|e| {
                    EciesSealedPoeError::new(
                        EciesSealedPoeErrorCode::RngUnavailable,
                        format!("operating-system CSPRNG is unavailable: {e}"),
                    )
                })?;
            (salt, nonce)
        }
    };
    Ok(PassphraseSealPlan {
        envelope: PassphraseSealedEnvelope {
            scheme: 1,
            aead: AEAD_CHACHA20_POLY1305_STREAM64K.to_string(),
            nonce,
            passphrase: PassphraseKdf {
                alg: PASSPHRASE_KDF_ARGON2ID.to_string(),
                salt,
                params,
            },
        },
        password,
        hashes_hash,
    })
}

/// The keys of a passphrase blob: the commitment header it starts with and the
/// key its body is sealed under.
pub(crate) struct PassphraseBlobKeys {
    pub(crate) commitment: [u8; PASSPHRASE_COMMITMENT_LENGTH],
    /// The caller MUST zeroize this once the content layer has consumed it.
    pub(crate) payload_key: Vec<u8>,
}

/// The expensive half of a seal: the key, and from it the commitment header of
/// the blob and the key the body is sealed under.
pub(crate) fn key_passphrase_seal(
    plan: &PassphraseSealPlan,
) -> Result<PassphraseBlobKeys, EciesSealedPoeError> {
    let envelope = &plan.envelope;
    let mut cek = argon2_cek(
        &plan.password,
        &envelope.passphrase.salt,
        envelope.passphrase.params,
    )?;
    let keys = PassphraseBlobKeys {
        commitment: commitment_for(envelope, &cek, &plan.hashes_hash),
        payload_key: passphrase_payload_key(&cek, &envelope.nonce),
    };
    cek.zeroize();
    Ok(keys)
}

/// The buffered seal behind [`passphrase_sealed_poe_seal`] and its vector twin.
pub(crate) fn passphrase_seal_buffered(
    args: &PassphraseSealArgs<'_>,
    fixed: Option<&FixedPassphraseSecrets<'_>>,
) -> Result<PassphraseSealedPoeOutput, EciesSealedPoeError> {
    let plan = plan_passphrase_seal(args.hashes, args.passphrase, args.params, fixed)?;
    // Checked before the key derivation: a plaintext that is not the one
    // `hashes` names is never sealed, and no Argon2id work is spent on it.
    if !content_matches_hashes(args.hashes, args.plaintext)? {
        return Err(content_hash_mismatch());
    }
    let PassphraseBlobKeys {
        commitment,
        mut payload_key,
    } = key_passphrase_seal(&plan)?;
    let stream = stream_seal(&payload_key, args.plaintext);
    payload_key.zeroize();

    let mut blob = Vec::with_capacity(PASSPHRASE_COMMITMENT_LENGTH + stream.len());
    blob.extend_from_slice(&commitment);
    blob.extend_from_slice(&stream);
    Ok(PassphraseSealedPoeOutput {
        envelope: plan.envelope,
        blob,
    })
}

/// Seal `plaintext` under a passphrase. The salt and the nonce are drawn fresh
/// from the operating-system CSPRNG on every call.
///
/// Returns the envelope (the on-chain `enc` map: `scheme: 1`, the aead, the
/// nonce, and the `passphrase` block) and the ciphertext blob
/// `commitment(32) || STREAM chunks`.
///
/// # Errors
///
/// Everything is judged before Argon2id runs, in this order: the item's
/// `hashes` (`UNSUPPORTED_HASH_ALG`, `HASH_DIGEST_LENGTH_MISMATCH`,
/// `ENC_REQUIRES_CONTENT_HASH`); the passphrase (`PASSPHRASE_INPUT_TOO_LONG`,
/// `ENC_PASSPHRASE_UNNORMALIZABLE`, `ENC_PASSPHRASE_EMPTY`); the parameters
/// (`INVALID_PASSPHRASE_PARAMS` outside the wire range,
/// `ENC_PASSPHRASE_ARGON2_PARAMS_TOO_LOW` below the floors,
/// `ENC_PASSPHRASE_PARAMS_EXCEED_POLICY` above the reference ceiling); then a
/// plaintext that is not the content `hashes` names (`CONTENT_HASH_MISMATCH`).
/// `RNG_UNAVAILABLE` if the OS RNG cannot be read, `KDF_DERIVATION_FAILED` if
/// Argon2id rejects the derivation.
pub fn passphrase_sealed_poe_seal(
    args: PassphraseSealArgs<'_>,
) -> Result<PassphraseSealedPoeOutput, EciesSealedPoeError> {
    passphrase_seal_buffered(&args, None)
}

/// Open `blob` under a key that is already derived. `hashes_hash` is the digest
/// of the item's hash claim; the envelope has passed
/// [`assert_openable_envelope`].
fn open_blob_under_cek(
    envelope: &PassphraseSealedEnvelope,
    cek: &[u8],
    blob: &[u8],
    hashes: &BTreeMap<String, Vec<u8>>,
    hashes_hash: &[u8; 32],
) -> Result<PassphraseCekOpenResult, EciesSealedPoeError> {
    // A blob shorter than the 32-byte commitment header plus the lone tag of
    // an empty final chunk cannot be well-formed under any key.
    if blob.len() < MIN_PASSPHRASE_BLOB_LENGTH {
        return Ok(PassphraseCekOpenResult::BlobFailed);
    }

    // Constant-time commitment check BEFORE any chunk is opened: the
    // commitment (not merely a Poly1305 tag deep in the stream) is what a
    // correct passphrase must reproduce, and a mismatch never begins
    // streaming.
    let expected = commitment_for(envelope, cek, hashes_hash);
    let commitment_ok: bool = expected
        .as_slice()
        .ct_eq(&blob[..PASSPHRASE_COMMITMENT_LENGTH])
        .into();
    if !commitment_ok {
        return Ok(PassphraseCekOpenResult::KeyCommitmentFailed);
    }

    let mut payload_key = passphrase_payload_key(cek, &envelope.nonce);
    let opened = stream_open(&payload_key, &blob[PASSPHRASE_COMMITMENT_LENGTH..]);
    payload_key.zeroize();
    let Ok(mut plaintext) = opened else {
        return Ok(PassphraseCekOpenResult::BlobFailed);
    };
    // The right passphrase and an intact blob, holding content other than the
    // one the record names: the sender's claim is false, and the plaintext is
    // not handed out as if it were confirmed.
    if !content_matches_hashes(hashes, &plaintext)? {
        plaintext.zeroize();
        return Ok(PassphraseCekOpenResult::ContentHashMismatch);
    }
    Ok(PassphraseCekOpenResult::Opened { plaintext })
}

/// Derive the content-encryption key of a passphrase-path envelope.
///
/// Argon2id is the expensive step of opening, and the key depends only on the
/// passphrase and the envelope, never on the ciphertext blob. A caller that
/// tries several copies of a blob derives the key once and opens each copy
/// with [`open_with_passphrase_cek`].
///
/// # Errors
///
/// Typed rejections fire in a pinned order: the limits
/// (`INVALID_PASSPHRASE_PARAMS`), passphrase normalization, the envelope
/// identifiers and shape, the ceiling on the parameters
/// (`ENC_PASSPHRASE_PARAMS_EXCEED_POLICY`), then the derivation itself
/// (`KDF_DERIVATION_FAILED`).
pub fn derive_passphrase_cek(
    args: DerivePassphraseCekArgs<'_>,
) -> Result<Zeroizing<[u8; 32]>, EciesSealedPoeError> {
    let ceiling = resolve_ceiling(args.limits)?;
    let password = Zeroizing::new(normalize_passphrase(args.passphrase)?);
    assert_openable_envelope(args.envelope)?;
    assert_within_ceiling(args.envelope.passphrase.params, ceiling)?;
    argon2_cek(
        &password,
        &args.envelope.passphrase.salt,
        args.envelope.passphrase.params,
    )
    .map(Zeroizing::new)
}

/// Open a passphrase-path blob with a key from [`derive_passphrase_cek`]. Runs
/// no key derivation. The result names the stage that failed, see
/// [`PassphraseCekOpenResult`].
///
/// # Errors
///
/// In this order: the item's `hashes`, the envelope identifiers and shape, a
/// key that is not 32 bytes (`INVALID_CEK_LENGTH`).
pub fn open_with_passphrase_cek(
    args: PassphraseCekOpenArgs<'_>,
) -> Result<PassphraseCekOpenResult, EciesSealedPoeError> {
    let hashes_hash = item_hashes_hash(args.hashes)?;
    assert_openable_envelope(args.envelope)?;
    if args.cek.len() != CEK_LENGTH {
        return Err(EciesSealedPoeError::new(
            EciesSealedPoeErrorCode::InvalidCekLength,
            format!(
                "cek MUST be exactly {CEK_LENGTH} bytes, got {}",
                args.cek.len()
            ),
        ));
    }
    open_blob_under_cek(
        args.envelope,
        args.cek,
        args.blob,
        args.hashes,
        &hashes_hash,
    )
}

/// Everything an open has judged before the blob is looked at.
pub(crate) struct PreparedPassphraseOpen {
    hashes_hash: [u8; 32],
    password: Zeroizing<String>,
}

/// The typed rejections of an open in their pinned order: the limits, the
/// item's hash claim, passphrase normalization, the envelope (scheme, aead,
/// alg, nonce, salt, parameter range, floors), then the ceiling. Every one of
/// them strictly precedes any blob-dependent failure, so a malformed call is
/// reported the same way whatever blob accompanies it.
pub(crate) fn prepare_passphrase_open(
    envelope: &PassphraseSealedEnvelope,
    passphrase: &str,
    hashes: &BTreeMap<String, Vec<u8>>,
    limits: PassphraseOpenLimits,
) -> Result<PreparedPassphraseOpen, EciesSealedPoeError> {
    let ceiling = resolve_ceiling(limits)?;
    let hashes_hash = item_hashes_hash(hashes)?;
    let password = Zeroizing::new(normalize_passphrase(passphrase)?);
    assert_openable_envelope(envelope)?;
    assert_within_ceiling(envelope.passphrase.params, ceiling)?;
    Ok(PreparedPassphraseOpen {
        hashes_hash,
        password,
    })
}

/// Derive the key of `envelope` and compare its commitment with the header of
/// a blob, in constant time. Returns the body's payload key when they agree,
/// `None` when the key does not reproduce the header. The caller MUST zeroize
/// the payload key.
pub(crate) fn passphrase_payload_key_for_header(
    prepared: &PreparedPassphraseOpen,
    envelope: &PassphraseSealedEnvelope,
    header: &[u8],
) -> Result<Option<Vec<u8>>, EciesSealedPoeError> {
    let mut cek = argon2_cek(
        &prepared.password,
        &envelope.passphrase.salt,
        envelope.passphrase.params,
    )?;
    let expected = commitment_for(envelope, &cek, &prepared.hashes_hash);
    let commitment_ok: bool = expected.as_slice().ct_eq(header).into();
    let payload_key = commitment_ok.then(|| passphrase_payload_key(&cek, &envelope.nonce));
    cek.zeroize();
    Ok(payload_key)
}

/// Open a passphrase-path ciphertext blob.
///
/// Derives the candidate CEK from the entered passphrase, recomputes the
/// commitment over the envelope and the item's `hashes`, and compares it
/// against the blob's 32-byte header **in constant time, before opening any
/// STREAM chunk**. The plaintext is returned only when it is the content
/// `hashes` names. A blob below the 48-byte floor is `TamperedCiphertext`
/// before the key derivation, so no Argon2id work is spent on it.
///
/// # Errors
///
/// Returns an [`EciesSealedPoeError`] only for input the caller can fix, all
/// of it before any KDF work and in this order: a limit outside `1..2^32-1`
/// (`INVALID_PASSPHRASE_PARAMS`); the item's `hashes`; the passphrase; an
/// unsupported scheme, aead or alg; a wrong-length nonce; a salt outside 16 to
/// 64 bytes; a parameter outside the wire range or below the floors; then
/// parameters above the limits (`ENC_PASSPHRASE_PARAMS_EXCEED_POLICY`).
/// `KDF_DERIVATION_FAILED` if Argon2id rejects the derivation.
pub fn passphrase_sealed_poe_open(
    args: PassphraseOpenArgs<'_>,
) -> Result<PassphraseOpenResult, EciesSealedPoeError> {
    let prepared =
        prepare_passphrase_open(args.envelope, args.passphrase, args.hashes, args.limits)?;

    // The blob is public input, so the early return reveals nothing.
    if args.blob.len() < MIN_PASSPHRASE_BLOB_LENGTH {
        return Ok(PassphraseOpenResult::NotOpened {
            reason: SealedOpenFailureReason::TamperedCiphertext,
        });
    }

    let mut cek = argon2_cek(
        &prepared.password,
        &args.envelope.passphrase.salt,
        args.envelope.passphrase.params,
    )?;
    let opened = open_blob_under_cek(
        args.envelope,
        &cek,
        args.blob,
        args.hashes,
        &prepared.hashes_hash,
    );
    cek.zeroize();
    Ok(match opened? {
        PassphraseCekOpenResult::Opened { plaintext } => PassphraseOpenResult::Opened { plaintext },
        failed => PassphraseOpenResult::NotOpened {
            reason: failed
                .reason()
                .expect("every outcome but Opened carries a reason"),
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Cross-implementation KDF known-answer test.
    ///
    /// The Label 309 desktop vault re-implements this module's private
    /// Argon2id derivation (same algorithm, version pin 0x13, 32-byte output)
    /// and pins these exact hex constants in its own tests: if either
    /// implementation changes, its copy of the constants fails a test instead
    /// of the two silently diverging. The passphrase is ASCII, so
    /// `cardano-poe-pw-norm-v1` normalization is the identity and the
    /// constants hold for a raw-input caller too.
    #[test]
    fn kdf_and_commitment_match_the_shared_kat() {
        let normalized = normalize_passphrase("correct horse battery staple").unwrap();
        assert_eq!(normalized, "correct horse battery staple");

        // The passphrase-n1 vector's KDF inputs (m=65536, t=3, p=4): this IS
        // that vector's CEK.
        let salt = hex::decode("55565758595a5b5c5d5e5f6061626364").unwrap();
        let params = |m, t, p| PassphraseParams { m, t, p };
        let cek = argon2_cek(&normalized, &salt, params(65536, 3, 4)).unwrap();
        assert_eq!(
            hex::encode(cek),
            "0b976dbae48d082b6e3ba69423ad539a8d558a8ff9404f716e6e3f7a5a584167"
        );

        // The registry floors (m=65536, t=3, p=1) with a 16-byte 00..0f salt.
        let salt: Vec<u8> = (0u8..16).collect();
        let floor_cek = argon2_cek(&normalized, &salt, params(65536, 3, 1)).unwrap();
        assert_eq!(
            hex::encode(floor_cek),
            "0d1a3c6523c8f06e4e0af9c515aa5b5448cfebd6838f2d52c3d8b6ef8ddc3c2e"
        );

        // Above-floor t/p plumbing plus the 64-byte salt bound.
        let salt: Vec<u8> = (0u8..64).collect();
        let cek = argon2_cek(&normalized, &salt, params(65536, 4, 2)).unwrap();
        assert_eq!(
            hex::encode(cek),
            "ca3cb5ba287539fb821603df1186f6be8c8646eae74f806481b29080aa6d5c5d"
        );

        // The commitment for a fixed (CEK, message) pair. The desktop vault
        // uses the same HKDF→HMAC-SHA-256 construction under its own
        // domain-separation info label, so for identical inputs it pins a
        // deliberately different constant; only the KDF constants above are
        // shared byte-for-byte.
        let commitment = passphrase_commitment(&floor_cek, &[0x77u8; 32]);
        assert_eq!(
            hex::encode(commitment),
            "612e6937e63294438e199b594d0e0aeba0a79df67e47c7125529def3304e53a7"
        );
    }
}
