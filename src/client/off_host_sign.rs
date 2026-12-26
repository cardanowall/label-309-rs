//! Label 309 v1 off-host signing helper.
//!
//! The signing key never enters this module: it touches only public data — the
//! record bytes and the 32-byte signer public key on the way in, the canonical
//! `Sig_structure` bytes on the way out, and the 64-byte Ed25519 signature on
//! the way back. The integrator's signer callback owns the private key (in-memory,
//! AWS KMS, GCP HSM, YubiHSM, or an air-gapped offline workstation reached over
//! QR / USB).
//!
//! Wire-format invariants this module enforces:
//!
//! - `to_sign = utf8("cardano-poe-record-sig-v1") || canonical_cbor(record_body_minus_sigs)`;
//!   the 25-byte domain prefix is prepended internally.
//! - `Sig_structure = ["Signature1", body_protected, h'' /* empty aad */, to_sign]`.
//! - Path-1 protected header `{1: -8, 4: <signer_pubkey>}` — canonical CBOR is
//!   always the 38 bytes `a2 01 27 04 58 20 || <32-byte pubkey>`.
//! - `COSE_Sign1 = [protected, unprotected, null, signature]` — detached payload,
//!   `alg = -8` (EdDSA). The result is chunked into the `[ bstr .size (1..64) ]`
//!   array and placed in `sigs[0]`.
//! - CIP-8 `hashed = true` mode substitutes `Sig_structure[3]` with
//!   `BLAKE2b-224(to_sign)` and adds the text key `"hashed": true` to the
//!   unprotected header. It is intended only for hardware co-signers with screen
//!   / buffer constraints; software signers use the non-hashed mode.
//!
//! A record is judged before anything is signed: the helpers encode the body
//! through the checked encoder, which reads its output back as a verifier
//! would, and refuse a record no verifier accepts. A record that names a
//! critical extension in `crit` passes only when the caller declares it in
//! [`EncodeRecordOptions`].
//!
//! A signature made elsewhere is checked before it is used: the assemble
//! functions verify it against the public key and the exact bytes the prepare
//! functions return. A record is published once and stays on chain, so a
//! signature from the wrong key or a faulty device has to be caught here, not
//! by the first verifier that reads the record.

use blake2::digest::consts::U28;
use blake2::digest::Digest;
use blake2::Blake2b;

use crate::cbor::CborValue;
use crate::cose::{
    build_label309_sig_structure, ed25519_verify, encode_cose_sign1, CoseHeader,
    CARDANO_POE_SIG_DOMAIN_PREFIX,
};
use crate::poe_standard::{
    encode_record_body_for_signing, EncodeRecordOptions, InvalidRecordError, PoeRecord, SigEntry,
};

const ED25519_PUBLIC_KEY_LENGTH: usize = 32;
const ED25519_SIGNATURE_LENGTH: usize = 64;
const COSE_HEADER_ALG_LABEL: i64 = 1;
const COSE_HEADER_KID_LABEL: i64 = 4;
const HASHED_MODE_HEADER_KEY: &str = "hashed";
/// EdDSA, the only signature algorithm Label 309 v1 records carry.
const COSE_ALG_EDDSA: i64 = -8;

/// A validation failure raised by the off-host signing helper.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OffHostSignError {
    /// The signer public key was not exactly 32 bytes.
    #[error("INVALID_PUBKEY_LENGTH: signerPubkey must be 32 bytes (Ed25519 raw public key)")]
    InvalidPubkeyLength,
    /// The signature was not exactly 64 bytes.
    #[error("INVALID_SIGNATURE_LENGTH: signature must be 64 bytes (Ed25519 raw signature)")]
    InvalidSignatureLength,
    /// The signature does not verify under the signer public key over the
    /// `Sig_structure` of this record: it was made with another key, over
    /// other bytes, or by a signer that is not working correctly.
    #[error("SIGNATURE_INVALID: the signature does not verify under signerPubkey for this record")]
    SignatureInvalid,
    /// The record is one the structural validator rejects, so no verifier
    /// would accept it signed. Carries the validator's issues.
    #[error("INVALID_RECORD: {0}")]
    InvalidRecord(#[from] InvalidRecordError),
}

impl OffHostSignError {
    /// The stable discriminator code for this error.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            OffHostSignError::InvalidPubkeyLength => "INVALID_PUBKEY_LENGTH",
            OffHostSignError::InvalidSignatureLength => "INVALID_SIGNATURE_LENGTH",
            OffHostSignError::SignatureInvalid => "SIGNATURE_INVALID",
            OffHostSignError::InvalidRecord(_) => "INVALID_RECORD",
        }
    }
}

/// The result of [`prepare_sig_structure`]: the bytes the signer signs, plus the
/// canonical protected-header bytes (always 38 bytes) for fixture comparison.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedSigStructure {
    /// The canonical-CBOR `Sig_structure` the signer feeds verbatim to Ed25519.
    pub sig_structure_bytes: Vec<u8>,
    /// The canonical-CBOR protected-header bytes (38 bytes for path-1).
    pub protected_header_bytes: Vec<u8>,
}

/// The result of [`prepare_sig_structure_hashed`]: as [`PreparedSigStructure`]
/// plus the 28-byte `BLAKE2b-224(to_sign)` that replaces `Sig_structure[3]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedSigStructureHashed {
    /// The canonical-CBOR `Sig_structure` (over the 28-byte hash).
    pub sig_structure_bytes: Vec<u8>,
    /// The canonical-CBOR protected-header bytes (identical to the non-hashed
    /// path).
    pub protected_header_bytes: Vec<u8>,
    /// The 28-byte `BLAKE2b-224(to_sign)`.
    pub to_sign_hash_bytes: Vec<u8>,
}

/// The result of [`assemble_cose_sign1`]: the full COSE_Sign1 bytes and the
/// chunked `sigs[]` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssembledCoseSign1 {
    /// The full canonical-CBOR COSE_Sign1 bytes.
    pub cose_sign1_bytes: Vec<u8>,
    /// The `sigs[i]` entry carrying the chunked COSE_Sign1.
    pub sig_entry: SigEntry,
}

/// Compute the 28-byte BLAKE2b-224 digest CIP-8 hashed mode signs.
fn blake2b224(input: &[u8]) -> [u8; 28] {
    Blake2b::<U28>::digest(input).into()
}

/// `to_sign = utf8("cardano-poe-record-sig-v1") || record_body_cbor`.
fn to_sign_of(record_body_cbor: &[u8]) -> Vec<u8> {
    let prefix = CARDANO_POE_SIG_DOMAIN_PREFIX.as_bytes();
    let mut out = Vec::with_capacity(prefix.len() + record_body_cbor.len());
    out.extend_from_slice(prefix);
    out.extend_from_slice(record_body_cbor);
    out
}

/// Build `to_sign = utf8("cardano-poe-record-sig-v1") || record_body_cbor`.
///
/// The first 25 bytes are the fixed domain prefix; the remainder is the
/// canonical CBOR of the record body with `sigs` removed.
///
/// # Errors
///
/// [`InvalidRecordError`] for a record the structural validator rejects.
pub fn build_to_sign(
    record: &PoeRecord,
    options: &EncodeRecordOptions,
) -> Result<Vec<u8>, InvalidRecordError> {
    Ok(to_sign_of(&encode_record_body_for_signing(
        record, options,
    )?))
}

/// Build the canonical path-1 protected header `{1: -8, 4: <signer_pubkey>}`.
fn path1_protected_header(signer_pubkey: &[u8]) -> CoseHeader {
    CoseHeader::new()
        .with_int(COSE_HEADER_ALG_LABEL, CborValue::int(COSE_ALG_EDDSA))
        .with_int(
            COSE_HEADER_KID_LABEL,
            CborValue::bytes(signer_pubkey.to_vec()),
        )
}

/// The canonical-CBOR bytes of the path-1 protected header (always 38 bytes).
fn path1_protected_header_bytes(signer_pubkey: &[u8]) -> Vec<u8> {
    // The header carries two distinct integer labels, so canonical encoding
    // cannot hit the duplicate-key error.
    path1_protected_header(signer_pubkey)
        .encode_protected()
        .expect("path-1 protected header encodes")
}

/// Build the canonical `Sig_structure` the off-host signer signs.
///
/// `options` declares the critical extensions this signer implements; a
/// record that names any other in `crit` is refused, as a verifier would
/// refuse it.
///
/// # Errors
///
/// [`OffHostSignError::InvalidPubkeyLength`] when `signer_pubkey` is not 32
/// bytes, and [`OffHostSignError::InvalidRecord`] for a record the structural
/// validator rejects.
pub fn prepare_sig_structure(
    record: &PoeRecord,
    signer_pubkey: &[u8],
    options: &EncodeRecordOptions,
) -> Result<PreparedSigStructure, OffHostSignError> {
    if signer_pubkey.len() != ED25519_PUBLIC_KEY_LENGTH {
        return Err(OffHostSignError::InvalidPubkeyLength);
    }
    let protected_header_bytes = path1_protected_header_bytes(signer_pubkey);
    let record_body_cbor = encode_record_body_for_signing(record, options)?;
    let sig_structure_bytes =
        build_label309_sig_structure(&protected_header_bytes, &record_body_cbor, false);
    Ok(PreparedSigStructure {
        sig_structure_bytes,
        protected_header_bytes,
    })
}

/// Assemble the detached path-1 COSE_Sign1 and its `sigs[]` entry.
///
/// The signature is verified first, against `signer_pubkey` and the exact
/// bytes [`prepare_sig_structure`] returns for `record` under the same
/// `options`.
///
/// # Errors
///
/// [`OffHostSignError::InvalidPubkeyLength`] / [`OffHostSignError::InvalidSignatureLength`]
/// on a wrong-length public key or signature,
/// [`OffHostSignError::SignatureInvalid`] when the signature does not verify,
/// and [`OffHostSignError::InvalidRecord`] for a record the structural
/// validator rejects.
pub fn assemble_cose_sign1(
    record: &PoeRecord,
    signer_pubkey: &[u8],
    signature: &[u8],
    options: &EncodeRecordOptions,
) -> Result<AssembledCoseSign1, OffHostSignError> {
    let signed_bytes = prepare_sig_structure(record, signer_pubkey, options)?.sig_structure_bytes;
    assemble(signer_pubkey, signature, &signed_bytes, CoseHeader::new())
}

/// CIP-8 `hashed = true` companion to [`prepare_sig_structure`].
///
/// Substitutes `Sig_structure[3]` with `BLAKE2b-224(to_sign)`. The hash covers
/// the entire `to_sign` payload — including the 25-byte domain prefix — so
/// cross-protocol replay protection survives hashed mode. Discouraged for
/// software signers.
///
/// # Errors
///
/// [`OffHostSignError::InvalidPubkeyLength`] when `signer_pubkey` is not 32
/// bytes, and [`OffHostSignError::InvalidRecord`] for a record the structural
/// validator rejects.
pub fn prepare_sig_structure_hashed(
    record: &PoeRecord,
    signer_pubkey: &[u8],
    options: &EncodeRecordOptions,
) -> Result<PreparedSigStructureHashed, OffHostSignError> {
    if signer_pubkey.len() != ED25519_PUBLIC_KEY_LENGTH {
        return Err(OffHostSignError::InvalidPubkeyLength);
    }
    let protected_header_bytes = path1_protected_header_bytes(signer_pubkey);
    let record_body_cbor = encode_record_body_for_signing(record, options)?;
    // The structure comes from the builder the verifier checks against.
    let sig_structure_bytes =
        build_label309_sig_structure(&protected_header_bytes, &record_body_cbor, true);
    Ok(PreparedSigStructureHashed {
        sig_structure_bytes,
        protected_header_bytes,
        to_sign_hash_bytes: blake2b224(&to_sign_of(&record_body_cbor)).to_vec(),
    })
}

/// Assemble a hashed-mode COSE_Sign1 carrying the unprotected `"hashed": true`
/// text-key flag.
///
/// The signature is verified first, against `signer_pubkey` and the exact
/// bytes [`prepare_sig_structure_hashed`] returns for `record` under the same
/// `options`.
///
/// # Errors
///
/// [`OffHostSignError::InvalidPubkeyLength`] / [`OffHostSignError::InvalidSignatureLength`]
/// on a wrong-length public key or signature,
/// [`OffHostSignError::SignatureInvalid`] when the signature does not verify,
/// and [`OffHostSignError::InvalidRecord`] for a record the structural
/// validator rejects.
pub fn assemble_cose_sign1_hashed(
    record: &PoeRecord,
    signer_pubkey: &[u8],
    signature: &[u8],
    options: &EncodeRecordOptions,
) -> Result<AssembledCoseSign1, OffHostSignError> {
    let signed_bytes =
        prepare_sig_structure_hashed(record, signer_pubkey, options)?.sig_structure_bytes;
    let unprotected_header =
        CoseHeader::new().with_text(HASHED_MODE_HEADER_KEY, CborValue::Bool(true));
    assemble(signer_pubkey, signature, &signed_bytes, unprotected_header)
}

/// Check `signature` over `signed_bytes`, then wrap it as a detached path-1
/// COSE_Sign1 with the given unprotected header.
fn assemble(
    signer_pubkey: &[u8],
    signature: &[u8],
    signed_bytes: &[u8],
    unprotected_header: CoseHeader,
) -> Result<AssembledCoseSign1, OffHostSignError> {
    if signature.len() != ED25519_SIGNATURE_LENGTH {
        return Err(OffHostSignError::InvalidSignatureLength);
    }
    if !ed25519_verify(signer_pubkey, signed_bytes, signature) {
        return Err(OffHostSignError::SignatureInvalid);
    }
    // Detached (null) payload, EdDSA. The header maps carry no duplicate
    // keys, so canonical encoding cannot fail.
    let cose_sign1_bytes = encode_cose_sign1(
        &path1_protected_header(signer_pubkey),
        &unprotected_header,
        None,
        signature,
    )
    .expect("COSE_Sign1 encodes");
    Ok(AssembledCoseSign1 {
        sig_entry: SigEntry {
            cose_sign1: cose_sign1_bytes.clone(),
            cose_key: None,
        },
        cose_sign1_bytes,
    })
}
