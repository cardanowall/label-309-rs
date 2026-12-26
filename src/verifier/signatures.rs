//! Label 309 record-level signature verification.
//!
//! One verification per `record.sigs[i]`. v1 has no per-item signature slot:
//! the only signature surface is the record-level array. The signed payload is
//! `utf8("cardano-poe-record-sig-v1") || canonical_cbor(record_body_without_sigs)`;
//! the COSE primitive in [`crate::cose`] prepends the domain prefix, uses the
//! producer's protected-header bytes verbatim as `Sig_structure[1]` (never a
//! re-encode), and handles CIP-8 hashed mode internally. Ed25519 verification
//! is strict per RFC 8032 section 5.1.7 (canonical R/S, low-order rejection,
//! no cofactor multiplication).
//!
//! An entry is looked at in this order, and the first finding stands:
//!
//! 1. a `cose_key` that holds private key material: the key is compromised,
//!    whatever algorithm the signature names, so nothing else is checked;
//! 2. a `cose_sign1` that is not a COSE_Sign1;
//! 3. an algorithm this verifier does not check: the entry is unsupported,
//!    not invalid, and no key is looked for;
//! 4. the signer key, by one of two mutually exclusive paths: a 32-byte
//!    protected-header `kid` that is the raw Ed25519 public key, or a
//!    `sigs[i].cose_key` COSE_Key blob that carries the wallet key;
//! 5. the signature itself;
//! 6. on the wallet path, the 29-byte CIP-19 stake `address` of the
//!    protected header: the verifier recomputes
//!    `network_header || Blake2b-224(pubkey)` with the network byte of the
//!    containing transaction's network, never the byte found in the record.
//!
//! Record signatures are optional: a public hash-only PoE remains valid when
//! an entry is unsupported.

use blake2::digest::consts::U28;
use blake2::{Blake2b, Digest};
use subtle::ConstantTimeEq;

use crate::cbor::CborValue;
use crate::cose::{
    cose_sign1_label309_verify, decode_cose_sign1, parse_cose_key_ed25519, CoseSign1Decoded,
    CoseVerifyErrorCode, CoseVerifyResult,
};
use crate::poe_standard::{
    cose_key_holds_private_material, encode_signed_record_body, ErrorCode, PoeRecord, SigEntry,
};
use crate::verifier::issues::{at, key, IssueSink};
use crate::verifier::types::{CardanoNetwork, SigFailureReason, SignatureCheck, SignerType};

/// CIP-19 mainnet stake-address network header byte.
const CIP19_STAKE_NETWORK_HEADER_MAINNET: u8 = 0xe1;
/// CIP-19 preprod/testnet stake-address network header byte.
const CIP19_STAKE_NETWORK_HEADER_PREPROD: u8 = 0xe0;
/// Length of a CIP-19 stake (reward) address: header byte + 28-byte key hash.
const CIP19_STAKE_ADDRESS_LENGTH: usize = 29;
/// COSE algorithm identifiers this verifier checks: EdDSA and Ed25519.
const CHECKED_ALGORITHMS: [i64; 2] = [-8, -19];

/// Compute the 28-byte BLAKE2b-224 digest used for stake-key hashing.
fn blake2b224(data: &[u8]) -> [u8; 28] {
    Blake2b::<U28>::digest(data).into()
}

/// Verify every `record.sigs[i]` entry, in order, against the containing
/// transaction's `network`.
#[must_use]
pub fn verify_record_signatures(
    record: &PoeRecord,
    network: CardanoNetwork,
) -> Vec<SignatureCheck> {
    // The signed body is canonical CBOR of the record minus `sigs`. It is
    // encoded without a second judgement: the record was validated under this
    // verifier's own options. The encoder cannot fail here (a record that
    // validated has no duplicate extension keys), but a defensive empty body
    // still produces deterministic per-entry failures.
    let record_body = encode_signed_record_body(record).unwrap_or_default();
    let sigs = record.sigs.as_deref().unwrap_or(&[]);
    sigs.iter()
        .enumerate()
        .map(|(i, entry)| verify_one(i, entry, &record_body, network))
        .collect()
}

/// Report what [`verify_record_signatures`] found to the issues of a run:
/// one issue per entry that is not valid, at the entry, or at its `cose_key`
/// when that key is what is wrong.
pub fn report_signature_checks(checks: &[SignatureCheck], issues: &IssueSink) {
    for check in checks {
        let Some(reason) = check.reason else {
            continue;
        };
        let entry = vec![key("sigs"), at(check.index)];
        match reason {
            SigFailureReason::SigPrivateKeyLeaked => {
                let mut path = entry;
                path.push(key("cose_key"));
                issues.add_once(
                    ErrorCode::SigPrivateKeyLeaked,
                    path,
                    "the cose_key of the entry holds private key material: the key is \
                     compromised, and its signature proves nothing",
                );
            }
            SigFailureReason::SignatureUnsupported => issues.add_once(
                ErrorCode::SignatureUnsupported,
                entry,
                "the signature algorithm of the entry is not one this verifier checks; the \
                 entry is unsupported, not invalid",
            ),
            SigFailureReason::MalformedSigCoseSign1 => issues.add(
                reason.error_code(),
                entry,
                "the cose_sign1 of the entry is not a detached COSE_Sign1 that can be verified",
            ),
            SigFailureReason::SignerKeyUnresolved => issues.add(
                reason.error_code(),
                entry,
                "neither the protected kid nor a cose_key gives a 32-byte Ed25519 public key",
            ),
            SigFailureReason::WalletAddressMismatch => issues.add(
                reason.error_code(),
                entry,
                "the address in the protected header is not the stake address of the key on \
                 this network",
            ),
            SigFailureReason::SignatureInvalid => issues.add(
                reason.error_code(),
                entry,
                "the signature does not verify under the key of the entry",
            ),
        }
    }
}

const fn failed(index: usize, reason: SigFailureReason) -> SignatureCheck {
    SignatureCheck {
        index,
        valid: false,
        signer_pub: None,
        signer_type: None,
        reason: Some(reason),
    }
}

fn verify_one(
    index: usize,
    entry: &SigEntry,
    record_body: &[u8],
    network: CardanoNetwork,
) -> SignatureCheck {
    // Before anything else, and under every algorithm: a published private
    // key signs for nobody, so no later finding about the entry matters.
    if entry
        .cose_key
        .as_deref()
        .is_some_and(cose_key_holds_private_material)
    {
        return failed(index, SigFailureReason::SigPrivateKeyLeaked);
    }

    let cose_bytes = entry.cose_sign1.as_slice();
    let Ok(cose) = decode_cose_sign1(cose_bytes) else {
        return failed(index, SigFailureReason::MalformedSigCoseSign1);
    };

    // The algorithm before the key: an entry under an algorithm this
    // verifier does not check is unsupported, whatever its key looks like.
    if !cose
        .protected_header
        .alg()
        .is_some_and(|alg| CHECKED_ALGORITHMS.contains(&alg))
    {
        return failed(index, SigFailureReason::SignatureUnsupported);
    }

    // The signer key before the cryptographic check, so that an unresolved
    // key is reported as such and not as an invalid signature.
    let Some((pub_key, signer_type)) = resolve_signer_key(&cose, entry) else {
        return failed(index, SigFailureReason::SignerKeyUnresolved);
    };
    let signer = |reason: Option<SigFailureReason>| SignatureCheck {
        index,
        valid: reason.is_none(),
        signer_pub: Some(crate::hex::encode(&pub_key)),
        signer_type: Some(signer_type),
        reason,
    };

    // Strict Ed25519 verify over the verbatim protected bytes; the helper also
    // enforces the detached-payload rule and CIP-8 hashed mode.
    let verify_result = cose_sign1_label309_verify(cose_bytes, record_body, Some(&pub_key));
    if let CoseVerifyResult::Err(code) = verify_result {
        return signer(Some(map_verify_error(code)));
    }

    // The address binding of the wallet path. An entry of the kid path has
    // no address to bind.
    if signer_type == SignerType::WalletInlineKey
        && !wallet_address_binds_pubkey(&cose, &pub_key, network)
    {
        return signer(Some(SigFailureReason::WalletAddressMismatch));
    }
    signer(None)
}

/// Resolve the 32-byte signer pubkey and its path.
///
/// Path 1 applies when the protected header carries a 32-byte `kid` and the
/// entry carries no `cose_key`; an entry with a `cose_key` resolves through
/// path 2 (the two are mutually exclusive on a validated record). Unprotected
/// `kid` values are never consulted: they sit outside the COSE integrity
/// envelope and an attacker could rewrite them.
fn resolve_signer_key(cose: &CoseSign1Decoded, entry: &SigEntry) -> Option<([u8; 32], SignerType)> {
    if entry.cose_key.is_none() {
        if let Some(kid) = cose.protected_header.kid() {
            return Some((kid, SignerType::InSignatureKid));
        }
        return None;
    }
    if let Some(blob) = &entry.cose_key {
        if let Some(pub_key) = parse_cose_key_ed25519(blob) {
            return Some((pub_key, SignerType::WalletInlineKey));
        }
    }
    None
}

/// Map a COSE verify error code to the verifier's signature-failure reason.
fn map_verify_error(code: CoseVerifyErrorCode) -> SigFailureReason {
    match code {
        CoseVerifyErrorCode::MalformedSigCose | CoseVerifyErrorCode::MalformedSigCoseSign1 => {
            SigFailureReason::MalformedSigCoseSign1
        }
        CoseVerifyErrorCode::UnsupportedSigAlg => SigFailureReason::SignatureUnsupported,
        CoseVerifyErrorCode::KidUnresolved => SigFailureReason::SignerKeyUnresolved,
        CoseVerifyErrorCode::SignatureInvalid => SigFailureReason::SignatureInvalid,
    }
}

/// Recompute `network_header || Blake2b-224(pubkey)` and compare it
/// constant-time to the path-2 protected-header `address` claim.
///
/// v1 binds the wallet path to 29-byte CIP-19 stake addresses only; a missing,
/// non-bytes, wrong-length, or wrong-network-header claim fails (`address` is
/// required on the wallet path: a wallet signature without an address claim
/// cannot be safely surfaced as wallet-bound).
fn wallet_address_binds_pubkey(
    cose: &CoseSign1Decoded,
    pub_key: &[u8; 32],
    network: CardanoNetwork,
) -> bool {
    let network_byte = match network {
        CardanoNetwork::Mainnet => CIP19_STAKE_NETWORK_HEADER_MAINNET,
        CardanoNetwork::Preprod => CIP19_STAKE_NETWORK_HEADER_PREPROD,
    };
    let Some(address) = protected_header_address(cose) else {
        return false;
    };
    if address.len() != CIP19_STAKE_ADDRESS_LENGTH {
        return false;
    }
    let key_hash = blake2b224(pub_key);
    let mut derived = [0u8; CIP19_STAKE_ADDRESS_LENGTH];
    derived[0] = network_byte;
    derived[1..].copy_from_slice(&key_hash);
    derived.ct_eq(address.as_slice()).unwrap_u8() == 1
}

/// Read the protected-header `"address"` byte string, if present.
fn protected_header_address(cose: &CoseSign1Decoded) -> Option<Vec<u8>> {
    let CborValue::Map(pairs) = cose.protected_header.to_cbor() else {
        return None;
    };
    for (key, value) in pairs {
        if let CborValue::Text(s) = &key {
            if s == "address" {
                if let CborValue::Bytes(b) = value {
                    return Some(b);
                }
            }
        }
    }
    None
}
