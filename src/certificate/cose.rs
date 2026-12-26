//! The per-item COSE / RFC 9162 aligned CBOR inclusion proof.
//!
//! The inner `inclusion-proof` structure is byte-identical to the IETF COSE
//! Merkle-tree-proofs encoding, so third-party COSE / SCITT verifiers read the
//! proof math directly:
//!
//! ```text
//! inclusion-proof = bstr .cbor [ tree_size: uint, leaf_index: uint, [ + bstr ] ]
//! ```
//!
//! Note the `bstr .cbor` wrapper: the standalone IETF value is a CBOR *byte
//! string* whose contents are the canonical-CBOR encoding of the
//! `[tree_size, leaf_index, inclusion-path]` array. The path of a single-leaf
//! tree is the empty array.
//!
//! That bstr is wrapped in a map that carries the blockchain anchor in place
//! of the COSE_Sign1 signature an IETF Receipt would hold. The proof is
//! deliberately unsigned and blockchain-anchored: the timestamp authority is
//! the Cardano transaction, not a key anyone holds.
//!
//! ```text
//! inclusion-certificate-proof = {
//!   "vds":             1,                 ; RFC9162_SHA256 (IANA value 1)
//!   "inclusion_proof": inclusion-proof,   ; the IETF bstr.cbor array
//!   "root":            bytes .size 32,
//!   "anchor": { "chain", "network", "tx_hash": bytes, "metadata_label": 309 },
//!   "leaf":            bytes .size 32,
//!   ? "leaf_alg":      tstr
//! }
//! ```
//!
//! The artifact exists only for a *proven* inclusion, and "proven" is decided
//! here, by folding the item to the root. The `verified` member an item carries
//! is its producer's word and is not consulted: an encoder that believed it
//! would turn an unchecked claim into the interoperable form.
//!
//! All encoding goes through the shared canonical-CBOR codec (RFC 8949
//! §4.2.1), so the same inputs give the same bytes in every implementation.

use crate::cbor::{encode_canonical_cbor, CanonicalCborError, CborValue};
use crate::hex::decode as hex_to_bytes;

use super::constants::{CERTIFICATE_TREE_ALG, METADATA_LABEL_309, VDS_RFC9162_SHA256};
use super::field_rules::{is_transaction_hash, ANCHOR_CHAIN};
use super::types::{
    CertificateAnchor, CertificateMerkle, InclusionCertificateItem, InclusionCertificateItemReason,
    DIGEST_LENGTH,
};
use super::verify::recompute_item;

/// An item could not be encoded as a COSE / IETF inclusion proof.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CoseInclusionProofError {
    /// `merkle.tree_alg` is not `"rfc9162-sha256"`, the algorithm `"vds": 1`
    /// names.
    #[error(
        "the tree algorithm must be '{}', the one \"vds\": {} names",
        CERTIFICATE_TREE_ALG,
        VDS_RFC9162_SHA256
    )]
    UnsupportedTreeAlg,

    /// The item does not fold to `merkle.root`, whatever its `verified`
    /// member says.
    #[error("the item does not prove inclusion ({}), so there is nothing to encode", .0.as_str())]
    NotProven(InclusionCertificateItemReason),

    /// `anchor.chain` is not `"cardano"`, or `anchor.metadata_label` is not
    /// 309.
    #[error(
        "anchor.chain must be '{}' and anchor.metadata_label {}",
        ANCHOR_CHAIN,
        METADATA_LABEL_309
    )]
    UnsupportedAnchor,

    /// `anchor.tx_hash` is not 64 lowercase hex characters.
    #[error("anchor.tx_hash must be 64 lowercase hex characters")]
    InvalidTxHash,

    /// A text field (`leaf_alg`, `anchor.network`) has no canonical CBOR
    /// encoding.
    #[error(transparent)]
    Encoding(#[from] CanonicalCborError),
}

/// What the encoders take from an item that folds to the root.
struct Encodable {
    leaf: [u8; DIGEST_LENGTH],
    /// Canonical CBOR of `[tree_size, leaf_index, inclusion_path]`.
    inclusion_path: Vec<u8>,
}

/// Fold the item to `merkle.root` and hand back its decoded parts. Refuses
/// anything but a proven inclusion in an RFC 9162 SHA-256 tree.
fn prove_item(
    item: &InclusionCertificateItem,
    merkle: &CertificateMerkle,
) -> Result<Encodable, CoseInclusionProofError> {
    if merkle.tree_alg != CERTIFICATE_TREE_ALG {
        return Err(CoseInclusionProofError::UnsupportedTreeAlg);
    }
    let proven = recompute_item(item, merkle.tree_size, &merkle.root)
        .map_err(CoseInclusionProofError::NotProven)?;
    // An item that folds lies in a tree of at most 2^32 - 1 leaves.
    let array = CborValue::Array(vec![
        CborValue::Unsigned(merkle.tree_size as u64),
        CborValue::Unsigned(proven.index as u64),
        CborValue::Array(
            proven
                .proof
                .iter()
                .map(|sibling| CborValue::Bytes(sibling.to_vec()))
                .collect(),
        ),
    ]);
    Ok(Encodable {
        leaf: proven.leaf,
        inclusion_path: encode_canonical_cbor(&array)?,
    })
}

/// Encode the bare IETF `inclusion-proof` value for one item.
///
/// The result is a CBOR byte string whose contents are the canonical CBOR of
/// `[tree_size, leaf_index, [ ...siblings ]]` (the `bstr .cbor [...]` form).
/// This is exactly the value a pure COSE / RFC 9162 verifier consumes: decode
/// it as a byte string, then decode those bytes as the array.
///
/// # Errors
///
/// The item is recomputed first; one that does not fold to `merkle.root` is
/// refused, whatever its `verified` member says.
pub fn encode_ietf_inclusion_proof(
    item: &InclusionCertificateItem,
    merkle: &CertificateMerkle,
) -> Result<Vec<u8>, CoseInclusionProofError> {
    // The array bytes as a byte string: this is the `bstr .cbor` envelope.
    let proven = prove_item(item, merkle)?;
    Ok(encode_canonical_cbor(&CborValue::Bytes(
        proven.inclusion_path,
    ))?)
}

/// Encode the full inclusion-certificate-proof CBOR map for one item: the
/// IETF inclusion-proof bstr plus the root, the blockchain anchor, the
/// committed leaf, and the optional leaf algorithm. Canonical CBOR, so the
/// same inputs give the same bytes in every implementation.
///
/// # Errors
///
/// Refused: an item that does not fold to `merkle.root` (whatever its
/// `verified` member says), an anchor that is not label 309 on Cardano, and an
/// `anchor.tx_hash` that is not 64 lowercase hex characters.
pub fn encode_cose_inclusion_proof(
    item: &InclusionCertificateItem,
    merkle: &CertificateMerkle,
    anchor: &CertificateAnchor,
) -> Result<Vec<u8>, CoseInclusionProofError> {
    let proven = prove_item(item, merkle)?;
    if anchor.chain != ANCHOR_CHAIN || anchor.metadata_label != METADATA_LABEL_309 {
        return Err(CoseInclusionProofError::UnsupportedAnchor);
    }
    let tx_hash = Some(&anchor.tx_hash)
        .filter(|text| is_transaction_hash(text))
        .and_then(|text| hex_to_bytes(text).ok())
        .ok_or(CoseInclusionProofError::InvalidTxHash)?;

    let anchor_map = CborValue::Map(vec![
        (CborValue::text("chain"), CborValue::text(&anchor.chain)),
        (CborValue::text("network"), CborValue::text(&anchor.network)),
        (CborValue::text("tx_hash"), CborValue::Bytes(tx_hash)),
        (
            CborValue::text("metadata_label"),
            CborValue::Unsigned(anchor.metadata_label),
        ),
    ]);

    let mut pairs = vec![
        (
            CborValue::text("vds"),
            CborValue::Unsigned(VDS_RFC9162_SHA256),
        ),
        // The array bytes as a byte string, so this member is byte-identical
        // to what `encode_ietf_inclusion_proof` returns.
        (
            CborValue::text("inclusion_proof"),
            CborValue::Bytes(proven.inclusion_path),
        ),
        (
            CborValue::text("root"),
            CborValue::Bytes(merkle.root.to_vec()),
        ),
        (CborValue::text("anchor"), anchor_map),
        (
            CborValue::text("leaf"),
            CborValue::Bytes(proven.leaf.to_vec()),
        ),
    ];
    if let Some(leaf_alg) = &item.leaf_alg {
        pairs.push((CborValue::text("leaf_alg"), CborValue::text(leaf_alg)));
    }

    Ok(encode_canonical_cbor(&CborValue::Map(pairs))?)
}
