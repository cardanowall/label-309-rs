//! Builder for the Label 309 inclusion certificate (the JSON form).
//!
//! [`build_inclusion_certificate`] takes the decoded Merkle leaves and a set of
//! targets, locates each target leaf, computes and self-verifies its inclusion
//! proof, and emits the typed JSON object. The output serialises directly to the
//! on-disk certificate; the parity twins reproduce the same field values.

use std::time::{SystemTime, UNIX_EPOCH};

use subtle::ConstantTimeEq;

use crate::hex::encode as bytes_to_hex;
use crate::merkle::{merkle_inclusion_proof, merkle_root, verify_inclusion, MerkleError};

use super::constants::{
    CERTIFICATE_CLAIM, CERTIFICATE_INDEPENDENT_TOOLS, CERTIFICATE_TIME_ASSERTED_BY,
    CERTIFICATE_TREE_ALG, CERTIFICATE_VERIFICATION_METHOD, INCLUSION_CERTIFICATE_FORMAT_V1,
    METADATA_LABEL_309,
};
use super::field_rules::{
    block_time_iso, is_transaction_hash, iso_instant, ANCHOR_CHAIN, MAX_BLOCK_TIME, MAX_COUNT,
};
use super::types::{
    CertificateAnchor, CertificateMerkle, CertificateTarget, InclusionCertificateAnchor,
    InclusionCertificateItem, InclusionCertificateMerkle, InclusionCertificateV1,
    InclusionCertificateVerification, DIGEST_LENGTH,
};

/// Structural-misuse rejection raised by [`build_inclusion_certificate`].
///
/// These are caller-side mistakes about the *inputs*, not honest "leaf not in
/// the tree" misses (which become an item with `verified: false`). Each one
/// would have made a file the reader refuses.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BuildCertificateError {
    /// `targets` is empty: a file without items is not a certificate.
    #[error("targets is empty, there is nothing to certify")]
    NoTargets,

    /// `merkle.tree_alg` is not the supported `"rfc9162-sha256"`.
    #[error(
        "unsupported merkle.tree_alg (only '{}' is supported)",
        CERTIFICATE_TREE_ALG
    )]
    UnsupportedTreeAlg {
        /// The offending tree algorithm identifier.
        tree_alg: String,
    },

    /// `merkle.tree_size` does not equal the number of leaves supplied.
    #[error("merkle.tree_size ({tree_size}) != leaves.len() ({leaves_len})")]
    TreeSizeMismatch {
        /// The declared tree size.
        tree_size: usize,
        /// The number of leaves actually supplied.
        leaves_len: usize,
    },

    /// `merkle.root` is not the root the supplied leaves actually produce.
    #[error("merkle.root does not match the root recomputed from leaves")]
    RootMismatch,

    /// `anchor.chain` is not `"cardano"`, or `anchor.metadata_label` is not
    /// 309: the one anchor a certificate of this format has.
    #[error(
        "anchor.chain must be '{}' and anchor.metadata_label {}",
        ANCHOR_CHAIN,
        METADATA_LABEL_309
    )]
    UnsupportedAnchor,

    /// `anchor.tx_hash` is not 64 lowercase hex characters.
    #[error("anchor.tx_hash must be 64 lowercase hex characters")]
    InvalidTxHash,

    /// `anchor.block_time` is past the year 9999, so `block_time_iso` could
    /// not render the fixed shape.
    #[error(
        "anchor.block_time must be in 0 .. {} (POSIX seconds of the years 1970 to 9999)",
        MAX_BLOCK_TIME
    )]
    BlockTimeOutOfRange {
        /// The offending POSIX-seconds value.
        block_time: u64,
    },

    /// `anchor.block_height`, `anchor.slot` or
    /// `anchor.confirmations_at_generation` is above `2^53 - 1`, the largest
    /// integer a JSON number carries exactly in every implementation.
    #[error("anchor.{field} must be in 0 .. 2^53 - 1")]
    CountOutOfRange {
        /// The name of the offending member.
        field: &'static str,
        /// Its value.
        value: u64,
    },

    /// The Merkle primitive rejected the leaf set (e.g. an empty tree).
    #[error("merkle error while recomputing the root: {0}")]
    Merkle(#[from] MerkleError),
}

/// Build an inclusion certificate over the given leaves for the given targets.
///
/// For each target this finds the leaf's index in `leaves`, computes its sibling
/// path, re-verifies the path against `merkle.root`, and records the verdict. A
/// target not present in `leaves` is still emitted as an item with
/// `verified: false` and an `error` string: the certificate stays honest about
/// misses rather than dropping them.
///
/// `generated_at` is written verbatim to the certificate's `generated_at` field;
/// supply a fixed value to make the emitted JSON reproducible (the parity
/// vectors pin it). When `None`, the current UTC time is used. `generated_at` is
/// purely informational and never trusted by a verifier.
///
/// # Errors
///
/// Returns [`BuildCertificateError`] only on structural misuse of the inputs:
///
/// - `targets` is empty (a certificate proves at least one leaf),
/// - `merkle.tree_alg` is not `"rfc9162-sha256"`,
/// - `merkle.tree_size` does not equal `leaves.len()`,
/// - `merkle.root` does not match the root recomputed from `leaves`,
/// - `anchor.chain` is not `"cardano"` or `anchor.metadata_label` is not 309,
/// - `anchor.tx_hash` is not 64 lowercase hex characters,
/// - `anchor.block_time` is past the year 9999, or
/// - `anchor.block_height`, `anchor.slot` or
///   `anchor.confirmations_at_generation` is above `2^53 - 1`.
///
/// (`root` and every leaf being exactly 32 bytes is guaranteed at the type
/// level by `[u8; 32]`.)
pub fn build_inclusion_certificate(
    anchor: &CertificateAnchor,
    merkle: &CertificateMerkle,
    leaves: &[[u8; DIGEST_LENGTH]],
    targets: &[CertificateTarget],
    generated_at: Option<&str>,
) -> Result<InclusionCertificateV1, BuildCertificateError> {
    // A file without items is not a certificate: every reader refuses it.
    if targets.is_empty() {
        return Err(BuildCertificateError::NoTargets);
    }
    if merkle.tree_alg != CERTIFICATE_TREE_ALG {
        return Err(BuildCertificateError::UnsupportedTreeAlg {
            tree_alg: merkle.tree_alg.clone(),
        });
    }
    if merkle.tree_size != leaves.len() {
        return Err(BuildCertificateError::TreeSizeMismatch {
            tree_size: merkle.tree_size,
            leaves_len: leaves.len(),
        });
    }
    // The declared root must be the root the given leaves actually produce.
    // Building proofs against a root the leaves do not hash to would emit a
    // certificate every item of which fails verification: a structural
    // misuse, not an honest miss, so it is refused up front.
    let recomputed_root = merkle_root(leaves)?;
    if !same_digest(&recomputed_root, &merkle.root) {
        return Err(BuildCertificateError::RootMismatch);
    }
    if anchor.chain != ANCHOR_CHAIN || anchor.metadata_label != METADATA_LABEL_309 {
        return Err(BuildCertificateError::UnsupportedAnchor);
    }
    if !is_transaction_hash(&anchor.tx_hash) {
        return Err(BuildCertificateError::InvalidTxHash);
    }
    if anchor.block_time > MAX_BLOCK_TIME {
        return Err(BuildCertificateError::BlockTimeOutOfRange {
            block_time: anchor.block_time,
        });
    }
    for (field, count) in [
        ("block_height", anchor.block_height),
        ("slot", anchor.slot),
        (
            "confirmations_at_generation",
            anchor.confirmations_at_generation,
        ),
    ] {
        if let Some(value) = count.filter(|value| *value > MAX_COUNT) {
            return Err(BuildCertificateError::CountOutOfRange { field, value });
        }
    }

    let items = targets
        .iter()
        .map(|target| build_item(target, leaves, &merkle.root))
        .collect::<Result<Vec<_>, _>>()?;

    Ok(InclusionCertificateV1 {
        format: INCLUSION_CERTIFICATE_FORMAT_V1.to_string(),
        generated_at: Some(generated_at.map_or_else(now_iso, str::to_string)),
        anchor: build_anchor(anchor),
        merkle: build_merkle(merkle),
        items,
        claim: CERTIFICATE_CLAIM.to_string(),
        verification: InclusionCertificateVerification {
            method: Some(CERTIFICATE_VERIFICATION_METHOD.to_string()),
            independent_tools: Some(
                CERTIFICATE_INDEPENDENT_TOOLS
                    .iter()
                    .map(|tool| (*tool).to_string())
                    .collect(),
            ),
            requires_issuer_trust: Some(false),
            time_asserted_by: Some(CERTIFICATE_TIME_ASSERTED_BY.to_string()),
        },
    })
}

/// Build one certificate item: locate the leaf, compute + self-verify its proof.
fn build_item(
    target: &CertificateTarget,
    leaves: &[[u8; DIGEST_LENGTH]],
    root: &[u8; DIGEST_LENGTH],
) -> Result<InclusionCertificateItem, BuildCertificateError> {
    // The leaf at the index the target names, or the first byte-equal one.
    let found = match target.index {
        Some(index) => leaves
            .get(index)
            .is_some_and(|leaf| same_digest(leaf, &target.leaf))
            .then_some(index),
        None => leaves
            .iter()
            .position(|leaf| same_digest(leaf, &target.leaf)),
    };
    let item = |index: i64, proof, verified, error| InclusionCertificateItem {
        leaf: bytes_to_hex(&target.leaf),
        leaf_alg: target.leaf_alg.clone(),
        index,
        proof,
        verified,
        label: target.label.clone(),
        error,
    };
    let Some(index) = found else {
        // What a producer writes for a target it did not find: an index no
        // tree has, no proof, and the reason.
        let reason = if target.index.is_none() {
            "leaf not found in the committed leaf set"
        } else {
            "leaf not found at the given index of the committed leaf set"
        };
        return Ok(item(-1, Vec::new(), false, Some(reason.to_string())));
    };
    let siblings = merkle_inclusion_proof(leaves, index)?;
    let verified = verify_inclusion(&target.leaf, index, leaves.len(), &siblings, root);
    // A tree the fold accepts has at most 2^32 - 1 leaves.
    let position = i64::try_from(index).map_err(|_| MerkleError::IndexOutOfRange {
        index,
        tree_size: leaves.len(),
    })?;
    Ok(item(
        position,
        siblings
            .iter()
            .map(|sibling| bytes_to_hex(sibling))
            .collect(),
        verified,
        None,
    ))
}

/// The anchor block of the file: the ISO time derived, absent members left
/// out.
fn build_anchor(anchor: &CertificateAnchor) -> InclusionCertificateAnchor {
    InclusionCertificateAnchor {
        chain: anchor.chain.clone(),
        network: anchor.network.clone(),
        tx_hash: anchor.tx_hash.clone(),
        metadata_label: anchor.metadata_label,
        block_time: anchor.block_time,
        block_time_iso: block_time_iso(anchor.block_time),
        block_height: anchor.block_height,
        slot: anchor.slot,
        confirmations_at_generation: anchor.confirmations_at_generation,
        explorer_urls: anchor.explorer_urls.clone(),
    }
}

/// The Merkle block of the file (hex root).
fn build_merkle(merkle: &CertificateMerkle) -> InclusionCertificateMerkle {
    InclusionCertificateMerkle {
        tree_alg: merkle.tree_alg.clone(),
        root: bytes_to_hex(&merkle.root),
        tree_size: merkle.tree_size,
        leaves_list_uri: merkle.leaves_list_uri.clone(),
        leaves_list_url: merkle.leaves_list_url.clone(),
    }
}

/// Constant-time equality of two 32-byte digests.
fn same_digest(a: &[u8; DIGEST_LENGTH], b: &[u8; DIGEST_LENGTH]) -> bool {
    a.ct_eq(b).into()
}

/// The current UTC instant with millisecond precision and a trailing `Z`,
/// as JavaScript's `Date.toISOString()` renders it.
fn now_iso() -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    iso_instant(now.as_secs(), now.subsec_millis())
}
