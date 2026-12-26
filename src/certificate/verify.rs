//! Recomputing a Label 309 inclusion certificate from the file alone.
//!
//! [`verify_inclusion_certificate`] reads the file and folds every item's
//! proof to the root, with no network call. That settles the *inclusion*
//! claim: each leaf sits at its stated index of a tree with the embedded root.
//! It does not and cannot settle the *anchoring* claim, that `merkle.root` is
//! in the Label 309 record of `anchor.tx_hash` on chain: the anchor comes back
//! as `anchor_claim`, the file's word, and
//! [`confirm_inclusion_certificate`](super::confirm_inclusion_certificate) is
//! the step that checks it.

use serde_json::Value;

use crate::merkle::verify_inclusion;

use super::field_rules::digest_from_hex;
use super::read::read_inclusion_certificate;
use super::types::{
    CertificateAnchor, InclusionCertificateAnchor, InclusionCertificateItem,
    InclusionCertificateItemReason as Reason, InclusionCertificateItemVerdict,
    InclusionCertificateRejection, InclusionCertificateV1, InclusionCertificateVerifyResult,
    DIGEST_LENGTH,
};

/// Verify the inclusion math of a certificate.
///
/// `input` is the parsed JSON of a certificate file, or anything else: reading
/// is part of verifying, and every value gets an answer.
///
/// A value that is not a readable certificate is answered with `rejection`
/// (the first defect and where it is). A readable certificate gets one verdict
/// per item; the `verified` and `error` members stored in the file never decide
/// one. `ok` is true only when every item's proof folds to `merkle.root`.
#[must_use]
pub fn verify_inclusion_certificate(input: &Value) -> InclusionCertificateVerifyResult {
    match read_inclusion_certificate(input) {
        Ok(certificate) => verify_certificate_math(&certificate),
        Err(rejection) => rejected(rejection),
    }
}

/// The answer for a value that is not a certificate.
pub(crate) fn rejected(
    rejection: InclusionCertificateRejection,
) -> InclusionCertificateVerifyResult {
    InclusionCertificateVerifyResult {
        ok: false,
        items: Vec::new(),
        anchor_claim: None,
        rejection: Some(rejection),
    }
}

/// The root of a certificate, when its text is a digest. The reader accepts
/// no other text, so only a certificate put together by hand has none.
pub(crate) fn root_of(certificate: &InclusionCertificateV1) -> Option<[u8; DIGEST_LENGTH]> {
    digest_from_hex(&certificate.merkle.root)
}

/// The math of a certificate the reader has already accepted.
pub(crate) fn verify_certificate_math(
    certificate: &InclusionCertificateV1,
) -> InclusionCertificateVerifyResult {
    let root = root_of(certificate);
    let items: Vec<InclusionCertificateItemVerdict> = certificate
        .items
        .iter()
        .map(|item| {
            let reason = match &root {
                Some(root) => recompute_item(item, certificate.merkle.tree_size, root).err(),
                // No proof folds to a root that is not a digest.
                None => Some(Reason::RootMismatch),
            };
            InclusionCertificateItemVerdict {
                index: item.index,
                leaf: item.leaf.clone(),
                verified: reason.is_none(),
                reason,
            }
        })
        .collect();
    InclusionCertificateVerifyResult {
        ok: items.iter().all(|verdict| verdict.verified),
        items,
        anchor_claim: Some(anchor_claim_of(&certificate.anchor)),
        rejection: None,
    }
}

/// An item that folds to the root, decoded.
pub(crate) struct ProvenItem {
    pub(crate) leaf: [u8; DIGEST_LENGTH],
    pub(crate) index: usize,
    pub(crate) proof: Vec<[u8; DIGEST_LENGTH]>,
}

/// Recompute one item against a root, from its `index`, `leaf` and `proof`
/// alone. The first thing that stands in the way is the reason, in that order.
pub(crate) fn recompute_item(
    item: &InclusionCertificateItem,
    tree_size: usize,
    root: &[u8; DIGEST_LENGTH],
) -> Result<ProvenItem, Reason> {
    let failed = |reason: Reason| {
        if is_recorded_miss(item) {
            Reason::NotInTree
        } else {
            reason
        }
    };

    let index = usize::try_from(item.index)
        .ok()
        .filter(|index| *index < tree_size)
        .ok_or_else(|| failed(Reason::IndexOutOfRange))?;
    let leaf = digest_from_hex(&item.leaf).ok_or_else(|| failed(Reason::InvalidLeaf))?;
    let proof = item
        .proof
        .iter()
        .map(|hex| digest_from_hex(hex))
        .collect::<Option<Vec<_>>>()
        .ok_or_else(|| failed(Reason::InvalidProof))?;
    if verify_inclusion(&leaf, index, tree_size, &proof, root) {
        Ok(ProvenItem { leaf, index, proof })
    } else {
        Err(failed(Reason::RootMismatch))
    }
}

// A producer that could not find a target writes the item down anyway, as
// `verified: false` with an `error` and no proof. When the recomputation
// agrees that nothing is proven, the verdict says what happened: the leaf is
// not in the tree. The stored members only choose the wording of a failure;
// an item of this shape that does fold to the root is verified like any other.
fn is_recorded_miss(item: &InclusionCertificateItem) -> bool {
    !item.verified && item.error.is_some() && item.proof.is_empty()
}

fn anchor_claim_of(anchor: &InclusionCertificateAnchor) -> CertificateAnchor {
    CertificateAnchor {
        chain: anchor.chain.clone(),
        network: anchor.network.clone(),
        tx_hash: anchor.tx_hash.clone(),
        metadata_label: anchor.metadata_label,
        block_time: anchor.block_time,
        block_height: anchor.block_height,
        slot: anchor.slot,
        confirmations_at_generation: anchor.confirmations_at_generation,
        explorer_urls: anchor.explorer_urls.clone(),
    }
}
