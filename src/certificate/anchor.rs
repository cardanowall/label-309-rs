//! A certificate held against its anchor transaction: does the chain carry
//! what the file says?
//!
//! The file's math proves that a leaf belongs to a tree with a certain root.
//! That the root was published, in which transaction and when, is only the
//! file's word until the transaction has been read from the chain. This module
//! holds the comparison itself, as a pure function over what a run already
//! read; [`confirm_inclusion_certificate`](super::confirm_inclusion_certificate)
//! does the reading.

use subtle::ConstantTimeEq;

use crate::poe_standard::MerkleCommit;
use crate::verifier::types::CardanoNetwork;

use super::types::{
    InclusionCertificateConfirmReason as Reason, InclusionCertificateConfirmState as State,
    InclusionCertificateV1,
};
use super::verify::root_of;

/// The label 309 record of the anchor transaction, as far as it could be read
/// from the transaction's own bytes.
pub(crate) enum AnchorRecord<'r> {
    /// The transaction carries no label 309 metadata at all.
    Absent,
    /// Its label 309 metadata is not a valid record.
    Invalid,
    /// The list commitments of a valid record: none for a record without
    /// `merkle`.
    Valid(&'r [MerkleCommit]),
}

/// What a run established about the transaction a certificate names.
pub(crate) struct AnchorTransaction<'r> {
    /// The network the transaction was found on.
    pub(crate) network: CardanoNetwork,
    pub(crate) record: AnchorRecord<'r>,
    /// POSIX seconds UTC, as the chain has it.
    pub(crate) block_time: u64,
    /// Depth in blocks; a transaction in the tip block has depth 1.
    pub(crate) confirmation_depth: u64,
}

/// The outcome of holding a certificate against its anchor transaction.
pub(crate) struct AnchorComparison {
    pub(crate) state: State,
    /// Absent exactly when the state is confirmed.
    pub(crate) reason: Option<Reason>,
    /// There once the commitment the file proves against was found: the
    /// position in the record's `merkle[]` whose algorithm, root and leaf
    /// count are the file's.
    pub(crate) merkle_index: Option<usize>,
}

const fn rejected(reason: Reason) -> AnchorComparison {
    AnchorComparison {
        state: State::Rejected,
        reason: Some(reason),
        merkle_index: None,
    }
}

/// Hold a certificate the reader accepted against its anchor transaction.
///
/// The checks run from what the transaction's bytes fix forever to what still
/// depends on the chain settling:
///
/// 1. the network, the record and its commitment (root, then tree size) are
///    bound by the transaction hash, so a contradiction there is final at
///    any depth and rejects the file;
/// 2. below `confirmation_depth_threshold` the block, and with it the block
///    time, can still be replaced, so nothing more is said: unconfirmed;
/// 3. at depth, a block time other than the file's rejects the file.
pub(crate) fn compare_certificate_with_chain(
    certificate: &InclusionCertificateV1,
    transaction: &AnchorTransaction<'_>,
    confirmation_depth_threshold: u32,
) -> AnchorComparison {
    if certificate.anchor.network != transaction.network.name() {
        return rejected(Reason::NetworkMismatch);
    }
    let commits = match transaction.record {
        AnchorRecord::Absent => return rejected(Reason::MetadataNotFound),
        AnchorRecord::Invalid => return rejected(Reason::RecordInvalid),
        AnchorRecord::Valid(commits) => commits,
    };

    let root = root_of(certificate);
    let same_tree = |commit: &MerkleCommit| {
        commit.alg == certificate.merkle.tree_alg
            && root.is_some_and(|root| bool::from(commit.root.ct_eq(root.as_slice())))
    };
    let same_size = |commit: &MerkleCommit| {
        u64::try_from(certificate.merkle.tree_size) == Ok(commit.leaf_count)
    };

    let Some(merkle_index) = commits
        .iter()
        .position(|commit| same_tree(commit) && same_size(commit))
    else {
        return rejected(if commits.iter().any(same_tree) {
            Reason::TreeSizeMismatch
        } else {
            Reason::RootNotInRecord
        });
    };

    if transaction.confirmation_depth < u64::from(confirmation_depth_threshold) {
        return AnchorComparison {
            state: State::Unconfirmed,
            reason: Some(Reason::InsufficientConfirmations),
            merkle_index: Some(merkle_index),
        };
    }
    if transaction.block_time != certificate.anchor.block_time {
        return AnchorComparison {
            state: State::Rejected,
            reason: Some(Reason::BlockTimeMismatch),
            merkle_index: Some(merkle_index),
        };
    }
    AnchorComparison {
        state: State::Confirmed,
        reason: None,
        merkle_index: Some(merkle_index),
    }
}
