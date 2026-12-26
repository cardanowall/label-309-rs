//! The claim of a Merkle commitment: the leaves-list document its URIs point
//! to (or the one the caller supplied) folds to the root on chain, with the
//! leaf count on chain.
//!
//! The document is the canonical-CBOR leaves list and nothing else. What a
//! document that fails means follows the rule for all claim bytes: an
//! attributable one is held against the record, any other against the
//! gateway that served it.
//!
//! A commitment whose document cannot be obtained is
//! `MERKLE_LEAVES_UNAVAILABLE`. Its severity depends on the rest of the
//! record (a warning beside another verified content commitment, an error
//! when it leaves the record with none), so it is returned to the caller,
//! who knows the whole picture.

use std::convert::Infallible;

use subtle::ConstantTimeEq;

use crate::merkle::{decode_leaves_list, MerkleLeavesListErrorCode, MERKLE_ALG_ID};
use crate::poe_standard::{ErrorCode, MerkleCommit, PathSegment, Severity};
use crate::verifier::content::{
    limit_message, walk_claim, Claim, ClaimContext, ClaimOutcome, ClaimWalk, Judgement,
};
use crate::verifier::digests::InMemory;
use crate::verifier::issues::IssueClass;
use crate::verifier::types::{ContentCheck, ProgressClaim, VerifyRunError};

/// What the check of one commitment came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MerkleCommitOutcome {
    /// The status of the claim.
    pub content_check: ContentCheck,
    /// The path of a commitment whose leaves list could not be obtained.
    pub unavailable: Option<Vec<PathSegment>>,
}

impl MerkleCommitOutcome {
    const fn of(content_check: ContentCheck) -> Self {
        Self {
            content_check,
            unavailable: None,
        }
    }
}

fn is_base64_character(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'+' || byte == b'/'
}

/// A checkpoint of a tiled log is text: an origin line, the tree size in
/// decimal, the root hash in base64. A producer of a very large tree may
/// point a commitment at one instead of a leaves list; this verifier does not
/// read tiles, and says so rather than calling the document malformed.
fn looks_like_checkpoint(bytes: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    // A byte order mark before the text is not part of its first line.
    let mut lines = text.strip_prefix('\u{feff}').unwrap_or(text).split('\n');
    let (Some(origin), Some(size), Some(root), Some(_)) =
        (lines.next(), lines.next(), lines.next(), lines.next())
    else {
        return false;
    };
    let size_is_decimal = !size.is_empty()
        && size.bytes().all(|byte| byte.is_ascii_digit())
        && (size == "0" || !size.starts_with('0'));
    let root_is_a_hash =
        root.len() == 44 && root.ends_with('=') && root.bytes().take(43).all(is_base64_character);
    !origin.is_empty() && size_is_decimal && root_is_a_hash
}

fn reject(code: ErrorCode, message: impl Into<String>) -> Judgement<(), Infallible> {
    Judgement::Reject {
        code,
        message: message.into(),
        unsure: false,
    }
}

fn judge_leaves_list(bytes: &[u8], commit: &MerkleCommit) -> Judgement<(), Infallible> {
    let decoded = match decode_leaves_list(bytes) {
        Ok(decoded) => decoded,
        Err(error) => {
            return match error.code() {
                MerkleLeavesListErrorCode::Malformed if looks_like_checkpoint(bytes) => reject(
                    ErrorCode::MerkleUnsupported,
                    "the commitment points at a checkpoint of a tiled log, which this verifier \
                     does not read",
                ),
                MerkleLeavesListErrorCode::Malformed => reject(
                    ErrorCode::SchemaMerkleLeavesMalformed,
                    "the bytes are not a well-formed leaves list",
                ),
                MerkleLeavesListErrorCode::FormatUnsupported => reject(
                    ErrorCode::SchemaMerkleLeavesFormatUnsupported,
                    "the leaves list declares a format this verifier does not read",
                ),
                MerkleLeavesListErrorCode::LeafCountMismatch => reject(
                    ErrorCode::SchemaMerkleLeafCountMismatch,
                    "the leaves list holds another number of leaves than it declares",
                ),
                MerkleLeavesListErrorCode::RootMismatch => reject(
                    ErrorCode::MerkleRootMismatch,
                    "the leaves of the list do not fold to the root the list declares",
                ),
            };
        }
    };
    // The decoder has folded the leaves to the root the document declares;
    // what is left is to compare the document with the chain, count first.
    if u64::try_from(decoded.leaf_count).ok() != Some(commit.leaf_count) {
        return reject(
            ErrorCode::SchemaMerkleLeafCountMismatch,
            format!(
                "the leaves list holds {} leaves and the commitment on chain declares {}",
                decoded.leaf_count, commit.leaf_count
            ),
        );
    }
    if !bool::from(decoded.root.as_slice().ct_eq(&commit.root)) {
        return reject(
            ErrorCode::MerkleRootMismatch,
            "the leaves list folds to another root than the commitment on chain",
        );
    }
    Judgement::Accept(())
}

/// Check the Merkle commitment at `commit_index`: obtain its leaves list
/// (the one the caller supplied, or the one its URIs point to), and compare
/// it with the count and the root on chain. `record_has_items` says whether
/// the record also makes an `items[]` content claim. What is found is
/// reported to the issues of `ctx`.
///
/// # Errors
///
/// [`VerifyRunError::Cancelled`] when the caller gave the run up.
pub fn check_merkle_commit(
    commit: &MerkleCommit,
    commit_index: usize,
    supplied: Option<&[u8]>,
    record_has_items: bool,
    ctx: &ClaimContext<'_, '_>,
) -> Result<MerkleCommitOutcome, VerifyRunError> {
    let claim = Claim {
        kind: ProgressClaim::Merkle,
        index: commit_index,
    };

    // Not being able to check a commitment is no fault of a record that
    // makes another content claim; it is one of a record that makes no
    // other.
    let unsupported = |message: &str| {
        let (severity, class) = if record_has_items {
            (None, None)
        } else {
            (Some(Severity::Error), Some(IssueClass::Record))
        };
        ctx.issues.add_as(
            ErrorCode::MerkleUnsupported,
            claim.path(),
            message,
            severity,
            class,
        );
        MerkleCommitOutcome::of(ContentCheck::NotChecked)
    };
    if commit.alg != MERKLE_ALG_ID {
        return Ok(unsupported(
            "the commitment uses an algorithm this verifier does not implement",
        ));
    }

    let mut judge = |bytes: &[u8]| Ok(judge_leaves_list(bytes, commit));
    let outcome = walk_claim(
        ctx,
        ClaimWalk {
            claim,
            uris: commit.uris.as_deref().unwrap_or_default(),
            supplied,
            what: "leaves list",
            taking: &InMemory,
            judge: &mut judge,
        },
    )?;
    Ok(match outcome {
        ClaimOutcome::Accepted(()) => MerkleCommitOutcome::of(ContentCheck::Checked),
        ClaimOutcome::Condemned {
            code: ErrorCode::MerkleUnsupported,
            message,
            ..
        } => unsupported(&message),
        ClaimOutcome::Condemned { code, message, .. } => {
            ctx.issues.add(code, claim.path(), message);
            MerkleCommitOutcome::of(ContentCheck::Mismatched)
        }
        ClaimOutcome::Unavailable { limit: None } => MerkleCommitOutcome {
            content_check: ContentCheck::NotChecked,
            unavailable: Some(claim.path()),
        },
        ClaimOutcome::Unavailable { limit: Some(limit) } => {
            ctx.issues.add(
                ErrorCode::ContentFetchLimitExceeded,
                claim.path(),
                limit_message("leaves list", &limit),
            );
            MerkleCommitOutcome::of(ContentCheck::NotChecked)
        }
        // Fetching is off and nothing was supplied: the claim was not looked
        // at.
        ClaimOutcome::NotAttempted | ClaimOutcome::Undecided { .. } => {
            MerkleCommitOutcome::of(ContentCheck::NotChecked)
        }
        ClaimOutcome::Final(never) => match never {},
    })
}
