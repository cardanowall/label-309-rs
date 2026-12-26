//! The content claim of a plain item (one without `enc`): the bytes its URIs
//! point to must have every digest of its `hashes`.
//!
//! The content is never held: its digests are computed while it arrives, so
//! an item of any size is checked in constant memory, and the byte ceiling
//! of a fetch can be raised to whatever a deployment is willing to read.
//!
//! An item that names no URI has nothing to fetch: its claim is
//! `not_checked` and nothing is reported, because nothing was expected. A
//! sealed item never comes here: its URIs hold ciphertext, and its claim is
//! about the plaintext.

use std::convert::Infallible;

use crate::hash::DualHashOutput;
use crate::poe_standard::{ErrorCode, ItemEntry};
use crate::verifier::content::{
    limit_message, walk_claim, Claim, ClaimContext, ClaimOutcome, ClaimWalk, Judgement,
};
use crate::verifier::digests::{digests_match_hashes, AsDigests};
use crate::verifier::types::{ContentCheck, ProgressClaim, VerifyRunError};

/// Check the content claim of the plain item at `item_index`: fetch its
/// URIs, hash what arrives and compare with the digests the item commits to.
/// What is found is reported to the issues of `ctx`.
///
/// # Errors
///
/// [`VerifyRunError::Cancelled`] when the caller gave the run up.
pub fn check_item_content(
    item: &ItemEntry,
    item_index: usize,
    ctx: &ClaimContext<'_, '_>,
) -> Result<ContentCheck, VerifyRunError> {
    let uris = item.uris.as_deref().unwrap_or_default();
    if uris.is_empty() {
        return Ok(ContentCheck::NotChecked);
    }

    let claim = Claim {
        kind: ProgressClaim::Items,
        index: item_index,
    };
    let mut judge = |digests: &DualHashOutput| {
        Ok(if digests_match_hashes(digests, &item.hashes) {
            Judgement::Accept(())
        } else {
            Judgement::Reject {
                code: ErrorCode::UriIntegrityMismatch,
                message: "bytes that are provably the ones a URI of the item names do not have \
                          the digests the item commits to"
                    .to_string(),
                unsure: false,
            }
        })
    };
    let outcome: ClaimOutcome<(), Infallible> = walk_claim(
        ctx,
        ClaimWalk {
            claim,
            uris,
            supplied: None,
            what: "content",
            taking: &AsDigests,
            judge: &mut judge,
        },
    )?;
    Ok(match outcome {
        ClaimOutcome::Accepted(()) => ContentCheck::Checked,
        ClaimOutcome::Condemned { code, message, .. } => {
            ctx.issues.add(code, claim.path(), message);
            ContentCheck::Mismatched
        }
        ClaimOutcome::Unavailable { limit } => {
            match limit {
                Some(limit) => ctx.issues.add(
                    ErrorCode::ContentFetchLimitExceeded,
                    claim.path(),
                    limit_message("content", &limit),
                ),
                None => ctx.issues.add(
                    ErrorCode::ContentUnavailable,
                    claim.path(),
                    "no URI of the item yielded bytes with the digests the item commits to; the \
                     claim is unchecked",
                ),
            }
            ContentCheck::NotChecked
        }
        // Fetching is off: the claim was not looked at, and nothing failed.
        ClaimOutcome::NotAttempted | ClaimOutcome::Undecided { .. } => ContentCheck::NotChecked,
        ClaimOutcome::Final(never) => match never {},
    })
}
