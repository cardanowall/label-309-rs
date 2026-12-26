//! Taking one copy of a claim's bytes: as its digests, or whole.
//!
//! Content that only has to match digests is hashed while it arrives and
//! never held, so its size costs no memory. A leaves list and a ciphertext
//! have to be read as a whole, so those are collected; the byte ceiling of
//! the call is what bounds them.

use std::borrow::Cow;

use subtle::ConstantTimeEq;

use crate::hash::{DualHashOutput, DualHasher, BLAKE2B_256_ID, SHA2_256_ID};
use crate::verifier::cid::{bytes_are_at, ContentAddress, ContentAddressAlg};
use crate::verifier::fetch::{collect_body, BodyFailed, EgressBody};

/// The digests of a body in both registered content-hash algorithms. The
/// body is read to its end and nothing of it is kept.
///
/// # Errors
///
/// The body failed while it was read.
pub fn digests_of(body: &mut EgressBody<'_>) -> Result<DualHashOutput, BodyFailed> {
    let mut hasher = DualHasher::new();
    while let Some(piece) = body.next_piece()? {
        hasher.update(piece);
    }
    Ok(hasher.finish())
}

/// The digest of `digests` under a registered algorithm name.
fn digest_under<'d>(digests: &'d DualHashOutput, alg: &str) -> Option<&'d [u8; 32]> {
    match alg {
        SHA2_256_ID => Some(&digests.sha256),
        BLAKE2B_256_ID => Some(&digests.blake2b256),
        _ => None,
    }
}

/// Whether `digests` are those a `hashes` map commits to: every entry of the
/// map must be an algorithm that was computed and must match. An empty map
/// commits to nothing and matches nothing.
#[must_use]
pub fn digests_match_hashes(digests: &DualHashOutput, hashes: &[(String, Vec<u8>)]) -> bool {
    if hashes.is_empty() {
        return false;
    }
    let mut matches = true;
    for (alg, expected) in hashes {
        match digest_under(digests, alg) {
            // Every entry is compared, whatever an earlier one came to.
            Some(digest) => matches &= bool::from(digest.as_slice().ct_eq(expected)),
            None => matches = false,
        }
    }
    matches
}

/// Whether content with `digests` is what `address` names.
#[must_use]
pub fn digests_are_at(digests: &DualHashOutput, address: &ContentAddress) -> bool {
    let digest = match address.alg {
        ContentAddressAlg::Sha2_256 => &digests.sha256,
        ContentAddressAlg::Blake2b256 => &digests.blake2b256,
    };
    digest.ct_eq(&address.digest).into()
}

/// The most that is hashed of bytes the caller holds before the caller is
/// asked again whether the run still stands.
const HELD_PIECE_BYTES: usize = 1024 * 1024;

/// How a claim takes one copy of its bytes, and how it tells that the copy is
/// the content an address names.
pub trait Taking {
    /// What a copy is judged by. A copy taken from a body is held in the
    /// owned form of this type.
    type Seen: ?Sized + ToOwned;

    /// Take a copy from the body of an answer.
    ///
    /// # Errors
    ///
    /// The body failed while it was read.
    fn take(&self, body: &mut EgressBody<'_>)
        -> Result<<Self::Seen as ToOwned>::Owned, BodyFailed>;

    /// Take a copy the caller holds in memory. `cancelled` is asked between
    /// the pieces of a copy that takes time to go through; `None` when it
    /// answered yes.
    fn take_held<'b>(
        &self,
        bytes: &'b [u8],
        cancelled: &dyn Fn() -> bool,
    ) -> Option<Cow<'b, Self::Seen>>;

    /// Whether the copy is the content `address` names.
    fn is_at(&self, taken: &Self::Seen, address: &ContentAddress) -> bool;
}

/// Hash while reading and keep the digests only.
#[derive(Debug, Clone, Copy, Default)]
pub struct AsDigests;

impl Taking for AsDigests {
    type Seen = DualHashOutput;

    fn take(&self, body: &mut EgressBody<'_>) -> Result<DualHashOutput, BodyFailed> {
        digests_of(body)
    }

    fn take_held<'b>(
        &self,
        bytes: &'b [u8],
        cancelled: &dyn Fn() -> bool,
    ) -> Option<Cow<'b, DualHashOutput>> {
        let mut hasher = DualHasher::new();
        for piece in bytes.chunks(HELD_PIECE_BYTES) {
            if cancelled() {
                return None;
            }
            hasher.update(piece);
        }
        Some(Cow::Owned(hasher.finish()))
    }

    fn is_at(&self, taken: &DualHashOutput, address: &ContentAddress) -> bool {
        digests_are_at(taken, address)
    }
}

/// Collect the whole body. Bytes the caller holds are judged where they are
/// and not copied.
#[derive(Debug, Clone, Copy, Default)]
pub struct InMemory;

impl Taking for InMemory {
    type Seen = [u8];

    fn take(&self, body: &mut EgressBody<'_>) -> Result<Vec<u8>, BodyFailed> {
        collect_body(body)
    }

    fn take_held<'b>(
        &self,
        bytes: &'b [u8],
        cancelled: &dyn Fn() -> bool,
    ) -> Option<Cow<'b, [u8]>> {
        (!cancelled()).then_some(Cow::Borrowed(bytes))
    }

    fn is_at(&self, taken: &[u8], address: &ContentAddress) -> bool {
        bytes_are_at(taken, address)
    }
}
