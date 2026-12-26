//! The content-hash registry as the sealed-PoE construction needs it: which
//! names an item's `hashes` may carry, how long each digest is, and whether a
//! plaintext is the one those digests name.
//!
//! A sealed item commits to its plaintext only through `hashes`. So the map is
//! judged before any key is touched, on both sides: a name outside the registry
//! or a digest of the wrong length is an error of the call, never something to
//! seal over or to open past. And a plaintext counts as opened only when it
//! matches every digest the map carries.

use std::collections::BTreeMap;

use blake2::digest::consts::U32;
use blake2::Blake2b;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::hash::{BLAKE2B_256_ID, SHA2_256_ID};

use super::errors::{EciesSealedPoeError, EciesSealedPoeErrorCode};

/// The digest length of a registered content-hash algorithm, or `None` for a
/// name outside the registry.
fn digest_length(name: &str) -> Option<usize> {
    match name {
        SHA2_256_ID | BLAKE2B_256_ID => Some(32),
        _ => None,
    }
}

/// Refuse a `hashes` map a sealed item cannot stand on. Every name is judged
/// before any digest length, and both before the empty map, so one map always
/// gives the same code whatever order its keys come in:
///
/// 1. a name outside the registry: `UNSUPPORTED_HASH_ALG`
/// 2. a digest of the wrong length: `HASH_DIGEST_LENGTH_MISMATCH`
/// 3. no entry at all: `ENC_REQUIRES_CONTENT_HASH`
pub(crate) fn assert_item_hashes(
    hashes: &BTreeMap<String, Vec<u8>>,
) -> Result<(), EciesSealedPoeError> {
    for name in hashes.keys() {
        if digest_length(name).is_none() {
            return Err(EciesSealedPoeError::new(
                EciesSealedPoeErrorCode::UnsupportedHashAlg,
                format!(
                    "hashes names \"{name}\", which is not a registered content-hash algorithm"
                ),
            ));
        }
    }
    for (name, digest) in hashes {
        let expected = digest_length(name).expect("every name was judged above");
        if digest.len() != expected {
            return Err(EciesSealedPoeError::new(
                EciesSealedPoeErrorCode::HashDigestLengthMismatch,
                format!("hashes[\"{name}\"] MUST be exactly {expected} bytes"),
            ));
        }
    }
    if hashes.is_empty() {
        return Err(EciesSealedPoeError::new(
            EciesSealedPoeErrorCode::EncRequiresContentHash,
            "hashes MUST carry at least one content-hash entry",
        ));
    }
    Ok(())
}

/// One registered algorithm, hashing as the plaintext passes by.
enum RunningHash {
    Sha2_256(Sha256),
    Blake2b256(Blake2b<U32>),
}

impl RunningHash {
    fn start(name: &str) -> Self {
        match name {
            SHA2_256_ID => Self::Sha2_256(Sha256::new()),
            BLAKE2B_256_ID => Self::Blake2b256(Blake2b::<U32>::new()),
            _ => unreachable!("the hashes map was judged before any hashing"),
        }
    }

    fn update(&mut self, chunk: &[u8]) {
        match self {
            Self::Sha2_256(hash) => hash.update(chunk),
            Self::Blake2b256(hash) => hash.update(chunk),
        }
    }

    fn finish(self) -> [u8; 32] {
        match self {
            Self::Sha2_256(hash) => hash.finalize().into(),
            Self::Blake2b256(hash) => hash.finalize().into(),
        }
    }
}

/// Hashes a plaintext as it passes by, under every algorithm of a judged
/// `hashes` map, and says at the end whether it is the plaintext the map names.
pub(crate) struct ContentHashCheck<'a> {
    expected: Vec<(RunningHash, &'a [u8])>,
}

impl<'a> ContentHashCheck<'a> {
    /// Start a check against `hashes`, refusing a map
    /// [`assert_item_hashes`] refuses.
    pub(crate) fn new(hashes: &'a BTreeMap<String, Vec<u8>>) -> Result<Self, EciesSealedPoeError> {
        assert_item_hashes(hashes)?;
        Ok(Self {
            expected: hashes
                .iter()
                .map(|(name, digest)| (RunningHash::start(name), digest.as_slice()))
                .collect(),
        })
    }

    pub(crate) fn update(&mut self, chunk: &[u8]) {
        for (hash, _) in &mut self.expected {
            hash.update(chunk);
        }
    }

    /// Whether everything fed in is the plaintext the map names. Every digest
    /// is compared, with no early exit.
    pub(crate) fn matches(self) -> bool {
        let mut ok = subtle::Choice::from(1u8);
        for (hash, digest) in self.expected {
            ok &= hash.finish().as_slice().ct_eq(digest);
        }
        bool::from(ok)
    }
}

/// Whether `content` is the plaintext `hashes` names: it must match the digest
/// of every algorithm the map carries.
///
/// # Errors
///
/// A map no content can be checked against is refused, names first, then
/// digest lengths, then the empty map: `UNSUPPORTED_HASH_ALG`,
/// `HASH_DIGEST_LENGTH_MISMATCH`, `ENC_REQUIRES_CONTENT_HASH`.
pub fn content_matches_hashes(
    hashes: &BTreeMap<String, Vec<u8>>,
    content: &[u8],
) -> Result<bool, EciesSealedPoeError> {
    let mut check = ContentHashCheck::new(hashes)?;
    check.update(content);
    Ok(check.matches())
}
