//! The digest an `ipfs://` address names over the bytes themselves.
//!
//! Both fetch schemes are content addressed, so fetched bytes can in
//! principle be checked against the URI, whichever gateway served them.
//! Whether they can decides what a mismatch means: bytes that are provably
//! the ones the address names and fail a commitment of the record condemn the
//! record (`URI_INTEGRITY_MISMATCH`); bytes that cannot be attributed speak
//! against the gateway only (`URI_PROVIDER_INTEGRITY_MISMATCH`).
//!
//! A plain hash of the bytes proves the address in one case: a CIDv1 with the
//! raw codec and no path, whose multihash is taken over the content directly.
//! Every other form commits to something a path gateway does not return: a
//! DAG CID (every CIDv0 included) to encoded blocks, a path to a walk through
//! a DAG, and `ar://` to the chunk tree of an Arweave transaction. Bytes
//! fetched for those stay unattributed.

use subtle::ConstantTimeEq;

use crate::hash::{blake2b256, sha256};
use crate::poe_standard::parse_cid;

const CODEC_RAW: u64 = 0x55;
const MULTIHASH_SHA2_256: u64 = 0x12;

/// The hash function of a [`ContentAddress`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContentAddressAlg {
    /// SHA-256.
    Sha2_256,
    /// BLAKE2b-256.
    Blake2b256,
}

/// A digest that an address names over the content itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContentAddress {
    /// The function the digest was taken with.
    pub alg: ContentAddressAlg,
    /// The digest.
    pub digest: [u8; 32],
}

/// What `ipfs://<cid><path>` names over the bytes themselves, or `None` when
/// bytes cannot be checked against the address by hashing them. A CID
/// outside the Label 309 profile is `None` too: the structural validator has
/// already refused the record that carries one.
#[must_use]
pub fn content_address_of(cid: &str, path: &str) -> Option<ContentAddress> {
    if !path.is_empty() {
        return None;
    }
    let parsed = parse_cid(cid)?;
    if parsed.version != 1 || parsed.codec != CODEC_RAW {
        return None;
    }
    Some(ContentAddress {
        alg: if parsed.multihash_code == MULTIHASH_SHA2_256 {
            ContentAddressAlg::Sha2_256
        } else {
            ContentAddressAlg::Blake2b256
        },
        digest: parsed.digest,
    })
}

/// Whether `bytes` are the content `address` names.
#[must_use]
pub fn bytes_are_at(bytes: &[u8], address: &ContentAddress) -> bool {
    let digest = match address.alg {
        ContentAddressAlg::Sha2_256 => sha256(bytes),
        ContentAddressAlg::Blake2b256 => blake2b256(bytes),
    };
    digest.ct_eq(&address.digest).into()
}

/// The outcome of checking fetched bytes against the address they were
/// fetched for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CidBindingOutcome {
    /// The bytes are the content the address names.
    Verified,
    /// The address names other bytes.
    Failed,
    /// The address cannot be checked by hashing the bytes: they stay
    /// unattributed, and a mismatch speaks against the gateway, never the
    /// record.
    Unsupported,
}

/// Check fetched bytes against the address they were fetched for. `path` is
/// empty when the URI carries none.
#[must_use]
pub fn verify_ipfs_cid_binding(cid: &str, path: &str, bytes: &[u8]) -> CidBindingOutcome {
    match content_address_of(cid, path) {
        None => CidBindingOutcome::Unsupported,
        Some(address) if bytes_are_at(bytes, &address) => CidBindingOutcome::Verified,
        Some(_) => CidBindingOutcome::Failed,
    }
}
