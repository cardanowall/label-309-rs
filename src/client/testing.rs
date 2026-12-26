//! Preparing a seal from random bytes the caller supplies, FOR TESTS AND
//! VECTORS ONLY.
//!
//! [`seal_prepare`](super::seal_prepare) and
//! [`passphrase_seal_prepare`](super::passphrase_seal_prepare) draw every
//! secret from the operating-system CSPRNG and offer no way to supply one.
//! The functions here take the bytes from the caller instead, which is what a
//! reproducible vector needs. A seal made with them is predictable to anyone
//! who knows the source, so it never belongs in a published record.

use super::sealed::{
    prepare, prepare_passphrase, PassphraseSealPrepareInput, PreparedPassphraseSeal, PreparedSeal,
    SealPrepareError, SealPrepareInput,
};
use crate::sealed_poe::testing::RandomSource;

/// [`seal_prepare`](super::seal_prepare) with every secret (content keys,
/// nonces, per-slot KEM material, shuffle draws) drawn from `rng`, in item
/// order.
///
/// # Errors
///
/// The [`SealPrepareError`] cases of [`seal_prepare`](super::seal_prepare).
pub fn seal_prepare_with_rng(
    input: &SealPrepareInput<'_>,
    rng: RandomSource<'_>,
) -> Result<PreparedSeal, SealPrepareError> {
    prepare(input, Some(rng))
}

/// [`passphrase_seal_prepare`](super::passphrase_seal_prepare) with every salt
/// and nonce drawn from `rng`, in item order (the salt before the nonce of
/// each item).
///
/// # Errors
///
/// The [`SealPrepareError`] cases of
/// [`passphrase_seal_prepare`](super::passphrase_seal_prepare).
pub fn passphrase_seal_prepare_with_rng(
    input: &PassphraseSealPrepareInput<'_>,
    rng: RandomSource<'_>,
) -> Result<PreparedPassphraseSeal, SealPrepareError> {
    prepare_passphrase(input, Some(rng))
}
