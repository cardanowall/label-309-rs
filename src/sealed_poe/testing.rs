//! Sealing with secrets the caller supplies, FOR TEST VECTORS ONLY.
//!
//! Every public sealing function draws its content key, nonce, KEM randomness
//! and salt from the operating-system CSPRNG on each call, and offers no way
//! to supply them. The functions here take them from the caller instead, which
//! is what a reproducible test vector needs and what nothing else may do: a
//! content key and nonce used for two files reveal both of them, and a
//! repeated passphrase salt makes equal passphrases yield equal keys. Do not
//! call these from code that seals real content.
//!
//! Apart from where the secrets come from, each function is its public twin:
//! the same checks in the same order and the same bytes for the same secrets.
//! With fixed secrets the slots also keep the order of the recipients (the
//! public functions shuffle them).

use std::io::{Read, Write};

use super::errors::{EciesSealedPoeError, SealedStreamError};
use super::passphrase::{
    passphrase_seal_buffered, PassphraseSealArgs, PassphraseSealedEnvelope,
    PassphraseSealedPoeOutput,
};
use super::slots::{SealedEnvelope, SealedPoeOutput};
use super::stream_io::{
    passphrase_seal_stream_with, seal_stream_with, PassphraseSealStreamArgs, SealStreamArgs,
};
use super::wrap::{seal_buffered, SealSecrets, WrapArgs};

/// A source of random bytes: fill the given buffer with the next bytes of the
/// stream.
///
/// It carries the whole confidentiality of what is sealed with it. A weak or
/// repeating source yields predictable content keys with no error.
pub type RandomSource<'r> = &'r mut dyn FnMut(&mut [u8]);

/// The secrets a slots-path vector fixes in place of fresh randomness.
#[derive(Clone, Copy)]
pub struct FixedSealSecrets<'a> {
    /// The 32-byte content-encryption key.
    pub cek: &'a [u8],
    /// The 24-byte envelope nonce.
    pub nonce: &'a [u8],
    /// One per recipient, in recipient order: a 32-byte X25519 ephemeral
    /// scalar under `x25519`, 64 bytes of X-Wing encapsulation randomness
    /// under `mlkem768x25519`.
    pub ephemeral_secrets: &'a [Vec<u8>],
}

/// The salt and nonce a passphrase-path vector fixes in place of fresh
/// randomness.
#[derive(Clone, Copy)]
pub struct FixedPassphraseSecrets<'a> {
    /// The Argon2id salt (16 to 64 bytes).
    pub salt: &'a [u8],
    /// The 24-byte envelope nonce.
    pub nonce: &'a [u8],
}

/// [`ecies_sealed_poe_wrap`](super::wrap::ecies_sealed_poe_wrap) with every
/// secret drawn from `rng`, in a fixed order: the content key, the nonce, one
/// secret per recipient in list order, then the draws of the slot shuffle.
///
/// # Errors
///
/// As [`ecies_sealed_poe_wrap`](super::wrap::ecies_sealed_poe_wrap), without
/// `RNG_UNAVAILABLE`.
pub fn ecies_sealed_poe_wrap_with_rng(
    args: WrapArgs<'_>,
    rng: RandomSource<'_>,
) -> Result<SealedPoeOutput, EciesSealedPoeError> {
    seal_buffered(&args, SealSecrets::Rng(rng))
}

/// [`ecies_sealed_poe_wrap`](super::wrap::ecies_sealed_poe_wrap) with the
/// content key, nonce and KEM randomness given.
///
/// # Errors
///
/// As [`ecies_sealed_poe_wrap`](super::wrap::ecies_sealed_poe_wrap), then, for
/// the fixed secrets and before any key work: a count that differs from the
/// recipients' (`EPHEMERAL_SECRETS_COUNT_MISMATCH`), a secret of the wrong
/// length (`INVALID_EPHEMERAL_SECRET_LENGTH`), a content key that is not 32
/// bytes (`INVALID_CEK_LENGTH`), a nonce that is not 24
/// (`NONCE_LENGTH_MISMATCH`).
pub fn ecies_sealed_poe_wrap_deterministic(
    args: WrapArgs<'_>,
    fixed: FixedSealSecrets<'_>,
) -> Result<SealedPoeOutput, EciesSealedPoeError> {
    seal_buffered(&args, SealSecrets::Fixed(fixed))
}

/// [`seal_stream`](super::stream_io::seal_stream) with every secret drawn from
/// `rng`, in the order of [`ecies_sealed_poe_wrap_with_rng`].
///
/// # Errors
///
/// As [`seal_stream`](super::stream_io::seal_stream).
pub fn seal_stream_with_rng<R: Read, W: Write>(
    args: SealStreamArgs<'_, R, W>,
    rng: RandomSource<'_>,
) -> Result<SealedEnvelope, SealedStreamError> {
    seal_stream_with(args, SealSecrets::Rng(rng))
}

/// [`seal_stream`](super::stream_io::seal_stream) with the content key, nonce
/// and KEM randomness given.
///
/// # Errors
///
/// As [`seal_stream`](super::stream_io::seal_stream), plus the fixed-secret
/// errors of [`ecies_sealed_poe_wrap_deterministic`].
pub fn seal_stream_deterministic<R: Read, W: Write>(
    args: SealStreamArgs<'_, R, W>,
    fixed: FixedSealSecrets<'_>,
) -> Result<SealedEnvelope, SealedStreamError> {
    seal_stream_with(args, SealSecrets::Fixed(fixed))
}

/// [`passphrase_sealed_poe_seal`](super::passphrase::passphrase_sealed_poe_seal)
/// with the salt and nonce given.
///
/// # Errors
///
/// As [`passphrase_sealed_poe_seal`](super::passphrase::passphrase_sealed_poe_seal),
/// with the given nonce and salt judged right after the passphrase: a nonce
/// that is not 24 bytes (`NONCE_LENGTH_MISMATCH`), a salt outside 16 to 64
/// bytes (`ENC_PASSPHRASE_SALT_TOO_SHORT`, `ENC_PASSPHRASE_SALT_TOO_LONG`).
pub fn passphrase_sealed_poe_seal_deterministic(
    args: PassphraseSealArgs<'_>,
    fixed: FixedPassphraseSecrets<'_>,
) -> Result<PassphraseSealedPoeOutput, EciesSealedPoeError> {
    passphrase_seal_buffered(&args, Some(&fixed))
}

/// [`passphrase_seal_stream`](super::stream_io::passphrase_seal_stream) with
/// the salt and nonce given.
///
/// # Errors
///
/// As [`passphrase_seal_stream`](super::stream_io::passphrase_seal_stream),
/// plus the nonce and salt errors of
/// [`passphrase_sealed_poe_seal_deterministic`].
pub fn passphrase_seal_stream_deterministic<R: Read, W: Write>(
    args: PassphraseSealStreamArgs<'_, R, W>,
    fixed: FixedPassphraseSecrets<'_>,
) -> Result<PassphraseSealedEnvelope, SealedStreamError> {
    passphrase_seal_stream_with(args, Some(&fixed))
}
