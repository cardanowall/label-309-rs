//! Streaming sealed-PoE seal and open over [`Read`]/[`Write`], for both
//! key-delivery paths: the KEM slots path ([`seal_stream`] /
//! [`unwrap_stream`]) and the passphrase path ([`passphrase_seal_stream`] /
//! [`passphrase_open_stream`]).
//!
//! These are bounded-memory twins of the buffered functions: a host seals or
//! opens a multi-gigabyte item without ever holding the whole plaintext or the
//! whole ciphertext, with a peak of two 64 KiB chunks. The bytes are the ones
//! the buffered path produces for the same secrets, because the envelope (or
//! the passphrase commitment header) and the content key depend on the key
//! inputs, the nonce and the item's `hashes`, never on the plaintext: they are
//! resolved up front, and the body then runs through the same chunk machine.
//!
//! ## What a stream promises
//!
//! **Opening.** The plaintext is written chunk by chunk as it authenticates,
//! and it is TENTATIVE until the call returns. The call returns `Ok(())` only
//! when every chunk authenticated, the last one was sealed as the last, and
//! the whole plaintext matched the item's `hashes`. Every other end is a
//! [`SealedStreamError`]: the reason the item did not open, or the source's or
//! the target's own I/O error. There is no separate outcome to inspect. The
//! last chunk is written only after the hashes matched, so a stream whose
//! content is not the one the record names never delivers its end. Tentative
//! means: write to a private temporary file and move it into place only after
//! `Ok(())`; delete it otherwise.
//!
//! **Sealing.** The ciphertext is complete only if the plaintext matched
//! `hashes`: the last sealed chunk is held back until the whole input has been
//! hashed, and a mismatch is `CONTENT_HASH_MISMATCH` in its place. What was
//! written before is a ciphertext without an end, which no reader accepts. A
//! file that changes between the moment its hashes were taken and the moment
//! it is sealed therefore fails the seal instead of producing a record that
//! never opens.
//!
//! **The source.** Each call owns its source and its target and drops both
//! when it returns, on every way out: the normal end, an error, a
//! cancellation. A source that closes on drop (a `File`, a socket) is closed
//! then.
//!
//! **The target.** A stream that ends normally has flushed its target, so a
//! buffering writer reports a failed last write as
//! [`SealedStreamError::Target`] instead of losing it when it is dropped. A
//! stream that fails flushes nothing: what its target holds is discarded
//! anyway.
//!
//! ## Source read boundaries are not STREAM chunk boundaries
//!
//! A [`Read`] may hand back any number of bytes per call, with no relation to
//! the 64 KiB STREAM chunk grid. The STREAM final flag lives in the per-chunk
//! nonce, and a final chunk may itself be full size, so both directions
//! re-chunk with a one-chunk lookahead: a full chunk is kept pending and is
//! marked final only once the next read proves the end of the input. An exact
//! multiple of the chunk size has no trailing empty chunk; only a truly empty
//! input is the single empty final chunk. The result never depends on how the
//! source cuts its reads.

use std::collections::BTreeMap;
use std::io::{self, Read, Write};

use zeroize::{Zeroize, Zeroizing};

use super::content_hashes::ContentHashCheck;
use super::errors::{SealedOpenFailureReason, SealedStreamError};
use super::passphrase::{
    key_passphrase_seal, passphrase_payload_key_for_header, plan_passphrase_seal,
    prepare_passphrase_open, PassphraseBlobKeys, PassphraseOpenLimits, PassphraseParams,
    PassphraseSealedEnvelope, MIN_PASSPHRASE_BLOB_LENGTH, PASSPHRASE_COMMITMENT_LENGTH,
};
use super::slots::SealedEnvelope;
use super::stream::{StreamOpener, StreamSealer, CHUNK_SIZE, SEALED_CHUNK_SIZE, TAG_SIZE};
use super::testing::FixedPassphraseSecrets;
use super::transcript::slots_payload_key;
use super::unwrap::{prepare_open, scan_slots, RecipientSecretKeys, ScanOutcome};
use super::wrap::{
    content_hash_mismatch, fixed_of, plan_seal, wrap_content_key, SealSecrets, SealedKem,
    WrapEnvelope,
};

/// Inputs to [`seal_stream`]: the inputs of
/// [`ecies_sealed_poe_wrap`](super::wrap::ecies_sealed_poe_wrap) with the
/// plaintext read from a source and the ciphertext written to a target.
pub struct SealStreamArgs<'a, R: Read, W: Write> {
    /// The plaintext source, streamed and never fully buffered. It must be the
    /// content `hashes` names.
    pub plaintext: R,
    /// The target the sealed STREAM is written to, one sealed chunk at a time.
    pub ciphertext_out: W,
    /// The item's content-hash map, bound into the slots transcript.
    pub hashes: &'a BTreeMap<String, Vec<u8>>,
    /// One recipient public key per slot (32 bytes for x25519, 1216 bytes for
    /// X-Wing).
    pub recipient_public_keys: &'a [Vec<u8>],
    /// The KEM branch.
    pub kem: SealedKem,
    /// Cooperative cancellation, asked once per chunk. When it returns `true`
    /// the seal stops with [`SealedStreamError::Cancelled`].
    pub cancel: Option<&'a dyn Fn() -> bool>,
}

/// Seal a plaintext stream to one or more recipients, drawing every secret
/// from the operating-system CSPRNG.
///
/// The envelope is built first (it does not depend on the plaintext) and
/// returned once the whole body has been written. The last sealed chunk is
/// written only after the whole input matched `hashes`.
///
/// # Errors
///
/// [`SealedStreamError::Refused`] carries the typed input errors of
/// [`ecies_sealed_poe_wrap`](super::wrap::ecies_sealed_poe_wrap), in its
/// order and before anything is read, and `CONTENT_HASH_MISMATCH` when the
/// input turned out not to be the content `hashes` names: the ciphertext
/// written so far has no end and must be discarded. `Source` and `Target` keep
/// the I/O error of a failed read or write; `Cancelled` when `cancel` returned
/// `true`.
pub fn seal_stream<R: Read, W: Write>(
    args: SealStreamArgs<'_, R, W>,
) -> Result<SealedEnvelope, SealedStreamError> {
    seal_stream_with(args, SealSecrets::Os)
}

/// The streaming seal over any source of secrets.
pub(crate) fn seal_stream_with<R: Read, W: Write>(
    mut args: SealStreamArgs<'_, R, W>,
    secrets: SealSecrets<'_>,
) -> Result<SealedEnvelope, SealedStreamError> {
    check_cancel(args.cancel)?;
    let plan = plan_seal(
        args.hashes,
        args.kem,
        args.recipient_public_keys,
        fixed_of(&secrets),
    )?;
    let WrapEnvelope {
        envelope,
        mut payload_key,
    } = wrap_content_key(&plan, secrets)?;
    let sealed = seal_body(
        &mut args.plaintext,
        &mut args.ciphertext_out,
        &payload_key,
        args.hashes,
        args.cancel,
    );
    payload_key.zeroize();
    sealed?;
    Ok(envelope)
}

/// Inputs to [`unwrap_stream`].
pub struct UnwrapStreamArgs<'a, R: Read, W: Write> {
    /// The sealed envelope (the on-chain header material).
    pub envelope: &'a SealedEnvelope,
    /// The sealed STREAM source, streamed and never fully buffered.
    pub ciphertext: R,
    /// The target each authenticated plaintext chunk is written to. What it
    /// holds is tentative until the call returns `Ok(())`.
    pub plaintext_out: W,
    /// The item's content-hash map: bound into the slots transcript, and the
    /// digests the plaintext must match before the stream ends normally.
    pub hashes: &'a BTreeMap<String, Vec<u8>>,
    /// The recipient key selection (single / multi / bundle).
    pub keys: RecipientSecretKeys<'a>,
    /// Cooperative cancellation, asked once per chunk. When it returns `true`
    /// the open stops with [`SealedStreamError::Cancelled`].
    pub cancel: Option<&'a dyn Fn() -> bool>,
}

/// Open a sealed item while streaming its body.
///
/// `Ok(())` means the whole item: every chunk authenticated, the stream ended
/// where it was sealed to end, and the plaintext written to
/// `args.plaintext_out` is the content `hashes` names.
///
/// # Errors
///
/// [`SealedStreamError::Refused`] carries a mistake in the call or in the
/// envelope, in the order
/// [`ecies_sealed_poe_unwrap`](super::unwrap::ecies_sealed_poe_unwrap) gives
/// them and before anything is read. [`SealedStreamError::NotOpened`] names
/// why the item did not open: `WrongRecipientKey` or `TamperedHeader` before
/// the first chunk when no slot opens, `TamperedCiphertext` for a body that is
/// altered, cut or extended, `ContentHashMismatch` when the plaintext is not
/// the one `hashes` names. Whatever was written before any error must be
/// discarded. `Source` and `Target` keep the I/O error of a failed read or
/// write; `Cancelled` when `cancel` returned `true`.
pub fn unwrap_stream<R: Read, W: Write>(
    mut args: UnwrapStreamArgs<'_, R, W>,
) -> Result<(), SealedStreamError> {
    check_cancel(args.cancel)?;
    let prepared = prepare_open(args.envelope, args.hashes, args.keys)?;
    let mut cek = match scan_slots(args.envelope, &prepared, None) {
        ScanOutcome::Found { cek, .. } => cek,
        ScanOutcome::NotFound(reason) => return Err(SealedStreamError::NotOpened(reason)),
    };
    let mut payload_key = slots_payload_key(&cek, &args.envelope.nonce);
    cek.zeroize();
    let opened = open_body(
        &mut args.ciphertext,
        &mut args.plaintext_out,
        &payload_key,
        args.hashes,
        args.cancel,
    );
    payload_key.zeroize();
    opened
}

/// Inputs to [`passphrase_seal_stream`]: the inputs of
/// [`passphrase_sealed_poe_seal`](super::passphrase::passphrase_sealed_poe_seal)
/// with the plaintext read from a source and the blob written to a target.
pub struct PassphraseSealStreamArgs<'a, R: Read, W: Write> {
    /// The plaintext source, streamed and never fully buffered. It must be the
    /// content `hashes` names.
    pub plaintext: R,
    /// The target the blob is written to: the 32-byte commitment header first,
    /// then the sealed STREAM, one sealed chunk at a time.
    pub blob_out: W,
    /// The item's content-hash map, bound into the commitment.
    pub hashes: &'a BTreeMap<String, Vec<u8>>,
    /// The passphrase; normalized under `cardano-poe-pw-norm-v1` before the
    /// KDF.
    pub passphrase: &'a str,
    /// The Argon2id cost parameters; `None` is m=65536 KiB, t=3, p=4. Never
    /// above [`PASSPHRASE_ARGON2_CEILING`](super::passphrase::PASSPHRASE_ARGON2_CEILING).
    pub params: Option<PassphraseParams>,
    /// Cooperative cancellation, asked once per chunk. When it returns `true`
    /// the seal stops with [`SealedStreamError::Cancelled`].
    pub cancel: Option<&'a dyn Fn() -> bool>,
}

/// Seal a plaintext stream under a passphrase, writing the blob
/// `commitment(32) || STREAM chunks` to `args.blob_out`. The salt and the
/// nonce are drawn fresh from the operating-system CSPRNG.
///
/// The envelope and the commitment header depend only on the passphrase, the
/// KDF inputs, the nonce and the item's `hashes`, so they are resolved before
/// the first plaintext byte is read; the envelope is returned once the whole
/// blob has been written. The last sealed chunk is written only after the
/// whole input matched `hashes`.
///
/// # Errors
///
/// [`SealedStreamError::Refused`] carries the typed input errors of
/// [`passphrase_sealed_poe_seal`](super::passphrase::passphrase_sealed_poe_seal),
/// in its order and before Argon2id runs, a failed key derivation, and
/// `CONTENT_HASH_MISMATCH` when the input turned out not to be the content
/// `hashes` names: the blob written so far has no end and must be discarded.
/// `Source` and `Target` keep the I/O error of a failed read or write;
/// `Cancelled` when `cancel` returned `true`.
pub fn passphrase_seal_stream<R: Read, W: Write>(
    args: PassphraseSealStreamArgs<'_, R, W>,
) -> Result<PassphraseSealedEnvelope, SealedStreamError> {
    passphrase_seal_stream_with(args, None)
}

/// The streaming passphrase seal, with the salt and nonce drawn or `fixed`.
pub(crate) fn passphrase_seal_stream_with<R: Read, W: Write>(
    mut args: PassphraseSealStreamArgs<'_, R, W>,
    fixed: Option<&FixedPassphraseSecrets<'_>>,
) -> Result<PassphraseSealedEnvelope, SealedStreamError> {
    check_cancel(args.cancel)?;
    let plan = plan_passphrase_seal(args.hashes, args.passphrase, args.params, fixed)?;
    let PassphraseBlobKeys {
        commitment,
        mut payload_key,
    } = key_passphrase_seal(&plan)?;
    let sealed = write_chunk(&mut args.blob_out, &commitment).and_then(|()| {
        seal_body(
            &mut args.plaintext,
            &mut args.blob_out,
            &payload_key,
            args.hashes,
            args.cancel,
        )
    });
    payload_key.zeroize();
    sealed?;
    Ok(plan.envelope)
}

/// Inputs to [`passphrase_open_stream`].
pub struct PassphraseOpenStreamArgs<'a, R: Read, W: Write> {
    /// The passphrase-path envelope, exactly as carried on the wire.
    pub envelope: &'a PassphraseSealedEnvelope,
    /// The blob source: `commitment(32) || STREAM chunks`.
    pub blob: R,
    /// The target each authenticated plaintext chunk is written to. What it
    /// holds is tentative until the call returns `Ok(())`.
    pub plaintext_out: W,
    /// The entered passphrase.
    pub passphrase: &'a str,
    /// The item's content-hash map.
    pub hashes: &'a BTreeMap<String, Vec<u8>>,
    /// The most Argon2id work accepted from the envelope.
    pub limits: PassphraseOpenLimits,
    /// Cooperative cancellation, asked once per chunk. When it returns `true`
    /// the open stops with [`SealedStreamError::Cancelled`].
    pub cancel: Option<&'a dyn Fn() -> bool>,
}

/// Open a passphrase-path blob while streaming its body.
///
/// `Ok(())` means the whole item: the commitment verified, every chunk
/// authenticated, the stream ended where it was sealed to end, and the
/// plaintext written to `args.plaintext_out` is the content `hashes` names.
///
/// The blob's first 48 bytes (the commitment header plus the lone tag of the
/// smallest well-formed STREAM) are read before any key derivation: a source
/// that ends below that floor is `TamperedCiphertext`, and Argon2id never runs
/// for it. The key is then derived and the commitment verified in constant
/// time before any chunk is opened.
///
/// # Errors
///
/// [`SealedStreamError::Refused`] carries a mistake in the call or in the
/// envelope, in the order
/// [`passphrase_sealed_poe_open`](super::passphrase::passphrase_sealed_poe_open)
/// gives them and before anything is read, or a failed key derivation.
/// [`SealedStreamError::NotOpened`] names why the item did not open:
/// `TamperedCiphertext` for a wrong passphrase, a changed header, or a body
/// that is altered, cut or extended (nothing is written in the first two
/// cases); `ContentHashMismatch` when the plaintext is not the one `hashes`
/// names. Whatever was written before any error must be discarded. `Source`
/// and `Target` keep the I/O error of a failed read or write; `Cancelled` when
/// `cancel` returned `true`.
pub fn passphrase_open_stream<R: Read, W: Write>(
    mut args: PassphraseOpenStreamArgs<'_, R, W>,
) -> Result<(), SealedStreamError> {
    check_cancel(args.cancel)?;
    let prepared =
        prepare_passphrase_open(args.envelope, args.passphrase, args.hashes, args.limits)?;

    let mut lookahead = [0u8; MIN_PASSPHRASE_BLOB_LENGTH];
    let filled = read_full(&mut args.blob, &mut lookahead)?;
    check_cancel(args.cancel)?;
    if filled < MIN_PASSPHRASE_BLOB_LENGTH {
        return Err(tampered_ciphertext());
    }

    let Some(mut payload_key) = passphrase_payload_key_for_header(
        &prepared,
        args.envelope,
        &lookahead[..PASSPHRASE_COMMITMENT_LENGTH],
    )?
    else {
        return Err(tampered_ciphertext());
    };

    // The body: the lookahead past the commitment header, then the rest of the
    // source.
    let mut body = lookahead[PASSPHRASE_COMMITMENT_LENGTH..].chain(args.blob);
    let opened = open_body(
        &mut body,
        &mut args.plaintext_out,
        &payload_key,
        args.hashes,
        args.cancel,
    );
    payload_key.zeroize();
    opened
}

/// The sealed body of `reader` under `payload_key`: one sealed chunk per
/// [`CHUNK_SIZE`] of input, the last one written only after the whole input
/// matched `hashes`. Shared by both key paths.
fn seal_body<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    payload_key: &[u8],
    hashes: &BTreeMap<String, Vec<u8>>,
    cancel: Option<&dyn Fn() -> bool>,
) -> Result<(), SealedStreamError> {
    let mut sealer = StreamSealer::new(payload_key);
    let mut check = ContentHashCheck::new(hashes)?;
    // A full chunk whose place in the stream is not known yet: it is the last
    // one only if nothing follows it.
    let mut pending: Option<Zeroizing<Vec<u8>>> = None;

    let last = loop {
        check_cancel(cancel)?;
        let mut chunk = Zeroizing::new(vec![0u8; CHUNK_SIZE]);
        let filled = read_full(reader, &mut chunk)?;
        if filled == CHUNK_SIZE {
            if let Some(previous) = pending.replace(chunk) {
                check.update(&previous);
                write_chunk(writer, &sealer.seal_chunk(&previous, false))?;
            }
            continue;
        }
        // The end of the input. With nothing after it, the pending full chunk
        // is the last one (an empty input is one empty last chunk); otherwise
        // the short remainder is, and the pending chunk precedes it.
        check_cancel(cancel)?;
        if filled == 0 {
            break pending.take().unwrap_or_default();
        }
        if let Some(previous) = pending.take() {
            check.update(&previous);
            write_chunk(writer, &sealer.seal_chunk(&previous, false))?;
        }
        chunk.truncate(filled);
        break chunk;
    };

    check.update(&last);
    if !check.matches() {
        return Err(content_hash_mismatch().into());
    }
    write_last_chunk(writer, &sealer.seal_chunk(&last, true))
}

/// The plaintext of a sealed body under `payload_key`, written chunk by chunk,
/// with the endings every stream has: a chunk that fails its tag, a body that
/// is cut or runs on past its last chunk, and a plaintext that is not the one
/// `hashes` names each end with their reason. The last chunk is written only
/// after the hashes matched. Shared by both key paths.
fn open_body<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    payload_key: &[u8],
    hashes: &BTreeMap<String, Vec<u8>>,
    cancel: Option<&dyn Fn() -> bool>,
) -> Result<(), SealedStreamError> {
    let mut opener = StreamOpener::new(payload_key);
    let mut check = ContentHashCheck::new(hashes)?;
    // A full sealed chunk whose place in the stream is not known yet.
    let mut pending: Option<Vec<u8>> = None;

    let last = loop {
        check_cancel(cancel)?;
        let mut sealed = vec![0u8; SEALED_CHUNK_SIZE];
        let filled = read_full(reader, &mut sealed)?;
        if filled == SEALED_CHUNK_SIZE {
            if let Some(previous) = pending.replace(sealed) {
                let plaintext = open_chunk(&mut opener, &previous, false)?;
                check.update(&plaintext);
                write_chunk(writer, &plaintext)?;
            }
            continue;
        }
        check_cancel(cancel)?;
        if filled == 0 {
            // Nothing follows: the pending full chunk is the last one. No
            // bytes at all is below the floor of one tag.
            break pending.take().ok_or_else(tampered_ciphertext)?;
        }
        // A remainder too short to carry a tag cannot be a last chunk. It is
        // refused before the chunk in front of it is opened.
        if filled < TAG_SIZE {
            return Err(tampered_ciphertext());
        }
        if let Some(previous) = pending.take() {
            let plaintext = open_chunk(&mut opener, &previous, false)?;
            check.update(&plaintext);
            write_chunk(writer, &plaintext)?;
        }
        sealed.truncate(filled);
        break sealed;
    };

    let plaintext = open_chunk(&mut opener, &last, true)?;
    check.update(&plaintext);
    if !check.matches() {
        return Err(SealedStreamError::NotOpened(
            SealedOpenFailureReason::ContentHashMismatch,
        ));
    }
    write_last_chunk(writer, &plaintext)
}

/// Open one sealed chunk. A chunk that fails its tag, or one whose size does
/// not fit its place in the stream, is a tampered ciphertext.
fn open_chunk(
    opener: &mut StreamOpener,
    sealed: &[u8],
    last: bool,
) -> Result<Zeroizing<Vec<u8>>, SealedStreamError> {
    opener
        .open_chunk(sealed, last)
        .map(Zeroizing::new)
        .map_err(|_| tampered_ciphertext())
}

fn tampered_ciphertext() -> SealedStreamError {
    SealedStreamError::NotOpened(SealedOpenFailureReason::TamperedCiphertext)
}

/// Fill `buf` from `reader`, returning the number of bytes read: less than
/// `buf.len()` only at the end of the source.
///
/// A single [`Read::read`] may return fewer bytes than requested with more
/// still to come, so this loops until the buffer is full or the source ends.
/// That is what puts a source with any read granularity onto the fixed STREAM
/// grid.
fn read_full<R: Read>(reader: &mut R, buf: &mut [u8]) -> Result<usize, SealedStreamError> {
    let mut filled = 0usize;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(SealedStreamError::Source(e)),
        }
    }
    Ok(filled)
}

fn write_chunk<W: Write>(writer: &mut W, bytes: &[u8]) -> Result<(), SealedStreamError> {
    writer.write_all(bytes).map_err(SealedStreamError::Target)
}

/// Write the chunk that ends a stream and flush the target. A buffering
/// target reports a failed write only when it is flushed, and one that is
/// dropped unflushed loses the failure, so a stream is not done before this
/// returned. A stream that fails earlier flushes nothing.
fn write_last_chunk<W: Write>(writer: &mut W, bytes: &[u8]) -> Result<(), SealedStreamError> {
    write_chunk(writer, bytes)?;
    writer.flush().map_err(SealedStreamError::Target)
}

fn check_cancel(cancel: Option<&dyn Fn() -> bool>) -> Result<(), SealedStreamError> {
    match cancel {
        Some(cancel) if cancel() => Err(SealedStreamError::Cancelled),
        _ => Ok(()),
    }
}
