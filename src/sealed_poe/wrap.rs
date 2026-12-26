//! Multi-recipient sealed-PoE wrap: age-style ECIES (classical X25519) and
//! the X-Wing hybrid KEM, both producing one envelope shape.
//!
//! A sealed PoE encrypts its plaintext ONCE under a random content-encryption
//! key (CEK) in the `chacha20-poly1305-stream64k` segmented STREAM format,
//! then wraps that CEK to each recipient in a per-recipient slot. The two KEM
//! branches share the envelope shape and are discriminated by the envelope
//! `kem` field:
//!
//! - `x25519`: classical age-style ECIES. Each slot carries a 32-byte
//!   ephemeral public key (`epk`) and the 48-byte wrapped CEK (`wrap`).
//! - `mlkem768x25519`: X-Wing hybrid. Each slot carries the 1120-byte X-Wing
//!   ciphertext (`kem_ct`, a single byte string) and the 48-byte wrapped CEK.
//!   No per-slot `epk`.
//!
//! The `slots_mac` is an HMAC over the 32-byte `slots_hash` (the SHA-256 of
//! the slots transcript, which binds the header fields, the shuffled slot set,
//! and the item's `hashes_hash`), keyed by an HKDF expansion of the CEK. The
//! content carries no per-chunk AAD: it is bound to the header transitively,
//! because `payload_key` derives from the CEK and the CEK is committed by
//! `slots_mac`.
//!
//! A seal judges everything it can before it draws or derives anything, in one
//! pinned order shared with the streaming seal: the item's `hashes`, the
//! recipient list, the slot count, the size of the envelope, each recipient
//! key in list order, and (for a buffered seal) the content against `hashes`.
//! Only then are the CEK, the nonce and the per-recipient secrets drawn from
//! the operating-system CSPRNG. Sealing with a caller-supplied generator or
//! with fixed secrets exists for test vectors only, in
//! [`testing`](super::testing).

use std::collections::BTreeMap;

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use zeroize::Zeroize;

use crate::kdf::hkdf_sha256;

use super::aead::chacha20_poly1305_encrypt;
use super::content_hashes::content_matches_hashes;
use super::envelope_size::sealed_envelope_length_for;
use super::errors::{EciesSealedPoeError, EciesSealedPoeErrorCode};
use super::kem::{
    is_low_order_x25519_public_key, mlkem768x25519_encapsulate, mlkem768x25519_public_key_is_valid,
    x25519_ecdh, x25519_public_key, MLKEM768X25519_ENC_LENGTH, MLKEM768X25519_ESEED_LENGTH,
    MLKEM768X25519_PUBLIC_KEY_LENGTH,
};
use super::slots::{
    Mlkem768X25519Slot, SealedEnvelope, SealedPoeOutput, SealedSlots, X25519Slot,
    AEAD_CHACHA20_POLY1305_STREAM64K, KEM_MLKEM768X25519, KEM_X25519,
};
use super::stream::stream_seal;
use super::testing::{FixedSealSecrets, RandomSource};
use super::transcript::{
    compute_slots_hash, item_hashes_hash, slots_payload_key, x25519_kek_salt, xwing_kek_salt,
    MAX_DECODED_ENVELOPE_BYTES, MAX_SLOTS,
};

/// The classical per-slot KEK derivation label, reused verbatim as the per-slot
/// wrap AEAD's associated data. 18 bytes.
pub const CARDANO_POE_HKDF_INFO_KEK: &[u8] = b"cardano-poe-kek-v1";

/// The hybrid (X-Wing) per-slot KEK derivation label, reused verbatim as the
/// per-slot wrap AEAD's associated data. Distinct from the classical label so a
/// KEK derived under one KEM can never collide with the other. 33 bytes.
pub const CARDANO_POE_HKDF_INFO_KEK_MLKEM768X25519: &[u8] = b"cardano-poe-kek-mlkem768x25519-v1";

/// The `slots_mac` HMAC-key derivation label. 24 bytes.
pub const CARDANO_POE_HKDF_INFO_SLOTS_MAC: &[u8] = b"cardano-poe-slots-mac-v1";

const _: () = {
    assert!(CARDANO_POE_HKDF_INFO_KEK.len() == 18);
    assert!(CARDANO_POE_HKDF_INFO_KEK_MLKEM768X25519.len() == 33);
    assert!(CARDANO_POE_HKDF_INFO_SLOTS_MAC.len() == 24);
};

/// The all-zero 12-byte nonce the per-slot ChaCha20-Poly1305 wrap uses. The
/// KEK is single-use (a fresh ephemeral/encapsulation per slot, salted by the
/// envelope-unique `enc.nonce`), so a fixed nonce is safe.
const ZERO_NONCE_12: [u8; 12] = [0u8; 12];

const X25519_KEY_LENGTH: usize = 32;
const CEK_LENGTH: usize = 32;
const NONCE_LENGTH: usize = 24;
const WRAP_LENGTH: usize = 48;
const SLOTS_MAC_LENGTH: usize = 32;

/// The KEM branch to seal under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SealedKem {
    /// Classical age-style ECIES over X25519.
    X25519,
    /// The X-Wing hybrid KEM (ML-KEM-768 + X25519).
    Mlkem768X25519,
}

impl SealedKem {
    /// The on-wire KEM identifier string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            SealedKem::X25519 => KEM_X25519,
            SealedKem::Mlkem768X25519 => KEM_MLKEM768X25519,
        }
    }

    /// The length of a recipient public key under this KEM.
    const fn public_key_length(self) -> usize {
        match self {
            SealedKem::X25519 => X25519_KEY_LENGTH,
            SealedKem::Mlkem768X25519 => MLKEM768X25519_PUBLIC_KEY_LENGTH,
        }
    }

    /// The length of the per-recipient secret a seal draws under this KEM: an
    /// X25519 ephemeral scalar, or the X-Wing encapsulation randomness.
    const fn ephemeral_secret_length(self) -> usize {
        match self {
            SealedKem::X25519 => X25519_KEY_LENGTH,
            SealedKem::Mlkem768X25519 => MLKEM768X25519_ESEED_LENGTH,
        }
    }
}

impl std::str::FromStr for SealedKem {
    type Err = EciesSealedPoeError;

    /// Read an on-wire KEM identifier; any other string is
    /// `UNSUPPORTED_KEM_ALG`.
    fn from_str(identifier: &str) -> Result<Self, Self::Err> {
        match identifier {
            KEM_X25519 => Ok(SealedKem::X25519),
            KEM_MLKEM768X25519 => Ok(SealedKem::Mlkem768X25519),
            _ => Err(EciesSealedPoeError::new(
                EciesSealedPoeErrorCode::UnsupportedKemAlg,
                format!(
                    "kem={identifier} unsupported (expected '{KEM_X25519}' or '{KEM_MLKEM768X25519}')"
                ),
            )),
        }
    }
}

/// Inputs to the sealed-PoE wrap ([`ecies_sealed_poe_wrap`]).
///
/// `hashes` is the item's content-hash map (algorithm identifier → digest
/// bytes). Its digest is bound into the slots transcript, so the on-chain
/// `slots_mac` commits the envelope to this item's hash claim, and `plaintext`
/// must be the content it names.
pub struct WrapArgs<'a> {
    /// The plaintext to seal.
    pub plaintext: &'a [u8],
    /// The item's content-hash map, bound into the slots transcript.
    pub hashes: &'a BTreeMap<String, Vec<u8>>,
    /// One recipient public key per slot. X25519 keys are 32 bytes; X-Wing keys
    /// are 1216 bytes.
    pub recipient_public_keys: &'a [Vec<u8>],
    /// The KEM branch.
    pub kem: SealedKem,
}

/// Where a seal takes its secrets from.
pub(crate) enum SealSecrets<'s> {
    /// The operating-system CSPRNG: what every public seal uses.
    Os,
    /// A caller-supplied generator, for reproducible vectors.
    Rng(RandomSource<'s>),
    /// Every secret given, for known-answer vectors. The slots keep the order
    /// of the recipients.
    Fixed(FixedSealSecrets<'s>),
}

/// The rejection-sampling ceiling for an unbiased index in `[0, m)`.
///
/// A plain `u32 % m` skews toward low residues whenever `m` does not divide
/// `2^32`. The shuffle's whole purpose is a UNIFORM permutation, so the bias —
/// though negligible — is exactly the property to avoid: any draw at or above
/// this ceiling falls in the final partial block and must be rejected. For a
/// power-of-two `m` the ceiling is `2^32` (nothing is ever rejected).
///
/// # Panics
///
/// Panics if `m` is `0` (an empty range has no valid index).
#[must_use]
pub fn uniform_index_ceiling(m: u32) -> u64 {
    assert!(m != 0, "uniform_index_ceiling: modulus must be positive");
    let two_pow_32: u64 = 1 << 32;
    two_pow_32 - (two_pow_32 % u64::from(m))
}

/// Draw an unbiased index in `[0, m)` from `fill` via rejection sampling.
///
/// `fill` supplies four random bytes per draw; draws at or above
/// [`uniform_index_ceiling`] are rejected and redrawn.
fn uniform_index_below(fill: &mut dyn FnMut(&mut [u8]), m: u32) -> u32 {
    let limit = uniform_index_ceiling(m);
    loop {
        let mut buf = [0u8; 4];
        fill(&mut buf);
        let x = u64::from(u32::from_le_bytes(buf));
        if x < limit {
            return (x % u64::from(m)) as u32;
        }
    }
}

/// Fisher-Yates shuffle keyed by an unbiased index draw from `fill`.
fn csprng_shuffle<T>(arr: &mut [T], fill: &mut dyn FnMut(&mut [u8])) {
    if arr.len() < 2 {
        return;
    }
    for i in (1..arr.len()).rev() {
        let j = uniform_index_below(fill, (i + 1) as u32) as usize;
        arr.swap(i, j);
    }
}

/// Wrap the CEK for one classical recipient: an age-style ECIES stanza.
fn wrap_slot_x25519(pub_r: &[u8], priv_eph: &[u8], cek: &[u8], nonce: &[u8]) -> X25519Slot {
    // Both lengths and the recipient's point were judged before any secret was
    // drawn, so neither primitive can refuse its input here.
    let epk = x25519_public_key(priv_eph).expect("the ephemeral scalar is exactly 32 bytes");
    let mut shared = x25519_ecdh(priv_eph, pub_r)
        .expect("the recipient key was judged before any secret was drawn");
    // The labelled-hash salt binds the envelope nonce, the slot's ephemeral,
    // and the recipient public key.
    let salt = x25519_kek_salt(nonce, &epk, pub_r);
    let mut kek = hkdf_sha256(&shared, &salt, CARDANO_POE_HKDF_INFO_KEK, 32)
        .expect("32-byte HKDF output is within the RFC 5869 maximum");
    shared.zeroize();

    let wrap = chacha20_poly1305_encrypt(&kek, &ZERO_NONCE_12, CARDANO_POE_HKDF_INFO_KEK, cek);
    kek.zeroize();
    debug_assert_eq!(wrap.len(), WRAP_LENGTH);
    X25519Slot {
        epk: epk.to_vec(),
        wrap,
    }
}

/// Wrap the CEK for one hybrid recipient: X-Wing encapsulation → HKDF → AEAD.
fn wrap_slot_mlkem768x25519(
    pub_r: &[u8],
    eseed: &[u8],
    cek: &[u8],
    nonce: &[u8],
) -> Mlkem768X25519Slot {
    let encaps = mlkem768x25519_encapsulate(pub_r, eseed)
        .expect("the recipient key was judged before any secret was drawn");
    debug_assert_eq!(encaps.enc.len(), MLKEM768X25519_ENC_LENGTH);
    // The labelled-hash salt binds the envelope nonce, the slot's own X-Wing
    // ciphertext (a slot-unique value), and the recipient public key — the
    // same three bindings as the classical salt, computed outside the KEM over
    // the slot's wire bytes so it holds X-Wing as a black-box KEM.
    let salt = xwing_kek_salt(nonce, &encaps.enc, pub_r);
    let mut kek = hkdf_sha256(
        &encaps.ss,
        &salt,
        CARDANO_POE_HKDF_INFO_KEK_MLKEM768X25519,
        32,
    )
    .expect("32-byte HKDF output is within the RFC 5869 maximum");
    let wrap = chacha20_poly1305_encrypt(
        &kek,
        &ZERO_NONCE_12,
        CARDANO_POE_HKDF_INFO_KEK_MLKEM768X25519,
        cek,
    );
    kek.zeroize();
    debug_assert_eq!(wrap.len(), WRAP_LENGTH);
    Mlkem768X25519Slot {
        kem_ct: encaps.enc.to_vec(),
        wrap,
    }
}

/// Compute the `slots_mac`: an HMAC-SHA256 over the 32-byte `slots_hash`, keyed
/// by an HKDF expansion of the CEK.
///
/// `hmac_key = HKDF-SHA256(ikm = CEK, salt = "", info =
/// "cardano-poe-slots-mac-v1")`; `slots_mac = HMAC-SHA256(hmac_key,
/// slots_hash)`. The transcript is pre-hashed to `slots_hash` (header fields +
/// the shuffled slot set + the item's `hashes_hash`); pre-hashing only changes
/// the HMAC message from the full transcript to its SHA-256, leaving the
/// CEK-keyed commitment intact.
fn compute_slots_mac(cek: &[u8], slots_hash: &[u8]) -> [u8; SLOTS_MAC_LENGTH] {
    let mut hmac_key = hkdf_sha256(cek, &[], CARDANO_POE_HKDF_INFO_SLOTS_MAC, 32)
        .expect("32-byte HKDF output is within the RFC 5869 maximum");
    let mut mac =
        <Hmac<Sha256>>::new_from_slice(&hmac_key).expect("HMAC accepts a key of any length");
    mac.update(slots_hash);
    let out: [u8; SLOTS_MAC_LENGTH] = mac.finalize().into_bytes().into();
    hmac_key.zeroize();
    out
}

/// Per-slot KEK-uniqueness gate. The zero-nonce per-slot wrap is sound only when
/// every slot's KEK is unique; the KEK is a deterministic function of the slot's
/// KEM material (the x25519 `epk` and recipient public key, or the hybrid
/// `kem_ct` and recipient public key), so two slots carrying identical KEM
/// material against the same recipient repeat the (KEK, nonce) pair. Reject an
/// envelope with duplicate per-slot KEM material — a duplicate `epk` for
/// x25519, a duplicate `kem_ct` for the hybrid path — at the producer before
/// committing anything to the wire.
fn assert_unique_slot_kem_material(slots: &SealedSlots) -> Result<(), EciesSealedPoeError> {
    let mut seen: std::collections::HashSet<&[u8]> = std::collections::HashSet::new();
    let (materials, field): (Vec<&[u8]>, &str) = match slots {
        SealedSlots::X25519(slots) => (slots.iter().map(|s| s.epk.as_slice()).collect(), "epk"),
        SealedSlots::Mlkem768X25519(slots) => (
            slots.iter().map(|s| s.kem_ct.as_slice()).collect(),
            "kem_ct",
        ),
    };
    for (i, material) in materials.into_iter().enumerate() {
        if !seen.insert(material) {
            return Err(EciesSealedPoeError::new(
                EciesSealedPoeErrorCode::EncSlotsDuplicateKemMaterial,
                format!(
                    "slots[{i}].{field} duplicates an earlier slot; per-slot KEK uniqueness is violated"
                ),
            ));
        }
    }
    Ok(())
}

/// Seal `plaintext` to one or more recipients, drawing every secret from the
/// operating-system CSPRNG.
///
/// Produces the sealed envelope (header material destined for the on-chain
/// metadata) and the segmented-STREAM content ciphertext (destined for
/// off-chain storage). The CEK encrypts the plaintext once; it is then wrapped
/// per recipient, and the slots are shuffled so their order says nothing about
/// the recipients.
///
/// # Errors
///
/// Everything is judged before a secret is drawn, in this order: a `hashes`
/// map naming an unregistered algorithm (`UNSUPPORTED_HASH_ALG`), carrying a
/// digest of the wrong length (`HASH_DIGEST_LENGTH_MISMATCH`) or empty
/// (`ENC_REQUIRES_CONTENT_HASH`); no recipient (`ENC_SLOTS_EMPTY`); more
/// recipients than a reader accepts (`ENC_SLOTS_TOO_MANY`), or an envelope
/// larger than one accepts (`ENC_ENVELOPE_TOO_LARGE`); each recipient key in
/// list order, refused with `INVALID_RECIPIENT_KEY` and its `index` for a wrong
/// length, a small-order X25519 point or an ML-KEM modulus failure; then a
/// plaintext that is not the content `hashes` names (`CONTENT_HASH_MISMATCH`).
/// `RNG_UNAVAILABLE` if the OS RNG cannot be read: the wrap fails loudly
/// rather than emitting a zeroed content key.
pub fn ecies_sealed_poe_wrap(args: WrapArgs<'_>) -> Result<SealedPoeOutput, EciesSealedPoeError> {
    seal_buffered(&args, SealSecrets::Os)
}

/// The buffered seal over any source of secrets.
pub(crate) fn seal_buffered(
    args: &WrapArgs<'_>,
    secrets: SealSecrets<'_>,
) -> Result<SealedPoeOutput, EciesSealedPoeError> {
    let plan = plan_seal(
        args.hashes,
        args.kem,
        args.recipient_public_keys,
        fixed_of(&secrets),
    )?;
    // A record sealed over other content than its `hashes` name never opens
    // for its recipients, so it is refused while that still costs nothing.
    if !content_matches_hashes(args.hashes, args.plaintext)? {
        return Err(content_hash_mismatch());
    }
    let WrapEnvelope {
        envelope,
        mut payload_key,
    } = wrap_content_key(&plan, secrets)?;
    let ciphertext = stream_seal(&payload_key, args.plaintext);
    payload_key.zeroize();
    Ok(SealedPoeOutput {
        envelope,
        ciphertext,
    })
}

/// The refusal of a seal whose plaintext is not the one its `hashes` name.
pub(crate) fn content_hash_mismatch() -> EciesSealedPoeError {
    EciesSealedPoeError::new(
        EciesSealedPoeErrorCode::ContentHashMismatch,
        "the plaintext is not the content the item's hashes name",
    )
}

pub(crate) fn fixed_of<'a, 's>(secrets: &'a SealSecrets<'s>) -> Option<&'a FixedSealSecrets<'s>> {
    match secrets {
        SealSecrets::Fixed(fixed) => Some(fixed),
        _ => None,
    }
}

/// A seal whose inputs were accepted: nothing has been drawn or derived yet.
pub(crate) struct SealPlan<'a> {
    kem: SealedKem,
    recipient_public_keys: &'a [Vec<u8>],
    hashes_hash: [u8; 32],
}

/// Judge everything a seal can judge before it draws or derives anything, in
/// the pinned order: the item's `hashes`, recipients present, the slot count,
/// the size of the envelope, each recipient key in list order (its length, a
/// small-order X25519 point, the ML-KEM modulus), then any fixed secrets.
pub(crate) fn plan_seal<'a>(
    hashes: &BTreeMap<String, Vec<u8>>,
    kem: SealedKem,
    recipient_public_keys: &'a [Vec<u8>],
    fixed: Option<&FixedSealSecrets<'_>>,
) -> Result<SealPlan<'a>, EciesSealedPoeError> {
    let hashes_hash = item_hashes_hash(hashes)?;
    let n = recipient_public_keys.len();
    if n < 1 {
        return Err(EciesSealedPoeError::new(
            EciesSealedPoeErrorCode::EncSlotsEmpty,
            format!("recipient_public_keys.len()={n} must be >= 1"),
        ));
    }
    // The bounds every reader applies to the envelope, in the reader's order.
    // An envelope above one of them is refused by the record encoder and by
    // every recipient, so nothing is sealed, and no storage paid, for a record
    // nobody could use. A transaction carries far less: whoever assembles the
    // record still polices its own byte budget.
    if n > MAX_SLOTS {
        return Err(EciesSealedPoeError::new(
            EciesSealedPoeErrorCode::EncSlotsTooMany,
            format!("recipient_public_keys.len()={n} exceeds MAX_SLOTS={MAX_SLOTS}"),
        ));
    }
    let envelope_bytes = sealed_envelope_length_for(kem, n);
    if envelope_bytes > MAX_DECODED_ENVELOPE_BYTES {
        return Err(EciesSealedPoeError::new(
            EciesSealedPoeErrorCode::EncEnvelopeTooLarge,
            format!(
                "an envelope for {n} recipients is {envelope_bytes} bytes; the bound is MAX_DECODED_ENVELOPE_BYTES={MAX_DECODED_ENVELOPE_BYTES}"
            ),
        ));
    }
    let expected_pub_len = kem.public_key_length();
    for (i, pub_key) in recipient_public_keys.iter().enumerate() {
        if pub_key.len() != expected_pub_len {
            return Err(EciesSealedPoeError::invalid_recipient_key(
                i,
                format!(
                    "recipient_public_keys[{i}] MUST be exactly {expected_pub_len} bytes for kem='{}'",
                    kem.as_str()
                ),
            ));
        }
        // Key generation never outputs a small-order X25519 point. Sealing to
        // one would give the classical path no secret at all and leave the
        // hybrid path on ML-KEM alone, so the key is refused, whichever KEM it
        // belongs to.
        let x25519_half: &[u8; X25519_KEY_LENGTH] = pub_key
            .last_chunk()
            .expect("both recipient key forms end in a 32-byte X25519 key");
        if is_low_order_x25519_public_key(x25519_half) {
            return Err(EciesSealedPoeError::invalid_recipient_key(
                i,
                format!("recipient_public_keys[{i}] carries a small-order X25519 point"),
            ));
        }
        if kem == SealedKem::Mlkem768X25519 && !mlkem768x25519_public_key_is_valid(pub_key) {
            return Err(EciesSealedPoeError::invalid_recipient_key(
                i,
                format!("recipient_public_keys[{i}] fails the ML-KEM modulus check"),
            ));
        }
    }
    if let Some(fixed) = fixed {
        assert_fixed_secrets(fixed, kem, n)?;
    }
    Ok(SealPlan {
        kem,
        recipient_public_keys,
        hashes_hash,
    })
}

fn assert_fixed_secrets(
    fixed: &FixedSealSecrets<'_>,
    kem: SealedKem,
    n: usize,
) -> Result<(), EciesSealedPoeError> {
    if fixed.ephemeral_secrets.len() != n {
        return Err(EciesSealedPoeError::new(
            EciesSealedPoeErrorCode::EphemeralSecretsCountMismatch,
            format!(
                "ephemeral_secrets.len()={} must match recipient_public_keys.len()={n}",
                fixed.ephemeral_secrets.len()
            ),
        ));
    }
    let secret_length = kem.ephemeral_secret_length();
    for (i, secret) in fixed.ephemeral_secrets.iter().enumerate() {
        if secret.len() != secret_length {
            return Err(EciesSealedPoeError::new(
                EciesSealedPoeErrorCode::InvalidEphemeralSecretLength,
                format!(
                    "ephemeral_secrets[{i}] MUST be exactly {secret_length} bytes for kem='{}', got {}",
                    kem.as_str(),
                    secret.len()
                ),
            ));
        }
    }
    if fixed.cek.len() != CEK_LENGTH {
        return Err(EciesSealedPoeError::new(
            EciesSealedPoeErrorCode::InvalidCekLength,
            format!(
                "cek MUST be exactly {CEK_LENGTH} bytes, got {}",
                fixed.cek.len()
            ),
        ));
    }
    if fixed.nonce.len() != NONCE_LENGTH {
        return Err(EciesSealedPoeError::new(
            EciesSealedPoeErrorCode::NonceLengthMismatch,
            format!(
                "nonce MUST be exactly {NONCE_LENGTH} bytes, got {}",
                fixed.nonce.len()
            ),
        ));
    }
    Ok(())
}

/// The sealed envelope plus the derived content `payload_key`, produced before
/// any plaintext is streamed.
///
/// The envelope (slots + `slots_mac`) and the `payload_key` are a pure function
/// of the CEK, nonce, recipients, and the item's `hashes`, never of the
/// plaintext bytes. That lets the buffered and the streaming seal share one
/// code path: the streaming seal resolves the envelope up front, then drives a
/// [`StreamSealer`](super::stream::StreamSealer) over the `payload_key` instead
/// of buffering the whole plaintext.
///
/// The caller MUST zeroize `payload_key` once the content layer has consumed it.
pub(crate) struct WrapEnvelope {
    /// The sealed envelope (the on-chain header material).
    pub(crate) envelope: SealedEnvelope,
    /// The derived content key: `slots_payload_key(cek, nonce)`.
    pub(crate) payload_key: Vec<u8>,
}

/// The key work of a seal: draws the CEK and the nonce and wraps the CEK to
/// every recipient.
pub(crate) fn wrap_content_key(
    plan: &SealPlan<'_>,
    secrets: SealSecrets<'_>,
) -> Result<WrapEnvelope, EciesSealedPoeError> {
    match secrets {
        SealSecrets::Os => {
            // An OS-RNG failure cannot leave the `FnMut` as a `Result`, so it
            // is tracked here and checked before anything is returned: a seal
            // with no entropy fails, it never emits a zeroed content key.
            let mut rng_error: Option<EciesSealedPoeError> = None;
            let mut fill = |buf: &mut [u8]| {
                if rng_error.is_some() {
                    return;
                }
                if let Err(e) = getrandom::fill(buf) {
                    rng_error = Some(EciesSealedPoeError::new(
                        EciesSealedPoeErrorCode::RngUnavailable,
                        format!("operating-system CSPRNG is unavailable: {e}"),
                    ));
                }
            };
            let result = build_envelope(plan, &mut fill, None);
            match rng_error {
                Some(e) => Err(e),
                None => result,
            }
        }
        SealSecrets::Rng(rng) => build_envelope(plan, rng, None),
        SealSecrets::Fixed(fixed) => build_envelope(plan, &mut nothing_to_draw, Some(&fixed)),
    }
}

fn nothing_to_draw(_: &mut [u8]) {
    unreachable!("fixed secrets leave nothing to draw");
}

/// Build the envelope and the content `payload_key`. With `fixed`, every
/// random input is taken from it and the slots keep the order of the
/// recipients, so the output is a pure function of the arguments. Otherwise
/// `rng` is drawn from in a fixed order: the CEK, the nonce, one secret per
/// recipient in list order, then the shuffle.
fn build_envelope(
    plan: &SealPlan<'_>,
    rng: RandomSource<'_>,
    fixed: Option<&FixedSealSecrets<'_>>,
) -> Result<WrapEnvelope, EciesSealedPoeError> {
    let kem = plan.kem;

    let mut cek = [0u8; CEK_LENGTH];
    let mut nonce = [0u8; NONCE_LENGTH];
    match fixed {
        Some(fixed) => {
            cek.copy_from_slice(fixed.cek);
            nonce.copy_from_slice(fixed.nonce);
        }
        None => {
            rng(&mut cek);
            rng(&mut nonce);
        }
    }

    let mut drawn = [0u8; MLKEM768X25519_ESEED_LENGTH];
    let secret_length = kem.ephemeral_secret_length();
    let mut x25519_slots = Vec::new();
    let mut hybrid_slots = Vec::new();
    for (i, pub_r) in plan.recipient_public_keys.iter().enumerate() {
        let secret: &[u8] = match fixed {
            Some(fixed) => &fixed.ephemeral_secrets[i],
            None => {
                rng(&mut drawn[..secret_length]);
                &drawn[..secret_length]
            }
        };
        match kem {
            SealedKem::X25519 => x25519_slots.push(wrap_slot_x25519(pub_r, secret, &cek, &nonce)),
            SealedKem::Mlkem768X25519 => {
                hybrid_slots.push(wrap_slot_mlkem768x25519(pub_r, secret, &cek, &nonce));
            }
        }
    }
    drawn.zeroize();
    let mut slots = match kem {
        SealedKem::X25519 => SealedSlots::X25519(x25519_slots),
        SealedKem::Mlkem768X25519 => SealedSlots::Mlkem768X25519(hybrid_slots),
    };

    // Per-slot KEK uniqueness is the safety condition for the zero-nonce wrap.
    // Duplicate per-slot KEM material (a repeated x25519 epk, or a repeated
    // hybrid kem_ct) would repeat the (KEK, nonce) pair, so reject it at the
    // producer before committing anything to the wire.
    if let Err(e) = assert_unique_slot_kem_material(&slots) {
        cek.zeroize();
        return Err(e);
    }

    // Anonymity invariant: post-wrap CSPRNG shuffle so wire ordering encodes no
    // recipient identity. The transcript (and thus the MAC) is built AFTER the
    // shuffle, binding the on-wire slot order.
    if fixed.is_none() {
        match &mut slots {
            SealedSlots::X25519(s) => csprng_shuffle(s, rng),
            SealedSlots::Mlkem768X25519(s) => csprng_shuffle(s, rng),
        }
    }

    // `slots_hash` is the SHA-256 of the slots transcript: the header fields,
    // the shuffled slot set, and the digest of the item's hashes map. Computed
    // once here and fed into the slot-set MAC.
    let slots_hash = compute_slots_hash(
        AEAD_CHACHA20_POLY1305_STREAM64K,
        kem.as_str(),
        &nonce,
        &slots,
        &plan.hashes_hash,
    );
    let slots_mac = compute_slots_mac(&cek, &slots_hash);

    // Content is encrypted under a derived `payload_key` (a separate HKDF leaf
    // of the CEK salted by the envelope-unique nonce), never under the CEK
    // directly, so the wrap layer and the content layer never key the same
    // primitive on the same bytes. The STREAM chunks carry no per-chunk AAD:
    // the header is bound transitively through the CEK commitment.
    let payload_key = slots_payload_key(&cek, &nonce);
    cek.zeroize();

    Ok(WrapEnvelope {
        envelope: SealedEnvelope {
            scheme: 1,
            aead: AEAD_CHACHA20_POLY1305_STREAM64K.to_string(),
            kem: kem.as_str().to_string(),
            nonce: nonce.to_vec(),
            slots,
            slots_mac: slots_mac.to_vec(),
        },
        payload_key,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uniform_index_ceiling_is_a_multiple_of_m_and_two_pow_32_for_powers_of_two() {
        let two_pow_32: u64 = 1 << 32;
        for m in [2u32, 3, 4, 5, 6, 7, 8, 17, 64, 100, 256, 257, 1000] {
            let limit = uniform_index_ceiling(m);
            assert_eq!(limit % u64::from(m), 0);
            let is_power_of_two = m.is_power_of_two();
            assert_eq!(limit == two_pow_32, is_power_of_two);
        }
    }

    #[test]
    fn uniform_index_below_stays_in_range() {
        // A trivial counter "RNG" suffices to exercise the range invariant.
        let mut ctr: u32 = 0;
        let mut fill = |buf: &mut [u8]| {
            ctr = ctr.wrapping_add(0x9e37_79b9);
            for (i, b) in buf.iter_mut().enumerate() {
                *b = (ctr >> (8 * (i % 4))) as u8;
            }
        };
        for m in [1u32, 2, 3, 5, 7, 17, 100, 257] {
            for _ in 0..200 {
                let v = uniform_index_below(&mut fill, m);
                assert!(v < m);
            }
        }
    }

    #[test]
    fn wrap_draws_fresh_random_material_each_call() {
        // Every secret comes from the OS CSPRNG, so two wraps of the same
        // plaintext to the same recipient differ in CEK, nonce, and ephemeral
        // material, observable as differing ciphertext, nonce, and slot bytes.
        // (A zeroed or weak RNG would make these identical.)
        let recipient = x25519_public_key(&[3u8; X25519_KEY_LENGTH]).unwrap();
        let recipients = vec![recipient.to_vec()];
        let plaintext = b"hello sealed poe";
        let hashes = BTreeMap::from([(
            "sha2-256".to_string(),
            crate::hash::sha256(plaintext).to_vec(),
        )]);
        let mk = || {
            ecies_sealed_poe_wrap(WrapArgs {
                plaintext,
                hashes: &hashes,
                recipient_public_keys: &recipients,
                kem: SealedKem::X25519,
            })
            .unwrap()
        };
        let a = mk();
        let b = mk();
        assert_ne!(a.ciphertext, b.ciphertext, "fresh CEK/nonce per wrap");
        assert_ne!(a.envelope.nonce, b.envelope.nonce, "fresh nonce per wrap");
        assert_ne!(
            a.envelope.slots_mac, b.envelope.slots_mac,
            "slots_mac is keyed by the fresh CEK"
        );
    }
}
