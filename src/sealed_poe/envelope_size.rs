//! The size of a slots-path envelope as a record carries it: the length of the
//! canonical CBOR encoding of the whole `enc` map, keys and length headers
//! included. The structural validator measures the same bytes, so a record
//! that one layer accepts is never too large for the other.
//!
//! The length is counted, never built: this runs on an envelope nobody has
//! checked yet, and a hostile one must not make the reader allocate its size
//! again before being refused.

use super::kem::MLKEM768X25519_ENC_LENGTH;
use super::slots::{SealedEnvelope, AEAD_CHACHA20_POLY1305_STREAM64K, KEM_X25519};
use super::wrap::SealedKem;

const X25519_EPK_LENGTH: usize = 32;
const NONCE_LENGTH: usize = 24;
const WRAP_LENGTH: usize = 48;
const SLOTS_MAC_LENGTH: usize = 32;

/// A CBOR head: one byte, plus 1, 2, 4 or 8 bytes for an argument of 24 or more.
fn head_length(argument: u64) -> usize {
    match argument {
        0..24 => 1,
        24..0x100 => 2,
        0x100..0x1_0000 => 3,
        0x1_0000..0x1_0000_0000 => 5,
        _ => 9,
    }
}

/// A byte string, or a text string, of `length` bytes.
fn string_length(length: usize) -> usize {
    head_length(length as u64) + length
}

fn text(value: &str) -> usize {
    string_length(value.len())
}

/// What the length of an envelope depends on.
struct EnvelopeShape<'a, S: Iterator<Item = (usize, usize)>> {
    scheme: i64,
    aead: &'a str,
    kem: &'a str,
    nonce_length: usize,
    slot_count: usize,
    /// Per slot: the length of its KEM field and of its `wrap`.
    slot_lengths: S,
    slots_mac_length: usize,
}

fn encoded_length<S: Iterator<Item = (usize, usize)>>(shape: EnvelopeShape<'_, S>) -> usize {
    let kem_field = if shape.kem == KEM_X25519 {
        "epk"
    } else {
        "kem_ct"
    };
    let mut slots = head_length(shape.slot_count as u64);
    for (material_length, wrap_length) in shape.slot_lengths {
        slots += 1
            + text(kem_field)
            + string_length(material_length)
            + text("wrap")
            + string_length(wrap_length);
    }
    // A negative integer encodes the argument `-1 - n`.
    let scheme_argument = if shape.scheme < 0 {
        !(shape.scheme as u64)
    } else {
        shape.scheme as u64
    };
    1 + text("scheme")
        + head_length(scheme_argument)
        + text("aead")
        + text(shape.aead)
        + text("kem")
        + text(shape.kem)
        + text("nonce")
        + string_length(shape.nonce_length)
        + text("slots")
        + slots
        + text("slots_mac")
        + string_length(shape.slots_mac_length)
}

/// Bytes of the canonical CBOR encoding of `envelope`. Each slot counts as the
/// two-entry map the envelope's KEM defines (`epk` or `kem_ct`, and `wrap`),
/// with the byte lengths the slot actually has; a slot built for the other KEM
/// has no such field, which counts as empty.
pub(crate) fn sealed_envelope_encoded_length(envelope: &SealedEnvelope) -> usize {
    encoded_length(EnvelopeShape {
        scheme: envelope.scheme,
        aead: &envelope.aead,
        kem: &envelope.kem,
        nonce_length: envelope.nonce.len(),
        slot_count: envelope.slots.len(),
        slot_lengths: envelope
            .slot_fields()
            .map(|(material, wrap)| (material.len(), wrap.len())),
        slots_mac_length: envelope.slots_mac.len(),
    })
}

/// Bytes of the canonical CBOR encoding of the envelope a seal under `kem` to
/// `recipient_count` recipients produces, known before anything is sealed.
pub(crate) fn sealed_envelope_length_for(kem: SealedKem, recipient_count: usize) -> usize {
    let material_length = match kem {
        SealedKem::X25519 => X25519_EPK_LENGTH,
        SealedKem::Mlkem768X25519 => MLKEM768X25519_ENC_LENGTH,
    };
    encoded_length(EnvelopeShape {
        scheme: 1,
        aead: AEAD_CHACHA20_POLY1305_STREAM64K,
        kem: kem.as_str(),
        nonce_length: NONCE_LENGTH,
        slot_count: recipient_count,
        slot_lengths: std::iter::repeat_n((material_length, WRAP_LENGTH), recipient_count),
        slots_mac_length: SLOTS_MAC_LENGTH,
    })
}
