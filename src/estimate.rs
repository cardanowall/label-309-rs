//! A tight upper-bound estimator for the canonical-CBOR record size.
//!
//! A quote precedes the upload, so the `record_bytes` figure handed to
//! `/poe/quote` must be computed **before** the final record exists. The gateway
//! enforces `actual ≤ quoted` at consume, so the estimate must never undershoot:
//! a quote priced for fewer bytes than the record turns out to be would be
//! rejected at publish. This module computes an **upper bound** of
//! [`encode_poe_record`](crate::poe_standard::encode_poe_record) from the
//! record's shape — its content items (each with a hash count + algorithm ids, an
//! optional URI list, and an optional sealed envelope) and an optional Merkle
//! commitment — and is unit-tested to be `≥` the real encoded size across every
//! shape the record grammar admits.
//!
//! `items` and `merkle` are independent top-level peers: a record can carry one,
//! the other, or both (the floor is that it carries at least one of them). The
//! estimate charges each present component and the exact top-level key count.
//!
//! Each CBOR header is charged its **exact** canonical width for the count or
//! length being encoded rather than a worst-case width, so the bound stays tight
//! even near a gateway's record ceiling — a record whose real CBOR sits just
//! under [`MAX_RECORD_BYTES`] must not be falsely rejected by a slack estimate.
//! The only deliberate slack is a small fixed safety margin and the use of fixed
//! maxima for the AEAD/KEM identifier strings and the path-1 COSE_Sign1 (all of
//! which are fixed-shape, so their maxima are exact upper bounds).

use crate::sealed_poe::passphrase::{ARGON2_M_MIN, ARGON2_P_MIN, ARGON2_T_MIN};
use crate::sealed_poe::{SealedKem, MIN_PASSPHRASE_SALT_LENGTH};

/// The pre-quote ceiling on the canonical record size, set just under the
/// 14,500-byte per-record cap the reference gateway enforces at quote time. A
/// record (by its shape) estimated above this can be rejected before a quote is
/// requested with a clear "record too large / too many recipients" error, rather
/// than discovering the rejection at the gateway after a paid upload.
pub const MAX_RECORD_BYTES: u64 = 14_000;

/// The 24-byte sealed-envelope content nonce.
const ENVELOPE_NONCE_BYTES: u64 = 24;
/// The 32-byte slots MAC.
const SLOTS_MAC_BYTES: u64 = 32;
/// The 48-byte per-slot wrapped CEK (`wrap`).
const SLOT_WRAP_BYTES: u64 = 48;
/// The classical per-slot ephemeral public key (`epk`), 32 bytes.
const SLOT_EPK_BYTES: u64 = 32;
/// The X-Wing per-slot ciphertext (`kem_ct`), 1120 bytes.
const SLOT_KEM_CT_BYTES: u64 = 1120;
/// The 32-byte transaction hash a `supersedes` carries.
const SUPERSEDES_BYTES: u64 = 32;

/// A small fixed slack added once to the whole estimate, absorbing any rounding
/// the per-component sums do not already cover. Kept deliberately small (the
/// component widths are exact) so the bound stays close to the real size near the
/// [`MAX_RECORD_BYTES`] ceiling rather than rejecting valid records.
const SAFETY_MARGIN: u64 = 16;

/// The exact width, in bytes, of a canonical-CBOR argument header for a major-type
/// item whose count/length/value is `n`.
///
/// Canonical CBOR encodes the argument in the shortest form: inline in the initial
/// byte for `n ≤ 23`, then a 1-, 2-, 4-, or 8-byte big-endian extension. The
/// returned width includes the initial byte. This is the exact header width for an
/// unsigned integer, a map/array element count, or a text/byte-string length — so
/// the estimate charges precisely what the encoder will emit, never a worst-case
/// width.
const fn cbor_header_len(n: u64) -> u64 {
    if n <= 23 {
        1
    } else if n <= 0xFF {
        2
    } else if n <= 0xFFFF {
        3
    } else if n <= 0xFFFF_FFFF {
        5
    } else {
        9
    }
}

/// The exact encoded width of a CBOR map or array header for `entries` elements:
/// its argument header (the element count is the argument).
const fn container_header(entries: u64) -> u64 {
    cbor_header_len(entries)
}

/// The exact encoded width of a CBOR unsigned integer holding `value`.
const fn uint_bytes(value: u64) -> u64 {
    cbor_header_len(value)
}

/// The exact encoded width of a CBOR text/byte string of `len` bytes: its
/// length-prefix header plus the payload.
///
/// Saturating, like every accumulation in this module: the estimator's contract
/// is a true UPPER bound, so on absurd inputs it must clamp to `u64::MAX`
/// (which any ceiling check rejects) rather than panic in debug or wrap to an
/// under-estimate in release.
const fn str_bytes(len: u64) -> u64 {
    cbor_header_len(len).saturating_add(len)
}

/// The `enc` envelope shape of a sealed item: which key-delivery path the
/// scheme-1 envelope uses, since the two encode to very different widths.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub enum EncShape {
    /// KEM recipient slots. Each classical [`SealedKem::X25519`] slot carries
    /// a 32-byte `epk` + 48-byte `wrap`; each hybrid
    /// [`SealedKem::Mlkem768X25519`] slot carries a 1120-byte `kem_ct` +
    /// 48-byte `wrap`; the envelope also carries the KEM id and the 32-byte
    /// `slots_mac`.
    Kem {
        /// The KEM every slot is sealed under.
        kem: SealedKem,
        /// The number of recipient slots.
        recipient_count: u64,
    },
    /// An Argon2id passphrase envelope
    /// (`{scheme, aead, nonce, passphrase: {alg, salt, params}}` — no slots).
    /// Charged at the canonical producer shape: the fixed `argon2id`
    /// identifier, a 16-byte salt, and integer widths that cover the whole
    /// `m` wire range plus `t` / `p` up to CBOR's one-byte immediate range
    /// (23) — every parameter set the reference producers emit. A producer
    /// choosing a longer salt or larger `t` / `p` must size its envelope by
    /// building and measuring it.
    Passphrase,
}

/// The shape of one content item to size. Every field maps to a CBOR component
/// whose maximum encoded width the estimator sums.
#[derive(Debug, Clone)]
pub struct ItemShape {
    /// The content-hash algorithm ids this item will carry (e.g.
    /// `["sha2-256", "blake2b-256"]`). Each contributes a key string + a 32-byte
    /// digest value. Non-empty for a real item.
    pub hash_algs: Vec<String>,
    /// The off-chain URIs this item will carry. Each is charged its full string
    /// width. Empty for a hash-only item.
    pub uris: Vec<String>,
    /// The sealed envelope's shape, when sealed. `None` for an unsealed item
    /// (no `enc` block).
    pub enc: Option<EncShape>,
}

/// The shape of the record to size: its content items plus an optional Merkle
/// commitment (independent top-level peers), and the record-level signature /
/// supersedes flags.
#[derive(Debug, Clone)]
pub struct RecordShape {
    /// The content items the record carries (its `items[]`). May be empty when the
    /// record carries only a Merkle commitment.
    pub items: Vec<ItemShape>,
    /// Whether the record will carry a record-level COSE_Sign1 signature.
    pub signed: bool,
    /// Whether the record carries a `supersedes` link.
    pub supersedes: bool,
    /// A Merkle commitment to size, when the record carries a Merkle batch: its
    /// algorithm id + the URIs the commitment will carry. `None` for a non-merkle
    /// record. Additive to [`items`](Self::items) — both may be present.
    pub merkle: Option<MerkleShape>,
}

/// The shape of a Merkle commitment for the estimate.
#[derive(Debug, Clone)]
pub struct MerkleShape {
    /// The list-commitment algorithm id (e.g. `rfc9162-sha256`).
    pub alg: String,
    /// The off-chain URIs the commitment will carry (e.g. the leaves-list
    /// `ar://` pointer). Empty when the manifest is kept private.
    pub uris: Vec<String>,
}

impl ItemShape {
    /// The encoded width of one `items[i]` map: a `{hashes, uris?, enc?}` map.
    fn item_bytes(&self) -> u64 {
        // The item map carries `hashes` always, then `uris` (when non-empty) and
        // `enc` (when sealed).
        let mut item_keys = 1; // hashes
        if !self.uris.is_empty() {
            item_keys += 1;
        }
        if self.enc.is_some() {
            item_keys += 1;
        }
        let mut item = container_header(item_keys); // the item map header
                                                    // hashes: a map of (alg-id → 32-byte digest).
        item = item.saturating_add(str_bytes(HASHES_KEY));
        item = item.saturating_add(container_header(self.hash_algs.len() as u64));
        for alg in &self.hash_algs {
            item = item.saturating_add(str_bytes(alg.len() as u64));
            item = item.saturating_add(str_bytes(DIGEST_BYTES));
        }
        // uris: an array of URI strings.
        item = item.saturating_add(uris_bytes(&self.uris));
        // enc: the sealed envelope, when sealed.
        if let Some(enc) = self.enc {
            item = item.saturating_add(str_bytes(ENC_KEY));
            item = item.saturating_add(envelope_bytes(enc));
        }
        item
    }
}

/// The `enc` scheme-1 envelope, by key-delivery path: the slots shape
/// `{scheme, aead, nonce, kem, slots, slots_mac}` (6 keys) plus one slot per
/// recipient, or the passphrase shape
/// `{scheme, aead, nonce, passphrase: {alg, salt, params}}` (4 keys) at the
/// canonical producer widths (see [`EncShape::Passphrase`]).
fn envelope_bytes(enc: EncShape) -> u64 {
    match enc {
        EncShape::Kem {
            kem,
            recipient_count,
        } => {
            let mut env = container_header(6); // the 6-key envelope map header
            env += str_bytes(SCHEME_KEY) + uint_bytes(1); // scheme is the value `1`
            env += str_bytes(AEAD_KEY) + str_bytes(AEAD_ID_BYTES);
            env += str_bytes(NONCE_KEY) + str_bytes(ENVELOPE_NONCE_BYTES);
            env += str_bytes(KEM_KEY) + str_bytes(KEM_ID_BYTES);
            env += str_bytes(SLOTS_MAC_KEY) + str_bytes(SLOTS_MAC_BYTES);
            // slots: an array of per-recipient slot maps. The recipient count is
            // an unbounded caller input, so the per-slot total saturates instead
            // of overflowing into an under-estimate.
            env += str_bytes(SLOTS_KEY) + container_header(recipient_count);
            let per_slot = match kem {
                // `{epk: 32, wrap: 48}` — a 2-key map.
                SealedKem::X25519 => {
                    container_header(2)
                        + str_bytes(EPK_KEY)
                        + str_bytes(SLOT_EPK_BYTES)
                        + str_bytes(WRAP_KEY)
                        + str_bytes(SLOT_WRAP_BYTES)
                }
                // `{kem_ct: 1120, wrap: 48}` — a 2-key map.
                SealedKem::Mlkem768X25519 => {
                    container_header(2)
                        + str_bytes(KEM_CT_KEY)
                        + str_bytes(SLOT_KEM_CT_BYTES)
                        + str_bytes(WRAP_KEY)
                        + str_bytes(SLOT_WRAP_BYTES)
                }
            };
            env.saturating_add(per_slot.saturating_mul(recipient_count))
        }
        EncShape::Passphrase => {
            // The 4-key envelope map: no kem, no slots, no slots_mac — the key
            // commitment lives inside the ciphertext blob, not on chain.
            let mut env = container_header(4);
            env += str_bytes(SCHEME_KEY) + uint_bytes(1); // scheme is the value `1`
            env += str_bytes(AEAD_KEY) + str_bytes(AEAD_ID_BYTES);
            env += str_bytes(NONCE_KEY) + str_bytes(ENVELOPE_NONCE_BYTES);
            // passphrase: `{alg, salt, params: {m, t, p}}` at the canonical
            // producer widths — the fixed `argon2id` id, a 16-byte salt, and
            // the registry-floor parameter integers (`m`'s floor already
            // charges the full 4-byte-extension uint width, covering every
            // wire-range `m`).
            let mut params = container_header(3);
            params += str_bytes(PARAM_NAME_KEY) + uint_bytes(ARGON2_M_MIN);
            params += str_bytes(PARAM_NAME_KEY) + uint_bytes(ARGON2_T_MIN);
            params += str_bytes(PARAM_NAME_KEY) + uint_bytes(ARGON2_P_MIN);
            let mut block = container_header(3);
            block += str_bytes(ALG_KEY) + str_bytes(PASSPHRASE_ALG_ID_BYTES);
            block += str_bytes(SALT_KEY) + str_bytes(MIN_PASSPHRASE_SALT_LENGTH as u64);
            block += str_bytes(PARAMS_KEY) + params;
            env + str_bytes(PASSPHRASE_KEY) + block
        }
    }
}

impl RecordShape {
    /// An upper bound on the canonical-CBOR size of the record this shape
    /// describes — guaranteed `≥`
    /// [`encode_poe_record`](crate::poe_standard::encode_poe_record) of the
    /// record actually built from the same shape.
    #[must_use]
    pub fn estimate_record_bytes(&self) -> u64 {
        // The top-level record map carries `v` always, then `items` (when the
        // record has any items) and/or `merkle` (when it carries a batch), plus
        // optional `supersedes` and `sigs`. Charge the map header for the exact key
        // count.
        let mut key_count = 1; // `v`
        if !self.items.is_empty() {
            key_count += 1; // `items`
        }
        if self.merkle.is_some() {
            key_count += 1; // `merkle`
        }
        if self.supersedes {
            key_count += 1;
        }
        if self.signed {
            key_count += 1;
        }

        // The top-level record map header + the `v` key + its `1` value (a 1-byte
        // immediate uint).
        let mut total = container_header(key_count) + str_bytes(VKEY) + uint_bytes(1);

        if !self.items.is_empty() {
            total = total.saturating_add(self.items_bytes());
        }
        if let Some(merkle) = &self.merkle {
            total = total.saturating_add(self.merkle_bytes(merkle));
        }

        if self.supersedes {
            // `"supersedes"` key + a 32-byte byte string.
            total = total.saturating_add(str_bytes(SUPERSEDES_KEY) + str_bytes(SUPERSEDES_BYTES));
        }

        if self.signed {
            // `"sigs"` key + a one-entry array of one `{cose_sign1}` map.
            total = total
                .saturating_add(str_bytes(SIGS_KEY) + container_header(1) + self.sig_entry_bytes());
        }

        total.saturating_add(SAFETY_MARGIN)
    }

    /// The `items` component: an N-entry array of `{hashes, uris?, enc?}` items.
    fn items_bytes(&self) -> u64 {
        // `"items"` key + the array header + every item's encoded width.
        let mut total = str_bytes(ITEMS_KEY) + container_header(self.items.len() as u64);
        for item in &self.items {
            total = total.saturating_add(item.item_bytes());
        }
        total
    }

    /// The `merkle` component: a one-entry array of a single
    /// `{alg, root, leaf_count, uris?}` commitment.
    fn merkle_bytes(&self, merkle: &MerkleShape) -> u64 {
        // The commitment map carries `alg`, `root`, `leaf_count` always, plus
        // `uris` when non-empty.
        let commit_keys = if merkle.uris.is_empty() { 3 } else { 4 };
        let mut commit = container_header(commit_keys); // the commitment map header
        commit = commit.saturating_add(str_bytes(ALG_KEY));
        commit = commit.saturating_add(str_bytes(merkle.alg.len() as u64));
        commit = commit.saturating_add(str_bytes(ROOT_KEY) + str_bytes(DIGEST_BYTES));
        // `leaf_count` is unknown at estimate time; the leaf count fits a u64, so
        // charge the maximum uint width — exact upper bound for any realisable
        // batch.
        commit = commit.saturating_add(str_bytes(LEAF_COUNT_KEY) + uint_bytes(u64::MAX));
        commit = commit.saturating_add(uris_bytes(&merkle.uris));
        (str_bytes(MERKLE_KEY) + container_header(1)).saturating_add(commit)
    }

    /// The exact size of one `sigs[0]` entry: a 1-key `{cose_sign1: <bstr>}` map
    /// whose value is the path-1 COSE_Sign1 ([`COSE_SIGN1_PATH1_BYTES`]). The record
    /// stores `cose_sign1` as a single byte string (the whole-body transport-chunk
    /// array is reassembled before the record body is encoded), so there is no
    /// chunk-array overhead here.
    fn sig_entry_bytes(&self) -> u64 {
        container_header(1) + str_bytes(COSE_SIGN1_KEY) + str_bytes(COSE_SIGN1_PATH1_BYTES)
    }
}

/// The `uris` component shared by an item and a merkle commitment: an array of URI
/// strings, or nothing when empty (the field is omitted).
fn uris_bytes(uris: &[String]) -> u64 {
    if uris.is_empty() {
        return 0;
    }
    let mut out = str_bytes(URIS_KEY) + container_header(uris.len() as u64);
    for uri in uris {
        out = out.saturating_add(str_bytes(uri.len() as u64));
    }
    out
}

// --- field name byte lengths (the canonical encoder keys records by text) ------
const VKEY: u64 = 1; // "v"
const ITEMS_KEY: u64 = 5; // "items"
const MERKLE_KEY: u64 = 6; // "merkle"
const SUPERSEDES_KEY: u64 = 10; // "supersedes"
const SIGS_KEY: u64 = 4; // "sigs"
const HASHES_KEY: u64 = 6; // "hashes"
const URIS_KEY: u64 = 4; // "uris"
const ENC_KEY: u64 = 3; // "enc"
const ALG_KEY: u64 = 3; // "alg"
const ROOT_KEY: u64 = 4; // "root"
const LEAF_COUNT_KEY: u64 = 10; // "leaf_count"
const SCHEME_KEY: u64 = 6; // "scheme"
const AEAD_KEY: u64 = 4; // "aead"
const NONCE_KEY: u64 = 5; // "nonce"
const KEM_KEY: u64 = 3; // "kem"
const SLOTS_KEY: u64 = 5; // "slots"
const SLOTS_MAC_KEY: u64 = 9; // "slots_mac"
const EPK_KEY: u64 = 3; // "epk"
const KEM_CT_KEY: u64 = 6; // "kem_ct"
const WRAP_KEY: u64 = 4; // "wrap"
const COSE_SIGN1_KEY: u64 = 10; // "cose_sign1"
const PASSPHRASE_KEY: u64 = 10; // "passphrase"
const SALT_KEY: u64 = 4; // "salt"
const PARAMS_KEY: u64 = 6; // "params"
const PARAM_NAME_KEY: u64 = 1; // "m" / "t" / "p"

/// A content-hash digest is 32 bytes for every algorithm the estimator supports
/// (`sha2-256`, `blake2b-256`).
const DIGEST_BYTES: u64 = 32;
/// The longest AEAD identifier (`chacha20-poly1305-stream64k`, 27 bytes); charged
/// for any envelope so the bound holds regardless of the exact id.
const AEAD_ID_BYTES: u64 = 27;
/// The longest KEM identifier (`mlkem768x25519`, 14 bytes).
const KEM_ID_BYTES: u64 = 14;
/// The sole passphrase-KDF identifier (`argon2id`, 8 bytes).
const PASSPHRASE_ALG_ID_BYTES: u64 = 8;
/// The exact byte length of a detached **path-1** COSE_Sign1, which is fully
/// fixed-shape: a 4-element array (`0x84`) of the 38-byte protected header
/// (`{1: -8, 4: <32-byte kid>}`, encoded as a 40-byte byte string), an empty
/// unprotected header (`0xa0`), a null detached payload (`0xf6`), and the 64-byte
/// Ed25519 signature (encoded as a 66-byte byte string): `1 + 40 + 1 + 1 + 66`.
///
/// Exposed crate-wide so a build-and-measure quote path (e.g. the passphrase
/// sealed helper) can charge a signed record its exact `sigs[0]` width from a
/// single source of truth.
pub(crate) const COSE_SIGN1_PATH1_BYTES: u64 = 109;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cbor::encode_canonical_cbor;
    use crate::poe_standard::{
        EncScheme1, EncryptionEnvelope, ItemEntry, MerkleCommit, PassphraseBlock, PoeRecord, Slot,
    };
    use crate::sealed_poe::{ecies_sealed_poe_wrap, SealedPoeOutput, SealedSlots, WrapArgs};
    use crate::seed_derive::{derive_mlkem768x25519_keypair, derive_x25519_keypair};
    use std::collections::BTreeMap;

    /// A single-item record shape (the common case: one content unit).
    fn single_item_shape(
        hash_algs: Vec<String>,
        uris: Vec<String>,
        enc: Option<EncShape>,
        signed: bool,
        supersedes: bool,
    ) -> RecordShape {
        RecordShape {
            items: vec![ItemShape {
                hash_algs,
                uris,
                enc,
            }],
            signed,
            supersedes,
            merkle: None,
        }
    }

    /// A well-formed Arweave transaction URI, for the records that go through
    /// the signing path, which refuses an invalid record.
    #[cfg(feature = "client")]
    const VALID_URI: &str = "ar://0123456789abcdefghijklmnopqrstuvwxyzABCDEFG";

    /// Build a real signed COSE_Sign1 `sigs[0]` from a seed so the estimate is
    /// compared against an actually-signed record.
    #[cfg(feature = "client")]
    fn sign_record(record: &mut PoeRecord, seed: &[u8; 32]) {
        use crate::client::off_host_sign::{assemble_cose_sign1, prepare_sig_structure};
        use crate::client::Signer;
        use crate::poe_standard::EncodeRecordOptions;
        let options = EncodeRecordOptions::default();
        let signer = crate::seed_derive::signer_from_seed(seed).unwrap();
        let pubkey = signer.signer_pubkey();
        let prepared = prepare_sig_structure(record, &pubkey, &options).unwrap();
        let sig = signer.sign(&prepared.sig_structure_bytes).unwrap();
        let assembled = assemble_cose_sign1(record, &pubkey, &sig, &options).unwrap();
        record.sigs = Some(vec![assembled.sig_entry]);
    }

    /// The size of a record as the canonical encoder writes it. The records
    /// here are sized, not published: their digests and URIs are placeholders
    /// that the record encoder would refuse.
    fn encoded_len(record: &PoeRecord) -> u64 {
        encode_canonical_cbor(&record.to_cbor()).unwrap().len() as u64
    }

    /// Seal a plaintext to `recipients`. The size of an envelope does not
    /// depend on the hashes it is bound to, so the records keep their
    /// placeholder digests.
    fn seal_for_size(recipients: &[Vec<u8>], kem: SealedKem) -> SealedPoeOutput {
        let plaintext = b"estimate-bound plaintext";
        let hashes: BTreeMap<String, Vec<u8>> = [(
            "sha2-256".to_string(),
            crate::hash::sha256(plaintext).to_vec(),
        )]
        .into();
        ecies_sealed_poe_wrap(WrapArgs {
            plaintext,
            hashes: &hashes,
            recipient_public_keys: recipients,
            kem,
        })
        .unwrap()
    }

    fn envelope_from_sealed(env: &crate::sealed_poe::SealedEnvelope) -> EncryptionEnvelope {
        let slots = match &env.slots {
            SealedSlots::X25519(slots) => slots
                .iter()
                .map(|s| Slot {
                    epk: Some(s.epk.clone()),
                    kem_ct: None,
                    wrap: Some(s.wrap.clone()),
                })
                .collect(),
            SealedSlots::Mlkem768X25519(slots) => slots
                .iter()
                .map(|s| Slot {
                    epk: None,
                    kem_ct: Some(s.kem_ct.clone()),
                    wrap: Some(s.wrap.clone()),
                })
                .collect(),
        };
        EncryptionEnvelope::Scheme1(EncScheme1 {
            scheme: u64::try_from(env.scheme).unwrap(),
            aead: env.aead.clone(),
            nonce: env.nonce.clone(),
            kem: Some(env.kem.clone()),
            slots: Some(slots),
            slots_mac: Some(env.slots_mac.clone()),
            passphrase: None,
        })
    }

    /// The core property: the estimate is `≥` the real encoded size.
    fn assert_upper_bound(shape: &RecordShape, record: &PoeRecord) {
        let actual = encoded_len(record);
        let estimate = shape.estimate_record_bytes();
        assert!(
            estimate >= actual,
            "estimate {estimate} must be >= actual {actual} for {shape:?}"
        );
    }

    /// The tightness property: the estimate is an upper bound that exceeds the real
    /// size by at most `slack` bytes. With exact per-component CBOR widths the only
    /// gap is the fixed safety margin plus a few bytes of fixed-id slack
    /// (AEAD/KEM identifier maxima, the path-1 COSE maximum), so a record whose real
    /// CBOR sits just under [`MAX_RECORD_BYTES`] is not falsely rejected.
    fn assert_tight(shape: &RecordShape, record: &PoeRecord, slack: u64) {
        let actual = encoded_len(record);
        let estimate = shape.estimate_record_bytes();
        assert!(
            estimate >= actual,
            "estimate {estimate} must be >= actual {actual} for {shape:?}"
        );
        assert!(
            estimate - actual <= slack,
            "estimate {estimate} over-charges actual {actual} by {} (> slack {slack}) for {shape:?}",
            estimate - actual
        );
    }

    #[test]
    fn hash_only_single_alg_is_bounded() {
        let shape = single_item_shape(vec!["sha2-256".to_string()], vec![], None, false, false);
        let record = PoeRecord {
            v: 1,
            items: Some(vec![ItemEntry {
                hashes: vec![("sha2-256".to_string(), vec![0xab; 32])],
                uris: None,
                enc: None,
            }]),
            ..PoeRecord::default()
        };
        assert_upper_bound(&shape, &record);
    }

    #[cfg(feature = "client")]
    #[test]
    fn hash_only_dual_alg_signed_supersedes_is_bounded() {
        let seed = [0x11u8; 32];
        let shape = single_item_shape(
            vec!["sha2-256".to_string(), "blake2b-256".to_string()],
            vec![],
            None,
            true,
            true,
        );
        let mut record = PoeRecord {
            v: 1,
            items: Some(vec![ItemEntry {
                hashes: vec![
                    ("sha2-256".to_string(), vec![0xab; 32]),
                    ("blake2b-256".to_string(), vec![0xcd; 32]),
                ],
                uris: None,
                enc: None,
            }]),
            supersedes: Some(vec![0x22; 32]),
            ..PoeRecord::default()
        };
        sign_record(&mut record, &seed);
        assert_upper_bound(&shape, &record);
    }

    #[test]
    fn public_with_content_uri_is_bounded() {
        let uri = "ar://0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLM".to_string();
        let shape = single_item_shape(
            vec!["sha2-256".to_string(), "blake2b-256".to_string()],
            vec![uri.clone()],
            None,
            false,
            false,
        );
        let record = PoeRecord {
            v: 1,
            items: Some(vec![ItemEntry {
                hashes: vec![
                    ("sha2-256".to_string(), vec![0xab; 32]),
                    ("blake2b-256".to_string(), vec![0xcd; 32]),
                ],
                uris: Some(vec![uri]),
                enc: None,
            }]),
            ..PoeRecord::default()
        };
        assert_upper_bound(&shape, &record);
    }

    /// A multi-item public record (N file items, each with its own hashes + URI)
    /// is bounded: the estimator sums every item.
    #[test]
    fn multi_item_public_record_is_bounded() {
        let mut items = Vec::new();
        let mut shapes = Vec::new();
        for i in 0u8..4 {
            let uri = format!("ar://item-{i}-0123456789abcdefghijklmnopqrstuvwxyzAB");
            shapes.push(ItemShape {
                hash_algs: vec!["sha2-256".to_string(), "blake2b-256".to_string()],
                uris: vec![uri.clone()],
                enc: None,
            });
            items.push(ItemEntry {
                hashes: vec![
                    ("sha2-256".to_string(), vec![i; 32]),
                    ("blake2b-256".to_string(), vec![i.wrapping_add(1); 32]),
                ],
                uris: Some(vec![uri]),
                enc: None,
            });
        }
        let shape = RecordShape {
            items: shapes,
            signed: false,
            supersedes: false,
            merkle: None,
        };
        let record = PoeRecord {
            v: 1,
            items: Some(items),
            ..PoeRecord::default()
        };
        assert_upper_bound(&shape, &record);
    }

    /// A record carrying BOTH items[] AND merkle[] (the additive, combinable
    /// shape) is bounded — the estimator charges both top-level peers and the
    /// 2-or-3 top-level key count.
    #[test]
    fn items_plus_merkle_combined_record_is_bounded() {
        use crate::merkle::{merkle_root, MERKLE_ALG_ID};
        let item_uri = "ar://content-item-uri-0123456789abcdefghijklmnop".to_string();
        let leaves_uri = "ar://leaves-list-uri-0123456789abcdefghijklmnopq".to_string();
        let leaves: Vec<[u8; 32]> = (0u8..3).map(|i| [i; 32]).collect();
        let root = merkle_root(&leaves).unwrap();
        let shape = RecordShape {
            items: vec![ItemShape {
                hash_algs: vec!["sha2-256".to_string(), "blake2b-256".to_string()],
                uris: vec![item_uri.clone()],
                enc: None,
            }],
            signed: false,
            supersedes: false,
            merkle: Some(MerkleShape {
                alg: MERKLE_ALG_ID.to_string(),
                uris: vec![leaves_uri.clone()],
            }),
        };
        let record = PoeRecord {
            v: 1,
            items: Some(vec![ItemEntry {
                hashes: vec![
                    ("sha2-256".to_string(), vec![0xab; 32]),
                    ("blake2b-256".to_string(), vec![0xcd; 32]),
                ],
                uris: Some(vec![item_uri]),
                enc: None,
            }]),
            merkle: Some(vec![MerkleCommit {
                alg: MERKLE_ALG_ID.to_string(),
                root: root.to_vec(),
                leaf_count: leaves.len() as u64,
                uris: Some(vec![leaves_uri]),
            }]),
            ..PoeRecord::default()
        };
        assert_upper_bound(&shape, &record);
    }

    #[test]
    fn sealed_x25519_many_recipients_is_bounded() {
        let recipients: Vec<Vec<u8>> = (0u8..5)
            .map(|i| derive_x25519_keypair(&[i; 32]).unwrap().public_key.to_vec())
            .collect();
        let uri = "ar://sealed-ciphertext-tx-id-000000000000000000000000000".to_string();
        let hashes: BTreeMap<String, Vec<u8>> = [("sha2-256".to_string(), vec![0x07; 32])].into();
        let sealed = seal_for_size(&recipients, SealedKem::X25519);
        let shape = single_item_shape(
            vec!["sha2-256".to_string()],
            vec![uri.clone()],
            Some(EncShape::Kem {
                kem: SealedKem::X25519,
                recipient_count: recipients.len() as u64,
            }),
            false,
            false,
        );
        let record = PoeRecord {
            v: 1,
            items: Some(vec![ItemEntry {
                hashes: hashes.into_iter().collect(),
                uris: Some(vec![uri]),
                enc: Some(envelope_from_sealed(&sealed.envelope)),
            }]),
            ..PoeRecord::default()
        };
        assert_upper_bound(&shape, &record);
    }

    #[cfg(feature = "client")]
    #[test]
    fn sealed_xwing_signed_is_bounded() {
        let seed = [0x33u8; 32];
        let recipients: Vec<Vec<u8>> = (0u8..3)
            .map(|i| {
                derive_mlkem768x25519_keypair(&[i; 32])
                    .unwrap()
                    .public_key
                    .to_vec()
            })
            .collect();
        let uri = VALID_URI.to_string();
        let hashes: BTreeMap<String, Vec<u8>> = [("sha2-256".to_string(), vec![0x09; 32])].into();
        let sealed = seal_for_size(&recipients, SealedKem::Mlkem768X25519);
        let shape = single_item_shape(
            vec!["sha2-256".to_string()],
            vec![uri.clone()],
            Some(EncShape::Kem {
                kem: SealedKem::Mlkem768X25519,
                recipient_count: recipients.len() as u64,
            }),
            true,
            false,
        );
        let mut record = PoeRecord {
            v: 1,
            items: Some(vec![ItemEntry {
                hashes: hashes.into_iter().collect(),
                uris: Some(vec![uri]),
                enc: Some(envelope_from_sealed(&sealed.envelope)),
            }]),
            ..PoeRecord::default()
        };
        sign_record(&mut record, &seed);
        assert_upper_bound(&shape, &record);
    }

    #[test]
    fn cbor_header_len_matches_canonical_widths() {
        // The exact canonical-CBOR argument-header widths at each boundary.
        assert_eq!(cbor_header_len(0), 1);
        assert_eq!(cbor_header_len(23), 1);
        assert_eq!(cbor_header_len(24), 2);
        assert_eq!(cbor_header_len(0xFF), 2);
        assert_eq!(cbor_header_len(0x100), 3);
        assert_eq!(cbor_header_len(0xFFFF), 3);
        assert_eq!(cbor_header_len(0x1_0000), 5);
        assert_eq!(cbor_header_len(0xFFFF_FFFF), 5);
        assert_eq!(cbor_header_len(0x1_0000_0000), 9);
        assert_eq!(cbor_header_len(u64::MAX), 9);
    }

    /// The path-1 COSE_Sign1 the estimator charges is exactly the size a real
    /// detached path-1 signature encodes to — the fixed-shape constant must track
    /// the SDK's encoder so a signed record's `sigs` charge stays exact.
    #[cfg(feature = "client")]
    #[test]
    fn path1_cose_sign1_constant_matches_real_encoding() {
        use crate::client::off_host_sign::{assemble_cose_sign1, prepare_sig_structure};
        use crate::client::Signer;
        let seed = [0x44u8; 32];
        let mut record = PoeRecord {
            v: 1,
            items: Some(vec![ItemEntry {
                hashes: vec![("sha2-256".to_string(), vec![0xab; 32])],
                uris: None,
                enc: None,
            }]),
            ..PoeRecord::default()
        };
        let options = crate::poe_standard::EncodeRecordOptions::default();
        let signer = crate::seed_derive::signer_from_seed(&seed).unwrap();
        let pubkey = signer.signer_pubkey();
        let prepared = prepare_sig_structure(&record, &pubkey, &options).unwrap();
        let sig = signer.sign(&prepared.sig_structure_bytes).unwrap();
        let assembled = assemble_cose_sign1(&record, &pubkey, &sig, &options).unwrap();
        assert_eq!(
            assembled.cose_sign1_bytes.len() as u64,
            COSE_SIGN1_PATH1_BYTES,
            "the path-1 COSE_Sign1 constant must equal the real encoded length"
        );
        record.sigs = Some(vec![assembled.sig_entry]);
        // And the record carrying it must still be a true upper bound.
        let shape = single_item_shape(vec!["sha2-256".to_string()], vec![], None, true, false);
        assert_upper_bound(&shape, &record);
    }

    /// The estimator stays tight near the ceiling: a record close to a gateway's
    /// limit must not be over-charged by more than a few bytes, or a valid record
    /// would be falsely rejected pre-quote. The X-Wing-signed shape exercises the
    /// widest per-slot path; the over-charge must be small.
    #[cfg(feature = "client")]
    #[test]
    fn estimate_is_tight_for_sealed_xwing_signed() {
        let seed = [0x33u8; 32];
        let recipients: Vec<Vec<u8>> = (0u8..3)
            .map(|i| {
                derive_mlkem768x25519_keypair(&[i; 32])
                    .unwrap()
                    .public_key
                    .to_vec()
            })
            .collect();
        let uri = VALID_URI.to_string();
        let hashes: BTreeMap<String, Vec<u8>> = [("sha2-256".to_string(), vec![0x09; 32])].into();
        let sealed = seal_for_size(&recipients, SealedKem::Mlkem768X25519);
        let shape = single_item_shape(
            vec!["sha2-256".to_string()],
            vec![uri.clone()],
            Some(EncShape::Kem {
                kem: SealedKem::Mlkem768X25519,
                recipient_count: recipients.len() as u64,
            }),
            true,
            false,
        );
        let mut record = PoeRecord {
            v: 1,
            items: Some(vec![ItemEntry {
                hashes: hashes.into_iter().collect(),
                uris: Some(vec![uri]),
                enc: Some(envelope_from_sealed(&sealed.envelope)),
            }]),
            ..PoeRecord::default()
        };
        sign_record(&mut record, &seed);
        // The exact-width estimator's only slack is the fixed margin + the fixed-id
        // maxima (AEAD/KEM ids), which together stay well under 64 bytes.
        assert_tight(&shape, &record, 64);
    }

    /// A many-X-Wing-recipient record whose real CBOR sits **just under** the
    /// 14,000-byte pre-quote ceiling must NOT be rejected by the estimate. A
    /// slack estimator (max-width headers, a large signature reserve, per-slot
    /// padding) could push such a record's estimate over the ceiling and falsely
    /// reject it; this pins the property that the estimate of a sub-ceiling
    /// record stays under [`MAX_RECORD_BYTES`].
    #[cfg(feature = "client")]
    #[test]
    fn realistic_many_xwing_record_under_ceiling_is_not_rejected() {
        // Each X-Wing slot is ≈ 1185 bytes encoded; 11 slots + the base record sit
        // just under 14_000. Confirm the real encoding is sub-ceiling, then confirm
        // the estimate is too.
        let recipient_count = 11u64;
        let recipients: Vec<Vec<u8>> = (0..recipient_count)
            .map(|i| {
                derive_mlkem768x25519_keypair(&[i as u8; 32])
                    .unwrap()
                    .public_key
                    .to_vec()
            })
            .collect();
        let uri = VALID_URI.to_string();
        let hashes: BTreeMap<String, Vec<u8>> = [("sha2-256".to_string(), vec![0x09; 32])].into();
        let sealed = seal_for_size(&recipients, SealedKem::Mlkem768X25519);
        let shape = single_item_shape(
            vec!["sha2-256".to_string()],
            vec![uri.clone()],
            Some(EncShape::Kem {
                kem: SealedKem::Mlkem768X25519,
                recipient_count,
            }),
            true,
            false,
        );
        let mut record = PoeRecord {
            v: 1,
            items: Some(vec![ItemEntry {
                hashes: hashes.into_iter().collect(),
                uris: Some(vec![uri]),
                enc: Some(envelope_from_sealed(&sealed.envelope)),
            }]),
            ..PoeRecord::default()
        };
        sign_record(&mut record, &[0x5au8; 32]);
        let actual = encoded_len(&record);
        // Precondition: the real record is genuinely sub-ceiling (otherwise the
        // test would be vacuous).
        assert!(
            actual < MAX_RECORD_BYTES,
            "test setup: actual {actual} must be under the {MAX_RECORD_BYTES} ceiling"
        );
        assert!(
            actual > MAX_RECORD_BYTES - 1500,
            "test setup: actual {actual} should sit just under the ceiling to be meaningful"
        );
        let estimate = shape.estimate_record_bytes();
        // The estimate is a true upper bound...
        assert!(estimate >= actual, "estimate {estimate} >= actual {actual}");
        // ...and crucially does NOT exceed the ceiling, so the record is not falsely
        // rejected pre-quote.
        assert!(
            estimate <= MAX_RECORD_BYTES,
            "a sub-ceiling record (actual {actual}) must not be rejected by the estimate {estimate}"
        );
    }

    #[test]
    fn merkle_record_is_bounded() {
        use crate::merkle::{merkle_root, MERKLE_ALG_ID};
        let leaves: Vec<[u8; 32]> = (0u8..4).map(|i| [i; 32]).collect();
        let root = merkle_root(&leaves).unwrap();
        let uri = "ar://leaves-list-tx".to_string();
        let shape = RecordShape {
            items: vec![],
            signed: false,
            supersedes: false,
            merkle: Some(MerkleShape {
                alg: MERKLE_ALG_ID.to_string(),
                uris: vec![uri.clone()],
            }),
        };
        let record = PoeRecord {
            v: 1,
            merkle: Some(vec![MerkleCommit {
                alg: MERKLE_ALG_ID.to_string(),
                root: root.to_vec(),
                leaf_count: leaves.len() as u64,
                uris: Some(vec![uri]),
            }]),
            ..PoeRecord::default()
        };
        assert_upper_bound(&shape, &record);
    }

    /// An absurd recipient count must never panic (debug overflow) or wrap into
    /// an under-estimate (release wrap would violate the upper-bound contract):
    /// the accumulation saturates, so the estimate clamps high and the shape is
    /// rejected by any ceiling check.
    #[test]
    fn absurd_recipient_count_saturates_instead_of_overflowing() {
        for count in [u64::from(u32::MAX), u64::MAX] {
            let shape = RecordShape {
                items: vec![ItemShape {
                    hash_algs: vec!["sha2-256".to_string()],
                    uris: vec![],
                    enc: Some(EncShape::Kem {
                        kem: SealedKem::Mlkem768X25519,
                        recipient_count: count,
                    }),
                }],
                signed: true,
                supersedes: false,
                merkle: None,
            };
            let estimate = shape.estimate_record_bytes();
            assert!(
                estimate > MAX_RECORD_BYTES,
                "a {count}-recipient shape must clamp above the ceiling, got {estimate}"
            );
        }
    }

    /// Cross-SDK parity: the estimator's exact output for six canonical shapes,
    /// pinned to the same literal byte counts the TypeScript and Python SDKs
    /// assert for the same shapes. A change to any per-component width breaks
    /// all three suites identically, so the estimators cannot drift apart.
    #[test]
    fn cross_sdk_parity_shapes_pin_exact_estimates() {
        // The shared 48-character URI fixture (`ar://` + a 43-character tx id).
        let uri = "ar://0123456789abcdefghijklmnopqrstuvwxyzABCDEFG".to_string();
        assert_eq!(uri.len(), 48);

        let item = |hash_algs: &[&str], uris: Vec<String>, enc: Option<EncShape>| ItemShape {
            hash_algs: hash_algs.iter().map(|s| (*s).to_string()).collect(),
            uris,
            enc,
        };

        // T1: single-alg hash-only, unsigned.
        let t1 = RecordShape {
            items: vec![item(&["sha2-256"], vec![], None)],
            signed: false,
            supersedes: false,
            merkle: None,
        };
        assert_eq!(t1.estimate_record_bytes(), 79);

        // T2: dual-alg hash-only, signed + supersedes.
        let t2 = RecordShape {
            items: vec![item(&["sha2-256", "blake2b-256"], vec![], None)],
            signed: true,
            supersedes: true,
            merkle: None,
        };
        assert_eq!(t2.estimate_record_bytes(), 299);

        // T3: dual-alg with one content URI, unsigned.
        let t3 = RecordShape {
            items: vec![item(&["sha2-256", "blake2b-256"], vec![uri.clone()], None)],
            signed: false,
            supersedes: false,
            merkle: None,
        };
        assert_eq!(t3.estimate_record_bytes(), 181);

        // T4: merkle-only with one leaves-list URI, signed.
        let t4 = RecordShape {
            items: vec![],
            signed: true,
            supersedes: false,
            merkle: Some(MerkleShape {
                alg: "rfc9162-sha256".to_string(),
                uris: vec![uri.clone()],
            }),
        };
        assert_eq!(t4.estimate_record_bytes(), 292);

        // T5: sealed X25519, two recipients, one URI, unsigned.
        let t5 = RecordShape {
            items: vec![item(
                &["sha2-256"],
                vec![uri.clone()],
                Some(EncShape::Kem {
                    kem: SealedKem::X25519,
                    recipient_count: 2,
                }),
            )],
            signed: false,
            supersedes: false,
            merkle: None,
        };
        assert_eq!(t5.estimate_record_bytes(), 472);

        // T6: sealed X-Wing, eleven recipients, one URI, signed — a shape near
        // the ceiling, which must also stay under it.
        let t6 = RecordShape {
            items: vec![item(
                &["sha2-256"],
                vec![uri.clone()],
                Some(EncShape::Kem {
                    kem: SealedKem::Mlkem768X25519,
                    recipient_count: 11,
                }),
            )],
            signed: true,
            supersedes: false,
            merkle: None,
        };
        assert_eq!(t6.estimate_record_bytes(), 13_459);
        assert!(t6.estimate_record_bytes() <= MAX_RECORD_BYTES);

        // T7: passphrase-sealed, dual-alg, one URI, signed — the canonical
        // passphrase envelope charge.
        let t7 = RecordShape {
            items: vec![item(
                &["sha2-256", "blake2b-256"],
                vec![uri],
                Some(EncShape::Passphrase),
            )],
            signed: true,
            supersedes: false,
            merkle: None,
        };
        assert_eq!(t7.estimate_record_bytes(), 457);
    }

    /// The full measured `sigs[]` contribution to a real record: a signed
    /// record's encoding minus the identical unsigned record's. The 109-byte
    /// constant is the bare `cose_sign1` byte string only; the `"sigs"` key,
    /// the one-entry array, the entry map, and the value's own length prefix
    /// are charged separately by the estimator, and together the component
    /// measures exactly 129 bytes — pinning that the wrapping is charged once,
    /// never folded into the constant (which would double-count it).
    #[cfg(feature = "client")]
    #[test]
    fn sigs_component_charge_matches_the_measured_encoded_delta() {
        let unsigned = PoeRecord {
            v: 1,
            items: Some(vec![ItemEntry {
                hashes: vec![("sha2-256".to_string(), vec![0xab; 32])],
                uris: None,
                enc: None,
            }]),
            ..PoeRecord::default()
        };
        let mut signed = unsigned.clone();
        sign_record(&mut signed, &[0x44u8; 32]);

        let unsigned_len = encoded_len(&unsigned);
        let signed_len = encoded_len(&signed);
        let measured_sigs_component = signed_len - unsigned_len;

        // The estimator's charge for the same component: the `"sigs"` key, the
        // one-entry array header, the entry itself, plus any top-level map
        // header growth (zero here — 2 vs 3 keys both encode in one byte).
        let shape = single_item_shape(vec!["sha2-256".to_string()], vec![], None, true, false);
        let charged_sigs_component = str_bytes(SIGS_KEY)
            + container_header(1)
            + shape.sig_entry_bytes()
            + (container_header(3) - container_header(2));

        assert_eq!(measured_sigs_component, 129);
        assert_eq!(
            charged_sigs_component, measured_sigs_component,
            "the estimator's sigs charge must equal the measured encoded delta"
        );
    }

    /// A signed Merkle record with one `ar://` leaves-list URI (the shape the
    /// high-level merkle publish helper produces): the estimate must bound the
    /// real encoding and stay tight — the only slack is the fixed safety margin
    /// plus the max-width `leaf_count` charge.
    #[cfg(feature = "client")]
    #[test]
    fn signed_merkle_with_uri_is_a_tight_upper_bound() {
        use crate::merkle::{merkle_root, MERKLE_ALG_ID};
        // A 48-character URI: the `ar://` scheme + a 43-character Arweave tx id.
        let uri = format!("ar://{}", "M".repeat(43));
        assert_eq!(uri.len(), 48);
        let leaves: Vec<[u8; 32]> = (0u8..5).map(|i| [i; 32]).collect();
        let root = merkle_root(&leaves).unwrap();
        let shape = RecordShape {
            items: vec![],
            signed: true,
            supersedes: false,
            merkle: Some(MerkleShape {
                alg: MERKLE_ALG_ID.to_string(),
                uris: vec![uri.clone()],
            }),
        };
        let mut record = PoeRecord {
            v: 1,
            merkle: Some(vec![MerkleCommit {
                alg: MERKLE_ALG_ID.to_string(),
                root: root.to_vec(),
                leaf_count: leaves.len() as u64,
                uris: Some(vec![uri]),
            }]),
            ..PoeRecord::default()
        };
        sign_record(&mut record, &[0x21u8; 32]);
        assert_tight(&shape, &record, 64);
    }

    /// Build a real scheme-1 passphrase envelope (4 keys, no slots) with the
    /// given salt and Argon2id parameters, exactly as the passphrase publish
    /// path lowers it into the record.
    fn passphrase_envelope(salt: Vec<u8>, m: u64, t: u64, p: u64) -> EncryptionEnvelope {
        use crate::sealed_poe::AEAD_CHACHA20_POLY1305_STREAM64K;
        EncryptionEnvelope::Scheme1(EncScheme1 {
            scheme: 1,
            aead: AEAD_CHACHA20_POLY1305_STREAM64K.to_string(),
            nonce: vec![0x66; 24],
            kem: None,
            slots: None,
            slots_mac: None,
            passphrase: Some(PassphraseBlock {
                alg: "argon2id".to_string(),
                salt,
                params: vec![
                    ("m".to_string(), m),
                    ("t".to_string(), t),
                    ("p".to_string(), p),
                ],
            }),
        })
    }

    /// A signed passphrase-sealed record at the canonical producer shape
    /// (16-byte salt, registry-floor parameters): the estimate must bound the
    /// real encoding and stay tight — the only slack is the fixed safety
    /// margin.
    #[cfg(feature = "client")]
    #[test]
    fn sealed_passphrase_signed_is_a_tight_upper_bound() {
        let uri = VALID_URI.to_string();
        let shape = single_item_shape(
            vec!["sha2-256".to_string(), "blake2b-256".to_string()],
            vec![uri.clone()],
            Some(EncShape::Passphrase),
            true,
            false,
        );
        let mut record = PoeRecord {
            v: 1,
            items: Some(vec![ItemEntry {
                hashes: vec![
                    ("sha2-256".to_string(), vec![0xab; 32]),
                    ("blake2b-256".to_string(), vec![0xcd; 32]),
                ],
                uris: Some(vec![uri]),
                enc: Some(passphrase_envelope(vec![0x55; 16], 65536, 3, 1)),
            }]),
            ..PoeRecord::default()
        };
        sign_record(&mut record, &[0x2cu8; 32]);
        assert_tight(&shape, &record, 64);
    }

    /// The passphrase charge stays an upper bound across the whole in-contract
    /// parameter region: `m` anywhere in the u32 wire range (its floor already
    /// charges the 4-byte-extension width) and `t` / `p` up to CBOR's one-byte
    /// immediate maximum of 23.
    #[test]
    fn passphrase_charge_covers_the_in_contract_parameter_region() {
        let shape = single_item_shape(
            vec!["sha2-256".to_string()],
            vec![],
            Some(EncShape::Passphrase),
            false,
            false,
        );
        for (m, t, p) in [
            (65536u64, 3u64, 1u64),
            (u64::from(u32::MAX), 3, 1),
            (65536, 23, 23),
            (u64::from(u32::MAX), 23, 23),
        ] {
            let record = PoeRecord {
                v: 1,
                items: Some(vec![ItemEntry {
                    hashes: vec![("sha2-256".to_string(), vec![0xab; 32])],
                    uris: None,
                    enc: Some(passphrase_envelope(vec![0x55; 16], m, t, p)),
                }]),
                ..PoeRecord::default()
            };
            let actual = encoded_len(&record);
            let estimate = shape.estimate_record_bytes();
            assert!(
                estimate >= actual,
                "m={m} t={t} p={p}: estimate {estimate} must be >= actual {actual}"
            );
        }
    }
}
