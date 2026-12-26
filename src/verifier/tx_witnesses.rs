//! Transaction-level decode for the Label 309 verifier.
//!
//! This module surfaces the Cardano TRANSACTION that carried a PoE record: which
//! wallet vkey(s) signed it, the fee, the outputs, and the co-published metadata
//! labels. It answers "who authorised and paid for this anchoring" — distinct
//! from the record-level COSE authorship signatures handled in [`super::signatures`].
//!
//! Unlike label-309 extraction, this decode is purely INFORMATIONAL: it is not
//! fed back into the structural validator, so it is not subject to the
//! canonical-CBOR byte-faithfulness concern that forces the cbor-walker to slice
//! rather than decode. It slices all the same: only the fields reported here are
//! read, so nothing else a transaction holds, however deep or unusual, can hide
//! them. The slices are byte-faithful —
//! [`decode_tx_witnesses`] verifies each signature against `blake2b256(tx_body)`,
//! which only equals the on-chain transaction hash when the body bytes are
//! exactly as produced.

use std::collections::BTreeMap;
use std::ops::Range;

use crate::cbor::{decode_cbor_permissive, PermissiveValue};
use crate::cose::ed25519_verify;
use crate::hash::blake2b256;
use crate::recipient::bech32_encode_no_limit;
use crate::verifier::cbor_walker::{
    ensure_single_item, item_spans, map_entries, read_head, CarriageError, CborHead,
};

// `CardanoNetwork` governs the address bech32 encoding (the `_test` HRP suffix).
use crate::verifier::types::{CardanoNetwork, VerifyTxOutput, VerifyTxSummary, VerifyTxWitness};

const ED25519_PUBLIC_KEY_LENGTH: usize = 32;
const ED25519_SIGNATURE_LENGTH: usize = 64;

// Conway-era transaction body map keys (integer keys).
const BODY_KEY_INPUTS: u64 = 0;
pub(super) const BODY_KEY_OUTPUTS: u64 = 1;
const BODY_KEY_FEE: u64 = 2;
pub(super) const BODY_KEY_INVALID_HEREAFTER: u64 = 3; // ttl
pub(super) const BODY_KEY_INVALID_BEFORE: u64 = 8; // validity_interval_start
const BODY_KEY_REQUIRED_SIGNERS: u64 = 14;
pub(super) const BODY_KEY_NETWORK_ID: u64 = 15;

// Witness-set map keys. Key 0 is the vkey witness set; every other key (native
// scripts, bootstrap witnesses, Plutus v1/v2/v3) is counted as a "script/other"
// witness without being deep-decoded.
const WITNESS_KEY_VKEY: u64 = 0;
const WITNESS_KEY_REDEEMERS: u64 = 5;

/// The CBOR tag that marks an array as a mathematical set.
const CARDANO_SET_TAG: u64 = 258;

/// Compute the 28-byte BLAKE2b-224 key hash of a vkey.
fn blake2b224(data: &[u8]) -> [u8; 28] {
    use blake2::digest::consts::U28;
    use blake2::digest::Digest;
    use blake2::Blake2b;
    Blake2b::<U28>::digest(data).into()
}

/// The values of a map's unsigned-integer keys.
pub(super) type Fields = BTreeMap<u64, Range<usize>>;

pub(super) fn uint_keyed_fields(bytes: &[u8], head: &CborHead) -> Result<Fields, CarriageError> {
    Ok(map_entries(bytes, head)?
        .into_iter()
        .filter(|entry| entry.key.mt == 0)
        .map(|entry| (entry.key.value_u64, entry.value))
        .collect())
}

/// The witness set's fields; none when the bytes are not a CBOR map.
fn witness_set_fields(witness_set_bytes: &[u8]) -> Result<Fields, CarriageError> {
    ensure_single_item(witness_set_bytes)?;
    let head = read_head(witness_set_bytes, 0)?;
    if head.mt != 5 {
        return Ok(Fields::new());
    }
    uint_keyed_fields(witness_set_bytes, &head)
}

/// The elements of the array in `span`, none for any other value.
pub(super) fn array_elements(
    bytes: &[u8],
    span: Option<&Range<usize>>,
) -> Result<Vec<Range<usize>>, CarriageError> {
    let Some(span) = span else {
        return Ok(Vec::new());
    };
    let head = read_head(bytes, span.start)?;
    if head.mt != 4 {
        return Ok(Vec::new());
    }
    item_spans(bytes, &head)
}

/// The elements of the set in `span`, none for any other value.
///
/// Since Conway a set may be a tagged array instead of a bare one; both carry the
/// same elements.
fn set_elements(
    bytes: &[u8],
    span: Option<&Range<usize>>,
) -> Result<Vec<Range<usize>>, CarriageError> {
    let Some(span) = span else {
        return Ok(Vec::new());
    };
    let head = read_head(bytes, span.start)?;
    if head.mt == 6 && head.value_u64 == CARDANO_SET_TAG {
        return array_elements(bytes, Some(&(head.payload_start..span.end)));
    }
    array_elements(bytes, Some(span))
}

/// The byte string in `span`, or `None` when another type is there.
pub(super) fn byte_string(bytes: &[u8], span: Option<&Range<usize>>) -> Option<Vec<u8>> {
    let span = span?;
    if read_head(bytes, span.start).ok()?.mt != 2 {
        return None;
    }
    // Decoded rather than sliced: a byte string may be split into chunks.
    match decode_cbor_permissive(&bytes[span.clone()]) {
        Ok(PermissiveValue::Bytes(b)) => Some(b),
        _ => None,
    }
}

/// The unsigned integer in `span`, or `None` when another type is there.
pub(super) fn uint(bytes: &[u8], span: Option<&Range<usize>>) -> Option<u64> {
    let head = read_head(bytes, span?.start).ok()?;
    (head.mt == 0).then_some(head.value_u64)
}

/// Decode the vkey witnesses of a transaction and verify each signature against
/// the transaction body.
///
/// Each Cardano vkey witness is `[vkey(32B), signature(64B)]`; the signed message
/// is `blake2b256(tx_body)` (the transaction hash). A witness whose signature is
/// malformed or does not verify is reported with `signature_valid: false` rather
/// than dropped — the caller surfaces it informationally and never fails the
/// record on it. A witness without a 32-byte vkey names nobody and is left out.
///
/// Returns an empty vector when the witness set is not a CBOR map.
///
/// # Errors
///
/// Returns [`TxSummaryError::Malformed`] when the witness set is not one
/// well-formed CBOR item.
pub fn decode_tx_witnesses(
    witness_set_bytes: &[u8],
    tx_body_bytes: &[u8],
) -> Result<Vec<VerifyTxWitness>, TxSummaryError> {
    let fields = witness_set_fields(witness_set_bytes)?;
    let vkey_witnesses = set_elements(witness_set_bytes, fields.get(&WITNESS_KEY_VKEY))?;
    let tx_hash = blake2b256(tx_body_bytes);

    let mut out: Vec<VerifyTxWitness> = Vec::new();
    for witness in vkey_witnesses {
        let pair = array_elements(witness_set_bytes, Some(&witness))?;
        let Some(vkey) = byte_string(witness_set_bytes, pair.first())
            .filter(|vkey| vkey.len() == ED25519_PUBLIC_KEY_LENGTH)
        else {
            continue;
        };
        let signature = byte_string(witness_set_bytes, pair.get(1))
            .filter(|signature| signature.len() == ED25519_SIGNATURE_LENGTH);
        // A structurally malformed witness (bad/absent signature) still describes
        // an attempted authorisation; surface the vkey and mark it invalid.
        let signature_valid =
            signature.is_some_and(|signature| ed25519_verify(&vkey, &tx_hash, &signature));
        out.push(VerifyTxWitness {
            vkey: crate::hex::encode(&vkey),
            key_hash: crate::hex::encode(&blake2b224(&vkey)),
            signature_valid,
        });
    }
    Ok(out)
}

/// Count the witness-set entries that are NOT vkey witnesses (native scripts,
/// bootstrap witnesses, Plutus v1/v2/v3), summed as a single count.
fn count_script_witnesses(witness_set_bytes: &[u8]) -> Result<u64, CarriageError> {
    let mut count = 0;
    for (key, value) in witness_set_fields(witness_set_bytes)? {
        if key == WITNESS_KEY_VKEY {
            continue;
        }
        count += if key == WITNESS_KEY_REDEEMERS {
            count_redeemers(witness_set_bytes, &value)?
        } else {
            set_elements(witness_set_bytes, Some(&value))?.len()
        };
    }
    Ok(count as u64)
}

/// Redeemers are a map or a plain array, never a tagged set.
fn count_redeemers(witness_set_bytes: &[u8], span: &Range<usize>) -> Result<usize, CarriageError> {
    let head = read_head(witness_set_bytes, span.start)?;
    Ok(if head.mt == 5 {
        map_entries(witness_set_bytes, &head)?.len()
    } else {
        array_elements(witness_set_bytes, Some(span))?.len()
    })
}

/// A transaction body or witness set could not be decoded.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TxSummaryError {
    /// The decode hit a non-conforming shape (non-map body, non-integer coin, …).
    #[error("MALFORMED_CBOR: {0}")]
    Malformed(String),
}

impl From<CarriageError> for TxSummaryError {
    fn from(error: CarriageError) -> Self {
        TxSummaryError::Malformed(error.message)
    }
}

/// Decode a transaction body into a JSON-safe summary: fee, input/output counts,
/// the output addresses + lovelace amounts, validity interval, required signer
/// key hashes, and network id.
///
/// Lovelace amounts are carried as DECIMAL STRINGS so they survive JSON
/// round-trips exactly (Cardano coin values can exceed `2^53`).
///
/// # Errors
///
/// Returns [`TxSummaryError::Malformed`] when the body is not a CBOR map, when an
/// output is neither an array nor a map, when an output address is not a byte
/// string, or when a coin value is not an integer.
pub fn decode_tx_summary(
    tx_body_bytes: &[u8],
    witness_set_bytes: &[u8],
    network: CardanoNetwork,
) -> Result<VerifyTxSummary, TxSummaryError> {
    ensure_single_item(tx_body_bytes)?;
    let head = read_head(tx_body_bytes, 0)?;
    if head.mt != 5 {
        return Err(TxSummaryError::Malformed(
            "tx body is not a CBOR map".to_string(),
        ));
    }
    let body = uint_keyed_fields(tx_body_bytes, &head)?;

    let mut outputs: Vec<VerifyTxOutput> = Vec::new();
    let mut total_output: u128 = 0;
    for output in array_elements(tx_body_bytes, body.get(&BODY_KEY_OUTPUTS))? {
        let (address_bytes, lovelace) = read_output(tx_body_bytes, &output)?;
        total_output = total_output.saturating_add(u128::from(lovelace));
        outputs.push(VerifyTxOutput {
            address: encode_cardano_address(&address_bytes, network)?,
            lovelace: lovelace.to_string(),
        });
    }

    let required_signers: Vec<String> =
        set_elements(tx_body_bytes, body.get(&BODY_KEY_REQUIRED_SIGNERS))?
            .iter()
            .filter_map(|signer| byte_string(tx_body_bytes, Some(signer)))
            .map(|signer| crate::hex::encode(&signer))
            .collect();

    Ok(VerifyTxSummary {
        fee_lovelace: coin(tx_body_bytes, body.get(&BODY_KEY_FEE))?.to_string(),
        input_count: set_elements(tx_body_bytes, body.get(&BODY_KEY_INPUTS))?.len() as u64,
        output_count: outputs.len() as u64,
        total_output_lovelace: total_output.to_string(),
        script_witness_count: count_script_witnesses(witness_set_bytes)?,
        outputs,
        invalid_before: uint(tx_body_bytes, body.get(&BODY_KEY_INVALID_BEFORE)),
        invalid_hereafter: uint(tx_body_bytes, body.get(&BODY_KEY_INVALID_HEREAFTER)),
        required_signer_key_hashes: if required_signers.is_empty() {
            None
        } else {
            Some(required_signers)
        },
        // The network ids the ledger defines: testnet and mainnet.
        network_id: uint(tx_body_bytes, body.get(&BODY_KEY_NETWORK_ID)).filter(|id| *id <= 1),
    })
}

/// A transaction output is EITHER a legacy array `[address, amount]` OR a map
/// `{0: address, 1: amount}` (post-Babbage). `amount` is a bare coin or a
/// `[coin, multiasset]` pair — only the coin (lovelace) component is summarised.
fn read_output(bytes: &[u8], output: &Range<usize>) -> Result<(Vec<u8>, u64), TxSummaryError> {
    let head = read_head(bytes, output.start)?;
    let (address, amount) = match head.mt {
        4 => {
            let items = item_spans(bytes, &head)?;
            (items.first().cloned(), items.get(1).cloned())
        }
        5 => {
            let mut fields = uint_keyed_fields(bytes, &head)?;
            (fields.remove(&0), fields.remove(&1))
        }
        _ => {
            return Err(TxSummaryError::Malformed(
                "tx output is neither a CBOR array nor a CBOR map".to_string(),
            ))
        }
    };
    let address = byte_string(bytes, address.as_ref()).ok_or_else(|| {
        TxSummaryError::Malformed("tx output address is not a byte string".to_string())
    })?;
    let amount_and_assets = array_elements(bytes, amount.as_ref())?;
    let lovelace = coin(bytes, amount_and_assets.first().or(amount.as_ref()))?;
    Ok((address, lovelace))
}

fn coin(bytes: &[u8], span: Option<&Range<usize>>) -> Result<u64, TxSummaryError> {
    uint(bytes, span).ok_or_else(|| {
        TxSummaryError::Malformed("expected a non-negative integer coin value".to_string())
    })
}

// -----------------------------------------------------------------------------
// Cardano address bech32 encoding (BIP-173, the CIP-19 bech32 form).
// -----------------------------------------------------------------------------
//
// The header byte's high nibble is the address type and its low nibble is the
// network id (0 = testnet, 1 = mainnet). Payment-address types 0–7 use the
// `addr` HRP; stake/reward types 14–15 use the `stake` HRP. The header's network
// nibble is authoritative for the `_test` suffix; the caller's `network` argument
// is the fallback when a header is ambiguous.

fn encode_cardano_address(
    address_bytes: &[u8],
    network: CardanoNetwork,
) -> Result<String, TxSummaryError> {
    let header = *address_bytes
        .first()
        .ok_or_else(|| TxSummaryError::Malformed("empty address byte string".to_string()))?;
    let address_type = header >> 4;
    let network_nibble = header & 0x0f;
    let is_stake = address_type == 14 || address_type == 15;
    // The header's network nibble is authoritative; fall back to the caller's
    // network only when the nibble is not the canonical 0 (testnet) / 1 (mainnet).
    let is_testnet = match network_nibble {
        0 => true,
        1 => false,
        _ => network == CardanoNetwork::Preprod,
    };
    let base = if is_stake { "stake" } else { "addr" };
    let hrp = if is_testnet {
        format!("{base}_test")
    } else {
        base.to_string()
    };
    bech32_encode_no_limit(&hrp, address_bytes)
        .map_err(|e| TxSummaryError::Malformed(format!("address bech32 encode failed: {e}")))
}
