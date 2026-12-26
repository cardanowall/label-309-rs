//! Position-aware CBOR walker: transaction slicing, the transaction-reference
//! integrity binding, auxiliary-data unwrapping, and label-309 chunk-array
//! reassembly.
//!
//! The verifier MUST operate on the raw transaction bytes exactly as fetched,
//! never on a decode-then-re-encode pass. A re-encode would silently launder a
//! non-conformant on-chain record into a conformant one (a canonical encoder
//! sorts map keys, collapses indefinite-length items, …) and would break both
//! hash bindings: `blake2b256(tx_body_bytes)` is the transaction id only over
//! the producer's original body bytes, and `blake2b256(auxiliary_data_bytes)`
//! matches the body's `auxiliary_data_hash` only over the auxiliary-data bytes
//! as serialised on chain. The walk therefore slices; it never re-encodes.
//!
//! Layer order, mirroring the verifier pipeline:
//!
//! 1. [`slice_tx`] — byte-faithful `[body, witness_set, is_valid, aux_data]`
//!    spans from the fetched transaction CBOR.
//! 2. [`bind_transaction`] — recompute `blake2b-256` over the body bytes
//!    against the requested transaction hash, and over the auxiliary-data
//!    bytes against the verified body's `auxiliary_data_hash` field. Nothing
//!    is read out of a fetched response before this binding holds.
//! 3. [`unwrap_auxiliary_data`] — accept all three Conway-era auxiliary-data
//!    envelope forms, dispatching on the top-level CBOR type and tag only
//!    (never on map-key inspection), and locate the label-309 value.
//! 4. [`reassemble_label_309_value`] — enforce the carriage-error taxonomy on
//!    the label-309 value (the whole-body chunk array is the only conformant
//!    shape) and byte-concatenate the chunks into the record body.

use std::ops::Range;

use crate::hash::blake2b256;
use crate::poe_standard::ErrorCode;

/// CBOR tag 259 wraps the keyed-map auxiliary-data form (CIP-29).
const CARDANO_AUX_DATA_TAG: u64 = 259;

/// The PoE metadata label.
const POE_LABEL: u64 = 309;

/// The ledger's per-metadatum string cap: the maximum transport chunk size.
pub const TRANSPORT_CHUNK_MAX_BYTES: usize = 64;

/// A carriage-layer rejection: the typed code plus a human-readable detail.
///
/// `code` is [`ErrorCode::MalformedCbor`] for every non-conformant shape except
/// an oversized transport chunk, which is [`ErrorCode::ChunkTooLarge`]. Both are
/// emitted by this pre-validator layer, never by the structural validator.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{}: {message}", code.code())]
pub struct CarriageError {
    /// The canonical taxonomy code (`MALFORMED_CBOR` or `CHUNK_TOO_LARGE`).
    pub code: ErrorCode,
    /// A human-readable description of the violation.
    pub message: String,
}

impl CarriageError {
    fn malformed(message: impl Into<String>) -> Self {
        Self {
            code: ErrorCode::MalformedCbor,
            message: message.into(),
        }
    }

    fn chunk_too_large(message: impl Into<String>) -> Self {
        Self {
            code: ErrorCode::ChunkTooLarge,
            message: message.into(),
        }
    }
}

/// A decoded CBOR head: major type, additional-info bits, the byte offset where
/// the payload begins, and the head's unsigned argument value.
pub(super) struct CborHead {
    pub(super) mt: u8,
    ai: u8,
    pub(super) payload_start: usize,
    pub(super) value_u64: u64,
}

impl CborHead {
    /// Whether this is the head of an indefinite-length string, array, or map.
    /// Such a head carries no length: `value_u64` is zero.
    fn is_indefinite(&self) -> bool {
        self.ai == AI_INDEFINITE
    }
}

/// The additional-info value that marks an indefinite length (or, in major type
/// 7, the break that ends one).
const AI_INDEFINITE: u8 = 31;

/// The byte that ends an indefinite-length string, array, or map.
const BREAK: u8 = 0xff;

/// Read one CBOR head at `pos`.
///
/// Indefinite-length strings, arrays, and maps are accepted: the ledger allows
/// them in a transaction, and common tooling emits them for Plutus data and long
/// lists. The definite-length rule belongs to the label-309 value alone, and
/// [`reassemble_label_309_value`] enforces it there.
pub(super) fn read_head(bytes: &[u8], pos: usize) -> Result<CborHead, CarriageError> {
    let head = *bytes
        .get(pos)
        .ok_or_else(|| CarriageError::malformed("truncated input (no head byte)"))?;
    let mt = head >> 5;
    let ai = head & 0x1f;
    let argument_len = match ai {
        0..=23 => 0,
        24 => 1,
        25 => 2,
        26 => 4,
        27 => 8,
        AI_INDEFINITE if (2..=5).contains(&mt) => 0,
        AI_INDEFINITE if mt == 7 => {
            return Err(CarriageError::malformed(
                "break outside an indefinite-length item",
            ))
        }
        _ => {
            return Err(CarriageError::malformed(format!(
                "reserved additional info ai={ai} for major type {mt}"
            )))
        }
    };
    let argument_start = pos + 1;
    let payload_start = argument_start + argument_len;
    let argument = bytes.get(argument_start..payload_start).ok_or_else(|| {
        CarriageError::malformed(format!("truncated {argument_len}-byte argument"))
    })?;
    let value_u64 = match ai {
        0..=23 => u64::from(ai),
        _ => argument
            .iter()
            .fold(0u64, |value, byte| (value << 8) | u64::from(*byte)),
    };
    if mt == 7 && ai == 24 && value_u64 < 32 {
        return Err(CarriageError::malformed(
            "a simple value below 32 takes the one-byte form",
        ));
    }
    Ok(CborHead {
        mt,
        ai,
        payload_start,
        value_u64,
    })
}

/// Return the byte offset past a byte or text string whose head is `head`.
fn skip_string(bytes: &[u8], head: &CborHead) -> Result<usize, CarriageError> {
    if !head.is_indefinite() {
        return usize::try_from(head.value_u64)
            .ok()
            .and_then(|len| head.payload_start.checked_add(len))
            .filter(|end| *end <= bytes.len())
            .ok_or_else(|| {
                CarriageError::malformed(format!(
                    "truncated {} string payload",
                    if head.mt == 2 { "byte" } else { "text" }
                ))
            });
    }
    let mut pos = head.payload_start;
    while bytes.get(pos) != Some(&BREAK) {
        let chunk = read_head(bytes, pos)?;
        if chunk.mt != head.mt || chunk.is_indefinite() {
            return Err(CarriageError::malformed(
                "an indefinite-length string holds something other than definite-length \
                 strings of its own type",
            ));
        }
        pos = skip_string(bytes, &chunk)?;
    }
    Ok(pos + 1)
}

/// The number of items a definite-length array or map holds, a map entry counting
/// as two. Every item takes at least one byte, so a count the input cannot hold is
/// refused before anything loops over it.
fn definite_item_count(bytes: &[u8], head: &CborHead) -> Result<usize, CarriageError> {
    let items_per_entry = if head.mt == 5 { 2 } else { 1 };
    usize::try_from(head.value_u64)
        .ok()
        .and_then(|entries| entries.checked_mul(items_per_entry))
        .filter(|items| *items <= bytes.len() - head.payload_start)
        .ok_or_else(|| CarriageError::malformed("truncated array or map"))
}

/// An array or map [`skip_cbor_item`] has entered and not yet left.
enum OpenContainer {
    /// A definite-length container still owed this many items (never zero).
    Definite { owed: usize },
    /// An indefinite-length container that has yielded `seen` items so far.
    Indefinite { is_map: bool, seen: usize },
}

/// Return the byte offset immediately past the CBOR item that begins at `pos`.
///
/// The open containers live on the heap, never on the call stack: the bytes come
/// from a provider and are not hash-bound yet, and a transaction may legitimately
/// carry Plutus data nested far deeper than a recursive walk could survive.
fn skip_cbor_item(bytes: &[u8], pos: usize) -> Result<usize, CarriageError> {
    let mut open: Vec<OpenContainer> = Vec::new();
    let mut pos = pos;
    loop {
        // Step over one head. `continue` means the item it starts is not over yet.
        match open.last() {
            Some(OpenContainer::Indefinite { is_map, seen }) if bytes.get(pos) == Some(&BREAK) => {
                if *is_map && seen % 2 != 0 {
                    return Err(CarriageError::malformed("map key without a value"));
                }
                open.pop();
                pos += 1;
            }
            _ => {
                let mut head = read_head(bytes, pos)?;
                // A tag is a prefix of the item it tags.
                while head.mt == 6 {
                    head = read_head(bytes, head.payload_start)?;
                }
                match head.mt {
                    2 | 3 => pos = skip_string(bytes, &head)?,
                    4 | 5 => {
                        pos = head.payload_start;
                        if head.is_indefinite() {
                            open.push(OpenContainer::Indefinite {
                                is_map: head.mt == 5,
                                seen: 0,
                            });
                            continue;
                        }
                        let owed = definite_item_count(bytes, &head)?;
                        if owed > 0 {
                            open.push(OpenContainer::Definite { owed });
                            continue;
                        }
                    }
                    // Integers, simple values, and floats are their head alone.
                    _ => pos = head.payload_start,
                }
            }
        }
        // An item ended at `pos`. Credit it to its container, which may complete
        // that container and so on outwards.
        loop {
            match open.last_mut() {
                None => return Ok(pos),
                Some(OpenContainer::Indefinite { seen, .. }) => {
                    *seen += 1;
                    break;
                }
                Some(OpenContainer::Definite { owed }) => {
                    *owed -= 1;
                    if *owed > 0 {
                        break;
                    }
                    open.pop();
                }
            }
        }
    }
}

/// The byte span of every item directly inside the array or map whose head is
/// `head`; a map yields its keys and values alternately. Both length forms are
/// accepted.
pub(super) fn item_spans(
    bytes: &[u8],
    head: &CborHead,
) -> Result<Vec<Range<usize>>, CarriageError> {
    item_spans_at_most(bytes, head, usize::MAX)
}

/// [`item_spans`] for a container that may hold no more than `at_most` items; one
/// that holds more is refused without collecting the rest.
fn item_spans_at_most(
    bytes: &[u8],
    head: &CborHead,
    at_most: usize,
) -> Result<Vec<Range<usize>>, CarriageError> {
    let count = if head.is_indefinite() {
        None
    } else {
        Some(definite_item_count(bytes, head)?)
    };
    let mut spans = Vec::new();
    let mut pos = head.payload_start;
    while match count {
        Some(count) => spans.len() < count,
        None => bytes.get(pos) != Some(&BREAK),
    } {
        if spans.len() == at_most {
            return Err(CarriageError::malformed(format!(
                "the container holds more than {at_most} items"
            )));
        }
        let end = skip_cbor_item(bytes, pos)?;
        spans.push(pos..end);
        pos = end;
    }
    if head.mt == 5 && spans.len() % 2 != 0 {
        return Err(CarriageError::malformed("map key without a value"));
    }
    Ok(spans)
}

/// Require `bytes` to be exactly one CBOR item, with nothing after it.
pub(super) fn ensure_single_item(bytes: &[u8]) -> Result<(), CarriageError> {
    if skip_cbor_item(bytes, 0)? != bytes.len() {
        return Err(CarriageError::malformed(
            "trailing bytes after the CBOR item",
        ));
    }
    Ok(())
}

/// One entry of a map: the key's head, and the span of the value under it.
pub(super) struct MapEntry {
    pub(super) key: CborHead,
    pub(super) value: Range<usize>,
}

impl MapEntry {
    /// Whether the key is the unsigned integer `n`.
    pub(super) fn has_key(&self, n: u64) -> bool {
        self.key.mt == 0 && self.key.value_u64 == n
    }
}

/// The entries of the map whose head is `head`, in the order they are encoded.
pub(super) fn map_entries(bytes: &[u8], head: &CborHead) -> Result<Vec<MapEntry>, CarriageError> {
    item_spans(bytes, head)?
        .as_chunks::<2>()
        .0
        .iter()
        .map(|[key, value]| {
            Ok(MapEntry {
                key: read_head(bytes, key.start)?,
                value: value.clone(),
            })
        })
        .collect()
}

// ---------------------------------------------------------------------------
// 1. Transaction slicing
// ---------------------------------------------------------------------------

/// Byte-faithful slices of a fetched Cardano transaction.
///
/// `tx_body` and `witness_set` are EXACT on-chain byte spans:
/// `blake2b256(tx_body)` equals the transaction id, and each vkey witness
/// verifies against the sliced body. `aux_data` is the exact auxiliary-data
/// span, `None` when the transaction carries `null`/`undefined` there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxSlices {
    /// The exact on-chain transaction-body bytes.
    pub tx_body: Vec<u8>,
    /// The exact on-chain witness-set bytes.
    pub witness_set: Vec<u8>,
    /// The exact on-chain auxiliary-data bytes, when present.
    pub aux_data: Option<Vec<u8>>,
}

/// Slice a fetched transaction into its byte-faithful components.
///
/// Accepts the four-element post-Alonzo shape
/// `[body, witness_set, is_valid, auxiliary_data]` and the three-element
/// pre-Alonzo shape `[body, witness_set, auxiliary_data]`.
///
/// # Errors
///
/// Returns a `MALFORMED_CBOR` [`CarriageError`] when the bytes do not walk as
/// such an array (wrong shape, truncation).
pub fn slice_tx(tx_cbor: &[u8]) -> Result<TxSlices, CarriageError> {
    ensure_single_item(tx_cbor)?;
    let tx_head = read_head(tx_cbor, 0)?;
    if tx_head.mt != 4 {
        return Err(CarriageError::malformed(format!(
            "tx CBOR is not a CBOR array (major type {})",
            tx_head.mt
        )));
    }
    let items = item_spans_at_most(tx_cbor, &tx_head, 4)?;
    let (body, witness_set, aux) = match items.as_slice() {
        [body, witness_set, aux] | [body, witness_set, _, aux] => (body, witness_set, aux),
        _ => {
            return Err(CarriageError::malformed(format!(
                "tx CBOR array has {} elements; expected 3 ([body, witness_set, auxiliary_data]) \
                 or 4 ([body, witness_set, is_valid, auxiliary_data])",
                items.len()
            )))
        }
    };
    // `null` and `undefined` both mean the transaction carries no auxiliary data.
    let aux_data = match &tx_cbor[aux.clone()] {
        [0xf6 | 0xf7] => None,
        aux_bytes => Some(aux_bytes.to_vec()),
    };

    Ok(TxSlices {
        tx_body: tx_cbor[body.clone()].to_vec(),
        witness_set: tx_cbor[witness_set.clone()].to_vec(),
        aux_data,
    })
}

// ---------------------------------------------------------------------------
// 2. Transaction-reference integrity binding
// ---------------------------------------------------------------------------

/// The transaction body's `auxiliary_data_hash` field (body map key 7), exactly
/// as carried, or `None` when the body has no key 7.
///
/// Non-integer body-map keys are skipped rather than rejected: only the
/// integer key 7 is consulted, and the body bytes are already hash-bound to
/// the requested transaction before this read.
///
/// # Errors
///
/// Returns a `MALFORMED_CBOR` [`CarriageError`] when the body bytes do not walk
/// as a CBOR map.
pub fn extract_auxiliary_data_hash(tx_body: &[u8]) -> Result<Option<Vec<u8>>, CarriageError> {
    let body_head = read_head(tx_body, 0)?;
    if body_head.mt != 5 {
        return Err(CarriageError::malformed(format!(
            "transaction body is not a CBOR map (major type {})",
            body_head.mt
        )));
    }
    for entry in map_entries(tx_body, &body_head)? {
        if entry.has_key(7) {
            let value_head = read_head(tx_body, entry.value.start)?;
            if value_head.mt != 2 || value_head.is_indefinite() {
                return Err(CarriageError::malformed(
                    "auxiliary_data_hash (body key 7) is not a definite-length byte string",
                ));
            }
            return Ok(Some(
                tx_body[value_head.payload_start..entry.value.end].to_vec(),
            ));
        }
    }
    Ok(None)
}

/// A failed transaction-reference integrity binding.
///
/// Every variant of this failure maps to the single verifier code
/// `TX_INTEGRITY_MISMATCH`: the response carries provably wrong bytes and MUST
/// be discarded before anything is read out of it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("TX_INTEGRITY_MISMATCH: {message}")]
pub struct TxBindingError {
    /// A human-readable description of which binding failed.
    pub message: String,
}

/// Bind fetched transaction bytes to the requested transaction reference.
///
/// Recomputes `blake2b-256` over `tx_body` — by ledger definition, the
/// transaction id — and rejects on any mismatch with `requested_tx_hash`; then
/// recomputes `blake2b-256` over the auxiliary-data bytes and rejects on any
/// mismatch with the verified body's `auxiliary_data_hash` field. Both digests
/// are computed over the bytes exactly as fetched. A body that commits to
/// auxiliary data the response does not carry — or carries auxiliary data
/// without committing to it — fails the same binding: such a transaction
/// cannot exist on chain.
///
/// # Errors
///
/// Returns [`TxBindingError`] when either binding fails or when the body bytes
/// cannot be walked to read the `auxiliary_data_hash` field.
pub fn bind_transaction(
    requested_tx_hash: &[u8],
    tx_body: &[u8],
    aux_data: Option<&[u8]>,
) -> Result<(), TxBindingError> {
    let computed_tx_hash = blake2b256(tx_body);
    if computed_tx_hash.as_slice() != requested_tx_hash {
        return Err(TxBindingError {
            message: format!(
                "transaction-body bytes hash to {}, not the requested {}",
                crate::hex::encode(&computed_tx_hash),
                crate::hex::encode(requested_tx_hash)
            ),
        });
    }

    let committed = extract_auxiliary_data_hash(tx_body).map_err(|e| TxBindingError {
        message: format!("transaction body is unreadable: {e}"),
    })?;

    match (aux_data, committed) {
        (None, None) => Ok(()),
        (Some(aux), Some(committed)) => {
            let computed = blake2b256(aux);
            if computed.as_slice() == committed.as_slice() {
                Ok(())
            } else {
                Err(TxBindingError {
                    message: format!(
                        "auxiliary-data bytes hash to {}, not the body's auxiliary_data_hash {}",
                        crate::hex::encode(&computed),
                        crate::hex::encode(&committed)
                    ),
                })
            }
        }
        (Some(_), None) => Err(TxBindingError {
            message: "auxiliary data is present but the verified body carries no \
                      auxiliary_data_hash; such a transaction cannot exist on chain"
                .to_string(),
        }),
        (None, Some(_)) => Err(TxBindingError {
            message: "the verified body commits to auxiliary data the response does not carry"
                .to_string(),
        }),
    }
}

/// Raw transaction bytes, sliced and judged against a transaction hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BoundTransaction {
    /// The bytes are the transaction the hash names.
    Bound(TxSlices),
    /// The bytes are not a transaction.
    Unreadable(String),
    /// The bytes are a transaction, and not the one the hash names.
    Mismatch(String),
}

/// Slice raw transaction bytes and bind them to the requested hash (64
/// hexadecimal characters). Nothing may be read out of a transaction before
/// this holds.
///
/// After the binding holds, every byte of the transaction body and of its
/// auxiliary data, the record included, is committed to the requested
/// transaction hash: nobody can substitute, amend or truncate the record
/// without a second preimage of blake2b-256. Two things stay the word of
/// whoever served the bytes. The witness set is not committed to: a witness
/// that verifies is genuine, and one that was left out is not missed. And the
/// chain facts (inclusion, height, depth, slot, time) are not in the
/// transaction at all.
#[must_use]
pub fn bind_transaction_bytes(tx_hash: &str, tx_cbor: &[u8]) -> BoundTransaction {
    let slices = match slice_tx(tx_cbor) {
        Ok(slices) => slices,
        Err(error) => {
            return BoundTransaction::Unreadable(format!(
                "the bytes are not a transaction ({})",
                error.message
            ))
        }
    };
    let Ok(requested) = crate::hex::decode(&tx_hash.to_ascii_lowercase()) else {
        return BoundTransaction::Mismatch(format!(
            "the requested transaction hash {} is not hexadecimal text",
            crate::poe_standard::quote_for_message(tx_hash)
        ));
    };
    match bind_transaction(&requested, &slices.tx_body, slices.aux_data.as_deref()) {
        Ok(()) => BoundTransaction::Bound(slices),
        Err(error) => BoundTransaction::Mismatch(error.message),
    }
}

// ---------------------------------------------------------------------------
// 3. Auxiliary-data envelope forms
// ---------------------------------------------------------------------------

/// The unwrapped auxiliary data: the raw label-309 value bytes (still the
/// transport chunk array, not yet reassembled) and the full ascending-sorted
/// metadata label list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnwrappedAux {
    /// The raw CBOR bytes of the label-309 value, when label 309 is present.
    pub label_309_value: Option<Vec<u8>>,
    /// Every integer key of the metadata map, ascending.
    pub labels: Vec<u64>,
}

/// Unwrap auxiliary-data bytes down to the label-309 value.
///
/// Accepts all three Conway-era envelope forms, dispatching purely on the
/// top-level CBOR type and tag — never on map-key inspection:
///
/// - an **untagged map** is always the metadata map itself;
/// - an **untagged array** is the two-element `[metadata, scripts]` form, with
///   the metadata map at element 0;
/// - a **tag-259 map** carries the metadata map under integer key 0.
///
/// Any other top-level shape, and any tag other than 259, is rejected as
/// `MALFORMED_CBOR`. A tag-259 map with no key 0, and a metadata map with no
/// label-309 entry, are well-formed auxiliary data that simply carry no PoE
/// record (`label_309_value: None`).
///
/// # Errors
///
/// Returns a `MALFORMED_CBOR` [`CarriageError`] for a non-conformant top-level
/// shape, a foreign tag, a malformed metadata map, or trailing bytes.
pub fn unwrap_auxiliary_data(aux: &[u8]) -> Result<UnwrappedAux, CarriageError> {
    ensure_single_item(aux)?;
    let head = read_head(aux, 0)?;

    let metadata_map_pos: Option<usize> = match head.mt {
        // Untagged map: the metadata map itself. Never key-sniffed.
        5 => Some(0),
        // Untagged array: the two-element [metadata, scripts] form.
        4 => {
            let elements = item_spans_at_most(aux, &head, 2)?.len();
            if elements != 2 {
                return Err(CarriageError::malformed(format!(
                    "auxiliary-data array has {elements} elements; the metadata-with-scripts form has exactly 2"
                )));
            }
            Some(head.payload_start)
        }
        // Tagged value: only tag 259, a map keyed by small integers, with the
        // metadata map under key 0.
        6 => {
            if head.value_u64 != CARDANO_AUX_DATA_TAG {
                return Err(CarriageError::malformed(format!(
                    "auxiliary data carries CBOR tag {}; only tag {CARDANO_AUX_DATA_TAG} is an auxiliary-data form",
                    head.value_u64
                )));
            }
            let inner_head = read_head(aux, head.payload_start)?;
            if inner_head.mt != 5 {
                return Err(CarriageError::malformed(
                    "tag-259 auxiliary data does not wrap a map",
                ));
            }
            let mut found: Option<usize> = None;
            for entry in map_entries(aux, &inner_head)? {
                if entry.has_key(0) {
                    found = Some(entry.value.start);
                }
            }
            found
        }
        other => {
            return Err(CarriageError::malformed(format!(
                "auxiliary data has top-level major type {other}; expected a map, an array, or tag 259"
            )));
        }
    };

    let Some(metadata_map_pos) = metadata_map_pos else {
        // Well-formed auxiliary data with no metadata map (tag-259, no key 0).
        return Ok(UnwrappedAux {
            label_309_value: None,
            labels: Vec::new(),
        });
    };

    let meta_head = read_head(aux, metadata_map_pos)?;
    if meta_head.mt != 5 {
        return Err(CarriageError::malformed(format!(
            "metadata is not a CBOR map (major type {})",
            meta_head.mt
        )));
    }

    let mut labels: Vec<u64> = Vec::new();
    let mut label_309_value: Option<Vec<u8>> = None;
    for entry in map_entries(aux, &meta_head)? {
        // Transaction-metadata labels are unsigned integers; any other key
        // type (including a negative integer) is not a metadata map.
        if entry.key.mt != 0 {
            return Err(CarriageError::malformed(format!(
                "metadata map key has major type {}; metadata labels are unsigned integers",
                entry.key.mt
            )));
        }
        labels.push(entry.key.value_u64);
        if entry.has_key(POE_LABEL) {
            label_309_value = Some(aux[entry.value].to_vec());
        }
    }
    labels.sort_unstable();

    Ok(UnwrappedAux {
        label_309_value,
        labels,
    })
}

// ---------------------------------------------------------------------------
// 4. Label-309 chunk-array reassembly (the carriage-error taxonomy)
// ---------------------------------------------------------------------------

/// Reassemble a label-309 value into the record body, enforcing the
/// carriage-error taxonomy:
///
/// - a definite-length array of definite-length byte strings each ≤ 64 bytes
///   is accepted; the body is the in-order concatenation;
/// - zero-length elements are tolerated (chunk boundaries are semantics-free,
///   including degenerate ones) — an array whose concatenation is empty
///   reassembles to zero bytes, and the failure then surfaces from the
///   canonical decode of the empty body, not from this layer;
/// - an element longer than 64 bytes is `CHUNK_TOO_LARGE`;
/// - every other shape — a non-array value (bare map, bare byte string, …), a
///   non-byte-string element, an indefinite-length array or element, bytes that
///   are not one well-formed CBOR item — is `MALFORMED_CBOR`.
///
/// Elements are judged in order, so the first offending one decides the code. How
/// a length is written is not judged: the canonical profile, shortest form
/// included, binds the record body, not this wrapper.
///
/// The input is the raw CBOR bytes of the label-309 value exactly as carried
/// in the transaction's auxiliary data. The chunk-array form is required
/// regardless of body length.
///
/// # Errors
///
/// Returns a [`CarriageError`] carrying `CHUNK_TOO_LARGE` for an oversized
/// element and `MALFORMED_CBOR` for every other non-conformant shape.
pub fn reassemble_label_309_value(value: &[u8]) -> Result<Vec<u8>, CarriageError> {
    ensure_single_item(value)?;
    let head = read_head(value, 0)?;
    if head.mt != 4 {
        return Err(CarriageError::malformed(format!(
            "label-309 value has major type {}; the whole-body chunk array (a CBOR array of \
             byte strings) is required regardless of body length",
            head.mt
        )));
    }
    if head.is_indefinite() {
        return Err(CarriageError::malformed(
            "the label-309 chunk array has an indefinite length",
        ));
    }

    let mut body: Vec<u8> = Vec::new();
    for (i, span) in item_spans(value, &head)?.into_iter().enumerate() {
        let chunk_head = read_head(value, span.start)?;
        if chunk_head.mt != 2 {
            return Err(CarriageError::malformed(format!(
                "chunk array element {i} has major type {}; expected a byte string",
                chunk_head.mt
            )));
        }
        if chunk_head.is_indefinite() {
            return Err(CarriageError::malformed(format!(
                "chunk array element {i} has an indefinite length"
            )));
        }
        let chunk = &value[chunk_head.payload_start..span.end];
        if chunk.len() > TRANSPORT_CHUNK_MAX_BYTES {
            return Err(CarriageError::chunk_too_large(format!(
                "chunk array element {i} is {} bytes; the ledger caps metadata byte strings \
                 at {TRANSPORT_CHUNK_MAX_BYTES}",
                chunk.len()
            )));
        }
        body.extend_from_slice(chunk);
    }
    Ok(body)
}

// ---------------------------------------------------------------------------
// Convenience
// ---------------------------------------------------------------------------

/// Extract the reassembled label-309 record body from raw transaction bytes.
///
/// A convenience composing [`slice_tx`], [`unwrap_auxiliary_data`], and
/// [`reassemble_label_309_value`]. It performs **no** integrity binding — the
/// verifier pipeline binds the slices with [`bind_transaction`] before
/// unwrapping; standalone callers that already trust their bytes may use this
/// directly. Returns `Ok(None)` when the transaction carries no auxiliary data
/// or no label-309 entry.
///
/// # Errors
///
/// Returns a [`CarriageError`] for a malformed transaction, malformed
/// auxiliary data, or a non-conformant label-309 value shape.
pub fn extract_label_309_metadata(tx_cbor: &[u8]) -> Result<Option<Vec<u8>>, CarriageError> {
    let slices = slice_tx(tx_cbor)?;
    let Some(aux) = &slices.aux_data else {
        return Ok(None);
    };
    let unwrapped = unwrap_auxiliary_data(aux)?;
    match unwrapped.label_309_value {
        Some(value) => Ok(Some(reassemble_label_309_value(&value)?)),
        None => Ok(None),
    }
}
