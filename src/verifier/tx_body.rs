//! What a transaction body says about itself: the network it belongs to and
//! the slots it may be included in.
//!
//! Both are read from bytes that are already bound to the requested
//! transaction hash, so neither is the word of an explorer.

use std::ops::Range;

use crate::verifier::cbor_walker::{item_spans, read_head, CarriageError};
use crate::verifier::tx_witnesses::{
    array_elements, byte_string, uint, uint_keyed_fields, Fields, BODY_KEY_INVALID_BEFORE,
    BODY_KEY_INVALID_HEREAFTER, BODY_KEY_NETWORK_ID, BODY_KEY_OUTPUTS,
};
use crate::verifier::types::CardanoNetwork;

const MAINNET_ID: u64 = 1;

/// The kind of network a transaction body belongs to. The ledger tells
/// mainnet from every test network, and the test networks not from each
/// other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyNetwork {
    /// Cardano mainnet.
    Mainnet,
    /// Any test network.
    Test,
}

/// The fields of a body; none when the bytes are not a CBOR map.
fn body_fields(tx_body: &[u8]) -> Result<Fields, CarriageError> {
    let head = read_head(tx_body, 0)?;
    if head.mt != 5 {
        return Ok(Fields::new());
    }
    uint_keyed_fields(tx_body, &head)
}

/// The address of one output: element 0 of the legacy array form, key 0 of
/// the map form.
fn output_address(bytes: &[u8], output: &Range<usize>) -> Result<Option<Vec<u8>>, CarriageError> {
    let head = read_head(bytes, output.start)?;
    let address = match head.mt {
        4 => item_spans(bytes, &head)?.into_iter().next(),
        5 => uint_keyed_fields(bytes, &head)?.remove(&0),
        _ => None,
    };
    Ok(byte_string(bytes, address.as_ref()))
}

fn network_of(tx_body: &[u8]) -> Result<Option<BodyNetwork>, CarriageError> {
    let of_id = |id: u64| {
        if id == MAINNET_ID {
            BodyNetwork::Mainnet
        } else {
            BodyNetwork::Test
        }
    };
    let fields = body_fields(tx_body)?;
    if let Some(network_id) = uint(tx_body, fields.get(&BODY_KEY_NETWORK_ID)) {
        return Ok(Some(of_id(network_id)));
    }
    for output in array_elements(tx_body, fields.get(&BODY_KEY_OUTPUTS))? {
        let Some(address) = output_address(tx_body, &output)? else {
            continue;
        };
        let Some(header) = address.first() else {
            continue;
        };
        // Types 0 to 7 are the Shelley payment addresses, whose low nibble is
        // the network id. A Byron address carries none.
        if header >> 4 > 7 {
            continue;
        }
        return Ok(Some(of_id(u64::from(header & 0x0f))));
    }
    Ok(None)
}

/// The network a transaction body belongs to: its `network_id` field when it
/// has one, otherwise the network of its first Shelley output address. `None`
/// when the body says nothing about it, or cannot be read.
#[must_use]
pub fn network_of_tx_body(tx_body: &[u8]) -> Option<BodyNetwork> {
    network_of(tx_body).ok().flatten()
}

/// Whether a body that belongs to `body_network` may be a transaction of
/// `cardano_network`. A body that names no network may.
#[must_use]
pub fn is_on_network(body_network: Option<BodyNetwork>, cardano_network: CardanoNetwork) -> bool {
    match body_network {
        None => true,
        Some(network) => {
            (network == BodyNetwork::Mainnet) == (cardano_network == CardanoNetwork::Mainnet)
        }
    }
}

/// The sentence for a transaction of another network than the run verifies.
#[must_use]
pub fn other_network_message(body_network: BodyNetwork, cardano_network: CardanoNetwork) -> String {
    format!(
        "the transaction belongs to {}, this run verifies {}",
        match body_network {
            BodyNetwork::Mainnet => "mainnet",
            BodyNetwork::Test => "a test network",
        },
        cardano_network.id(),
    )
}

/// Whether a transaction with this body can have been included at `slot`:
/// not before `invalid_before` (inclusive) and before `invalid_hereafter`
/// (exclusive). A body that cannot be read bounds nothing.
#[must_use]
pub fn slot_is_within_validity_interval(tx_body: &[u8], slot: u64) -> bool {
    let Ok(fields) = body_fields(tx_body) else {
        return true;
    };
    let invalid_before = uint(tx_body, fields.get(&BODY_KEY_INVALID_BEFORE));
    let invalid_hereafter = uint(tx_body, fields.get(&BODY_KEY_INVALID_HEREAFTER));
    invalid_before.is_none_or(|bound| slot >= bound)
        && invalid_hereafter.is_none_or(|bound| slot < bound)
}
