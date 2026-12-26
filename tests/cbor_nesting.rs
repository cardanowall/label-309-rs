//! Nesting in untrusted CBOR.
//!
//! An exhausted stack aborts the process, which no caller can catch, so every
//! reader that sees bytes from outside must answer deep nesting with an error. The
//! test harness runs each test on a 2 MiB stack, the size a tokio worker has.

use cardanowall::cbor::{
    decode_canonical_cbor, decode_cbor_permissive, encode_canonical_cbor, CborValue,
    MAX_NESTING_DEPTH,
};
use cardanowall::hash::blake2b256;
use cardanowall::poe_standard::{validate_poe_record, ValidatorOptions};
use cardanowall::verifier::{
    decode_tx_summary, decode_tx_witnesses, slice_tx, unwrap_auxiliary_data, CardanoNetwork,
};

/// One level more than the deepest record a transaction could carry, and a depth no
/// stack survives.
const HOSTILE_DEPTHS: [usize; 2] = [16_385, 1_000_000];

/// Written out, not read from the constant: the three SDKs must agree on it.
const LIMIT: usize = 64;

/// `levels` copies of the one-item container head `head`, closed over a zero.
fn nested(head: &[u8], levels: usize) -> Vec<u8> {
    let mut bytes = head.repeat(levels);
    bytes.push(0x00);
    bytes
}

const ARRAY_OF_ONE: &[u8] = &[0x81];
/// `{0: ...}`.
const MAP_OF_ONE: &[u8] = &[0xa1, 0x00];
/// `{...: 0}`, which nests through the key; the closing values are missing, but a
/// recursive reader overflows before it can notice.
const MAP_KEY: &[u8] = &[0xa1];

#[test]
fn the_strict_codec_accepts_exactly_the_maximum_depth() {
    assert_eq!(MAX_NESTING_DEPTH, LIMIT);
    for head in [ARRAY_OF_ONE, MAP_OF_ONE] {
        let at_limit = nested(head, LIMIT);
        let value = decode_canonical_cbor(&at_limit).expect("the limit itself is allowed");
        assert_eq!(encode_canonical_cbor(&value).unwrap(), at_limit);

        let past_limit = nested(head, LIMIT + 1);
        assert_eq!(
            decode_canonical_cbor(&past_limit).unwrap_err().code(),
            "MALFORMED_CBOR"
        );
        // The encoder refuses what the decoder would not read back.
        assert!(encode_canonical_cbor(&CborValue::Array(vec![value])).is_err());
    }
}

#[test]
fn siblings_do_not_count_as_nesting() {
    let siblings = CborValue::Array(vec![CborValue::Array(Vec::new()); 1_000]);
    let bytes = encode_canonical_cbor(&siblings).unwrap();
    assert_eq!(decode_canonical_cbor(&bytes).unwrap(), siblings);
    assert!(decode_cbor_permissive(&bytes).is_ok());
}

#[test]
fn hostile_depth_is_an_error_from_every_reader_of_untrusted_bytes() {
    for depth in HOSTILE_DEPTHS {
        for head in [ARRAY_OF_ONE, MAP_OF_ONE, MAP_KEY] {
            let bytes = nested(head, depth);
            assert!(decode_canonical_cbor(&bytes).is_err());
            assert!(decode_cbor_permissive(&bytes).is_err());
            let report = validate_poe_record(&bytes, &ValidatorOptions::default());
            assert!(!report.is_ok(), "{depth} levels must not validate");
        }
        // Forms only the permissive reader enters: indefinite lengths and tags.
        for head in [&[0x9f][..], &[0xbf, 0x00], &[0xc1]] {
            assert!(decode_cbor_permissive(&nested(head, depth)).is_err());
        }
    }
}

#[test]
fn the_transaction_walk_survives_any_depth() {
    for depth in HOSTILE_DEPTHS {
        // A label may hold any well-formed value, so the walk passes over one of any
        // depth and still reports what is beside it: {1: <nested>, 309: []}.
        for head in [ARRAY_OF_ONE, MAP_OF_ONE, &[0xc1]] {
            let mut metadata = vec![0xa2, 0x01];
            metadata.extend(nested(head, depth));
            metadata.extend([0x19, 0x01, 0x35, 0x80]);
            let unwrapped = unwrap_auxiliary_data(&metadata).unwrap();
            assert_eq!(unwrapped.labels, [1, 309]);
            assert_eq!(unwrapped.label_309_value, Some(vec![0x80]));

            let mut tx = vec![0x83, 0xa0, 0xa0];
            tx.extend(&metadata);
            assert_eq!(slice_tx(&tx).unwrap().aux_data, Some(metadata));
        }
        // Unfinished items: a map that nests through its key, and indefinite-length
        // containers with no break.
        for head in [MAP_KEY, &[0x9f], &[0xbf]] {
            assert!(unwrap_auxiliary_data(&nested(head, depth)).is_err());
            let mut tx = vec![0x83];
            tx.extend(nested(head, depth));
            assert!(slice_tx(&tx).is_err());
        }
    }
}

#[test]
fn a_huge_declared_length_is_an_error() {
    // Each level declares 2^32 - 1 elements, so reserving on the declaration would
    // ask for terabytes and abort.
    for major in [0x9a, 0xba] {
        let bytes = [major, 0xff, 0xff, 0xff, 0xff].repeat(LIMIT);
        assert!(decode_canonical_cbor(&bytes).is_err());
        assert!(decode_cbor_permissive(&bytes).is_err());
        assert!(unwrap_auxiliary_data(&bytes).is_err());
    }
}

/// The signers and the script count do not depend on what the datums hold, nor on
/// whether the producer tagged its arrays as sets.
#[test]
fn signers_are_reported_beside_deep_plutus_data() {
    let tx_body = {
        // {0: 258([[h'33'*32, 0]]), 1: [], 2: 170000, 14: 258([h'22'*28])}
        let mut b = vec![0xa4, 0x00, 0xd9, 0x01, 0x02, 0x81, 0x82, 0x58, 0x20];
        b.extend([0x33; 32]);
        b.extend([0x00, 0x01, 0x80, 0x02, 0x1a, 0x00, 0x02, 0x98, 0x10]);
        b.extend([0x0e, 0xd9, 0x01, 0x02, 0x81, 0x58, 0x1c]);
        b.extend([0x22; 28]);
        b
    };
    let seed = [7u8; 32];
    let vkey = cardanowall::cose::ed25519_public_key_from_seed(&seed);
    let signature = cardanowall::cose::ed25519_sign(&seed, &blake2b256(&tx_body));

    for tag in [&[][..], &[0xd9, 0x01, 0x02]] {
        // {0: [[vkey, signature]], 4: [<datum nested 2000 levels>, 0]}
        let mut witness_set = vec![0xa2, 0x00];
        witness_set.extend(tag);
        witness_set.extend([0x81, 0x82, 0x58, 0x20]);
        witness_set.extend(vkey);
        witness_set.extend([0x58, 0x40]);
        witness_set.extend(signature);
        witness_set.push(0x04);
        witness_set.extend(tag);
        witness_set.push(0x82);
        witness_set.extend(nested(ARRAY_OF_ONE, 2_000));
        witness_set.push(0x00);

        let witnesses = decode_tx_witnesses(&witness_set, &tx_body).unwrap();
        assert_eq!(witnesses.len(), 1);
        assert_eq!(witnesses[0].vkey, cardanowall::hex::encode(&vkey));
        assert!(witnesses[0].signature_valid);

        let summary = decode_tx_summary(&tx_body, &witness_set, CardanoNetwork::Mainnet).unwrap();
        assert_eq!(summary.script_witness_count, 2);
        assert_eq!(summary.input_count, 1);
        assert_eq!(
            summary.required_signer_key_hashes,
            Some(vec!["22".repeat(28)])
        );
    }
}

#[test]
fn a_field_the_report_does_not_read_cannot_hide_the_ones_it_does() {
    // {2: 170000, 9: <2000 nested arrays>}
    let mut tx_body = vec![0xa2, 0x02, 0x1a, 0x00, 0x02, 0x98, 0x10, 0x09];
    tx_body.extend(nested(ARRAY_OF_ONE, 2_000));
    let seed = [7u8; 32];
    let vkey = cardanowall::cose::ed25519_public_key_from_seed(&seed);
    let signature = cardanowall::cose::ed25519_sign(&seed, &blake2b256(&tx_body));
    // {0: [<text of invalid UTF-8>, [vkey, signature]], 5: {[0, 0]: 0, [0, 1]: 0}},
    // the redeemers in their map form.
    let mut witness_set = vec![0xa2, 0x00, 0x82, 0x61, 0xff, 0x82, 0x58, 0x20];
    witness_set.extend(vkey);
    witness_set.extend([0x58, 0x40]);
    witness_set.extend(signature);
    witness_set.extend([0x05, 0xa2, 0x82, 0x00, 0x00, 0x00, 0x82, 0x00, 0x01, 0x00]);

    let witnesses = decode_tx_witnesses(&witness_set, &tx_body).unwrap();
    assert_eq!(witnesses.len(), 1);
    assert_eq!(witnesses[0].vkey, cardanowall::hex::encode(&vkey));
    assert!(witnesses[0].signature_valid);

    let summary = decode_tx_summary(&tx_body, &witness_set, CardanoNetwork::Mainnet).unwrap();
    assert_eq!(summary.fee_lovelace, "170000");
    assert_eq!(summary.script_witness_count, 2);
}

#[test]
fn bytes_after_the_transaction_or_the_auxiliary_data_are_refused() {
    let metadata = vec![0xa1, 0x01, 0x00];
    let mut tx = vec![0x83, 0xa0, 0xa0];
    tx.extend(&metadata);
    assert_eq!(slice_tx(&tx).unwrap().aux_data, Some(metadata.clone()));
    tx.push(0x00);
    assert!(slice_tx(&tx).is_err());
    assert!(unwrap_auxiliary_data(&[&metadata[..], &[0x00]].concat()).is_err());
}

/// `{0: [], 1: [], 2: 0}`.
const TX_BODY: &[u8] = &[0xa3, 0x00, 0x80, 0x01, 0x80, 0x02, 0x00];
const SET_TAG: &[u8] = &[0xd9, 0x01, 0x02];

#[test]
fn a_body_or_witness_set_that_is_not_one_item_is_an_error() {
    for broken in [
        &[][..],
        &[0xa0, 0x00],
        &[0xa1, 0x00],
        &[0xa1, 0x00, 0x82, 0x00],
    ] {
        assert!(decode_tx_witnesses(broken, TX_BODY).is_err());
        assert!(decode_tx_summary(TX_BODY, broken, CardanoNetwork::Mainnet).is_err());
    }
    let body = [TX_BODY, &[0x00]].concat();
    assert!(decode_tx_summary(&body, &[0xa0], CardanoNetwork::Mainnet).is_err());
}

#[test]
fn only_a_set_may_carry_the_set_tag() {
    // The outputs are a list, so a tagged one has no elements to count.
    let tagged_outputs = [
        &[0xa3, 0x00],
        SET_TAG,
        &[0x81, 0x00, 0x01],
        SET_TAG,
        &[0x81, 0x00, 0x02, 0x00],
    ]
    .concat();
    let summary = decode_tx_summary(&tagged_outputs, &[0xa0], CardanoNetwork::Mainnet).unwrap();
    assert_eq!((summary.input_count, summary.output_count), (1, 0));

    // The [vkey, signature] pair is a tuple, so a tagged one is no witness.
    let pair = [&[0x82, 0x58, 0x20][..], &[0; 32], &[0x58, 0x40], &[0; 64]].concat();
    let witnesses = |tag: &[u8]| {
        let witness_set = [&[0xa1, 0x00, 0x81], tag, &pair].concat();
        decode_tx_witnesses(&witness_set, TX_BODY).unwrap().len()
    };
    assert_eq!(witnesses(&[]), 1);
    assert_eq!(witnesses(SET_TAG), 0);
}

#[test]
fn only_the_redeemers_are_counted_in_map_form() {
    for (key, expected) in [(5, 1), (4, 0)] {
        let witness_set = [0xa1, key, 0xa1, 0x00, 0x00];
        let summary = decode_tx_summary(TX_BODY, &witness_set, CardanoNetwork::Mainnet).unwrap();
        assert_eq!(summary.script_witness_count, expected);
    }
}

#[test]
fn the_redeemers_are_no_set() {
    for (tag, expected) in [(&[][..], 1), (SET_TAG, 0)] {
        let witness_set = [&[0xa1, 0x05], tag, &[0x81, 0x00]].concat();
        let summary = decode_tx_summary(TX_BODY, &witness_set, CardanoNetwork::Mainnet).unwrap();
        assert_eq!(summary.script_witness_count, expected);
    }
}

#[test]
fn only_a_network_id_the_ledger_defines_is_reported() {
    for (id, reported) in [(0, Some(0)), (1, Some(1)), (2, None)] {
        let body = [&[0xa4], &TX_BODY[1..], &[0x0f, id]].concat();
        let summary = decode_tx_summary(&body, &[0xa0], CardanoNetwork::Mainnet).unwrap();
        assert_eq!(summary.network_id, reported);
    }
}
