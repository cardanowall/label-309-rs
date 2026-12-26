//! Confirming a certificate against the chain, through the public function
//! and a scripted explorer: every state, every reason, and what a run asks.

mod common;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use cardanowall::cbor::{encode_canonical_cbor, CborValue};
use cardanowall::certificate::{
    build_inclusion_certificate, confirm_inclusion_certificate, CertificateAnchor,
    CertificateMerkle, CertificateTarget, ConfirmInclusionCertificateOptions,
    InclusionCertificateChain, InclusionCertificateConfirmReason as Reason,
    InclusionCertificateConfirmResult, InclusionCertificateConfirmState as State,
    InclusionCertificateItemReason, InclusionCertificateRejectionReason,
};
use cardanowall::hash::{blake2b256, sha256};
use cardanowall::hex;
use cardanowall::merkle::merkle_root;
use cardanowall::poe_standard::{MerkleCommit, PathSegment};
use cardanowall::verifier::fetch::{HttpPurpose, VerifyLimits};
use cardanowall::verifier::{
    CardanoNetwork, ChainFactSource, ExplorerProvider, VerifierInputError, VerifyRunError,
};
use serde_json::{json, Value};

use common::chain::{
    body_of, koios_serving, record_with_merkle, tx_carrying, BLOCK_SLOT, BLOCK_TIME, KOIOS,
};
use common::net::{Net, Reply};

const SECOND_KOIOS: &str = "https://koios2.example/api/v1";

fn leaves() -> Vec<[u8; 32]> {
    (0u8..4).map(|i| sha256(&[i])).collect()
}

fn root() -> [u8; 32] {
    merkle_root(&leaves()).expect("a root")
}

/// The commitment the certificates of this file prove against.
fn commit() -> MerkleCommit {
    MerkleCommit {
        alg: "rfc9162-sha256".to_string(),
        root: root().to_vec(),
        leaf_count: 4,
        uris: None,
    }
}

fn other_root() -> MerkleCommit {
    MerkleCommit {
        root: sha256(&[9]).to_vec(),
        ..commit()
    }
}

fn of_five_leaves() -> MerkleCommit {
    MerkleCommit {
        leaf_count: 5,
        ..commit()
    }
}

/// A transaction whose record carries `merkle`: its hash and its bytes.
fn carry(merkle: Vec<MerkleCommit>) -> (String, Vec<u8>) {
    tx_carrying(&body_of(&record_with_merkle(Vec::new(), merkle)), &[])
}

/// A transaction with the given auxiliary data, bound to its hash.
fn tx_with_aux(aux: &CborValue) -> (String, Vec<u8>) {
    let aux_bytes = encode_canonical_cbor(aux).expect("the auxiliary data encodes");
    let body = CborValue::Map(vec![(
        CborValue::Unsigned(7),
        CborValue::Bytes(blake2b256(&aux_bytes).to_vec()),
    )]);
    let body_bytes = encode_canonical_cbor(&body).expect("the body encodes");
    let mut tx = vec![0x84];
    tx.extend_from_slice(&body_bytes);
    tx.extend_from_slice(&[0xa0, 0xf5]);
    tx.extend_from_slice(&aux_bytes);
    (hex::encode(&blake2b256(&body_bytes)), tx)
}

/// The file of a certificate that proves `leaves()[2]` and names `tx_hash`.
fn certificate_as(tx_hash: &str, network: &str, block_time: u64) -> Value {
    let certificate = build_inclusion_certificate(
        &CertificateAnchor {
            chain: "cardano".to_string(),
            network: network.to_string(),
            tx_hash: tx_hash.to_string(),
            metadata_label: 309,
            block_time,
            block_height: None,
            slot: None,
            confirmations_at_generation: None,
            // A link the producer chose: no run may follow it.
            explorer_urls: Some(vec!["https://explorer.invalid/tx/1".to_string()]),
        },
        &CertificateMerkle {
            tree_alg: "rfc9162-sha256".to_string(),
            root: root(),
            tree_size: 4,
            leaves_list_uri: None,
            leaves_list_url: None,
        },
        &leaves(),
        &[CertificateTarget {
            leaf: leaves()[2],
            leaf_alg: None,
            label: None,
            index: None,
        }],
        None,
    )
    .expect("a certificate");
    serde_json::to_value(certificate).expect("a certificate serialises")
}

fn certificate_for(tx_hash: &str) -> Value {
    certificate_as(tx_hash, "mainnet", BLOCK_TIME)
}

/// The options of a run that asks `net` through the Koios explorer of the
/// tests.
fn through(net: &Net) -> ConfirmInclusionCertificateOptions<'_> {
    ConfirmInclusionCertificateOptions {
        cardano_gateway_chain: Some(vec![KOIOS.to_string()]),
        fetch_outbound: Some(net),
        ..ConfirmInclusionCertificateOptions::default()
    }
}

fn confirm(file: &Value, net: &Net) -> InclusionCertificateConfirmResult {
    confirm_inclusion_certificate(file, &through(net)).expect("a result")
}

/// The state, the reason and the chain facts of a run over a transaction an
/// explorer serves at depth 50.
fn confirm_served(
    file: &Value,
    tx_hash: &str,
    tx: &[u8],
) -> (State, Option<Reason>, Option<InclusionCertificateChain>) {
    let net = Net::of(koios_serving(KOIOS, tx_hash, tx, 50));
    let result = confirm(file, &net);
    assert!(result.math.ok, "the math of the file holds");
    (result.state, result.reason, result.chain)
}

// ---------------------------------------------------------------------------
// Confirmed
// ---------------------------------------------------------------------------

#[test]
fn a_file_the_chain_agrees_with_is_confirmed_with_the_facts_of_the_chain() {
    let (tx_hash, tx) = carry(vec![commit()]);
    let net = Net::of(koios_serving(KOIOS, &tx_hash, &tx, 50));
    let result = confirm(&certificate_for(&tx_hash), &net);

    assert_eq!(result.state, State::Confirmed);
    assert_eq!(result.reason, None);
    assert!(result.math.ok);
    assert_eq!(
        (result.math.items[0].index, result.math.items[0].verified),
        (2, true)
    );
    assert_eq!(
        result.chain,
        Some(InclusionCertificateChain {
            tx_hash: tx_hash.clone(),
            network: CardanoNetwork::Mainnet,
            merkle_index: 0,
            block_time: BLOCK_TIME,
            block_slot: BLOCK_SLOT,
            confirmation_depth: 50,
            sources: vec![ChainFactSource::Explorer {
                provider: ExplorerProvider::Koios,
                url: KOIOS.to_string(),
                confirmation_depth: 50,
                block_time: BLOCK_TIME,
                block_slot: BLOCK_SLOT,
            }],
        })
    );
    let calls: Vec<(HttpPurpose, String, Option<u16>)> = result
        .audit_trail
        .iter()
        .map(|call| (call.purpose, call.url.clone(), call.status))
        .collect();
    assert_eq!(
        calls,
        ["tx_cbor", "tx_info", "tip"].map(|path| (
            HttpPurpose::Cardano,
            format!("{KOIOS}/{path}"),
            Some(200)
        ))
    );
    // Only the explorer of the run was asked, never a link from the file.
    assert_eq!(net.urls().len(), 3);
    assert_eq!(net.count(KOIOS), 3);
}

#[test]
fn the_commitment_is_found_among_several_and_its_position_named() {
    let (tx_hash, tx) = carry(vec![other_root(), commit()]);
    let (state, _, chain) = confirm_served(&certificate_for(&tx_hash), &tx_hash, &tx);
    assert_eq!(state, State::Confirmed);
    assert_eq!(chain.map(|chain| chain.merkle_index), Some(1));
}

#[test]
fn a_root_committed_twice_is_confirmed_at_the_commitment_of_the_size_of_the_file() {
    let (tx_hash, tx) = carry(vec![of_five_leaves(), commit()]);
    let (state, _, chain) = confirm_served(&certificate_for(&tx_hash), &tx_hash, &tx);
    assert_eq!(state, State::Confirmed);
    assert_eq!(chain.map(|chain| chain.merkle_index), Some(1));
}

#[test]
fn a_file_of_another_network_is_confirmed_when_the_run_reads_that_network() {
    // Body key 15 is the network id: 0 names a test network.
    let (tx_hash, tx) = tx_carrying(
        &body_of(&record_with_merkle(Vec::new(), vec![commit()])),
        &[(15, CborValue::Unsigned(0))],
    );
    let net = Net::of(koios_serving(KOIOS, &tx_hash, &tx, 50));
    let file = certificate_as(&tx_hash, "preprod", BLOCK_TIME);
    let result = confirm_inclusion_certificate(
        &file,
        &ConfirmInclusionCertificateOptions {
            cardano_network: CardanoNetwork::Preprod,
            ..through(&net)
        },
    )
    .expect("a result");
    assert_eq!(result.state, State::Confirmed);
    assert_eq!(
        result.chain.map(|chain| chain.network),
        Some(CardanoNetwork::Preprod)
    );
}

// ---------------------------------------------------------------------------
// Rejected without a call: the file itself is wrong
// ---------------------------------------------------------------------------

#[test]
fn a_value_that_is_not_a_certificate_is_rejected_without_a_call() {
    let net = Net::silent();
    let result = confirm(&json!({ "format": "something else" }), &net);
    assert_eq!(result.state, State::Rejected);
    assert_eq!(result.reason, None);
    assert_eq!(result.chain, None);
    assert!(!result.math.ok);
    assert!(result.math.items.is_empty());
    assert_eq!(result.math.anchor_claim, None);
    let rejection = result.math.rejection.expect("why it is no certificate");
    assert_eq!(
        rejection.reason,
        InclusionCertificateRejectionReason::UnsupportedFormat
    );
    assert_eq!(rejection.path, [PathSegment::Key("format".to_string())]);
    assert!(result.audit_trail.is_empty());
    assert!(net.asked().is_empty());
}

#[test]
fn a_proof_that_does_not_fold_is_rejected_without_a_call_whatever_the_file_says() {
    let (tx_hash, tx) = carry(vec![commit()]);
    let net = Net::of(koios_serving(KOIOS, &tx_hash, &tx, 50));
    let mut broken = certificate_for(&tx_hash);
    broken["items"][0]["proof"][0] = json!(hex::encode(&sha256(&[7])));
    assert_eq!(broken["items"][0]["verified"], true);

    let result = confirm(&broken, &net);
    assert_eq!(result.state, State::Rejected);
    assert_eq!(result.reason, None);
    assert_eq!(result.chain, None);
    let verdict = &result.math.items[0];
    assert_eq!(
        (verdict.index, verdict.verified, verdict.reason),
        (2, false, Some(InclusionCertificateItemReason::RootMismatch))
    );
    assert!(net.asked().is_empty());
}

// ---------------------------------------------------------------------------
// Rejected: the chain contradicts the file
// ---------------------------------------------------------------------------

#[test]
fn metadata_not_found_the_transaction_carries_no_label_309() {
    let (tx_hash, tx) = tx_with_aux(&CborValue::Map(vec![(
        CborValue::Unsigned(674),
        CborValue::text("another label"),
    )]));
    assert_eq!(
        confirm_served(&certificate_for(&tx_hash), &tx_hash, &tx),
        (State::Rejected, Some(Reason::MetadataNotFound), None)
    );
}

#[test]
fn record_invalid_its_label_309_metadata_is_not_a_valid_record() {
    let not_a_record = encode_canonical_cbor(&CborValue::Map(vec![(
        CborValue::text("v"),
        CborValue::Unsigned(1),
    )]))
    .expect("a map encodes");
    let (tx_hash, tx) = tx_carrying(&not_a_record, &[]);
    assert_eq!(
        confirm_served(&certificate_for(&tx_hash), &tx_hash, &tx),
        (State::Rejected, Some(Reason::RecordInvalid), None)
    );
}

#[test]
fn record_invalid_the_auxiliary_data_carries_no_record_that_can_be_read() {
    let not_chunks = CborValue::Map(vec![(
        CborValue::Unsigned(309),
        CborValue::text("not chunks"),
    )]);
    let not_walkable = CborValue::Array(vec![
        CborValue::Unsigned(1),
        CborValue::Unsigned(2),
        CborValue::Unsigned(3),
    ]);
    for aux in [not_chunks, not_walkable] {
        let (tx_hash, tx) = tx_with_aux(&aux);
        assert_eq!(
            confirm_served(&certificate_for(&tx_hash), &tx_hash, &tx),
            (State::Rejected, Some(Reason::RecordInvalid), None),
            "{aux:?}"
        );
    }
}

#[test]
fn root_not_in_record_the_record_commits_to_other_roots_only() {
    let (tx_hash, tx) = carry(vec![other_root()]);
    assert_eq!(
        confirm_served(&certificate_for(&tx_hash), &tx_hash, &tx),
        (State::Rejected, Some(Reason::RootNotInRecord), None)
    );
}

#[test]
fn tree_size_mismatch_the_root_is_committed_for_a_tree_of_another_size() {
    let (tx_hash, tx) = carry(vec![of_five_leaves()]);
    assert_eq!(
        confirm_served(&certificate_for(&tx_hash), &tx_hash, &tx),
        (State::Rejected, Some(Reason::TreeSizeMismatch), None)
    );
}

#[test]
fn block_time_mismatch_the_block_is_final_and_has_another_time_than_the_file() {
    let (tx_hash, tx) = carry(vec![commit()]);
    let earlier = certificate_as(&tx_hash, "mainnet", BLOCK_TIME - 3600);
    let (state, reason, chain) = confirm_served(&earlier, &tx_hash, &tx);
    assert_eq!(
        (state, reason),
        (State::Rejected, Some(Reason::BlockTimeMismatch))
    );
    // The time shown is the chain's, not the earlier one the file claims.
    let chain = chain.expect("the commitment was found");
    assert_eq!(
        (chain.block_time, chain.confirmation_depth),
        (BLOCK_TIME, 50)
    );
}

#[test]
fn network_mismatch_the_transaction_is_on_another_network_than_the_file_names() {
    let (tx_hash, tx) = carry(vec![commit()]);
    let elsewhere = certificate_as(&tx_hash, "preprod", BLOCK_TIME);
    assert_eq!(
        confirm_served(&elsewhere, &tx_hash, &tx),
        (State::Rejected, Some(Reason::NetworkMismatch), None)
    );
}

#[test]
fn what_the_bytes_of_the_transaction_fix_rejects_the_file_at_any_depth() {
    let wrong_size = carry(vec![of_five_leaves()]);
    let wrong_root = carry(vec![other_root()]);
    for ((tx_hash, tx), reason) in [
        (wrong_size, Reason::TreeSizeMismatch),
        (wrong_root, Reason::RootNotInRecord),
    ] {
        let net = Net::of(koios_serving(KOIOS, &tx_hash, &tx, 1));
        let result = confirm(&certificate_for(&tx_hash), &net);
        assert_eq!(
            (result.state, result.reason),
            (State::Rejected, Some(reason))
        );
    }
}

// ---------------------------------------------------------------------------
// Unconfirmed: the run could not establish it
// ---------------------------------------------------------------------------

/// The reason of a run that leaves the file of the anchored transaction
/// unconfirmed.
fn unconfirmed(result: &InclusionCertificateConfirmResult) -> Option<Reason> {
    assert_eq!(result.state, State::Unconfirmed);
    assert!(result.math.ok);
    result.reason
}

#[test]
fn tx_not_found_the_explorer_knows_no_such_transaction() {
    let (tx_hash, _) = carry(vec![commit()]);
    let net = Net::of(vec![(format!("{KOIOS}/tx_cbor"), Reply::json(&json!([])))]);
    let result = confirm(&certificate_for(&tx_hash), &net);
    assert_eq!(unconfirmed(&result), Some(Reason::TxNotFound));
    assert_eq!(result.chain, None);
}

#[test]
fn tx_not_found_the_transaction_belongs_to_another_network_than_the_run_reads() {
    let (tx_hash, tx) = tx_carrying(
        &body_of(&record_with_merkle(Vec::new(), vec![commit()])),
        &[(15, CborValue::Unsigned(0))],
    );
    let net = Net::of(koios_serving(KOIOS, &tx_hash, &tx, 50));
    let result = confirm(&certificate_for(&tx_hash), &net);
    assert_eq!(unconfirmed(&result), Some(Reason::TxNotFound));
}

#[test]
fn provider_unavailable_no_explorer_gave_a_usable_answer() {
    let (tx_hash, _) = carry(vec![commit()]);
    let net = Net::new(|_| Reply::Body(500, Vec::new()));
    let result = confirm(&certificate_for(&tx_hash), &net);
    assert_eq!(unconfirmed(&result), Some(Reason::ProviderUnavailable));
    let statuses: Vec<Option<u16>> = result.audit_trail.iter().map(|call| call.status).collect();
    assert_eq!(statuses, [Some(500)]);
}

#[test]
fn provider_unavailable_two_explorers_that_must_agree_state_different_blocks() {
    let (tx_hash, tx) = carry(vec![commit()]);
    let mut routes = koios_serving(KOIOS, &tx_hash, &tx, 50);
    routes.extend(
        koios_serving(SECOND_KOIOS, &tx_hash, &tx, 50)
            .into_iter()
            .map(|(url, reply)| {
                if url.ends_with("/tx_info") {
                    let moved = Reply::json(&json!([{
                        "tx_hash": tx_hash,
                        "tx_timestamp": BLOCK_TIME + 20,
                        "absolute_slot": BLOCK_SLOT + 1,
                        "block_height": 100,
                    }]));
                    (url, moved)
                } else {
                    (url, reply)
                }
            }),
    );
    let net = Net::of(routes);
    let result = confirm_inclusion_certificate(
        &certificate_for(&tx_hash),
        &ConfirmInclusionCertificateOptions {
            cardano_gateway_chain: Some(vec![KOIOS.to_string(), SECOND_KOIOS.to_string()]),
            min_explorers: Some(2),
            ..through(&net)
        },
    )
    .expect("a result");
    assert_eq!(unconfirmed(&result), Some(Reason::ProviderUnavailable));
    assert!(net.count(SECOND_KOIOS) > 0, "both explorers were asked");
}

#[test]
fn provider_unavailable_the_only_explorer_is_on_the_deny_list_and_is_not_asked() {
    let (tx_hash, tx) = carry(vec![commit()]);
    let net = Net::of(koios_serving(KOIOS, &tx_hash, &tx, 50));
    let result = confirm_inclusion_certificate(
        &certificate_for(&tx_hash),
        &ConfirmInclusionCertificateOptions {
            deny_hosts: Some(vec!["koios.example".to_string()]),
            ..through(&net)
        },
    )
    .expect("a result");
    assert_eq!(unconfirmed(&result), Some(Reason::ProviderUnavailable));
    assert!(net.asked().is_empty());
    let statuses: Vec<Option<u16>> = result.audit_trail.iter().map(|call| call.status).collect();
    assert_eq!(statuses, [None]);
}

#[test]
fn tx_integrity_mismatch_the_explorer_serves_bytes_of_another_transaction() {
    let (tx_hash, _) = carry(vec![commit()]);
    let (_, other_tx) = carry(vec![of_five_leaves()]);
    let net = Net::of(koios_serving(KOIOS, &tx_hash, &other_tx, 50));
    let result = confirm(&certificate_for(&tx_hash), &net);
    assert_eq!(unconfirmed(&result), Some(Reason::TxIntegrityMismatch));
}

#[test]
fn insufficient_confirmations_the_block_can_still_be_replaced() {
    let (tx_hash, tx) = carry(vec![commit()]);
    let file = certificate_for(&tx_hash);
    let net = Net::of(koios_serving(KOIOS, &tx_hash, &tx, 3));
    let result = confirm(&file, &net);
    assert_eq!(
        unconfirmed(&result),
        Some(Reason::InsufficientConfirmations)
    );
    let chain = result.chain.expect("the commitment was found");
    assert_eq!((chain.merkle_index, chain.confirmation_depth), (0, 3));

    // The caller decides how deep is deep enough.
    let lenient = confirm_inclusion_certificate(
        &file,
        &ConfirmInclusionCertificateOptions {
            confirmation_depth_threshold: Some(3),
            ..through(&net)
        },
    )
    .expect("a result");
    assert_eq!(lenient.state, State::Confirmed);
}

#[test]
fn a_block_that_can_still_be_replaced_says_nothing_about_its_time() {
    let (tx_hash, tx) = carry(vec![commit()]);
    let earlier = certificate_as(&tx_hash, "mainnet", BLOCK_TIME - 3600);
    let net = Net::of(koios_serving(KOIOS, &tx_hash, &tx, 3));
    let result = confirm(&earlier, &net);
    assert_eq!(
        unconfirmed(&result),
        Some(Reason::InsufficientConfirmations)
    );
}

// ---------------------------------------------------------------------------
// Arguments, and giving a run up
// ---------------------------------------------------------------------------

fn input_error(
    file: &Value,
    options: &ConfirmInclusionCertificateOptions<'_>,
) -> VerifierInputError {
    match confirm_inclusion_certificate(file, options) {
        Err(VerifyRunError::Input(error)) => error,
        Err(other) => panic!("expected an input error, got {other}"),
        Ok(result) => panic!("expected an input error, got {:?}", result.state),
    }
}

#[test]
fn an_option_it_cannot_work_with_is_refused_before_anything_is_asked() {
    let (tx_hash, tx) = carry(vec![commit()]);
    let net = Net::of(koios_serving(KOIOS, &tx_hash, &tx, 50));
    // Not even a file that is no certificate is answered first.
    for file in [certificate_for(&tx_hash), json!(null)] {
        let cases = [
            (
                "min_explorers",
                ConfirmInclusionCertificateOptions {
                    min_explorers: Some(2),
                    ..through(&net)
                },
            ),
            (
                "cardano_gateway_chain[0]",
                ConfirmInclusionCertificateOptions {
                    cardano_gateway_chain: Some(vec!["ftp://koios.example".to_string()]),
                    ..through(&net)
                },
            ),
            (
                "blockfrost_project_id",
                ConfirmInclusionCertificateOptions {
                    blockfrost_project_id: Some(String::new()),
                    ..through(&net)
                },
            ),
            (
                "limits.explorer_timeout_ms",
                ConfirmInclusionCertificateOptions {
                    limits: VerifyLimits {
                        explorer_timeout_ms: Some(0),
                        ..VerifyLimits::default()
                    },
                    ..through(&net)
                },
            ),
        ];
        for (field, options) in cases {
            let error = input_error(&file, &options);
            assert_eq!(error.code(), "INVALID_INPUT", "{field}");
            assert_eq!(error.field, field);
        }
    }
    assert!(net.asked().is_empty());
}

#[test]
fn a_run_that_was_given_up_before_it_started_asks_nobody() {
    let (tx_hash, tx) = carry(vec![commit()]);
    let net = Net::of(koios_serving(KOIOS, &tx_hash, &tx, 50));
    let gave_up = || true;
    // A file whose math fails needs no request, and has no result either.
    for file in [certificate_for(&tx_hash), json!({ "format": "x" })] {
        let outcome = confirm_inclusion_certificate(
            &file,
            &ConfirmInclusionCertificateOptions {
                cancel: Some(&gave_up),
                ..through(&net)
            },
        );
        assert!(matches!(outcome, Err(VerifyRunError::Cancelled)));
    }
    assert!(net.asked().is_empty());
}

#[test]
fn a_run_that_is_given_up_while_an_explorer_is_asked_has_no_result() {
    let (tx_hash, tx) = carry(vec![commit()]);
    let routes = koios_serving(KOIOS, &tx_hash, &tx, 50);
    let gave_up = Arc::new(AtomicBool::new(false));
    let noted = Arc::clone(&gave_up);
    // The caller gives up while the first answer is on its way. The answer
    // itself is complete and would confirm the file.
    let net = Net::new(move |asked| {
        noted.store(true, Ordering::SeqCst);
        routes
            .iter()
            .find(|(url, _)| *url == asked.url)
            .map_or_else(Reply::fail, |(_, reply)| reply.clone())
    });
    let cancel = || gave_up.load(Ordering::SeqCst);
    let outcome = confirm_inclusion_certificate(
        &certificate_for(&tx_hash),
        &ConfirmInclusionCertificateOptions {
            cancel: Some(&cancel),
            ..through(&net)
        },
    );
    assert!(matches!(outcome, Err(VerifyRunError::Cancelled)));
    assert_eq!(net.urls(), [format!("{KOIOS}/tx_cbor")]);
}
