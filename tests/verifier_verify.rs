//! The verifier pipeline, from a transaction hash and from a record body the
//! caller holds.
//!
//! The reference reports are replayed first: for each record of the corpus a
//! network answers what was captured, `verify_tx` runs, and the JSON form of
//! the report must equal the recorded one. The focused cases build real
//! transactions (the body commits to the auxiliary data, the hash is the hash
//! of the body, the record is carried under label 309) and assert on the
//! verdict, the issues, the entries of the claims and the requests made.

mod common;

use cardanowall::cbor::{encode_canonical_cbor, CborValue};
use cardanowall::cose::{cose_sign1_label309_build, CoseHeader, Label309Signer};
use cardanowall::hash::blake2b256;
use cardanowall::poe_standard::{
    encode_record_body_for_signing, EncodeRecordOptions, ErrorCode, ItemEntry, PathSegment,
    PoeRecord, SigEntry,
};
use cardanowall::seed_derive::derive_ed25519_keypair;
use cardanowall::verifier::fetch::{Limit, VerifyLimits};
use cardanowall::verifier::{
    verify_record_signatures, verify_report_to_dict, verify_resolved, verify_tx, CardanoNetwork,
    ChainFactSource, ContentCheck, Decryption, Profile, SigFailureReason, Verdict, VerifyReport,
    VerifyResolvedInput, VerifyRunError, VerifyTxInput, ARWEAVE_GATEWAY_DEFAULTS,
};
use serde_json::{json, Value};

use common::chain::{
    body_of, issue_codes, issue_lines, koios_serving, record_of, tx_carrying, BLOCK_SLOT,
    BLOCK_TIME, KOIOS,
};
use common::net::{Net, Reply};
use common::sdk_ts_fixtures;

const CONFORMANCE_DENY: [&str; 4] = [
    "operator.example",
    "*.operator.example",
    "localhost",
    "127.0.0.1",
];

/// A record of one hash-only item.
fn core_record(fill: u8) -> PoeRecord {
    record_of(vec![ItemEntry {
        hashes: vec![("sha2-256".to_string(), vec![fill; 32])],
        uris: None,
        enc: None,
    }])
}

/// A run from the hash of a transaction that `net` serves through Koios.
fn run_tx(net: &Net, tx_hash: &str, adjust: impl FnOnce(&mut VerifyTxInput<'_>)) -> VerifyReport {
    let mut input = VerifyTxInput::new(tx_hash);
    input.cardano_gateway_chain = Some(vec![KOIOS.to_string()]);
    input.fetch_outbound = Some(net);
    adjust(&mut input);
    verify_tx(&input).expect("a report")
}

/// A run over `record`, carried by a transaction 20 blocks deep.
fn run_record(record: &PoeRecord, adjust: impl FnOnce(&mut VerifyTxInput<'_>)) -> VerifyReport {
    let (tx_hash, tx) = tx_carrying(&body_of(record), &[]);
    let net = Net::of(koios_serving(KOIOS, &tx_hash, &tx, 20));
    run_tx(&net, &tx_hash, adjust)
}

// ---------------------------------------------------------------------------
// The reference reports
// ---------------------------------------------------------------------------

fn load_corpus() -> Vec<Value> {
    let path = common::sdk_py_fixtures().join("mainnet-corpus.json");
    common::read_fixture_json(&path)["records"]
        .as_array()
        .expect("corpus.records is a list")
        .clone()
}

/// A network that answers what was captured for one record of the corpus,
/// as compact JSON: the sizes in the recorded audit trail are those of that
/// form.
fn net_of_corpus_record(record: &Value) -> Net {
    let captures = record["captured_gateway_responses"].clone();
    Net::new(move |asked| {
        let capture = |key: &str| {
            captures
                .get(key)
                .map(|value| Reply::Body(200, serde_json::to_vec(value).expect("JSON")))
        };
        let url = asked.url.as_str();
        let reply = if url.ends_with("/tx_cbor") {
            capture("koios_tx_cbor")
        } else if url.ends_with("/tx_info") {
            capture("koios_tx_info")
        } else if url.ends_with("/tip") {
            capture("koios_tip")
        } else if url.ends_with("/blocks/latest") {
            capture("blockfrost_blocks_latest")
        } else if url.ends_with("/cbor") && url.contains("/txs/") {
            capture("blockfrost_tx_cbor")
        } else if url.contains("/txs/") {
            capture("blockfrost_tx")
        } else {
            captures
                .get("arweave_responses")
                .and_then(Value::as_object)
                .and_then(|served| {
                    served
                        .iter()
                        .find(|(txid, _)| url.ends_with(&format!("/{txid}")))
                })
                .and_then(|(_, body)| hex::decode(body.as_str()?).ok())
                .map(|bytes| Reply::Body(200, bytes))
        };
        reply.unwrap_or_else(|| Reply::Fail(format!("nothing was captured for {url}")))
    })
}

/// The JSON form with the one member no two runs agree on written as the
/// reference reports write it.
fn reference_form(report: &VerifyReport) -> Value {
    let mut json = verify_report_to_dict(report);
    for row in json["auditTrail"].as_array_mut().expect("auditTrail") {
        row["durationMs"] = json!(0);
    }
    json
}

#[test]
fn corpus_replay_matches_the_reference_reports() {
    let corpus = load_corpus();
    assert!(
        corpus.len() >= 100,
        "the corpus has {} records",
        corpus.len()
    );
    let deny: Vec<String> = CONFORMANCE_DENY.iter().map(|s| (*s).to_string()).collect();

    for record in &corpus {
        let tx_hash = record["tx_hash"].as_str().expect("tx_hash");
        let net = net_of_corpus_record(record);
        let keyring: Vec<Decryption> = record
            .get("recipient_secret_keys")
            .and_then(Value::as_array)
            .map(|entries| {
                entries
                    .iter()
                    .map(|entry| Decryption::Recipient {
                        recipient_secret_key: hex::decode(
                            entry["secret_key"].as_str().expect("secret_key"),
                        )
                        .expect("hex"),
                    })
                    .collect()
            })
            .unwrap_or_default();

        let mut input = VerifyTxInput::new(tx_hash);
        if record.get("provider").and_then(Value::as_str) == Some("blockfrost") {
            input.cardano_gateway_chain = Some(vec![]);
            input.blockfrost_project_id = Some("corpus".to_string());
        } else {
            input.cardano_gateway_chain = Some(vec!["https://api.koios.rest/api/v1".to_string()]);
        }
        // One gateway, the one whose answers were captured: the default
        // rotation has a test of its own.
        input.arweave_gateway_chain = Some(vec!["https://arweave.net".to_string()]);
        if !keyring.is_empty() {
            input.decryption = Some(keyring);
        }
        input.deny_hosts = Some(deny.clone());
        input.fetch_outbound = Some(&net);

        let report = verify_tx(&input).expect("a report");
        let expected = common::read_fixture_json(
            &sdk_ts_fixtures()
                .join("verify-reports")
                .join(format!("{tx_hash}.json")),
        );
        assert_eq!(reference_form(&report), expected, "report of {tx_hash}");
        assert_eq!(
            report.verdict.as_str(),
            record["expected_verdict"]
                .as_str()
                .expect("expected_verdict"),
            "verdict of {tx_hash}"
        );
        assert!(
            report
                .audit_trail
                .iter()
                .all(|call| !call.url.contains("operator.example")),
            "a request of {tx_hash} went to a denied host"
        );
    }
}

/// The gateways asked when a caller names none. The replay above names its
/// own, so that a change of this list is made here and nowhere by accident.
#[test]
fn arweave_gateway_defaults_is_the_production_rotation() {
    assert_eq!(
        ARWEAVE_GATEWAY_DEFAULTS,
        [
            "https://turbo-gateway.com",
            "https://arweave.net",
            "https://permagate.io",
        ]
    );
}

// ---------------------------------------------------------------------------
// From a transaction hash
// ---------------------------------------------------------------------------

#[test]
fn a_hash_only_record_deep_enough_is_valid_and_names_who_stated_the_chain_facts() {
    let report = run_record(&core_record(0x11), |_| {});
    assert_eq!(report.verdict, Verdict::Valid);
    assert_eq!(report.verdict.exit_code(), 0);
    assert!(report.issues.is_empty());
    assert_eq!(report.items.len(), 1);
    assert_eq!(report.items[0].content_check, ContentCheck::NotChecked);
    assert_eq!(report.confirmation_depth, Some(20));
    assert_eq!(report.block_time, Some(BLOCK_TIME));
    assert_eq!(report.block_slot, Some(BLOCK_SLOT));
    assert_eq!(
        report.chain_fact_sources,
        Some(vec![ChainFactSource::Explorer {
            provider: cardanowall::verifier::ExplorerProvider::Koios,
            url: KOIOS.to_string(),
            confirmation_depth: 20,
            block_time: BLOCK_TIME,
            block_slot: BLOCK_SLOT,
        }])
    );
    assert_eq!(report.metadata_labels, Some(vec![309]));
    assert_eq!(report.audit_trail.len(), 3);
}

#[test]
fn a_transaction_below_the_threshold_is_pending_and_nothing_else_is_checked() {
    let record = record_of(vec![common::chain::item_of(
        b"content",
        &[common::chain::ar('a')],
    )]);
    let (tx_hash, tx) = tx_carrying(&body_of(&record), &[]);
    let net = Net::of(koios_serving(KOIOS, &tx_hash, &tx, 3));
    let report = run_tx(&net, &tx_hash, |_| {});
    assert_eq!(report.verdict, Verdict::Pending);
    assert_eq!(report.verdict.exit_code(), 3);
    assert_eq!(issue_lines(&report), ["INSUFFICIENT_CONFIRMATIONS info "]);
    assert_eq!(report.items[0].content_check, ContentCheck::NotChecked);
    assert!(report.record.is_some());
    // No gateway was asked for the content.
    assert_eq!(net.urls().len(), 3);
}

#[test]
fn a_transaction_nobody_serves_is_unverifiable() {
    let net = Net::silent();
    let report = run_tx(&net, &"ab".repeat(32), |_| {});
    assert_eq!(report.verdict, Verdict::Unverifiable);
    assert_eq!(report.verdict.exit_code(), 2);
    assert_eq!(issue_lines(&report), ["PROVIDER_UNAVAILABLE error "]);
    assert!(report.record.is_none());
    assert!(report.confirmation_depth.is_none());
    assert!(report.chain_fact_sources.is_none());
}

#[test]
fn bytes_that_are_not_the_transaction_asked_for_are_an_integrity_mismatch() {
    let (_, tx) = tx_carrying(&body_of(&core_record(0x22)), &[]);
    let asked_for = "cd".repeat(32);
    let net = Net::of(koios_serving(KOIOS, &asked_for, &tx, 20));
    let report = run_tx(&net, &asked_for, |_| {});
    assert_eq!(report.verdict, Verdict::Unverifiable);
    assert_eq!(issue_codes(&report), ["TX_INTEGRITY_MISMATCH"]);
    assert!(report.record.is_none());
    assert!(report.tx_summary.is_none());
}

/// A transaction with the given auxiliary data, bound to its hash.
fn tx_with_aux(aux: &CborValue) -> (String, Vec<u8>) {
    let aux_bytes = encode_canonical_cbor(aux).expect("aux");
    let body = CborValue::Map(vec![(
        CborValue::Unsigned(7),
        CborValue::Bytes(blake2b256(&aux_bytes).to_vec()),
    )]);
    let body_bytes = encode_canonical_cbor(&body).expect("body");
    let mut tx = vec![0x84];
    tx.extend_from_slice(&body_bytes);
    tx.extend_from_slice(&[0xa0, 0xf5]);
    tx.extend_from_slice(&aux_bytes);
    (hex::encode(blake2b256(&body_bytes)), tx)
}

#[test]
fn a_bound_transaction_without_label_309_fails_with_metadata_not_found() {
    let (tx_hash, tx) = tx_with_aux(&CborValue::Map(vec![(
        CborValue::Unsigned(674),
        CborValue::Text("another label".to_string()),
    )]));
    let net = Net::of(koios_serving(KOIOS, &tx_hash, &tx, 20));
    let report = run_tx(&net, &tx_hash, |_| {});
    assert_eq!(report.verdict, Verdict::Failed);
    assert_eq!(report.verdict.exit_code(), 1);
    assert_eq!(issue_lines(&report), ["METADATA_NOT_FOUND error "]);
    // The transaction is the one asked for, and is described.
    assert_eq!(report.metadata_labels, Some(vec![674]));
}

#[test]
fn a_label_309_value_that_is_no_chunk_array_fails_the_record() {
    let (tx_hash, tx) = tx_with_aux(&CborValue::Map(vec![(
        CborValue::Unsigned(309),
        CborValue::Map(vec![(
            CborValue::Text("v".to_string()),
            CborValue::Unsigned(1),
        )]),
    )]));
    let net = Net::of(koios_serving(KOIOS, &tx_hash, &tx, 20));
    let report = run_tx(&net, &tx_hash, |_| {});
    assert_eq!(report.verdict, Verdict::Failed);
    assert_eq!(issue_codes(&report), ["MALFORMED_CBOR"]);
    assert!(report.record.is_none());
}

#[test]
fn an_explorer_on_the_deny_list_ends_the_run_before_anything_is_sent_to_it() {
    let net = Net::silent();
    let report = run_tx(&net, &"ab".repeat(32), |input| {
        input.cardano_gateway_chain = Some(vec!["https://api.operator.example/v1".to_string()]);
        input.deny_hosts = Some(vec!["*.operator.example".to_string()]);
    });
    // A run set up to ask a host it must not ask is refused as a whole.
    assert_eq!(report.verdict, Verdict::Failed);
    assert_eq!(issue_codes(&report), ["SERVICE_INDEPENDENCE_VIOLATION"]);
    assert!(net.urls().is_empty(), "nothing may reach a denied host");
    assert_eq!(report.audit_trail.len(), 1);
    assert_eq!(report.audit_trail[0].status, None);
}

#[test]
fn a_structural_fault_of_the_record_fails_it_and_no_record_is_reported() {
    // An item without hashes is not a record.
    let record = record_of(vec![ItemEntry {
        hashes: Vec::new(),
        uris: None,
        enc: None,
    }]);
    let body = encode_canonical_cbor(&record.to_cbor()).expect("CBOR");
    let (tx_hash, tx) = tx_carrying(&body, &[]);
    let net = Net::of(koios_serving(KOIOS, &tx_hash, &tx, 20));
    let report = run_tx(&net, &tx_hash, |_| {});
    assert_eq!(report.verdict, Verdict::Failed);
    assert!(report.record.is_none());
    assert!(report.items.is_empty());
    assert!(!report.issues.is_empty());
}

// ---------------------------------------------------------------------------
// Record signatures
// ---------------------------------------------------------------------------

/// A record signed by the key of `seed`, with `alg` in the protected header
/// and the key as the protected `kid`.
fn signed_record(seed: u8, alg: i64, fill: u8) -> (PoeRecord, [u8; 32]) {
    let identity = derive_ed25519_keypair(&[seed; 32]).expect("a key pair");
    let mut record = core_record(fill);
    let body = encode_record_body_for_signing(&record, &EncodeRecordOptions::default())
        .expect("the signed body");
    let protected = CoseHeader::new()
        .with_int(1, CborValue::int(alg))
        .with_int(4, CborValue::bytes(identity.public_key.to_vec()));
    let cose = cose_sign1_label309_build(
        &protected,
        &CoseHeader::new(),
        &body,
        Label309Signer::Seed(&identity.secret_key),
    )
    .expect("a signature");
    record.sigs = Some(vec![SigEntry {
        cose_sign1: cose,
        cose_key: None,
    }]);
    (record, identity.public_key)
}

#[test]
fn a_signature_is_skipped_under_the_core_profile_and_verified_from_signed_on() {
    let (record, public_key) = signed_record(0x07, -8, 0x44);

    let core = run_record(&record, |input| input.profile = Profile::Core);
    assert_eq!(core.verdict, Verdict::Valid);
    assert!(core.record_signatures.is_none());
    assert_eq!(issue_lines(&core), ["OUT_OF_PROFILE_SKIPPED info sigs"]);

    let signed = run_record(&record, |input| input.profile = Profile::Signed);
    assert_eq!(signed.verdict, Verdict::Valid);
    let checks = signed.record_signatures.expect("the signature was checked");
    assert_eq!(checks.len(), 1);
    assert!(checks[0].valid);
    assert_eq!(
        checks[0].signer_pub.as_deref(),
        Some(hex::encode(public_key).as_str())
    );
}

#[test]
fn a_signature_that_does_not_verify_fails_the_record_at_its_entry() {
    let (mut record, _) = signed_record(0x09, -8, 0x55);
    let sigs = record.sigs.as_mut().expect("sigs");
    let last = sigs[0].cose_sign1.len() - 1;
    sigs[0].cose_sign1[last] ^= 0x01;

    let report = run_record(&record, |_| {});
    assert_eq!(report.verdict, Verdict::Failed);
    assert_eq!(issue_lines(&report), ["SIGNATURE_INVALID error sigs.0"]);
    let checks = report.record_signatures.expect("the signature was checked");
    assert_eq!(checks[0].reason, Some(SigFailureReason::SignatureInvalid));
}

#[test]
fn an_algorithm_this_verifier_does_not_check_is_unsupported_once_and_never_invalid() {
    // -7 is registered (ES256) and not implemented; -9999 is no algorithm.
    for alg in [-7, -9999] {
        let (record, _) = signed_record(0x0b, alg, 0x77);
        let report = run_record(&record, |_| {});
        assert_eq!(report.verdict, Verdict::Valid, "alg {alg}");
        assert_eq!(
            issue_lines(&report),
            ["SIGNATURE_UNSUPPORTED info sigs.0"],
            "alg {alg}"
        );
        let checks = report.record_signatures.expect("the entry was looked at");
        assert_eq!(checks[0].verdict_str(), "unsupported", "alg {alg}");
        assert_eq!(
            checks[0].signer_pub, None,
            "no key is looked for, alg {alg}"
        );
    }
}

/// A COSE_Key of an Ed25519 key with further members.
fn cose_key_with(extra: Vec<(i64, CborValue)>) -> Vec<u8> {
    let mut members = vec![
        (1, CborValue::Unsigned(1)),
        (3, CborValue::int(-8)),
        (-1, CborValue::Unsigned(6)),
        (-2, CborValue::Bytes(vec![0x42; 32])),
    ];
    members.extend(extra);
    let key = CborValue::Map(
        members
            .into_iter()
            .map(|(label, value)| (CborValue::int(label), value))
            .collect(),
    );
    encode_canonical_cbor(&key).expect("a COSE_Key")
}

#[test]
fn private_key_material_in_a_cose_key_is_found_first_and_under_every_algorithm() {
    let leaked = cose_key_with(vec![(-4, CborValue::Bytes(vec![0x01; 32]))]);
    // Under an algorithm that is checked, one that is not, and beside a
    // cose_sign1 that is not even CBOR: the leak is what is reported.
    let entries = [
        signed_record(0x0c, -8, 0x01).0.sigs.expect("sigs")[0]
            .cose_sign1
            .clone(),
        signed_record(0x0c, -7, 0x01).0.sigs.expect("sigs")[0]
            .cose_sign1
            .clone(),
        vec![0xff, 0xff],
    ];
    for cose_sign1 in entries {
        let mut record = core_record(0x01);
        record.sigs = Some(vec![SigEntry {
            cose_sign1,
            cose_key: Some(leaked.clone()),
        }]);
        let checks = verify_record_signatures(&record, CardanoNetwork::Mainnet);
        assert_eq!(
            checks[0].reason,
            Some(SigFailureReason::SigPrivateKeyLeaked)
        );
        assert_eq!(checks[0].verdict_str(), "invalid");
        assert_eq!(checks[0].signer_pub, None);
    }

    // The public members of a key are not taken for private ones.
    let mut record = core_record(0x01);
    record.sigs = Some(vec![SigEntry {
        cose_sign1: vec![0xff, 0xff],
        cose_key: Some(cose_key_with(Vec::new())),
    }]);
    let checks = verify_record_signatures(&record, CardanoNetwork::Mainnet);
    assert_eq!(
        checks[0].reason,
        Some(SigFailureReason::MalformedSigCoseSign1)
    );
}

// ---------------------------------------------------------------------------
// From a record body the caller holds
// ---------------------------------------------------------------------------

fn resolved(record: &PoeRecord, tx_hash: &str) -> VerifyResolvedInput<'static> {
    VerifyResolvedInput::new(tx_hash, body_of(record), 20, BLOCK_TIME)
}

#[test]
fn a_supplied_record_body_is_verified_and_the_chain_facts_are_the_callers_word() {
    let record = core_record(0x33);
    let mut input = resolved(&record, &"ab".repeat(32));
    input.block_slot = Some(77);
    let report = verify_resolved(&input).expect("a report");
    assert_eq!(report.verdict, Verdict::Valid);
    assert_eq!(report.confirmation_depth, Some(20));
    assert_eq!(report.block_slot, Some(77));
    assert_eq!(
        report.chain_fact_sources,
        Some(vec![ChainFactSource::Caller {
            confirmation_depth: 20,
            block_time: BLOCK_TIME,
            block_slot: Some(77),
        }])
    );
    // Nothing was asked of anybody, and without the transaction nothing
    // describes it.
    assert!(report.audit_trail.is_empty());
    assert!(report.tx_summary.is_none() && report.metadata_labels.is_none());
    let json = verify_report_to_dict(&report);
    assert_eq!(
        json["chainFactSources"],
        json!([{ "source": "caller", "confirmationDepth": 20, "block_time": BLOCK_TIME, "block_slot": 77 }])
    );
}

#[test]
fn a_supplied_depth_below_the_threshold_is_pending() {
    let record = core_record(0x33);
    let mut input = resolved(&record, &"ab".repeat(32));
    input.confirmation_depth = 1;
    let report = verify_resolved(&input).expect("a report");
    assert_eq!(report.verdict, Verdict::Pending);
    assert_eq!(issue_codes(&report), ["INSUFFICIENT_CONFIRMATIONS"]);
}

#[test]
fn a_supplied_transaction_binds_the_record_body_to_the_hash() {
    let record = core_record(0x34);
    let (tx_hash, tx) = tx_carrying(&body_of(&record), &[]);
    let mut input = resolved(&record, &tx_hash);
    input.tx_cbor = Some(tx.clone());
    let report = verify_resolved(&input).expect("a report");
    assert_eq!(report.verdict, Verdict::Valid);
    assert_eq!(report.metadata_labels, Some(vec![309]));
    assert!(report.record.is_some());

    // The same transaction under another hash is not the transaction asked
    // for.
    let mut input = resolved(&record, &"ef".repeat(32));
    input.tx_cbor = Some(tx.clone());
    let report = verify_resolved(&input).expect("a report");
    assert_eq!(report.verdict, Verdict::Unverifiable);
    assert_eq!(issue_lines(&report), ["TX_INTEGRITY_MISMATCH error "]);
    assert!(report.record.is_none() && report.metadata_labels.is_none());

    // Another record body beside the transaction is not what it carries,
    // and the transaction is then not described either.
    let mut input = resolved(&core_record(0x35), &tx_hash);
    input.tx_cbor = Some(tx);
    let report = verify_resolved(&input).expect("a report");
    assert_eq!(report.verdict, Verdict::Unverifiable);
    assert_eq!(issue_lines(&report), ["TX_INTEGRITY_MISMATCH error "]);
    assert!(report.record.is_none());
    assert!(report.metadata_labels.is_none() && report.tx_summary.is_none());

    // Bytes that are no transaction at all.
    let mut input = resolved(&record, &tx_hash);
    input.tx_cbor = Some(vec![0x01, 0x02]);
    let report = verify_resolved(&input).expect("a report");
    assert_eq!(issue_lines(&report), ["TX_INTEGRITY_MISMATCH error "]);
}

#[test]
fn a_supplied_transaction_of_another_network_is_an_integrity_mismatch() {
    let record = core_record(0x36);
    // Body key 15 is the network id: 0 names a test network.
    let (tx_hash, tx) = tx_carrying(&body_of(&record), &[(15, CborValue::Unsigned(0))]);
    let mut input = resolved(&record, &tx_hash);
    input.tx_cbor = Some(tx.clone());
    let report = verify_resolved(&input).expect("a report");
    assert_eq!(report.verdict, Verdict::Unverifiable);
    assert_eq!(issue_lines(&report), ["TX_INTEGRITY_MISMATCH error "]);
    assert!(report.record.is_none() && report.tx_summary.is_none());

    input.cardano_network = CardanoNetwork::Preprod;
    let report = verify_resolved(&input).expect("a report");
    assert_eq!(report.verdict, Verdict::Valid);
    assert_eq!(report.network, "cardano:preprod");
}

#[test]
fn a_supplied_slot_outside_the_validity_interval_of_the_transaction_is_an_integrity_mismatch() {
    let record = core_record(0x37);
    // Body key 8 is invalid_before, key 3 invalid_hereafter: the transaction
    // could be included in the slots 1000 to 1999.
    let fields = [
        (3, CborValue::Unsigned(2000)),
        (8, CborValue::Unsigned(1000)),
    ];
    let (tx_hash, tx) = tx_carrying(&body_of(&record), &fields);
    let verdict_at = |slot: Option<u64>| {
        let mut input = resolved(&record, &tx_hash);
        input.tx_cbor = Some(tx.clone());
        input.block_slot = slot;
        verify_resolved(&input).expect("a report")
    };
    for inside in [Some(1000), Some(1999), None] {
        assert_eq!(verdict_at(inside).verdict, Verdict::Valid, "{inside:?}");
    }
    for outside in [999, 2000] {
        let report = verdict_at(Some(outside));
        assert_eq!(report.verdict, Verdict::Unverifiable, "{outside}");
        assert_eq!(issue_lines(&report), ["TX_INTEGRITY_MISMATCH error "]);
        assert!(report.record.is_none(), "no record at slot {outside}");
        assert!(
            report.tx_summary.is_none() && report.metadata_labels.is_none(),
            "no transaction fields at slot {outside}"
        );
        assert!(
            report.issues[0].message.contains(&outside.to_string()),
            "{}",
            report.issues[0].message
        );
    }
}

#[test]
fn a_keyring_under_a_profile_that_does_not_decrypt_is_reported_as_unused() {
    let sealed = common::chain::seal_to_keys(b"secret", &[1], &[]);
    let record = record_of(vec![sealed.item]);
    let mut input = resolved(&record, &"ab".repeat(32));
    input.profile = Profile::Sealed;
    input.decryption = Some(vec![Decryption::Recipient {
        recipient_secret_key: common::chain::recipient_key(1),
    }]);
    let report = verify_resolved(&input).expect("a report");
    assert_eq!(report.verdict, Verdict::Valid);
    assert_eq!(
        issue_lines(&report),
        ["OUT_OF_PROFILE_SKIPPED info items.0.enc"]
    );
    assert_eq!(report.items[0].content_check, ContentCheck::NotChecked);
    assert!(report.items[0].decryption.is_none());
    assert_eq!(
        report.issues[0].path,
        vec![
            PathSegment::Key("items".to_string()),
            PathSegment::Index(0),
            PathSegment::Key("enc".to_string())
        ]
    );
    assert_eq!(report.issues[0].code, ErrorCode::OutOfProfileSkipped);
}

// ---------------------------------------------------------------------------
// Arguments
// ---------------------------------------------------------------------------

/// The field an input error names, after making sure nothing was asked of
/// the network.
fn refused_field(outcome: Result<VerifyReport, VerifyRunError>, net: &Net) -> String {
    assert!(
        net.urls().is_empty(),
        "an argument is checked before a request"
    );
    match outcome {
        Err(VerifyRunError::Input(error)) => {
            assert_eq!(error.code(), "INVALID_INPUT");
            error.field
        }
        Err(other) => panic!("expected an input error, got {other}"),
        Ok(report) => panic!("expected an input error, got a {:?} report", report.verdict),
    }
}

#[test]
fn every_argument_of_verify_tx_is_checked_before_the_first_request() {
    type Adjust = Box<dyn Fn(&mut VerifyTxInput<'_>)>;
    let cases: Vec<(&str, Adjust)> = vec![
        ("tx_hash", Box::new(|i| i.tx_hash = "abc".to_string())),
        ("tx_hash", Box::new(|i| i.tx_hash = "zz".repeat(32))),
        (
            "limits.max_fetch_bytes",
            Box::new(|i| i.limits.max_fetch_bytes = Some(0)),
        ),
        (
            "limits.connect_timeout_ms",
            Box::new(|i| i.limits.connect_timeout_ms = Some(0)),
        ),
        (
            "limits.run_timeout_ms",
            Box::new(|i| i.limits.run_timeout_ms = Limit::At(0)),
        ),
        (
            "limits.max_fetch_attempts",
            Box::new(|i| i.limits.max_fetch_attempts = Limit::At(1 << 60)),
        ),
        (
            "arweave_gateway_chain[1]",
            Box::new(|i| {
                i.arweave_gateway_chain =
                    Some(vec!["https://gw.example".into(), "ftp://gw.example".into()]);
            }),
        ),
        (
            "ipfs_gateway_chain[0]",
            Box::new(|i| i.ipfs_gateway_chain = Some(vec!["https://user:pw@ipfs.example".into()])),
        ),
        (
            "ipfs_gateway_chain[0]",
            Box::new(|i| i.ipfs_gateway_chain = Some(vec!["https://ipfs.example/?a=1".into()])),
        ),
        (
            "cardano_gateway_chain[0]",
            Box::new(|i| i.cardano_gateway_chain = Some(vec!["not an address".into()])),
        ),
        (
            "cardano_gateway_chain",
            Box::new(|i| i.cardano_gateway_chain = Some(Vec::new())),
        ),
        (
            "blockfrost_project_id",
            Box::new(|i| i.blockfrost_project_id = Some(String::new())),
        ),
        ("min_explorers", Box::new(|i| i.min_explorers = Some(0))),
        ("min_explorers", Box::new(|i| i.min_explorers = Some(2))),
        (
            "decryption[1].recipient_secret_key",
            Box::new(|i| {
                i.decryption = Some(vec![
                    Decryption::Passphrase {
                        passphrase: "p".into(),
                    },
                    Decryption::Recipient {
                        recipient_secret_key: vec![0; 31],
                    },
                ]);
            }),
        ),
    ];
    for (field, adjust) in cases {
        let net = Net::silent();
        let mut input = VerifyTxInput::new("ab".repeat(32));
        input.cardano_gateway_chain = Some(vec![KOIOS.to_string()]);
        input.fetch_outbound = Some(&net);
        adjust(&mut input);
        assert_eq!(refused_field(verify_tx(&input), &net), field);
    }
}

#[test]
fn the_chain_facts_a_caller_states_are_checked_too() {
    type Adjust = Box<dyn Fn(&mut VerifyResolvedInput<'_>)>;
    let cases: Vec<(&str, Adjust)> = vec![
        ("confirmation_depth", Box::new(|i| i.confirmation_depth = 0)),
        (
            "confirmation_depth",
            Box::new(|i| i.confirmation_depth = 1 << 53),
        ),
        ("block_time", Box::new(|i| i.block_time = 253_402_300_800)),
        ("block_slot", Box::new(|i| i.block_slot = Some(1 << 53))),
        ("tx_hash", Box::new(|i| i.tx_hash = String::new())),
    ];
    for (field, adjust) in cases {
        let net = Net::silent();
        let mut input = resolved(&core_record(0x01), &"ab".repeat(32));
        input.fetch_outbound = Some(&net);
        adjust(&mut input);
        assert_eq!(refused_field(verify_resolved(&input), &net), field);
    }
}

#[test]
fn two_spellings_of_one_base_address_are_one_explorer_and_one_gateway() {
    let record = record_of(vec![common::chain::item_of(
        b"content",
        &[common::chain::ar('a')],
    )]);
    let (tx_hash, tx) = tx_carrying(&body_of(&record), &[]);
    // The first spelling is the one requests are built from and reports
    // name.
    let spelled = "HTTPS://Koios.Example:443/api/v1/";
    let asked_at = "HTTPS://Koios.Example:443/api/v1";
    let mut routes = koios_serving(asked_at, &tx_hash, &tx, 20);
    routes.push((
        format!("https://GW.example/{}", common::chain::txid('a')),
        Reply::ok(b"content"),
    ));
    let net = Net::of(routes);
    let report = run_tx(&net, &tx_hash, |input| {
        input.cardano_gateway_chain = Some(vec![spelled.to_string(), KOIOS.to_string()]);
        input.arweave_gateway_chain = Some(vec![
            "https://GW.example".to_string(),
            "https://gw.example:443/".to_string(),
        ]);
        // Two explorers would be needed, and there is only one.
        input.min_explorers = Some(1);
    });
    assert_eq!(report.verdict, Verdict::Valid, "{:?}", issue_lines(&report));
    assert_eq!(report.items[0].content_check, ContentCheck::Checked);
    assert_eq!(net.urls().len(), 4, "{:?}", net.urls());
    match &report.chain_fact_sources.expect("sources")[0] {
        ChainFactSource::Explorer { url, .. } => assert_eq!(url, asked_at),
        other => panic!("{other:?}"),
    }

    // Asked for two explorers, the two spellings do not make two.
    let silent = Net::silent();
    let mut input = VerifyTxInput::new(&tx_hash);
    input.cardano_gateway_chain = Some(vec![spelled.to_string(), KOIOS.to_string()]);
    input.min_explorers = Some(2);
    input.fetch_outbound = Some(&silent);
    assert_eq!(refused_field(verify_tx(&input), &silent), "min_explorers");
}

#[test]
fn limits_of_the_run_are_part_of_the_input_and_have_defaults() {
    let limits = VerifyLimits::default();
    assert_eq!(limits.max_fetch_bytes, None);
    assert_eq!(limits.run_timeout_ms, Limit::Default);
    assert_eq!(VerifyTxInput::new("00").limits, limits);
}
