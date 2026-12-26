//! Replays of the verifier vectors the three SDKs share: host
//! canonicalisation and deny-list decisions, redirect targets, paths of
//! `ipfs://` URIs, text quoted inside a message, the JSON form of record
//! values, and whole runs against explorers that answer from a list.

mod common;

use cardanowall::cbor::decode_canonical_cbor;
use cardanowall::hash::blake2b256;
use cardanowall::poe_standard::quote_for_message;
use cardanowall::verifier::fetch::{
    canonical_host, matches_deny_list, redirect_target, HttpPurpose,
};
use cardanowall::verifier::{
    ipfs_request_path, record_value_to_json, verify_report_to_dict, verify_resolved, verify_tx,
    CardanoNetwork, VerifyResolvedInput, VerifyTxInput,
};
use serde_json::{json, Value};

use common::net::{Net, Reply};
use common::{label309_conformance, read_fixture_json};

fn verifier_vectors(name: &str) -> Value {
    read_fixture_json(
        &std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/verifier")
            .join(name),
    )
}

fn list<'v>(value: &'v Value, key: &str) -> &'v Vec<Value> {
    value[key]
        .as_array()
        .unwrap_or_else(|| panic!("`{key}` must be a list"))
}

fn text<'v>(value: &'v Value, key: &str) -> &'v str {
    value[key]
        .as_str()
        .unwrap_or_else(|| panic!("`{key}` must be text: {value}"))
}

fn texts(value: &Value, key: &str) -> Vec<String> {
    list(value, key)
        .iter()
        .map(|entry| entry.as_str().expect("text").to_string())
        .collect()
}

#[test]
fn deny_hosts_vectors_pin_the_canonical_host_and_every_decision() {
    let vectors = verifier_vectors("deny-hosts.json");
    let canonical = list(&vectors, "canonical");
    assert!(!canonical.is_empty());
    for v in canonical {
        assert_eq!(canonical_host(text(v, "host")), text(v, "canonical"), "{v}");
    }
    let decisions = list(&vectors, "decisions");
    assert!(!decisions.is_empty());
    for v in decisions {
        let url = url::Url::parse(text(v, "url")).expect("a URL");
        assert_eq!(
            matches_deny_list(url.host_str().expect("a host"), &texts(v, "denyHosts")),
            v["denied"].as_bool().expect("denied"),
            "{}",
            text(v, "name")
        );
    }
}

#[test]
fn redirect_vectors_pin_where_a_redirect_answer_may_lead() {
    let vectors = verifier_vectors("redirects.json");
    let vectors = list(&vectors, "vectors");
    assert!(!vectors.is_empty());
    for v in vectors {
        let purpose = match text(v, "purpose") {
            "arweave" => HttpPurpose::Arweave,
            "ipfs" => HttpPurpose::Ipfs,
            "cardano" => HttpPurpose::Cardano,
            other => panic!("unknown purpose {other}"),
        };
        let next = redirect_target(
            purpose,
            &texts(v, "denyHosts"),
            text(v, "startUrl"),
            text(v, "fromUrl"),
            v["location"].as_str(),
        );
        assert_eq!(next.as_deref(), v["next"].as_str(), "{}", text(v, "name"));
    }
}

#[test]
fn ipfs_path_vectors_pin_the_path_that_is_requested_or_declined() {
    let vectors = verifier_vectors("ipfs-paths.json");
    let vectors = list(&vectors, "vectors");
    assert!(!vectors.is_empty());
    for v in vectors {
        assert_eq!(
            ipfs_request_path(text(v, "path")).as_deref(),
            v["requestPath"].as_str(),
            "{}",
            text(v, "name")
        );
    }
}

#[test]
fn quote_vectors_pin_how_foreign_text_appears_in_a_message() {
    let vectors = verifier_vectors("quote.json");
    let vectors = list(&vectors, "vectors");
    assert!(!vectors.is_empty());
    for v in vectors {
        assert_eq!(quote_for_message(text(v, "text")), text(v, "quoted"), "{v}");
    }
}

#[test]
fn record_projection_vectors_pin_the_json_form_of_record_values() {
    let vectors = verifier_vectors("record-projection.json");
    let vectors = list(&vectors, "vectors");
    assert!(!vectors.is_empty());
    for v in vectors {
        let cbor = cardanowall::hex::decode(text(v, "cbor")).expect("hex");
        let value = decode_canonical_cbor(&cbor).expect("canonical CBOR");
        assert_eq!(
            record_value_to_json(&value),
            v["expected"],
            "{}",
            text(v, "name")
        );
    }
}

/// A list of pairs keeps the order of the wire, which a comparison of parsed
/// objects cannot show: this is the text.
#[test]
fn a_map_with_a_key_that_is_not_text_is_written_as_pairs_in_wire_order() {
    // {1: "a", "b": 2}: an integer key sorts before a text key on the wire.
    let value = decode_canonical_cbor(&[0xa2, 0x01, 0x61, 0x61, 0x61, 0x62, 0x02]).expect("CBOR");
    assert_eq!(
        serde_json::to_string(&record_value_to_json(&value)).expect("JSON"),
        r#"[[1,"a"],["b",2]]"#
    );
}

/// The largest metadata label a transaction can carry does not fit the
/// integers a JSON reader holds exactly: the JSON form writes it as digits.
#[test]
fn a_metadata_label_above_2_pow_53_is_text_in_the_json_form() {
    let fixture =
        read_fixture_json(&label309_conformance().join("cardano/tx-envelope-encodings.json"));
    let vector = list(&fixture, "vectors")
        .iter()
        .find(|v| text(v, "name") == "metadata-label-above-2-pow-53")
        .expect("the vector");
    let tx = cardanowall::hex::decode(text(vector, "transaction_cbor_hex")).expect("hex");
    let expected = &vector["expected"];
    let record_body = cardanowall::hex::decode(text(expected, "record_body_hex")).expect("hex");

    let mut input = VerifyResolvedInput::new(
        text(expected, "transaction_body_blake2b256"),
        record_body,
        20,
        1_700_000_000,
    );
    input.tx_cbor = Some(tx);
    let report = verify_resolved(&input).expect("a report");

    assert_eq!(report.metadata_labels, Some(vec![309, u64::MAX]));
    let json = verify_report_to_dict(&report);
    assert_eq!(json["metadataLabels"], json!([309, "18446744073709551615"]));
    assert_eq!(json["verdict"], "valid");
}

fn explorer_input(v: &Value) -> VerifyTxInput<'static> {
    let given = &v["input"];
    let mut input = VerifyTxInput::new(text(given, "txHash"));
    for (key, value) in given.as_object().expect("an input object") {
        match key.as_str() {
            "txHash" => {}
            "cardanoGatewayChain" => {
                input.cardano_gateway_chain = Some(texts(given, "cardanoGatewayChain"));
            }
            "minExplorers" => {
                input.min_explorers =
                    Some(u32::try_from(value.as_u64().expect("a count")).expect("u32"));
            }
            "blockfrostProjectId" => {
                input.blockfrost_project_id = Some(value.as_str().expect("text").to_string());
            }
            "cardanoNetwork" => {
                input.cardano_network = match value.as_str().expect("text") {
                    "mainnet" => CardanoNetwork::Mainnet,
                    "preprod" => CardanoNetwork::Preprod,
                    other => panic!("unknown network {other}"),
                };
            }
            other => panic!("the replay does not know the input member {other}"),
        }
    }
    input
}

#[test]
fn explorer_vectors_replay_one_run_each() {
    let vectors = verifier_vectors("explorers.json");
    let vectors = list(&vectors, "vectors");
    assert!(vectors.len() >= 61, "the file lists {} runs", vectors.len());
    for v in vectors {
        let name = text(v, "name");
        let responses = list(v, "responses").clone();
        // A request the vector does not list is a failure of the
        // implementation: it is answered with HTTP 500 and reported below.
        let net = Net::new(move |asked| {
            responses
                .iter()
                .find(|r| r["url"] == asked.url.as_str() && r["method"] == asked.method.as_str())
                .map_or(Reply::Body(599, Vec::new()), |listed| {
                    let body = match listed.get("json") {
                        Some(json) => serde_json::to_vec(json).expect("JSON"),
                        None => listed["text"].as_str().unwrap_or("").as_bytes().to_vec(),
                    };
                    let status = u16::try_from(listed["status"].as_u64().expect("status"));
                    Reply::Body(status.expect("a status"), body)
                })
        });
        let mut input = explorer_input(v);
        input.fetch_outbound = Some(&net);
        let report = verify_tx(&input).unwrap_or_else(|e| panic!("{name}: no report: {e}"));

        let unlisted: Vec<String> = report
            .audit_trail
            .iter()
            .filter(|row| row.status == Some(599))
            .map(|row| row.url.clone())
            .collect();
        assert!(unlisted.is_empty(), "{name}: asked unlisted {unlisted:?}");

        let expected = &v["expected"];
        assert_eq!(json!(net.urls()), expected["requests"], "{name}: requests");
        let json = verify_report_to_dict(&report);
        let codes: Vec<&str> = report
            .issues
            .iter()
            .map(|issue| issue.code.code())
            .collect();
        assert_eq!(json!(codes), expected["issues"], "{name}: issues");
        for member in [
            "verdict",
            "network",
            "confirmationDepth",
            "block_time",
            "block_slot",
            "chainFactSources",
        ] {
            assert_eq!(json.get(member), expected.get(member), "{name}: {member}");
        }
    }
}

/// The hash a vector asks for is the hash of the body it serves: the replay
/// would prove little if the explorers of the vectors could not be bound.
#[test]
fn the_first_explorer_vector_serves_the_transaction_it_names() {
    let vectors = verifier_vectors("explorers.json");
    let first = &list(&vectors, "vectors")[0];
    let cbor = first["responses"][0]["json"][0]["cbor"]
        .as_str()
        .expect("cbor");
    let tx = cardanowall::hex::decode(cbor).expect("hex");
    let slices = cardanowall::verifier::slice_tx(&tx).expect("a transaction");
    assert_eq!(
        cardanowall::hex::encode(&blake2b256(&slices.tx_body)),
        text(&first["input"], "txHash")
    );
}
