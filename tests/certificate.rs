//! The inclusion certificate without the network: reading and recomputing a
//! file (driven by the shared reading vectors), building one, and the CBOR
//! proof whose bytes every implementation must reproduce.

mod common;

use cardanowall::cbor::{decode_canonical_cbor, CborValue};
use cardanowall::certificate::{
    build_inclusion_certificate, encode_cose_inclusion_proof, encode_ietf_inclusion_proof,
    read_inclusion_certificate, verify_inclusion_certificate, BuildCertificateError,
    CertificateAnchor, CertificateMerkle, CertificateTarget, CoseInclusionProofError,
    InclusionCertificateItem, InclusionCertificateItemReason, InclusionCertificateRejection,
    InclusionCertificateV1, InclusionCertificateVerifyResult,
};
use cardanowall::hash::sha256;
use cardanowall::hex;
use cardanowall::merkle::merkle_root;
use cardanowall::poe_standard::PathSegment;
use serde_json::{json, Value};

const TX_HASH: &str = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
const GENERATED_AT: &str = "2026-06-16T12:00:00.000Z";

/// Deterministic leaves: SHA-256 of a single byte, as in the shared vectors.
fn make_leaves(n: u8) -> Vec<[u8; 32]> {
    (0..n).map(|i| sha256(&[i])).collect()
}

fn anchor() -> CertificateAnchor {
    CertificateAnchor {
        chain: "cardano".to_string(),
        network: "mainnet".to_string(),
        tx_hash: TX_HASH.to_string(),
        metadata_label: 309,
        block_time: 1_718_539_200,
        block_height: None,
        slot: None,
        confirmations_at_generation: None,
        explorer_urls: None,
    }
}

fn merkle_for(leaves: &[[u8; 32]]) -> CertificateMerkle {
    CertificateMerkle {
        tree_alg: "rfc9162-sha256".to_string(),
        root: merkle_root(leaves).expect("a root"),
        tree_size: leaves.len(),
        leaves_list_uri: None,
        leaves_list_url: None,
    }
}

fn target(leaf: [u8; 32]) -> CertificateTarget {
    CertificateTarget {
        leaf,
        leaf_alg: None,
        label: None,
        index: None,
    }
}

fn built(
    anchor: &CertificateAnchor,
    merkle: &CertificateMerkle,
    leaves: &[[u8; 32]],
    targets: &[CertificateTarget],
) -> Result<InclusionCertificateV1, BuildCertificateError> {
    build_inclusion_certificate(anchor, merkle, leaves, targets, Some(GENERATED_AT))
}

/// The certificate as the JSON a file holds.
fn file_of(certificate: &InclusionCertificateV1) -> Value {
    serde_json::to_value(certificate).expect("a certificate serialises")
}

// ---------------------------------------------------------------------------
// Shared reading vectors
// ---------------------------------------------------------------------------

/// The base certificate and the vectors of
/// `certificate/inclusion-certificate-reading.json`.
fn reading_corpus() -> (Value, Vec<Value>) {
    let corpus = common::read_fixture_json(
        &common::label309_conformance().join("certificate/inclusion-certificate-reading.json"),
    );
    let vectors = corpus["vectors"].as_array().expect("vectors").clone();
    (corpus["base"].clone(), vectors)
}

/// One step into a JSON value along a path segment of a vector.
fn step_into<'v>(value: &'v mut Value, segment: &Value) -> &'v mut Value {
    match segment {
        Value::String(name) => &mut value[name.as_str()],
        Value::Number(position) => {
            &mut value[usize::try_from(position.as_u64().expect("a position")).expect("a position")]
        }
        other => panic!("a path segment is a name or a position, not {other}"),
    }
}

/// A copy of `base` with the `set` and `remove` steps of a vector applied.
fn patched(base: &Value, steps: &Value) -> Value {
    let mut copy = base.clone();
    for step in steps.as_array().expect("a patch is a list of steps") {
        let path = step["path"].as_array().expect("a path");
        let (last, parents) = path.split_last().expect("a path names something");
        let parent = parents.iter().fold(&mut copy, step_into);
        match step["op"].as_str() {
            Some("set") => *step_into(parent, last) = step["value"].clone(),
            Some("remove") => {
                let name = last.as_str().expect("only members are removed");
                parent.as_object_mut().expect("an object").remove(name);
            }
            other => panic!("unknown step {other:?}"),
        }
    }
    copy
}

fn path_json(path: &[PathSegment]) -> Value {
    path.iter()
        .map(|segment| match segment {
            PathSegment::Key(name) => json!(name),
            PathSegment::Index(position) => json!(position),
        })
        .collect()
}

fn rejection_json(rejection: &InclusionCertificateRejection) -> Value {
    json!({ "reason": rejection.reason.as_str(), "path": path_json(&rejection.path) })
}

/// A verification result in the shape the vectors state their expectation in.
fn answer_json(result: &InclusionCertificateVerifyResult) -> Value {
    let items: Vec<Value> = result
        .items
        .iter()
        .map(|verdict| {
            let mut item =
                json!({ "index": verdict.index, "leaf": verdict.leaf, "verified": verdict.verified });
            if let Some(reason) = verdict.reason {
                item["reason"] = json!(reason.as_str());
            }
            item
        })
        .collect();
    let mut answer = json!({ "ok": result.ok, "items": items });
    if let Some(rejection) = &result.rejection {
        answer["rejection"] = rejection_json(rejection);
    }
    answer
}

#[test]
fn the_shared_reading_vectors_get_the_verdicts_they_state() {
    let (base, vectors) = reading_corpus();
    assert!(vectors.len() >= 100, "the corpus carries its vectors");
    for (position, vector) in vectors.iter().enumerate() {
        let name = format!("{position} {}", vector["name"].as_str().expect("a name"));
        let input = match vector.get("certificate") {
            Some(whole) => whole.clone(),
            None => patched(&base, &vector["patch"]),
        };
        let expected = &vector["expected"];
        let mut wanted = json!({
            "ok": expected["ok"],
            "items": expected.get("items").cloned().unwrap_or_else(|| json!([])),
        });
        if let Some(rejection) = expected.get("rejection") {
            wanted["rejection"] = rejection.clone();
        }

        let result = verify_inclusion_certificate(&input);
        assert_eq!(answer_json(&result), wanted, "{name}");
        // The anchor is echoed exactly when the file could be read.
        assert_eq!(
            result.anchor_claim.is_none(),
            expected.get("rejection").is_some(),
            "{name}"
        );
    }
}

#[test]
fn the_anchor_of_a_readable_file_is_echoed_field_for_field() {
    let (base, _) = reading_corpus();
    assert_eq!(
        verify_inclusion_certificate(&base).anchor_claim,
        Some(CertificateAnchor {
            chain: "cardano".to_string(),
            network: "mainnet".to_string(),
            tx_hash: TX_HASH.to_string(),
            metadata_label: 309,
            block_time: 1_718_539_200,
            block_height: Some(10_452_000),
            slot: Some(126_972_909),
            confirmations_at_generation: Some(40),
            explorer_urls: Some(vec!["https://explorer.example/tx/1".to_string()]),
        })
    );
}

// ---------------------------------------------------------------------------
// The reader, beyond what the vectors can express
// ---------------------------------------------------------------------------

fn rejection_of(steps: Value) -> Value {
    let (base, _) = reading_corpus();
    read_inclusion_certificate(&patched(&base, &steps))
        .err()
        .map_or(Value::Null, |rejection| rejection_json(&rejection))
}

#[test]
fn the_reader_hands_back_only_the_known_members_with_null_and_unknown_ones_left_out() {
    let (base, _) = reading_corpus();
    let clean = read_inclusion_certificate(&base).expect("the base reads");
    let noisy = read_inclusion_certificate(&patched(
        &base,
        &json!([
            { "op": "set", "path": ["x"], "value": 1 },
            { "op": "set", "path": ["anchor", "x"], "value": {} },
            { "op": "set", "path": ["items", 1, "label"], "value": null },
            { "op": "set", "path": ["merkle", "leaves_list_url"], "value": null },
        ]),
    ))
    .expect("the noise is not a defect");

    // What was read, written out again, is the file itself.
    assert_eq!(file_of(&clean), base);
    assert_eq!(noisy, clean);
    assert_eq!(noisy.items[1].label, None);
}

#[test]
fn the_reader_finds_the_first_defect_in_the_order_the_fields_are_written() {
    // Inside the anchor: the rendering comes before the slot.
    assert_eq!(
        rejection_of(json!([
            { "op": "set", "path": ["anchor", "slot"], "value": "1" },
            { "op": "set", "path": ["anchor", "block_time_iso"], "value": "2024-06-16T12:00:01.000Z" },
        ])),
        json!({ "reason": "INVALID_FIELD", "path": ["anchor", "block_time_iso"] })
    );
    // The first item is read whole before the second one.
    assert_eq!(
        rejection_of(json!([
            { "op": "remove", "path": ["items", 1, "leaf"] },
            { "op": "set", "path": ["items", 0, "error"], "value": 1 },
        ])),
        json!({ "reason": "INVALID_FIELD", "path": ["items", 0, "error"] })
    );
    // `generated_at` sits between `format` and `anchor`.
    assert_eq!(
        rejection_of(json!([
            { "op": "remove", "path": ["anchor"] },
            { "op": "set", "path": ["generated_at"], "value": 1 },
        ])),
        json!({ "reason": "INVALID_FIELD", "path": ["generated_at"] })
    );
}

#[test]
fn a_number_is_read_by_its_value_within_what_json_carries_exactly() {
    for (what, path, value) in [
        (
            "an index past what a JSON number carries exactly",
            json!(["items", 0, "index"]),
            json!(9_007_199_254_740_992_u64),
        ),
        (
            "the same index below zero",
            json!(["items", 0, "index"]),
            json!(-9_007_199_254_740_992_i64),
        ),
        (
            "an index past every integer type",
            json!(["items", 0, "index"]),
            json!(1e300),
        ),
        (
            "a fractional metadata label",
            json!(["anchor", "metadata_label"]),
            json!(309.5),
        ),
        ("a negative slot", json!(["anchor", "slot"]), json!(-1)),
        (
            "a slot past what a JSON number carries exactly",
            json!(["anchor", "slot"]),
            json!(9_007_199_254_740_992_u64),
        ),
        (
            "a block height past every integer type",
            json!(["anchor", "block_height"]),
            json!(u64::MAX),
        ),
        (
            "a null list element",
            json!(["items", 0, "proof"]),
            json!([null]),
        ),
    ] {
        let rejection = rejection_of(json!([{ "op": "set", "path": path, "value": value }]));
        assert_eq!(rejection["reason"], "INVALID_FIELD", "{what}");
        let found = rejection["path"].as_array().expect("a path");
        let named = path.as_array().expect("a path");
        assert_eq!(&found[..named.len()], &named[..], "{what}");
    }

    // The largest values are read, in whatever spelling.
    for (path, value) in [
        (json!(["anchor", "slot"]), json!(9_007_199_254_740_991_u64)),
        (
            json!(["anchor", "block_height"]),
            json!(9.007199254740991e15),
        ),
        (json!(["anchor", "confirmations_at_generation"]), json!(0.0)),
    ] {
        assert_eq!(
            rejection_of(json!([{ "op": "set", "path": path, "value": value }])),
            Value::Null,
            "{path}"
        );
    }
}

#[test]
fn minus_zero_is_the_index_zero() {
    let (base, _) = reading_corpus();
    let input = patched(
        &base,
        &json!([{ "op": "set", "path": ["items", 1, "index"], "value": -0.0 }]),
    );
    let result = verify_inclusion_certificate(&input);
    assert_eq!(result.items[1].index, 0);
    assert!(result.ok);
}

// ---------------------------------------------------------------------------
// Building
// ---------------------------------------------------------------------------

#[test]
fn the_builder_emits_a_file_its_own_reader_accepts_unchanged_and_that_verifies() {
    let leaves = make_leaves(8);
    let certificate = built(
        &CertificateAnchor {
            block_height: Some(12_345_678),
            slot: Some(123_456_789),
            explorer_urls: Some(vec!["x".to_string()]),
            ..anchor()
        },
        &CertificateMerkle {
            leaves_list_uri: Some("ar://x".to_string()),
            ..merkle_for(&leaves)
        },
        &leaves,
        &[
            CertificateTarget {
                label: Some("first".to_string()),
                ..target(leaves[0])
            },
            CertificateTarget {
                leaf_alg: Some("sha2-256".to_string()),
                ..target(leaves[3])
            },
            target(leaves[7]),
        ],
    )
    .expect("a certificate");

    let file = file_of(&certificate);
    assert_eq!(read_inclusion_certificate(&file), Ok(certificate.clone()));
    assert_eq!(
        certificate.anchor.block_time_iso,
        "2024-06-16T12:00:00.000Z"
    );

    // The members of an item are written in the order of the format, and one
    // the target does not carry is left out.
    let first = serde_json::to_string(&certificate.items[0]).expect("an item serialises");
    assert_eq!(
        first,
        format!(
            r#"{{"leaf":"{}","index":0,"proof":[{}],"verified":true,"label":"first"}}"#,
            hex::encode(&leaves[0]),
            certificate.items[0]
                .proof
                .iter()
                .map(|sibling| format!("\"{sibling}\""))
                .collect::<Vec<_>>()
                .join(",")
        )
    );
    let second = serde_json::to_string(&certificate.items[1]).expect("an item serialises");
    assert!(
        second.starts_with(&format!(
            r#"{{"leaf":"{}","leaf_alg":"sha2-256","index":3,"proof":["#,
            hex::encode(&leaves[3])
        )) && second.ends_with(r#"],"verified":true}"#),
        "{second}"
    );

    let result = verify_inclusion_certificate(&file);
    assert!(result.ok);
    assert_eq!(
        answer_json(&result)["items"],
        json!([
            { "index": 0, "leaf": hex::encode(&leaves[0]), "verified": true },
            { "index": 3, "leaf": hex::encode(&leaves[3]), "verified": true },
            { "index": 7, "leaf": hex::encode(&leaves[7]), "verified": true },
        ])
    );
}

#[test]
fn a_target_that_is_not_in_the_tree_is_recorded_and_the_verifier_says_so() {
    let leaves = make_leaves(8);
    let stranger = sha256(&[0xaa, 0xbb]);
    let certificate = built(
        &anchor(),
        &merkle_for(&leaves),
        &leaves,
        &[
            target(leaves[1]),
            CertificateTarget {
                label: Some("missing.pdf".to_string()),
                ..target(stranger)
            },
        ],
    )
    .expect("a miss is not a misuse");
    let miss = &certificate.items[1];
    assert!(!miss.verified);
    assert!(miss.proof.is_empty());
    assert!(miss.error.is_some());
    assert_eq!(miss.label.as_deref(), Some("missing.pdf"));

    let result = verify_inclusion_certificate(&file_of(&certificate));
    assert!(!result.ok);
    assert_eq!(
        answer_json(&result)["items"],
        json!([
            { "index": 1, "leaf": hex::encode(&leaves[1]), "verified": true },
            { "index": -1, "leaf": hex::encode(&stranger), "verified": false, "reason": "NOT_IN_TREE" },
        ])
    );
}

#[test]
fn a_target_with_an_index_names_one_of_several_equal_leaves() {
    let others = make_leaves(2);
    let twin = others[1];
    let leaves = [twin, others[0], twin, twin];
    let certified = |index| {
        built(
            &anchor(),
            &merkle_for(&leaves),
            &leaves,
            &[CertificateTarget {
                index,
                ..target(twin)
            }],
        )
        .expect("a certificate")
    };

    // Without an index it is the first of them, as it always was.
    assert_eq!(certified(None).items[0].index, 0);
    for index in [0, 2, 3] {
        let certificate = certified(Some(index));
        assert_eq!(certificate.items[0].index, index as i64);
        assert!(verify_inclusion_certificate(&file_of(&certificate)).ok);
    }
    // Another leaf stands there, or none.
    for index in [1, 4, usize::MAX] {
        let miss = &certified(Some(index)).items[0];
        assert_eq!((miss.index, miss.verified), (-1, false));
        assert!(miss.proof.is_empty());
    }
}

#[test]
fn the_only_leaf_of_a_one_leaf_tree_is_proven_with_an_empty_proof() {
    let one = make_leaves(1);
    let certificate =
        built(&anchor(), &merkle_for(&one), &one, &[target(one[0])]).expect("a certificate");
    assert!(certificate.items[0].proof.is_empty());
    assert!(verify_inclusion_certificate(&file_of(&certificate)).ok);
}

#[test]
fn the_builder_writes_the_verification_block_of_the_format() {
    let leaves = make_leaves(3);
    let certificate = built(
        &anchor(),
        &merkle_for(&leaves),
        &leaves,
        &[target(leaves[1])],
    )
    .expect("a certificate");
    assert_eq!(certificate.generated_at.as_deref(), Some(GENERATED_AT));
    // Validating the claim never requires trusting the issuing service, and
    // the tools that check it without the issuer are named.
    assert_eq!(certificate.verification.requires_issuer_trust, Some(false));
    assert_eq!(
        certificate.verification.independent_tools,
        Some(vec![
            "cardanowall certificate verify <file>".to_string(),
            "cardanowall merkle verify (per item)".to_string(),
            "any RFC 9162 / COSE verifiable-data-structure verifier".to_string(),
        ])
    );
}

#[test]
fn the_builder_refuses_what_its_reader_would_refuse() {
    let leaves = make_leaves(8);
    let merkle = merkle_for(&leaves);
    let targets = [target(leaves[0])];
    let refused =
        |anchor: &CertificateAnchor, merkle: &CertificateMerkle, targets: &[CertificateTarget]| {
            built(anchor, merkle, &leaves, targets).expect_err("a refusal")
        };
    let with_anchor = |anchor: CertificateAnchor| refused(&anchor, &merkle, &targets);
    let with_merkle = |merkle: CertificateMerkle| refused(&anchor(), &merkle, &targets);
    // One more than a JSON number carries exactly.
    let too_large = 1u64 << 53;

    assert_eq!(
        refused(&anchor(), &merkle, &[]),
        BuildCertificateError::NoTargets
    );
    assert_eq!(
        with_merkle(CertificateMerkle {
            tree_size: 9,
            ..merkle.clone()
        }),
        BuildCertificateError::TreeSizeMismatch {
            tree_size: 9,
            leaves_len: 8
        }
    );
    assert_eq!(
        with_merkle(CertificateMerkle {
            tree_alg: "blake2b-merkle".to_string(),
            ..merkle.clone()
        }),
        BuildCertificateError::UnsupportedTreeAlg {
            tree_alg: "blake2b-merkle".to_string()
        }
    );
    assert_eq!(
        with_merkle(CertificateMerkle {
            root: merkle_root(&make_leaves(4)).expect("a root"),
            ..merkle.clone()
        }),
        BuildCertificateError::RootMismatch
    );
    for tx_hash in [TX_HASH.to_uppercase(), "ab".to_string(), String::new()] {
        assert_eq!(
            with_anchor(CertificateAnchor {
                tx_hash: tx_hash.clone(),
                ..anchor()
            }),
            BuildCertificateError::InvalidTxHash,
            "{tx_hash:?}"
        );
    }
    assert_eq!(
        with_anchor(CertificateAnchor {
            block_time: 253_402_300_800,
            ..anchor()
        }),
        BuildCertificateError::BlockTimeOutOfRange {
            block_time: 253_402_300_800
        }
    );
    for (field, anchor) in [
        (
            "block_height",
            CertificateAnchor {
                block_height: Some(too_large),
                ..anchor()
            },
        ),
        (
            "slot",
            CertificateAnchor {
                slot: Some(too_large),
                ..anchor()
            },
        ),
        (
            "confirmations_at_generation",
            CertificateAnchor {
                confirmations_at_generation: Some(too_large),
                ..anchor()
            },
        ),
    ] {
        assert_eq!(
            with_anchor(anchor),
            BuildCertificateError::CountOutOfRange {
                field,
                value: too_large
            }
        );
    }
    for anchor in [
        CertificateAnchor {
            chain: "bitcoin".to_string(),
            ..anchor()
        },
        CertificateAnchor {
            metadata_label: 308,
            ..anchor()
        },
    ] {
        assert_eq!(
            with_anchor(anchor),
            BuildCertificateError::UnsupportedAnchor
        );
    }
}

#[test]
fn the_largest_values_the_reader_accepts_are_built_and_read_back() {
    let leaves = make_leaves(2);
    let largest = (1u64 << 53) - 1;
    let certificate = built(
        &CertificateAnchor {
            block_time: 253_402_300_799,
            block_height: Some(largest),
            slot: Some(largest),
            confirmations_at_generation: Some(largest),
            ..anchor()
        },
        &merkle_for(&leaves),
        &leaves,
        &[target(leaves[1])],
    )
    .expect("the bounds are inside");
    assert_eq!(
        certificate.anchor.block_time_iso,
        "9999-12-31T23:59:59.000Z"
    );
    assert_eq!(
        read_inclusion_certificate(&file_of(&certificate)),
        Ok(certificate)
    );
}

// ---------------------------------------------------------------------------
// The CBOR proof
// ---------------------------------------------------------------------------

/// A certificate over eight leaves with a proven item and a miss, with what
/// it was built from.
fn proven_and_miss() -> (
    CertificateMerkle,
    InclusionCertificateItem,
    InclusionCertificateItem,
) {
    let leaves = make_leaves(8);
    let merkle = merkle_for(&leaves);
    let certificate = built(
        &anchor(),
        &merkle,
        &leaves,
        &[
            CertificateTarget {
                leaf_alg: Some("sha2-256".to_string()),
                ..target(leaves[6])
            },
            target(sha256(&[9, 9])),
        ],
    )
    .expect("a certificate");
    let [proven, miss] =
        <[InclusionCertificateItem; 2]>::try_from(certificate.items).expect("one item per target");
    (merkle, proven, miss)
}

fn member<'m>(map: &'m CborValue, name: &str) -> Option<&'m CborValue> {
    let CborValue::Map(pairs) = map else {
        panic!("expected a map, got {map:?}");
    };
    pairs.iter().find_map(|(key, value)| match key {
        CborValue::Text(text) if text == name => Some(value),
        _ => None,
    })
}

#[test]
fn the_anchored_map_holds_a_decodable_ietf_inclusion_proof() {
    let (merkle, proven, _) = proven_and_miss();

    let bstr = encode_ietf_inclusion_proof(&proven, &merkle).expect("the bare proof");
    let CborValue::Bytes(array_bytes) = decode_canonical_cbor(&bstr).expect("a byte string") else {
        panic!("the bare proof is a byte string");
    };
    assert_eq!(
        decode_canonical_cbor(&array_bytes).expect("an array"),
        CborValue::Array(vec![
            CborValue::Unsigned(8),
            CborValue::Unsigned(6),
            CborValue::Array(
                proven
                    .proof
                    .iter()
                    .map(|sibling| CborValue::Bytes(hex::decode(sibling).expect("hex")))
                    .collect()
            ),
        ])
    );

    let cose_bytes = encode_cose_inclusion_proof(&proven, &merkle, &anchor()).expect("the map");
    let cose = decode_canonical_cbor(&cose_bytes).expect("a map");
    assert_eq!(member(&cose, "vds"), Some(&CborValue::Unsigned(1)));
    assert_eq!(
        member(&cose, "root"),
        Some(&CborValue::Bytes(merkle.root.to_vec()))
    );
    assert_eq!(
        member(&cose, "leaf"),
        Some(&CborValue::Bytes(hex::decode(&proven.leaf).expect("hex")))
    );
    assert_eq!(
        member(&cose, "leaf_alg"),
        Some(&CborValue::text("sha2-256"))
    );
    // The member is the array the bare proof wraps, and the bare proof is in
    // the map byte for byte.
    assert_eq!(
        member(&cose, "inclusion_proof"),
        Some(&CborValue::Bytes(array_bytes))
    );
    assert!(hex::encode(&cose_bytes).contains(&hex::encode(&bstr)));
    assert_eq!(
        member(&cose, "anchor"),
        Some(&CborValue::Map(vec![
            (CborValue::text("chain"), CborValue::text("cardano")),
            (CborValue::text("network"), CborValue::text("mainnet")),
            (
                CborValue::text("tx_hash"),
                CborValue::Bytes(hex::decode(TX_HASH).expect("hex"))
            ),
            (CborValue::text("metadata_label"), CborValue::Unsigned(309)),
        ]))
    );

    // An item without a leaf algorithm has no such member.
    let bare = InclusionCertificateItem {
        leaf_alg: None,
        ..proven
    };
    let without = decode_canonical_cbor(
        &encode_cose_inclusion_proof(&bare, &merkle, &anchor()).expect("the map"),
    )
    .expect("a map");
    assert_eq!(member(&without, "leaf_alg"), None);
}

#[test]
fn the_encoders_decide_by_recomputing_never_by_the_stored_verdict() {
    let (merkle, proven, miss) = proven_and_miss();
    let reference = encode_cose_inclusion_proof(&proven, &merkle, &anchor()).expect("the map");

    // A sound proof marked as failed, or spelled in upper case, is the same
    // proof.
    let relabelled = InclusionCertificateItem {
        verified: false,
        error: Some("x".to_string()),
        ..proven.clone()
    };
    let upper = InclusionCertificateItem {
        leaf: proven.leaf.to_uppercase(),
        proof: proven.proof.iter().map(|hex| hex.to_uppercase()).collect(),
        ..proven.clone()
    };
    for same in [&relabelled, &upper] {
        assert_eq!(
            encode_cose_inclusion_proof(same, &merkle, &anchor()),
            Ok(reference.clone())
        );
    }

    // A proof that does not fold is refused, however the file labels it.
    let forged = InclusionCertificateItem {
        verified: true,
        proof: proven.proof.iter().rev().cloned().collect(),
        ..proven.clone()
    };
    let beyond = InclusionCertificateItem {
        index: 8,
        ..proven.clone()
    };
    let no_leaf = InclusionCertificateItem {
        leaf: "zz".to_string(),
        ..proven.clone()
    };
    let no_sibling = InclusionCertificateItem {
        proof: vec![format!("0x{}", "ab".repeat(31))],
        ..proven.clone()
    };
    for (item, reason) in [
        (&miss, InclusionCertificateItemReason::NotInTree),
        (&forged, InclusionCertificateItemReason::RootMismatch),
        (&beyond, InclusionCertificateItemReason::IndexOutOfRange),
        (&no_leaf, InclusionCertificateItemReason::InvalidLeaf),
        (&no_sibling, InclusionCertificateItemReason::InvalidProof),
    ] {
        let refusal = Err(CoseInclusionProofError::NotProven(reason));
        assert_eq!(
            encode_cose_inclusion_proof(item, &merkle, &anchor()),
            refusal
        );
        assert_eq!(encode_ietf_inclusion_proof(item, &merkle), refusal);
    }
}

#[test]
fn the_encoders_refuse_a_tree_or_an_anchor_the_format_does_not_have() {
    let (merkle, proven, _) = proven_and_miss();
    let other_tree = CertificateMerkle {
        tree_alg: "rfc9162-sha512".to_string(),
        ..merkle.clone()
    };
    assert_eq!(
        encode_cose_inclusion_proof(&proven, &other_tree, &anchor()),
        Err(CoseInclusionProofError::UnsupportedTreeAlg)
    );
    assert_eq!(
        encode_ietf_inclusion_proof(&proven, &other_tree),
        Err(CoseInclusionProofError::UnsupportedTreeAlg)
    );

    for tx_hash in [TX_HASH.to_uppercase(), String::new()] {
        let anchor = CertificateAnchor {
            tx_hash,
            ..anchor()
        };
        assert_eq!(
            encode_cose_inclusion_proof(&proven, &merkle, &anchor),
            Err(CoseInclusionProofError::InvalidTxHash)
        );
    }
    let elsewhere = CertificateAnchor {
        chain: "bitcoin".to_string(),
        ..anchor()
    };
    assert_eq!(
        encode_cose_inclusion_proof(&proven, &merkle, &elsewhere),
        Err(CoseInclusionProofError::UnsupportedAnchor)
    );

    // A text the canonical encoding has no form for.
    let odd = InclusionCertificateItem {
        leaf_alg: Some("\u{feff}sha2-256".to_string()),
        ..proven
    };
    assert!(matches!(
        encode_cose_inclusion_proof(&odd, &merkle, &anchor()),
        Err(CoseInclusionProofError::Encoding(_))
    ));
}

#[test]
fn the_shared_known_answer_bytes_are_reproduced() {
    let corpus = common::read_fixture_json(
        &common::label309_conformance().join("certificate/inclusion-certificate-kat.json"),
    );
    let vectors = corpus["vectors"].as_array().expect("vectors");
    assert!(!vectors.is_empty(), "the corpus carries vectors");

    for vector in vectors {
        let name = vector["name"].as_str().expect("a name");
        let input = &vector["input"];
        let expected = &vector["expected"];
        let text = |value: &Value| value.as_str().expect("a text").to_string();

        let leaves: Vec<[u8; 32]> = input["leaves"]
            .as_array()
            .expect("leaves")
            .iter()
            .map(|leaf| {
                <[u8; 32]>::try_from(hex::decode(&text(leaf)).expect("hex")).expect("32 bytes")
            })
            .collect();
        let anchor = CertificateAnchor {
            chain: text(&input["anchor"]["chain"]),
            network: text(&input["anchor"]["network"]),
            tx_hash: text(&input["anchor"]["tx_hash"]),
            metadata_label: input["anchor"]["metadata_label"].as_u64().expect("a label"),
            block_time: input["anchor"]["block_time"].as_u64().expect("a time"),
            ..self::anchor()
        };
        let merkle = merkle_for(&leaves);
        assert_eq!(
            Some(leaves.len() as u64),
            input["tree_size"].as_u64(),
            "{name}"
        );
        assert_eq!(hex::encode(&merkle.root), text(&expected["root"]), "{name}");

        let position = usize::try_from(input["target"]["index"].as_u64().expect("an index"))
            .expect("an index");
        let certificate = built(
            &anchor,
            &merkle,
            &leaves,
            &[CertificateTarget {
                leaf_alg: input["target"]["leaf_alg"].as_str().map(str::to_string),
                ..target(leaves[position])
            }],
        )
        .expect("a certificate");
        let item = &certificate.items[0];
        assert!(item.verified, "{name}");
        assert_eq!(
            item.index,
            i64::try_from(position).expect("an index"),
            "{name}"
        );
        assert_eq!(item.leaf, text(&expected["leaf"]), "{name}");
        assert_eq!(
            json!(item.proof),
            expected["inclusion_path"],
            "{name}: the sibling path"
        );

        assert_eq!(
            hex::encode(&encode_cose_inclusion_proof(item, &merkle, &anchor).expect("the map")),
            text(&expected["cose_inclusion_proof_cbor_hex"]),
            "{name}: the anchored map"
        );
        assert_eq!(
            hex::encode(&encode_ietf_inclusion_proof(item, &merkle).expect("the bare proof")),
            text(&expected["ietf_inclusion_proof_cbor_hex"]),
            "{name}: the bare IETF proof"
        );
    }
}
