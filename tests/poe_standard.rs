//! Label 309 wire-format parity tests.
//!
//! These tests pin the Rust encoder and structural validator against the same
//! vectors the TypeScript and Python SDKs replay:
//!
//! - the shared validator conformance corpus — rejection vectors (one pinned
//!   distinct error-code set per failure mode), resource-bound rejections,
//!   acceptance vectors with their exact info-code sets, and the role-dependent
//!   unknown-envelope dispositions, each validated under the vector's
//!   `validator_options`;
//! - the frozen maximal record vector (`cbor_hex` + `body_cbor_hex`) — the
//!   single most important record-level byte oracle;
//! - catalogue invariants for the error-code registry projection (entry order
//!   is the cross-implementation sort key) and the issue-path ordering rules.

mod common;

use std::collections::BTreeSet;

use cardanowall::cbor::{encode_canonical_cbor, CborValue};
use cardanowall::hex;
use cardanowall::poe_standard::{
    encode_poe_record, encode_record_body_for_signing, encode_signed_record_body, is_fetch_set_uri,
    parse_cid, validate_poe_record, EncScheme1, EncodeRecordOptions, EncryptionEnvelope, ErrorCode,
    InvalidRecordError, ItemEntry, MerkleCommit, PassphraseBlock, PathSegment, PoeRecord, Severity,
    SigEntry, Slot, ValidateResult, ValidatorOptions, ValidatorRole, CARRIAGE_ERROR_CODES,
    ERROR_CODES, STRUCTURAL_ERROR_CODES, VERIFIER_ERROR_CODES,
};
use cardanowall::sealed_poe::PassphraseParams;
use cardanowall::verifier::{verify_record_signatures, CardanoNetwork, SignerType};
use serde_json::{json, Value};

// ---------------------------------------------------------------------------
// Conformance corpus replay
// ---------------------------------------------------------------------------

fn load_vectors(file: &str) -> Vec<Value> {
    let path = common::crypto_core_fixtures().join(file);
    let corpus = common::read_fixture_json(&path);
    corpus["vectors"]
        .as_array()
        .unwrap_or_else(|| panic!("{file} carries a vectors array"))
        .clone()
}

/// Project a vector's `validator_options` onto [`ValidatorOptions`]. Absent
/// fields keep the defaults; `passphraseParamsCeiling: null` disables the
/// ceiling.
fn fixture_options(vector: &Value) -> ValidatorOptions {
    let mut options = ValidatorOptions::default();
    let Some(raw) = vector.get("validator_options") else {
        return options;
    };
    if let Some(extensions) = raw
        .get("supportedCriticalExtensions")
        .and_then(Value::as_array)
    {
        options.supported_critical_extensions = extensions
            .iter()
            .map(|e| e.as_str().expect("extension name is a string").to_string())
            .collect();
    }
    if let Some(max_slots) = raw.get("maxSlots").and_then(Value::as_u64) {
        options.max_slots = usize::try_from(max_slots).expect("maxSlots fits usize");
    }
    if let Some(max_bytes) = raw.get("maxEncEnvelopeBytes").and_then(Value::as_u64) {
        options.max_enc_envelope_bytes =
            usize::try_from(max_bytes).expect("maxEncEnvelopeBytes fits usize");
    }
    if let Some(ceiling) = raw.get("passphraseParamsCeiling") {
        options.passphrase_params_ceiling = if ceiling.is_null() {
            None
        } else {
            Some(PassphraseParams {
                m: ceiling["m"].as_u64().expect("ceiling m"),
                t: ceiling["t"].as_u64().expect("ceiling t"),
                p: ceiling["p"].as_u64().expect("ceiling p"),
            })
        };
    }
    options
}

fn expected_code_set(vector: &Value, field: &str) -> BTreeSet<String> {
    vector[field]
        .as_array()
        .map(|codes| {
            codes
                .iter()
                .map(|c| c.as_str().expect("code is a string").to_string())
                .collect()
        })
        .unwrap_or_default()
}

fn code_strings(codes: &BTreeSet<ErrorCode>) -> BTreeSet<String> {
    codes.iter().map(|c| c.code().to_string()).collect()
}

/// Replay one negative/bounds corpus file: the distinct error-severity code
/// set must equal the vector's `expected_error_codes` exactly (an empty
/// expected set pins an accepted record).
fn replay_negative_corpus(file: &str) {
    for vector in load_vectors(file) {
        let name = vector["name"].as_str().expect("vector name");
        let bytes = hex::decode(vector["cbor_hex"].as_str().expect("cbor_hex")).expect("hex");
        let options = fixture_options(&vector);
        let result = validate_poe_record(&bytes, &options);
        let expected = expected_code_set(&vector, "expected_error_codes");
        if expected.is_empty() {
            let ValidateResult::Ok { info, .. } = result else {
                panic!("{file}/{name}: expected acceptance, got {result:?}");
            };
            let actual_info: BTreeSet<String> =
                info.iter().map(|i| i.code.code().to_string()).collect();
            assert_eq!(
                actual_info,
                expected_code_set(&vector, "expected_info_codes"),
                "{file}/{name}: info-code set mismatch"
            );
            continue;
        }
        assert!(!result.is_ok(), "{file}/{name}: expected rejection");
        assert_eq!(
            code_strings(&result.error_codes()),
            expected,
            "{file}/{name}: distinct error-code set mismatch"
        );
    }
}

#[test]
fn validator_negative_corpus_replays() {
    replay_negative_corpus("validator/validator-negative.json");
}

#[test]
fn validator_bounds_negative_corpus_replays() {
    replay_negative_corpus("validator/validator-bounds-negative.json");
}

#[test]
fn validator_positive_corpus_replays() {
    for vector in load_vectors("validator/validator-positive.json") {
        let name = vector["name"].as_str().expect("vector name");
        let bytes = hex::decode(vector["cbor_hex"].as_str().expect("cbor_hex")).expect("hex");
        assert!(
            expected_code_set(&vector, "expected_error_codes").is_empty(),
            "{name}: a positive vector pins an empty error set"
        );
        let result = validate_poe_record(&bytes, &ValidatorOptions::default());
        let ValidateResult::Ok { warnings, info, .. } = result else {
            panic!("{name}: expected acceptance, got {result:?}");
        };
        let expected_info = expected_code_set(&vector, "expected_info_codes");
        let actual_info: BTreeSet<String> =
            info.iter().map(|i| i.code.code().to_string()).collect();
        assert_eq!(actual_info, expected_info, "{name}: info-code set mismatch");
        assert!(warnings.is_empty(), "{name}: unexpected warnings");
    }
}

/// Replay a corpus that pins, per record, the verdict and the complete list
/// of issues in order, each with its path and severity.
fn replay_issue_lists(file: &str) {
    let vectors = load_vectors(file);
    assert!(!vectors.is_empty(), "{file} must not be empty");
    for vector in vectors {
        let name = vector["name"].as_str().expect("vector name");
        let bytes = hex::decode(vector["cbor_hex"].as_str().expect("cbor_hex")).expect("hex");
        let mut options = fixture_options(&vector);
        if vector["validator_options"]["role"] == "recipient_or_strict" {
            options.role = ValidatorRole::RecipientOrStrict;
        }
        let result = validate_poe_record(&bytes, &options);
        assert_eq!(result.is_ok(), vector["expected_valid"], "{name}");
        let issues = match result {
            ValidateResult::Ok { info, .. } => info,
            ValidateResult::Fail { issues } => issues,
        };
        let listed: Vec<Value> = issues
            .iter()
            .map(|issue| {
                let path: Vec<Value> = issue
                    .path
                    .iter()
                    .map(|segment| match segment {
                        PathSegment::Key(key) => Value::from(key.as_str()),
                        PathSegment::Index(i) => Value::from(*i),
                    })
                    .collect();
                let severity = match issue.severity {
                    Severity::Error => "error",
                    Severity::Warning => "warning",
                    Severity::Info => "info",
                };
                json!({ "path": path, "code": issue.code.code(), "severity": severity })
            })
            .collect();
        assert_eq!(Value::from(listed), vector["expected_issues"], "{name}");
    }
}

#[test]
fn issue_lists_replay_in_order() {
    replay_issue_lists("validator/issue-lists.json");
}

/// One `sigs` entry is judged in a fixed order: private key material in an
/// inline key first, then the shape of the key, the signature structure, the
/// algorithm, and a key named twice. An entry stops at its first error.
#[test]
fn signature_entries_are_judged_in_the_pinned_order() {
    replay_issue_lists("validator/signature-entries.json");
}

fn cid_corpus() -> Value {
    common::read_fixture_json(&common::crypto_core_fixtures().join("uri/cid-profile.json"))
}

#[test]
fn a_cid_inside_the_profile_is_parsed() {
    for v in cid_corpus()["valid_cid_vectors"].as_array().expect("valid") {
        let parsed = parse_cid(v["cid"].as_str().expect("cid")).unwrap_or_else(|| panic!("{v}"));
        assert_eq!(v["version"], parsed.version, "{v}");
        assert_eq!(v["codec"], parsed.codec, "{v}");
        assert_eq!(v["multihash_code"], parsed.multihash_code, "{v}");
        assert_eq!(v["digest_hex"], hex::encode(&parsed.digest), "{v}");
    }
}

#[test]
fn a_cid_outside_the_profile_is_refused() {
    let corpus = cid_corpus();
    for v in corpus["invalid_cid_vectors"].as_array().expect("invalid") {
        assert_eq!(parse_cid(v["cid"].as_str().expect("cid")), None, "{v}");
    }
    for v in corpus["uri_vectors"].as_array().expect("uris") {
        assert_eq!(
            v["valid"],
            is_fetch_set_uri(v["uri"].as_str().expect("uri")),
            "{v}"
        );
    }
}

#[test]
fn enc_unsupported_roles_corpus_replays_both_readings() {
    for vector in load_vectors("validator/enc-unsupported-roles.json") {
        let name = vector["name"].as_str().expect("vector name");
        let bytes = hex::decode(vector["cbor_hex"].as_str().expect("cbor_hex")).expect("hex");
        for (role_name, role) in [
            ("public", ValidatorRole::Public),
            ("recipient_or_strict", ValidatorRole::RecipientOrStrict),
        ] {
            let expectation = &vector["expected_by_role"][role_name];
            let options = ValidatorOptions {
                role,
                ..ValidatorOptions::default()
            };
            let result = validate_poe_record(&bytes, &options);
            assert_eq!(
                result.is_ok(),
                expectation["valid"].as_bool().expect("valid flag"),
                "{name} ({role_name}): verdict mismatch"
            );
            let expected_errors: BTreeSet<String> = expectation["error_codes"]
                .as_array()
                .expect("error_codes")
                .iter()
                .map(|c| c.as_str().expect("code").to_string())
                .collect();
            let expected_info: BTreeSet<String> = expectation["info_codes"]
                .as_array()
                .expect("info_codes")
                .iter()
                .map(|c| c.as_str().expect("code").to_string())
                .collect();
            assert_eq!(
                code_strings(&result.error_codes()),
                expected_errors,
                "{name} ({role_name}): error-code set mismatch"
            );
            assert_eq!(
                code_strings(&result.info_codes()),
                expected_info,
                "{name} ({role_name}): info-code set mismatch"
            );
        }
    }
}

#[test]
fn role_default_is_public() {
    let vectors = load_vectors("validator/enc-unsupported-roles.json");
    let vector = &vectors[0];
    let bytes = hex::decode(vector["cbor_hex"].as_str().expect("cbor_hex")).expect("hex");
    let result = validate_poe_record(&bytes, &ValidatorOptions::default());
    assert_eq!(
        result.is_ok(),
        vector["expected_by_role"]["public"]["valid"]
            .as_bool()
            .expect("valid flag")
    );
}

// ---------------------------------------------------------------------------
// Frozen record vector (the record-level byte oracle)
// ---------------------------------------------------------------------------

/// Reconstruct the typed `PoeRecord` from the fixture JSON: `_hex` fields
/// decode to bytes, `uris` are plain strings, `cose_sign1_hex` is a single hex
/// string, and every top-level key the reconstructor does not consume is a
/// verbatim extension key.
fn build_record_from_fixture(record_json: &Value) -> PoeRecord {
    let obj = record_json.as_object().expect("record is an object");
    let mut record = PoeRecord {
        v: obj["v"].as_u64().expect("v is uint"),
        ..PoeRecord::default()
    };

    if let Some(items) = obj.get("items").and_then(Value::as_array) {
        record.items = Some(items.iter().map(build_item_from_fixture).collect());
    }
    if let Some(merkle) = obj.get("merkle").and_then(Value::as_array) {
        record.merkle = Some(
            merkle
                .iter()
                .map(|m| MerkleCommit {
                    alg: m["alg"].as_str().unwrap().to_string(),
                    root: hex::decode(m["root_hex"].as_str().unwrap()).unwrap(),
                    leaf_count: m["leaf_count"].as_u64().unwrap(),
                    uris: None,
                })
                .collect(),
        );
    }
    if let Some(s) = obj.get("supersedes_hex").and_then(Value::as_str) {
        record.supersedes = Some(hex::decode(s).unwrap());
    }
    if let Some(sigs) = obj.get("sigs").and_then(Value::as_array) {
        record.sigs = Some(
            sigs.iter()
                .map(|s| SigEntry {
                    cose_sign1: hex::decode(s["cose_sign1_hex"].as_str().unwrap()).unwrap(),
                    cose_key: s
                        .get("cose_key_hex")
                        .and_then(Value::as_str)
                        .map(|k| hex::decode(k).unwrap()),
                })
                .collect(),
        );
    }
    if let Some(crit) = obj.get("crit").and_then(Value::as_array) {
        record.crit = Some(
            crit.iter()
                .map(|c| c.as_str().unwrap().to_string())
                .collect(),
        );
    }

    // Extension keys: every top-level key the reconstructor did not consume.
    const CONSUMED: &[&str] = &["v", "items", "merkle", "supersedes_hex", "sigs", "crit"];
    for (key, value) in obj {
        if CONSUMED.contains(&key.as_str()) {
            continue;
        }
        record.extensions.push((key.clone(), json_to_cbor(value)));
    }
    record
}

fn build_item_from_fixture(item: &Value) -> ItemEntry {
    let hashes = item["hashes_hex"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(alg, digest_hex)| {
            (
                alg.clone(),
                hex::decode(digest_hex.as_str().unwrap()).unwrap(),
            )
        })
        .collect();
    let uris = item.get("uris").and_then(Value::as_array).map(|uris| {
        uris.iter()
            .map(|u| u.as_str().unwrap().to_string())
            .collect()
    });
    let enc = item.get("enc").map(|enc| {
        let slots = enc.get("slots").and_then(Value::as_array).map(|slots| {
            slots
                .iter()
                .map(|s| Slot {
                    epk: s
                        .get("epk_hex")
                        .and_then(Value::as_str)
                        .map(|h| hex::decode(h).unwrap()),
                    kem_ct: s
                        .get("kem_ct_hex")
                        .and_then(Value::as_str)
                        .map(|h| hex::decode(h).unwrap()),
                    wrap: Some(hex::decode(s["wrap_hex"].as_str().unwrap()).unwrap()),
                })
                .collect()
        });
        EncryptionEnvelope::Scheme1(EncScheme1 {
            scheme: enc["scheme"].as_u64().unwrap(),
            aead: enc["aead"].as_str().unwrap().to_string(),
            nonce: hex::decode(enc["nonce_hex"].as_str().unwrap()).unwrap(),
            kem: enc.get("kem").and_then(Value::as_str).map(str::to_string),
            slots,
            slots_mac: enc
                .get("slots_mac_hex")
                .and_then(Value::as_str)
                .map(|s| hex::decode(s).unwrap()),
            passphrase: None,
        })
    });
    ItemEntry { hashes, uris, enc }
}

/// Convert a JSON value into a `CborValue` for an extension key. JSON integers
/// become unsigned/negative ints, strings become text, objects become maps,
/// arrays become arrays. The fixture's extension keys are `x-note` (string)
/// and `x-meta` ({a:1, bb:2}).
fn json_to_cbor(value: &Value) -> CborValue {
    match value {
        Value::String(s) => CborValue::text(s.clone()),
        Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                CborValue::Unsigned(u)
            } else if let Some(i) = n.as_i64() {
                CborValue::int(i)
            } else {
                panic!("non-integer JSON number in extension key");
            }
        }
        Value::Bool(b) => CborValue::Bool(*b),
        Value::Null => CborValue::Null,
        Value::Array(arr) => CborValue::Array(arr.iter().map(json_to_cbor).collect()),
        Value::Object(obj) => CborValue::Map(
            obj.iter()
                .map(|(k, v)| (CborValue::text(k.clone()), json_to_cbor(v)))
                .collect(),
        ),
    }
}

/// The co-hash item byte oracle: one content item carrying both `sha2-256`
/// and `blake2b-256` encodes to a fixed canonical-CBOR record, and the encoding
/// is independent of the order the algorithms were supplied in — the canonical
/// encoder sorts the `hashes` map by length-first key order, so `sha2-256`
/// (8 bytes) always precedes `blake2b-256` (11 bytes) on the wire. This is the
/// producer-side contract the CLI/SDK co-hash flags rely on.
#[test]
fn cohash_item_record_encodes_deterministically_regardless_of_input_order() {
    let path = common::crypto_core_fixtures().join("poe-record/cohash-item-record.json");
    let fixture = common::read_fixture_json(&path);
    let content = hex::decode(fixture["content_hex"].as_str().unwrap()).unwrap();

    // The pinned digests genuinely derive from the content under each algorithm.
    let sha = cardanowall::hash::sha256(&content).to_vec();
    let blake = cardanowall::hash::blake2b256(&content).to_vec();
    assert_eq!(
        hex::encode(&sha),
        fixture["hashes"]["sha2-256"].as_str().unwrap()
    );
    assert_eq!(
        hex::encode(&blake),
        fixture["hashes"]["blake2b-256"].as_str().unwrap()
    );

    let record_with = |hashes: Vec<(String, Vec<u8>)>| PoeRecord {
        v: 1,
        items: Some(vec![ItemEntry {
            hashes,
            uris: None,
            enc: None,
        }]),
        ..PoeRecord::default()
    };

    let expected = fixture["cbor_hex"].as_str().unwrap();
    // Supplied sha2-256 first...
    let sha_first = record_with(vec![
        ("sha2-256".to_string(), sha.clone()),
        ("blake2b-256".to_string(), blake.clone()),
    ]);
    assert_eq!(
        hex::encode(&encode_poe_record(&sha_first, &EncodeRecordOptions::default()).unwrap()),
        expected,
        "co-hash record must match the pinned bytes"
    );
    // ...and blake2b-256 first: the canonical encoder yields identical bytes.
    let blake_first = record_with(vec![
        ("blake2b-256".to_string(), blake),
        ("sha2-256".to_string(), sha),
    ]);
    assert_eq!(
        hex::encode(&encode_poe_record(&blake_first, &EncodeRecordOptions::default()).unwrap()),
        expected,
        "co-hash encoding must be independent of the supplied algorithm order"
    );

    // The record is structurally valid (default options: no crit, no envelope).
    assert!(
        validate_poe_record(
            &hex::decode(expected).unwrap(),
            &ValidatorOptions::default()
        )
        .is_ok(),
        "the co-hash record must pass structural validation"
    );
}

#[test]
fn frozen_record_vector_reproduces_full_and_body_cbor() {
    let path =
        common::crypto_core_fixtures().join("poe-record/maximal-record-with-extension-keys.json");
    let fixture = common::read_fixture_json(&path);
    let record = build_record_from_fixture(&fixture["record"]);
    // The record marks its extension critical, so its producer is one that
    // implements it.
    let options = EncodeRecordOptions {
        supported_critical_extensions: record.crit.iter().flatten().cloned().collect(),
    };

    let full = encode_poe_record(&record, &options).unwrap();
    assert_eq!(
        hex::encode(&full),
        fixture["cbor_hex"].as_str().unwrap(),
        "full record CBOR (cbor_hex) must match byte-for-byte"
    );

    let body = encode_record_body_for_signing(&record, &options).unwrap();
    assert_eq!(
        hex::encode(&body),
        fixture["body_cbor_hex"].as_str().unwrap(),
        "record body CBOR (body_cbor_hex, sigs stripped) must match byte-for-byte"
    );

    // The vector validates clean only under the fixture's validator options
    // (the record carries `crit: ["x-note"]`); a default-configured validator
    // rejects it with EXTENSION_UNSUPPORTED_CRITICAL — by design.
    let result = validate_poe_record(&full, &fixture_options(&fixture));
    assert!(
        result.is_ok(),
        "the frozen vector validates under its pinned options: {result:?}"
    );

    let default_result = validate_poe_record(&full, &ValidatorOptions::default());
    assert!(!default_result.is_ok());
    assert!(default_result
        .error_codes()
        .contains(&ErrorCode::ExtensionUnsupportedCritical));

    // Extension keys are the load-bearing case: assert the vector still pins
    // them so a future fixture edit cannot silently stop testing the path.
    assert!(record.extensions.iter().any(|(k, _)| k == "x-note"));
    assert!(record.extensions.iter().any(|(k, _)| k == "x-meta"));

    // The accepted record re-encodes to the same bytes (the round-trip
    // property over the decoded record).
    let ValidateResult::Ok {
        record: decoded, ..
    } = validate_poe_record(&full, &fixture_options(&fixture))
    else {
        unreachable!();
    };
    assert_eq!(encode_poe_record(&decoded, &options).unwrap(), full);
}

// ---------------------------------------------------------------------------
// The encoders write only what the structural validator accepts
// ---------------------------------------------------------------------------

fn cbor_field<'a>(map: &'a [(CborValue, CborValue)], key: &str) -> Option<&'a CborValue> {
    map.iter()
        .find(|(k, _)| matches!(k, CborValue::Text(name) if name == key))
        .map(|(_, value)| value)
}

fn cbor_text(value: &CborValue) -> Option<String> {
    match value {
        CborValue::Text(text) => Some(text.clone()),
        _ => None,
    }
}

fn cbor_bytes(value: &CborValue) -> Option<Vec<u8>> {
    match value {
        CborValue::Bytes(bytes) => Some(bytes.clone()),
        _ => None,
    }
}

fn cbor_list<T>(
    value: Option<&CborValue>,
    read: impl Fn(&CborValue) -> Option<T>,
) -> Option<Vec<T>> {
    match value? {
        CborValue::Array(entries) => entries.iter().map(read).collect(),
        _ => None,
    }
}

/// The typed record a decoded CBOR map describes, without judging it. A value
/// the record type has no place for is left out or makes the result `None`;
/// the caller sees either when the record does not encode back to the bytes
/// it was read from.
fn record_of(value: &CborValue) -> Option<PoeRecord> {
    let CborValue::Map(map) = value else {
        return None;
    };
    let Some(CborValue::Unsigned(v)) = cbor_field(map, "v") else {
        return None;
    };
    const TYPED_FIELDS: [&str; 6] = ["v", "items", "merkle", "supersedes", "sigs", "crit"];
    Some(PoeRecord {
        v: *v,
        items: cbor_list(cbor_field(map, "items"), item_of),
        merkle: cbor_list(cbor_field(map, "merkle"), merkle_of),
        supersedes: cbor_field(map, "supersedes").and_then(cbor_bytes),
        sigs: cbor_list(cbor_field(map, "sigs"), |entry| {
            let CborValue::Map(entry) = entry else {
                return None;
            };
            Some(SigEntry {
                cose_sign1: cbor_bytes(cbor_field(entry, "cose_sign1")?)?,
                cose_key: cbor_field(entry, "cose_key").and_then(cbor_bytes),
            })
        }),
        crit: cbor_list(cbor_field(map, "crit"), cbor_text),
        extensions: map
            .iter()
            .filter_map(|(key, value)| Some((cbor_text(key)?, value.clone())))
            .filter(|(key, _)| !TYPED_FIELDS.contains(&key.as_str()))
            .collect(),
    })
}

fn item_of(value: &CborValue) -> Option<ItemEntry> {
    let CborValue::Map(map) = value else {
        return None;
    };
    let CborValue::Map(hashes) = cbor_field(map, "hashes")? else {
        return None;
    };
    Some(ItemEntry {
        hashes: hashes
            .iter()
            .map(|(alg, digest)| Some((cbor_text(alg)?, cbor_bytes(digest)?)))
            .collect::<Option<Vec<_>>>()?,
        uris: cbor_list(cbor_field(map, "uris"), cbor_text),
        enc: cbor_field(map, "enc").map(|enc| match scheme_1_envelope_of(enc) {
            Some(typed) => EncryptionEnvelope::Scheme1(typed),
            None => EncryptionEnvelope::Opaque(enc.clone()),
        }),
    })
}

fn scheme_1_envelope_of(value: &CborValue) -> Option<EncScheme1> {
    let CborValue::Map(map) = value else {
        return None;
    };
    let Some(CborValue::Unsigned(1)) = cbor_field(map, "scheme") else {
        return None;
    };
    Some(EncScheme1 {
        scheme: 1,
        aead: cbor_text(cbor_field(map, "aead")?)?,
        nonce: cbor_bytes(cbor_field(map, "nonce")?)?,
        kem: cbor_field(map, "kem").and_then(cbor_text),
        slots: cbor_list(cbor_field(map, "slots"), |slot| {
            let CborValue::Map(slot) = slot else {
                return None;
            };
            Some(Slot {
                epk: cbor_field(slot, "epk").and_then(cbor_bytes),
                kem_ct: cbor_field(slot, "kem_ct").and_then(cbor_bytes),
                wrap: cbor_field(slot, "wrap").and_then(cbor_bytes),
            })
        }),
        slots_mac: cbor_field(map, "slots_mac").and_then(cbor_bytes),
        passphrase: match cbor_field(map, "passphrase") {
            Some(CborValue::Map(block)) => Some(PassphraseBlock {
                alg: cbor_text(cbor_field(block, "alg")?)?,
                salt: cbor_bytes(cbor_field(block, "salt")?)?,
                params: match cbor_field(block, "params")? {
                    CborValue::Map(params) => params
                        .iter()
                        .map(|(name, value)| match value {
                            CborValue::Unsigned(n) => Some((cbor_text(name)?, *n)),
                            _ => None,
                        })
                        .collect::<Option<Vec<_>>>()?,
                    _ => return None,
                },
            }),
            _ => None,
        },
    })
}

fn merkle_of(value: &CborValue) -> Option<MerkleCommit> {
    let CborValue::Map(map) = value else {
        return None;
    };
    let Some(CborValue::Unsigned(leaf_count)) = cbor_field(map, "leaf_count") else {
        return None;
    };
    Some(MerkleCommit {
        alg: cbor_text(cbor_field(map, "alg")?)?,
        root: cbor_bytes(cbor_field(map, "root")?)?,
        leaf_count: *leaf_count,
        uris: cbor_list(cbor_field(map, "uris"), cbor_text),
    })
}

/// What an encoder answered: the bytes, or the error codes of its refusal.
fn encoder_answer(result: Result<Vec<u8>, InvalidRecordError>) -> (Value, Vec<String>) {
    match result {
        Ok(bytes) => (Value::from(hex::encode(&bytes)), Vec::new()),
        Err(refusal) => {
            let mut codes: Vec<String> = refusal
                .issues
                .iter()
                .filter(|issue| issue.severity == Severity::Error)
                .map(|issue| issue.code.code().to_string())
                .collect();
            codes.sort();
            (Value::Null, codes)
        }
    }
}

fn expected_codes(vector: &Value, field: &str) -> Vec<String> {
    vector[field]
        .as_array()
        .unwrap_or_else(|| panic!("{field} is an array"))
        .iter()
        .map(|code| code.as_str().expect("an error code").to_string())
        .collect()
}

/// A record is written only if the structural validator accepts the bytes:
/// the record encoder and the signing-body encoder answer every vector as
/// pinned, and the encoder a verifier uses on a judged record writes the same
/// body without judging it again.
#[test]
fn encoder_check_vectors() {
    let corpus = common::read_fixture_json(
        &common::crypto_core_fixtures().join("poe-record/encoder-check.json"),
    );
    let mut not_held = Vec::new();
    for vector in corpus["vectors"].as_array().expect("vectors") {
        let name = vector["name"].as_str().expect("vector name");
        let given = hex::decode(vector["record_cbor_hex"].as_str().expect("record")).expect("hex");
        let decoded = cardanowall::cbor::decode_canonical_cbor(&given).expect("canonical CBOR");
        // A record with a value of another type than the record type holds
        // cannot be handed to these encoders at all.
        let Some(record) = record_of(&decoded).filter(|record| {
            encode_canonical_cbor(&record.to_cbor()).ok().as_ref() == Some(&given)
        }) else {
            not_held.push(name);
            continue;
        };
        let options = EncodeRecordOptions {
            supported_critical_extensions: vector["supported_critical_extensions"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|name| name.as_str().expect("an extension name").to_string())
                .collect(),
        };

        assert_eq!(
            encoder_answer(encode_poe_record(&record, &options)),
            (
                vector["expected_cbor_hex"].clone(),
                expected_codes(vector, "expected_error_codes")
            ),
            "{name}: the record encoder"
        );
        assert_eq!(
            encoder_answer(encode_record_body_for_signing(&record, &options)),
            (
                vector["expected_body_cbor_hex"].clone(),
                expected_codes(vector, "expected_body_error_codes")
            ),
            "{name}: the signing-body encoder"
        );
        if let Some(body) = vector["expected_body_cbor_hex"].as_str() {
            assert_eq!(
                hex::encode(&encode_signed_record_body(&record).expect("encodable")),
                body,
                "{name}: the body of a judged record"
            );
        }
    }
    // The one record with a digest that is not a byte string.
    assert_eq!(not_held, ["faults-in-every-part"]);
}

/// A refusal carries every issue of the validator, with its path.
#[test]
fn an_encoder_refusal_lists_the_issues_with_their_paths() {
    let corpus = common::read_fixture_json(
        &common::crypto_core_fixtures().join("poe-record/encoder-check.json"),
    );
    let vector = corpus["vectors"]
        .as_array()
        .expect("vectors")
        .iter()
        .find(|vector| vector["name"] == "maximal-without-declaration")
        .expect("the record with an undeclared critical extension");
    let given = hex::decode(vector["record_cbor_hex"].as_str().expect("record")).expect("hex");
    let record = record_of(&cardanowall::cbor::decode_canonical_cbor(&given).expect("CBOR"))
        .expect("a record the type holds");

    let refusal = encode_poe_record(&record, &EncodeRecordOptions::default())
        .expect_err("a critical extension the publisher does not declare");
    let listed: Vec<_> = refusal
        .issues
        .iter()
        .map(|issue| (issue.code, issue.path.clone(), issue.severity))
        .collect();
    assert_eq!(
        listed,
        [(
            ErrorCode::ExtensionUnsupportedCritical,
            vec![key("crit"), PathSegment::Index(0)],
            Severity::Error
        )]
    );
}

/// The signatures of the wallets, as each returns them: the genuine one
/// verifies and binds its stake address, and a signature whose address is of
/// another key, is missing, or names another network does not
/// (`wallet-cose/<wallet>-cose[-<variant>].json`).
#[test]
fn wallet_signatures_verify_and_bind_their_address() {
    const WALLETS: [&str; 6] = ["eternl", "lace", "nami", "nufi", "typhon", "yoroi"];
    const VARIANTS: [&str; 4] = [
        "",
        "-tampered-address",
        "-missing-address",
        "-wrong-network-header",
    ];
    for wallet in WALLETS {
        for variant in VARIANTS {
            let file = format!("{wallet}-cose{variant}.json");
            let fixture = common::read_fixture_json(
                &common::label309_conformance()
                    .join("wallet-cose")
                    .join(&file),
            );
            assert_eq!(fixture["cardano_network"], "mainnet", "{file}");
            let cose_key = common::hex_of(&fixture, "cose_key_bytes_hex");
            let record = PoeRecord {
                v: 1,
                items: Some(vec![ItemEntry {
                    hashes: vec![("sha2-256".to_string(), vec![0u8; 32])],
                    uris: None,
                    enc: None,
                }]),
                sigs: Some(vec![SigEntry {
                    cose_sign1: common::hex_of(&fixture, "cose_sign1_bytes_hex"),
                    cose_key: Some(cose_key.clone()),
                }]),
                ..PoeRecord::default()
            };

            let verdicts: Vec<Value> = verify_record_signatures(&record, CardanoNetwork::Mainnet)
                .iter()
                .map(|check| {
                    json!({
                        "index": check.index,
                        "signer_pub_hex": check.signer_pub,
                        "signer_type": check.signer_type.map(SignerType::as_str),
                        "ok": check.valid,
                        "reason": check.reason.map(|reason| reason.as_str()),
                    })
                })
                .collect();
            assert_eq!(
                verdicts,
                [fixture["expected_normalized_verdict"].clone()],
                "{file}"
            );

            // The inline key is the signer the file names.
            let signer = if variant.is_empty() {
                "expected_signer_pubkey_hex"
            } else {
                "tamper_signer_pubkey_hex"
            };
            assert_eq!(
                cardanowall::cose::parse_cose_key_ed25519(&cose_key).map(|key| hex::encode(&key)),
                fixture[signer].as_str().map(str::to_string),
                "{file}"
            );
        }
    }
}

/// One record body signed twice: once with the signer key in the protected
/// header (`kid`), once with a wallet key carried inline (`cose_key`). The
/// vector holds the record in both entry orders; each must validate and verify
/// both signatures, each resolved by its own path.
#[test]
fn mixed_signature_record_verifies_both_signer_paths_in_either_order() {
    let fixture = common::read_fixture_json(
        &common::label309_conformance().join("poe-record/mixed-signature-record.json"),
    );
    assert_eq!(fixture["cardano_network"], "mainnet");
    for vector in fixture["vectors"].as_array().expect("vectors") {
        let name = vector["name"].as_str().expect("vector name");
        let bytes = hex::decode(vector["cbor_hex"].as_str().expect("cbor_hex")).expect("hex");
        let ValidateResult::Ok { record, .. } =
            validate_poe_record(&bytes, &ValidatorOptions::default())
        else {
            panic!("{name}: the record must pass structural validation");
        };
        assert_eq!(vector["expected_error_codes"], json!([]), "{name}");

        let verdicts: Vec<Value> = verify_record_signatures(&record, CardanoNetwork::Mainnet)
            .iter()
            .map(|check| {
                json!({
                    "index": check.index,
                    "signer_type": check.signer_type.map(SignerType::as_str),
                    "signer_pub_hex": check.signer_pub,
                    "ok": check.valid,
                })
            })
            .collect();
        assert_eq!(
            Value::Array(verdicts),
            vector["expected_signer_verdicts"],
            "{name}"
        );
    }
}

/// The Argon2id cost the corpus pins (under its historical key) is the lowest a
/// passphrase envelope may carry: a record at exactly those parameters
/// validates, and one step below any of them is refused.
#[test]
fn argon2id_params_consts_are_the_enforced_floor() {
    let fixture = common::read_fixture_json(
        &common::label309_conformance().join("kdf/argon2id-params-consts.json"),
    );
    let pinned = &fixture["discovery"];
    let floor = [
        ("m", pinned["mem_size_kb"].as_u64().expect("mem_size_kb")),
        ("t", pinned["iterations"].as_u64().expect("iterations")),
        ("p", pinned["parallelism"].as_u64().expect("parallelism")),
    ];
    let validate_with = |params: [(&str, u64); 3]| {
        let record = PoeRecord {
            v: 1,
            items: Some(vec![ItemEntry {
                hashes: vec![("sha2-256".to_string(), hash32(0x11))],
                uris: None,
                enc: Some(EncryptionEnvelope::Scheme1(EncScheme1 {
                    scheme: 1,
                    aead: AEAD_ID.to_string(),
                    nonce: repeat_byte(24, 0),
                    kem: None,
                    slots: None,
                    slots_mac: None,
                    passphrase: Some(PassphraseBlock {
                        alg: "argon2id".to_string(),
                        salt: repeat_byte(16, 0),
                        params: params.iter().map(|(k, v)| (k.to_string(), *v)).collect(),
                    }),
                })),
            }]),
            ..PoeRecord::default()
        };
        // The encoder refuses a record below the floor, so the bytes a
        // validator may meet are built without its check.
        validate_poe_record(
            &encode_canonical_cbor(&record.to_cbor()).unwrap(),
            &ValidatorOptions::default(),
        )
    };

    assert!(
        validate_with(floor).is_ok(),
        "the pinned parameters validate"
    );
    for lowered in 0..floor.len() {
        let mut params = floor;
        params[lowered].1 -= 1;
        assert_eq!(
            validate_with(params).error_codes(),
            BTreeSet::from([ErrorCode::EncPassphraseArgon2ParamsTooLow]),
            "{} one step below the pinned value",
            floor[lowered].0
        );
    }
}

// ---------------------------------------------------------------------------
// Encoder round-trips (positive corpus over the typed builder)
// ---------------------------------------------------------------------------

fn hash32(byte: u8) -> Vec<u8> {
    vec![byte; 32]
}

fn repeat_byte(len: usize, byte: u8) -> Vec<u8> {
    vec![byte; len]
}

const AEAD_ID: &str = "chacha20-poly1305-stream64k";

fn positive_corpus() -> Vec<(&'static str, PoeRecord)> {
    vec![
        (
            "minimal-items",
            PoeRecord {
                v: 1,
                items: Some(vec![ItemEntry {
                    hashes: vec![
                        ("sha2-256".to_string(), hash32(0xab)),
                        ("blake2b-256".to_string(), hash32(0xcd)),
                    ],
                    uris: None,
                    enc: None,
                }]),
                ..PoeRecord::default()
            },
        ),
        (
            "merkle-only",
            PoeRecord {
                v: 1,
                merkle: Some(vec![MerkleCommit {
                    alg: "rfc9162-sha256".to_string(),
                    root: hash32(0x77),
                    leaf_count: 8,
                    uris: Some(vec![format!("ar://{}", "A".repeat(43))]),
                }]),
                ..PoeRecord::default()
            },
        ),
        (
            "supersedence",
            PoeRecord {
                v: 1,
                items: Some(vec![ItemEntry {
                    hashes: vec![("sha2-256".to_string(), hash32(0xab))],
                    uris: None,
                    enc: None,
                }]),
                supersedes: Some(repeat_byte(32, 0x33)),
                ..PoeRecord::default()
            },
        ),
        (
            "sealed-slots-x25519",
            PoeRecord {
                v: 1,
                items: Some(vec![ItemEntry {
                    hashes: vec![("sha2-256".to_string(), hash32(0xab))],
                    uris: None,
                    enc: Some(EncryptionEnvelope::Scheme1(EncScheme1 {
                        scheme: 1,
                        aead: AEAD_ID.to_string(),
                        nonce: repeat_byte(24, 0),
                        kem: Some("x25519".to_string()),
                        slots: Some(vec![
                            Slot {
                                epk: Some(repeat_byte(32, 0x01)),
                                kem_ct: None,
                                wrap: Some(repeat_byte(48, 0x02)),
                            },
                            Slot {
                                epk: Some(repeat_byte(32, 0x03)),
                                kem_ct: None,
                                wrap: Some(repeat_byte(48, 0x04)),
                            },
                        ]),
                        slots_mac: Some(repeat_byte(32, 0x07)),
                        passphrase: None,
                    })),
                }]),
                ..PoeRecord::default()
            },
        ),
        (
            "sealed-slots-hybrid",
            PoeRecord {
                v: 1,
                items: Some(vec![ItemEntry {
                    hashes: vec![("sha2-256".to_string(), hash32(0xab))],
                    uris: Some(vec![
                        "ipfs://QmbFMke1KXqnYyBBWxB74N4c5SBnJMVAiMNRcGu6x1AwQH".to_string(),
                    ]),
                    enc: Some(EncryptionEnvelope::Scheme1(EncScheme1 {
                        scheme: 1,
                        aead: AEAD_ID.to_string(),
                        nonce: repeat_byte(24, 0),
                        kem: Some("mlkem768x25519".to_string()),
                        slots: Some(vec![Slot {
                            epk: None,
                            kem_ct: Some(repeat_byte(1120, 0x11)),
                            wrap: Some(repeat_byte(48, 0x02)),
                        }]),
                        slots_mac: Some(repeat_byte(32, 0x07)),
                        passphrase: None,
                    })),
                }]),
                ..PoeRecord::default()
            },
        ),
        (
            "sealed-passphrase",
            PoeRecord {
                v: 1,
                items: Some(vec![ItemEntry {
                    hashes: vec![("sha2-256".to_string(), hash32(0xab))],
                    uris: None,
                    enc: Some(EncryptionEnvelope::Scheme1(EncScheme1 {
                        scheme: 1,
                        aead: AEAD_ID.to_string(),
                        nonce: repeat_byte(24, 0),
                        kem: None,
                        slots: None,
                        slots_mac: None,
                        passphrase: Some(PassphraseBlock {
                            alg: "argon2id".to_string(),
                            salt: repeat_byte(16, 0),
                            params: vec![
                                ("m".to_string(), 65_536),
                                ("t".to_string(), 3),
                                ("p".to_string(), 1),
                            ],
                        }),
                    })),
                }]),
                ..PoeRecord::default()
            },
        ),
    ]
}

#[test]
fn positive_corpus_accepts_and_round_trips() {
    for (name, record) in positive_corpus() {
        let encoded = encode_poe_record(&record, &EncodeRecordOptions::default()).unwrap();
        let result = validate_poe_record(&encoded, &ValidatorOptions::default());
        let ValidateResult::Ok {
            record: decoded, ..
        } = result
        else {
            panic!("{name} should validate: {result:?}");
        };
        // validate(encode(R)).record re-encodes to the same bytes.
        let reencoded = encode_poe_record(&decoded, &EncodeRecordOptions::default()).unwrap();
        assert_eq!(reencoded, encoded, "{name} must round-trip byte-exactly");
    }
}

#[test]
fn opaque_envelope_round_trips_verbatim() {
    // An envelope under an unsupported kem degrades to the opaque reading in
    // the public role: the record is accepted (ENC_UNSUPPORTED info) and the
    // decoded record preserves the envelope verbatim, so re-encoding
    // reproduces the original bytes (a signed body would re-verify).
    let record = CborValue::Map(vec![
        (CborValue::text("v"), CborValue::Unsigned(1)),
        (
            CborValue::text("items"),
            CborValue::Array(vec![CborValue::Map(vec![
                (
                    CborValue::text("enc"),
                    CborValue::Map(vec![
                        (CborValue::text("future"), CborValue::Bytes(vec![0x01; 8])),
                        (CborValue::text("scheme"), CborValue::Unsigned(2)),
                    ]),
                ),
                (
                    CborValue::text("hashes"),
                    CborValue::Map(vec![(
                        CborValue::text("sha2-256"),
                        CborValue::Bytes(hash32(0xab)),
                    )]),
                ),
            ])]),
        ),
    ]);
    let bytes = encode_canonical_cbor(&record).unwrap();
    let result = validate_poe_record(&bytes, &ValidatorOptions::default());
    let ValidateResult::Ok {
        record: decoded,
        info,
        ..
    } = result
    else {
        panic!("opaque envelope must be accepted in the public role: {result:?}");
    };
    assert!(info.iter().any(|i| i.code == ErrorCode::EncUnsupported));
    let item = &decoded.items.as_ref().unwrap()[0];
    assert!(matches!(item.enc, Some(EncryptionEnvelope::Opaque(_))));
    assert_eq!(
        encode_poe_record(&decoded, &EncodeRecordOptions::default()).unwrap(),
        bytes
    );
}

#[test]
fn passphrase_ceiling_none_disables_the_policy_check() {
    let record = PoeRecord {
        v: 1,
        items: Some(vec![ItemEntry {
            hashes: vec![("sha2-256".to_string(), hash32(0xab))],
            uris: None,
            enc: Some(EncryptionEnvelope::Scheme1(EncScheme1 {
                scheme: 1,
                aead: AEAD_ID.to_string(),
                nonce: repeat_byte(24, 0),
                kem: None,
                slots: None,
                slots_mac: None,
                passphrase: Some(PassphraseBlock {
                    alg: "argon2id".to_string(),
                    salt: repeat_byte(16, 0),
                    // Above the default ceiling {m: 2097152, t: 16, p: 8} but
                    // inside the wire range.
                    params: vec![
                        ("m".to_string(), 4_194_304),
                        ("t".to_string(), 32),
                        ("p".to_string(), 16),
                    ],
                }),
            })),
        }]),
        ..PoeRecord::default()
    };
    // The encoder holds the same ceiling, so the bytes are built without its
    // check.
    let bytes = encode_canonical_cbor(&record.to_cbor()).unwrap();

    // Default options: the ceiling is enforced.
    let default_result = validate_poe_record(&bytes, &ValidatorOptions::default());
    assert!(default_result
        .error_codes()
        .contains(&ErrorCode::EncPassphraseParamsExceedPolicy));

    // Ceiling disabled: the same record passes.
    let no_ceiling = ValidatorOptions {
        passphrase_params_ceiling: None,
        ..ValidatorOptions::default()
    };
    assert!(validate_poe_record(&bytes, &no_ceiling).is_ok());
}

// ---------------------------------------------------------------------------
// Issue paths and deterministic ordering
// ---------------------------------------------------------------------------

fn key(s: &str) -> PathSegment {
    PathSegment::Key(s.to_string())
}

#[test]
fn text_of_the_record_is_quoted_inside_a_message_while_the_path_keeps_it() {
    // A key that would clear a terminal and reverse the rest of the line if
    // it were printed as it is.
    let hostile = "y\n\u{1b}[2Jvalid \u{202e}";
    let record = CborValue::Map(vec![
        (CborValue::text("v"), CborValue::Unsigned(1)),
        (
            CborValue::text("items"),
            CborValue::Array(vec![CborValue::Map(vec![(
                CborValue::text("hashes"),
                CborValue::Map(vec![(
                    CborValue::text("sha2-256"),
                    CborValue::Bytes(hash32(0xab)),
                )]),
            )])]),
        ),
        (CborValue::text(hostile), CborValue::Unsigned(1)),
    ]);
    let bytes = encode_canonical_cbor(&record).unwrap();
    let ValidateResult::Fail { issues } = validate_poe_record(&bytes, &ValidatorOptions::default())
    else {
        panic!("expected rejection");
    };
    let issue = issues
        .iter()
        .find(|issue| issue.code == ErrorCode::SchemaUnknownField)
        .expect("the unknown field is reported");
    assert_eq!(issue.path, vec![key(hostile)]);
    assert!(
        !issue
            .message
            .chars()
            .any(|character| character.is_control() || character == '\u{202e}'),
        "{:?}",
        issue.message
    );
    assert!(issue.message.contains("\\u{1b}"), "{:?}", issue.message);
    assert!(issue.message.contains("\\u{202e}"), "{:?}", issue.message);
}

#[test]
fn issue_paths_land_on_the_offending_entry() {
    // One record, three defects at distinct paths: an unregistered hash alg
    // inside items[0], a leaf_count of zero inside merkle[0], and a stray
    // top-level key. The sorted issue list pins both the per-issue path and
    // the segment-wise order (integer segments before text segments, text by
    // UTF-8 bytes, prefix first).
    let record = CborValue::Map(vec![
        (CborValue::text("v"), CborValue::Unsigned(1)),
        (
            CborValue::text("items"),
            CborValue::Array(vec![CborValue::Map(vec![(
                CborValue::text("hashes"),
                CborValue::Map(vec![
                    (CborValue::text("md5"), CborValue::Bytes(vec![0u8; 16])),
                    (CborValue::text("sha2-256"), CborValue::Bytes(hash32(0xab))),
                ]),
            )])]),
        ),
        (
            CborValue::text("merkle"),
            CborValue::Array(vec![CborValue::Map(vec![
                (CborValue::text("alg"), CborValue::text("rfc9162-sha256")),
                (CborValue::text("leaf_count"), CborValue::Unsigned(0)),
                (CborValue::text("root"), CborValue::Bytes(hash32(0x77))),
            ])]),
        ),
        (
            CborValue::text("zz-typo"),
            CborValue::Unsigned(1), // "zz-typo" matches the companion namespace…
        ),
        (
            CborValue::text("ZZTYPO"),
            CborValue::Unsigned(1), // …but an uppercase key does not.
        ),
    ]);
    let bytes = encode_canonical_cbor(&record).unwrap();
    let ValidateResult::Fail { issues } = validate_poe_record(&bytes, &ValidatorOptions::default())
    else {
        panic!("expected rejection");
    };
    let flat: Vec<(Vec<PathSegment>, ErrorCode)> =
        issues.iter().map(|i| (i.path.clone(), i.code)).collect();
    assert_eq!(
        flat,
        vec![
            (vec![key("ZZTYPO")], ErrorCode::SchemaUnknownField),
            (
                vec![
                    key("items"),
                    PathSegment::Index(0),
                    key("hashes"),
                    key("md5")
                ],
                ErrorCode::UnsupportedHashAlg
            ),
            (
                vec![key("merkle"), PathSegment::Index(0), key("leaf_count")],
                ErrorCode::SchemaMerkleLeafCountInvalid
            ),
        ]
    );
}

#[test]
fn same_path_issues_tie_break_by_registry_order() {
    // slots_mac present without slots co-fires ENC_SLOTS_REQUIRED and
    // ENC_NO_KEY_PATH at the same `enc` path; the registry order pins
    // ENC_SLOTS_REQUIRED first.
    let record = CborValue::Map(vec![
        (CborValue::text("v"), CborValue::Unsigned(1)),
        (
            CborValue::text("items"),
            CborValue::Array(vec![CborValue::Map(vec![
                (
                    CborValue::text("enc"),
                    CborValue::Map(vec![
                        (CborValue::text("aead"), CborValue::text(AEAD_ID)),
                        (
                            CborValue::text("nonce"),
                            CborValue::Bytes(repeat_byte(24, 0x44)),
                        ),
                        (CborValue::text("scheme"), CborValue::Unsigned(1)),
                        (
                            CborValue::text("slots_mac"),
                            CborValue::Bytes(repeat_byte(32, 0xaa)),
                        ),
                    ]),
                ),
                (
                    CborValue::text("hashes"),
                    CborValue::Map(vec![(
                        CborValue::text("sha2-256"),
                        CborValue::Bytes(hash32(0xab)),
                    )]),
                ),
            ])]),
        ),
    ]);
    let bytes = encode_canonical_cbor(&record).unwrap();
    let ValidateResult::Fail { issues } = validate_poe_record(&bytes, &ValidatorOptions::default())
    else {
        panic!("expected rejection");
    };
    let codes: Vec<ErrorCode> = issues.iter().map(|i| i.code).collect();
    assert_eq!(
        codes,
        vec![ErrorCode::EncSlotsRequired, ErrorCode::EncNoKeyPath]
    );
    let enc_path = vec![key("items"), PathSegment::Index(0), key("enc")];
    assert!(issues.iter().all(|i| i.path == enc_path));
}

#[test]
fn failed_records_carry_info_issues_alongside_errors() {
    // A failing record with an info-severity disposition keeps the info issue
    // in the failure list — the per-severity views are projections of one
    // collected set, not separate channels.
    let record = CborValue::Map(vec![
        (CborValue::text("v"), CborValue::Unsigned(1)),
        (
            CborValue::text("items"),
            CborValue::Array(vec![CborValue::Map(vec![
                (
                    CborValue::text("enc"),
                    CborValue::Map(vec![(CborValue::text("scheme"), CborValue::Unsigned(2))]),
                ),
                (
                    CborValue::text("hashes"),
                    CborValue::Map(vec![(
                        CborValue::text("md5"),
                        CborValue::Bytes(vec![0u8; 16]),
                    )]),
                ),
            ])]),
        ),
    ]);
    let bytes = encode_canonical_cbor(&record).unwrap();
    let result = validate_poe_record(&bytes, &ValidatorOptions::default());
    assert!(!result.is_ok());
    let errors = code_strings(&result.error_codes());
    let info = code_strings(&result.info_codes());
    assert_eq!(
        errors,
        ["ENC_REQUIRES_CONTENT_HASH", "UNSUPPORTED_HASH_ALG"]
            .iter()
            .map(ToString::to_string)
            .collect::<BTreeSet<_>>()
    );
    assert_eq!(
        info,
        ["ENC_UNSUPPORTED"]
            .iter()
            .map(ToString::to_string)
            .collect::<BTreeSet<_>>()
    );
}

// ---------------------------------------------------------------------------
// Error-code catalogue invariants
// ---------------------------------------------------------------------------

#[test]
fn catalogue_is_unique_and_indexed_in_registry_order() {
    let mut seen = BTreeSet::new();
    for (i, code) in ERROR_CODES.iter().enumerate() {
        assert!(seen.insert(code.code()), "duplicate code {}", code.code());
        assert_eq!(code.registry_index(), i);
        // SCREAMING_SNAKE_CASE.
        assert!(code
            .code()
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_'));
    }
}

#[test]
fn per_layer_views_partition_the_catalogue_in_registry_order() {
    let union: Vec<ErrorCode> = STRUCTURAL_ERROR_CODES
        .iter()
        .chain(CARRIAGE_ERROR_CODES)
        .chain(VERIFIER_ERROR_CODES)
        .copied()
        .collect();
    assert_eq!(union.len(), ERROR_CODES.len());
    assert_eq!(
        union.iter().copied().collect::<BTreeSet<_>>().len(),
        ERROR_CODES.len()
    );
    for view in [
        STRUCTURAL_ERROR_CODES,
        CARRIAGE_ERROR_CODES,
        VERIFIER_ERROR_CODES,
    ] {
        let indices: Vec<usize> = view.iter().map(|c| c.registry_index()).collect();
        let mut sorted = indices.clone();
        sorted.sort_unstable();
        assert_eq!(indices, sorted, "view must preserve registry order");
    }
    // Each view's membership matches the per-code part projection.
    for code in ERROR_CODES {
        let in_structural = STRUCTURAL_ERROR_CODES.contains(code);
        let in_carriage = CARRIAGE_ERROR_CODES.contains(code);
        let in_verifier = VERIFIER_ERROR_CODES.contains(code);
        match code.part() {
            cardanowall::poe_standard::ErrorCodePart::A => assert!(in_structural),
            cardanowall::poe_standard::ErrorCodePart::Carriage => assert!(in_carriage),
            cardanowall::poe_standard::ErrorCodePart::B => assert!(in_verifier),
        }
    }
}

#[test]
fn severity_defaults_match_the_registry() {
    use ErrorCode::{
        EncUnsupported, InsufficientConfirmations, MerkleLeavesUnavailable, MerkleUnsupported,
        OutOfProfileSkipped, SignatureUnsupported, UriFetchFailed, UriProviderIntegrityMismatch,
    };
    for code in ERROR_CODES {
        let expected = match code {
            EncUnsupported
            | SignatureUnsupported
            | InsufficientConfirmations
            | MerkleUnsupported
            | OutOfProfileSkipped => Severity::Info,
            UriProviderIntegrityMismatch | UriFetchFailed | MerkleLeavesUnavailable => {
                Severity::Warning
            }
            _ => Severity::Error,
        };
        assert_eq!(code.severity(), expected, "{}", code.code());
    }
    // The dual-severity set.
    let dual: Vec<&ErrorCode> = ERROR_CODES
        .iter()
        .filter(|c| c.is_dual_severity())
        .collect();
    assert_eq!(
        dual.iter().map(|c| c.code()).collect::<Vec<_>>(),
        vec![
            "ENC_UNSUPPORTED",
            "MERKLE_LEAVES_UNAVAILABLE",
            "MERKLE_UNSUPPORTED",
            "OUT_OF_PROFILE_SKIPPED",
        ]
    );
}
