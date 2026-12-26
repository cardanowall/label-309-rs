// Two-phase sealed publishing: prepare determinism, the portable prepared
// seals, what a failed submit hands back and how the retry uses it, quote
// consumption and refresh, the price cap, and the merkle flow. Assertions
// target request sequences, request bodies, receipts, and record bytes.

use cardanowall::client::{encode_sealed_record, sealed_record, PublishHelperError};
use cardanowall::seed_derive::derive_x25519_keypair;

/// A deterministic byte source for reproducible prepares: byte `n` of the
/// stream is `(start + n) & 0xff`. Trivially replicated in any language, so
/// the cross-SDK vectors pin against the same stream.
fn counter_rng(start: u64) -> impl FnMut(&mut [u8]) {
    let mut state = start;
    move |buf: &mut [u8]| {
        for byte in buf.iter_mut() {
            *byte = (state & 0xff) as u8;
            state = state.wrapping_add(1);
        }
    }
}

/// Derive `count` classical recipient public keys from fixed seeds.
fn x25519_recipients(count: u8) -> Vec<Vec<u8>> {
    (1..=count)
        .map(|i| derive_x25519_keypair(&[i; 32]).unwrap().public_key.to_vec())
        .collect()
}

/// A reproducible classical prepared seal over the given plaintexts.
fn deterministic_prepared(plaintexts: &[&[u8]], recipient_count: u8) -> PreparedSeal {
    let input = SealPrepareInput::new(
        plaintexts.iter().map(|p| SealPrepareItem::new(p)).collect(),
        x25519_recipients(recipient_count),
    )
    .with_kem(SealedKemChoice::X25519);
    let mut rng = counter_rng(0);
    seal_prepare_with_rng(&input, &mut rng).unwrap()
}

fn quote_body_with(id: &str, amount: &str, expires_at: &str) -> serde_json::Value {
    serde_json::json!({
        "quote_id": id,
        "amount": amount,
        "currency": "USD",
        "expires_at": expires_at,
    })
}

fn quote_response(id: &str, amount: &str, expires_at: &str) -> cardanowall::client::QuoteResponse {
    cardanowall::client::QuoteResponse {
        quote_id: id.to_string(),
        amount: amount.to_string(),
        currency: "USD".to_string(),
        expires_at: expires_at.to_string(),
        usd_micros: None,
        breakdown: None,
        margin_pct: None,
        margin_source: None,
        fx_age_seconds: None,
    }
}

/// The multipart `file_0` bytes of a captured `/poe/uploads` request.
fn uploaded_file_bytes(captured: &Captured) -> Vec<u8> {
    match &captured.body {
        RequestBodySnapshot::Multipart(fields) => fields
            .iter()
            .find(|f| f.name == "file_0")
            .expect("uploads request carries file_0")
            .value
            .clone(),
        other => panic!("expected a multipart body, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// Phase 1: determinism, derivations, and the portable artifact
// ---------------------------------------------------------------------------

#[test]
fn seal_prepare_with_rng_is_deterministic_and_derivations_are_pinned() {
    let plaintexts: [&[u8]; 2] = [b"item zero", b"item one"];
    let a = deterministic_prepared(&plaintexts, 2);
    let b = deterministic_prepared(&plaintexts, 2);
    // The same rng stream reproduces the artifact byte-for-byte.
    assert_eq!(a, b);
    assert_eq!(a.to_json(), b.to_json());
    assert_eq!(a.prepared_sha256(), b.prepared_sha256());

    // item_id is the lowercase-hex SHA-256 of the item's ciphertext.
    for item in a.items() {
        assert_eq!(
            item.item_id(),
            hex::encode(cardanowall::hash::sha256(item.ciphertext()))
        );
    }
    // The secure entry point draws fresh randomness: two prepares of the same
    // input must differ (a repeat would mean a repeated content key).
    let input = SealPrepareInput::new(
        vec![SealPrepareItem::new(b"item zero")],
        x25519_recipients(1),
    )
    .with_kem(SealedKemChoice::X25519);
    let secure_a = cardanowall::client::seal_prepare(&input).unwrap();
    let secure_b = cardanowall::client::seal_prepare(&input).unwrap();
    assert_ne!(secure_a.prepared_sha256(), secure_b.prepared_sha256());
}

#[test]
fn prepared_seal_json_round_trips_and_rejects_corruption() {
    let prepared = deterministic_prepared(&[b"round trip"], 2);
    let json = prepared.to_json();

    // Round trip: parse → identical artifact → identical canonical JSON.
    let parsed = PreparedSeal::from_json(&json).unwrap();
    assert_eq!(parsed, prepared);
    assert_eq!(parsed.to_json(), json);

    // A flipped fingerprint is rejected as corruption.
    let document: serde_json::Value = serde_json::from_str(&json).unwrap();
    let mut tampered_fp = document.clone();
    let fp = tampered_fp["prepared_sha256"].as_str().unwrap();
    let flipped = if let Some(rest) = fp.strip_prefix('0') {
        format!("1{rest}")
    } else {
        format!("0{}", &fp[1..])
    };
    tampered_fp["prepared_sha256"] = serde_json::Value::String(flipped);
    assert!(matches!(
        PreparedSeal::from_json(&tampered_fp.to_string()).unwrap_err(),
        cardanowall::client::PreparedSealJsonError::FingerprintMismatch { .. }
    ));

    // Unknown members are rejected: the strict schema is what makes the
    // fingerprint meaningful (an ignored field would be unauthenticated).
    let mut extra = document.clone();
    extra["surprise"] = serde_json::Value::Bool(true);
    assert!(matches!(
        PreparedSeal::from_json(&extra.to_string()).unwrap_err(),
        cardanowall::client::PreparedSealJsonError::Parse(_)
    ));

    // A foreign version string is refused before any structural work.
    let mut wrong_version = document.clone();
    wrong_version["version"] = serde_json::Value::String("prepared_seal_json_v2".to_string());
    assert!(matches!(
        PreparedSeal::from_json(&wrong_version.to_string()).unwrap_err(),
        cardanowall::client::PreparedSealJsonError::UnsupportedVersion(_)
    ));
}

/// Tampering with the ciphertext while recomputing a "valid" fingerprint
/// test-side must still be rejected by the item_id ↔ ciphertext invariant.
/// The test-side recomputation doubles as an independent check of the
/// canonical-form definition (sorted keys, compact, fingerprint omitted).
#[test]
fn prepared_seal_json_rejects_ciphertext_swap_even_with_recomputed_fingerprint() {
    let prepared = deterministic_prepared(&[b"tamper me"], 1);
    let mut document: serde_json::Value = serde_json::from_str(&prepared.to_json()).unwrap();

    // Sanity: recomputing the fingerprint over the canonical form (keys
    // sorted by serde_json's BTreeMap, compact output, fingerprint member
    // removed) reproduces the SDK's own value.
    let mut unfp = document.clone();
    unfp.as_object_mut().unwrap().remove("prepared_sha256");
    let recomputed = hex::encode(cardanowall::hash::sha256(unfp.to_string().as_bytes()));
    assert_eq!(recomputed, prepared.prepared_sha256());

    // Swap the ciphertext for different bytes and recompute the fingerprint
    // like an attacker fixing up the checksum would.
    document["items"][0]["ciphertext"] = serde_json::Value::String("AAAA".to_string());
    let mut unfp = document.clone();
    unfp.as_object_mut().unwrap().remove("prepared_sha256");
    document["prepared_sha256"] = serde_json::Value::String(hex::encode(
        cardanowall::hash::sha256(unfp.to_string().as_bytes()),
    ));
    let err = PreparedSeal::from_json(&document.to_string()).unwrap_err();
    assert!(matches!(
        err,
        cardanowall::client::PreparedSealJsonError::Invalid(_)
    ));
}

/// The canonical-form backstop rejects an explicit `null` for an optional slot
/// member. serde reads a JSON null optional as an absent member, so the parsed
/// artifact — and the fingerprint recomputed over it — are identical to the
/// canonical one; only the exact bytes differ. The rejection is therefore
/// provably the canonical-form check, not the fingerprint or a structural one.
#[test]
fn prepared_seal_json_rejects_a_null_optional_slot_member() {
    // Classical (x25519) slots carry `epk` and never `kem_ct`.
    let prepared = deterministic_prepared(&[b"null member"], 1);
    let json = prepared.to_json();
    // The canonical bytes are accepted and round-trip to the same artifact.
    assert_eq!(PreparedSeal::from_json(&json).unwrap(), prepared);

    // Inject `"kem_ct":null` into the x25519 slot. Re-serializing the parsed
    // value keeps every other member canonical, so the sole delta is the null.
    let mut document: serde_json::Value = serde_json::from_str(&json).unwrap();
    document["items"][0]["envelope"]["slots"][0]["kem_ct"] = serde_json::Value::Null;
    let tampered = document.to_string();
    assert!(tampered.contains("\"kem_ct\":null"));
    assert!(matches!(
        PreparedSeal::from_json(&tampered).unwrap_err(),
        cardanowall::client::PreparedSealJsonError::NonCanonical
    ));
}

/// The backstop rejects a duplicate object member. serde's map deserialization
/// collapses a repeated key to its last value, so with an identical repeated
/// value the parsed content and its fingerprint match the canonical
/// single-member form; the raw bytes carry the member twice.
#[test]
fn prepared_seal_json_rejects_a_duplicate_object_member() {
    let prepared = deterministic_prepared(&[b"duplicate member"], 1);
    let json = prepared.to_json();
    assert_eq!(PreparedSeal::from_json(&json).unwrap(), prepared);

    let value: serde_json::Value = serde_json::from_str(&json).unwrap();
    let digest = value["items"][0]["hashes"]["sha2-256"].as_str().unwrap();
    let single = format!("\"hashes\":{{\"sha2-256\":\"{digest}\"}}");
    let duplicated = format!("\"hashes\":{{\"sha2-256\":\"{digest}\",\"sha2-256\":\"{digest}\"}}");
    assert!(json.contains(&single));
    let tampered = json.replace(&single, &duplicated);
    assert!(matches!(
        PreparedSeal::from_json(&tampered).unwrap_err(),
        cardanowall::client::PreparedSealJsonError::NonCanonical
    ));
}

/// The backstop rejects a semantically-equal document whose bytes are not the
/// compact, key-sorted canonical form: added whitespace, or a reordered key
/// set. Both parse to the same artifact with the same fingerprint.
#[test]
fn prepared_seal_json_rejects_non_canonical_whitespace_and_key_order() {
    let prepared = deterministic_prepared(&[b"formatting"], 1);
    let json = prepared.to_json();
    assert_eq!(PreparedSeal::from_json(&json).unwrap(), prepared);

    // Pretty-printing keeps the content but inserts insignificant whitespace.
    let value: serde_json::Value = serde_json::from_str(&json).unwrap();
    let pretty = serde_json::to_string_pretty(&value).unwrap();
    assert_ne!(pretty, json);
    assert!(matches!(
        PreparedSeal::from_json(&pretty).unwrap_err(),
        cardanowall::client::PreparedSealJsonError::NonCanonical
    ));

    // Reordering the top-level keys (moving `version` to the front) parses to
    // the same artifact but is not the canonical byte order.
    let reordered = json
        .strip_suffix(",\"version\":\"prepared_seal_json_v1\"}")
        .map(|body| format!("{{\"version\":\"prepared_seal_json_v1\",{}}}", &body[1..]))
        .expect("canonical json ends with the version member");
    assert_ne!(reordered, json);
    assert!(matches!(
        PreparedSeal::from_json(&reordered).unwrap_err(),
        cardanowall::client::PreparedSealJsonError::NonCanonical
    ));
}

/// A float-shaped `scheme` (`1.0` / `1e0`) is refused by serde's own u64
/// deserialization before the backstop runs — the numeric-shape case the
/// determinism spec calls out. Pinned so the boundary between serde's rejection
/// and the canonical-form backstop stays explicit.
#[test]
fn prepared_seal_json_rejects_a_float_shaped_scheme_via_serde() {
    let prepared = deterministic_prepared(&[b"float scheme"], 1);
    let json = prepared.to_json();
    let tampered = json.replace("\"scheme\":1", "\"scheme\":1.0");
    assert!(tampered.contains("\"scheme\":1.0"));
    assert!(matches!(
        PreparedSeal::from_json(&tampered).unwrap_err(),
        cardanowall::client::PreparedSealJsonError::Parse(_)
    ));
}

/// A restored seal keeps to the bounds of a fresh one: at most 1024 slots and
/// an envelope of at most 65,536 bytes of canonical CBOR. Above either, the
/// record would be refused only after the ciphertexts were stored and paid
/// for, so the seal is refused when it is read. The number of slots is judged
/// first, before any slot is decoded.
#[test]
fn prepared_seal_json_is_refused_above_the_bounds_of_an_envelope() {
    use cardanowall::client::PreparedSealJsonError;
    use cardanowall::seed_derive::derive_mlkem768x25519_keypair;

    // The document of a valid seal with its one slot repeated, under the
    // fingerprint of its own content.
    let with_slots = |prepared: &PreparedSeal, count: usize| {
        let mut document: serde_json::Value = serde_json::from_str(&prepared.to_json()).unwrap();
        let slots = &mut document["items"][0]["envelope"]["slots"];
        let slot = slots[0].clone();
        *slots = serde_json::Value::Array(vec![slot; count]);
        refingerprint(&mut document);
        document.to_string()
    };
    let refusal = |document: &str| match PreparedSeal::from_json(document) {
        Err(PreparedSealJsonError::Invalid(detail)) => detail,
        other => panic!("expected a malformed item, got {other:?}"),
    };

    let classical = deterministic_prepared(&[b"bounded"], 1);
    let hybrid_key = derive_mlkem768x25519_keypair(&[1; 32]).unwrap().public_key;
    let hybrid_input = SealPrepareInput::new(
        vec![SealPrepareItem::new(b"bounded")],
        vec![hybrid_key.to_vec()],
    )
    .with_kem(SealedKemChoice::Mlkem768X25519);
    let mut rng = counter_rng(0);
    let hybrid = seal_prepare_with_rng(&hybrid_input, &mut rng).unwrap();

    assert!(refusal(&with_slots(&classical, 1025)).ends_with("must hold at most 1024 slots"));
    assert!(refusal(&with_slots(&classical, 696)).ends_with("bytes of canonical CBOR"));
    assert!(refusal(&with_slots(&hybrid, 56)).ends_with("bytes of canonical CBOR"));

    // The largest envelopes that fit are read as they were written.
    for (prepared, count) in [(&classical, 695), (&hybrid, 55)] {
        let document = with_slots(prepared, count);
        let restored = PreparedSeal::from_json(&document).unwrap();
        assert_eq!(restored.items()[0].envelope().slots.len(), count);
        assert_eq!(restored.to_json(), document);
    }
}

// ---------------------------------------------------------------------------
// Pure assembly seams
// ---------------------------------------------------------------------------

/// The two-phase path must produce byte-identical records to the direct
/// single-item construction the one-shot helper always used: same envelope,
/// same hashes, same URI → same canonical bytes.
#[test]
fn sealed_record_bytes_are_identical_to_the_direct_construction() {
    use cardanowall::poe_standard::{
        encode_poe_record, EncScheme1, EncodeRecordOptions, EncryptionEnvelope, ItemEntry,
        PoeRecord, Slot,
    };
    use cardanowall::sealed_poe::testing::ecies_sealed_poe_wrap_with_rng;
    use cardanowall::sealed_poe::{SealedSlots, WrapArgs};

    let plaintext: &[u8] = b"byte identity";
    let recipients = x25519_recipients(2);
    let uri = format!("ar://{}", "B".repeat(43));

    // The prepared path.
    let prepared = deterministic_prepared(&[plaintext], 2);
    let via_prepared =
        encode_sealed_record(&prepared, std::slice::from_ref(&uri), None, None).unwrap();

    // The direct construction, over the same deterministic wrap output.
    let digest = cardanowall::hash::sha256(plaintext).to_vec();
    let hashes: std::collections::BTreeMap<String, Vec<u8>> =
        [("sha2-256".to_string(), digest.clone())].into();
    let mut rng = counter_rng(0);
    let sealed = ecies_sealed_poe_wrap_with_rng(
        WrapArgs {
            plaintext,
            hashes: &hashes,
            recipient_public_keys: &recipients,
            kem: cardanowall::sealed_poe::SealedKem::X25519,
        },
        &mut rng,
    )
    .unwrap();
    let slots = match &sealed.envelope.slots {
        SealedSlots::X25519(slots) => slots
            .iter()
            .map(|s| Slot {
                epk: Some(s.epk.clone()),
                kem_ct: None,
                wrap: Some(s.wrap.clone()),
            })
            .collect(),
        SealedSlots::Mlkem768X25519(_) => panic!("classical wrap"),
    };
    let record = PoeRecord {
        v: 1,
        items: Some(vec![ItemEntry {
            hashes: vec![("sha2-256".to_string(), digest)],
            uris: Some(vec![uri]),
            enc: Some(EncryptionEnvelope::Scheme1(EncScheme1 {
                scheme: 1,
                aead: sealed.envelope.aead.clone(),
                nonce: sealed.envelope.nonce.clone(),
                kem: Some(sealed.envelope.kem.clone()),
                slots: Some(slots),
                slots_mac: Some(sealed.envelope.slots_mac.clone()),
                passphrase: None,
            })),
        }]),
        ..PoeRecord::default()
    };
    let direct = encode_poe_record(&record, &EncodeRecordOptions::default()).unwrap();
    assert_eq!(via_prepared, direct);
}

#[test]
fn sealed_record_supports_multi_item_and_validates_uri_count_and_supersedes() {
    use cardanowall::poe_standard::{validate_poe_record, ValidateResult, ValidatorOptions};

    let prepared = deterministic_prepared(&[b"one", b"two", b"three"], 2);
    let uris: Vec<String> = (0..3)
        .map(|i| format!("ar://{}", format!("{i}").repeat(43)))
        .collect();
    let supersedes = "ab".repeat(32);

    let record_bytes =
        encode_sealed_record(&prepared, &uris, Some(supersedes.as_str()), None).unwrap();
    let record = match validate_poe_record(&record_bytes, &ValidatorOptions::default()) {
        ValidateResult::Ok { record, .. } => *record,
        ValidateResult::Fail { issues } => {
            panic!("multi-item record failed validation: {issues:?}")
        }
    };
    let items = record.items.unwrap();
    assert_eq!(items.len(), 3);
    for (index, item) in items.iter().enumerate() {
        assert_eq!(item.uris.as_deref(), Some(&uris[index..=index][..]));
        assert!(item.enc.is_some());
    }
    assert_eq!(record.supersedes, Some(vec![0xab; 32]));

    // One URI per item is a hard contract.
    let err = sealed_record(&prepared, &uris[..2], None).unwrap_err();
    assert!(matches!(
        err,
        SealPrepareError::UriCountMismatch {
            expected: 3,
            got: 2
        }
    ));
    // Supersedes must be a 64-hex transaction hash.
    let err = sealed_record(&prepared, &uris, Some("not-hex")).unwrap_err();
    assert!(matches!(err, SealPrepareError::InvalidSupersedes));
}

// ---------------------------------------------------------------------------
// Quoting
// ---------------------------------------------------------------------------

#[test]
fn quote_prepared_seal_prices_the_exact_prepared_shape() {
    let prepared = deterministic_prepared(&[b"priced one", b"priced two"], 2);
    let transport = MockTransport::single(StubResponse::json(200, fresh_quote_body("123")));
    let (client, mock) = client_with("http://test/api/v1", Some(&bearer_key()), transport);
    let quote = client
        .poe()
        .quote_prepared_seal(&cardanowall::client::QuotePreparedSealInput::new(&prepared))
        .unwrap();
    assert_eq!(quote.amount, "123");

    let sent: serde_json::Value = serde_json::from_str(mock.first().body.as_json()).unwrap();
    // Storage side: the exact size of every ciphertext, since storage is
    // charged per file. Recipient side: one slot per recipient per item.
    let sizes: Vec<u64> = prepared
        .items()
        .iter()
        .map(|i| i.ciphertext().len() as u64)
        .collect();
    assert_eq!(
        sent["file_bytes_total"].as_u64().unwrap(),
        sizes.iter().sum::<u64>()
    );
    assert_eq!(sent["file_sizes"], serde_json::Value::from(sizes));
    assert_eq!(sent["recipient_count"].as_u64().unwrap(), 4);
    // Record side: an upper bound of the real encoded record with real URIs.
    let uris: Vec<String> = (0..2)
        .map(|i| format!("ar://{}", format!("{i}").repeat(43)))
        .collect();
    let actual = encode_sealed_record(&prepared, &uris, None, None)
        .unwrap()
        .len() as u64;
    assert!(sent["record_bytes"].as_u64().unwrap() >= actual);
}

// ---------------------------------------------------------------------------
// Phase 2: submit_sealed
// ---------------------------------------------------------------------------

#[test]
fn submit_sealed_uploads_each_item_and_publishes_without_a_key_of_its_own() {
    let prepared = deterministic_prepared(&[b"first plaintext", b"second plaintext"], 1);
    let uri_a = format!("ar://{}", "D".repeat(43));
    let uri_b = format!("ar://{}", "E".repeat(43));
    let transport = MockTransport::new(vec![
        StubResponse::json(200, fresh_quote_body("42")),
        StubResponse::stored_upload(&uri_a),
        StubResponse::stored_upload(&uri_b),
        StubResponse::json(202, publish_success_body()),
    ]);
    let (client, mock) = client_with("http://test/api/v1", Some(&bearer_key()), transport);
    let submission = client
        .poe()
        .submit_sealed(&SubmitSealedInput::new(&prepared))
        .unwrap();

    assert_eq!(mock.call_count(), 4);
    // Each upload carries its item's ciphertext.
    for index in 0..2 {
        let upload_req = mock.nth(1 + index);
        assert!(upload_req.url.ends_with("/poe/uploads"));
        assert_eq!(
            uploaded_file_bytes(&upload_req),
            prepared.items()[index].ciphertext()
        );
    }
    // No request carries an idempotency key: the caller supplied none, and
    // the submit derives none.
    for index in 0..4 {
        assert_eq!(header(&mock.nth(index), "idempotency-key"), None);
    }
    // The publish consumed the internal quote and posted the archived bytes.
    let publish_req = mock.nth(3);
    let sent: serde_json::Value = serde_json::from_str(publish_req.body.as_json()).unwrap();
    assert_eq!(sent["quote_id"].as_str(), Some(QUOTE_ID));
    assert_eq!(
        hex::decode(sent["record"].as_str().unwrap()).unwrap(),
        submission.record_bytes
    );
    assert_eq!(submission.uris, vec![uri_a.clone(), uri_b.clone()]);
    // Receipts mirror the uploads, in item order.
    assert_eq!(submission.uploads.len(), 2);
    for (index, receipt) in submission.uploads.iter().enumerate() {
        let item = &prepared.items()[index];
        assert_eq!(receipt.item_id, item.item_id());
        assert_eq!(receipt.bytes, item.ciphertext().len() as u64);
        assert_eq!(
            receipt.ciphertext_sha256,
            cardanowall::hash::sha256(item.ciphertext())
        );
    }
    assert_eq!(submission.uploads[0].uri, uri_a);
    assert_eq!(submission.uploads[1].uri, uri_b);
}

#[test]
fn submit_sealed_skips_items_covered_by_validated_receipts() {
    let prepared = deterministic_prepared(&[b"first plaintext", b"second plaintext"], 1);
    let uri_a = format!("ar://{}", "D".repeat(43));
    let uri_b = format!("ar://{}", "E".repeat(43));
    let receipt = UploadReceipt {
        item_id: prepared.items()[0].item_id().to_string(),
        uri: uri_a.clone(),
        ciphertext_sha256: cardanowall::hash::sha256(prepared.items()[0].ciphertext()),
        bytes: prepared.items()[0].ciphertext().len() as u64,
        charged_usd_micros: None,
    };
    let transport = MockTransport::new(vec![
        StubResponse::json(200, fresh_quote_body("42")),
        StubResponse::stored_upload(&uri_b),
        StubResponse::json(202, publish_success_body()),
    ]);
    let (client, mock) = client_with("http://test/api/v1", Some(&bearer_key()), transport);
    let submission = client
        .poe()
        .submit_sealed(&SubmitSealedInput::new(&prepared).with_uploaded(vec![receipt.clone()]))
        .unwrap();

    // Only the uncovered item was uploaded — and it is the SECOND item.
    assert_eq!(mock.call_count(), 3);
    let upload_req = mock.nth(1);
    assert_eq!(
        uploaded_file_bytes(&upload_req),
        prepared.items()[1].ciphertext()
    );
    // The resumed receipt keeps its slot in item order.
    assert_eq!(submission.uris, vec![uri_a, uri_b]);
    assert_eq!(submission.uploads[0], receipt);
}

/// A receipt covering a NON-ZERO item index must land the resumed URI in that
/// item's record slot — not at the front — while every uncovered item still
/// uploads. Resuming only item 0 (as the sibling test does) cannot tell correct
/// placement apart from a receipts-first ordering; this pins the middle slot.
#[test]
fn submit_sealed_places_a_resumed_non_zero_index_receipt_in_its_own_slot() {
    let prepared = deterministic_prepared(&[b"item zero", b"item one", b"item two"], 1);
    let uri_zero = format!("ar://{}", "0".repeat(43));
    let uri_one = format!("ar://{}", "1".repeat(43));
    let uri_two = format!("ar://{}", "2".repeat(43));

    // The receipt covers the MIDDLE item (index 1).
    let receipt = UploadReceipt {
        item_id: prepared.items()[1].item_id().to_string(),
        uri: uri_one.clone(),
        ciphertext_sha256: cardanowall::hash::sha256(prepared.items()[1].ciphertext()),
        bytes: prepared.items()[1].ciphertext().len() as u64,
        charged_usd_micros: None,
    };
    let transport = MockTransport::new(vec![
        StubResponse::json(200, fresh_quote_body("42")),
        StubResponse::stored_upload(&uri_zero),
        StubResponse::stored_upload(&uri_two),
        StubResponse::json(202, publish_success_body()),
    ]);
    let (client, mock) = client_with("http://test/api/v1", Some(&bearer_key()), transport);
    let submission = client
        .poe()
        .submit_sealed(&SubmitSealedInput::new(&prepared).with_uploaded(vec![receipt.clone()]))
        .unwrap();

    // Only items 0 and 2 upload; item 1 is served from the receipt.
    assert_eq!(mock.call_count(), 4);
    let upload_zero = mock.nth(1);
    let upload_two = mock.nth(2);
    assert_eq!(
        uploaded_file_bytes(&upload_zero),
        prepared.items()[0].ciphertext()
    );
    assert_eq!(
        uploaded_file_bytes(&upload_two),
        prepared.items()[2].ciphertext()
    );

    // The resumed receipt occupies the MIDDLE slot of both the URI list and the
    // receipt list — position 1, exactly where item 1 sits.
    assert_eq!(submission.uris, vec![uri_zero, uri_one, uri_two]);
    assert_eq!(submission.uploads[1], receipt);
}

#[test]
fn submit_sealed_rejects_invalid_receipts_before_any_network() {
    let prepared = deterministic_prepared(&[b"first plaintext"], 1);
    let good_digest = cardanowall::hash::sha256(prepared.items()[0].ciphertext());
    let cases: Vec<UploadReceipt> = vec![
        // Unknown item id.
        UploadReceipt {
            item_id: "00".repeat(32),
            uri: "ar://x".to_string(),
            ciphertext_sha256: good_digest,
            bytes: prepared.items()[0].ciphertext().len() as u64,
            charged_usd_micros: None,
        },
        // Digest mismatch.
        UploadReceipt {
            item_id: prepared.items()[0].item_id().to_string(),
            uri: "ar://x".to_string(),
            ciphertext_sha256: [0u8; 32],
            bytes: prepared.items()[0].ciphertext().len() as u64,
            charged_usd_micros: None,
        },
        // Byte-count mismatch.
        UploadReceipt {
            item_id: prepared.items()[0].item_id().to_string(),
            uri: "ar://x".to_string(),
            ciphertext_sha256: good_digest,
            bytes: 1,
            charged_usd_micros: None,
        },
        // Empty URI: a receipt that names no stored object is meaningless.
        UploadReceipt {
            item_id: prepared.items()[0].item_id().to_string(),
            uri: String::new(),
            ciphertext_sha256: good_digest,
            bytes: prepared.items()[0].ciphertext().len() as u64,
            charged_usd_micros: None,
        },
    ];
    for receipt in cases {
        let transport = MockTransport::single(StubResponse::json(200, fresh_quote_body("42")));
        let (client, mock) = client_with("http://test/api/v1", Some(&bearer_key()), transport);
        let err = client
            .poe()
            .submit_sealed(&SubmitSealedInput::new(&prepared).with_uploaded(vec![receipt]))
            .unwrap_err();
        assert!(err.uploads.is_empty());
        assert!(matches!(
            err.source,
            PublishHelperError::InvalidUploadReceipt { .. }
        ));
        // The rejection is pre-network: no quote was spent.
        assert_eq!(mock.call_count(), 0);
    }

    // Two receipts for the SAME item are rejected as a duplicate, also before
    // any network call. The URI is a valid Arweave txid so the rejection is the
    // duplicate — not the receipt-URI grammar.
    let valid = UploadReceipt {
        item_id: prepared.items()[0].item_id().to_string(),
        uri: format!("ar://{}", "x".repeat(43)),
        ciphertext_sha256: good_digest,
        bytes: prepared.items()[0].ciphertext().len() as u64,
        charged_usd_micros: None,
    };
    let transport = MockTransport::single(StubResponse::json(200, fresh_quote_body("42")));
    let (client, mock) = client_with("http://test/api/v1", Some(&bearer_key()), transport);
    let err = client
        .poe()
        .submit_sealed(&SubmitSealedInput::new(&prepared).with_uploaded(vec![valid.clone(), valid]))
        .unwrap_err();
    assert!(err.uploads.is_empty());
    assert!(matches!(
        err.source,
        PublishHelperError::InvalidUploadReceipt { .. }
    ));
    assert_eq!(mock.call_count(), 0);
}

#[test]
fn submit_sealed_enforces_the_price_cap_before_uploading() {
    let prepared = deterministic_prepared(&[b"capped"], 1);
    let transport = MockTransport::single(StubResponse::json(200, fresh_quote_body("1500000")));
    let (client, mock) = client_with("http://test/api/v1", Some(&bearer_key()), transport);
    let err = client
        .poe()
        .submit_sealed(&SubmitSealedInput::new(&prepared).with_max_usd_micros(1_000_000))
        .unwrap_err();
    assert!(matches!(
        err.source,
        PublishHelperError::MaxUsdExceeded {
            ref quoted_usd_micros,
            max_usd_micros: 1_000_000,
        } if quoted_usd_micros == "1500000"
    ));
    assert!(err.uploads.is_empty());
    // Only the quote was requested; nothing was uploaded or published.
    assert_eq!(mock.call_count(), 1);
}

/// The cap is enforced against a caller-passed FRESH preview quote too: a fresh
/// preview is consumed as the price lock without a quote request, so the cap
/// breach must be caught with zero network traffic. The internal-quote cap test
/// above cannot exercise this consumption path.
#[test]
fn submit_sealed_caps_against_a_fresh_caller_preview() {
    let prepared = deterministic_prepared(&[b"capped preview"], 1);
    let pricey = quote_response("preview-pricey", "1500000", "2100-01-01T00:00:00Z");
    // No stub is queued: a cap breach against a fresh preview must not touch
    // the network at all (an unexpected call would panic on the empty queue).
    let transport = MockTransport::new(vec![]);
    let (client, mock) = client_with("http://test/api/v1", Some(&bearer_key()), transport);
    let err = client
        .poe()
        .submit_sealed(
            &SubmitSealedInput::new(&prepared)
                .with_quote(&pricey)
                .with_max_usd_micros(1_000_000),
        )
        .unwrap_err();
    assert!(matches!(
        err.source,
        PublishHelperError::MaxUsdExceeded {
            ref quoted_usd_micros,
            max_usd_micros: 1_000_000,
        } if quoted_usd_micros == "1500000"
    ));
    assert!(err.uploads.is_empty());
    assert_eq!(mock.call_count(), 0);
}

#[test]
fn submit_sealed_consumes_a_fresh_caller_quote_and_replaces_a_stale_one() {
    let prepared = deterministic_prepared(&[b"quoted"], 1);
    let uri = format!("ar://{}", "F".repeat(43));

    // A fresh preview is consumed as the price lock: no quote request goes
    // out, and the publish carries the preview's id.
    let fresh = quote_response("preview-fresh", "42", "2100-01-01T00:00:00Z");
    let transport = MockTransport::new(vec![
        StubResponse::stored_upload(&uri),
        StubResponse::json(202, publish_success_body()),
    ]);
    let (client, mock) = client_with("http://test/api/v1", Some(&bearer_key()), transport);
    let submission = client
        .poe()
        .submit_sealed(&SubmitSealedInput::new(&prepared).with_quote(&fresh))
        .unwrap();
    assert_eq!(mock.call_count(), 2);
    let sent: serde_json::Value = serde_json::from_str(mock.nth(1).body.as_json()).unwrap();
    assert_eq!(sent["quote_id"].as_str(), Some("preview-fresh"));
    assert_eq!(submission.quote.quote_id, "preview-fresh");

    // A stale preview is silently replaced by a fresh internal quote.
    let stale = quote_response("preview-stale", "42", "2000-01-01T00:00:00Z");
    let transport = MockTransport::new(vec![
        StubResponse::json(200, fresh_quote_body("42")),
        StubResponse::stored_upload(&uri),
        StubResponse::json(202, publish_success_body()),
    ]);
    let (client, mock) = client_with("http://test/api/v1", Some(&bearer_key()), transport);
    client
        .poe()
        .submit_sealed(&SubmitSealedInput::new(&prepared).with_quote(&stale))
        .unwrap();
    assert_eq!(mock.call_count(), 3);
    let sent: serde_json::Value = serde_json::from_str(mock.nth(2).body.as_json()).unwrap();
    assert_eq!(sent["quote_id"].as_str(), Some(QUOTE_ID));
}

#[test]
fn submit_sealed_requotes_after_uploads_when_the_lock_expired() {
    let prepared = deterministic_prepared(&[b"slow upload"], 1);
    let uri = format!("ar://{}", "G".repeat(43));
    // The internal quote arrives already expired, so after the upload the
    // helper re-quotes and publishes against the SECOND lock.
    let transport = MockTransport::new(vec![
        StubResponse::json(200, quote_body_with("lock-1", "42", "2000-01-01T00:00:00Z")),
        StubResponse::stored_upload(&uri),
        StubResponse::json(200, quote_body_with("lock-2", "42", "2100-01-01T00:00:00Z")),
        StubResponse::json(202, publish_success_body()),
    ]);
    let (client, mock) = client_with("http://test/api/v1", Some(&bearer_key()), transport);
    let submission = client
        .poe()
        .submit_sealed(&SubmitSealedInput::new(&prepared))
        .unwrap();
    assert_eq!(mock.call_count(), 4);
    let sent: serde_json::Value = serde_json::from_str(mock.nth(3).body.as_json()).unwrap();
    assert_eq!(sent["quote_id"].as_str(), Some("lock-2"));
    assert_eq!(submission.quote.quote_id, "lock-2");

    // The refreshed price is re-checked against the cap; a breach carries the
    // completed receipts so the paid upload is not lost.
    let transport = MockTransport::new(vec![
        StubResponse::json(200, quote_body_with("lock-1", "42", "2000-01-01T00:00:00Z")),
        StubResponse::stored_upload(&uri),
        StubResponse::json(
            200,
            quote_body_with("lock-2", "9000000", "2100-01-01T00:00:00Z"),
        ),
    ]);
    let (client, _) = client_with("http://test/api/v1", Some(&bearer_key()), transport);
    let err = client
        .poe()
        .submit_sealed(&SubmitSealedInput::new(&prepared).with_max_usd_micros(1_000_000))
        .unwrap_err();
    assert!(matches!(
        err.source,
        PublishHelperError::MaxUsdExceeded { .. }
    ));
    assert_eq!(err.uploads.len(), 1);
    assert_eq!(err.uploads[0].uri, uri);
}

#[test]
fn submit_sealed_failure_after_upload_carries_receipts_and_resume_completes() {
    let prepared = deterministic_prepared(&[b"first plaintext", b"second plaintext"], 1);
    let uri_a = format!("ar://{}", "D".repeat(43));

    // The first attempt uploads item 0, then fails on item 1's upload: the
    // error must hand back item 0's receipt.
    let failed_upload = serde_json::json!({
        "uploads": [{ "idx": 0, "ok": false, "error": { "code": "storage-provider-rejected", "detail": "arweave timeout" } }],
    });
    let transport = MockTransport::new(vec![
        StubResponse::json(200, fresh_quote_body("42")),
        StubResponse::stored_upload(&uri_a),
        StubResponse::json(200, failed_upload),
    ]);
    let (client, _) = client_with("http://test/api/v1", Some(&bearer_key()), transport);
    let err = client
        .poe()
        .submit_sealed(&SubmitSealedInput::new(&prepared))
        .unwrap_err();
    assert!(matches!(err.source, PublishHelperError::PartialUpload(_)));
    assert_eq!(err.uploads.len(), 1);
    assert_eq!(err.uploads[0].item_id, prepared.items()[0].item_id());
    assert_eq!(err.uploads[0].uri, uri_a);

    // The retry resumes from the carried receipts: item 0 is never
    // re-uploaded, only item 1 flows, and the publish completes.
    let uri_b = format!("ar://{}", "E".repeat(43));
    let transport = MockTransport::new(vec![
        StubResponse::json(200, fresh_quote_body("42")),
        StubResponse::stored_upload(&uri_b),
        StubResponse::json(202, publish_success_body()),
    ]);
    let (client, mock) = client_with("http://test/api/v1", Some(&bearer_key()), transport);
    let submission = client
        .poe()
        .submit_sealed(&SubmitSealedInput::new(&prepared).with_uploaded(err.uploads))
        .unwrap();
    assert_eq!(mock.call_count(), 3);
    assert_eq!(
        uploaded_file_bytes(&mock.nth(1)),
        prepared.items()[1].ciphertext()
    );
    assert_eq!(submission.uris, vec![uri_a, uri_b]);
}

/// A publish failure must also carry every receipt: the record bytes are
/// reproducible from the artifact, so with the receipts nothing is lost.
#[test]
fn submit_sealed_publish_failure_carries_all_receipts() {
    let prepared = deterministic_prepared(&[b"published"], 1);
    let uri = format!("ar://{}", "H".repeat(43));
    let transport = MockTransport::new(vec![
        StubResponse::json(200, fresh_quote_body("42")),
        StubResponse::stored_upload(&uri),
        StubResponse::json(
            402,
            problem_body(serde_json::json!({
                "status": 402, "code": "insufficient-balance",
            })),
        ),
    ]);
    let (client, _) = client_with("http://test/api/v1", Some(&bearer_key()), transport);
    let err = client
        .poe()
        .submit_sealed(&SubmitSealedInput::new(&prepared))
        .unwrap_err();
    assert!(matches!(err.source, PublishHelperError::Http(_)));
    assert_eq!(err.uploads.len(), 1);
    assert_eq!(err.uploads[0].uri, uri);
}

// ---------------------------------------------------------------------------
// What a failed submit hands back, and how the retry uses it
// ---------------------------------------------------------------------------

/// The record of a publish request, decoded from its hex.
fn published_record(captured: &Captured) -> Vec<u8> {
    let sent: serde_json::Value = serde_json::from_str(captured.body.as_json()).unwrap();
    hex::decode(sent["record"].as_str().unwrap()).unwrap()
}

fn unavailable() -> StubResponse {
    StubResponse::json(
        503,
        problem_body(serde_json::json!({ "status": 503, "code": "service-unavailable" })),
    )
}

#[test]
fn a_publish_that_fails_after_the_upload_is_retried_without_uploading_again() {
    let prepared = deterministic_prepared(&[b"paid for once"], 1);
    let uri = format!("ar://{}", "H".repeat(43));
    let (client, first) = client_with(
        "http://test/api/v1",
        Some(&bearer_key()),
        MockTransport::new(vec![
            StubResponse::json(200, fresh_quote_body("42")),
            StubResponse::stored_upload(&uri),
            unavailable(),
        ]),
    );
    let err = client
        .poe()
        .submit_sealed(&SubmitSealedInput::new(&prepared))
        .unwrap_err();

    // The publish is sent once; whether it landed is for the caller to judge.
    assert_eq!(first.call_count(), 3);
    assert!(matches!(err.source, PublishHelperError::Http(_)));
    assert_eq!(err.uploads.len(), 1);
    assert!(err.upload_session.is_none());
    let record_bytes = err.record_bytes.clone().expect("the record that was sent");
    assert_eq!(published_record(&first.nth(2)), record_bytes);
    // The error brings the seal itself, so the retry needs nothing else.
    let held = err
        .prepared
        .as_ref()
        .and_then(|seal| seal.as_recipient())
        .unwrap();
    assert_eq!(held, &prepared);

    let (client, second) = client_with(
        "http://test/api/v1",
        Some(&bearer_key()),
        MockTransport::new(vec![
            StubResponse::json(200, fresh_quote_body("42")),
            StubResponse::json(202, publish_success_body()),
        ]),
    );
    let submission = client
        .poe()
        .submit_sealed(&SubmitSealedInput::new(held).with_uploaded(err.uploads.clone()))
        .unwrap();

    assert_eq!(
        second.calls("http://test/api/v1"),
        ["POST /poe/quote", "POST /poe/publish"],
        "nothing is uploaded a second time"
    );
    // The same record goes out again, byte for byte.
    assert_eq!(published_record(&second.nth(1)), record_bytes);
    assert_eq!(submission.record_bytes, record_bytes);
}

#[test]
fn a_passphrase_submit_is_retried_from_the_saved_seal_in_another_process() {
    let prepared = deterministic_passphrase_prepared(&[b"paid for once"]);
    let uri = format!("ar://{}", "H".repeat(43));
    let (client, first) = client_with(
        "http://test/api/v1",
        Some(&bearer_key()),
        MockTransport::new(vec![
            StubResponse::json(200, fresh_quote_body("42")),
            StubResponse::stored_upload(&uri),
            unavailable(),
        ]),
    );
    let err = client
        .poe()
        .submit_passphrase_sealed(&SubmitPassphraseSealedInput::new(&prepared))
        .unwrap_err();
    let record_bytes = err.record_bytes.clone().expect("the record that was sent");
    assert!(err
        .prepared
        .as_ref()
        .and_then(|seal| seal.as_passphrase())
        .is_some());

    // What a caller stores to survive a restart: the seal as text, and the
    // receipts. Neither holds the passphrase.
    let saved = prepared.to_json();
    assert!(!saved.contains(PASSPHRASE));
    let restored = PreparedPassphraseSeal::from_json(&saved).unwrap();

    let (client, second) = client_with(
        "http://test/api/v1",
        Some(&bearer_key()),
        MockTransport::new(vec![
            StubResponse::json(200, fresh_quote_body("42")),
            StubResponse::json(202, publish_success_body()),
        ]),
    );
    client
        .poe()
        .submit_passphrase_sealed(
            &SubmitPassphraseSealedInput::new(&restored).with_uploaded(err.uploads.clone()),
        )
        .unwrap();

    assert_eq!(
        second.calls("http://test/api/v1"),
        ["POST /poe/quote", "POST /poe/publish"]
    );
    assert_eq!(published_record(&first.nth(2)), record_bytes);
    assert_eq!(published_record(&second.nth(1)), record_bytes);
}

#[test]
fn a_quote_the_user_saw_is_the_cap_when_it_has_to_be_refreshed() {
    // The caller shows the user a price of 42, and the quote expires before
    // the submit. The new price is higher: nothing is uploaded or published.
    let prepared = deterministic_prepared(&[b"priced"], 1);
    let seen = quote_response("old-quote", "42", "2000-01-01T00:00:00Z");
    let (client, mock) = client_with(
        "http://test/api/v1",
        Some(&bearer_key()),
        MockTransport::new(vec![StubResponse::json(200, fresh_quote_body("43"))]),
    );
    let err = client
        .poe()
        .submit_sealed(&SubmitSealedInput::new(&prepared).with_quote(&seen))
        .unwrap_err();

    match &err.source {
        PublishHelperError::MaxUsdExceeded {
            quoted_usd_micros,
            max_usd_micros,
        } => {
            assert_eq!(quoted_usd_micros, "43");
            assert_eq!(*max_usd_micros, 42);
        }
        other => panic!("expected the price-cap error, got {other:?}"),
    }
    assert_eq!(mock.calls("http://test/api/v1"), ["POST /poe/quote"]);

    // A refreshed price that is no higher goes through.
    let uri = format!("ar://{}", "H".repeat(43));
    let (client, mock) = client_with(
        "http://test/api/v1",
        Some(&bearer_key()),
        MockTransport::new(vec![
            StubResponse::json(200, fresh_quote_body("42")),
            StubResponse::stored_upload(&uri),
            StubResponse::json(202, publish_success_body()),
        ]),
    );
    client
        .poe()
        .submit_sealed(&SubmitSealedInput::new(&prepared).with_quote(&seen))
        .unwrap();
    assert_eq!(mock.call_count(), 3);
}

#[test]
fn a_caller_quote_whose_amount_is_not_a_number_fails_before_any_request() {
    let prepared = deterministic_prepared(&[b"priced"], 1);
    for amount in ["", "4.2", "-1", "42 ", "0x2a"] {
        let seen = quote_response("some-quote", amount, "2100-01-01T00:00:00Z");
        for explicit_cap in [None, Some(1_000_000)] {
            let (client, mock) = client_with(
                "http://test/api/v1",
                Some(&bearer_key()),
                MockTransport::new(vec![]),
            );
            let mut input = SubmitSealedInput::new(&prepared).with_quote(&seen);
            if let Some(cap) = explicit_cap {
                input = input.with_max_usd_micros(cap);
            }
            let err = client.poe().submit_sealed(&input).unwrap_err();
            assert!(
                matches!(
                    err.source,
                    PublishHelperError::Validation(
                        cardanowall::client::PublishError::InvalidQuoteAmount
                    )
                ),
                "amount {amount:?}: {:?}",
                err.source
            );
            assert_eq!(mock.call_count(), 0);
        }
    }
}

// -- an unfinished upload session ---------------------------------------------

const SEALED_SESSION: &str = "01956b41-7c00-7000-8000-0000000000bb";

/// The session of a sealed item, as the caller got it from a failed submit.
fn session_of(prepared: &PreparedSeal, index: usize) -> cardanowall::client::SealedUploadSession {
    cardanowall::client::SealedUploadSession {
        item_id: prepared.items()[index].item_id().to_string(),
        session_id: SEALED_SESSION.to_string(),
    }
}

/// The status of an open session over `bytes` in 16-byte chunks, opened for
/// content with digest `sha256`.
fn sealed_session_status(
    state: &str,
    sha256: &str,
    bytes: usize,
    received: &[u32],
    uri: Option<&str>,
) -> StubResponse {
    let chunk_count = bytes.div_ceil(16) as u32;
    let missing: Vec<u32> = (0..chunk_count).filter(|i| !received.contains(i)).collect();
    StubResponse::json(
        200,
        serde_json::json!({
            "session_id": SEALED_SESSION,
            "state": state,
            "sha256": sha256,
            "total_bytes": bytes,
            "chunk_bytes": 16,
            "chunk_count": chunk_count,
            "received": received,
            "missing": missing,
            "uri": uri,
        }),
    )
}

fn sealed_session_completed(uri: &str, sha256: &str, bytes: usize) -> StubResponse {
    StubResponse::json(
        200,
        serde_json::json!({ "ok": true, "uri": uri, "sha256": sha256, "bytes": bytes }),
    )
}

fn sealed_session_path(suffix: &str) -> String {
    format!("/poe/uploads/sessions/{SEALED_SESSION}{suffix}")
}

#[test]
fn an_unfinished_session_is_continued_from_the_chunks_the_gateway_holds() {
    let prepared = deterministic_prepared(&[b"a ciphertext long enough for several chunks"], 1);
    let item = &prepared.items()[0];
    let bytes = item.ciphertext().len();
    assert!(bytes > 32, "the item spans at least three 16-byte chunks");
    let uri = format!("ar://{}", "S".repeat(43));
    let all_but_the_last: Vec<u32> = (0..bytes.div_ceil(16) as u32 - 1).collect();
    let (client, mock) = client_with(
        "http://test/api/v1",
        Some(&bearer_key()),
        MockTransport::new(vec![
            StubResponse::json(200, fresh_quote_body("42")),
            sealed_session_status("open", item.item_id(), bytes, &all_but_the_last, None),
            StubResponse::json(
                200,
                serde_json::json!({ "index": all_but_the_last.len(), "received": [], "remaining": 0 }),
            ),
            sealed_session_completed(&uri, item.item_id(), bytes),
            StubResponse::json(202, publish_success_body()),
        ]),
    );
    let submission = client
        .poe()
        .submit_sealed(
            &SubmitSealedInput::new(&prepared).with_upload_session(session_of(&prepared, 0)),
        )
        .unwrap();

    let last = all_but_the_last.len();
    assert_eq!(
        mock.calls("http://test/api/v1"),
        [
            "POST /poe/quote".to_string(),
            format!("GET {}", sealed_session_path("")),
            format!("PUT {}", sealed_session_path(&format!("/chunks/{last}"))),
            format!("POST {}", sealed_session_path("/complete")),
            "POST /poe/publish".to_string(),
        ],
        "only the chunk the gateway lacks is sent"
    );
    assert_eq!(mock.nth(2).body.as_bytes(), &item.ciphertext()[last * 16..]);
    assert_eq!(submission.uris, vec![uri]);
}

#[test]
fn a_session_the_gateway_no_longer_has_means_the_item_is_uploaded_afresh() {
    let prepared = deterministic_prepared(&[b"uploaded again from the start"], 1);
    let uri = format!("ar://{}", "S".repeat(43));
    let (client, mock) = client_with(
        "http://test/api/v1",
        Some(&bearer_key()),
        MockTransport::new(vec![
            StubResponse::json(200, fresh_quote_body("42")),
            StubResponse::json(
                404,
                problem_body(serde_json::json!({ "status": 404, "code": "not-found" })),
            ),
            StubResponse::stored_upload(&uri),
            StubResponse::json(202, publish_success_body()),
        ]),
    );
    let submission = client
        .poe()
        .submit_sealed(
            &SubmitSealedInput::new(&prepared).with_upload_session(session_of(&prepared, 0)),
        )
        .unwrap();

    assert_eq!(
        mock.calls("http://test/api/v1"),
        [
            "POST /poe/quote".to_string(),
            format!("GET {}", sealed_session_path("")),
            "POST /poe/uploads".to_string(),
            "POST /poe/publish".to_string(),
        ]
    );
    assert_eq!(
        uploaded_file_bytes(&mock.nth(2)),
        prepared.items()[0].ciphertext()
    );
    assert_eq!(submission.uris, vec![uri]);
}

#[test]
fn a_session_for_an_item_of_another_seal_is_refused_before_any_request() {
    let prepared = deterministic_prepared(&[b"this seal"], 1);
    let (client, mock) = client_with(
        "http://test/api/v1",
        Some(&bearer_key()),
        MockTransport::new(vec![]),
    );
    let foreign = cardanowall::client::SealedUploadSession {
        item_id: "ab".repeat(32),
        session_id: SEALED_SESSION.to_string(),
    };
    let err = client
        .poe()
        .submit_sealed(&SubmitSealedInput::new(&prepared).with_upload_session(foreign))
        .unwrap_err();
    assert!(matches!(
        err.source,
        PublishHelperError::InvalidUploadReceipt { .. }
    ));
    assert_eq!(mock.call_count(), 0);
}

#[test]
fn a_refusal_about_the_account_keeps_the_session_and_the_retry_uploads_nothing() {
    // Storage is charged when the session completes. The balance does not
    // cover it: the session stays on the gateway with every chunk, the error
    // names it, and after a top-up the retry only completes it.
    let prepared = deterministic_prepared(&[b"stored once, paid for after a top-up"], 1);
    let item = &prepared.items()[0];
    let bytes = item.ciphertext().len();
    let every_chunk: Vec<u32> = (0..bytes.div_ceil(16) as u32).collect();
    for status in [401u16, 402, 403] {
        let (client, mock) = client_with(
            "http://test/api/v1",
            Some(&bearer_key()),
            MockTransport::new(vec![
                StubResponse::json(200, fresh_quote_body("42")),
                sealed_session_status("open", item.item_id(), bytes, &every_chunk, None),
                StubResponse::json(
                    status,
                    problem_body(serde_json::json!({ "status": status, "code": "refused" })),
                ),
            ]),
        );
        let err = client
            .poe()
            .submit_sealed(
                &SubmitSealedInput::new(&prepared).with_upload_session(session_of(&prepared, 0)),
            )
            .unwrap_err();

        match &err.source {
            PublishHelperError::Http(ClientError::Http(http)) => {
                assert_eq!(http.http_status(), status);
            }
            other => panic!("expected the typed HTTP error, got {other:?}"),
        }
        assert_eq!(err.upload_session, Some(session_of(&prepared, 0)));
        assert!(err.uploads.is_empty());
        assert_eq!(mock.call_count(), 3, "no retry and no DELETE");

        let uri = format!("ar://{}", "S".repeat(43));
        let (client, mock) = client_with(
            "http://test/api/v1",
            Some(&bearer_key()),
            MockTransport::new(vec![
                StubResponse::json(200, fresh_quote_body("42")),
                sealed_session_status("open", item.item_id(), bytes, &every_chunk, None),
                sealed_session_completed(&uri, item.item_id(), bytes),
                StubResponse::json(202, publish_success_body()),
            ]),
        );
        let mut input = SubmitSealedInput::new(&prepared);
        input.upload_session = err.upload_session.clone();
        client.poe().submit_sealed(&input).unwrap();
        assert_eq!(
            mock.calls("http://test/api/v1"),
            [
                "POST /poe/quote".to_string(),
                format!("GET {}", sealed_session_path("")),
                format!("POST {}", sealed_session_path("/complete")),
                "POST /poe/publish".to_string(),
            ],
            "no chunk and no file is sent again"
        );
    }
}

// -- the gateway names the bytes it stored --------------------------------------

#[test]
fn a_session_of_other_content_of_the_same_size_is_left_alone() {
    // The session id reached the submit by mistake: it belongs to another
    // upload of exactly this size. Completing it would store and charge the
    // other file, and the URI of a finished one points at bytes no recipient
    // of this record can open. Only its digest tells it apart, so nothing is
    // sent to it, whether it is still open or already finished.
    let prepared = deterministic_prepared(&[b"first plaintext", b"second plaintext"], 1);
    let item = &prepared.items()[0];
    let other_digest = "cd".repeat(32);
    let bytes = item.ciphertext().len();
    let finished_uri = format!("ar://{}", "F".repeat(43));
    for status in [
        sealed_session_status("open", &other_digest, bytes, &[0], None),
        sealed_session_status("completed", &other_digest, bytes, &[], Some(&finished_uri)),
    ] {
        let seen = std::cell::RefCell::new(Vec::<UploadReceipt>::new());
        let record = |receipt: &UploadReceipt| {
            seen.borrow_mut().push(receipt.clone());
            Ok(())
        };
        let (client, mock) = client_with(
            "http://test/api/v1",
            Some(&bearer_key()),
            MockTransport::new(vec![
                StubResponse::json(200, fresh_quote_body("42")),
                status,
            ]),
        );
        let err = client
            .poe()
            .submit_sealed(
                &SubmitSealedInput::new(&prepared)
                    .with_upload_session(session_of(&prepared, 0))
                    .with_on_uploaded(&record),
            )
            .unwrap_err();

        match &err.source {
            PublishHelperError::Upload(upload) => assert!(matches!(
                upload.kind,
                ResumableUploadErrorKind::SourceMismatch(_)
            )),
            other => panic!("expected the refused resume, got {other:?}"),
        }
        assert!(err.uploads.is_empty(), "no receipt for the item");
        assert!(
            err.upload_session.is_none(),
            "the session is not offered again"
        );
        assert!(seen.borrow().is_empty(), "the callback is not told of it");
        assert_eq!(
            mock.calls("http://test/api/v1"),
            [
                "POST /poe/quote".to_string(),
                format!("GET {}", sealed_session_path("")),
            ],
            "nothing is uploaded, completed or published"
        );
    }
}

#[test]
fn a_fresh_upload_answered_with_another_digest_is_refused() {
    // The first item is stored as sent. The answer to the second names bytes
    // that are not the second item's ciphertext.
    let prepared = deterministic_prepared(&[b"first plaintext", b"second plaintext"], 1);
    let uri_a = format!("ar://{}", "D".repeat(43));
    let seen = std::cell::RefCell::new(Vec::<UploadReceipt>::new());
    let record = |receipt: &UploadReceipt| {
        seen.borrow_mut().push(receipt.clone());
        Ok(())
    };
    let (client, mock) = client_with(
        "http://test/api/v1",
        Some(&bearer_key()),
        MockTransport::new(vec![
            StubResponse::json(200, fresh_quote_body("42")),
            StubResponse::stored_upload(&uri_a),
            StubResponse::json(
                200,
                serde_json::json!({
                    "uploads": [{
                        "idx": 0, "ok": true,
                        "uri": format!("ar://{}", "F".repeat(43)),
                        "sha256": "cd".repeat(32),
                        "bytes": prepared.items()[1].ciphertext().len(),
                    }],
                }),
            ),
        ]),
    );
    let err = client
        .poe()
        .submit_sealed(&SubmitSealedInput::new(&prepared).with_on_uploaded(&record))
        .unwrap_err();

    assert!(matches!(
        &err.source,
        PublishHelperError::Upload(upload)
            if matches!(upload.kind, ResumableUploadErrorKind::InvalidReceipt(_))
    ));
    // The first item's receipt is kept; the refused answer leaves none.
    assert_eq!(err.uploads.len(), 1);
    assert_eq!(err.uploads[0].item_id, prepared.items()[0].item_id());
    assert_eq!(seen.borrow().as_slice(), err.uploads.as_slice());
    assert!(err.upload_session.is_none());
    assert_eq!(mock.call_count(), 3, "no publish");
}

// -- on_uploaded ---------------------------------------------------------------

#[test]
fn on_uploaded_sees_each_receipt_before_the_next_request() {
    let prepared = deterministic_prepared(&[b"first plaintext", b"second plaintext"], 1);
    let uri_a = format!("ar://{}", "D".repeat(43));
    let uri_b = format!("ar://{}", "E".repeat(43));
    let (client, mock) = client_with(
        "http://test/api/v1",
        Some(&bearer_key()),
        MockTransport::new(vec![
            StubResponse::json(200, fresh_quote_body("42")),
            StubResponse::stored_upload(&uri_a),
            StubResponse::stored_upload(&uri_b),
            StubResponse::json(202, publish_success_body()),
        ]),
    );
    // Each receipt, with the requests that had gone out when it arrived.
    let seen = std::cell::RefCell::new(Vec::<(UploadReceipt, Vec<String>)>::new());
    let observed = mock.clone();
    let record = |receipt: &UploadReceipt| {
        seen.borrow_mut()
            .push((receipt.clone(), observed.calls("http://test/api/v1")));
        Ok(())
    };
    let submission = client
        .poe()
        .submit_sealed(&SubmitSealedInput::new(&prepared).with_on_uploaded(&record))
        .unwrap();

    let seen = seen.into_inner();
    let receipts: Vec<UploadReceipt> = seen.iter().map(|(receipt, _)| receipt.clone()).collect();
    assert_eq!(receipts, submission.uploads, "both receipts, in item order");
    // The first arrives before the second upload starts, the second before
    // the publish.
    assert_eq!(seen[0].1, ["POST /poe/quote", "POST /poe/uploads"]);
    assert_eq!(
        seen[1].1,
        ["POST /poe/quote", "POST /poe/uploads", "POST /poe/uploads"]
    );
}

#[test]
fn on_uploaded_is_not_called_for_receipts_the_caller_passed_in() {
    let prepared = deterministic_prepared(&[b"first plaintext", b"second plaintext"], 1);
    let already = UploadReceipt {
        item_id: prepared.items()[0].item_id().to_string(),
        uri: format!("ar://{}", "D".repeat(43)),
        ciphertext_sha256: cardanowall::hash::sha256(prepared.items()[0].ciphertext()),
        bytes: prepared.items()[0].ciphertext().len() as u64,
        charged_usd_micros: None,
    };
    let (client, _) = client_with(
        "http://test/api/v1",
        Some(&bearer_key()),
        MockTransport::new(vec![
            StubResponse::json(200, fresh_quote_body("42")),
            StubResponse::stored_upload(&format!("ar://{}", "E".repeat(43))),
            StubResponse::json(202, publish_success_body()),
        ]),
    );
    let seen = std::cell::RefCell::new(Vec::<String>::new());
    let record = |receipt: &UploadReceipt| {
        seen.borrow_mut().push(receipt.item_id.clone());
        Ok(())
    };
    client
        .poe()
        .submit_sealed(
            &SubmitSealedInput::new(&prepared)
                .with_uploaded(vec![already])
                .with_on_uploaded(&record),
        )
        .unwrap();
    assert_eq!(
        seen.into_inner(),
        [prepared.items()[1].item_id().to_string()]
    );
}

#[test]
fn a_failing_on_uploaded_stops_the_submit_and_the_retry_uploads_only_the_rest() {
    let prepared = deterministic_prepared(&[b"first plaintext", b"second plaintext"], 1);
    let uri_a = format!("ar://{}", "D".repeat(43));
    let uri_b = format!("ar://{}", "E".repeat(43));
    let (client, mock) = client_with(
        "http://test/api/v1",
        Some(&bearer_key()),
        MockTransport::new(vec![
            StubResponse::json(200, fresh_quote_body("42")),
            StubResponse::stored_upload(&uri_a),
        ]),
    );
    // The caller's store is down: it cannot record the receipt.
    let refuse = |_receipt: &UploadReceipt| Err("the receipt store is unavailable".into());
    let err = client
        .poe()
        .submit_sealed(&SubmitSealedInput::new(&prepared).with_on_uploaded(&refuse))
        .unwrap_err();

    match &err.source {
        PublishHelperError::UploadedCallback(cause) => {
            assert_eq!(cause.to_string(), "the receipt store is unavailable");
        }
        other => panic!("expected the callback's error as the cause, got {other:?}"),
    }
    // One upload, no second one, no publish; the receipt is in the error.
    assert_eq!(
        mock.calls("http://test/api/v1"),
        ["POST /poe/quote", "POST /poe/uploads"]
    );
    assert_eq!(err.uploads.len(), 1);
    assert_eq!(err.uploads[0].uri, uri_a);
    assert!(err.upload_session.is_none());

    let (client, mock) = client_with(
        "http://test/api/v1",
        Some(&bearer_key()),
        MockTransport::new(vec![
            StubResponse::json(200, fresh_quote_body("42")),
            StubResponse::stored_upload(&uri_b),
            StubResponse::json(202, publish_success_body()),
        ]),
    );
    let submission = client
        .poe()
        .submit_sealed(&SubmitSealedInput::new(&prepared).with_uploaded(err.uploads.clone()))
        .unwrap();
    assert_eq!(mock.call_count(), 3);
    assert_eq!(
        uploaded_file_bytes(&mock.nth(1)),
        prepared.items()[1].ciphertext(),
        "only the second item is uploaded"
    );
    assert_eq!(submission.uris, vec![uri_a, uri_b]);
}

#[test]
fn on_uploaded_serves_the_passphrase_submit_the_same_way() {
    let prepared = deterministic_passphrase_prepared(&[b"first plaintext", b"second plaintext"]);
    let (client, mock) = client_with(
        "http://test/api/v1",
        Some(&bearer_key()),
        MockTransport::new(vec![
            StubResponse::json(200, fresh_quote_body("42")),
            StubResponse::stored_upload(&format!("ar://{}", "D".repeat(43))),
            StubResponse::stored_upload(&format!("ar://{}", "E".repeat(43))),
            StubResponse::json(202, publish_success_body()),
        ]),
    );
    let seen = std::cell::RefCell::new(Vec::<(String, usize)>::new());
    let observed = mock.clone();
    let record = |receipt: &UploadReceipt| {
        seen.borrow_mut()
            .push((receipt.item_id.clone(), observed.call_count()));
        Ok(())
    };
    client
        .poe()
        .submit_passphrase_sealed(
            &SubmitPassphraseSealedInput::new(&prepared).with_on_uploaded(&record),
        )
        .unwrap();
    assert_eq!(
        seen.into_inner(),
        [
            (prepared.items()[0].item_id().to_string(), 2),
            (prepared.items()[1].item_id().to_string(), 3),
        ]
    );
}

#[test]
fn the_error_message_names_only_what_the_error_holds() {
    let prepared = deterministic_prepared(&[b"priced"], 1);
    let (client, _) = client_with(
        "http://test/api/v1",
        Some(&bearer_key()),
        MockTransport::new(vec![unavailable()]),
    );
    // The quote fails: no upload was made, so there is no receipt, no session
    // and no record to speak of.
    let err = client
        .poe()
        .submit_sealed(&SubmitSealedInput::new(&prepared))
        .unwrap_err();
    assert!(err.uploads.is_empty() && err.upload_session.is_none() && err.record_bytes.is_none());
    let message = err.to_string();
    for absent in ["receipt", "session", "record bytes"] {
        assert!(
            !message.contains(absent),
            "{message:?} speaks of a {absent}"
        );
    }
    // Neither the message nor the debug form shows the gateway key.
    assert!(!message.contains(&bearer_key()));
    assert!(!format!("{err:?}").contains(&bearer_key()));
}

// ---------------------------------------------------------------------------
// The merkle flow (internal quote, leaf_alg)
// ---------------------------------------------------------------------------

#[test]
fn publish_merkle_threads_leaf_alg_into_the_uploaded_leaves_list() {
    let leaves: Vec<[u8; 32]> = (0..3u8).map(|i| cardanowall::hash::sha256(&[i])).collect();
    let ar_uri = format!("ar://{}", "X".repeat(43));

    let run = |leaf_alg: Option<&str>| -> (Vec<u8>, Captured) {
        let transport = MockTransport::new(vec![
            StubResponse::json(200, fresh_quote_body("42")),
            StubResponse::stored_upload(&ar_uri),
            StubResponse::json(202, publish_success_body()),
        ]);
        let (client, mock) = client_with("http://test/api/v1", Some(&bearer_key()), transport);
        let mut input = PublishMerkleInput::new(
            leaves
                .iter()
                .map(|l| MerkleLeaf::Bytes(l.to_vec()))
                .collect(),
        );
        if let Some(alg) = leaf_alg {
            input = input.with_leaf_alg(alg);
        }
        client.poe().publish_merkle(&input).unwrap();
        let upload_req = mock.nth(1);
        (uploaded_file_bytes(&upload_req), upload_req)
    };

    // With leaf_alg: the uploaded leaves-list carries the advisory claim.
    let (with_alg_bytes, upload_req) = run(Some("sha2-256"));
    let decoded: ciborium::Value = ciborium::from_reader(with_alg_bytes.as_slice()).unwrap();
    let leaf_alg_value = decoded.as_map().and_then(|pairs| {
        pairs
            .iter()
            .find(|(k, _)| k.as_text() == Some("leaf_alg"))
            .map(|(_, v)| v.clone())
    });
    assert_eq!(
        leaf_alg_value.and_then(|v| v.as_text().map(str::to_string)),
        Some("sha2-256".to_string())
    );
    // The helper derives no idempotency key for the upload.
    assert_eq!(header(&upload_req, "idempotency-key"), None);

    // Without leaf_alg: the field is absent.
    let (without_alg_bytes, _) = run(None);
    let decoded: ciborium::Value = ciborium::from_reader(without_alg_bytes.as_slice()).unwrap();
    let has_leaf_alg = decoded
        .as_map()
        .is_some_and(|pairs| pairs.iter().any(|(k, _)| k.as_text() == Some("leaf_alg")));
    assert!(!has_leaf_alg);
}

#[test]
fn publish_merkle_enforces_the_price_cap_and_requotes_when_stale() {
    let leaves: Vec<[u8; 32]> = (0..2u8).map(|i| cardanowall::hash::sha256(&[i])).collect();
    let merkle_input = || {
        PublishMerkleInput::new(
            leaves
                .iter()
                .map(|l| MerkleLeaf::Bytes(l.to_vec()))
                .collect(),
        )
    };

    // The cap refuses before any upload.
    let transport = MockTransport::single(StubResponse::json(200, fresh_quote_body("1500000")));
    let (client, mock) = client_with("http://test/api/v1", Some(&bearer_key()), transport);
    let err = client
        .poe()
        .publish_merkle(&merkle_input().with_max_usd_micros(1_000_000))
        .unwrap_err();
    assert!(matches!(err, PublishHelperError::MaxUsdExceeded { .. }));
    assert_eq!(mock.call_count(), 1);

    // An expired lock is refreshed after the upload; the publish consumes the
    // second quote.
    let ar_uri = format!("ar://{}", "Y".repeat(43));
    let transport = MockTransport::new(vec![
        StubResponse::json(200, quote_body_with("lock-1", "42", "2000-01-01T00:00:00Z")),
        StubResponse::stored_upload(&ar_uri),
        StubResponse::json(200, quote_body_with("lock-2", "42", "2100-01-01T00:00:00Z")),
        StubResponse::json(202, publish_success_body()),
    ]);
    let (client, mock) = client_with("http://test/api/v1", Some(&bearer_key()), transport);
    client.poe().publish_merkle(&merkle_input()).unwrap();
    assert_eq!(mock.call_count(), 4);
    let sent: serde_json::Value = serde_json::from_str(mock.nth(3).body.as_json()).unwrap();
    assert_eq!(sent["quote_id"].as_str(), Some("lock-2"));
}

/// The merkle re-cap fires against the REFRESHED price: the first lock is stale
/// so the leaves-list still uploads, but the post-upload requote comes back
/// above the cap and the publish is refused.
#[test]
fn publish_merkle_re_caps_after_a_stale_quote_refresh() {
    let leaves: Vec<[u8; 32]> = (0..2u8).map(|i| cardanowall::hash::sha256(&[i])).collect();
    let ar_uri = format!("ar://{}", "Z".repeat(43));
    let transport = MockTransport::new(vec![
        StubResponse::json(200, quote_body_with("lock-1", "42", "2000-01-01T00:00:00Z")),
        StubResponse::stored_upload(&ar_uri),
        StubResponse::json(
            200,
            quote_body_with("lock-2", "1500000", "2100-01-01T00:00:00Z"),
        ),
    ]);
    let (client, mock) = client_with("http://test/api/v1", Some(&bearer_key()), transport);
    let err = client
        .poe()
        .publish_merkle(
            &PublishMerkleInput::new(
                leaves
                    .iter()
                    .map(|l| MerkleLeaf::Bytes(l.to_vec()))
                    .collect(),
            )
            .with_max_usd_micros(1_000_000),
        )
        .unwrap_err();
    assert!(matches!(
        err,
        PublishHelperError::MaxUsdExceeded {
            ref quoted_usd_micros,
            max_usd_micros: 1_000_000,
        } if quoted_usd_micros == "1500000"
    ));
    // The refusal is post-upload (quote, upload, requote) but pre-publish.
    assert_eq!(mock.call_count(), 3);
}

// ---------------------------------------------------------------------------
// Multi-hash (co-hash) sealed prepare
// ---------------------------------------------------------------------------

/// Co-hashing an item under two algorithms puts both digests in the record's
/// `hashes` map AND binds them into the slots MAC: the recipient recovers the
/// plaintext only when the exact two-entry map is presented, so a spliced
/// single-hash claim fails the header. This is the property the co-hash CLI /
/// SDK flags rely on.
#[test]
fn seal_prepare_cohash_binds_every_digest_into_the_slots_mac() {
    use cardanowall::sealed_poe::{ecies_sealed_poe_unwrap, RecipientSecretKeys, UnwrapResult};
    use std::collections::BTreeMap;

    let plaintext: &[u8] = b"co-hash binding";
    let recipient_secret = derive_x25519_keypair(&[1; 32]).unwrap().secret_key;
    let input = SealPrepareInput::new(vec![SealPrepareItem::new(plaintext)], x25519_recipients(1))
        .with_kem(SealedKemChoice::X25519)
        .with_hash_alg(SupportedHashAlg::Sha2_256)
        .with_hash_alg(SupportedHashAlg::Blake2b256);
    let prepared = cardanowall::client::seal_prepare(&input).unwrap();

    let item = &prepared.items()[0];
    // Both digests are present and correct.
    assert_eq!(item.hashes().len(), 2);
    assert_eq!(
        item.hashes().get("sha2-256").map(hex::encode),
        Some(hex::encode(cardanowall::hash::sha256(plaintext)))
    );
    assert_eq!(
        item.hashes().get("blake2b-256").map(hex::encode),
        Some(hex::encode(cardanowall::hash::blake2b256(plaintext)))
    );

    // The recipient recovers the plaintext with the full two-entry map.
    let matched = ecies_sealed_poe_unwrap(
        item.envelope(),
        item.ciphertext(),
        item.hashes(),
        RecipientSecretKeys::Single(&recipient_secret),
        None,
    )
    .unwrap();
    assert!(matches!(matched, UnwrapResult::Matched { plaintext: p } if p == plaintext));

    // A spliced single-hash claim (dropping blake2b-256) fails the MAC — the
    // envelope committed to the whole map, not just one entry.
    let one_hash: BTreeMap<String, Vec<u8>> = [(
        "sha2-256".to_string(),
        cardanowall::hash::sha256(plaintext).to_vec(),
    )]
    .into();
    let spliced = ecies_sealed_poe_unwrap(
        item.envelope(),
        item.ciphertext(),
        &one_hash,
        RecipientSecretKeys::Single(&recipient_secret),
        None,
    )
    .unwrap();
    assert!(matches!(spliced, UnwrapResult::NotMatched { .. }));
}

// ---------------------------------------------------------------------------
// Passphrase sealed publishing
// ---------------------------------------------------------------------------

const PASSPHRASE: &str = "correct horse battery staple";

/// A reproducible passphrase prepare over the given plaintexts, counter rng
/// from 0. Salts and nonces are drawn from the same deterministic stream, so a
/// twin reproduces the prepared artifact byte-for-byte.
fn deterministic_passphrase_prepared(plaintexts: &[&[u8]]) -> PreparedPassphraseSeal {
    let input = PassphraseSealPrepareInput::new(
        plaintexts.iter().map(|p| SealPrepareItem::new(p)).collect(),
        PASSPHRASE,
    );
    let mut rng = counter_rng(0);
    passphrase_seal_prepare_with_rng(&input, &mut rng).unwrap()
}

#[test]
fn passphrase_seal_prepare_is_deterministic_and_secure_draws_fresh_salts() {
    let plaintexts: [&[u8]; 2] = [b"pw item zero", b"pw item one"];
    let a = deterministic_passphrase_prepared(&plaintexts);
    let b = deterministic_passphrase_prepared(&plaintexts);
    // The same rng stream reproduces the artifact byte-for-byte.
    assert_eq!(a, b);
    assert_eq!(a.prepared_sha256(), b.prepared_sha256());

    // item_id is the lowercase-hex SHA-256 of the item's ciphertext.
    for item in a.items() {
        assert_eq!(
            item.item_id(),
            hex::encode(cardanowall::hash::sha256(item.ciphertext()))
        );
    }
    // The secure entry point draws a fresh salt/nonce per envelope, so two
    // prepares of the same input differ (a repeat would key both records to the
    // same salt).
    let input =
        PassphraseSealPrepareInput::new(vec![SealPrepareItem::new(b"pw item zero")], PASSPHRASE);
    let secure_a = passphrase_seal_prepare(&input).unwrap();
    let secure_b = passphrase_seal_prepare(&input).unwrap();
    assert_ne!(secure_a.prepared_sha256(), secure_b.prepared_sha256());
}

/// Give a prepared seal document the fingerprint of its own content, so that
/// a changed member is refused for what it is and not for a fingerprint that
/// no longer fits.
fn refingerprint(document: &mut serde_json::Value) {
    let object = document.as_object_mut().unwrap();
    object.remove("prepared_sha256");
    let canonical = serde_json::Value::Object(object.clone()).to_string();
    object.insert(
        "prepared_sha256".to_string(),
        hex::encode(cardanowall::hash::sha256(canonical.as_bytes())).into(),
    );
}

#[test]
fn prepared_passphrase_seal_json_round_trips_and_accepts_only_its_exact_form() {
    use cardanowall::client::PreparedSealJsonError;

    let prepared = deterministic_passphrase_prepared(&[b"kept across a restart"]);
    let json = prepared.to_json();
    let restored = PreparedPassphraseSeal::from_json(&json).unwrap();
    assert_eq!(restored, prepared);
    assert_eq!(restored.to_json(), json);
    // The document is public material: it never holds the passphrase.
    assert!(!json.contains(PASSPHRASE));

    let document: serde_json::Value = serde_json::from_str(&json).unwrap();
    // The mutations below start from the canonical bytes.
    assert_eq!(document.to_string(), json);

    // Any other spelling of the same content is refused.
    assert!(matches!(
        PreparedPassphraseSeal::from_json(&format!("{json}\n")).unwrap_err(),
        PreparedSealJsonError::NonCanonical
    ));
    // Content that changed after the fingerprint was taken is refused.
    let mut corrupted = document.clone();
    corrupted["items"][0]["envelope"]["nonce"] = "A".repeat(32).into();
    assert!(matches!(
        PreparedPassphraseSeal::from_json(&corrupted.to_string()).unwrap_err(),
        PreparedSealJsonError::FingerprintMismatch { .. }
    ));
    // A recipient seal is another document, not a variant of this one, and
    // neither is a later version of this one.
    let recipient_seal = deterministic_prepared(&[b"for a recipient"], 1).to_json();
    assert!(PreparedPassphraseSeal::from_json(&recipient_seal).is_err());
    let mut later_version = document.clone();
    later_version["version"] = "prepared_passphrase_seal_json_v2".into();
    assert!(matches!(
        PreparedPassphraseSeal::from_json(&later_version.to_string()).unwrap_err(),
        PreparedSealJsonError::UnsupportedVersion(_)
    ));

    // Members that are wrong in themselves are refused even when the
    // fingerprint fits them.
    type Mutation = fn(&mut serde_json::Value);
    let mutations: [(&str, Mutation); 7] = [
        ("an unknown top-level member", |d| d["extra"] = true.into()),
        ("an unknown envelope member", |d| {
            d["items"][0]["envelope"]["slots"] = serde_json::json!([]);
        }),
        ("a salt that is not 16 bytes", |d| {
            d["items"][0]["envelope"]["passphrase"]["salt"] = "A".repeat(20).into();
        }),
        ("a key-derivation algorithm that is not registered", |d| {
            d["items"][0]["envelope"]["passphrase"]["alg"] = "scrypt".into();
        }),
        ("a memory cost below the floor", |d| {
            d["items"][0]["envelope"]["passphrase"]["params"]["m"] = 8.into();
        }),
        ("an item id that is not the hash of the ciphertext", |d| {
            d["items"][0]["item_id"] = "ab".repeat(32).into();
        }),
        ("no items", |d| d["items"] = serde_json::json!([])),
    ];
    for (what, mutate) in mutations {
        let mut changed = document.clone();
        mutate(&mut changed);
        refingerprint(&mut changed);
        assert!(
            PreparedPassphraseSeal::from_json(&changed.to_string()).is_err(),
            "{what} must be refused"
        );
    }
    // The helper itself leaves a valid document valid.
    let mut untouched = document.clone();
    refingerprint(&mut untouched);
    assert_eq!(untouched.to_string(), json);
}

/// A stored passphrase seal is held to the Argon2id ceiling that sealing
/// enforces. Above it the record would be refused only after the ciphertexts
/// were uploaded and paid for, so the seal is refused when it is read.
#[test]
fn prepared_passphrase_seal_json_is_refused_above_the_argon2id_ceiling() {
    use cardanowall::client::PreparedSealJsonError;
    use cardanowall::sealed_poe::PASSPHRASE_ARGON2_CEILING;

    let json = deterministic_passphrase_prepared(&[b"restored under a ceiling"]).to_json();
    let document: serde_json::Value = serde_json::from_str(&json).unwrap();
    let ceiling = PASSPHRASE_ARGON2_CEILING;
    // The fingerprint fits every document, so a refusal is about the
    // parameters and nothing else.
    let with_params = |m: u64, t: u64, p: u64| {
        let mut changed = document.clone();
        changed["items"][0]["envelope"]["passphrase"]["params"] =
            serde_json::json!({ "m": m, "t": t, "p": p });
        refingerprint(&mut changed);
        changed.to_string()
    };

    for (what, m, t, p) in [
        ("memory", ceiling.m + 1, ceiling.t, ceiling.p),
        ("iterations", ceiling.m, ceiling.t + 1, ceiling.p),
        ("parallelism", ceiling.m, ceiling.t, ceiling.p + 1),
    ] {
        assert!(
            matches!(
                PreparedPassphraseSeal::from_json(&with_params(m, t, p)).unwrap_err(),
                PreparedSealJsonError::Invalid(_)
            ),
            "{what} one above the ceiling must be refused"
        );
    }

    let at_ceiling = with_params(ceiling.m, ceiling.t, ceiling.p);
    let restored = PreparedPassphraseSeal::from_json(&at_ceiling).unwrap();
    assert_eq!(restored.to_json(), at_ceiling);
}

/// The record a passphrase prepare assembles carries a passphrase-path `enc`
/// block (default Argon2id params, no kem/slots/slots_mac), and the recipient
/// opens it with the passphrase. Co-hashing binds every digest into the
/// in-ciphertext commitment, so the plaintext opens only under the full map.
#[test]
fn passphrase_sealed_record_is_a_passphrase_envelope_that_opens() {
    use cardanowall::poe_standard::EncryptionEnvelope;
    use cardanowall::sealed_poe::{
        passphrase_sealed_poe_open, PassphraseOpenArgs, PassphraseOpenLimits, PassphraseOpenResult,
        SealedOpenFailureReason,
    };
    use std::collections::BTreeMap;

    let plaintext: &[u8] = b"the sealed body";
    let input = PassphraseSealPrepareInput::new(vec![SealPrepareItem::new(plaintext)], PASSPHRASE)
        .with_hash_alg(SupportedHashAlg::Sha2_256)
        .with_hash_alg(SupportedHashAlg::Blake2b256);
    let prepared = passphrase_seal_prepare(&input).unwrap();
    let uri = format!("ar://{}", "P".repeat(43));
    let record = passphrase_sealed_record(&prepared, std::slice::from_ref(&uri), None).unwrap();

    let items = record.items.as_ref().unwrap();
    assert_eq!(items.len(), 1);
    let item = &items[0];
    assert_eq!(item.uris.as_deref(), Some(&[uri][..]));
    assert_eq!(item.hashes.len(), 2);
    let EncryptionEnvelope::Scheme1(enc) = item.enc.as_ref().unwrap() else {
        panic!("expected a scheme-1 envelope");
    };
    // A passphrase envelope: no recipient key path.
    assert!(enc.kem.is_none());
    assert!(enc.slots.is_none());
    assert!(enc.slots_mac.is_none());
    let block = enc.passphrase.as_ref().expect("passphrase block");
    assert_eq!(block.alg, "argon2id");
    assert_eq!(block.salt.len(), 16);
    // The default producer params: the registry floors plus RFC 9106 p=4.
    let param = |name: &str| {
        block
            .params
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| *v)
    };
    assert_eq!(param("m"), Some(65536));
    assert_eq!(param("t"), Some(3));
    assert_eq!(param("p"), Some(4));

    // The record opens with the passphrase and the full two-entry hash map.
    let hashes: BTreeMap<String, Vec<u8>> = item.hashes.iter().cloned().collect();
    let envelope = enc.passphrase_envelope().expect("a passphrase envelope");
    let opened = passphrase_sealed_poe_open(PassphraseOpenArgs {
        envelope: &envelope,
        blob: prepared.items()[0].ciphertext(),
        passphrase: PASSPHRASE,
        hashes: &hashes,
        limits: PassphraseOpenLimits::default(),
    })
    .unwrap();
    assert_eq!(
        opened,
        PassphraseOpenResult::Opened {
            plaintext: plaintext.to_vec()
        }
    );

    // A wrong passphrase is the generic rejection.
    let wrong = passphrase_sealed_poe_open(PassphraseOpenArgs {
        envelope: &envelope,
        blob: prepared.items()[0].ciphertext(),
        passphrase: "wrong passphrase entirely",
        hashes: &hashes,
        limits: PassphraseOpenLimits::default(),
    })
    .unwrap();
    assert_eq!(
        wrong,
        PassphraseOpenResult::NotOpened {
            reason: SealedOpenFailureReason::TamperedCiphertext
        }
    );
}

/// The passphrase quote is measured exactly: `record_bytes` equals the real
/// encoded record (with real fixed-width URIs), `recipient_count` is zero, and
/// `file_sizes` has the exact size of every ciphertext. A signer raises the record
/// size by exactly the path-1 COSE_Sign1 the signed record carries.
#[test]
fn quote_prepared_passphrase_seal_prices_the_exact_shape() {
    let prepared = deterministic_passphrase_prepared(&[b"priced pw one", b"priced pw two"]);

    // Unsigned: record_bytes is the EXACT encoded record with real URIs.
    let transport = MockTransport::single(StubResponse::json(200, fresh_quote_body("77")));
    let (client, mock) = client_with("http://test/api/v1", Some(&bearer_key()), transport);
    client
        .poe()
        .quote_prepared_passphrase_seal(&QuotePreparedPassphraseSealInput::new(&prepared))
        .unwrap();
    let sent: serde_json::Value = serde_json::from_str(mock.first().body.as_json()).unwrap();
    let sizes: Vec<u64> = prepared
        .items()
        .iter()
        .map(|i| i.ciphertext().len() as u64)
        .collect();
    assert_eq!(
        sent["file_bytes_total"].as_u64().unwrap(),
        sizes.iter().sum::<u64>()
    );
    assert_eq!(sent["file_sizes"], serde_json::Value::from(sizes));
    assert_eq!(sent["recipient_count"].as_u64().unwrap(), 0);
    let uris: Vec<String> = (0..2)
        .map(|i| format!("ar://{}", format!("{i}").repeat(43)))
        .collect();
    let unsigned_actual = encode_passphrase_sealed_record(&prepared, &uris, None, None)
        .unwrap()
        .len() as u64;
    assert_eq!(sent["record_bytes"].as_u64().unwrap(), unsigned_actual);

    // Signed: the quote's record_bytes equals the real signed record's length.
    let signer = InMemorySigner::from_seed([0x42; 32]);
    let transport = MockTransport::single(StubResponse::json(200, fresh_quote_body("77")));
    let (client, mock) = client_with("http://test/api/v1", Some(&bearer_key()), transport);
    client
        .poe()
        .quote_prepared_passphrase_seal(
            &QuotePreparedPassphraseSealInput::new(&prepared).with_signer(&signer),
        )
        .unwrap();
    let sent: serde_json::Value = serde_json::from_str(mock.first().body.as_json()).unwrap();
    let signed_actual = encode_passphrase_sealed_record(&prepared, &uris, None, Some(&signer))
        .unwrap()
        .len() as u64;
    assert_eq!(sent["record_bytes"].as_u64().unwrap(), signed_actual);
    assert!(signed_actual > unsigned_actual);
}

#[test]
fn submit_passphrase_sealed_uploads_each_item_and_publishes_a_passphrase_record() {
    use cardanowall::poe_standard::{
        validate_poe_record, EncryptionEnvelope, ValidateResult, ValidatorOptions,
    };

    let prepared = deterministic_passphrase_prepared(&[b"pw first", b"pw second"]);
    let uri_a = format!("ar://{}", "D".repeat(43));
    let uri_b = format!("ar://{}", "E".repeat(43));
    let transport = MockTransport::new(vec![
        StubResponse::json(200, fresh_quote_body("42")),
        StubResponse::stored_upload(&uri_a),
        StubResponse::stored_upload(&uri_b),
        StubResponse::json(202, publish_success_body()),
    ]);
    let (client, mock) = client_with("http://test/api/v1", Some(&bearer_key()), transport);
    let submission = client
        .poe()
        .submit_passphrase_sealed(&SubmitPassphraseSealedInput::new(&prepared))
        .unwrap();

    assert_eq!(mock.call_count(), 4);
    // Each upload carries its item's ciphertext, and no idempotency key.
    for index in 0..2 {
        let upload_req = mock.nth(1 + index);
        assert!(upload_req.url.ends_with("/poe/uploads"));
        assert_eq!(header(&upload_req, "idempotency-key"), None);
        assert_eq!(
            uploaded_file_bytes(&upload_req),
            prepared.items()[index].ciphertext()
        );
    }
    // The published record validates and every item is a passphrase envelope.
    let record = match validate_poe_record(&submission.record_bytes, &ValidatorOptions::default()) {
        ValidateResult::Ok { record, .. } => *record,
        ValidateResult::Fail { issues } => {
            panic!("passphrase record failed validation: {issues:?}")
        }
    };
    for item in record.items.unwrap() {
        let EncryptionEnvelope::Scheme1(enc) = item.enc.unwrap() else {
            panic!("expected a scheme-1 envelope");
        };
        assert!(enc.passphrase.is_some());
        assert!(enc.slots.is_none());
    }
    assert_eq!(submission.uris, vec![uri_a, uri_b]);
    assert_eq!(submission.uploads.len(), 2);
}

/// A passphrase submit resumes from a validated receipt exactly like the
/// recipient path: the covered item is not re-uploaded and keeps its slot.
#[test]
fn submit_passphrase_sealed_skips_items_covered_by_validated_receipts() {
    let prepared = deterministic_passphrase_prepared(&[b"pw first", b"pw second"]);
    let uri_a = format!("ar://{}", "D".repeat(43));
    let uri_b = format!("ar://{}", "E".repeat(43));
    let receipt = UploadReceipt {
        item_id: prepared.items()[0].item_id().to_string(),
        uri: uri_a.clone(),
        ciphertext_sha256: cardanowall::hash::sha256(prepared.items()[0].ciphertext()),
        bytes: prepared.items()[0].ciphertext().len() as u64,
        charged_usd_micros: None,
    };
    let transport = MockTransport::new(vec![
        StubResponse::json(200, fresh_quote_body("42")),
        StubResponse::stored_upload(&uri_b),
        StubResponse::json(202, publish_success_body()),
    ]);
    let (client, mock) = client_with("http://test/api/v1", Some(&bearer_key()), transport);
    let submission = client
        .poe()
        .submit_passphrase_sealed(
            &SubmitPassphraseSealedInput::new(&prepared).with_uploaded(vec![receipt.clone()]),
        )
        .unwrap();

    // Only the uncovered SECOND item uploaded.
    assert_eq!(mock.call_count(), 3);
    assert_eq!(
        uploaded_file_bytes(&mock.nth(1)),
        prepared.items()[1].ciphertext()
    );
    assert_eq!(submission.uris, vec![uri_a, uri_b]);
    assert_eq!(submission.uploads[0], receipt);
}

// ---------------------------------------------------------------------------
// Regression: receipt/upload URIs are validated at the seam that turns them
// into record URIs. A hand-crafted resume receipt with a URI the canonical
// validator would reject (or one that is not the fixed-width Arweave form the
// exact-size quote is measured against) must never reach the record.
// ---------------------------------------------------------------------------

/// A URI that is otherwise-valid for a fetch set but is NOT an Arweave txid, or
/// is malformed outright — every one must be refused at the receipt seam.
fn non_arweave_receipt_uris() -> Vec<String> {
    vec![
        "ar://bad".to_string(),                  // wrong-length txid
        "https://example.com/x".to_string(),     // wrong scheme
        format!("ar://{}", "x".repeat(44)),      // 44-char txid
        format!("ar://{}#frag", "x".repeat(43)), // trailing fragment
        // A real IPFS CID is a valid fetch-set URI but not an Arweave upload,
        // so the exact-size quote's ar:// placeholder would mis-measure it.
        "ipfs://QmbFMke1KXqnYyBBWxB74N4c5SBnJMVAiMNRcGu6x1AwQH".to_string(),
    ]
}

#[test]
fn submit_sealed_rejects_a_receipt_whose_uri_is_not_an_arweave_txid() {
    let prepared = deterministic_prepared(&[b"only plaintext"], 1);
    let good_digest = cardanowall::hash::sha256(prepared.items()[0].ciphertext());
    for bad_uri in non_arweave_receipt_uris() {
        // Every field but the URI matches the prepared ciphertext, so the ONLY
        // reason to reject is the receipt URI.
        let receipt = UploadReceipt {
            item_id: prepared.items()[0].item_id().to_string(),
            uri: bad_uri.clone(),
            ciphertext_sha256: good_digest,
            bytes: prepared.items()[0].ciphertext().len() as u64,
            charged_usd_micros: None,
        };
        let transport = MockTransport::single(StubResponse::json(200, fresh_quote_body("42")));
        let (client, mock) = client_with("http://test/api/v1", Some(&bearer_key()), transport);
        let err = client
            .poe()
            .submit_sealed(&SubmitSealedInput::new(&prepared).with_uploaded(vec![receipt]))
            .unwrap_err();
        assert!(
            matches!(err.source, PublishHelperError::InvalidUploadReceipt { .. }),
            "expected {bad_uri:?} to be rejected, got {:?}",
            err.source
        );
        // Pre-network: no quote spent, nothing uploaded.
        assert_eq!(mock.call_count(), 0, "{bad_uri:?} reached the network");
        assert!(err.uploads.is_empty());
    }
}

#[test]
fn submit_passphrase_sealed_rejects_a_receipt_whose_uri_is_not_an_arweave_txid() {
    let prepared = deterministic_passphrase_prepared(&[b"only plaintext"]);
    let good_digest = cardanowall::hash::sha256(prepared.items()[0].ciphertext());
    for bad_uri in non_arweave_receipt_uris() {
        let receipt = UploadReceipt {
            item_id: prepared.items()[0].item_id().to_string(),
            uri: bad_uri.clone(),
            ciphertext_sha256: good_digest,
            bytes: prepared.items()[0].ciphertext().len() as u64,
            charged_usd_micros: None,
        };
        let transport = MockTransport::single(StubResponse::json(200, fresh_quote_body("42")));
        let (client, mock) = client_with("http://test/api/v1", Some(&bearer_key()), transport);
        let err = client
            .poe()
            .submit_passphrase_sealed(
                &SubmitPassphraseSealedInput::new(&prepared).with_uploaded(vec![receipt]),
            )
            .unwrap_err();
        assert!(
            matches!(err.source, PublishHelperError::InvalidUploadReceipt { .. }),
            "expected {bad_uri:?} to be rejected, got {:?}",
            err.source
        );
        assert_eq!(mock.call_count(), 0, "{bad_uri:?} reached the network");
        assert!(err.uploads.is_empty());
    }
}

#[test]
fn assembly_seams_reject_a_uri_outside_the_canonical_fetch_set() {
    let recipient = deterministic_prepared(&[b"a"], 1);
    let passphrase = deterministic_passphrase_prepared(&[b"a"]);
    // The pure assembly seams protect the air-gapped path, so they reject any
    // URI the canonical validator would reject — matching its exact grammar.
    for bad in [
        "ar://bad",
        "https://example.com/x",
        "ar://0123456789abcdefghijklmnopqrstuvwxyzABCDEFG#frag",
        "ipfs://not-a-cid",
    ] {
        let uris = vec![bad.to_string()];
        assert!(
            matches!(
                sealed_record(&recipient, &uris, None),
                Err(SealPrepareError::InvalidUri { .. })
            ),
            "recipient seam accepted {bad:?}"
        );
        assert!(
            matches!(
                passphrase_sealed_record(&passphrase, &uris, None),
                Err(SealPrepareError::InvalidUri { .. })
            ),
            "passphrase seam accepted {bad:?}"
        );
    }
    // A real ar:// txid and a real IPFS CID both assemble cleanly (the assembly
    // seam is the full fetch set; only the online receipt seam is Arweave-only).
    let ar = vec![format!("ar://{}", "z".repeat(43))];
    assert!(sealed_record(&recipient, &ar, None).is_ok());
    assert!(passphrase_sealed_record(&passphrase, &ar, None).is_ok());
    let cid = vec!["ipfs://QmbFMke1KXqnYyBBWxB74N4c5SBnJMVAiMNRcGu6x1AwQH".to_string()];
    assert!(sealed_record(&recipient, &cid, None).is_ok());
}

/// The passphrase exact-size quote measures the record over a fixed-width
/// `ar://` placeholder, and every receipt is held to exactly that Arweave
/// form, so the price the gateway locks (the quote's
/// `record_bytes`) equals the byte length of the record actually published. A
/// receipt whose URI differed in width would mis-charge — this pins that it
/// cannot.
#[test]
fn passphrase_exact_quote_equals_the_published_record_bytes_for_a_real_arweave_receipt() {
    let prepared = deterministic_passphrase_prepared(&[b"pw first", b"pw second"]);
    let uri_a = format!("ar://{}", "D".repeat(43));
    let uri_b = format!("ar://{}", "E".repeat(43));
    let transport = MockTransport::new(vec![
        StubResponse::json(200, fresh_quote_body("42")),
        StubResponse::stored_upload(&uri_a),
        StubResponse::stored_upload(&uri_b),
        StubResponse::json(202, publish_success_body()),
    ]);
    let (client, mock) = client_with("http://test/api/v1", Some(&bearer_key()), transport);
    let submission = client
        .poe()
        .submit_passphrase_sealed(&SubmitPassphraseSealedInput::new(&prepared))
        .unwrap();

    // The quote (first request) carried the placeholder-measured record size.
    let quote_body: serde_json::Value = serde_json::from_str(mock.first().body.as_json()).unwrap();
    let quoted_record_bytes = quote_body["record_bytes"].as_u64().unwrap();
    // The publish (last request) carried the real record over the real URIs.
    let publish_body: serde_json::Value = serde_json::from_str(mock.nth(3).body.as_json()).unwrap();
    let published = hex::decode(publish_body["record"].as_str().unwrap()).unwrap();

    // Measured == actual: the exact-size quote is exact, not merely a bound.
    assert_eq!(quoted_record_bytes, published.len() as u64);
    assert_eq!(published, submission.record_bytes);
}

/// With a signer the record carries a signature, which the quote has to price
/// before one exists: the size asked for is still the size of the record that
/// is then published.
#[test]
fn a_signed_passphrase_seal_quotes_the_size_of_the_record_it_publishes() {
    use cardanowall::poe_standard::{validate_poe_record, ValidateResult, ValidatorOptions};

    let prepared = deterministic_passphrase_prepared(&[b"signed pw"]);
    let uri = format!("ar://{}", "F".repeat(43));
    let signer = InMemorySigner::from_seed([0x42; 32]);
    let transport = MockTransport::new(vec![
        StubResponse::json(200, fresh_quote_body("42")),
        StubResponse::stored_upload(&uri),
        StubResponse::json(202, publish_success_body()),
    ]);
    let (client, mock) = client_with("http://test/api/v1", Some(&bearer_key()), transport);
    let submission = client
        .poe()
        .submit_passphrase_sealed(&SubmitPassphraseSealedInput::new(&prepared).with_signer(&signer))
        .unwrap();

    let quote_body: serde_json::Value = serde_json::from_str(mock.first().body.as_json()).unwrap();
    let publish_body: serde_json::Value = serde_json::from_str(mock.nth(2).body.as_json()).unwrap();
    let published = hex::decode(publish_body["record"].as_str().unwrap()).unwrap();
    assert_eq!(
        quote_body["record_bytes"].as_u64().unwrap(),
        published.len() as u64
    );
    assert_eq!(published, submission.record_bytes);

    // What was published is a valid record that carries the signature.
    let ValidateResult::Ok { record, .. } =
        validate_poe_record(&published, &ValidatorOptions::default())
    else {
        panic!("the signed passphrase record must validate");
    };
    assert_eq!(record.sigs.map(|sigs| sigs.len()), Some(1));
}
