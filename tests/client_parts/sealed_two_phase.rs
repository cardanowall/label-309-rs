// Two-phase sealed publishing: prepare determinism, the portable
// prepared_seal_json_v1 artifact, receipt-validated resume, quote
// consumption/refresh, the price cap, and the reworked merkle flow.
// Assertions target request sequences, request bodies, receipts, and record
// bytes — never log strings.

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

fn upload_success_body(uri: &str) -> serde_json::Value {
    serde_json::json!({
        "uploads": [{ "idx": 0, "ok": true, "uri": uri, "sha256": "00".repeat(32), "bytes": 1 }],
    })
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
    // The per-item upload idempotency key is derived from the fingerprint.
    for (index, _) in a.items().iter().enumerate() {
        assert_eq!(
            a.upload_idempotency_key(index),
            format!("seal1-{}-{index}", &a.prepared_sha256()[..32])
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

// ---------------------------------------------------------------------------
// Pure assembly seams
// ---------------------------------------------------------------------------

/// The two-phase path must produce byte-identical records to the direct
/// single-item construction the one-shot helper always used: same envelope,
/// same hashes, same URI → same canonical bytes.
#[test]
fn sealed_record_bytes_are_identical_to_the_direct_construction() {
    use cardanowall::poe_standard::{
        encode_poe_record, EncScheme1, EncryptionEnvelope, ItemEntry, PoeRecord, Slot,
    };
    use cardanowall::sealed_poe::{ecies_sealed_poe_wrap_with_rng, SealedSlots, WrapArgs};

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
            recipient_public_keys: &recipients,
            hashes: &hashes,
            kem: Some(cardanowall::sealed_poe::SealedKem::X25519),
            ..WrapArgs::default()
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
    let direct = encode_poe_record(&record).unwrap();
    assert_eq!(via_prepared, direct);
}

#[test]
fn sealed_record_supports_multi_item_and_validates_uri_count_and_supersedes() {
    use cardanowall::poe_standard::{validate_poe_record, ValidateResult, ValidatorOptions};

    let prepared = deterministic_prepared(&[b"one", b"two", b"three"], 2);
    let uris: Vec<String> = (0..3).map(|i| format!("ar://{}", format!("{i}").repeat(43))).collect();
    let supersedes = "ab".repeat(32);

    let record_bytes =
        encode_sealed_record(&prepared, &uris, Some(supersedes.as_str()), None).unwrap();
    let record = match validate_poe_record(&record_bytes, &ValidatorOptions::default()) {
        ValidateResult::Ok { record, .. } => *record,
        ValidateResult::Fail { issues } => panic!("multi-item record failed validation: {issues:?}"),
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
        SealPrepareError::UriCountMismatch { expected: 3, got: 2 }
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
    let transport = Box::new(MockTransport::single(StubResponse::json(
        200,
        fresh_quote_body("123"),
    )));
    let (client, ptr) = client_with("http://test/api/v1", Some(&bearer_key()), transport);
    let quote = client
        .poe()
        .quote_prepared_seal(&cardanowall::client::QuotePreparedSealInput::new(&prepared))
        .unwrap();
    assert_eq!(quote.amount, "123");

    let sent: serde_json::Value =
        serde_json::from_str(mock(ptr).first().body.as_json()).unwrap();
    // Storage side: the exact ciphertext total. Recipient side: one slot per
    // recipient per item.
    let ciphertext_total: u64 = prepared.items().iter().map(|i| i.ciphertext().len() as u64).sum();
    assert_eq!(sent["file_bytes_total"].as_u64().unwrap(), ciphertext_total);
    assert_eq!(sent["recipient_count"].as_u64().unwrap(), 4);
    // Record side: an upper bound of the real encoded record with real URIs.
    let uris: Vec<String> = (0..2).map(|i| format!("ar://{}", format!("{i}").repeat(43))).collect();
    let actual = encode_sealed_record(&prepared, &uris, None, None).unwrap().len() as u64;
    assert!(sent["record_bytes"].as_u64().unwrap() >= actual);
}

// ---------------------------------------------------------------------------
// Phase 2: submit_sealed
// ---------------------------------------------------------------------------

#[test]
fn submit_sealed_uploads_each_item_under_its_deterministic_key_and_publishes() {
    let prepared = deterministic_prepared(&[b"first plaintext", b"second plaintext"], 1);
    let uri_a = format!("ar://{}", "D".repeat(43));
    let uri_b = format!("ar://{}", "E".repeat(43));
    let transport = Box::new(MockTransport::new(vec![
        StubResponse::json(200, fresh_quote_body("42")),
        StubResponse::json(200, upload_success_body(&uri_a)),
        StubResponse::json(200, upload_success_body(&uri_b)),
        StubResponse::json(202, publish_success_body()),
    ]));
    let (client, ptr) = client_with("http://test/api/v1", Some(&bearer_key()), transport);
    let submission = client
        .poe()
        .submit_sealed(&SubmitSealedInput::new(&prepared))
        .unwrap();

    assert_eq!(mock(ptr).call_count(), 4);
    // Each upload carries its item's ciphertext under its deterministic key.
    for index in 0..2 {
        let upload_req = mock(ptr).nth(1 + index);
        assert!(upload_req.url.ends_with("/poe/uploads"));
        assert_eq!(
            header(&upload_req, "idempotency-key").as_deref(),
            Some(prepared.upload_idempotency_key(index).as_str())
        );
        assert_eq!(
            uploaded_file_bytes(&upload_req),
            prepared.items()[index].ciphertext()
        );
    }
    // The publish consumed the internal quote and posted the archived bytes.
    let publish_req = mock(ptr).nth(3);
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

/// A caller-supplied idempotency key rides the PUBLISH request only. The
/// uploads carry the deterministic per-item `seal1-` keys so a crash-retry
/// dedups on content, never on the caller's publish token.
#[test]
fn submit_sealed_caller_idempotency_key_lands_on_the_publish_only() {
    let prepared = deterministic_prepared(&[b"first plaintext", b"second plaintext"], 1);
    let uri_a = format!("ar://{}", "D".repeat(43));
    let uri_b = format!("ar://{}", "E".repeat(43));
    let caller_key = "caller-supplied-key-abc123";
    let transport = Box::new(MockTransport::new(vec![
        StubResponse::json(200, fresh_quote_body("42")),
        StubResponse::json(200, upload_success_body(&uri_a)),
        StubResponse::json(200, upload_success_body(&uri_b)),
        StubResponse::json(202, publish_success_body()),
    ]));
    let (client, ptr) = client_with("http://test/api/v1", Some(&bearer_key()), transport);
    client
        .poe()
        .submit_sealed(&SubmitSealedInput::new(&prepared).with_idempotency_key(caller_key))
        .unwrap();

    // Each upload rides its deterministic seal1- key, never the caller's.
    for index in 0..2 {
        let upload_req = mock(ptr).nth(1 + index);
        let key = header(&upload_req, "idempotency-key");
        assert_eq!(
            key.as_deref(),
            Some(prepared.upload_idempotency_key(index).as_str())
        );
        assert_ne!(key.as_deref(), Some(caller_key));
    }
    // The publish carries exactly the caller's key.
    assert_eq!(
        header(&mock(ptr).nth(3), "idempotency-key").as_deref(),
        Some(caller_key)
    );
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
    };
    let transport = Box::new(MockTransport::new(vec![
        StubResponse::json(200, fresh_quote_body("42")),
        StubResponse::json(200, upload_success_body(&uri_b)),
        StubResponse::json(202, publish_success_body()),
    ]));
    let (client, ptr) = client_with("http://test/api/v1", Some(&bearer_key()), transport);
    let submission = client
        .poe()
        .submit_sealed(&SubmitSealedInput::new(&prepared).with_uploaded(vec![receipt.clone()]))
        .unwrap();

    // Only the uncovered item was uploaded — and it is the SECOND item.
    assert_eq!(mock(ptr).call_count(), 3);
    let upload_req = mock(ptr).nth(1);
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
    };
    let transport = Box::new(MockTransport::new(vec![
        StubResponse::json(200, fresh_quote_body("42")),
        StubResponse::json(200, upload_success_body(&uri_zero)),
        StubResponse::json(200, upload_success_body(&uri_two)),
        StubResponse::json(202, publish_success_body()),
    ]));
    let (client, ptr) = client_with("http://test/api/v1", Some(&bearer_key()), transport);
    let submission = client
        .poe()
        .submit_sealed(&SubmitSealedInput::new(&prepared).with_uploaded(vec![receipt.clone()]))
        .unwrap();

    // Only items 0 and 2 upload, each under its own deterministic key; item 1
    // is served from the receipt.
    assert_eq!(mock(ptr).call_count(), 4);
    let upload_zero = mock(ptr).nth(1);
    let upload_two = mock(ptr).nth(2);
    assert_eq!(
        uploaded_file_bytes(&upload_zero),
        prepared.items()[0].ciphertext()
    );
    assert_eq!(
        header(&upload_zero, "idempotency-key").as_deref(),
        Some(prepared.upload_idempotency_key(0).as_str())
    );
    assert_eq!(
        uploaded_file_bytes(&upload_two),
        prepared.items()[2].ciphertext()
    );
    assert_eq!(
        header(&upload_two, "idempotency-key").as_deref(),
        Some(prepared.upload_idempotency_key(2).as_str())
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
        },
        // Digest mismatch.
        UploadReceipt {
            item_id: prepared.items()[0].item_id().to_string(),
            uri: "ar://x".to_string(),
            ciphertext_sha256: [0u8; 32],
            bytes: prepared.items()[0].ciphertext().len() as u64,
        },
        // Byte-count mismatch.
        UploadReceipt {
            item_id: prepared.items()[0].item_id().to_string(),
            uri: "ar://x".to_string(),
            ciphertext_sha256: good_digest,
            bytes: 1,
        },
        // Empty URI: a receipt that names no stored object is meaningless.
        UploadReceipt {
            item_id: prepared.items()[0].item_id().to_string(),
            uri: String::new(),
            ciphertext_sha256: good_digest,
            bytes: prepared.items()[0].ciphertext().len() as u64,
        },
    ];
    for receipt in cases {
        let transport = Box::new(MockTransport::single(StubResponse::json(
            200,
            fresh_quote_body("42"),
        )));
        let (client, ptr) = client_with("http://test/api/v1", Some(&bearer_key()), transport);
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
        assert_eq!(mock(ptr).call_count(), 0);
    }

    // Two receipts for the SAME item are rejected as a duplicate, also before
    // any network call. The URI is a valid Arweave txid so the rejection is the
    // duplicate — not the receipt-URI grammar.
    let valid = UploadReceipt {
        item_id: prepared.items()[0].item_id().to_string(),
        uri: format!("ar://{}", "x".repeat(43)),
        ciphertext_sha256: good_digest,
        bytes: prepared.items()[0].ciphertext().len() as u64,
    };
    let transport = Box::new(MockTransport::single(StubResponse::json(
        200,
        fresh_quote_body("42"),
    )));
    let (client, ptr) = client_with("http://test/api/v1", Some(&bearer_key()), transport);
    let err = client
        .poe()
        .submit_sealed(
            &SubmitSealedInput::new(&prepared).with_uploaded(vec![valid.clone(), valid]),
        )
        .unwrap_err();
    assert!(err.uploads.is_empty());
    assert!(matches!(
        err.source,
        PublishHelperError::InvalidUploadReceipt { .. }
    ));
    assert_eq!(mock(ptr).call_count(), 0);
}

#[test]
fn submit_sealed_enforces_the_price_cap_before_uploading() {
    let prepared = deterministic_prepared(&[b"capped"], 1);
    let transport = Box::new(MockTransport::single(StubResponse::json(
        200,
        fresh_quote_body("1500000"),
    )));
    let (client, ptr) = client_with("http://test/api/v1", Some(&bearer_key()), transport);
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
    assert_eq!(mock(ptr).call_count(), 1);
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
    let transport = Box::new(MockTransport::new(vec![]));
    let (client, ptr) = client_with("http://test/api/v1", Some(&bearer_key()), transport);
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
    assert_eq!(mock(ptr).call_count(), 0);
}

#[test]
fn submit_sealed_consumes_a_fresh_caller_quote_and_replaces_a_stale_one() {
    let prepared = deterministic_prepared(&[b"quoted"], 1);
    let uri = format!("ar://{}", "F".repeat(43));

    // A fresh preview is consumed as the price lock: no quote request goes
    // out, and the publish carries the preview's id.
    let fresh = quote_response("preview-fresh", "42", "2100-01-01T00:00:00Z");
    let transport = Box::new(MockTransport::new(vec![
        StubResponse::json(200, upload_success_body(&uri)),
        StubResponse::json(202, publish_success_body()),
    ]));
    let (client, ptr) = client_with("http://test/api/v1", Some(&bearer_key()), transport);
    let submission = client
        .poe()
        .submit_sealed(&SubmitSealedInput::new(&prepared).with_quote(&fresh))
        .unwrap();
    assert_eq!(mock(ptr).call_count(), 2);
    let sent: serde_json::Value = serde_json::from_str(mock(ptr).nth(1).body.as_json()).unwrap();
    assert_eq!(sent["quote_id"].as_str(), Some("preview-fresh"));
    assert_eq!(submission.quote.quote_id, "preview-fresh");

    // A stale preview is silently replaced by a fresh internal quote.
    let stale = quote_response("preview-stale", "42", "2000-01-01T00:00:00Z");
    let transport = Box::new(MockTransport::new(vec![
        StubResponse::json(200, fresh_quote_body("42")),
        StubResponse::json(200, upload_success_body(&uri)),
        StubResponse::json(202, publish_success_body()),
    ]));
    let (client, ptr) = client_with("http://test/api/v1", Some(&bearer_key()), transport);
    client
        .poe()
        .submit_sealed(&SubmitSealedInput::new(&prepared).with_quote(&stale))
        .unwrap();
    assert_eq!(mock(ptr).call_count(), 3);
    let sent: serde_json::Value = serde_json::from_str(mock(ptr).nth(2).body.as_json()).unwrap();
    assert_eq!(sent["quote_id"].as_str(), Some(QUOTE_ID));
}

#[test]
fn submit_sealed_requotes_after_uploads_when_the_lock_expired() {
    let prepared = deterministic_prepared(&[b"slow upload"], 1);
    let uri = format!("ar://{}", "G".repeat(43));
    // The internal quote arrives already expired, so after the upload the
    // helper re-quotes and publishes against the SECOND lock.
    let transport = Box::new(MockTransport::new(vec![
        StubResponse::json(200, quote_body_with("lock-1", "42", "2000-01-01T00:00:00Z")),
        StubResponse::json(200, upload_success_body(&uri)),
        StubResponse::json(200, quote_body_with("lock-2", "42", "2100-01-01T00:00:00Z")),
        StubResponse::json(202, publish_success_body()),
    ]));
    let (client, ptr) = client_with("http://test/api/v1", Some(&bearer_key()), transport);
    let submission = client
        .poe()
        .submit_sealed(&SubmitSealedInput::new(&prepared))
        .unwrap();
    assert_eq!(mock(ptr).call_count(), 4);
    let sent: serde_json::Value = serde_json::from_str(mock(ptr).nth(3).body.as_json()).unwrap();
    assert_eq!(sent["quote_id"].as_str(), Some("lock-2"));
    assert_eq!(submission.quote.quote_id, "lock-2");

    // The refreshed price is re-checked against the cap; a breach carries the
    // completed receipts so the paid upload is not lost.
    let transport = Box::new(MockTransport::new(vec![
        StubResponse::json(200, quote_body_with("lock-1", "42", "2000-01-01T00:00:00Z")),
        StubResponse::json(200, upload_success_body(&uri)),
        StubResponse::json(200, quote_body_with("lock-2", "9000000", "2100-01-01T00:00:00Z")),
    ]));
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
    let transport = Box::new(MockTransport::new(vec![
        StubResponse::json(200, fresh_quote_body("42")),
        StubResponse::json(200, upload_success_body(&uri_a)),
        StubResponse::json(200, failed_upload),
    ]));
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
    let transport = Box::new(MockTransport::new(vec![
        StubResponse::json(200, fresh_quote_body("42")),
        StubResponse::json(200, upload_success_body(&uri_b)),
        StubResponse::json(202, publish_success_body()),
    ]));
    let (client, ptr) = client_with("http://test/api/v1", Some(&bearer_key()), transport);
    let submission = client
        .poe()
        .submit_sealed(&SubmitSealedInput::new(&prepared).with_uploaded(err.uploads))
        .unwrap();
    assert_eq!(mock(ptr).call_count(), 3);
    assert_eq!(
        uploaded_file_bytes(&mock(ptr).nth(1)),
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
    let transport = Box::new(MockTransport::new(vec![
        StubResponse::json(200, fresh_quote_body("42")),
        StubResponse::json(200, upload_success_body(&uri)),
        StubResponse::json(402, problem_body(serde_json::json!({
            "status": 402, "code": "insufficient-balance",
        }))),
    ]));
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
// The reworked merkle flow (internal quote, leaf_alg, deterministic key)
// ---------------------------------------------------------------------------

#[test]
fn publish_merkle_threads_leaf_alg_into_the_uploaded_leaves_list() {
    let leaves: Vec<[u8; 32]> = (0..3u8).map(|i| cardanowall::hash::sha256(&[i])).collect();
    let ar_uri = format!("ar://{}", "X".repeat(43));

    let run = |leaf_alg: Option<&str>| -> (Vec<u8>, Captured) {
        let transport = Box::new(MockTransport::new(vec![
            StubResponse::json(200, fresh_quote_body("42")),
            StubResponse::json(200, upload_success_body(&ar_uri)),
            StubResponse::json(202, publish_success_body()),
        ]));
        let (client, ptr) = client_with("http://test/api/v1", Some(&bearer_key()), transport);
        let mut input = PublishMerkleInput::new(
            leaves.iter().map(|l| MerkleLeaf::Bytes(l.to_vec())).collect(),
        );
        if let Some(alg) = leaf_alg {
            input = input.with_leaf_alg(alg);
        }
        client.poe().publish_merkle(&input).unwrap();
        let upload_req = mock(ptr).nth(1);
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
    // The upload rode the deterministic content-derived idempotency key.
    let expected_key = format!(
        "merkle1-{}",
        &hex::encode(cardanowall::hash::sha256(&with_alg_bytes))[..32]
    );
    assert_eq!(
        header(&upload_req, "idempotency-key").as_deref(),
        Some(expected_key.as_str())
    );

    // Without leaf_alg: the field is absent, exactly as before the rework.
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
        PublishMerkleInput::new(leaves.iter().map(|l| MerkleLeaf::Bytes(l.to_vec())).collect())
    };

    // The cap refuses before any upload.
    let transport = Box::new(MockTransport::single(StubResponse::json(
        200,
        fresh_quote_body("1500000"),
    )));
    let (client, ptr) = client_with("http://test/api/v1", Some(&bearer_key()), transport);
    let err = client
        .poe()
        .publish_merkle(&merkle_input().with_max_usd_micros(1_000_000))
        .unwrap_err();
    assert!(matches!(err, PublishHelperError::MaxUsdExceeded { .. }));
    assert_eq!(mock(ptr).call_count(), 1);

    // An expired lock is refreshed after the upload; the publish consumes the
    // second quote.
    let ar_uri = format!("ar://{}", "Y".repeat(43));
    let transport = Box::new(MockTransport::new(vec![
        StubResponse::json(200, quote_body_with("lock-1", "42", "2000-01-01T00:00:00Z")),
        StubResponse::json(200, upload_success_body(&ar_uri)),
        StubResponse::json(200, quote_body_with("lock-2", "42", "2100-01-01T00:00:00Z")),
        StubResponse::json(202, publish_success_body()),
    ]));
    let (client, ptr) = client_with("http://test/api/v1", Some(&bearer_key()), transport);
    client.poe().publish_merkle(&merkle_input()).unwrap();
    assert_eq!(mock(ptr).call_count(), 4);
    let sent: serde_json::Value = serde_json::from_str(mock(ptr).nth(3).body.as_json()).unwrap();
    assert_eq!(sent["quote_id"].as_str(), Some("lock-2"));
}

/// The merkle re-cap fires against the REFRESHED price: the first lock is stale
/// so the leaves-list still uploads, but the post-upload requote comes back
/// above the cap and the publish is refused. The sealed path pins this; the
/// merkle path's re-cap was previously only exercised under a price that stayed
/// within the cap.
#[test]
fn publish_merkle_re_caps_after_a_stale_quote_refresh() {
    let leaves: Vec<[u8; 32]> = (0..2u8).map(|i| cardanowall::hash::sha256(&[i])).collect();
    let ar_uri = format!("ar://{}", "Z".repeat(43));
    let transport = Box::new(MockTransport::new(vec![
        StubResponse::json(200, quote_body_with("lock-1", "42", "2000-01-01T00:00:00Z")),
        StubResponse::json(200, upload_success_body(&ar_uri)),
        StubResponse::json(200, quote_body_with("lock-2", "1500000", "2100-01-01T00:00:00Z")),
    ]));
    let (client, ptr) = client_with("http://test/api/v1", Some(&bearer_key()), transport);
    let err = client
        .poe()
        .publish_merkle(
            &PublishMerkleInput::new(leaves.iter().map(|l| MerkleLeaf::Bytes(l.to_vec())).collect())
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
    assert_eq!(mock(ptr).call_count(), 3);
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
    use cardanowall::sealed_poe::{ecies_sealed_poe_unwrap, UnwrapKeys, UnwrapResult};
    use std::collections::BTreeMap;

    let plaintext: &[u8] = b"co-hash binding";
    let recipient_secret = derive_x25519_keypair(&[1; 32]).unwrap().secret_key;
    let input = SealPrepareInput::new(
        vec![SealPrepareItem::new(plaintext)],
        x25519_recipients(1),
    )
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
        UnwrapKeys::Single(&recipient_secret),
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
        UnwrapKeys::Single(&recipient_secret),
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
    // The per-item upload idempotency key is derived from the fingerprint.
    for (index, _) in a.items().iter().enumerate() {
        assert_eq!(
            a.upload_idempotency_key(index),
            format!("pwseal1-{}-{index}", &a.prepared_sha256()[..32])
        );
    }

    // The secure entry point draws a fresh salt/nonce per envelope, so two
    // prepares of the same input differ (a repeat would key both records to the
    // same salt).
    let input = PassphraseSealPrepareInput::new(vec![SealPrepareItem::new(b"pw item zero")], PASSPHRASE);
    let secure_a = passphrase_seal_prepare(&input).unwrap();
    let secure_b = passphrase_seal_prepare(&input).unwrap();
    assert_ne!(secure_a.prepared_sha256(), secure_b.prepared_sha256());
}

/// The record a passphrase prepare assembles carries a passphrase-path `enc`
/// block (default Argon2id params, no kem/slots/slots_mac), and the recipient
/// opens it with the passphrase. Co-hashing binds every digest into the
/// in-ciphertext commitment, so the plaintext opens only under the full map.
#[test]
fn passphrase_sealed_record_is_a_passphrase_envelope_that_opens() {
    use cardanowall::poe_standard::EncryptionEnvelope;
    use cardanowall::sealed_poe::{
        passphrase_sealed_poe_open, PassphraseOpenArgs, PassphraseOpenResult,
    };
    use std::collections::BTreeMap;

    let plaintext: &[u8] = b"the sealed body";
    let input = PassphraseSealPrepareInput::new(
        vec![SealPrepareItem::new(plaintext)],
        PASSPHRASE,
    )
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
    let param = |name: &str| block.params.iter().find(|(k, _)| k == name).map(|(_, v)| *v);
    assert_eq!(param("m"), Some(65536));
    assert_eq!(param("t"), Some(3));
    assert_eq!(param("p"), Some(4));

    // The record opens with the passphrase and the full two-entry hash map.
    let hashes: BTreeMap<String, Vec<u8>> = item.hashes.iter().cloned().collect();
    let opened = passphrase_sealed_poe_open(PassphraseOpenArgs {
        blob: prepared.items()[0].ciphertext(),
        passphrase: PASSPHRASE,
        aead: &enc.aead,
        alg: &block.alg,
        salt: &block.salt,
        m: param("m").unwrap(),
        t: param("t").unwrap(),
        p: param("p").unwrap(),
        nonce: &enc.nonce,
        hashes: &hashes,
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
        blob: prepared.items()[0].ciphertext(),
        passphrase: "wrong passphrase entirely",
        aead: &enc.aead,
        alg: &block.alg,
        salt: &block.salt,
        m: param("m").unwrap(),
        t: param("t").unwrap(),
        p: param("p").unwrap(),
        nonce: &enc.nonce,
        hashes: &hashes,
    })
    .unwrap();
    assert_eq!(wrong, PassphraseOpenResult::Rejected);
}

/// The passphrase quote is measured exactly: `record_bytes` equals the real
/// encoded record (with real fixed-width URIs), `recipient_count` is zero, and
/// `file_bytes_total` is the exact ciphertext total. A signer raises the record
/// size by exactly the path-1 COSE_Sign1 the signed record carries.
#[test]
fn quote_prepared_passphrase_seal_prices_the_exact_shape() {
    let prepared = deterministic_passphrase_prepared(&[b"priced pw one", b"priced pw two"]);

    // Unsigned: record_bytes is the EXACT encoded record with real URIs.
    let transport = Box::new(MockTransport::single(StubResponse::json(200, fresh_quote_body("77"))));
    let (client, ptr) = client_with("http://test/api/v1", Some(&bearer_key()), transport);
    client
        .poe()
        .quote_prepared_passphrase_seal(&QuotePreparedPassphraseSealInput::new(&prepared))
        .unwrap();
    let sent: serde_json::Value = serde_json::from_str(mock(ptr).first().body.as_json()).unwrap();
    let ciphertext_total: u64 = prepared.items().iter().map(|i| i.ciphertext().len() as u64).sum();
    assert_eq!(sent["file_bytes_total"].as_u64().unwrap(), ciphertext_total);
    assert_eq!(sent["recipient_count"].as_u64().unwrap(), 0);
    let uris: Vec<String> = (0..2).map(|i| format!("ar://{}", format!("{i}").repeat(43))).collect();
    let unsigned_actual = encode_passphrase_sealed_record(&prepared, &uris, None, None)
        .unwrap()
        .len() as u64;
    assert_eq!(sent["record_bytes"].as_u64().unwrap(), unsigned_actual);

    // Signed: the quote's record_bytes equals the real signed record's length.
    let signer = InMemorySigner::from_seed([0x42; 32]);
    let transport = Box::new(MockTransport::single(StubResponse::json(200, fresh_quote_body("77"))));
    let (client, ptr) = client_with("http://test/api/v1", Some(&bearer_key()), transport);
    client
        .poe()
        .quote_prepared_passphrase_seal(
            &QuotePreparedPassphraseSealInput::new(&prepared).with_signer(&signer),
        )
        .unwrap();
    let sent: serde_json::Value = serde_json::from_str(mock(ptr).first().body.as_json()).unwrap();
    let signed_actual = encode_passphrase_sealed_record(&prepared, &uris, None, Some(&signer))
        .unwrap()
        .len() as u64;
    assert_eq!(sent["record_bytes"].as_u64().unwrap(), signed_actual);
    assert!(signed_actual > unsigned_actual);
}

#[test]
fn submit_passphrase_sealed_uploads_each_item_and_publishes_a_passphrase_record() {
    use cardanowall::poe_standard::{validate_poe_record, EncryptionEnvelope, ValidateResult, ValidatorOptions};

    let prepared = deterministic_passphrase_prepared(&[b"pw first", b"pw second"]);
    let uri_a = format!("ar://{}", "D".repeat(43));
    let uri_b = format!("ar://{}", "E".repeat(43));
    let transport = Box::new(MockTransport::new(vec![
        StubResponse::json(200, fresh_quote_body("42")),
        StubResponse::json(200, upload_success_body(&uri_a)),
        StubResponse::json(200, upload_success_body(&uri_b)),
        StubResponse::json(202, publish_success_body()),
    ]));
    let (client, ptr) = client_with("http://test/api/v1", Some(&bearer_key()), transport);
    let submission = client
        .poe()
        .submit_passphrase_sealed(&SubmitPassphraseSealedInput::new(&prepared))
        .unwrap();

    assert_eq!(mock(ptr).call_count(), 4);
    // Each upload carries its item's ciphertext under its deterministic key.
    for index in 0..2 {
        let upload_req = mock(ptr).nth(1 + index);
        assert!(upload_req.url.ends_with("/poe/uploads"));
        assert_eq!(
            header(&upload_req, "idempotency-key").as_deref(),
            Some(prepared.upload_idempotency_key(index).as_str())
        );
        assert_eq!(
            uploaded_file_bytes(&upload_req),
            prepared.items()[index].ciphertext()
        );
    }
    // The published record validates and every item is a passphrase envelope.
    let record = match validate_poe_record(&submission.record_bytes, &ValidatorOptions::default()) {
        ValidateResult::Ok { record, .. } => *record,
        ValidateResult::Fail { issues } => panic!("passphrase record failed validation: {issues:?}"),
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
    };
    let transport = Box::new(MockTransport::new(vec![
        StubResponse::json(200, fresh_quote_body("42")),
        StubResponse::json(200, upload_success_body(&uri_b)),
        StubResponse::json(202, publish_success_body()),
    ]));
    let (client, ptr) = client_with("http://test/api/v1", Some(&bearer_key()), transport);
    let submission = client
        .poe()
        .submit_passphrase_sealed(
            &SubmitPassphraseSealedInput::new(&prepared).with_uploaded(vec![receipt.clone()]),
        )
        .unwrap();

    // Only the uncovered SECOND item uploaded.
    assert_eq!(mock(ptr).call_count(), 3);
    assert_eq!(
        uploaded_file_bytes(&mock(ptr).nth(1)),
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
        };
        let transport = Box::new(MockTransport::single(StubResponse::json(
            200,
            fresh_quote_body("42"),
        )));
        let (client, ptr) = client_with("http://test/api/v1", Some(&bearer_key()), transport);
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
        assert_eq!(mock(ptr).call_count(), 0, "{bad_uri:?} reached the network");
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
        };
        let transport = Box::new(MockTransport::single(StubResponse::json(
            200,
            fresh_quote_body("42"),
        )));
        let (client, ptr) = client_with("http://test/api/v1", Some(&bearer_key()), transport);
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
        assert_eq!(mock(ptr).call_count(), 0, "{bad_uri:?} reached the network");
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

/// Regression for the passphrase exact-size quote: it measures the record over
/// a fixed-width `ar://` placeholder, and Finding 2 constrains every receipt to
/// exactly that Arweave form, so the price the gateway locks (the quote's
/// `record_bytes`) equals the byte length of the record actually published. A
/// receipt whose URI differed in width would mis-charge — this pins that it
/// cannot.
#[test]
fn passphrase_exact_quote_equals_the_published_record_bytes_for_a_real_arweave_receipt() {
    let prepared = deterministic_passphrase_prepared(&[b"pw first", b"pw second"]);
    let uri_a = format!("ar://{}", "D".repeat(43));
    let uri_b = format!("ar://{}", "E".repeat(43));
    let transport = Box::new(MockTransport::new(vec![
        StubResponse::json(200, fresh_quote_body("42")),
        StubResponse::json(200, upload_success_body(&uri_a)),
        StubResponse::json(200, upload_success_body(&uri_b)),
        StubResponse::json(202, publish_success_body()),
    ]));
    let (client, ptr) = client_with("http://test/api/v1", Some(&bearer_key()), transport);
    let submission = client
        .poe()
        .submit_passphrase_sealed(&SubmitPassphraseSealedInput::new(&prepared))
        .unwrap();

    // The quote (first request) carried the placeholder-measured record size.
    let quote_body: serde_json::Value =
        serde_json::from_str(mock(ptr).first().body.as_json()).unwrap();
    let quoted_record_bytes = quote_body["record_bytes"].as_u64().unwrap();
    // The publish (last request) carried the real record over the real URIs.
    let publish_body: serde_json::Value =
        serde_json::from_str(mock(ptr).nth(3).body.as_json()).unwrap();
    let published = hex::decode(publish_body["record"].as_str().unwrap()).unwrap();

    // Measured == actual: the exact-size quote is exact, not merely a bound.
    assert_eq!(quoted_record_bytes, published.len() as u64);
    assert_eq!(published, submission.record_bytes);
}
