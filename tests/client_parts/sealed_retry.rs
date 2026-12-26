// Retrying a sealed submit without paying twice: the retry publishes the
// record that already exists, a session passed in is handed back by every
// failure that comes before its upload, and the price cap counts what storage
// was charged. Assertions target the requests a retry does and does not make,
// the bytes it publishes, and what an error holds.

use cardanowall::client::{
    price_after_storing, price_while_storing, FileToStore, PublishError,
    PublishPassphraseSealedInput, SealedUploadSession, StoredForPublish, StoringForPublish,
    SubmitSealedError,
};

const RETRY_GW: &str = "http://test/api/v1";
const SUPERSEDES: &str = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";
const LIVE: &str = "2100-01-01T00:00:00Z";
const EXPIRED: &str = "2000-01-01T00:00:00Z";

/// A client over a gateway that gives these answers in order.
fn gateway(answers: Vec<StubResponse>) -> (Label309Client, Arc<MockTransport>) {
    client_with(RETRY_GW, Some(&bearer_key()), MockTransport::new(answers))
}

/// The `n`-th of a few distinct Arweave URIs.
fn ar_uri(n: usize) -> String {
    format!(
        "ar://{}",
        ["A", "B", "C", "D", "E", "F", "G", "H"][n].repeat(43)
    )
}

/// A signer that counts what it is asked to sign, like a key that wants a
/// touch each time.
struct CountingSigner {
    inner: InMemorySigner,
    signed: std::cell::Cell<usize>,
}

impl CountingSigner {
    fn new() -> Self {
        Self {
            inner: InMemorySigner::from_seed([0x42; 32]),
            signed: std::cell::Cell::new(0),
        }
    }
}

impl Signer for CountingSigner {
    fn signer_pubkey(&self) -> Vec<u8> {
        self.inner.signer_pubkey()
    }
    fn sign(&self, sig_structure_bytes: &[u8]) -> Result<Vec<u8>, SignerError> {
        self.signed.set(self.signed.get() + 1);
        self.inner.sign(sig_structure_bytes)
    }
}

/// The answers of a gateway that stores `uploads` files and then fails the
/// publish.
fn stores_then_fails_the_publish(uploads: usize) -> Vec<StubResponse> {
    let mut answers = vec![StubResponse::json(200, fresh_quote_body("42"))];
    answers.extend((0..uploads).map(|n| StubResponse::stored_upload(&ar_uri(n))));
    answers.push(unavailable());
    answers
}

fn quote_then_publish() -> Vec<StubResponse> {
    vec![
        StubResponse::json(200, fresh_quote_body("42")),
        StubResponse::json(202, publish_success_body()),
    ]
}

// ---------------------------------------------------------------------------
// A retry publishes the record that already exists
// ---------------------------------------------------------------------------

#[test]
fn a_two_phase_retry_with_what_the_error_holds_sends_the_same_bytes_and_signs_nothing() {
    let prepared = deterministic_prepared(&[b"signed once"], 1);
    let signer = CountingSigner::new();
    let mut input = SubmitSealedInput::new(&prepared)
        .with_signer(&signer)
        .with_supersedes(SUPERSEDES)
        .with_max_usd_micros(42);

    let (client, first) = gateway(stores_then_fails_the_publish(1));
    let error = client.poe().submit_sealed(&input).unwrap_err();
    let first_record = published_record(&first.nth(2));
    assert_eq!(error.record_bytes.as_deref(), Some(first_record.as_slice()));

    // The same input plus the three things the error holds.
    input.uploaded = error.uploads;
    input.upload_session = error.upload_session;
    input.record_bytes = error.record_bytes;
    let (client, second) = gateway(quote_then_publish());
    let submission = client.poe().submit_sealed(&input).unwrap();

    assert_eq!(
        second.calls(RETRY_GW),
        ["POST /poe/quote", "POST /poe/publish"]
    );
    assert_eq!(published_record(&second.nth(1)), first_record);
    assert_eq!(submission.record_bytes, first_record);
    assert_eq!(signer.signed.get(), 1);
    // The quote is for the bytes that exist, not for an estimate of them.
    let quoted: serde_json::Value = serde_json::from_str(second.nth(0).body.as_json()).unwrap();
    assert_eq!(
        quoted["record_bytes"].as_u64(),
        Some(first_record.len() as u64)
    );
}

#[test]
fn a_one_shot_retry_with_the_error_seals_nothing_stores_nothing_and_sends_the_same_bytes() {
    let signer = CountingSigner::new();
    let mut input = PublishSealedInput::new(
        vec![SealPrepareItem::new(b"sealed once, signed once")],
        x25519_recipients(1),
    )
    .with_kem(SealedKemChoice::X25519)
    .with_signer(&signer)
    .with_supersedes(SUPERSEDES)
    .with_max_usd_micros(42);

    let (client, first) = gateway(stores_then_fails_the_publish(1));
    let error = client.poe().publish_sealed(&input).unwrap_err();
    let first_record = published_record(&first.nth(2));
    let stored = error.uploads.clone();

    input.retry = Some(error);
    let (client, second) = gateway(quote_then_publish());
    let submission = client.poe().publish_sealed(&input).unwrap();

    assert_eq!(
        second.calls(RETRY_GW),
        ["POST /poe/quote", "POST /poe/publish"]
    );
    assert_eq!(published_record(&second.nth(1)), first_record);
    assert_eq!(submission.uploads, stored);
    assert_eq!(signer.signed.get(), 1);
}

#[test]
fn a_one_shot_retry_before_a_record_exists_goes_on_with_the_same_seal_signer_and_supersedes() {
    let signer = CountingSigner::new();
    let mut input = PublishSealedInput::new(
        vec![
            SealPrepareItem::new(b"first"),
            SealPrepareItem::new(b"second"),
        ],
        x25519_recipients(1),
    )
    .with_kem(SealedKemChoice::X25519)
    .with_signer(&signer)
    .with_supersedes(SUPERSEDES);

    // The second upload of the first call is refused for good.
    let (client, first) = gateway(vec![
        StubResponse::json(200, fresh_quote_body("42")),
        StubResponse::stored_upload(&ar_uri(0)),
        refused("content-rejected"),
    ]);
    let error = client.poe().publish_sealed(&input).unwrap_err();
    assert!(error.record_bytes.is_none());
    let sealed = error
        .prepared
        .as_ref()
        .and_then(|seal| seal.as_recipient())
        .expect("the seal the first call made")
        .clone();

    input.retry = Some(error);
    let (client, second) = gateway(vec![
        StubResponse::json(200, fresh_quote_body("42")),
        StubResponse::stored_upload(&ar_uri(1)),
        StubResponse::json(202, publish_success_body()),
    ]);
    let submission = client.poe().publish_sealed(&input).unwrap();

    // Only the item that was not stored goes up, and it is the ciphertext of
    // the first call's seal, not of a new one.
    assert_eq!(
        second.calls(RETRY_GW),
        ["POST /poe/quote", "POST /poe/uploads", "POST /poe/publish"]
    );
    assert_eq!(
        uploaded_file_bytes(&first.nth(1)),
        sealed.items()[0].ciphertext()
    );
    assert_eq!(
        uploaded_file_bytes(&second.nth(1)),
        sealed.items()[1].ciphertext()
    );
    let record = match validate_poe_record(&submission.record_bytes, &ValidatorOptions::default()) {
        cardanowall::poe_standard::ValidateResult::Ok { record, .. } => *record,
        other => panic!("the published record does not validate: {other:?}"),
    };
    assert_eq!(
        record.supersedes.map(hex::encode).as_deref(),
        Some(SUPERSEDES)
    );
    assert_eq!(record.sigs.map(|sigs| sigs.len()), Some(1));
    assert_eq!(signer.signed.get(), 1);
}

#[test]
fn the_passphrase_one_shot_retries_the_same_way() {
    let mut input = PublishPassphraseSealedInput::new(
        vec![SealPrepareItem::new(b"shared secret")],
        "correct horse battery",
    );

    let (client, _) = gateway(stores_then_fails_the_publish(1));
    let error = client.poe().publish_passphrase_sealed(&input).unwrap_err();
    let record = error
        .record_bytes
        .clone()
        .expect("the record that was sent");

    input.retry = Some(error);
    let (client, second) = gateway(quote_then_publish());
    client.poe().publish_passphrase_sealed(&input).unwrap();

    assert_eq!(
        second.calls(RETRY_GW),
        ["POST /poe/quote", "POST /poe/publish"]
    );
    assert_eq!(published_record(&second.nth(1)), record);
}

#[test]
fn record_bytes_without_a_receipt_for_every_item_are_not_published() {
    let prepared = deterministic_prepared(&[b"first", b"second"], 1);
    let (client, _) = gateway(stores_then_fails_the_publish(2));
    let first = client
        .poe()
        .submit_sealed(&SubmitSealedInput::new(&prepared))
        .unwrap_err();
    let record = first
        .record_bytes
        .clone()
        .expect("the record that was sent");

    let (client, mock) = gateway(vec![]);
    let error = client
        .poe()
        .submit_sealed(
            &SubmitSealedInput::new(&prepared)
                .with_uploaded(vec![first.uploads[0].clone()])
                .with_record_bytes(record.clone()),
        )
        .unwrap_err();

    assert!(matches!(
        error.source,
        PublishHelperError::InvalidUploadReceipt { .. }
    ));
    assert_eq!(mock.call_count(), 0);
    // Nothing the caller passed in is lost with the refusal.
    assert_eq!(error.uploads, [first.uploads[0].clone()]);
    assert_eq!(error.record_bytes, Some(record));
}

#[test]
fn an_error_of_the_other_kind_of_seal_is_refused_with_everything_it_held() {
    let (client, _) = gateway(stores_then_fails_the_publish(1));
    let passphrase_error = client
        .poe()
        .publish_passphrase_sealed(&PublishPassphraseSealedInput::new(
            vec![SealPrepareItem::new(b"x")],
            "a b c d",
        ))
        .unwrap_err();
    let prepared = passphrase_error.prepared.clone();
    let uploads = passphrase_error.uploads.clone();
    let record = passphrase_error.record_bytes.clone();
    assert!(prepared.is_some() && uploads.len() == 1 && record.is_some());

    let (client, mock) = gateway(vec![]);
    let error = client
        .poe()
        .publish_sealed(
            &PublishSealedInput::new(vec![SealPrepareItem::new(b"x")], x25519_recipients(1))
                .with_retry(passphrase_error),
        )
        .unwrap_err();

    assert_eq!(mock.call_count(), 0);
    assert!(matches!(
        error.source,
        PublishHelperError::Validation(PublishError::InvalidRetry)
    ));
    assert_eq!(error.prepared, prepared);
    assert_eq!(error.uploads, uploads);
    assert_eq!(error.record_bytes, record);
}

// ---------------------------------------------------------------------------
// A session passed in survives a failure that comes before its upload
// ---------------------------------------------------------------------------

/// A seal of one item whose upload an earlier attempt left unfinished.
fn seal_with_a_waiting_session() -> (PreparedSeal, SealedUploadSession) {
    let prepared = deterministic_prepared(&[b"chunks already on the gateway"], 1);
    let session = session_of(&prepared, 0);
    (prepared, session)
}

/// The failure of a submit that must not reach the gateway.
fn failure_before_any_request(input: &SubmitSealedInput<'_>) -> Box<SubmitSealedError> {
    let (client, mock) = gateway(vec![]);
    let error = client.poe().submit_sealed(input).unwrap_err();
    assert_eq!(mock.call_count(), 0);
    error
}

/// A signer whose key is not an Ed25519 public key.
struct ShortKeySigner;

impl Signer for ShortKeySigner {
    fn signer_pubkey(&self) -> Vec<u8> {
        vec![0; 3]
    }
    fn sign(&self, _sig_structure_bytes: &[u8]) -> Result<Vec<u8>, SignerError> {
        Err(SignerError("never asked".to_string()))
    }
}

#[test]
fn a_session_passed_in_comes_back_from_a_fault_in_the_rest_of_the_input() {
    let (prepared, session) = seal_with_a_waiting_session();
    let input = || SubmitSealedInput::new(&prepared).with_upload_session(session.clone());

    let malformed_supersedes = failure_before_any_request(&input().with_supersedes("not-hex"));
    assert_eq!(malformed_supersedes.upload_session.as_ref(), Some(&session));

    // The price the user was shown is the cap, and it is not a number.
    let shown = quote_response("shown", "1.5", LIVE);
    let malformed_cap = failure_before_any_request(&input().with_quote(&shown));
    assert_eq!(malformed_cap.upload_session.as_ref(), Some(&session));

    let wrong_signer = failure_before_any_request(&input().with_signer(&ShortKeySigner));
    assert_eq!(wrong_signer.upload_session.as_ref(), Some(&session));

    let receipt_of_another_seal = UploadReceipt {
        item_id: "ff".repeat(32),
        uri: ar_uri(7),
        ciphertext_sha256: [0; 32],
        bytes: 1,
        charged_usd_micros: None,
    };
    let foreign_receipt =
        failure_before_any_request(&input().with_uploaded(vec![receipt_of_another_seal]));
    assert_eq!(foreign_receipt.upload_session.as_ref(), Some(&session));
}

#[test]
fn a_session_passed_in_comes_back_when_the_quote_cannot_be_had_or_is_over_the_cap() {
    let (prepared, session) = seal_with_a_waiting_session();
    let input = || SubmitSealedInput::new(&prepared).with_upload_session(session.clone());

    let (client, mock) = gateway(vec![unavailable()]);
    let error = client.poe().submit_sealed(&input()).unwrap_err();
    assert_eq!(error.upload_session.as_ref(), Some(&session));
    assert_eq!(mock.calls(RETRY_GW), ["POST /poe/quote"]);

    let (client, mock) = gateway(vec![StubResponse::json(200, fresh_quote_body("42"))]);
    let error = client
        .poe()
        .submit_sealed(&input().with_max_usd_micros(41))
        .unwrap_err();
    assert!(matches!(
        error.source,
        PublishHelperError::MaxUsdExceeded { .. }
    ));
    assert_eq!(error.upload_session.as_ref(), Some(&session));
    assert_eq!(mock.calls(RETRY_GW), ["POST /poe/quote"]);
}

#[test]
fn a_session_passed_in_comes_back_when_the_upload_of_an_earlier_item_fails() {
    let prepared = deterministic_prepared(&[b"first", b"second, half uploaded"], 1);
    let session = session_of(&prepared, 1);
    let (client, _) = gateway(vec![
        StubResponse::json(200, fresh_quote_body("42")),
        refused("content-rejected"),
    ]);

    let error = client
        .poe()
        .submit_sealed(&SubmitSealedInput::new(&prepared).with_upload_session(session.clone()))
        .unwrap_err();

    assert!(matches!(error.source, PublishHelperError::PartialUpload(_)));
    assert_eq!(error.upload_session, Some(session));
}

#[test]
fn a_session_passed_in_is_not_handed_back_once_its_item_is_stored() {
    let (prepared, session) = seal_with_a_waiting_session();
    let item = &prepared.items()[0];
    let stored_at = ar_uri(6);
    let (client, mock) = gateway(vec![
        StubResponse::json(200, fresh_quote_body("42")),
        sealed_session_status(
            "completed",
            item.item_id(),
            item.ciphertext().len(),
            &[],
            Some(&stored_at),
        ),
        completed(&stored_at, item.ciphertext()),
        unavailable(),
    ]);

    let error = client
        .poe()
        .submit_sealed(&SubmitSealedInput::new(&prepared).with_upload_session(session))
        .unwrap_err();

    assert_eq!(
        mock.calls(RETRY_GW),
        [
            "POST /poe/quote".to_string(),
            format!("GET {}", sealed_session_path("")),
            format!("POST {}", sealed_session_path("/complete")),
            "POST /poe/publish".to_string(),
        ]
    );
    // The receipt also names what storing it was charged.
    let stored: Vec<(&str, Option<u64>)> = error
        .uploads
        .iter()
        .map(|receipt| (receipt.uri.as_str(), receipt.charged_usd_micros))
        .collect();
    assert_eq!(stored, [(stored_at.as_str(), Some(4242))]);
    assert!(error.upload_session.is_none());
}

// ---------------------------------------------------------------------------
// The price cap once the files are stored
// ---------------------------------------------------------------------------

const PRICE_CAP_VECTORS: &str = include_str!("../fixtures/client/price-cap.json");

fn price_cap_vectors() -> Vec<serde_json::Value> {
    let document: serde_json::Value = serde_json::from_str(PRICE_CAP_VECTORS).unwrap();
    document["vectors"].as_array().unwrap().clone()
}

/// A quote answer with the amount and, where the vector has them, the parts
/// of a vector's quote.
fn quote_of(vector_quote: &serde_json::Value, expires_at: &str) -> serde_json::Value {
    let mut answer = quote_body_with(QUOTE_ID, "", expires_at);
    for (member, value) in vector_quote.as_object().unwrap() {
        answer[member] = value.clone();
    }
    answer
}

fn quote_with_parts(
    amount: &str,
    network: &str,
    storage: &str,
    service: &str,
) -> serde_json::Value {
    serde_json::json!({
        "amount": amount,
        "breakdown": {
            "network_usd_micros": network,
            "storage_usd_micros": storage,
            "service_usd_micros": service,
        },
    })
}

/// What each stored file was charged in a vector, or `None` where its answer
/// named no charge.
fn charges_of(vector: &serde_json::Value) -> Vec<Option<u64>> {
    vector["charged"]
        .as_array()
        .unwrap()
        .iter()
        .map(serde_json::Value::as_u64)
        .collect()
}

/// The answers of a gateway that plays one vector: the first quote, an upload
/// answer per file with the charge the vector names, a second quote when the
/// first is to be found expired after the uploads, and the publish.
fn playing(vector: &serde_json::Value) -> Vec<StubResponse> {
    let refreshed = &vector["quote_to_consume"];
    let first_expires = if refreshed.is_null() { LIVE } else { EXPIRED };
    let mut answers = vec![StubResponse::json(
        200,
        quote_of(&vector["quote_before"], first_expires),
    )];
    for (n, charge) in charges_of(vector).into_iter().enumerate() {
        answers.push(StubResponse::stored_upload_charged(&ar_uri(n), charge));
    }
    if !refreshed.is_null() {
        answers.push(StubResponse::json(200, quote_of(refreshed, LIVE)));
    }
    answers.push(StubResponse::json(202, publish_success_body()));
    answers
}

/// A seal of `files` small items.
fn seal_of(files: usize) -> PreparedSeal {
    let contents: Vec<Vec<u8>> = (0..files)
        .map(|n| format!("file {n}").into_bytes())
        .collect();
    let plaintexts: Vec<&[u8]> = contents.iter().map(Vec::as_slice).collect();
    deterministic_prepared(&plaintexts, 1)
}

/// The price a refused submit was held to.
fn refused_price(error: &SubmitSealedError) -> &str {
    match &error.source {
        PublishHelperError::MaxUsdExceeded {
            quoted_usd_micros, ..
        } => quoted_usd_micros,
        other => panic!("expected the price-cap error, got {other:?}"),
    }
}

#[test]
fn the_price_cap_vectors_hold_for_a_sealed_submit() {
    for vector in price_cap_vectors() {
        let name = vector["name"].as_str().unwrap();
        let files = charges_of(&vector).len();
        let cap: u64 = vector["max_usd_micros"].as_str().unwrap().parse().unwrap();
        let prepared = seal_of(files);
        let (client, mock) = gateway(playing(&vector));

        let outcome = client
            .poe()
            .submit_sealed(&SubmitSealedInput::new(&prepared).with_max_usd_micros(cap));

        let mut expected = vec!["POST /poe/quote"];
        expected.extend(std::iter::repeat_n("POST /poe/uploads", files));
        if !vector["quote_to_consume"].is_null() {
            expected.push("POST /poe/quote");
        }
        if vector["publishes"].as_bool().unwrap() {
            expected.push("POST /poe/publish");
            assert!(outcome.is_ok(), "{name}: {:?}", outcome.err());
        } else {
            let error = outcome.expect_err(name);
            assert_eq!(
                refused_price(&error),
                vector["price"].as_str().unwrap(),
                "{name}"
            );
            // What was stored is paid for, so its receipts come back with the
            // refusal.
            assert_eq!(error.uploads.len(), files, "{name}");
        }
        assert_eq!(mock.calls(RETRY_GW), expected, "{name}");
    }
}

#[test]
fn the_next_upload_starts_only_while_the_cap_leaves_room() {
    let document: serde_json::Value = serde_json::from_str(PRICE_CAP_VECTORS).unwrap();
    for vector in document["while_storing"].as_array().unwrap() {
        let name = vector["name"].as_str().unwrap();
        let cap: u64 = vector["max_usd_micros"].as_str().unwrap().parse().unwrap();
        let price = vector["price"].as_str().unwrap();
        let files = vector["files"].as_array().unwrap();
        // Files that are sealed to exactly the sizes the vector names.
        let sealed = |sizes: &[usize]| {
            let contents: Vec<Vec<u8>> = (1u8..)
                .zip(sizes)
                .map(|(byte, size)| vec![byte; *size])
                .collect();
            let plaintexts: Vec<&[u8]> = contents.iter().map(Vec::as_slice).collect();
            deterministic_prepared(&plaintexts, 1)
        };
        let overhead = sealed(&[1]).items()[0].ciphertext().len() - 1;
        let sizes: Vec<usize> = files
            .iter()
            .map(|file| file["bytes"].as_u64().unwrap() as usize)
            .collect();
        let contents: Vec<usize> = sizes.iter().map(|size| size - overhead).collect();
        let prepared = sealed(&contents);
        let uploaded: Vec<UploadReceipt> = files
            .iter()
            .enumerate()
            .filter(|(_, file)| file.get("charged").is_some())
            .map(|(n, file)| {
                let item = &prepared.items()[n];
                UploadReceipt {
                    item_id: item.item_id().to_string(),
                    uri: ar_uri(n),
                    ciphertext_sha256: cardanowall::hash::sha256(item.ciphertext()),
                    bytes: item.ciphertext().len() as u64,
                    charged_usd_micros: file["charged"].as_u64(),
                }
            })
            .collect();
        // The next upload is refused for a reason of its own, when it is sent.
        let (client, mock) = gateway(vec![
            StubResponse::json(200, quote_of(&vector["quote"], LIVE)),
            problem(401, "unauthorized"),
        ]);

        let error = client
            .poe()
            .submit_sealed(
                &SubmitSealedInput::new(&prepared)
                    .with_uploaded(uploaded.clone())
                    .with_max_usd_micros(cap),
            )
            .expect_err(name);

        if vector["goes_on"].as_bool().unwrap() {
            assert_eq!(
                mock.calls(RETRY_GW),
                ["POST /poe/quote", "POST /poe/uploads"],
                "{name}"
            );
        } else {
            assert_eq!(refused_price(&error), price, "{name}");
            assert_eq!(mock.calls(RETRY_GW), ["POST /poe/quote"], "{name}");
        }
        assert_eq!(error.uploads, uploaded, "{name}");

        let files: Vec<FileToStore> = files
            .iter()
            .map(|file| FileToStore {
                bytes: file["bytes"].as_u64().unwrap(),
                charged_usd_micros: file["charged"].as_u64(),
            })
            .collect();
        let quote = serde_json::from_value(quote_of(&vector["quote"], LIVE)).unwrap();
        let storing = StoringForPublish {
            quote: &quote,
            files: &files,
        };
        assert_eq!(
            price_while_storing(&storing).unwrap().to_string(),
            price,
            "{name}"
        );
    }
}

#[test]
fn a_first_file_that_cost_more_than_forecast_leaves_no_room_for_the_second() {
    // 80 for storing both and 20 for the publish. The first alone costs 70, so
    // 40 for the second and 20 for the publish do not fit under 100 any more.
    let prepared = seal_of(2);
    let (client, mock) = gateway(vec![
        StubResponse::json(
            200,
            quote_of(&quote_with_parts("100", "10", "80", "10"), LIVE),
        ),
        StubResponse::stored_upload_charged(&ar_uri(0), Some(70)),
    ]);

    let error = client
        .poe()
        .submit_sealed(&SubmitSealedInput::new(&prepared).with_max_usd_micros(100))
        .unwrap_err();

    assert_eq!(refused_price(&error), "130");
    assert_eq!(error.uploads[0].charged_usd_micros, Some(70));
    assert_eq!(
        mock.calls(RETRY_GW),
        ["POST /poe/quote", "POST /poe/uploads"]
    );
}

#[test]
fn an_answer_that_is_no_receipt_stops_the_submit() {
    let prepared = seal_of(2);
    let item = &prepared.items()[0];
    let stored = |uri: &str, bytes: usize| {
        StubResponse::json(
            200,
            serde_json::json!({ "uploads": [{
                "idx": 0, "ok": true, "uri": uri, "sha256": item.item_id(), "bytes": bytes,
            }] }),
        )
    };
    let length = item.ciphertext().len();
    for (name, answer) in [
        (
            "not on Arweave",
            stored("https://files.example/abc", length),
        ),
        ("too short an identifier", stored("ar://abc", length)),
        ("another length", stored(&ar_uri(0), 1)),
    ] {
        let (client, mock) = gateway(vec![
            StubResponse::json(200, fresh_quote_body("42")),
            answer,
        ]);
        let told = std::cell::Cell::new(0);
        let count = |_: &UploadReceipt| {
            told.set(told.get() + 1);
            Ok(())
        };

        let error = client
            .poe()
            .submit_sealed(&SubmitSealedInput::new(&prepared).with_on_uploaded(&count))
            .expect_err(name);

        assert!(
            matches!(
                &error.source,
                PublishHelperError::Upload(upload)
                    if matches!(upload.kind, ResumableUploadErrorKind::InvalidReceipt(_))
            ),
            "{name}: {error:?}"
        );
        assert!(error.uploads.is_empty(), "{name}");
        assert_eq!(told.get(), 0, "{name}");
        assert_eq!(
            mock.calls(RETRY_GW),
            ["POST /poe/quote", "POST /poe/uploads"],
            "{name}"
        );
    }
}

/// A process killed in the middle of a long upload can go on from the session
/// it was told, and a session it could not record gets no bytes.
#[test]
fn the_session_of_a_chunked_upload_is_told_before_the_first_chunk() {
    let content = vec![0u8; DEFAULT_RESUMABLE_THRESHOLD_BYTES as usize + 1];
    let prepared = deterministic_prepared(&[&content], 1);
    let item = &prepared.items()[0];
    let bytes = item.ciphertext().len();
    let answers = || {
        vec![
            StubResponse::json(200, fresh_quote_body("42")),
            StubResponse::json(
                201,
                serde_json::json!({
                    "session_id": "sess-1", "chunk_bytes": bytes, "chunk_count": 1, "received": [],
                }),
            ),
            StubResponse::json(
                200,
                serde_json::json!({ "index": 0, "received": [0], "remaining": 0, "complete": true }),
            ),
            StubResponse::json(
                200,
                serde_json::json!({
                    "ok": true, "uri": ar_uri(0), "sha256": item.item_id(), "bytes": bytes,
                    "charged_usd_micros": 7,
                }),
            ),
            StubResponse::json(202, publish_success_body()),
        ]
    };
    let the_session = SealedUploadSession {
        item_id: item.item_id().to_string(),
        session_id: "sess-1".to_string(),
    };

    let (client, mock) = gateway(answers());
    let told = std::cell::RefCell::new(Vec::new());
    let record = |session: &SealedUploadSession| {
        told.borrow_mut().push((session.clone(), mock.call_count()));
        Ok(())
    };
    let submission = client
        .poe()
        .submit_sealed(&SubmitSealedInput::new(&prepared).with_on_upload_session(&record))
        .unwrap();
    assert_eq!(submission.uris, [ar_uri(0)]);
    assert_eq!(*told.borrow(), [(the_session.clone(), 2)]);
    assert_eq!(mock.call_count(), 5);

    let (client, mock) = gateway(answers());
    let not_recorded = |_: &SealedUploadSession| Err("the disk is full".into());
    let error = client
        .poe()
        .submit_sealed(&SubmitSealedInput::new(&prepared).with_on_upload_session(&not_recorded))
        .unwrap_err();
    assert_eq!(error.upload_session, Some(the_session));
    assert_eq!(
        mock.calls(RETRY_GW),
        ["POST /poe/quote", "POST /poe/uploads/sessions"]
    );
    let PublishHelperError::Upload(upload) = &error.source else {
        panic!("expected the interrupted upload, got {error:?}");
    };
    assert!(matches!(
        &upload.kind,
        ResumableUploadErrorKind::Interrupted(cause)
            if matches!(&**cause, ResumableUploadErrorKind::SessionCallback(_))
    ));
}

#[test]
fn price_after_storing_says_the_same_to_a_caller_who_stores_content_himself() {
    for vector in price_cap_vectors() {
        let name = vector["name"].as_str().unwrap();
        let quote = |from: &serde_json::Value| -> cardanowall::client::QuoteResponse {
            serde_json::from_value(quote_of(from, LIVE)).unwrap()
        };
        let uploaded_under = quote(&vector["quote_before"]);
        let refreshed = &vector["quote_to_consume"];
        let to_consume = if refreshed.is_null() {
            uploaded_under.clone()
        } else {
            quote(refreshed)
        };

        let price = price_after_storing(&StoredForPublish {
            uploaded_under: &uploaded_under,
            to_consume: &to_consume,
            charges: &charges_of(&vector),
        })
        .expect(name);

        assert_eq!(
            price.to_string(),
            vector["price"].as_str().unwrap(),
            "{name}"
        );
    }
}

/// The parts of a quote are named in micro-USD whatever its currency says, so
/// a check of the total alone would let the second quote through.
#[test]
fn a_quote_in_another_currency_cannot_be_held_against_the_cap() {
    let in_usd = quote_with_parts("42", "10", "30", "2");
    let mut in_eur = in_usd.clone();
    in_eur["currency"] = "EUR".into();

    for (before, to_consume, stored) in [
        (&in_eur, &serde_json::Value::Null, 0),
        (&in_usd, &in_eur, 1),
    ] {
        let prepared = seal_of(1);
        let (client, mock) = gateway(playing(&serde_json::json!({
            "quote_before": before,
            "quote_to_consume": to_consume,
            "charged": [30],
        })));

        let error = client
            .poe()
            .submit_sealed(&SubmitSealedInput::new(&prepared).with_max_usd_micros(1_000_000))
            .unwrap_err();

        assert!(
            matches!(
                error.source,
                PublishHelperError::Validation(PublishError::InvalidQuoteAmount)
            ),
            "{:?}",
            error.source
        );
        assert_eq!(error.uploads.len(), stored);
        assert!(!mock
            .calls(RETRY_GW)
            .iter()
            .any(|call| call == "POST /poe/publish"));

        let quote = |from: &serde_json::Value| -> cardanowall::client::QuoteResponse {
            serde_json::from_value(quote_of(from, LIVE)).unwrap()
        };
        assert!(matches!(
            price_after_storing(&StoredForPublish {
                uploaded_under: &quote(before),
                to_consume: &quote(if to_consume.is_null() {
                    before
                } else {
                    to_consume
                }),
                charges: &[Some(30)],
            }),
            Err(PublishError::InvalidQuoteAmount)
        ));
    }
}

#[test]
fn a_quote_in_another_currency_that_was_shown_is_no_cap_and_nothing_is_asked() {
    let prepared = seal_of(1);
    let mut in_eur = quote_with_parts("42", "10", "30", "2");
    in_eur["currency"] = "EUR".into();
    let shown = serde_json::from_value(quote_of(&in_eur, LIVE)).unwrap();
    let (client, mock) = gateway(vec![]);

    let error = client
        .poe()
        .submit_sealed(&SubmitSealedInput::new(&prepared).with_quote(&shown))
        .unwrap_err();

    assert!(matches!(
        error.source,
        PublishHelperError::Validation(PublishError::InvalidQuoteAmount)
    ));
    assert_eq!(mock.call_count(), 0);
}

#[test]
fn the_charge_on_a_receipt_of_an_earlier_attempt_counts_against_the_cap() {
    let prepared = seal_of(1);
    let (client, _) = gateway(vec![
        StubResponse::json(
            200,
            quote_of(&quote_with_parts("150", "30", "100", "20"), LIVE),
        ),
        StubResponse::stored_upload_charged(&ar_uri(0), Some(90)),
        StubResponse::json(202, publish_success_body()),
    ]);
    let stored = client
        .poe()
        .submit_sealed(&SubmitSealedInput::new(&prepared).with_max_usd_micros(150))
        .unwrap();
    assert_eq!(stored.uploads[0].charged_usd_micros, Some(90));

    // Storage got dearer since. The retry has nothing left to store, so the
    // total of its quote is not what it will spend: 90 was charged, and the
    // publish adds 55.
    let later = || {
        vec![
            StubResponse::json(
                200,
                quote_of(&quote_with_parts("175", "35", "120", "20"), LIVE),
            ),
            StubResponse::json(202, publish_success_body()),
        ]
    };
    let retry = |cap: u64| {
        SubmitSealedInput::new(&prepared)
            .with_uploaded(stored.uploads.clone())
            .with_max_usd_micros(cap)
    };

    let (client, mock) = gateway(later());
    client.poe().submit_sealed(&retry(145)).unwrap();
    assert_eq!(
        mock.calls(RETRY_GW),
        ["POST /poe/quote", "POST /poe/publish"]
    );

    let (client, mock) = gateway(later());
    let refused = client.poe().submit_sealed(&retry(144)).unwrap_err();
    assert_eq!(refused_price(&refused), "145");
    assert_eq!(mock.calls(RETRY_GW), ["POST /poe/quote"]);
}

#[test]
fn no_more_is_stored_once_the_earlier_charges_and_the_publish_are_above_the_cap() {
    let prepared = seal_of(2);
    let item = &prepared.items()[0];
    let uploaded = vec![UploadReceipt {
        item_id: item.item_id().to_string(),
        uri: ar_uri(0),
        ciphertext_sha256: cardanowall::hash::sha256(item.ciphertext()),
        bytes: item.ciphertext().len() as u64,
        charged_usd_micros: Some(90),
    }];
    // The new quote is within the cap, but 90 is spent and the publish adds 80.
    let (client, mock) = gateway(vec![StubResponse::json(
        200,
        quote_of(&quote_with_parts("150", "60", "70", "20"), LIVE),
    )]);

    let refused = client
        .poe()
        .submit_sealed(
            &SubmitSealedInput::new(&prepared)
                .with_uploaded(uploaded)
                .with_max_usd_micros(150),
        )
        .unwrap_err();

    // The second file is forecast at a little less than half of the 70 for
    // both.
    let second = prepared.items()[1].ciphertext().len();
    let forecast = 70 * second / (item.ciphertext().len() + second);
    assert_eq!(refused_price(&refused), (90 + forecast + 80).to_string());
    assert_eq!(refused.uploads.len(), 1);
    assert_eq!(mock.calls(RETRY_GW), ["POST /poe/quote"]);
}

#[test]
fn publish_merkle_holds_what_storage_was_charged_to_the_cap() {
    let leaves: Vec<MerkleLeaf> = (0..2u8)
        .map(|i| MerkleLeaf::Bytes(cardanowall::hash::sha256(&[i]).to_vec()))
        .collect();
    let stored_for = |charged: u64| {
        vec![
            StubResponse::json(
                200,
                quote_of(&quote_with_parts("150", "30", "100", "20"), LIVE),
            ),
            StubResponse::stored_upload_charged(&ar_uri(0), Some(charged)),
            StubResponse::json(202, publish_success_body()),
        ]
    };
    let input = || PublishMerkleInput::new(leaves.clone()).with_max_usd_micros(150);

    // Storage was charged as quoted: 100, and the publish adds 50.
    let (client, mock) = gateway(stored_for(100));
    client.poe().publish_merkle(&input()).unwrap();
    assert_eq!(
        mock.calls(RETRY_GW),
        ["POST /poe/quote", "POST /poe/uploads", "POST /poe/publish"]
    );

    // One more for storage and the publish would go over the cap.
    let (client, mock) = gateway(stored_for(101));
    let refused = client.poe().publish_merkle(&input()).unwrap_err();
    assert!(matches!(
        refused,
        PublishHelperError::MaxUsdExceeded { ref quoted_usd_micros, max_usd_micros: 150 }
            if quoted_usd_micros == "151"
    ));
    assert_eq!(
        mock.calls(RETRY_GW),
        ["POST /poe/quote", "POST /poe/uploads"]
    );
}
