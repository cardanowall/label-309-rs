// What the client makes of a gateway's 2xx answers, driven by the response
// vectors every SDK of the standard runs: a usable answer is returned, an
// answer the client cannot rely on is a malformed-response error naming the
// status and the endpoint, and a publish that landed on a record which failed
// for good is not a success. The raw endpoints that spend money (`uploads`,
// `quote`, `publish`, `publish_batch`) are sent exactly once whatever comes
// back.

const RESPONSE_VECTORS: &str = include_str!("../fixtures/client/responses.json");
const VECTORS_GW: &str = "https://gw.example/api/v1";

fn response_vectors(group: &str) -> Vec<serde_json::Value> {
    let document: serde_json::Value = serde_json::from_str(RESPONSE_VECTORS).unwrap();
    document[group]
        .as_array()
        .unwrap_or_else(|| panic!("no vector group {group}"))
        .clone()
}

fn vector_name(vector: &serde_json::Value) -> &str {
    vector["name"].as_str().unwrap()
}

/// A client whose gateway answers the vector's body with the vector's status
/// (200 when it names none).
fn vector_client(vector: &serde_json::Value) -> (Label309Client, Arc<MockTransport>) {
    let status = vector["http_status"].as_u64().map_or(200, |s| s as u16);
    let body = vector["body"].as_str().unwrap().as_bytes().to_vec();
    client_with(
        VECTORS_GW,
        Some(&bearer_key()),
        MockTransport::single(StubResponse::raw(status, body)),
    )
}

/// Assert the error is the malformed-response error for `endpoint`, carrying
/// the status the gateway answered with.
fn assert_malformed(error: ClientError, vector: &serde_json::Value, endpoint: &str) {
    let name = vector_name(vector);
    match error {
        ClientError::Malformed(malformed) => {
            assert_eq!(
                u64::from(malformed.http_status),
                vector["http_status"].as_u64().unwrap_or(200),
                "{name}"
            );
            assert_eq!(malformed.endpoint, endpoint, "{name}");
        }
        other => panic!("{name}: expected a malformed-response error, got {other:?}"),
    }
}

fn one_file_upload() -> UploadsInput {
    UploadsInput {
        target: "arweave".to_string(),
        data: vec![b"hello".to_vec()],
        idempotency_key: None,
    }
}

fn any_quote_input() -> QuoteInput {
    QuoteInput {
        record_bytes: 120,
        recipient_count: 0,
        file_sizes: vec![],
    }
}

fn any_publish_input() -> PublishInput {
    PublishInput {
        record: vec![0xa1, 0x01, 0x01],
        quote_id: QUOTE_ID.to_string(),
        idempotency_key: None,
    }
}

#[test]
fn upload_answers_follow_the_vectors() {
    for vector in response_vectors("uploads") {
        let name = vector_name(&vector);
        let (client, mock) = vector_client(&vector);
        let outcome = client.poe().uploads(&one_file_upload());
        match vector["expect"].as_str().unwrap() {
            "ok" => match &outcome.unwrap().uploads[..] {
                // The raw endpoint hands the entry over as it came.
                [UploadEntry::Success { uri, bytes, .. }] => {
                    let body: serde_json::Value =
                        serde_json::from_str(vector["body"].as_str().unwrap()).unwrap();
                    assert_eq!(body["uploads"][0]["uri"], *uri, "{name}");
                    assert_eq!(body["uploads"][0]["bytes"], *bytes, "{name}");
                }
                other => panic!("{name}: expected one stored entry, got {other:?}"),
            },
            "failure" => match &outcome.unwrap().uploads[..] {
                [UploadEntry::Failure { error, .. }] => {
                    assert_eq!(error.code, "insufficient-funds", "{name}");
                }
                other => panic!("{name}: expected one refused entry, got {other:?}"),
            },
            // The raw endpoint hands the entry over as it is; following the
            // attempt is the upload helper's job.
            "accepted" => match &outcome.unwrap().uploads[..] {
                [UploadEntry::Accepted { attempt_id, .. }] => {
                    assert_eq!(attempt_id, "0198f0c4-7b1e-7000-8000-000000000001", "{name}");
                }
                other => panic!("{name}: expected one accepted entry, got {other:?}"),
            },
            "malformed" => assert_malformed(outcome.unwrap_err(), &vector, "/poe/uploads"),
            other => panic!("{name}: unknown expectation {other}"),
        }
        assert_eq!(mock.call_count(), 1, "{name}: sent once");
    }
}

#[test]
fn publish_answers_follow_the_vectors() {
    for vector in response_vectors("publish") {
        let name = vector_name(&vector);
        let (client, mock) = vector_client(&vector);
        let outcome = client.poe().publish(&any_publish_input());
        match vector["expect"].as_str().unwrap() {
            "ok" => {
                let published = outcome.unwrap();
                assert_eq!(published.id, "poe_01ARZ3NDEKTSV4RRFFQ69G5FAV", "{name}");
                assert_eq!(
                    published.dedup_hit,
                    vector["dedup_hit"].as_bool().unwrap(),
                    "{name}"
                );
            }
            // A publish that deduplicated onto a record which failed for good
            // is reported as that failure, with what the answer says of it.
            "failed" => match outcome.unwrap_err() {
                ClientError::PoeFailed(snapshot) => {
                    assert_eq!(snapshot.id, "poe_01ARZ3NDEKTSV4RRFFQ69G5FAV", "{name}");
                    assert_eq!(snapshot.status, Some(PoeStatus::Failed), "{name}");
                }
                other => panic!("{name}: expected the failed-record error, got {other:?}"),
            },
            "malformed" => assert_malformed(outcome.unwrap_err(), &vector, "/poe/publish"),
            other => panic!("{name}: unknown expectation {other}"),
        }
        assert_eq!(mock.call_count(), 1, "{name}: sent once");
    }
}

#[test]
fn quote_answers_follow_the_vectors() {
    for vector in response_vectors("quote") {
        let name = vector_name(&vector);
        let (client, _) = vector_client(&vector);
        let outcome = client.poe().quote(&any_quote_input());
        match vector["expect"].as_str().unwrap() {
            "ok" => {
                let quote = outcome.unwrap();
                assert_eq!(
                    quote.quote_id, "0198f0c4-7b1e-7000-8000-000000000001",
                    "{name}"
                );
                assert_eq!(quote.amount, "1000", "{name}");
            }
            "malformed" => assert_malformed(outcome.unwrap_err(), &vector, "/poe/quote"),
            other => panic!("{name}: unknown expectation {other}"),
        }
    }
}

#[test]
fn the_upload_helper_acts_on_the_answers_of_the_vectors() {
    let file = vec![1u8, 2, 3];
    for vector in response_vectors("uploads") {
        let name = vector_name(&vector);
        let status = vector["http_status"].as_u64().map_or(200, |s| s as u16);
        let body = vector["body"].as_str().unwrap().as_bytes().to_vec();
        let (client, mock) = client_with(
            VECTORS_GW,
            Some(&bearer_key()),
            MockTransport::new(vec![
                StubResponse::raw(status, body),
                attempt(
                    "committed",
                    &file,
                    serde_json::json!({ "uri": ar("followed"), "charged_usd_micros": 1 }),
                ),
            ]),
        );

        let outcome = client
            .poe()
            .upload_resumable(&resumable_input(file.clone()));

        let expected = vector["helper"]
            .as_str()
            .or_else(|| vector["expect"].as_str())
            .unwrap();
        match (expected, outcome) {
            ("ok", Ok(stored)) => assert!(stored.uri.starts_with("ar://"), "{name}"),
            ("accepted", Ok(stored)) => assert_eq!(stored.uri, ar("followed"), "{name}"),
            ("failure", Err(error)) => assert!(
                matches!(error.kind, ResumableUploadErrorKind::UploadRejected(_)),
                "{name}: {error:?}"
            ),
            // The file may be stored and paid for, so it is not sent again.
            ("invalid_receipt", Err(error)) => assert!(
                matches!(error.kind, ResumableUploadErrorKind::InvalidReceipt(_)),
                "{name}: {error:?}"
            ),
            ("malformed", Err(error)) => assert!(
                matches!(
                    error.kind,
                    ResumableUploadErrorKind::Http(ClientError::Malformed(_))
                ),
                "{name}: {error:?}"
            ),
            (_, outcome) => panic!("{name}: expected {expected}, got {outcome:?}"),
        }
        let requests = if expected == "accepted" { 2 } else { 1 };
        assert_eq!(mock.call_count(), requests, "{name}");
    }
}

/// The answers of a gateway with one session for `file`.
struct SessionScript {
    file: Vec<u8>,
    answers: Vec<StubResponse>,
}

impl SessionScript {
    fn new(file: Vec<u8>) -> Self {
        Self {
            file,
            answers: Vec::new(),
        }
    }

    fn digest(&self) -> String {
        sha256_hex(&self.file)
    }

    /// The answer to a new session, on a grid of its own or 16-byte chunks.
    fn opened(mut self, chunk_bytes: u64, chunk_count: u64) -> Self {
        self.answers.push(StubResponse::json(
            200,
            serde_json::json!({
                "session_id": "sess-grid",
                "chunk_bytes": chunk_bytes,
                "chunk_count": chunk_count,
                "received": [],
            }),
        ));
        self
    }

    /// The status of an open session, with the members of `says` over it.
    fn status(mut self, says: &serde_json::Value) -> Self {
        let mut status = serde_json::json!({
            "session_id": "sess-grid",
            "chunk_bytes": 16,
            "chunk_count": self.file.len().div_ceil(16),
            "received": [],
            "state": "open",
            "sha256": self.digest(),
            "total_bytes": self.file.len(),
        });
        for (member, value) in says.as_object().unwrap() {
            status[member] = value.clone();
        }
        self.answers.push(StubResponse::json(200, status));
        self
    }

    fn chunks(mut self, indices: &[u64]) -> Self {
        self.answers.extend(indices.iter().map(|index| {
            StubResponse::json(
                200,
                serde_json::json!({
                    "index": index, "received": [index], "remaining": 0, "complete": false,
                }),
            )
        }));
        self
    }

    fn incomplete(mut self) -> Self {
        self.answers.push(problem(409, "incomplete-upload"));
        self
    }

    /// Upload the file with these answers and a completion at the end. When the
    /// vector expects the last answer to be of no use, nothing may be sent
    /// after it, and the error names the session.
    fn upload(mut self, vector: &serde_json::Value, resume: bool) {
        let name = vector_name(vector);
        let usable = vector["expect"] == "ok";
        let requests = self.answers.len();
        self.answers.push(completed(&ar("assembled"), &self.file));
        let mut input = resumable_input(self.file.clone());
        input.threshold_bytes = Some(1);
        input.resume_session_id = resume.then(|| "sess-grid".to_string());
        let (client, mock) = client_with(
            VECTORS_GW,
            Some(&bearer_key()),
            MockTransport::new(self.answers),
        );

        let outcome = client.poe().upload_resumable(&input);

        if usable {
            assert_eq!(outcome.unwrap().bytes, self.file.len() as u64, "{name}");
            assert_eq!(mock.call_count(), requests + 1, "{name}");
            return;
        }
        assert_eq!(mock.call_count(), requests, "{name}");
        let error = outcome.unwrap_err();
        assert_eq!(error.resumable_session(), Some("sess-grid"), "{name}");
        assert!(
            matches!(
                interruption(&error),
                ResumableUploadErrorKind::Http(ClientError::Malformed(_))
            ),
            "{name}: {error:?}"
        );
    }
}

/// The chunks a vector says are sent.
fn indices_of(value: &serde_json::Value) -> Vec<u64> {
    let list = value.as_array().unwrap();
    list.iter().map(|index| index.as_u64().unwrap()).collect()
}

/// The gateway cuts the file as the vector says and stores what it is sent.
#[test]
fn session_grids_follow_the_vectors() {
    for vector in response_vectors("session_grid") {
        let number = |member: &str| vector[member].as_u64().unwrap();
        let every_index: Vec<u64> = (0..number("chunk_count").min(4)).collect();
        let sends = if vector["expect"] == "ok" {
            &every_index[..]
        } else {
            &[]
        };
        let file = vec![7u8; number("total_bytes") as usize];

        SessionScript::new(file.clone())
            .opened(number("chunk_bytes"), number("chunk_count"))
            .chunks(sends)
            .upload(&vector, false);
        SessionScript::new(file)
            .status(&serde_json::json!({
                "chunk_bytes": vector["chunk_bytes"],
                "chunk_count": vector["chunk_count"],
                "missing": every_index,
            }))
            .chunks(sends)
            .upload(&vector, true);
    }
}

#[test]
fn session_statuses_follow_the_vectors() {
    for vector in response_vectors("session_status") {
        let mut says = serde_json::json!({ "received": vector["received"] });
        if let Some(missing) = vector.get("missing") {
            says["missing"] = missing.clone();
        }
        SessionScript::new(vec![7u8; 20])
            .status(&says)
            .chunks(&indices_of(&vector["sends"]))
            .upload(&vector, true);
    }
}

/// A completion is refused as incomplete, and the status is read again.
#[test]
fn session_repairs_follow_the_vectors() {
    for vector in response_vectors("session_repair") {
        SessionScript::new(vec![7u8; 20])
            .opened(16, 2)
            .chunks(&[0, 1])
            .incomplete()
            .status(&vector["status"])
            .chunks(&indices_of(&vector["sends"]))
            .upload(&vector, false);
    }
}

#[test]
fn records_list_answers_follow_the_vectors() {
    for vector in response_vectors("records_list") {
        let name = vector_name(&vector);
        let (client, _) = vector_client(&vector);
        let outcome = client.records().list(None);
        match vector["expect"].as_str().unwrap() {
            "ok" => {
                let page = outcome.unwrap();
                // A record that is still being submitted has no transaction
                // yet; the row is kept, with no hash.
                let tx_hashes: Vec<serde_json::Value> = page
                    .data
                    .iter()
                    .map(|row| serde_json::json!(row.tx_hash))
                    .collect();
                assert_eq!(
                    serde_json::Value::Array(tx_hashes),
                    vector["tx_hashes"],
                    "{name}"
                );
                assert_eq!(
                    serde_json::json!(page.tip_block_height),
                    vector["tip_block_height"],
                    "{name}"
                );
            }
            "malformed" => assert_malformed(outcome.unwrap_err(), &vector, "/records"),
            other => panic!("{name}: unknown expectation {other}"),
        }
    }
}

#[test]
fn records_count_answers_follow_the_vectors() {
    for vector in response_vectors("records_count") {
        let name = vector_name(&vector);
        let (client, _) = vector_client(&vector);
        let outcome = client
            .records()
            .count(&cardanowall::client::RecordsCountInput {
                signer: "ab".repeat(32),
                scheme: None,
                sealed: None,
                from_block: None,
                to_block: None,
                from_time: None,
                to_time: None,
            });
        match vector["expect"].as_str().unwrap() {
            "ok" => assert_eq!(outcome.unwrap().count, 0, "{name}"),
            "malformed" => assert_malformed(outcome.unwrap_err(), &vector, "/records/count"),
            other => panic!("{name}: unknown expectation {other}"),
        }
    }
}

#[test]
fn balance_answers_follow_the_vectors() {
    for vector in response_vectors("balance") {
        let name = vector_name(&vector);
        let (client, _) = vector_client(&vector);
        let outcome = client.account().balance();
        match vector["expect"].as_str().unwrap() {
            "ok" => {
                let body: serde_json::Value =
                    serde_json::from_str(vector["body"].as_str().unwrap()).unwrap();
                assert_eq!(
                    serde_json::json!(outcome.unwrap().balance_usd_micros),
                    body["balance_usd_micros"],
                    "{name}"
                );
            }
            "malformed" => assert_malformed(outcome.unwrap_err(), &vector, "/account/balance"),
            other => panic!("{name}: unknown expectation {other}"),
        }
    }
}

#[test]
fn the_requests_that_spend_money_are_never_sent_twice() {
    // A quote, a raw upload, a publish and a batch publish each cost or lock
    // something. When one fails in passing, the caller decides what happens
    // next; the client does not send it again on its own.
    for failure in [
        StubResponse::network_error(),
        StubResponse::timed_out(),
        StubResponse::json(
            503,
            problem_body(serde_json::json!({ "status": 503, "code": "service-unavailable" })),
        )
        .with_retry_after(1),
    ] {
        let (client, mock) = client_with(
            VECTORS_GW,
            Some(&bearer_key()),
            MockTransport::new(vec![failure]),
        );
        let poe = client.poe();

        assert!(poe.quote(&any_quote_input()).is_err());
        assert!(poe.uploads(&one_file_upload()).is_err());
        assert!(poe.publish(&any_publish_input()).is_err());
        assert!(poe
            .publish_batch(&PublishBatchInput {
                records: vec![PublishBatchEntry {
                    record: vec![0xa1, 0x01, 0x01],
                    quote_id: QUOTE_ID.to_string(),
                }],
                idempotency_key: None,
            })
            .is_err());

        assert_eq!(
            mock.calls(VECTORS_GW),
            [
                "POST /poe/quote",
                "POST /poe/uploads",
                "POST /poe/publish",
                "POST /poe/publish-batch",
            ]
        );
        assert!(mock.waits_ms().is_empty());
    }
}

#[test]
fn no_debug_form_shows_the_api_key() {
    // A client, its configuration, a namespace and an open event stream all
    // end up in logs and panic messages. None of them prints the key.
    let key = bearer_key();
    let config = client_config(VECTORS_GW, Some(&key));
    assert!(!format!("{config:?}").contains(&key));

    let client = Label309Client::with_transports(
        config,
        Box::new(MockTransport::new(vec![])),
        Box::new(MockStreamingTransport::new(vec![])),
    )
    .unwrap();
    assert!(!format!("{client:?}").contains(&key));

    let poe = client.poe();
    assert!(!format!("{poe:?}").contains(&key));
    assert!(!format!("{:?}", client.records()).contains(&key));
    assert!(!format!("{:?}", client.account()).contains(&key));

    let stream = poe.events(POE_ID, PoeEventsOptions::default()).unwrap();
    assert!(!format!("{stream:?}").contains(&key));
}
