// The upload helper: path selection by size, the chunked session flow, resume,
// the three outcomes of an upload (stored, refused, accepted), what is sent
// again after a passing failure and how long the client waits first, and what
// happens to a session when an upload stops. Every case runs through the
// scripted MockTransport, so the exact request sequence (method, URL, headers,
// body, time limit) and the waits between retries are observable. Nothing
// here waits for real.

use cardanowall::client::{UploadProgress, DEFAULT_RESUMABLE_THRESHOLD_BYTES};

const GW: &str = "https://gw.example.com/api/v1";
const SESSION: &str = "01956b41-7c00-7000-8000-0000000000aa";
const ATTEMPT: &str = "01956b41-7c00-7000-8000-0000000000dd";

/// Standard base64 (RFC 4648, padded) — independent of the SDK's encoder so the
/// Digest-header assertion is a genuine cross-check, not a tautology.
fn b64(bytes: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in bytes.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        out.push(A[((n >> 18) & 63) as usize] as char);
        out.push(A[((n >> 12) & 63) as usize] as char);
        out.push(if c.len() > 1 {
            A[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if c.len() > 2 {
            A[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

/// A well-formed Arweave address with a name a failure can show.
fn ar(name: &str) -> String {
    format!("ar://{name:A<43}")
}

fn sha256_hex(bytes: &[u8]) -> String {
    cardanowall::hex::encode(&cardanowall::hash::sha256(bytes))
}

fn resumable_input(source: Vec<u8>) -> ResumableUploadInput {
    ResumableUploadInput {
        target: "arweave".to_string(),
        source: ResumableSource::Bytes(source),
        content_type: None,
        threshold_bytes: None,
        chunk_bytes: None,
        resume_session_id: None,
        expected_sha256: None,
        idempotency_key: None,
        max_retries: None,
        on_progress: None,
        cancel: None,
        on_session_created: None,
    }
}

/// A source that goes down the chunked path in 100-byte chunks.
fn chunked_input(source: Vec<u8>) -> ResumableUploadInput {
    let mut input = resumable_input(source);
    input.threshold_bytes = Some(5);
    input.chunk_bytes = Some(100);
    input
}

/// The same, continuing the session a previous try left.
fn resuming_input(source: Vec<u8>) -> ResumableUploadInput {
    let mut input = chunked_input(source);
    input.resume_session_id = Some(SESSION.to_string());
    input
}

/// The 250 bytes most chunked cases upload: three chunks of 100, 100 and 50.
fn content_250() -> Vec<u8> {
    (0u8..250).collect()
}

fn session_created(chunk_bytes: u64, chunk_count: u32) -> StubResponse {
    StubResponse::json(
        201,
        serde_json::json!({
            "session_id": SESSION,
            "chunk_bytes": chunk_bytes,
            "chunk_count": chunk_count,
            "received": [],
            "expires_at": "2026-06-09T00:00:00Z",
            "max_chunk_bytes": 67108864,
        }),
    )
}

fn chunk_ack(index: u32) -> StubResponse {
    StubResponse::json(
        200,
        serde_json::json!({ "index": index, "received": [index], "remaining": 0, "complete": false }),
    )
}

fn session_status(state: &str, content: &[u8], received: &[u32], missing: &[u32]) -> StubResponse {
    StubResponse::json(
        200,
        serde_json::json!({
            "session_id": SESSION,
            "state": state,
            "sha256": sha256_hex(content),
            "total_bytes": content.len(),
            "chunk_bytes": 100,
            "chunk_count": content.len().div_ceil(100),
            "received": received,
            "missing": missing,
            "expires_at": "2026-06-09T00:00:00Z",
            "attempt_id": null,
            "uri": null,
        }),
    )
}

/// The status of a session that finished storing `content` at `uri`.
fn session_completed(content: &[u8], uri: &str) -> StubResponse {
    StubResponse::json(
        200,
        serde_json::json!({
            "session_id": SESSION,
            "state": "completed",
            "sha256": sha256_hex(content),
            "total_bytes": content.len(),
            "chunk_bytes": 100,
            "chunk_count": content.len().div_ceil(100),
            "received": [0, 1, 2],
            "missing": [],
            "uri": uri,
        }),
    )
}

fn completed(uri: &str, content: &[u8]) -> StubResponse {
    StubResponse::json(
        200,
        serde_json::json!({
            "ok": true,
            "uri": uri,
            "sha256": sha256_hex(content),
            "bytes": content.len(),
            "charged_usd_micros": 4242,
        }),
    )
}

fn accepted_completion() -> StubResponse {
    StubResponse::json(
        200,
        serde_json::json!({ "accepted": true, "attempt_id": ATTEMPT }),
    )
}

fn attempt(state: &str, content: &[u8], extra: serde_json::Value) -> StubResponse {
    let mut body = serde_json::json!({
        "attempt_id": ATTEMPT,
        "state": state,
        "sha256": sha256_hex(content),
        "bytes": content.len(),
        "backend": "turbo",
    });
    if let (Some(body), Some(extra)) = (body.as_object_mut(), extra.as_object()) {
        for (key, value) in extra {
            body.insert(key.clone(), value.clone());
        }
    }
    StubResponse::json(200, body)
}

fn single_shot_stored(uri: &str, content: &[u8]) -> StubResponse {
    StubResponse::json(
        200,
        serde_json::json!({
            "uploads": [{
                "idx": 0, "ok": true, "uri": uri,
                "sha256": sha256_hex(content), "bytes": content.len(),
            }]
        }),
    )
}

fn single_shot_accepted() -> StubResponse {
    StubResponse::json(
        200,
        serde_json::json!({ "uploads": [{ "idx": 0, "accepted": true, "attempt_id": ATTEMPT }] }),
    )
}

fn problem(status: u16, code: &str) -> StubResponse {
    StubResponse::json(
        status,
        problem_body(serde_json::json!({ "status": status, "code": code })),
    )
}

/// The answer to a session `DELETE`.
fn deleted() -> StubResponse {
    StubResponse::raw(204, Vec::new())
}

/// A progress sink and the ticks it saw, as `(bytes_sent, chunk_index)`.
fn progress_sink(input: &mut ResumableUploadInput) -> Arc<Mutex<Vec<(u64, u32)>>> {
    let ticks = Arc::new(Mutex::new(Vec::new()));
    let sink = ticks.clone();
    input.on_progress = Some(Arc::new(move |p: UploadProgress| {
        sink.lock().unwrap().push((p.bytes_sent, p.chunk_index));
    }));
    ticks
}

fn session_path(suffix: &str) -> String {
    format!("/poe/uploads/sessions/{SESSION}{suffix}")
}

fn upload_client(script: Vec<StubResponse>) -> (Label309Client, Arc<MockTransport>) {
    client_with(GW, Some(&bearer_key()), MockTransport::new(script))
}

/// The cause of an interrupted upload, or a panic naming what came instead.
fn interruption(err: &ResumableUploadError) -> &ResumableUploadErrorKind {
    match &err.kind {
        ResumableUploadErrorKind::Interrupted(cause) => cause,
        other => panic!("expected Interrupted, got {other:?}"),
    }
}

/// The typed HTTP error an upload stopped on, or a panic naming what came
/// instead.
fn refusal(kind: &ResumableUploadErrorKind) -> &Label309HttpError {
    match kind {
        ResumableUploadErrorKind::Http(ClientError::Http(http)) => http,
        other => panic!("expected a typed HTTP error, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// Path selection
// ---------------------------------------------------------------------------

#[test]
fn small_source_takes_the_single_shot_path() {
    // A source at or under the threshold rides one multipart POST /uploads; no
    // session sub-resource is ever touched.
    let content = b"a small blob".to_vec();
    let (client, mock) = upload_client(vec![single_shot_stored(&ar("single-shot-tx"), &content)]);

    let mut input = resumable_input(content.clone());
    input.threshold_bytes = Some(content.len() as u64);
    let result = client.poe().upload_resumable(&input).unwrap();

    assert_eq!(result.uri, ar("single-shot-tx"));
    assert!(result.session_id.is_none(), "single-shot uses no session");
    assert!(!result.deduplicated);
    // The answer named no charge: the file matched bytes already stored.
    assert_eq!(result.charged_usd_micros, None);
    assert_eq!(mock.calls(GW), ["POST /poe/uploads"]);
    let req = mock.first();
    assert!(matches!(req.body, RequestBodySnapshot::Multipart(_)));
    // The helper adds no idempotency key of its own.
    assert_eq!(header(&req, "idempotency-key"), None);
    // A storing request gets the long limit.
    assert_eq!(req.timeout, Duration::from_secs(330));
}

#[test]
fn a_single_request_upload_carries_the_charge_the_gateway_names() {
    let content = b"a small blob".to_vec();
    let stored = StubResponse::json(
        200,
        serde_json::json!({
            "uploads": [{
                "idx": 0, "ok": true, "uri": ar("single-shot-tx"),
                "sha256": sha256_hex(&content), "bytes": content.len(),
                "charged_usd_micros": 77,
            }]
        }),
    );
    let (client, _) = upload_client(vec![stored]);
    let result = client
        .poe()
        .upload_resumable(&resumable_input(content))
        .unwrap();
    assert_eq!(result.charged_usd_micros, Some(77));
}

#[test]
fn a_source_that_is_not_the_one_the_caller_named_is_not_sent() {
    // The caller put a digest into a record and then uploads the content. A
    // source with another digest of the same length would be stored and
    // charged, and the record would point at other bytes. Neither way of
    // uploading sends a request for it or opens a session.
    let named = content_250();
    let other: Vec<u8> = named.iter().map(|byte| byte ^ 0xff).collect();
    let created = Arc::new(Mutex::new(Vec::<String>::new()));
    for mut input in [resumable_input(other.clone()), chunked_input(other)] {
        let (client, mock) = upload_client(vec![]);
        input.expected_sha256 = Some(sha256_hex(&named));
        let sink = Arc::clone(&created);
        input.on_session_created = Some(Arc::new(move |id: &str| {
            sink.lock().unwrap().push(id.to_string());
        }));
        let err = client.poe().upload_resumable(&input).unwrap_err();

        assert!(matches!(
            err.kind,
            ResumableUploadErrorKind::SourceMismatch(_)
        ));
        assert_eq!(err.session_id, None);
        assert_eq!(err.resumable_session(), None);
        assert_eq!(mock.call_count(), 0, "nothing was sent");
    }
    assert!(created.lock().unwrap().is_empty(), "no session was opened");
}

#[test]
fn the_digest_the_caller_names_may_be_written_in_upper_case() {
    let content = content_250();
    let (client, mock) = upload_client(vec![single_shot_stored(&ar("one-request"), &content)]);
    let mut input = resumable_input(content.clone());
    input.expected_sha256 = Some(sha256_hex(&content).to_uppercase());
    assert_eq!(
        client.poe().upload_resumable(&input).unwrap().uri,
        ar("one-request")
    );
    assert_eq!(mock.calls(GW), ["POST /poe/uploads"]);

    let (client, mock) = upload_client(vec![
        session_created(100, 3),
        chunk_ack(0),
        chunk_ack(1),
        chunk_ack(2),
        completed(&ar("in-chunks"), &content),
    ]);
    let mut input = chunked_input(content.clone());
    input.expected_sha256 = Some(sha256_hex(&content).to_uppercase());
    assert_eq!(
        client.poe().upload_resumable(&input).unwrap().uri,
        ar("in-chunks")
    );
    assert_eq!(mock.call_count(), 5);
}

#[test]
fn a_file_changed_after_it_was_hashed_is_not_sent() {
    // The caller hashed the file, and it was overwritten with other bytes of
    // the same length before the upload read it.
    let path = std::env::temp_dir().join(format!(
        "label-309-upload-changed-{}-{:?}.bin",
        std::process::id(),
        std::thread::current().id()
    ));
    std::fs::write(&path, b"what the caller hashed").unwrap();
    let hashed = sha256_hex(&std::fs::read(&path).unwrap());
    std::fs::write(&path, b"what is there now, ok.").unwrap();

    let (client, mock) = upload_client(vec![]);
    let mut input = resumable_input(Vec::new());
    input.source = ResumableSource::Path(path.clone());
    input.expected_sha256 = Some(hashed);
    let result = client.poe().upload_resumable(&input);
    std::fs::remove_file(&path).unwrap();

    assert!(matches!(
        result.unwrap_err().kind,
        ResumableUploadErrorKind::SourceMismatch(_)
    ));
    assert_eq!(mock.call_count(), 0, "nothing was sent");
}

#[test]
fn default_threshold_sends_a_small_source_single_shot() {
    let (client, mock) = upload_client(vec![single_shot_stored(&ar("x"), b"hi")]);
    let result = client
        .poe()
        .upload_resumable(&resumable_input(b"hi".to_vec()))
        .unwrap();
    assert_eq!(result.uri, ar("x"));
    assert_eq!(mock.calls(GW), ["POST /poe/uploads"]);
    // 48 MiB keeps a single-shot body well under the ~100 MB cap a CDN or
    // proxy commonly puts on one request.
    assert_eq!(DEFAULT_RESUMABLE_THRESHOLD_BYTES, 50_331_648);
}

// ---------------------------------------------------------------------------
// The chunked session flow
// ---------------------------------------------------------------------------

#[test]
fn large_source_runs_the_session_flow_and_assembles_in_chunks() {
    // 250 bytes over a 100-byte grid: create -> 3 chunk PUTs (100, 100, 50) ->
    // complete. The declared hash, the chunk slices, the per-chunk Digest
    // headers, the time limits and the terminal URI are asserted on the wire.
    let content = content_250();
    let (client, mock) = upload_client(vec![
        session_created(100, 3),
        chunk_ack(0),
        chunk_ack(1),
        chunk_ack(2),
        completed(&ar("assembled-tx"), &content),
    ]);

    let result = client
        .poe()
        .upload_resumable(&chunked_input(content.clone()))
        .unwrap();

    assert_eq!(result.uri, ar("assembled-tx"));
    assert_eq!(result.charged_usd_micros, Some(4242));
    assert!(!result.deduplicated);
    assert_eq!(result.session_id.as_deref(), Some(SESSION));
    assert_eq!(
        mock.calls(GW),
        [
            "POST /poe/uploads/sessions".to_string(),
            format!("PUT {}", session_path("/chunks/0")),
            format!("PUT {}", session_path("/chunks/1")),
            format!("PUT {}", session_path("/chunks/2")),
            format!("POST {}", session_path("/complete")),
        ]
    );

    // Create declares the whole-file hash, the size and the wanted chunk size.
    let create_req = mock.nth(0);
    let create_json: serde_json::Value = serde_json::from_str(create_req.body.as_json()).unwrap();
    assert_eq!(create_json["sha256"], sha256_hex(&content));
    assert_eq!(create_json["total_bytes"], 250);
    assert_eq!(create_json["chunk_bytes"], 100);
    assert_eq!(create_json["target"], "arweave");
    assert_eq!(create_req.timeout, Duration::from_secs(60));

    // Each chunk PUT carries its slice and a matching RFC 9530 Digest.
    for (idx, range) in [(0usize, 0..100usize), (1, 100..200), (2, 200..250)] {
        let req = mock.nth(1 + idx);
        let slice = &content[range];
        assert_eq!(req.body.as_bytes(), slice, "chunk {idx} bytes");
        let expected_digest = format!("sha-256={}", b64(&cardanowall::hash::sha256(slice)));
        assert_eq!(
            header(&req, "digest").as_deref(),
            Some(expected_digest.as_str())
        );
        assert_eq!(
            header(&req, "content-length").as_deref(),
            Some(slice.len().to_string().as_str())
        );
        // The request limit, plus the time the slice needs on the slowest
        // link the client allows for (64 KiB a second).
        assert_eq!(
            req.timeout,
            Duration::from_millis(60_000 + slice.len() as u64 * 1000 / 65_536)
        );
    }

    let complete_req = mock.nth(4);
    assert_eq!(
        header(&complete_req, "authorization").as_deref(),
        Some(format!("Bearer {}", bearer_key()).as_str())
    );
    // No key the caller did not supply.
    assert_eq!(header(&complete_req, "idempotency-key"), None);
    assert_eq!(complete_req.timeout, Duration::from_secs(330));
    assert!(mock.waits_ms().is_empty(), "a clean run waits for nothing");
}

#[test]
fn a_caller_supplied_idempotency_key_rides_the_completion() {
    let content = content_250();
    let (client, mock) = upload_client(vec![
        session_created(100, 3),
        chunk_ack(0),
        chunk_ack(1),
        chunk_ack(2),
        completed(&ar("explicit-key-tx"), &content),
    ]);
    let mut input = chunked_input(content);
    input.idempotency_key = Some("caller-chosen-key".to_string());
    client.poe().upload_resumable(&input).unwrap();

    assert_eq!(
        header(&mock.nth(4), "idempotency-key").as_deref(),
        Some("caller-chosen-key")
    );
    // The key belongs to the request that stores; chunk PUTs carry none.
    assert_eq!(header(&mock.nth(1), "idempotency-key"), None);
}

#[test]
fn server_chunk_bytes_overrides_the_client_request() {
    // The client asks for 100-byte chunks; the gateway lays a 60-byte grid.
    // The helper slices on the gateway's grid.
    let content: Vec<u8> = (0u8..200).collect();
    let (client, mock) = upload_client(vec![
        session_created(60, 4),
        chunk_ack(0),
        chunk_ack(1),
        chunk_ack(2),
        chunk_ack(3),
        completed(&ar("clamped-tx"), &content),
    ]);
    let result = client
        .poe()
        .upload_resumable(&chunked_input(content.clone()))
        .unwrap();
    assert_eq!(result.uri, ar("clamped-tx"));
    for (idx, range) in [
        (0usize, 0..60usize),
        (1, 60..120),
        (2, 120..180),
        (3, 180..200),
    ] {
        assert_eq!(mock.nth(1 + idx).body.as_bytes(), &content[range]);
    }
}

#[test]
fn a_chunk_grid_that_cannot_cover_the_file_is_not_acted_on() {
    // A grid of 2 chunks of 100 bytes cannot be the grid of a 250-byte file.
    // Reading chunks off it would send bytes from the wrong offsets.
    let (client, mock) = upload_client(vec![session_created(100, 2)]);
    let err = client
        .poe()
        .upload_resumable(&chunked_input(content_250()))
        .unwrap_err();
    assert!(matches!(
        interruption(&err),
        ResumableUploadErrorKind::Http(ClientError::Malformed(_))
    ));
    assert_eq!(mock.calls(GW), ["POST /poe/uploads/sessions"]);
}

#[test]
fn create_dedup_short_circuit_uploads_no_bytes() {
    // The declared bytes are already stored: create answers 200 with the URI.
    let content: Vec<u8> = (0u8..200).collect();
    let dedup = StubResponse::json(
        200,
        serde_json::json!({
            "deduplicated": true,
            "uri": ar("already-stored"),
            "sha256": sha256_hex(&content),
            "bytes": content.len(),
            "charged_usd_micros": 0,
        }),
    );
    let (client, mock) = upload_client(vec![dedup]);
    let result = client
        .poe()
        .upload_resumable(&chunked_input(content))
        .unwrap();

    assert_eq!(result.uri, ar("already-stored"));
    assert!(result.deduplicated);
    assert_eq!(result.charged_usd_micros, Some(0));
    assert!(
        result.session_id.is_none(),
        "a dedup hit creates no session"
    );
    assert_eq!(mock.calls(GW), ["POST /poe/uploads/sessions"]);
}

#[test]
fn every_402_at_create_is_the_funding_error() {
    for code in [
        "insufficient-funds",
        "insufficient-storage-credit",
        "no-funding-grant",
    ] {
        let (client, mock) = upload_client(vec![problem(402, code)]);
        let err = client
            .poe()
            .upload_resumable(&chunked_input(content_250()))
            .unwrap_err();
        match err.kind {
            ResumableUploadErrorKind::InsufficientFunds(problem) => {
                assert_eq!(problem.http_status(), 402);
                assert_eq!(problem.code(), code);
            }
            other => panic!("expected InsufficientFunds for {code}, got {other:?}"),
        }
        assert_eq!(err.session_id, None);
        assert_eq!(mock.call_count(), 1, "rejected before any chunk");
    }
}

#[test]
fn the_session_create_is_sent_once_even_when_it_fails_in_passing() {
    // A create that did not get through may still have opened a session, so
    // the helper never sends a second one on its own.
    for failure in [
        StubResponse::network_error(),
        problem(503, "service-unavailable"),
    ] {
        let (client, mock) = upload_client(vec![failure]);
        let err = client
            .poe()
            .upload_resumable(&chunked_input(content_250()))
            .unwrap_err();
        assert!(matches!(err.kind, ResumableUploadErrorKind::Http(_)));
        assert_eq!(mock.calls(GW), ["POST /poe/uploads/sessions"]);
        assert!(mock.waits_ms().is_empty());
    }
}

#[test]
fn on_session_created_fires_with_the_id_before_any_chunk() {
    let content = content_250();
    let (client, mock) = upload_client(vec![
        session_created(100, 3),
        chunk_ack(0),
        chunk_ack(1),
        chunk_ack(2),
        completed(&ar("sc"), &content),
    ]);
    // What the callback sees: the id, and how many requests had gone out.
    let seen = Arc::new(Mutex::new(Vec::<(String, usize)>::new()));
    let sink = seen.clone();
    let observed = mock.clone();
    let mut input = chunked_input(content);
    input.on_session_created = Some(Arc::new(move |id: &str| {
        sink.lock()
            .unwrap()
            .push((id.to_string(), observed.call_count()));
    }));

    client.poe().upload_resumable(&input).unwrap();
    assert_eq!(
        seen.lock().unwrap().as_slice(),
        &[(SESSION.to_string(), 1)],
        "the id is handed over once, right after the create and before any chunk"
    );
}

#[test]
fn chunked_upload_reports_progress_after_each_chunk() {
    let content = content_250();
    let (client, _) = upload_client(vec![
        session_created(100, 3),
        chunk_ack(0),
        chunk_ack(1),
        chunk_ack(2),
        completed(&ar("progress-tx"), &content),
    ]);
    let mut input = chunked_input(content);
    let ticks = progress_sink(&mut input);
    client.poe().upload_resumable(&input).unwrap();
    assert_eq!(
        ticks.lock().unwrap().as_slice(),
        &[(100, 0), (200, 1), (250, 2)],
        "cumulative bytes and chunk index per chunk, ending at the whole file"
    );
}

#[test]
fn single_shot_reports_one_full_progress_tick() {
    let content = b"a small blob".to_vec();
    let (client, _) = upload_client(vec![single_shot_stored(&ar("ss"), &content)]);
    let mut input = resumable_input(content.clone());
    let ticks = progress_sink(&mut input);
    client.poe().upload_resumable(&input).unwrap();
    assert_eq!(
        ticks.lock().unwrap().as_slice(),
        &[(content.len() as u64, 0)]
    );
}

// ---------------------------------------------------------------------------
// Resume
// ---------------------------------------------------------------------------

#[test]
fn resume_sends_only_the_missing_chunks() {
    let content = content_250();
    let (client, mock) = upload_client(vec![
        session_status("open", &content, &[0, 2], &[1]),
        chunk_ack(1),
        completed(&ar("resumed-tx"), &content),
    ]);
    let mut input = resuming_input(content.clone());
    let ticks = progress_sink(&mut input);
    let result = client.poe().upload_resumable(&input).unwrap();

    assert_eq!(result.uri, ar("resumed-tx"));
    assert_eq!(
        mock.calls(GW),
        [
            format!("GET {}", session_path("")),
            format!("PUT {}", session_path("/chunks/1")),
            format!("POST {}", session_path("/complete")),
        ]
    );
    assert_eq!(mock.nth(1).body.as_bytes(), &content[100..200]);
    // Progress counts what the gateway already held.
    assert_eq!(ticks.lock().unwrap().as_slice(), &[(250, 1)]);
}

#[test]
fn resume_derives_the_missing_chunks_when_the_gateway_lists_only_the_received() {
    let content = content_250();
    let status = StubResponse::json(
        200,
        serde_json::json!({
            "session_id": SESSION,
            "state": "open",
            "sha256": sha256_hex(&content),
            "total_bytes": 250,
            "chunk_bytes": 100,
            "chunk_count": 3,
            "received": [1],
        }),
    );
    let (client, mock) = upload_client(vec![
        status,
        chunk_ack(0),
        chunk_ack(2),
        completed(&ar("derived"), &content),
    ]);
    client
        .poe()
        .upload_resumable(&resuming_input(content))
        .unwrap();
    assert_eq!(
        mock.calls(GW),
        [
            format!("GET {}", session_path("")),
            format!("PUT {}", session_path("/chunks/0")),
            format!("PUT {}", session_path("/chunks/2")),
            format!("POST {}", session_path("/complete")),
        ]
    );
}

#[test]
fn resume_with_a_source_of_another_size_sends_nothing() {
    // The session was opened for 250 bytes; the source handed to the resume
    // has 200. Its chunks would be cut at the wrong offsets, so nothing is
    // sent, and the session is left as it was. A session that is already
    // completed is held to the same check: its URI is the URI of other bytes.
    let session_content = content_250();
    for status in [
        session_status("open", &session_content, &[0], &[1, 2]),
        session_completed(&session_content, &ar("of-other-bytes")),
    ] {
        let (client, mock) = upload_client(vec![status]);
        let err = client
            .poe()
            .upload_resumable(&resuming_input((0u8..200).collect()))
            .unwrap_err();

        assert!(matches!(
            err.kind,
            ResumableUploadErrorKind::SourceMismatch(_)
        ));
        assert_eq!(err.session_id.as_deref(), Some(SESSION));
        assert_eq!(err.resumable_session(), None, "not with this source");
        assert_eq!(mock.calls(GW), [format!("GET {}", session_path(""))]);
    }
}

#[test]
fn resume_refuses_a_session_of_other_content_of_the_same_size() {
    // The session was opened for other bytes of the same length. Only the
    // digest tells them apart, and a caller that knows its own is not let
    // into the session: no chunk goes into it and it is not completed,
    // whether it is still open or already finished.
    let session_content = content_250();
    let mine: Vec<u8> = session_content.iter().map(|byte| byte ^ 0xff).collect();
    for status in [
        session_status("open", &session_content, &[0], &[1, 2]),
        session_completed(&session_content, &ar("of-other-bytes")),
    ] {
        let (client, mock) = upload_client(vec![status]);
        let mut input = resuming_input(mine.clone());
        input.expected_sha256 = Some(sha256_hex(&mine));
        let err = client.poe().upload_resumable(&input).unwrap_err();

        assert!(matches!(
            err.kind,
            ResumableUploadErrorKind::SourceMismatch(_)
        ));
        assert_eq!(err.resumable_session(), None, "not with this source");
        assert_eq!(mock.calls(GW), [format!("GET {}", session_path(""))]);
    }
}

#[test]
fn resume_goes_on_when_the_digest_is_the_sessions_own() {
    let content = content_250();
    let (client, mock) = upload_client(vec![
        session_status("open", &content, &[0, 1], &[2]),
        chunk_ack(2),
        completed(&ar("resumed"), &content),
    ]);
    let mut input = resuming_input(content.clone());
    input.expected_sha256 = Some(sha256_hex(&content).to_uppercase());
    let result = client.poe().upload_resumable(&input).unwrap();

    assert_eq!(result.uri, ar("resumed"));
    assert_eq!(result.charged_usd_micros, Some(4242));
    assert_eq!(mock.call_count(), 3);
}

#[test]
fn resume_of_a_session_that_is_gone_reports_it_without_touching_anything() {
    for (stub, gone_by_status) in [
        (problem(404, "not-found"), true),
        (problem(410, "session-expired"), true),
        (
            session_status("expired", &content_250(), &[], &[0, 1, 2]),
            false,
        ),
        (
            session_status("failed", &content_250(), &[0, 1, 2], &[]),
            false,
        ),
    ] {
        let (client, mock) = upload_client(vec![stub]);
        let err = client
            .poe()
            .upload_resumable(&resuming_input(content_250()))
            .unwrap_err();
        match err.kind {
            ResumableUploadErrorKind::Http(ClientError::Http(_)) => assert!(gone_by_status),
            ResumableUploadErrorKind::Failed(_) => assert!(!gone_by_status),
            other => panic!("unexpected error {other:?}"),
        }
        assert_eq!(err.resumable_session(), None);
        assert_eq!(mock.calls(GW), [format!("GET {}", session_path(""))]);
    }
}

#[test]
fn resume_of_a_completed_session_returns_its_file_without_sending() {
    // The gateway has the file already. What storing it cost stands in the
    // answer to the completion only, so that is asked for again. A gateway that
    // does not complete a session twice has still said where the file is, and
    // the finished session is not deleted over it.
    let content = content_250();
    for (completion, charge) in [
        (completed(&ar("already-done"), &content), Some(4242)),
        (problem(409, "conflict"), None),
        (problem(404, "not-found"), None),
    ] {
        let (client, mock) = upload_client(vec![
            session_completed(&content, &ar("already-done")),
            completion,
        ]);
        let result = client
            .poe()
            .upload_resumable(&resuming_input(content.clone()))
            .unwrap();
        assert_eq!(result.uri, ar("already-done"));
        assert_eq!(result.charged_usd_micros, charge);
        assert_eq!(
            mock.calls(GW),
            [
                format!("GET {}", session_path("")),
                format!("POST {}", session_path("/complete")),
            ]
        );
    }
}

// ---------------------------------------------------------------------------
// 409 incomplete-upload at complete
// ---------------------------------------------------------------------------

fn incomplete_409() -> StubResponse {
    StubResponse::json(
        409,
        problem_body(serde_json::json!({
            "status": 409, "code": "incomplete-upload", "missing": [1],
        })),
    )
}

#[test]
fn complete_409_incomplete_resends_the_missing_chunk_then_succeeds() {
    let content = content_250();
    let (client, mock) = upload_client(vec![
        session_created(100, 3),
        chunk_ack(0),
        chunk_ack(1),
        chunk_ack(2),
        incomplete_409(),
        session_status("open", &content, &[0, 2], &[1]),
        chunk_ack(1),
        completed(&ar("resumed-after-409"), &content),
    ]);
    let result = client
        .poe()
        .upload_resumable(&chunked_input(content.clone()))
        .unwrap();

    assert_eq!(result.uri, ar("resumed-after-409"));
    assert_eq!(
        mock.calls(GW)[4..],
        [
            format!("POST {}", session_path("/complete")),
            format!("GET {}", session_path("")),
            format!("PUT {}", session_path("/chunks/1")),
            format!("POST {}", session_path("/complete")),
        ]
    );
    assert_eq!(mock.nth(6).body.as_bytes(), &content[100..200]);
}

#[test]
fn a_gateway_that_never_stops_reporting_gaps_is_given_up_on() {
    // Two rounds of sending the gap again; the third 409 is raised as the
    // refusal it is. It answers this completion, not the session: the chunks
    // the gateway holds stay for a later try.
    let content = content_250();
    let round = |content: &[u8]| {
        vec![
            incomplete_409(),
            session_status("open", content, &[0, 2], &[1]),
            chunk_ack(1),
        ]
    };
    let mut script = vec![
        session_created(100, 3),
        chunk_ack(0),
        chunk_ack(1),
        chunk_ack(2),
    ];
    script.extend(round(&content));
    script.extend(round(&content));
    script.push(incomplete_409());
    let (client, mock) = upload_client(script);

    let err = client
        .poe()
        .upload_resumable(&chunked_input(content))
        .unwrap_err();
    let http = refusal(&err.kind);
    assert_eq!(http.http_status(), 409);
    assert_eq!(http.code(), "incomplete-upload");
    assert_eq!(err.resumable_session(), Some(SESSION));
    assert_eq!(
        mock.calls(GW).last().map(String::as_str),
        Some(format!("POST {}", session_path("/complete")).as_str()),
        "no DELETE"
    );
}

// ---------------------------------------------------------------------------
// The accepted outcome: follow the attempt
// ---------------------------------------------------------------------------

#[test]
fn an_accepted_completion_is_followed_to_committed() {
    let content: Vec<u8> = (0u8..150).collect();
    let (client, mock) = upload_client(vec![
        session_created(100, 2),
        chunk_ack(0),
        chunk_ack(1),
        accepted_completion(),
        attempt("reserved", &content, serde_json::json!({})),
        attempt("reserved", &content, serde_json::json!({})),
        attempt(
            "committed",
            &content,
            serde_json::json!({ "uri": ar("polled-tx"), "charged_usd_micros": 99 }),
        ),
    ]);
    let result = client
        .poe()
        .upload_resumable(&chunked_input(content))
        .unwrap();

    assert_eq!(result.uri, ar("polled-tx"));
    assert_eq!(result.charged_usd_micros, Some(99));
    assert_eq!(result.session_id.as_deref(), Some(SESSION));
    let attempt_read = format!("GET /poe/uploads/attempts/{ATTEMPT}");
    assert_eq!(
        mock.calls(GW)[4..],
        [attempt_read.clone(), attempt_read.clone(), attempt_read]
    );
    // The reads are paced a second apart rather than spun.
    assert_eq!(mock.waits_ms(), [1000, 1000]);
}

#[test]
fn an_accepted_completion_that_is_released_fails_and_drops_the_session() {
    let content: Vec<u8> = (0u8..150).collect();
    let (client, mock) = upload_client(vec![
        session_created(100, 2),
        chunk_ack(0),
        chunk_ack(1),
        accepted_completion(),
        attempt("reserved", &content, serde_json::json!({})),
        attempt(
            "released",
            &content,
            serde_json::json!({ "reason": "provider_rejected" }),
        ),
        deleted(),
    ]);
    let err = client
        .poe()
        .upload_resumable(&chunked_input(content))
        .unwrap_err();

    assert!(matches!(
        err.kind,
        ResumableUploadErrorKind::Failed(ref reason) if reason == "provider_rejected"
    ));
    assert_eq!(err.attempt_id.as_deref(), Some(ATTEMPT));
    assert_eq!(err.session_id.as_deref(), Some(SESSION));
    assert_eq!(err.resumable_session(), None);
    assert!(err.abandon_error.is_none());
    assert_eq!(
        mock.calls(GW).last().map(String::as_str),
        Some(format!("DELETE {}", session_path("")).as_str())
    );
}

#[test]
fn a_single_shot_accepted_entry_is_followed_to_committed() {
    let content = b"bytes already on their way".to_vec();
    let (client, mock) = upload_client(vec![
        single_shot_accepted(),
        attempt("reserved", &content, serde_json::json!({})),
        attempt(
            "committed",
            &content,
            serde_json::json!({ "uri": ar("attached"), "charged_usd_micros": 0 }),
        ),
    ]);
    let result = client
        .poe()
        .upload_resumable(&resumable_input(content.clone()))
        .unwrap();

    assert_eq!(result.uri, ar("attached"));
    assert_eq!(result.sha256, sha256_hex(&content));
    assert!(result.session_id.is_none());
    let attempt_read = format!("GET /poe/uploads/attempts/{ATTEMPT}");
    assert_eq!(
        mock.calls(GW),
        [
            "POST /poe/uploads".to_string(),
            attempt_read.clone(),
            attempt_read
        ]
    );
    assert_eq!(mock.waits_ms(), [1000]);
}

#[test]
fn a_single_shot_accepted_entry_that_is_released_fails_naming_the_attempt() {
    let content = b"bytes the backend gave up on".to_vec();
    let (client, mock) = upload_client(vec![
        single_shot_accepted(),
        attempt(
            "released",
            &content,
            serde_json::json!({ "reason": "backend_timeout" }),
        ),
    ]);
    let err = client
        .poe()
        .upload_resumable(&resumable_input(content))
        .unwrap_err();
    assert!(matches!(
        err.kind,
        ResumableUploadErrorKind::Failed(ref reason) if reason == "backend_timeout"
    ));
    assert_eq!(err.attempt_id.as_deref(), Some(ATTEMPT));
    assert_eq!(err.session_id, None);
    // There is no session, so nothing is deleted.
    assert_eq!(mock.call_count(), 2);
}

#[test]
fn an_attempt_in_a_state_the_client_cannot_act_on_is_not_waited_on() {
    let content = b"bytes".to_vec();
    for unusable in [
        attempt("paused", &content, serde_json::json!({})),
        // Committed, but naming no stored object.
        attempt("committed", &content, serde_json::json!({ "uri": "" })),
        // Released, but not saying why.
        attempt("released", &content, serde_json::json!({})),
    ] {
        let (client, mock) = upload_client(vec![single_shot_accepted(), unusable]);
        let err = client
            .poe()
            .upload_resumable(&resumable_input(content.clone()))
            .unwrap_err();
        assert!(matches!(
            interruption(&err),
            ResumableUploadErrorKind::Http(ClientError::Malformed(_))
        ));
        assert_eq!(err.attempt_id.as_deref(), Some(ATTEMPT));
        assert_eq!(mock.call_count(), 2);
    }
}

// ---------------------------------------------------------------------------
// The refused outcome, and what is sent again
// ---------------------------------------------------------------------------

fn refused(code: &str) -> StubResponse {
    StubResponse::json(
        200,
        serde_json::json!({
            "uploads": [{ "idx": 0, "ok": false, "error": { "code": code, "detail": "no" } }]
        }),
    )
}

#[test]
fn a_per_file_service_unavailable_is_sent_again_without_any_key() {
    let content = b"retry me".to_vec();
    let (client, mock) = upload_client(vec![
        refused("service-unavailable"),
        single_shot_stored(&ar("second-try"), &content),
    ]);
    let mut input = resumable_input(content.clone());
    let ticks = progress_sink(&mut input);
    let result = client.poe().upload_resumable(&input).unwrap();

    assert_eq!(result.uri, ar("second-try"));
    assert_eq!(mock.calls(GW), ["POST /poe/uploads", "POST /poe/uploads"]);
    for index in 0..2 {
        assert_eq!(header(&mock.nth(index), "idempotency-key"), None);
    }
    // Both requests carry the same bytes.
    assert_eq!(mock.nth(0).body, mock.nth(1).body);
    assert_eq!(mock.waits_ms(), [250]);
    assert_eq!(
        ticks.lock().unwrap().len(),
        1,
        "progress fires once, on success"
    );
}

#[test]
fn a_per_file_refusal_of_any_other_kind_is_final() {
    let (client, mock) = upload_client(vec![refused("insufficient-funds")]);
    let err = client
        .poe()
        .upload_resumable(&resumable_input(b"refused".to_vec()))
        .unwrap_err();
    assert!(matches!(
        err.kind,
        ResumableUploadErrorKind::UploadRejected(ref error) if error.code == "insufficient-funds"
    ));
    assert_eq!(mock.call_count(), 1);
    assert!(mock.waits_ms().is_empty());
}

#[test]
fn a_single_shot_upload_is_retried_over_passing_failures() {
    let content = b"flaky network".to_vec();
    let (client, mock) = upload_client(vec![
        StubResponse::network_error(),
        StubResponse::timed_out(),
        problem(502, "bad-gateway"),
        single_shot_stored(&ar("fourth-try"), &content),
    ]);
    let result = client
        .poe()
        .upload_resumable(&resumable_input(content))
        .unwrap();
    assert_eq!(result.uri, ar("fourth-try"));
    assert_eq!(mock.call_count(), 4);
    assert_eq!(mock.waits_ms(), [250, 500, 1000]);
}

#[test]
fn a_chunk_put_is_retried_over_a_network_error_a_timeout_and_a_429() {
    let content = content_250();
    let (client, mock) = upload_client(vec![
        session_created(100, 3),
        StubResponse::network_error(),
        StubResponse::timed_out(),
        problem(429, "rate-limited").with_retry_after(7),
        chunk_ack(0),
        chunk_ack(1),
        chunk_ack(2),
        completed(&ar("after-retries"), &content),
    ]);
    let mut input = chunked_input(content.clone());
    let ticks = progress_sink(&mut input);
    let result = client.poe().upload_resumable(&input).unwrap();

    assert_eq!(result.uri, ar("after-retries"));
    let put0 = format!("PUT {}", session_path("/chunks/0"));
    assert_eq!(
        mock.calls(GW)[1..5],
        [put0.clone(), put0.clone(), put0.clone(), put0]
    );
    // Every try carries the same slice.
    for index in 1..5 {
        assert_eq!(mock.nth(index).body.as_bytes(), &content[0..100]);
    }
    // 250 ms, 500 ms, then the gateway's Retry-After, which is longer than the
    // scheduled 1 s.
    assert_eq!(mock.waits_ms(), [250, 500, 7000]);
    assert_eq!(
        ticks.lock().unwrap().as_slice(),
        &[(100, 0), (200, 1), (250, 2)],
        "a retried chunk is reported once"
    );
}

#[test]
fn a_retry_after_never_shortens_a_wait_and_is_capped() {
    let content = content_250();
    let (client, mock) = upload_client(vec![
        session_created(100, 3),
        problem(429, "rate-limited").with_retry_after(0),
        problem(503, "service-unavailable").with_retry_after(100_000),
        chunk_ack(0),
        chunk_ack(1),
        chunk_ack(2),
        completed(&ar("paced"), &content),
    ]);
    client
        .poe()
        .upload_resumable(&chunked_input(content))
        .unwrap();
    // Never under the schedule, never over the cap.
    assert_eq!(mock.waits_ms(), [250, 300_000]);
}

#[test]
fn a_502_on_complete_is_retried() {
    let content = content_250();
    let (client, mock) = upload_client(vec![
        session_created(100, 3),
        chunk_ack(0),
        chunk_ack(1),
        chunk_ack(2),
        problem(502, "bad-gateway"),
        completed(&ar("completed-on-retry"), &content),
    ]);
    let result = client
        .poe()
        .upload_resumable(&chunked_input(content))
        .unwrap();
    assert_eq!(result.uri, ar("completed-on-retry"));
    let complete = format!("POST {}", session_path("/complete"));
    assert_eq!(mock.calls(GW)[4..], [complete.clone(), complete]);
    assert_eq!(mock.waits_ms(), [250]);
}

#[test]
fn a_session_status_read_and_an_attempt_read_are_retried() {
    let content = content_250();
    let (client, mock) = upload_client(vec![
        problem(503, "service-unavailable"),
        session_status("open", &content, &[0, 1, 2], &[]),
        accepted_completion(),
        StubResponse::network_error(),
        attempt(
            "committed",
            &content,
            serde_json::json!({ "uri": ar("read-again") }),
        ),
    ]);
    let result = client
        .poe()
        .upload_resumable(&resuming_input(content))
        .unwrap();
    assert_eq!(result.uri, ar("read-again"));
    assert_eq!(mock.call_count(), 5);
    assert_eq!(
        mock.waits_ms(),
        [250, 250],
        "each request has its own schedule"
    );
}

// ---------------------------------------------------------------------------
// What happens to the session when an upload stops
// ---------------------------------------------------------------------------

#[test]
fn exhausted_retries_keep_the_session_and_name_it() {
    // Chunk 0 lands; chunk 1 fails in passing five times (the first try and
    // four retries). The session is left alone, the error names it, no later
    // chunk is sent, and progress is not reported again.
    let (client, mock) = upload_client(vec![
        session_created(100, 3),
        chunk_ack(0),
        problem(503, "service-unavailable"),
    ]);
    let mut input = chunked_input(content_250());
    let ticks = progress_sink(&mut input);
    let err = client.poe().upload_resumable(&input).unwrap_err();

    // The cause is the last failure.
    assert_eq!(refusal(interruption(&err)).http_status(), 503);
    assert_eq!(err.resumable_session(), Some(SESSION));
    assert!(err.abandon_error.is_none());

    let put1 = format!("PUT {}", session_path("/chunks/1"));
    assert_eq!(
        mock.calls(GW)[2..],
        [put1.clone(), put1.clone(), put1.clone(), put1.clone(), put1],
        "five tries of chunk 1, then nothing: no chunk 2, no DELETE"
    );
    assert_eq!(mock.waits_ms(), [250, 500, 1000, 2000]);
    assert_eq!(ticks.lock().unwrap().as_slice(), &[(100, 0)]);
}

#[test]
fn running_out_of_retries_is_the_same_interruption_on_every_session_request() {
    // The stop is reported one way whichever request it happened on: the
    // session status read, a chunk, the completion, or the attempt read. The
    // cause says which failure it was.
    let content = content_250();
    let open = |missing: &[u32]| {
        let received: Vec<u32> = (0..3).filter(|index| !missing.contains(index)).collect();
        session_status("open", &content, &received, missing)
    };
    // Each script ends on the failure that repeats; the flag says whether an
    // attempt id was known by then.
    let scripts = [
        (vec![StubResponse::network_error()], false),
        (vec![open(&[1]), StubResponse::network_error()], false),
        (vec![open(&[1]), StubResponse::timed_out()], false),
        (vec![open(&[]), problem(503, "service-unavailable")], false),
        (
            vec![
                open(&[]),
                accepted_completion(),
                problem(500, "internal-error"),
            ],
            true,
        ),
    ];
    for (script, knows_attempt) in scripts {
        let (client, mock) = upload_client(script);
        let err = client
            .poe()
            .upload_resumable(&resuming_input(content.clone()))
            .unwrap_err();
        assert!(matches!(
            interruption(&err),
            ResumableUploadErrorKind::Http(_)
        ));
        assert_eq!(err.resumable_session(), Some(SESSION));
        assert_eq!(err.attempt_id.is_some(), knows_attempt);
        assert!(
            mock.calls(GW)
                .iter()
                .all(|call| !call.starts_with("DELETE")),
            "the session is left in place"
        );
    }
}

#[test]
fn max_retries_sets_how_often_a_request_is_sent_again() {
    for (max_retries, expected_tries) in [(0u32, 1usize), (2, 3)] {
        let (client, mock) =
            upload_client(vec![session_created(100, 3), StubResponse::timed_out()]);
        let mut input = chunked_input(content_250());
        input.max_retries = Some(max_retries);
        let err = client.poe().upload_resumable(&input).unwrap_err();
        assert_eq!(err.resumable_session(), Some(SESSION));
        assert_eq!(mock.call_count() - 1, expected_tries);
    }
}

#[test]
fn a_source_that_cannot_be_read_keeps_the_session() {
    // The file has the size the session was opened for when the resume
    // starts, and is cut short while the first missing chunk is on its way.
    // The read of the next one fails; the session stays for another try.
    let content = content_250();
    let path = std::env::temp_dir().join(format!(
        "label309-upload-source-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    std::fs::write(&path, &content).unwrap();

    let (client, mock) = upload_client(vec![
        session_status("open", &content, &[1], &[0, 2]),
        chunk_ack(0),
    ]);
    let mut input = resuming_input(Vec::new());
    input.source = ResumableSource::Path(path.clone());
    let cut = path.clone();
    input.on_progress = Some(Arc::new(move |_progress: UploadProgress| {
        std::fs::write(&cut, b"short").unwrap();
    }));
    let err = client.poe().upload_resumable(&input).unwrap_err();
    std::fs::remove_file(&path).unwrap();

    assert!(matches!(
        interruption(&err),
        ResumableUploadErrorKind::Source(_)
    ));
    assert_eq!(err.resumable_session(), Some(SESSION));
    assert_eq!(
        mock.calls(GW),
        [
            format!("GET {}", session_path("")),
            format!("PUT {}", session_path("/chunks/0")),
        ],
        "nothing after the failed read, and no DELETE"
    );
}

#[test]
fn an_answer_that_ends_the_session_deletes_it_and_is_the_typed_http_error() {
    // The answers with which the gateway says the session itself is over, on
    // a chunk and on the completion.
    for (status, code) in [
        (400u16, "sha256-mismatch"),
        (422, "storage-rejected"),
        (410, "session-expired"),
        (404, "not-found"),
    ] {
        let (client, mock) = upload_client(vec![
            session_created(100, 3),
            chunk_ack(0),
            problem(status, code),
            deleted(),
        ]);
        let mut input = chunked_input(content_250());
        let ticks = progress_sink(&mut input);
        let err = client.poe().upload_resumable(&input).unwrap_err();

        let http = refusal(&err.kind);
        assert_eq!(http.http_status(), status);
        assert_eq!(http.code(), code);
        assert_eq!(err.session_id.as_deref(), Some(SESSION));
        assert_eq!(err.resumable_session(), None, "the session is gone");
        assert_eq!(
            mock.calls(GW)[2..],
            [
                format!("PUT {}", session_path("/chunks/1")),
                format!("DELETE {}", session_path("")),
            ],
            "one try, then the delete; no further chunk"
        );
        assert!(mock.waits_ms().is_empty());
        assert_eq!(ticks.lock().unwrap().as_slice(), &[(100, 0)]);

        let content = content_250();
        let (client, mock) = upload_client(vec![
            session_status("open", &content, &[0, 1, 2], &[]),
            problem(status, code),
            deleted(),
        ]);
        let err = client
            .poe()
            .upload_resumable(&resuming_input(content))
            .unwrap_err();
        assert_eq!(refusal(&err.kind).code(), code);
        assert_eq!(err.resumable_session(), None);
        assert_eq!(
            mock.calls(GW).last().map(String::as_str),
            Some(format!("DELETE {}", session_path("")).as_str())
        );
    }
}

#[test]
fn an_attempt_the_gateway_does_not_know_says_nothing_against_the_session() {
    let content = content_250();
    let (client, mock) = upload_client(vec![
        session_status("open", &content, &[0, 1, 2], &[]),
        accepted_completion(),
        problem(404, "not-found"),
    ]);
    let err = client
        .poe()
        .upload_resumable(&resuming_input(content))
        .unwrap_err();

    assert_eq!(refusal(&err.kind).code(), "not-found");
    assert_eq!(err.attempt_id.as_deref(), Some(ATTEMPT));
    assert_eq!(err.resumable_session(), Some(SESSION));
    assert_eq!(mock.call_count(), 3, "no DELETE");
}

#[test]
fn a_404_that_is_not_the_gateways_own_does_not_end_the_session() {
    let (client, mock) = upload_client(vec![
        session_created(100, 3),
        StubResponse::raw(404, b"<html>no such page</html>".to_vec()),
    ]);
    let err = client
        .poe()
        .upload_resumable(&chunked_input(content_250()))
        .unwrap_err();

    assert_eq!(refusal(&err.kind).http_status(), 404);
    assert_eq!(err.resumable_session(), Some(SESSION));
    assert_eq!(mock.call_count(), 2, "no DELETE");
}

#[test]
fn a_refusal_of_the_request_is_returned_at_once_and_keeps_the_session() {
    // A wrong key, an empty balance, a missing permission, an idempotency key
    // that was used before, a malformed request: each says something about
    // the request, not about the session. The typed error comes back without
    // a retry and without a DELETE, on whichever session request it arrives.
    let content = content_250();
    for (status, code) in [
        (401u16, "unauthorized"),
        (402, "insufficient-funds"),
        (403, "forbidden"),
        (409, "idempotency-key-conflict"),
        (422, "validation-failed"),
    ] {
        let on_the_status_read = vec![problem(status, code)];
        let on_a_chunk = vec![
            session_status("open", &content, &[0], &[1, 2]),
            problem(status, code),
        ];
        let on_complete = vec![
            session_status("open", &content, &[0, 1, 2], &[]),
            problem(status, code),
        ];
        let on_the_attempt_read = vec![
            session_status("open", &content, &[0, 1, 2], &[]),
            accepted_completion(),
            problem(status, code),
        ];
        for script in [
            on_the_status_read,
            on_a_chunk,
            on_complete,
            on_the_attempt_read,
        ] {
            let requests = script.len();
            let (client, mock) = upload_client(script);
            let err = client
                .poe()
                .upload_resumable(&resuming_input(content.clone()))
                .unwrap_err();

            let http = refusal(&err.kind);
            assert_eq!(http.http_status(), status);
            assert_eq!(http.code(), code);
            assert_eq!(err.resumable_session(), Some(SESSION));
            assert!(err.abandon_error.is_none());
            assert_eq!(mock.call_count(), requests, "no retry and no DELETE");
            assert!(mock.waits_ms().is_empty());
        }
    }
}

#[test]
fn after_a_top_up_the_kept_session_completes_without_uploading_again() {
    // The completion is where storage is charged. A 402 there leaves every
    // chunk on the gateway; the resume after the top-up sends none of them.
    let content = content_250();
    let (client, _) = upload_client(vec![
        session_created(100, 3),
        chunk_ack(0),
        chunk_ack(1),
        chunk_ack(2),
        problem(402, "insufficient-funds"),
    ]);
    let err = client
        .poe()
        .upload_resumable(&chunked_input(content.clone()))
        .unwrap_err();
    let session = err
        .resumable_session()
        .expect("the session is kept")
        .to_string();

    let (client, mock) = upload_client(vec![
        session_status("open", &content, &[0, 1, 2], &[]),
        completed(&ar("paid-for"), &content),
    ]);
    let mut input = chunked_input(content);
    input.resume_session_id = Some(session);
    let result = client.poe().upload_resumable(&input).unwrap();

    assert_eq!(result.uri, ar("paid-for"));
    assert_eq!(
        mock.calls(GW),
        [
            format!("GET {}", session_path("")),
            format!("POST {}", session_path("/complete")),
        ]
    );
}

#[test]
fn a_failing_delete_does_not_hide_the_refusal() {
    let (client, mock) = upload_client(vec![
        session_created(100, 3),
        problem(410, "session-expired"),
        problem(500, "internal-error"),
    ]);
    let err = client
        .poe()
        .upload_resumable(&chunked_input(content_250()))
        .unwrap_err();

    // The reason the upload stopped is still the 410.
    assert_eq!(refusal(&err.kind).http_status(), 410);
    // The failed delete is reported next to it, with the session it left.
    match err.abandon_error.as_deref() {
        Some(ClientError::Http(http)) => assert_eq!(http.http_status(), 500),
        other => panic!("expected the failed delete, got {other:?}"),
    }
    assert_eq!(err.session_id.as_deref(), Some(SESSION));
    assert_eq!(mock.call_count(), 3);
}

/// A cancel predicate that turns true once the session exists.
fn cancel_once_the_session_exists(input: &mut ResumableUploadInput) {
    let armed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flag = armed.clone();
    input.on_session_created = Some(Arc::new(move |_id: &str| {
        flag.store(true, std::sync::atomic::Ordering::SeqCst);
    }));
    input.cancel = Some(Arc::new(move || {
        armed.load(std::sync::atomic::Ordering::SeqCst)
    }));
}

#[test]
fn a_cancel_deletes_the_session_and_sends_no_chunk() {
    let (client, mock) = upload_client(vec![session_created(100, 3), deleted()]);
    let mut input = chunked_input(content_250());
    cancel_once_the_session_exists(&mut input);
    let err = client.poe().upload_resumable(&input).unwrap_err();

    assert!(matches!(err.kind, ResumableUploadErrorKind::Cancelled));
    assert_eq!(err.resumable_session(), None);
    assert!(err.abandon_error.is_none());
    assert_eq!(
        mock.calls(GW),
        [
            "POST /poe/uploads/sessions".to_string(),
            format!("DELETE {}", session_path("")),
        ]
    );
}

#[test]
fn a_cancel_whose_delete_fails_still_reports_the_cancel() {
    let (client, mock) = upload_client(vec![
        session_created(100, 3),
        problem(500, "internal-error"),
    ]);
    let mut input = chunked_input(content_250());
    cancel_once_the_session_exists(&mut input);
    let err = client.poe().upload_resumable(&input).unwrap_err();

    assert!(matches!(err.kind, ResumableUploadErrorKind::Cancelled));
    assert_eq!(err.session_id.as_deref(), Some(SESSION));
    assert!(err.abandon_error.is_some());
    assert_eq!(mock.call_count(), 2, "create + the failed delete");
}

#[test]
fn an_unusable_chunk_acknowledgement_does_not_count_as_a_delivered_chunk() {
    // A 2xx that is not the gateway's acknowledgement of this chunk (a proxy's
    // page, an acknowledgement of another index) stops the upload and leaves
    // the session for a resume.
    for stub in [StubResponse::raw(200, "<html>ok</html>"), chunk_ack(2)] {
        let (client, mock) = upload_client(vec![session_created(100, 3), stub]);
        let mut input = chunked_input(content_250());
        let ticks = progress_sink(&mut input);
        let err = client.poe().upload_resumable(&input).unwrap_err();
        match interruption(&err) {
            ResumableUploadErrorKind::Http(ClientError::Malformed(malformed)) => {
                assert_eq!(malformed.http_status, 200);
                assert_eq!(malformed.endpoint, session_path("/chunks/0"));
            }
            other => panic!("expected a malformed answer, got {other:?}"),
        }
        assert_eq!(err.resumable_session(), Some(SESSION));
        assert_eq!(
            mock.call_count(),
            2,
            "no retry, no further chunk, no delete"
        );
        assert!(ticks.lock().unwrap().is_empty());
    }
}

// ---------------------------------------------------------------------------
// abandon_upload_session
// ---------------------------------------------------------------------------

#[test]
fn abandon_upload_session_deletes_and_treats_gone_as_success() {
    for stub in [deleted(), problem(404, "not-found"), problem(410, "gone")] {
        let (client, mock) = upload_client(vec![stub]);
        client.poe().abandon_upload_session(SESSION).unwrap();
        assert_eq!(mock.calls(GW), [format!("DELETE {}", session_path(""))]);
    }
}

#[test]
fn abandon_upload_session_surfaces_a_real_error() {
    let (client, _) = upload_client(vec![problem(500, "internal-error")]);
    let err = client.poe().abandon_upload_session(SESSION).unwrap_err();
    assert_eq!(http_err(err).http_status(), 500);
}
