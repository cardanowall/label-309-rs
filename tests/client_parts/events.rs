// ---------------------------------------------------------------------------
// PoE event stream + wait (client.poe().events / client.poe().wait)
// ---------------------------------------------------------------------------
//
// Exercises the SSE subscription and the wait helper through a scripted
// streaming transport: happy paths, status normalization, reconnect with
// Last-Event-ID resume, ping/comment/oversized-frame handling, retryable and
// fatal HTTP statuses, and the timeout path.

use cardanowall::client::{
    PoeEventsError, PoeEventsOptions, PoeStatus, PoeStreamEvent, PoeWaitError, PoeWaitInput,
    PoeWaitTarget, StreamOpenOptions, StreamingResponse, StreamingTransport,
};

/// One scripted streaming connection: the HTTP status, an optional
/// `Retry-After`, and what the connection sends.
struct StreamScript {
    status: u16,
    retry_after: Option<u64>,
    body: Vec<u8>,
    answers: Answers,
}

/// What an accepted connection sends.
enum Answers {
    /// The body of the script, and then its end.
    Body,
    /// Never a byte. The first read fails the way a transport fails it once
    /// the silence limit it was given has passed.
    Nothing,
    /// The body of the script over and over, a little later each time. Such a
    /// connection is never silent and never ends.
    BodyForever,
}

impl StreamScript {
    fn ok(body: impl Into<Vec<u8>>) -> Self {
        Self {
            status: 200,
            retry_after: None,
            body: body.into(),
            answers: Answers::Body,
        }
    }

    fn status(status: u16) -> Self {
        Self {
            status,
            retry_after: None,
            body: Vec::new(),
            answers: Answers::Body,
        }
    }

    fn dribbling(piece: &str) -> Self {
        Self {
            status: 200,
            retry_after: None,
            body: piece.into(),
            answers: Answers::BodyForever,
        }
    }

    fn silent() -> Self {
        Self {
            status: 200,
            retry_after: None,
            body: Vec::new(),
            answers: Answers::Nothing,
        }
    }
}

/// The body of a connection that went quiet: the read ends in the error a
/// transport reports when nothing arrived within the silence limit.
struct SilentBody;

impl std::io::Read for SilentBody {
    fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
        Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "nothing arrived within the silence limit",
        ))
    }
}

/// The body of a connection that keeps sending the same piece.
struct DribblingBody(Vec<u8>);

impl std::io::Read for DribblingBody {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        std::thread::sleep(Duration::from_millis(5));
        let sent = self.0.len().min(buf.len());
        buf[..sent].copy_from_slice(&self.0[..sent]);
        Ok(sent)
    }
}

/// One captured stream open: the URL, the request headers, and the silence
/// limit the subscription handed the transport.
type CapturedOpen = (String, Vec<(String, String)>, Duration);

/// A scripted streaming transport: records every open (URL + headers +
/// silence limit) and serves the queued scripts in order. Once exhausted it
/// fails every further open with a retryable transport error, so a
/// deadline-bounded caller keeps retrying until it times out.
struct MockStreamingTransport {
    opens: Mutex<Vec<CapturedOpen>>,
    scripts: Mutex<Vec<StreamScript>>,
}

impl MockStreamingTransport {
    fn new(scripts: Vec<StreamScript>) -> Self {
        Self {
            opens: Mutex::new(Vec::new()),
            scripts: Mutex::new(scripts),
        }
    }

    fn open_count(&self) -> usize {
        self.opens.lock().unwrap().len()
    }

    fn open_url(&self, index: usize) -> String {
        self.opens.lock().unwrap()[index].0.clone()
    }

    fn open_header(&self, index: usize, name: &str) -> Option<String> {
        self.opens.lock().unwrap()[index]
            .1
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.clone())
    }

    fn idle_timeout(&self, index: usize) -> Duration {
        self.opens.lock().unwrap()[index].2
    }
}

impl StreamingTransport for MockStreamingTransport {
    fn open_stream(
        &self,
        url: &str,
        headers: &[(String, String)],
        options: &StreamOpenOptions,
    ) -> Result<StreamingResponse, OutboundError> {
        self.opens
            .lock()
            .unwrap()
            .push((url.to_string(), headers.to_vec(), options.idle_timeout));
        let mut scripts = self.scripts.lock().unwrap();
        if scripts.is_empty() {
            return Err(OutboundError::Transport {
                url: url.to_string(),
                message: "script exhausted".to_string(),
            });
        }
        let script = scripts.remove(0);
        let body: Box<dyn std::io::Read> = match script.answers {
            Answers::Body => Box::new(std::io::Cursor::new(script.body)),
            Answers::Nothing => Box::new(SilentBody),
            Answers::BodyForever => Box::new(DribblingBody(script.body)),
        };
        Ok(StreamingResponse {
            status: script.status,
            headers: ResponseHeaders {
                request_id: None,
                retry_after_seconds: script.retry_after,
            },
            body,
        })
    }
}

/// A streaming transport whose every open fails the same way, counting the
/// opens it was asked for.
struct FailingStreamingTransport {
    opens: std::sync::atomic::AtomicUsize,
    error: fn(&str) -> OutboundError,
}

impl StreamingTransport for FailingStreamingTransport {
    fn open_stream(
        &self,
        url: &str,
        _headers: &[(String, String)],
        _options: &StreamOpenOptions,
    ) -> Result<StreamingResponse, OutboundError> {
        self.opens.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Err((self.error)(url))
    }
}

const STREAM_GW: &str = "https://gw.example/api/v1";

/// The record every scripted snapshot reports on.
const POE_ID: &str = "poe_06bqrjg0csvqfanaqexvqexvqc";

/// Build a client whose buffered transport is unused and whose streaming
/// transport replays `scripts`. It runs on the real clock; the reconnect
/// pauses in these cases are a millisecond at most.
fn streaming_client(scripts: Vec<StreamScript>) -> (Label309Client, Arc<MockStreamingTransport>) {
    let stream = Arc::new(MockStreamingTransport::new(scripts));
    let client = Label309Client::with_transports(
        client_config(STREAM_GW, Some(&bearer_key())),
        Box::new(MockTransport::new(vec![])),
        Box::new(stream.clone()),
    )
    .unwrap();
    (client, stream)
}

/// The same over a clock that returns at once and logs the waits it was
/// asked for, for the cases that assert a pause too long to sit through.
fn streaming_client_with_recorded_waits(
    scripts: Vec<StreamScript>,
) -> (
    Label309Client,
    Arc<MockStreamingTransport>,
    Arc<Mutex<Vec<Duration>>>,
) {
    let (client, stream) = streaming_client(scripts);
    let waits = Arc::new(Mutex::new(Vec::new()));
    let client = client.with_clock(Box::new(RecordingClock(waits.clone())));
    (client, stream, waits)
}

/// One SSE frame: optional id, event name, and a single data line.
fn sse_frame(id: Option<&str>, event: &str, data: &str) -> String {
    let mut out = String::new();
    if let Some(id) = id {
        out.push_str(&format!("id: {id}\n"));
    }
    out.push_str(&format!("event: {event}\ndata: {data}\n\n"));
    out
}

fn snapshot_json(status: &str, tx_hash: Option<&str>) -> String {
    serde_json::json!({
        "id": POE_ID,
        "status": status,
        "tx_hash": tx_hash,
        "block_height": if status == "confirmed" { Some(1000) } else { None::<u64> },
        "block_time": null,
        "num_confirmations": if status == "confirmed" { 12 } else { 0 },
        "request_id": "req-1",
    })
    .to_string()
}

/// A wait bounded well above test runtime, with a millisecond backoff so
/// reconnect paths run fast.
fn fast_wait(target: PoeWaitTarget) -> PoeWaitInput {
    PoeWaitInput {
        target,
        timeout: Duration::from_secs(10),
        backoff: vec![Duration::from_millis(1)],
    }
}

fn fast_options() -> PoeEventsOptions {
    PoeEventsOptions {
        last_event_id: None,
        backoff: vec![Duration::from_millis(1)],
        timeout: Some(Duration::from_secs(10)),
    }
}

#[test]
fn wait_returns_the_snapshot_when_the_state_frame_is_already_terminal() {
    let body = sse_frame(
        Some("5"),
        "state",
        &snapshot_json("confirmed", Some("ab12")),
    );
    let (client, stream) = streaming_client(vec![StreamScript::ok(body)]);

    let snapshot = client
        .poe()
        .wait(POE_ID, &fast_wait(PoeWaitTarget::Confirmed))
        .expect("wait resolves on the initial snapshot");

    assert_eq!(snapshot.status, Some(PoeStatus::Confirmed));
    assert_eq!(snapshot.id, POE_ID);
    assert_eq!(snapshot.tx_hash.as_deref(), Some("ab12"));
    assert_eq!(snapshot.block_height, Some(1000));
    assert_eq!(snapshot.num_confirmations, 12);

    assert_eq!(
        stream.open_count(),
        1,
        "a terminal snapshot needs one connection"
    );
    assert_eq!(
        stream.open_url(0),
        format!("{STREAM_GW}/poe/events/{POE_ID}")
    );
    assert_eq!(
        stream.open_header(0, "accept").as_deref(),
        Some("text/event-stream")
    );
    assert_eq!(
        stream.open_header(0, "authorization"),
        Some(format!("Bearer {}", bearer_key()))
    );
    assert_eq!(
        stream.open_header(0, "last-event-id"),
        None,
        "a fresh subscription must not send a resume id"
    );
}

#[test]
fn wait_follows_the_progression_to_confirmed_on_one_connection() {
    let mut body = sse_frame(Some("1"), "state", &snapshot_json("submitting", None));
    body.push_str(&sse_frame(
        Some("2"),
        "poe_status_changed",
        &snapshot_json("confirming", Some("cd34")),
    ));
    body.push_str(&sse_frame(
        Some("3"),
        "poe_status_changed",
        &snapshot_json("confirmed", Some("cd34")),
    ));
    let (client, stream) = streaming_client(vec![StreamScript::ok(body)]);

    let snapshot = client
        .poe()
        .wait(POE_ID, &fast_wait(PoeWaitTarget::Confirmed))
        .expect("wait follows the stream to confirmed");

    assert_eq!(snapshot.status, Some(PoeStatus::Confirmed));
    assert_eq!(stream.open_count(), 1);
}

#[test]
fn wait_for_submitted_is_satisfied_by_confirming() {
    let mut body = sse_frame(Some("1"), "state", &snapshot_json("submitting", None));
    body.push_str(&sse_frame(
        Some("2"),
        "poe_status_changed",
        &snapshot_json("confirming", Some("cd34")),
    ));
    let (client, stream) = streaming_client(vec![StreamScript::ok(body)]);

    let snapshot = client
        .poe()
        .wait(POE_ID, &fast_wait(PoeWaitTarget::Submitted))
        .expect("confirming satisfies the submitted target");

    assert_eq!(snapshot.status, Some(PoeStatus::Confirming));
    assert_eq!(snapshot.tx_hash.as_deref(), Some("cd34"));
    assert_eq!(stream.open_count(), 1);
}

#[test]
fn wait_yields_a_failed_error_carrying_the_snapshot() {
    let mut body = sse_frame(Some("1"), "state", &snapshot_json("submitting", None));
    body.push_str(&sse_frame(
        Some("2"),
        "poe_status_changed",
        &snapshot_json("failed", Some("ef56")),
    ));
    let (client, _) = streaming_client(vec![StreamScript::ok(body)]);

    let error = client
        .poe()
        .wait(POE_ID, &fast_wait(PoeWaitTarget::Confirmed))
        .expect_err("a failed status is terminal");

    match error {
        PoeWaitError::Failed(snapshot) => {
            assert_eq!(snapshot.status, Some(PoeStatus::Failed));
            assert_eq!(snapshot.tx_hash.as_deref(), Some("ef56"));
        }
        other => panic!("expected Failed, got {other:?}"),
    }
}

#[test]
fn wait_treats_a_submission_failed_event_as_terminal() {
    let mut body = sse_frame(Some("1"), "state", &snapshot_json("submitting", None));
    // The failure event's snapshot may still report the pre-failure status; the
    // event name itself is the terminal signal.
    body.push_str(&sse_frame(
        Some("2"),
        "cardano_submission_failed",
        &snapshot_json("submitting", None),
    ));
    let (client, _) = streaming_client(vec![StreamScript::ok(body)]);

    let error = client
        .poe()
        .wait(POE_ID, &fast_wait(PoeWaitTarget::Submitted))
        .expect_err("a submission failure is terminal");

    match error {
        PoeWaitError::Failed(snapshot) => {
            assert_eq!(snapshot.id, POE_ID);
            assert_eq!(snapshot.status, Some(PoeStatus::Submitting));
        }
        other => panic!("expected Failed, got {other:?}"),
    }
}

#[test]
fn wait_normalizes_the_raw_engine_statuses() {
    // `submitted` (a raw engine status) normalizes to confirming and satisfies
    // the submitted target.
    let body = sse_frame(
        Some("1"),
        "state",
        &snapshot_json("submitted", Some("aa11")),
    );
    let (client, _) = streaming_client(vec![StreamScript::ok(body)]);
    let snapshot = client
        .poe()
        .wait(POE_ID, &fast_wait(PoeWaitTarget::Submitted))
        .expect("a raw submitted status counts as submitted");
    assert_eq!(
        snapshot.status,
        Some(PoeStatus::Confirming),
        "the caller sees the normalized status, never the engine one"
    );

    // `permanent_failure` (raw engine) normalizes to failed and is terminal.
    let body = sse_frame(
        Some("1"),
        "state",
        &snapshot_json("permanent_failure", None),
    );
    let (client, _) = streaming_client(vec![StreamScript::ok(body)]);
    let error = client
        .poe()
        .wait(POE_ID, &fast_wait(PoeWaitTarget::Confirmed))
        .expect_err("permanent_failure is terminal");
    match error {
        PoeWaitError::Failed(snapshot) => {
            assert_eq!(snapshot.status, Some(PoeStatus::Failed));
        }
        other => panic!("expected Failed, got {other:?}"),
    }
}

#[test]
fn a_reconnect_resumes_with_the_last_event_id() {
    // Connection 1 delivers one frame (id 7) and then drops; connection 2
    // must carry `Last-Event-ID: 7` and completes the wait.
    let first = sse_frame(
        Some("7"),
        "state",
        &snapshot_json("confirming", Some("bb22")),
    );
    let second = sse_frame(
        Some("8"),
        "poe_status_changed",
        &snapshot_json("confirmed", Some("bb22")),
    );
    let (client, stream) =
        streaming_client(vec![StreamScript::ok(first), StreamScript::ok(second)]);

    let snapshot = client
        .poe()
        .wait(POE_ID, &fast_wait(PoeWaitTarget::Confirmed))
        .expect("wait survives the reconnect");

    assert_eq!(snapshot.status, Some(PoeStatus::Confirmed));
    assert_eq!(stream.open_count(), 2);
    assert_eq!(stream.open_header(0, "last-event-id"), None);
    assert_eq!(
        stream.open_header(1, "last-event-id").as_deref(),
        Some("7"),
        "the reconnect must resume after the last delivered frame"
    );
}

#[test]
fn pings_and_comments_are_consumed_without_surfacing() {
    let mut body = String::new();
    body.push_str(": stream warm-up comment\n\n");
    body.push_str(&sse_frame(None, "ping", "{}"));
    body.push_str(&sse_frame(
        Some("4"),
        "state",
        &snapshot_json("confirmed", None),
    ));
    let (client, stream) = streaming_client(vec![StreamScript::ok(body)]);

    let snapshot = client
        .poe()
        .wait(POE_ID, &fast_wait(PoeWaitTarget::Confirmed))
        .expect("pings and comments never surface");

    assert_eq!(snapshot.status, Some(PoeStatus::Confirmed));
    assert_eq!(stream.open_count(), 1);
}

#[test]
fn an_oversized_line_drops_the_connection_and_the_stream_recovers() {
    // A 70,000-character line exceeds the 64 KiB per-line cap: the connection
    // is dropped without buffering it, and the reconnect completes the wait.
    let mut first = sse_frame(None, "ping", "{}");
    first.push_str(&"a".repeat(70_000));
    let second = sse_frame(Some("2"), "state", &snapshot_json("confirmed", None));
    let (client, stream) =
        streaming_client(vec![StreamScript::ok(first), StreamScript::ok(second)]);

    let snapshot = client
        .poe()
        .wait(POE_ID, &fast_wait(PoeWaitTarget::Confirmed))
        .expect("the stream recovers from a hostile connection");

    assert_eq!(snapshot.status, Some(PoeStatus::Confirmed));
    assert_eq!(stream.open_count(), 2);
}

#[test]
fn a_wait_whose_end_the_clock_cannot_name_goes_on_until_the_record_is_there() {
    let body = sse_frame(Some("1"), "state", &snapshot_json("confirmed", None));
    let (client, _) = streaming_client(vec![StreamScript::ok(body)]);

    let input = PoeWaitInput {
        timeout: Duration::MAX,
        ..fast_wait(PoeWaitTarget::Confirmed)
    };
    let snapshot = client.poe().wait(POE_ID, &input).expect("it is confirmed");

    assert_eq!(snapshot.status, Some(PoeStatus::Confirmed));
}

#[test]
fn wait_times_out_carrying_the_last_seen_snapshot() {
    // One connection delivers a non-terminal snapshot and ends; every further
    // open fails (script exhausted). The wait must time out and surface the
    // last snapshot it saw.
    let body = sse_frame(
        Some("1"),
        "state",
        &snapshot_json("confirming", Some("cc33")),
    );
    let (client, _) = streaming_client(vec![StreamScript::ok(body)]);

    let input = PoeWaitInput {
        target: PoeWaitTarget::Confirmed,
        timeout: Duration::from_millis(200),
        backoff: vec![Duration::from_millis(1)],
    };
    let error = client
        .poe()
        .wait(POE_ID, &input)
        .expect_err("the record never confirms");

    match error {
        PoeWaitError::TimedOut {
            target,
            timeout,
            last_snapshot,
        } => {
            assert_eq!(target, PoeWaitTarget::Confirmed);
            assert_eq!(timeout, Duration::from_millis(200));
            let last = last_snapshot.expect("the confirming snapshot was seen");
            assert_eq!(last.status, Some(PoeStatus::Confirming));
            assert_eq!(last.tx_hash.as_deref(), Some("cc33"));
        }
        other => panic!("expected TimedOut, got {other:?}"),
    }
}

#[test]
fn a_429_stream_open_backs_off_and_retries() {
    // The gateway's concurrent-stream cap answers 429; the subscription must
    // back off and retry rather than fail.
    let confirmed = sse_frame(Some("1"), "state", &snapshot_json("confirmed", None));
    let (client, stream) =
        streaming_client(vec![StreamScript::status(429), StreamScript::ok(confirmed)]);

    let snapshot = client
        .poe()
        .wait(POE_ID, &fast_wait(PoeWaitTarget::Confirmed))
        .expect("a 429 is retryable");

    assert_eq!(snapshot.status, Some(PoeStatus::Confirmed));
    assert_eq!(stream.open_count(), 2);
}

#[test]
fn a_401_stream_open_is_fatal_with_the_typed_error() {
    let mut script = StreamScript::status(401);
    script.body = serde_json::to_vec(&problem_body(serde_json::json!({
        "status": 401,
        "code": "unauthorized",
        "title": "Unauthorized",
    })))
    .unwrap();
    let (client, stream) = streaming_client(vec![script]);

    let error = client
        .poe()
        .wait(POE_ID, &fast_wait(PoeWaitTarget::Confirmed))
        .expect_err("a 401 cannot be retried into success");

    match error {
        PoeWaitError::Events(PoeEventsError::Http(http)) => {
            assert_eq!(http.http_status(), 401);
            assert_eq!(http.code(), "unauthorized");
            assert!(matches!(http.kind, HttpErrorKind::Unauthorized));
        }
        other => panic!("expected a typed HTTP error, got {other:?}"),
    }
    assert_eq!(stream.open_count(), 1, "no retry on a fatal status");
}

#[test]
fn the_low_level_subscription_yields_snapshot_then_updates() {
    let mut body = sse_frame(Some("1"), "state", &snapshot_json("submitting", None));
    body.push_str(&sse_frame(
        Some("2"),
        "poe_status_changed",
        &snapshot_json("confirming", Some("dd44")),
    ));
    let (client, _) = streaming_client(vec![StreamScript::ok(body)]);

    let poe = client.poe();
    let mut stream = poe.events(POE_ID, fast_options()).unwrap();

    let first = stream.next_event().expect("the initial snapshot arrives");
    assert!(
        matches!(first, PoeStreamEvent::Snapshot(_)),
        "the first frame is the state snapshot"
    );
    assert_eq!(first.snapshot().status, Some(PoeStatus::Submitting));
    assert_eq!(stream.last_event_id(), Some("1"));

    let second = stream.next_event().expect("the update arrives");
    assert!(matches!(second, PoeStreamEvent::StatusChanged(_)));
    assert_eq!(second.snapshot().status, Some(PoeStatus::Confirming));
    assert_eq!(stream.last_event_id(), Some("2"));
}

#[test]
fn a_connection_that_goes_silent_is_dropped_and_the_stream_reconnects() {
    // The gateway accepts the connection and then sends nothing. The transport
    // is told how long a silence may last; when it reports that the limit
    // passed, the subscription opens a new connection and goes on.
    let confirmed = sse_frame(Some("3"), "state", &snapshot_json("confirmed", None));
    let (client, stream) =
        streaming_client(vec![StreamScript::silent(), StreamScript::ok(confirmed)]);

    let poe = client.poe();
    let mut events = poe
        .events(
            POE_ID,
            PoeEventsOptions {
                last_event_id: None,
                backoff: vec![Duration::from_millis(1)],
                timeout: None,
            },
        )
        .unwrap();
    let event = events.next_event().expect("the second connection answers");

    assert_eq!(event.snapshot().status, Some(PoeStatus::Confirmed));
    assert_eq!(stream.open_count(), 2);
    // Without a deadline of its own, every connection gets the same limit.
    assert_eq!(stream.idle_timeout(0), Duration::from_secs(90));
    assert_eq!(stream.idle_timeout(1), Duration::from_secs(90));
}

#[test]
fn the_silence_limit_never_outlasts_the_deadline() {
    // A wait that has 300 ms left must not hand a connection 90 s of silence:
    // the read would hold the caller long past the timeout it asked for.
    let (client, stream) = streaming_client(vec![StreamScript::silent()]);
    let input = PoeWaitInput {
        target: PoeWaitTarget::Confirmed,
        timeout: Duration::from_millis(300),
        backoff: vec![Duration::from_millis(1)],
    };

    let error = client
        .poe()
        .wait(POE_ID, &input)
        .expect_err("nothing ever arrives");

    assert!(
        matches!(
            error,
            PoeWaitError::TimedOut {
                last_snapshot: None,
                ..
            }
        ),
        "expected TimedOut with no snapshot, got {error:?}"
    );
    let limit = stream.idle_timeout(0);
    assert!(
        limit <= Duration::from_millis(300) && !limit.is_zero(),
        "the first connection's silence limit is the time the wait has left, got {limit:?}"
    );
}

#[test]
fn a_stream_that_never_completes_an_event_does_not_outlast_the_deadline() {
    // Comment lines, and a line that never ends: bytes keep arriving, so no
    // silence limit ever strikes.
    for piece in [": keep-alive\n", "data: x"] {
        let (client, stream) = streaming_client(vec![StreamScript::dribbling(piece)]);
        let input = PoeWaitInput {
            target: PoeWaitTarget::Confirmed,
            timeout: Duration::from_millis(200),
            backoff: vec![Duration::from_millis(1)],
        };

        let started = std::time::Instant::now();
        let error = client
            .poe()
            .wait(POE_ID, &input)
            .expect_err("no event ever completes");

        assert!(
            matches!(
                error,
                PoeWaitError::TimedOut {
                    last_snapshot: None,
                    ..
                }
            ),
            "{piece:?}: {error:?}"
        );
        assert!(started.elapsed() >= Duration::from_millis(200), "{piece:?}");
        assert_eq!(stream.open_count(), 1, "{piece:?}");
    }
}

#[test]
fn a_retry_after_on_a_stream_open_sets_the_pause_and_is_capped() {
    for (retry_after, expected_pause) in [
        (7u64, Duration::from_secs(7)),
        // A gateway cannot park the subscription for a day.
        (86_400, Duration::from_secs(300)),
    ] {
        let confirmed = sse_frame(Some("1"), "state", &snapshot_json("confirmed", None));
        let mut busy = StreamScript::status(429);
        busy.retry_after = Some(retry_after);
        let (client, stream, waits) =
            streaming_client_with_recorded_waits(vec![busy, StreamScript::ok(confirmed)]);

        let poe = client.poe();
        let mut events = poe
            .events(
                POE_ID,
                PoeEventsOptions {
                    last_event_id: None,
                    backoff: vec![Duration::from_millis(1)],
                    timeout: None,
                },
            )
            .unwrap();
        events.next_event().expect("the retry connects");

        assert_eq!(stream.open_count(), 2);
        assert_eq!(waits.lock().unwrap().as_slice(), &[expected_pause]);
    }
}

#[test]
fn a_snapshot_that_is_not_about_the_awaited_record_is_a_malformed_answer() {
    // The stream is asked for one record. A snapshot naming another, or naming
    // none, says nothing about this publish, however final its status looks.
    let of_another_record = snapshot_json("confirmed", Some("ab12")).replace(POE_ID, "poe_other");
    let mut without_id: serde_json::Value =
        serde_json::from_str(&snapshot_json("confirmed", Some("ab12"))).unwrap();
    without_id.as_object_mut().unwrap().remove("id");

    for data in [of_another_record, without_id.to_string()] {
        let body = sse_frame(Some("1"), "state", &data);
        let (client, stream) = streaming_client(vec![StreamScript::ok(body)]);

        let error = client
            .poe()
            .wait(POE_ID, &fast_wait(PoeWaitTarget::Confirmed))
            .expect_err("the snapshot is not an answer about this record");

        match error {
            PoeWaitError::Malformed(malformed) => {
                assert_eq!(malformed.http_status, 200);
                assert_eq!(malformed.endpoint, format!("/poe/events/{POE_ID}"));
            }
            other => panic!("expected Malformed, got {other:?}"),
        }
        assert_eq!(stream.open_count(), 1, "not retried");
    }
}

#[test]
fn a_connection_the_client_cannot_make_at_all_is_raised_at_once() {
    // A broken client configuration or a refused certificate does not get
    // better by waiting, so the subscription does not spend its deadline on
    // it. An ordinary connection failure is retried until the deadline.
    type OpenFailure = fn(&str) -> OutboundError;
    let cases: [(OpenFailure, bool); 2] = [
        (
            |url| OutboundError::Configuration {
                url: url.to_string(),
                message: "no usable TLS backend".to_string(),
            },
            true,
        ),
        (
            |url| OutboundError::Transport {
                url: url.to_string(),
                message: "connection reset".to_string(),
            },
            false,
        ),
    ];
    for (error, raised_at_once) in cases {
        let stream = Arc::new(FailingStreamingTransport {
            opens: std::sync::atomic::AtomicUsize::new(0),
            error,
        });
        let client = Label309Client::with_transports(
            client_config(STREAM_GW, Some(&bearer_key())),
            Box::new(MockTransport::new(vec![])),
            Box::new(stream.clone()),
        )
        .unwrap();
        let input = PoeWaitInput {
            target: PoeWaitTarget::Confirmed,
            timeout: Duration::from_millis(50),
            backoff: vec![Duration::from_millis(1)],
        };

        let outcome = client.poe().wait(POE_ID, &input).unwrap_err();
        let opens = stream.opens.load(std::sync::atomic::Ordering::SeqCst);

        if raised_at_once {
            assert!(matches!(
                outcome,
                PoeWaitError::Events(PoeEventsError::Outbound(
                    OutboundError::Configuration { .. }
                ))
            ));
            assert_eq!(opens, 1);
        } else {
            assert!(matches!(outcome, PoeWaitError::TimedOut { .. }));
            assert!(
                opens > 1,
                "a passing failure is retried, saw {opens} open(s)"
            );
        }
    }
}

#[test]
fn a_nul_poisoned_id_never_reaches_the_reconnect_header() {
    // Connection 1 delivers a frame with a valid id, then a frame whose id
    // contains U+0000 (which the SSE processing model says to ignore), then
    // drops. The reconnect must resume from the last VALID id.
    let mut first = sse_frame(Some("5"), "state", &snapshot_json("submitting", None));
    first.push_str("id: 6\u{0}evil\nevent: poe_status_changed\n");
    first.push_str(&format!("data: {}\n\n", snapshot_json("confirming", None)));
    let second = sse_frame(
        Some("7"),
        "poe_status_changed",
        &snapshot_json("confirmed", None),
    );
    let (client, stream) =
        streaming_client(vec![StreamScript::ok(first), StreamScript::ok(second)]);

    let snapshot = client
        .poe()
        .wait(POE_ID, &fast_wait(PoeWaitTarget::Confirmed))
        .expect("wait survives the reconnect");

    assert_eq!(snapshot.status, Some(PoeStatus::Confirmed));
    assert_eq!(stream.open_count(), 2);
    assert_eq!(
        stream.open_header(1, "last-event-id").as_deref(),
        Some("5"),
        "the reconnect must carry the last valid id, never a NUL-poisoned one"
    );
}

#[test]
fn a_client_without_a_streaming_transport_reports_it() {
    let (client, _) = client_with(STREAM_GW, Some(&bearer_key()), MockTransport::new(vec![]));
    let poe = client.poe();
    let error = poe.events(POE_ID, PoeEventsOptions::default()).err();
    assert!(
        matches!(error, Some(PoeEventsError::StreamingUnsupported)),
        "with_transport installs no streaming transport"
    );
}
