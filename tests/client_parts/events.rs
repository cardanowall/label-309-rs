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
use std::time::Duration;

/// One scripted streaming connection: the HTTP status, an optional
/// `Retry-After`, and either an SSE body or a silent open connection.
struct StreamScript {
    status: u16,
    retry_after: Option<u64>,
    body: Vec<u8>,
    /// Serve an accepted connection that never sends a byte: the body reader
    /// blocks for the connection's total-lifetime cap (which the subscription
    /// must have passed down), then fails the read the way a real transport's
    /// lifetime enforcement does.
    silent: bool,
}

impl StreamScript {
    fn ok(body: impl Into<Vec<u8>>) -> Self {
        Self {
            status: 200,
            retry_after: None,
            body: body.into(),
            silent: false,
        }
    }

    fn status(status: u16) -> Self {
        Self {
            status,
            retry_after: None,
            body: Vec::new(),
            silent: false,
        }
    }

    fn silent() -> Self {
        Self {
            status: 200,
            retry_after: None,
            body: Vec::new(),
            silent: true,
        }
    }
}

/// A body reader simulating a transport-enforced connection-lifetime cap on an
/// accepted-but-silent connection: it blocks for the cap, then fails the read.
struct SilentBody {
    block_for: Duration,
}

impl std::io::Read for SilentBody {
    fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
        std::thread::sleep(self.block_for);
        Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "connection lifetime cap elapsed",
        ))
    }
}

/// One captured stream open: the URL, the request headers, and the
/// total-timeout budget the subscription handed the transport.
type CapturedOpen = (String, Vec<(String, String)>, Option<Duration>);

/// A scripted streaming transport: records every open (URL + headers + budget)
/// and serves the queued scripts in order. Once exhausted it fails every
/// further open with a retryable transport error, so a deadline-bounded caller
/// keeps retrying until it times out.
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

    fn open_budget(&self, index: usize) -> Option<Duration> {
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
            .push((url.to_string(), headers.to_vec(), options.total_timeout));
        let mut scripts = self.scripts.lock().unwrap();
        if scripts.is_empty() {
            return Err(OutboundError::Transport {
                url: url.to_string(),
                message: "script exhausted".to_string(),
            });
        }
        let script = scripts.remove(0);
        let body: Box<dyn std::io::Read> = if script.silent {
            // A silent connection is bounded only by the budget the caller
            // passed down; a missing budget would hold a real transport for its
            // full backstop, so the mock fails fast instead of hanging.
            let cap = options
                .total_timeout
                .expect("a deadline-bounded wait must pass its remaining budget to the transport");
            Box::new(SilentBody {
                block_for: cap.min(Duration::from_secs(2)),
            })
        } else {
            Box::new(std::io::Cursor::new(script.body))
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

/// Build a client whose buffered transport is unused and whose streaming
/// transport replays `scripts`.
fn streaming_client(
    scripts: Vec<StreamScript>,
) -> (Label309Client, *const MockStreamingTransport) {
    let stream = Box::new(MockStreamingTransport::new(scripts));
    let ptr: *const MockStreamingTransport = stream.as_ref();
    let client = Label309Client::with_transports(
        Label309ClientConfig {
            api_key: Some(bearer_key()),
            base_url: Some("https://gw.example/api/v1".to_string()),
        },
        Box::new(MockTransport::new(vec![])),
        stream,
    )
    .unwrap();
    (client, ptr)
}

/// Re-borrow the streaming mock through the raw pointer captured at
/// construction (same soundness argument as [`mock`]).
fn stream_mock<'a>(ptr: *const MockStreamingTransport) -> &'a MockStreamingTransport {
    unsafe { &*ptr }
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
        "id": "poe_06bqrjg0csvqfanaqexvqexvqc",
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
    let body = sse_frame(Some("5"), "state", &snapshot_json("confirmed", Some("ab12")));
    let (client, ptr) = streaming_client(vec![StreamScript::ok(body)]);

    let snapshot = client
        .poe()
        .wait("poe_06bqrjg0csvqfanaqexvqexvqc", &fast_wait(PoeWaitTarget::Confirmed))
        .expect("wait resolves on the initial snapshot");

    assert_eq!(snapshot.status, Some(PoeStatus::Confirmed));
    assert_eq!(snapshot.id, "poe_06bqrjg0csvqfanaqexvqexvqc");
    assert_eq!(snapshot.tx_hash.as_deref(), Some("ab12"));
    assert_eq!(snapshot.block_height, Some(1000));
    assert_eq!(snapshot.num_confirmations, 12);

    let mock = stream_mock(ptr);
    assert_eq!(mock.open_count(), 1, "a terminal snapshot needs one connection");
    assert_eq!(
        mock.open_url(0),
        "https://gw.example/api/v1/poe/events/poe_06bqrjg0csvqfanaqexvqexvqc"
    );
    assert_eq!(
        mock.open_header(0, "accept").as_deref(),
        Some("text/event-stream")
    );
    assert_eq!(
        mock.open_header(0, "authorization"),
        Some(format!("Bearer {}", bearer_key()))
    );
    assert_eq!(
        mock.open_header(0, "last-event-id"),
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
    let (client, ptr) = streaming_client(vec![StreamScript::ok(body)]);

    let snapshot = client
        .poe()
        .wait("poe_x", &fast_wait(PoeWaitTarget::Confirmed))
        .expect("wait follows the stream to confirmed");

    assert_eq!(snapshot.status, Some(PoeStatus::Confirmed));
    assert_eq!(stream_mock(ptr).open_count(), 1);
}

#[test]
fn wait_for_submitted_is_satisfied_by_confirming() {
    let mut body = sse_frame(Some("1"), "state", &snapshot_json("submitting", None));
    body.push_str(&sse_frame(
        Some("2"),
        "poe_status_changed",
        &snapshot_json("confirming", Some("cd34")),
    ));
    let (client, ptr) = streaming_client(vec![StreamScript::ok(body)]);

    let snapshot = client
        .poe()
        .wait("poe_x", &fast_wait(PoeWaitTarget::Submitted))
        .expect("confirming satisfies the submitted target");

    assert_eq!(snapshot.status, Some(PoeStatus::Confirming));
    assert_eq!(snapshot.tx_hash.as_deref(), Some("cd34"));
    assert_eq!(stream_mock(ptr).open_count(), 1);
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
        .wait("poe_x", &fast_wait(PoeWaitTarget::Confirmed))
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
        .wait("poe_x", &fast_wait(PoeWaitTarget::Submitted))
        .expect_err("a submission failure is terminal");

    match error {
        PoeWaitError::Failed(snapshot) => {
            assert_eq!(snapshot.id, "poe_06bqrjg0csvqfanaqexvqexvqc");
            assert_eq!(snapshot.status, Some(PoeStatus::Submitting));
        }
        other => panic!("expected Failed, got {other:?}"),
    }
}

#[test]
fn wait_normalizes_the_raw_engine_statuses() {
    // `submitted` (a raw engine status) normalizes to confirming and satisfies
    // the submitted target.
    let body = sse_frame(Some("1"), "state", &snapshot_json("submitted", Some("aa11")));
    let (client, _) = streaming_client(vec![StreamScript::ok(body)]);
    let snapshot = client
        .poe()
        .wait("poe_x", &fast_wait(PoeWaitTarget::Submitted))
        .expect("a raw submitted status counts as submitted");
    assert_eq!(
        snapshot.status,
        Some(PoeStatus::Confirming),
        "the caller sees the normalized status, never the engine one"
    );

    // `permanent_failure` (raw engine) normalizes to failed and is terminal.
    let body = sse_frame(Some("1"), "state", &snapshot_json("permanent_failure", None));
    let (client, _) = streaming_client(vec![StreamScript::ok(body)]);
    let error = client
        .poe()
        .wait("poe_x", &fast_wait(PoeWaitTarget::Confirmed))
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
    let first = sse_frame(Some("7"), "state", &snapshot_json("confirming", Some("bb22")));
    let second = sse_frame(
        Some("8"),
        "poe_status_changed",
        &snapshot_json("confirmed", Some("bb22")),
    );
    let (client, ptr) = streaming_client(vec![StreamScript::ok(first), StreamScript::ok(second)]);

    let snapshot = client
        .poe()
        .wait("poe_x", &fast_wait(PoeWaitTarget::Confirmed))
        .expect("wait survives the reconnect");

    assert_eq!(snapshot.status, Some(PoeStatus::Confirmed));
    let mock = stream_mock(ptr);
    assert_eq!(mock.open_count(), 2);
    assert_eq!(mock.open_header(0, "last-event-id"), None);
    assert_eq!(
        mock.open_header(1, "last-event-id").as_deref(),
        Some("7"),
        "the reconnect must resume after the last delivered frame"
    );
}

#[test]
fn pings_and_comments_are_consumed_without_surfacing() {
    let mut body = String::new();
    body.push_str(": stream warm-up comment\n\n");
    body.push_str(&sse_frame(None, "ping", "{}"));
    body.push_str(&sse_frame(Some("4"), "state", &snapshot_json("confirmed", None)));
    let (client, ptr) = streaming_client(vec![StreamScript::ok(body)]);

    let snapshot = client
        .poe()
        .wait("poe_x", &fast_wait(PoeWaitTarget::Confirmed))
        .expect("pings and comments never surface");

    assert_eq!(snapshot.status, Some(PoeStatus::Confirmed));
    assert_eq!(stream_mock(ptr).open_count(), 1);
}

#[test]
fn an_oversized_line_drops_the_connection_and_the_stream_recovers() {
    // A 70,000-character line exceeds the 64 KiB per-line cap: the connection
    // is dropped without buffering it, and the reconnect completes the wait.
    let mut first = sse_frame(None, "ping", "{}");
    first.push_str(&"a".repeat(70_000));
    let second = sse_frame(Some("2"), "state", &snapshot_json("confirmed", None));
    let (client, ptr) = streaming_client(vec![StreamScript::ok(first), StreamScript::ok(second)]);

    let snapshot = client
        .poe()
        .wait("poe_x", &fast_wait(PoeWaitTarget::Confirmed))
        .expect("the stream recovers from a hostile connection");

    assert_eq!(snapshot.status, Some(PoeStatus::Confirmed));
    assert_eq!(stream_mock(ptr).open_count(), 2);
}

#[test]
fn wait_times_out_carrying_the_last_seen_snapshot() {
    // One connection delivers a non-terminal snapshot and ends; every further
    // open fails (script exhausted). The wait must time out and surface the
    // last snapshot it saw.
    let body = sse_frame(Some("1"), "state", &snapshot_json("confirming", Some("cc33")));
    let (client, _) = streaming_client(vec![StreamScript::ok(body)]);

    let input = PoeWaitInput {
        target: PoeWaitTarget::Confirmed,
        timeout: Duration::from_millis(200),
        backoff: vec![Duration::from_millis(1)],
    };
    let error = client
        .poe()
        .wait("poe_x", &input)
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
    let (client, ptr) = streaming_client(vec![
        StreamScript::status(429),
        StreamScript::ok(confirmed),
    ]);

    let snapshot = client
        .poe()
        .wait("poe_x", &fast_wait(PoeWaitTarget::Confirmed))
        .expect("a 429 is retryable");

    assert_eq!(snapshot.status, Some(PoeStatus::Confirmed));
    assert_eq!(stream_mock(ptr).open_count(), 2);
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
    let (client, ptr) = streaming_client(vec![script]);

    let error = client
        .poe()
        .wait("poe_x", &fast_wait(PoeWaitTarget::Confirmed))
        .expect_err("a 401 cannot be retried into success");

    match error {
        PoeWaitError::Events(PoeEventsError::Http(http)) => {
            assert_eq!(http.http_status(), 401);
            assert_eq!(http.code(), "unauthorized");
            assert!(matches!(http.kind, HttpErrorKind::Unauthorized));
        }
        other => panic!("expected a typed HTTP error, got {other:?}"),
    }
    assert_eq!(stream_mock(ptr).open_count(), 1, "no retry on a fatal status");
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
    let mut stream = poe.events("poe_x", fast_options()).unwrap();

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
fn a_silent_open_connection_cannot_block_wait_past_its_deadline() {
    // The server accepts the SSE connection and never sends a byte. The wait's
    // remaining budget must ride down to the transport as the connection's
    // total-lifetime cap, so the blocking read ends near the wait deadline
    // instead of the transport's own (much larger) backstop.
    let (client, ptr) = streaming_client(vec![StreamScript::silent()]);
    let input = PoeWaitInput {
        target: PoeWaitTarget::Confirmed,
        timeout: Duration::from_millis(300),
        backoff: vec![Duration::from_millis(1)],
    };

    let started = std::time::Instant::now();
    let error = client
        .poe()
        .wait("poe_x", &input)
        .expect_err("nothing ever arrives");
    let elapsed = started.elapsed();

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
    assert!(
        elapsed < Duration::from_secs(2),
        "wait must return near its own deadline, not the transport backstop; took {elapsed:?}"
    );
    let budget = stream_mock(ptr)
        .open_budget(0)
        .expect("the remaining deadline budget must reach the transport");
    assert!(
        budget <= Duration::from_millis(300),
        "the first connection's budget must not exceed the wait timeout, got {budget:?}"
    );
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
    let (client, ptr) = streaming_client(vec![StreamScript::ok(first), StreamScript::ok(second)]);

    let snapshot = client
        .poe()
        .wait("poe_x", &fast_wait(PoeWaitTarget::Confirmed))
        .expect("wait survives the reconnect");

    assert_eq!(snapshot.status, Some(PoeStatus::Confirmed));
    let mock = stream_mock(ptr);
    assert_eq!(mock.open_count(), 2);
    assert_eq!(
        mock.open_header(1, "last-event-id").as_deref(),
        Some("5"),
        "the reconnect must carry the last valid id, never a NUL-poisoned one"
    );
}

#[test]
fn a_client_without_a_streaming_transport_reports_it() {
    let (client, _) = client_with(
        "https://gw.example/api/v1",
        Some(&bearer_key()),
        Box::new(MockTransport::new(vec![])),
    );
    let poe = client.poe();
    let error = poe.events("poe_x", PoeEventsOptions::default()).err();
    assert!(
        matches!(error, Some(PoeEventsError::StreamingUnsupported)),
        "with_transport installs no streaming transport"
    );
}
