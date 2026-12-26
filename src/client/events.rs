//! The `client.poe` event-stream surface: `GET /poe/events/{poe_id}`.
//!
//! The gateway pushes a record's lifecycle over server-sent events: the first
//! frame is a `state` event carrying a full snapshot of the record, then every
//! subsequent lifecycle change arrives as a `poe_status_changed` (or a terminal
//! `cardano_submission_failed`) carrying the full current snapshot again. A
//! `ping` keep-alive fires every 30 seconds. Each frame's SSE `id` is the
//! record's durable event sequence, so a consumer resumes losslessly after a
//! disconnect by re-connecting with `Last-Event-ID`.
//!
//! Two layers:
//!
//! - [`PoeEventStream`] — the low-level subscription: a blocking pull of parsed
//!   events ([`PoeStreamEvent`]) that reconnects with jittered backoff and
//!   `Last-Event-ID` resume, and bounds the memory a hostile peer can force (a
//!   64 KiB per-line cap and a 256 KiB per-event cap; overrunning either drops
//!   the connection). A stream has no limit on how long it stays open; a
//!   connection that sends nothing for 90 seconds, keep-alives included, is
//!   taken for dead and replaced.
//! - [`wait`](crate::client::PoeNamespace::wait) — block until the record
//!   reaches a target lifecycle state, a terminal failure, or a timeout.
//!
//! Statuses are NORMALIZED before they reach the caller: the engine-vocabulary
//! `submitted` reports as [`PoeStatus::Confirming`] and `permanent_failure` as
//! [`PoeStatus::Failed`] (see [`PoeStatus::normalized`]), so a consumer matches
//! on the wire vocabulary only. Unknown status strings pass through unchanged.

use std::io::{BufRead, BufReader, Read};
use std::time::{Duration, Instant};

use serde::Deserialize;

use crate::client::errors::{parse_http_error, Label309HttpError, ParseHttpErrorArgs};
use crate::client::http::{
    encode_path_segment, is_header_value, not_a_header_value, MalformedResponseError,
    NamespaceConfig,
};
use crate::client::retry::Clock;
use crate::client::transport::{
    StreamOpenOptions, StreamingResponse, StreamingTransport, MAX_RETRY_AFTER_SECONDS,
};
use crate::client::types::PoeStatus;
use crate::verifier::fetch::OutboundError;

/// The longest silence a connection may keep before it is taken for dead and
/// replaced: three of the gateway's 30-second keep-alives.
const STREAM_IDLE_TIMEOUT: Duration = Duration::from_secs(90);

/// The maximum length of a single SSE line. A line buffers until its terminating
/// `\n`; without a bound a hostile gateway could stream one endless "line" and
/// force unbounded memory growth. 64 KiB is far above any honest SSE field.
const MAX_SSE_LINE_BYTES: usize = 64 * 1024;

/// The maximum cumulative `data` payload of a single SSE event. Multiple `data:`
/// lines concatenate; this caps the total so a flood of `data` lines (each under
/// the line cap) cannot grow the event unbounded. 256 KiB is far above any honest
/// frame; overrunning it drops the connection.
const MAX_SSE_EVENT_BYTES: usize = 256 * 1024;

/// The cap on an error-document body read off a fatal non-2xx stream open. An
/// RFC 7807 problem document is well under this; the cap bounds what a hostile
/// peer can force the client to buffer on the error path.
const MAX_ERROR_BODY_BYTES: u64 = 64 * 1024;

/// The default reconnect backoff schedule, indexed by consecutive failed
/// connections and capped at the last entry. Full jitter is applied on top so a
/// fleet of clients does not reconnect in lockstep after a gateway blip.
pub const DEFAULT_EVENTS_BACKOFF: [Duration; 5] = [
    Duration::from_secs(1),
    Duration::from_secs(2),
    Duration::from_secs(5),
    Duration::from_secs(15),
    Duration::from_secs(30),
];

/// The SSE event names the PoE stream acts on. Any other name (notably `ping`)
/// carries no lifecycle and is skipped.
const EVENT_STATE: &str = "state";
const EVENT_POE_STATUS_CHANGED: &str = "poe_status_changed";
const EVENT_CARDANO_SUBMISSION_FAILED: &str = "cardano_submission_failed";

// ---------------------------------------------------------------------------
// Public event / snapshot / option / error types
// ---------------------------------------------------------------------------

/// The full record snapshot every PoE stream frame carries.
///
/// `status` is already normalized ([`PoeStatus::normalized`]); it is `None` when
/// the gateway projects no status for the record (a record the caller cannot
/// read projects to an id-only payload).
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct PoeStatusSnapshot {
    /// The record's wire id (`poe_<26-char-crockford>`).
    #[serde(default)]
    pub id: String,
    /// The normalized lifecycle status, when the gateway projects one.
    #[serde(default)]
    pub status: Option<PoeStatus>,
    /// The Cardano transaction hash (lowercase hex), once known.
    #[serde(default)]
    pub tx_hash: Option<String>,
    /// The block height, once anchored.
    #[serde(default)]
    pub block_height: Option<u64>,
    /// The block time (ISO 8601), once anchored.
    #[serde(default)]
    pub block_time: Option<String>,
    /// The confirmation depth (`0` until anchored).
    #[serde(default)]
    pub num_confirmations: u64,
    /// The request id of the publish call that created the record, when present.
    #[serde(default)]
    pub request_id: Option<String>,
}

/// One parsed event off the PoE stream.
#[derive(Debug, Clone, PartialEq)]
pub enum PoeStreamEvent {
    /// The initial `state` frame: the record's current snapshot at connect (and
    /// after every reconnect).
    Snapshot(PoeStatusSnapshot),
    /// A `poe_status_changed` frame: the record's snapshot after a lifecycle
    /// transition.
    StatusChanged(PoeStatusSnapshot),
    /// A `cardano_submission_failed` frame: the submission failed terminally.
    /// The snapshot reports the record's row as-is — its `status` may lag the
    /// failure the event name itself signals.
    SubmissionFailed(PoeStatusSnapshot),
}

impl PoeStreamEvent {
    /// The snapshot this event carries.
    #[must_use]
    pub fn snapshot(&self) -> &PoeStatusSnapshot {
        match self {
            PoeStreamEvent::Snapshot(s)
            | PoeStreamEvent::StatusChanged(s)
            | PoeStreamEvent::SubmissionFailed(s) => s,
        }
    }

    /// Consume the event into its snapshot.
    #[must_use]
    pub fn into_snapshot(self) -> PoeStatusSnapshot {
        match self {
            PoeStreamEvent::Snapshot(s)
            | PoeStreamEvent::StatusChanged(s)
            | PoeStreamEvent::SubmissionFailed(s) => s,
        }
    }
}

/// Options for `client.poe().events(...)`.
#[derive(Debug, Clone)]
pub struct PoeEventsOptions {
    /// Resume delivery after a previously seen SSE id (sent as `Last-Event-ID`
    /// on the first connect). `None` starts from the current state. Like every
    /// value the caller supplies for a header it may contain visible ASCII
    /// characters only.
    pub last_event_id: Option<String>,
    /// The reconnect backoff schedule, indexed by consecutive failed connections
    /// and capped at the last entry; full jitter is applied on top. An empty
    /// schedule falls back to [`DEFAULT_EVENTS_BACKOFF`].
    pub backoff: Vec<Duration>,
    /// An overall deadline for the subscription: once elapsed, the next pull
    /// returns [`PoeEventsError::TimedOut`]. `None` streams indefinitely.
    ///
    /// The deadline is enforced at frame and reconnect boundaries, and a
    /// remaining budget shorter than the silence limit replaces it as each
    /// connection's [`StreamOpenOptions::idle_timeout`] — so a connection that
    /// is open but silent cannot hold a blocking read past the deadline.
    pub timeout: Option<Duration>,
}

impl Default for PoeEventsOptions {
    fn default() -> Self {
        Self {
            last_event_id: None,
            backoff: DEFAULT_EVENTS_BACKOFF.to_vec(),
            timeout: None,
        }
    }
}

/// The lifecycle state `client.poe().wait(...)` waits for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PoeWaitTarget {
    /// The transaction has been submitted to the network: satisfied by a
    /// normalized `confirming` (or `confirmed`) status.
    Submitted,
    /// The transaction crossed the confirmation threshold: satisfied only by
    /// `confirmed`.
    Confirmed,
}

impl PoeWaitTarget {
    /// The lowercase name of this target.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            PoeWaitTarget::Submitted => "submitted",
            PoeWaitTarget::Confirmed => "confirmed",
        }
    }
}

impl std::fmt::Display for PoeWaitTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Input to `client.poe().wait(...)`.
#[derive(Debug, Clone)]
pub struct PoeWaitInput {
    /// The lifecycle state to wait for.
    pub target: PoeWaitTarget,
    /// The overall wait deadline. On expiry the wait returns
    /// [`PoeWaitError::TimedOut`] carrying the last snapshot seen. A read that
    /// is waiting for the next byte when the deadline comes is not cut short,
    /// so the wait can end late by up to the time between two keep-alives of
    /// the gateway.
    pub timeout: Duration,
    /// The reconnect backoff schedule (see [`PoeEventsOptions::backoff`]). An
    /// empty schedule falls back to [`DEFAULT_EVENTS_BACKOFF`].
    pub backoff: Vec<Duration>,
}

impl PoeWaitInput {
    /// A wait for `target` bounded by `timeout`, with the default backoff.
    #[must_use]
    pub fn new(target: PoeWaitTarget, timeout: Duration) -> Self {
        Self {
            target,
            timeout,
            backoff: DEFAULT_EVENTS_BACKOFF.to_vec(),
        }
    }
}

/// The error a PoE event-stream pull returns.
#[derive(Debug, thiserror::Error)]
pub enum PoeEventsError {
    /// The client was constructed without a streaming transport. Use
    /// [`Label309Client::new`](crate::client::Label309Client::new) or
    /// [`Label309Client::with_transports`](crate::client::Label309Client::with_transports).
    #[error(
        "this client has no streaming transport; construct it with Label309Client::new \
         (the production transport streams) or with_transports to use the event-stream APIs"
    )]
    StreamingUnsupported,
    /// A typed RFC 7807 error from the gateway on a non-retryable HTTP status
    /// (e.g. an authentication or ownership rejection).
    #[error(transparent)]
    Http(#[from] Box<Label309HttpError>),
    /// An outbound failure that no retry can resolve: an egress rejection
    /// (deny-host or protocol), or a client that cannot make the connection at
    /// all (its configuration, or a certificate it refuses).
    #[error(transparent)]
    Outbound(#[from] OutboundError),
    /// The subscription's deadline elapsed before the next event arrived.
    #[error("the event stream deadline elapsed before the next event arrived")]
    TimedOut,
}

/// The error `client.poe().wait(...)` returns.
///
/// The snapshots are boxed to keep `Result<PoeStatusSnapshot, PoeWaitError>`
/// small on the success path, matching the boxed [`Label309HttpError`]
/// convention elsewhere in the client.
#[derive(Debug, thiserror::Error)]
pub enum PoeWaitError {
    /// The record reached a terminal failure before the target. The snapshot is
    /// the record's last reported state.
    #[error("the publish reached a terminal failure (last reported status: {})", .0.status.as_ref().map_or("failed", PoeStatus::as_str))]
    Failed(Box<PoeStatusSnapshot>),
    /// The timeout elapsed before the record reached the target.
    #[error("timed out after {timeout:?} waiting for the '{target}' target")]
    TimedOut {
        /// The target that was being waited for.
        target: PoeWaitTarget,
        /// The timeout that elapsed.
        timeout: Duration,
        /// The last snapshot seen before the deadline, when any frame arrived.
        last_snapshot: Option<Box<PoeStatusSnapshot>>,
    },
    /// The underlying event stream failed (auth, egress policy, a connection
    /// that cannot be made, or a missing streaming transport).
    #[error(transparent)]
    Events(#[from] PoeEventsError),
    /// The stream answered with a snapshot of another record than the one
    /// asked for. Its status says nothing about this publish, so the wait
    /// does not act on it.
    #[error(transparent)]
    Malformed(#[from] MalformedResponseError),
}

// ---------------------------------------------------------------------------
// The subscription
// ---------------------------------------------------------------------------

/// A blocking subscription to one record's PoE event stream.
///
/// [`next_event`](Self::next_event) pulls the next parsed event, transparently
/// reconnecting with jittered backoff and `Last-Event-ID` resume across
/// disconnects, dropped connections, and retryable HTTP statuses (408, 429,
/// 5xx — honouring `Retry-After` when the gateway sends one). Keep-alive
/// `ping` frames, SSE comments, and unknown event names are consumed
/// internally and never surface.
pub struct PoeEventStream<'t> {
    transport: &'t dyn StreamingTransport,
    clock: &'t dyn Clock,
    /// The resource path of the stream, as errors name it.
    endpoint: String,
    url: String,
    api_key: Option<String>,
    backoff: Vec<Duration>,
    deadline: Option<Instant>,
    last_event_id: Option<String>,
    /// Consecutive connections that ended without yielding a usable frame;
    /// indexes the backoff schedule.
    consecutive_failures: usize,
    /// Whether any connection was ever attempted: the first connect never
    /// sleeps, every reconnect does.
    ever_connected: bool,
    /// A `Retry-After` from the last retryable rejection, honoured (as a floor
    /// on the delay) by the next backoff pause.
    pending_retry_after: Option<u64>,
    /// The HTTP status the connection in use was opened under.
    http_status: u16,
    conn: Option<Connection>,
}

impl std::fmt::Debug for PoeEventStream<'_> {
    /// Leaves out the API key the stream authenticates with.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PoeEventStream")
            .field("url", &self.url)
            .field("api_key", &self.api_key.as_ref().map(|_| "<redacted>"))
            .field("last_event_id", &self.last_event_id)
            .field("connected", &self.conn.is_some())
            .finish_non_exhaustive()
    }
}

/// One live SSE connection and its parser state.
struct Connection {
    reader: BufReader<Box<dyn Read>>,
    /// Whether this connection yielded at least one usable event; a connection
    /// that did resets the backoff when it ends.
    yielded_event: bool,
}

impl<'t> PoeEventStream<'t> {
    /// Open a subscription over the namespace config. No connection is made
    /// until the first [`next_event`](Self::next_event) pull.
    pub(crate) fn open(
        config: &NamespaceConfig<'t>,
        poe_id: &str,
        options: PoeEventsOptions,
    ) -> Result<Self, PoeEventsError> {
        let Some(transport) = config.stream_transport else {
            return Err(PoeEventsError::StreamingUnsupported);
        };
        let backoff = if options.backoff.is_empty() {
            DEFAULT_EVENTS_BACKOFF.to_vec()
        } else {
            options.backoff
        };
        let endpoint = format!("/poe/events/{}", encode_path_segment(poe_id));
        // The two values of the caller that open the stream as headers. One
        // that a header cannot carry is turned down by name, never quoted.
        for (setting, value) in [
            ("api_key", config.api_key.as_deref()),
            ("last_event_id", options.last_event_id.as_deref()),
        ] {
            if value.is_some_and(|value| !is_header_value(value)) {
                return Err(PoeEventsError::Outbound(OutboundError::Configuration {
                    url: format!("{}{endpoint}", config.base_url),
                    message: not_a_header_value(setting),
                }));
            }
        }
        Ok(Self {
            transport,
            clock: config.clock,
            url: format!("{}{endpoint}", config.base_url),
            endpoint,
            api_key: config.api_key.clone(),
            backoff,
            // A deadline the clock cannot name is never reached.
            deadline: options
                .timeout
                .and_then(|timeout| Instant::now().checked_add(timeout)),
            last_event_id: options.last_event_id,
            consecutive_failures: 0,
            ever_connected: false,
            pending_retry_after: None,
            http_status: 0,
            conn: None,
        })
    }

    /// The error for a frame of this stream that parsed but cannot be right.
    pub(crate) fn malformed(&self) -> MalformedResponseError {
        MalformedResponseError {
            http_status: self.http_status,
            endpoint: self.endpoint.clone(),
        }
    }

    /// The SSE id of the last fully delivered frame, usable to resume a new
    /// subscription from the same point via [`PoeEventsOptions::last_event_id`].
    #[must_use]
    pub fn last_event_id(&self) -> Option<&str> {
        self.last_event_id.as_deref()
    }

    /// Block until the next parsed event arrives.
    ///
    /// # Errors
    ///
    /// Returns [`PoeEventsError::TimedOut`] once the subscription deadline
    /// elapses, [`PoeEventsError::Http`] on a non-retryable gateway rejection,
    /// and [`PoeEventsError::Outbound`] on an egress-policy rejection or a
    /// connection the client cannot make at all. Transient failures
    /// (disconnects, a silent connection, 429/5xx, transport errors) are
    /// retried internally and never surface.
    pub fn next_event(&mut self) -> Result<PoeStreamEvent, PoeEventsError> {
        loop {
            if self.past_deadline() {
                return Err(PoeEventsError::TimedOut);
            }
            let Some(mut conn) = self.conn.take() else {
                self.connect()?;
                continue;
            };
            loop {
                if self.past_deadline() {
                    return Err(PoeEventsError::TimedOut);
                }
                let read = read_frame(&mut conn.reader, &mut self.last_event_id, self.deadline);
                let frame = match read {
                    ReadFrame::Frame(frame) => frame,
                    ReadFrame::PastDeadline => return Err(PoeEventsError::TimedOut),
                    // EOF, a read error, or an over-cap line/event: drop the
                    // connection and reconnect. A connection that yielded at
                    // least one event resets the backoff.
                    ReadFrame::Ended => {
                        self.consecutive_failures = if conn.yielded_event {
                            0
                        } else {
                            self.consecutive_failures.saturating_add(1)
                        };
                        break;
                    }
                };
                if let Some(event) = classify_frame(&frame) {
                    conn.yielded_event = true;
                    self.conn = Some(conn);
                    return Ok(event);
                }
                // `ping`, a comment-only frame, an unknown name, or a malformed
                // payload: keep reading.
            }
        }
    }

    /// Whether the subscription deadline has passed.
    fn past_deadline(&self) -> bool {
        is_past(self.deadline)
    }

    /// Attempt one connection: pause for the backoff (except on the very first
    /// connect), open the stream, and either install the connection, record a
    /// retryable failure, or raise a fatal error.
    fn connect(&mut self) -> Result<(), PoeEventsError> {
        if self.ever_connected {
            self.backoff_pause()?;
            if self.past_deadline() {
                return Err(PoeEventsError::TimedOut);
            }
        }
        self.ever_connected = true;

        let mut headers: Vec<(String, String)> =
            vec![("accept".to_string(), "text/event-stream".to_string())];
        if let Some(key) = &self.api_key {
            headers.push(("authorization".to_string(), format!("Bearer {key}")));
        }
        if let Some(id) = &self.last_event_id {
            headers.push(("last-event-id".to_string(), id.clone()));
        }

        // A connection is given up on after the silence limit, or at the
        // subscription's deadline when that comes sooner, so a connection that
        // opens and then goes quiet never holds a read past either.
        let options = StreamOpenOptions {
            idle_timeout: self.deadline.map_or(STREAM_IDLE_TIMEOUT, |deadline| {
                STREAM_IDLE_TIMEOUT.min(deadline.saturating_duration_since(Instant::now()))
            }),
        };
        match self.transport.open_stream(&self.url, &headers, &options) {
            Err(error) => {
                if open_error_is_fatal(&error) {
                    return Err(PoeEventsError::Outbound(error));
                }
                // A connection-level transport failure: back off and retry.
                self.consecutive_failures = self.consecutive_failures.saturating_add(1);
                Ok(())
            }
            Ok(response) if (200..300).contains(&response.status) => {
                self.http_status = response.status;
                self.conn = Some(Connection {
                    reader: BufReader::new(response.body),
                    yielded_event: false,
                });
                Ok(())
            }
            Ok(response)
                if response.status == 408 || response.status == 429 || response.status >= 500 =>
            {
                // Contention or a transient server failure (notably the 429 a
                // gateway returns at its concurrent-stream cap): honour a
                // Retry-After as the floor of the next pause, then retry.
                self.pending_retry_after = response
                    .headers
                    .retry_after_seconds
                    .map(|seconds| seconds.min(MAX_RETRY_AFTER_SECONDS));
                self.consecutive_failures = self.consecutive_failures.saturating_add(1);
                Ok(())
            }
            Ok(response) => Err(fatal_http_error(response)),
        }
    }

    /// Sleep the jittered backoff for the current failure count, floored by a
    /// pending `Retry-After` and capped by the remaining deadline.
    fn backoff_pause(&mut self) -> Result<(), PoeEventsError> {
        let index = self.consecutive_failures.min(self.backoff.len() - 1);
        let mut delay = full_jitter(self.backoff[index]);
        if let Some(seconds) = self.pending_retry_after.take() {
            delay = delay.max(Duration::from_secs(seconds));
        }
        if let Some(deadline) = self.deadline {
            let now = Instant::now();
            if now >= deadline {
                return Err(PoeEventsError::TimedOut);
            }
            delay = delay.min(deadline - now);
        }
        if !delay.is_zero() {
            self.clock.sleep(delay);
        }
        Ok(())
    }
}

fn is_past(deadline: Option<Instant>) -> bool {
    deadline.is_some_and(|deadline| Instant::now() >= deadline)
}

/// Whether a stream-open error is one no retry resolves: an egress-policy
/// rejection, or a client that cannot make the connection at all (a broken
/// configuration, a certificate it refuses). Waiting out a deadline on those
/// would only hide the cause.
fn open_error_is_fatal(error: &OutboundError) -> bool {
    matches!(
        error,
        OutboundError::DenyHost { .. }
            | OutboundError::UnsupportedProtocol { .. }
            | OutboundError::Configuration { .. }
    )
}

/// Map a fatal non-2xx stream open onto the same typed RFC 7807 error every
/// buffered client call raises: read a bounded slice of the body and parse it.
fn fatal_http_error(response: StreamingResponse) -> PoeEventsError {
    let StreamingResponse {
        status,
        headers,
        body,
    } = response;
    let mut limited = body.take(MAX_ERROR_BODY_BYTES);
    let mut bytes = Vec::new();
    let _ = limited.read_to_end(&mut bytes);
    let parsed = if bytes.is_empty() {
        None
    } else {
        serde_json::from_slice(&bytes).ok()
    };
    PoeEventsError::Http(Box::new(parse_http_error(ParseHttpErrorArgs {
        http_status: status,
        body: parsed,
        request_id: headers.request_id,
        retry_after_seconds: headers.retry_after_seconds,
    })))
}

/// Full jitter over `[0, cap]`, from the OS CSPRNG. The exact distribution is
/// unimportant; the point is only to break lockstep reconnects across a fleet.
fn full_jitter(cap: Duration) -> Duration {
    let cap_ms = cap.as_millis().min(u128::from(u64::MAX)) as u64;
    if cap_ms == 0 {
        return Duration::ZERO;
    }
    let mut buf = [0u8; 8];
    let jittered = match getrandom::fill(&mut buf) {
        Ok(()) => u64::from_le_bytes(buf) % cap_ms.saturating_add(1),
        // A CSPRNG failure must not stall the reconnect loop; a mid-band delay
        // keeps the retry cadence sane without jitter.
        Err(_) => cap_ms / 2,
    };
    Duration::from_millis(jittered)
}

// ---------------------------------------------------------------------------
// The wait helper
// ---------------------------------------------------------------------------

/// Block until the record reaches `input.target`, a terminal state, or the
/// timeout. Backs `client.poe().wait(...)`.
pub(crate) fn wait_for_poe(
    config: &NamespaceConfig<'_>,
    poe_id: &str,
    input: &PoeWaitInput,
) -> Result<PoeStatusSnapshot, PoeWaitError> {
    let mut stream = PoeEventStream::open(
        config,
        poe_id,
        PoeEventsOptions {
            last_event_id: None,
            backoff: input.backoff.clone(),
            timeout: Some(input.timeout),
        },
    )?;
    let mut last_snapshot: Option<PoeStatusSnapshot> = None;
    loop {
        match stream.next_event() {
            Ok(event) => {
                let submission_failed = matches!(event, PoeStreamEvent::SubmissionFailed(_));
                let snapshot = event.into_snapshot();
                // The stream is asked for one record. A snapshot of another is
                // not an answer about this publish, whatever its status says.
                if snapshot.id != poe_id {
                    return Err(PoeWaitError::Malformed(stream.malformed()));
                }
                last_snapshot = Some(snapshot.clone());
                if submission_failed || snapshot.status == Some(PoeStatus::Failed) {
                    return Err(PoeWaitError::Failed(Box::new(snapshot)));
                }
                match (&snapshot.status, input.target) {
                    (Some(PoeStatus::Confirmed), _) => return Ok(snapshot),
                    (Some(PoeStatus::Confirming), PoeWaitTarget::Submitted) => return Ok(snapshot),
                    _ => {}
                }
            }
            Err(PoeEventsError::TimedOut) => {
                return Err(PoeWaitError::TimedOut {
                    target: input.target,
                    timeout: input.timeout,
                    last_snapshot: last_snapshot.map(Box::new),
                });
            }
            Err(error) => return Err(PoeWaitError::Events(error)),
        }
    }
}

// ---------------------------------------------------------------------------
// SSE byte grammar
// ---------------------------------------------------------------------------

/// One parsed SSE frame: its optional id, optional name, and accumulated data.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct SseFrame {
    id: Option<String>,
    event: Option<String>,
    data: String,
}

/// What reading for the next frame came to.
#[derive(Debug, PartialEq, Eq)]
enum ReadFrame {
    Frame(SseFrame),
    /// EOF, a read error, or an over-cap line or event: the caller drops the
    /// connection.
    Ended,
    /// The subscription's deadline passed before the frame was complete.
    PastDeadline,
}

/// Read until a frame completes. The deadline is looked at before every read,
/// so a connection that keeps sending without ever completing a frame does not
/// hold the caller past it.
///
/// The resume id advances the moment a frame completes — before the caller
/// decides whether the frame is usable — so a reconnect never replays a frame
/// that was already fully received.
fn read_frame(
    reader: &mut BufReader<Box<dyn Read>>,
    last_event_id: &mut Option<String>,
    deadline: Option<Instant>,
) -> ReadFrame {
    let mut current = SseFrame::default();
    let mut line: Vec<u8> = Vec::new();
    loop {
        line.clear();
        match read_capped_line(reader, &mut line, deadline) {
            ReadLine::Line => {}
            ReadLine::Eof | ReadLine::Error | ReadLine::TooLong => return ReadFrame::Ended,
            ReadLine::PastDeadline => return ReadFrame::PastDeadline,
        }

        let Ok(text) = std::str::from_utf8(&line) else {
            continue;
        };
        let trimmed = text.trim_end_matches(['\r', '\n']);

        // A blank line terminates the frame: advance the resume id, then hand
        // the frame up.
        if trimmed.is_empty() {
            if let Some(id) = &current.id {
                *last_event_id = Some(id.clone());
            }
            return ReadFrame::Frame(current);
        }

        if !apply_field(&mut current, trimmed) {
            // The cumulative event data overran its cap: drop the connection
            // rather than keep buffering.
            return ReadFrame::Ended;
        }
    }
}

/// The outcome of one capped line read.
enum ReadLine {
    /// A full line (up to and including its `\n`, or a final line at EOF).
    Line,
    /// The stream ended cleanly with no further bytes.
    Eof,
    /// A read error.
    Error,
    /// The line exceeded [`MAX_SSE_LINE_BYTES`] before a `\n` was seen.
    TooLong,
    /// The subscription's deadline passed before the line was complete.
    PastDeadline,
}

/// Read one `\n`-terminated line into `out`, aborting if it exceeds
/// [`MAX_SSE_LINE_BYTES`]. Unlike [`BufRead::read_line`] this bounds the memory a
/// single line can consume, so a hostile gateway cannot force unbounded growth
/// by withholding the newline.
fn read_capped_line<R: BufRead>(
    reader: &mut R,
    out: &mut Vec<u8>,
    deadline: Option<Instant>,
) -> ReadLine {
    loop {
        if is_past(deadline) {
            return ReadLine::PastDeadline;
        }
        let available = match reader.fill_buf() {
            Ok(buf) => buf,
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return ReadLine::Error,
        };
        if available.is_empty() {
            return if out.is_empty() {
                ReadLine::Eof
            } else {
                ReadLine::Line
            };
        }
        match available.iter().position(|&b| b == b'\n') {
            Some(idx) => {
                if out.len() + idx + 1 > MAX_SSE_LINE_BYTES {
                    return ReadLine::TooLong;
                }
                out.extend_from_slice(&available[..=idx]);
                reader.consume(idx + 1);
                return ReadLine::Line;
            }
            None => {
                if out.len() + available.len() > MAX_SSE_LINE_BYTES {
                    return ReadLine::TooLong;
                }
                out.extend_from_slice(available);
                let consumed = available.len();
                reader.consume(consumed);
            }
        }
    }
}

/// Apply one SSE field line to the in-progress frame. Returns `false` if a
/// `data` line would push the frame's cumulative payload past
/// [`MAX_SSE_EVENT_BYTES`] — the caller then drops the connection.
fn apply_field(frame: &mut SseFrame, line: &str) -> bool {
    // A comment line (starts with ':') is ignored.
    if line.starts_with(':') {
        return true;
    }
    let (field, value) = match line.split_once(':') {
        Some((f, v)) => (f, v.strip_prefix(' ').unwrap_or(v)),
        None => (line, ""),
    };
    match field {
        // Per the SSE processing model, an `id` value containing U+0000 NULL is
        // ignored — accepting one would poison the `Last-Event-ID` header sent
        // on every subsequent reconnect.
        "id" if !value.contains('\0') => frame.id = Some(value.to_string()),
        "id" => {}
        "event" => frame.event = Some(value.to_string()),
        "data" => {
            let join = usize::from(!frame.data.is_empty());
            if frame.data.len() + join + value.len() > MAX_SSE_EVENT_BYTES {
                return false;
            }
            if join == 1 {
                frame.data.push('\n');
            }
            frame.data.push_str(value);
        }
        // `retry` and any unknown field are ignored.
        _ => {}
    }
    true
}

/// Parse a completed frame into a [`PoeStreamEvent`], or `None` for a frame the
/// stream skips (`ping`, an unknown name, or a malformed payload). The
/// snapshot's status is normalized here, so callers only ever see the wire
/// vocabulary.
fn classify_frame(frame: &SseFrame) -> Option<PoeStreamEvent> {
    let name = frame.event.as_deref()?;
    let build = match name {
        EVENT_STATE => PoeStreamEvent::Snapshot,
        EVENT_POE_STATUS_CHANGED => PoeStreamEvent::StatusChanged,
        EVENT_CARDANO_SUBMISSION_FAILED => PoeStreamEvent::SubmissionFailed,
        _ => return None,
    };
    let mut snapshot: PoeStatusSnapshot = serde_json::from_str(&frame.data).ok()?;
    snapshot.status = snapshot.status.map(PoeStatus::normalized);
    Some(build(snapshot))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn next_frame(reader: &mut BufReader<Box<dyn Read>>, last_id: &mut Option<String>) -> SseFrame {
        match read_frame(reader, last_id, None) {
            ReadFrame::Frame(frame) => frame,
            other => panic!("expected a frame, got {other:?}"),
        }
    }

    #[test]
    fn field_parser_handles_multiline_data_and_comments() {
        let mut frame = SseFrame::default();
        apply_field(&mut frame, ": this is a comment");
        apply_field(&mut frame, "event: poe_status_changed");
        apply_field(&mut frame, "id: 42");
        apply_field(&mut frame, "data: line one");
        apply_field(&mut frame, "data: line two");
        assert_eq!(frame.event.as_deref(), Some("poe_status_changed"));
        assert_eq!(frame.id.as_deref(), Some("42"));
        assert_eq!(frame.data, "line one\nline two");
    }

    #[test]
    fn field_parser_strips_only_one_leading_space() {
        let mut frame = SseFrame::default();
        apply_field(&mut frame, "data:  two-leading-spaces");
        assert_eq!(frame.data, " two-leading-spaces");
    }

    #[test]
    fn an_over_long_line_aborts_the_read_instead_of_growing_memory() {
        let hostile = vec![b'a'; MAX_SSE_LINE_BYTES + 1];
        let mut reader = BufReader::new(Cursor::new(hostile));
        let mut out = Vec::new();
        assert!(matches!(
            read_capped_line(&mut reader, &mut out, None),
            ReadLine::TooLong
        ));
        assert!(out.len() <= MAX_SSE_LINE_BYTES);
    }

    #[test]
    fn the_capped_reader_reads_normal_lines_and_eof() {
        let mut reader = BufReader::new(Cursor::new(b"id: 9\ndata: x\n\n".to_vec()));
        let mut out = Vec::new();
        assert!(matches!(
            read_capped_line(&mut reader, &mut out, None),
            ReadLine::Line
        ));
        assert_eq!(out, b"id: 9\n");
        out.clear();
        assert!(matches!(
            read_capped_line(&mut reader, &mut out, None),
            ReadLine::Line
        ));
        assert_eq!(out, b"data: x\n");
        out.clear();
        assert!(matches!(
            read_capped_line(&mut reader, &mut out, None),
            ReadLine::Line
        ));
        assert_eq!(out, b"\n");
        out.clear();
        assert!(matches!(
            read_capped_line(&mut reader, &mut out, None),
            ReadLine::Eof
        ));
    }

    #[test]
    fn apply_field_caps_cumulative_event_data() {
        let mut frame = SseFrame::default();
        let big = "x".repeat(MAX_SSE_EVENT_BYTES - 10);
        assert!(apply_field(&mut frame, &format!("data: {big}")));
        let more = "y".repeat(100);
        assert!(!apply_field(&mut frame, &format!("data: {more}")));
    }

    #[test]
    fn full_jitter_stays_within_the_cap() {
        for _ in 0..50 {
            assert!(full_jitter(Duration::from_millis(1000)) <= Duration::from_millis(1000));
        }
        assert_eq!(full_jitter(Duration::ZERO), Duration::ZERO);
        // A step longer than the milliseconds count is still a step.
        let _ = full_jitter(Duration::MAX);
    }

    #[test]
    fn an_id_value_containing_nul_is_ignored() {
        let mut frame = SseFrame::default();
        apply_field(&mut frame, "id: 12\u{0}bad");
        assert_eq!(frame.id, None, "a NUL-bearing id must be ignored");
        apply_field(&mut frame, "id: 13");
        assert_eq!(frame.id.as_deref(), Some("13"));
    }

    #[test]
    fn a_nul_id_does_not_move_the_resume_id() {
        // A valid id advances the resume point; a later NUL-poisoned id must
        // neither move nor clear it, so every reconnect keeps a clean
        // `Last-Event-ID` value.
        let body =
            b"id: 5\nevent: ping\ndata: {}\n\nid: 6\x00evil\nevent: ping\ndata: {}\n\n".to_vec();
        let mut reader: BufReader<Box<dyn Read>> = BufReader::new(Box::new(Cursor::new(body)));
        let mut last_id = None;
        next_frame(&mut reader, &mut last_id);
        assert_eq!(last_id.as_deref(), Some("5"));
        next_frame(&mut reader, &mut last_id);
        assert_eq!(
            last_id.as_deref(),
            Some("5"),
            "a NUL id must not poison the resume id"
        );
    }

    #[test]
    fn read_frame_advances_the_resume_id_even_for_a_ping() {
        let body = b"id: 12\nevent: ping\ndata: {}\n\n".to_vec();
        let mut reader: BufReader<Box<dyn Read>> = BufReader::new(Box::new(Cursor::new(body)));
        let mut last_id = None;
        let frame = next_frame(&mut reader, &mut last_id);
        assert_eq!(last_id.as_deref(), Some("12"));
        assert!(classify_frame(&frame).is_none(), "ping is not a poe event");
    }

    #[test]
    fn classify_normalizes_engine_statuses() {
        let frame = SseFrame {
            id: None,
            event: Some("state".to_string()),
            data: r#"{"id":"poe_x","status":"submitted"}"#.to_string(),
        };
        let event = classify_frame(&frame).expect("state frame classifies");
        assert_eq!(event.snapshot().status, Some(PoeStatus::Confirming));

        let frame = SseFrame {
            id: None,
            event: Some("poe_status_changed".to_string()),
            data: r#"{"id":"poe_x","status":"permanent_failure"}"#.to_string(),
        };
        let event = classify_frame(&frame).expect("frame classifies");
        assert_eq!(event.snapshot().status, Some(PoeStatus::Failed));

        let frame = SseFrame {
            id: None,
            event: Some("state".to_string()),
            data: r#"{"id":"poe_x","status":"brand_new_status"}"#.to_string(),
        };
        let event = classify_frame(&frame).expect("frame classifies");
        assert_eq!(
            event.snapshot().status,
            Some(PoeStatus::Other("brand_new_status".to_string())),
            "an unknown status passes through unchanged"
        );
    }
}
