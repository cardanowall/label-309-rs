//! The recording egress: the one function a run reaches the network through.
//!
//! It refuses a denied host before anything is sent, follows the redirects an
//! Arweave gateway needs, and writes one audit row per request: sent, refused
//! or failed. The transport only hands out a stream; what bounds a call in
//! size is done here, while the stream is read: the bytes are counted and the
//! reading stops at the byte ceiling. Between two pieces of a body the egress
//! asks whether the caller gave the run up and whether its time is over.
//!
//! A read that blocks cannot be ended from outside. The silence a call
//! accepts is therefore the transport's to bound
//! ([`TransportRequest::idle_timeout`]), and a call ends at the next piece of
//! its body or at that limit, whichever comes first. A run through the
//! production transport ends within its limits whatever a server does.
//!
//! The body of an answer exists only inside the reader the caller passes in.
//! When the reader is done, whatever is left of the body is dropped here, on
//! every path, so no request stays open behind a call that returned.

use std::cell::{Cell, RefCell};
use std::io::Read;
use std::time::{Duration, Instant};

use super::deny_hosts::denied_host_of;
use super::errors::{OutboundError, RunLimitKind};
use super::limits::{resolve_limits, ResolvedLimits, VerifyLimits};
use super::redirect::{follows_redirects, redirect_target, MAX_REDIRECT_HOPS};
use super::transport::{FetchTransport, HttpMethod, HttpPurpose, TransportRequest};

/// One request as the audit trail records it. `status` is `None` when no
/// usable answer was received: the call was refused, failed, or was ended by
/// a limit. `bytes` is what was read of the body, whether or not the call
/// succeeded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpCallRecord {
    /// The address that was asked, cut to [`MAX_RECORDED_URL_LENGTH`].
    pub url: String,
    /// The method of the request.
    pub method: HttpMethod,
    /// The HTTP status of a usable answer.
    pub status: Option<u16>,
    /// The bytes read of the body.
    pub bytes: u64,
    /// How long the call took, in milliseconds.
    pub duration_ms: u64,
    /// What the call was for.
    pub purpose: HttpPurpose,
}

/// How far the body of one answer has been read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BodyProgress {
    /// The bytes of this answer so far.
    pub received: u64,
    /// The size the answer announced, when the transport knows one.
    pub total: Option<u64>,
}

/// One request of a run.
#[derive(Clone, Copy)]
pub struct EgressRequest<'a> {
    /// The method.
    pub method: HttpMethod,
    /// What the call is for. It decides what bounds the call: a call to an
    /// explorer has a time limit as a whole, a content call counts against
    /// the content limits of the run.
    pub purpose: HttpPurpose,
    /// The request headers. They are meant for the host that is asked first
    /// and are not sent to a redirect target on another host.
    pub headers: &'a [(String, String)],
    /// The request body.
    pub body: Option<&'a str>,
    /// Ask for the body from this byte on (`range: bytes=<n>-`, sent with
    /// `accept-encoding: identity`, so that the offset counts bytes of the
    /// content). Unlike `headers` it goes to every hop of a redirect: it
    /// says which bytes are wanted, not who asks.
    pub range_from: Option<u64>,
    /// A lower byte ceiling than `limits.max_fetch_bytes` for this call.
    pub max_bytes: Option<u64>,
    /// Hears of every piece of the body after it was read and counted and
    /// was found below the ceiling.
    pub on_piece: Option<&'a dyn Fn(BodyProgress)>,
}

impl EgressRequest<'_> {
    /// A request without headers, body, range or a ceiling of its own.
    #[must_use]
    pub const fn new(method: HttpMethod, purpose: HttpPurpose) -> Self {
        Self {
            method,
            purpose,
            headers: &[],
            body: None,
            range_from: None,
            max_bytes: None,
            on_piece: None,
        }
    }
}

impl std::fmt::Debug for EgressRequest<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EgressRequest")
            .field("method", &self.method)
            .field("purpose", &self.purpose)
            .field("range_from", &self.range_from)
            .field("max_bytes", &self.max_bytes)
            .finish_non_exhaustive()
    }
}

/// The reading of a body failed. The failure itself is kept by the egress and
/// is the result of the call, whatever the reader makes of this.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BodyFailed(());

/// The answer to one request, as its reader sees it.
pub struct EgressAnswer<'c> {
    /// The HTTP status.
    pub status: u16,
    /// The Content-Range header of the answer, when it carries one.
    pub content_range: Option<String>,
    /// The size the answer announced for its body, when the transport knows
    /// one. A hint only.
    pub content_length: Option<u64>,
    /// The body. It is read at most once and only while the reader runs.
    pub body: EgressBody<'c>,
}

/// The largest piece of a body, and the most that is asked of a transport's
/// reader at once.
const PIECE_BYTES: usize = 64 * 1024;

/// The body of one answer: read piece by piece, counted, and cut at the byte
/// ceiling of its call.
pub struct EgressBody<'c> {
    egress: &'c Egress<'c>,
    request: &'c EgressRequest<'c>,
    url: &'c str,
    reader: Box<dyn Read + Send>,
    buffer: Vec<u8>,
    /// The moment the whole call must have ended by, for a call that has one.
    call_deadline: Option<Instant>,
    ceiling: u64,
    /// Whether the ceiling of this call is what is left of the run's budget.
    ceiling_is_run_budget: bool,
    total: Option<u64>,
    bytes: u64,
    ended: bool,
    /// The first failure of the reading. It fails the call.
    failure: Option<OutboundError>,
}

impl EgressBody<'_> {
    fn fail<T>(&mut self, error: OutboundError) -> Result<T, BodyFailed> {
        if self.failure.is_none() {
            self.failure = Some(error);
        }
        Err(BodyFailed(()))
    }

    /// The next piece of the body, or `None` at its end. A piece is never
    /// larger than 64 KiB and is only valid until the next one is asked for.
    ///
    /// # Errors
    ///
    /// The body crossed the byte ceiling of the call, the transport failed or
    /// went silent, the caller gave the run up, or the time of the call or
    /// of the run is over. Every later call fails the same way.
    pub fn next_piece(&mut self) -> Result<Option<&[u8]>, BodyFailed> {
        if self.failure.is_some() {
            return Err(BodyFailed(()));
        }
        if self.ended {
            return Ok(None);
        }
        if let Err(error) = self.egress.check_call(self.url, self.call_deadline) {
            return self.fail(error);
        }
        // An answer that announces more than the call accepts can only cross
        // the ceiling or break off, so nothing of it is read. When the ceiling
        // is what is left of the run's budget, that much of it is still worth
        // having: a later run can go on from there.
        let announced_too_much = self.total.is_some_and(|total| total > self.ceiling);
        if self.bytes == 0 && announced_too_much && !self.ceiling_is_run_budget {
            return self.fail(OutboundError::BodyTooLarge {
                url: cut_url(self.url),
                limit_bytes: self.ceiling,
            });
        }
        if self.buffer.is_empty() {
            self.buffer = vec![0; PIECE_BYTES];
        }
        // One byte beyond the ceiling is enough to know that it was crossed.
        let wanted = self
            .ceiling
            .saturating_sub(self.bytes)
            .saturating_add(1)
            .min(PIECE_BYTES as u64);
        let wanted = usize::try_from(wanted).unwrap_or(PIECE_BYTES);
        let read = loop {
            let room = self.buffer.get_mut(..wanted).unwrap_or_default();
            match self.reader.read(room) {
                Ok(read) => break read,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {
                    // A reader that is interrupted without end has to end with
                    // the call all the same.
                    if let Err(error) = self.egress.check_call(self.url, self.call_deadline) {
                        return self.fail(error);
                    }
                }
                Err(error) => {
                    let failure = self.read_failure(&error);
                    return self.fail(failure);
                }
            }
        };
        if read == 0 {
            self.ended = true;
            return Ok(None);
        }
        if read > wanted {
            return self.fail(OutboundError::Transport {
                url: cut_url(self.url),
                message: "the transport handed out more than it was asked for".to_string(),
            });
        }
        // What was read crossed the wire, so it counts, also when the call
        // fails: a gateway cannot send for free by never finishing. Of a body
        // that crosses the ceiling one byte beyond it was asked for and counts.
        let read_bytes = read as u64;
        self.bytes = self.bytes.saturating_add(read_bytes);
        if self.request.purpose != HttpPurpose::Cardano {
            let counted = self.egress.content_bytes.get().saturating_add(read_bytes);
            self.egress.content_bytes.set(counted);
        }
        if self.bytes > self.ceiling {
            let error = match self.egress.limits.max_total_fetch_bytes {
                Some(value) if self.ceiling_is_run_budget => OutboundError::RunLimit {
                    limit: RunLimitKind::MaxTotalFetchBytes,
                    value,
                },
                _ => OutboundError::BodyTooLarge {
                    url: cut_url(self.url),
                    limit_bytes: self.ceiling,
                },
            };
            return self.fail(error);
        }
        if let Some(on_piece) = self.request.on_piece {
            on_piece(BodyProgress {
                received: self.bytes,
                total: self.total,
            });
        }
        Ok(self.buffer.get(..read))
    }

    /// What a failed read is reported as. When the run or the call is over
    /// anyway, that is the answer: the read only happened to notice it.
    fn read_failure(&self, error: &std::io::Error) -> OutboundError {
        if let Err(over) = self.egress.check_call(self.url, self.call_deadline) {
            return over;
        }
        if error.kind() == std::io::ErrorKind::TimedOut {
            return OutboundError::Idle {
                url: cut_url(self.url),
                timeout_ms: self.egress.limits.idle_timeout_ms,
            };
        }
        OutboundError::Transport {
            url: cut_url(self.url),
            message: error.to_string(),
        }
    }
}

/// What configures the egress of one run.
#[derive(Clone, Copy, Default)]
pub struct EgressOptions<'a> {
    /// The hosts that are never contacted.
    pub deny_hosts: &'a [String],
    /// The limits of the run.
    pub limits: VerifyLimits,
    /// Asked before every request and between the pieces of a body: `true`
    /// when the caller gave the run up. The call in flight then ends with
    /// [`OutboundError::Cancelled`].
    pub cancel: Option<&'a dyn Fn() -> bool>,
}

impl std::fmt::Debug for EgressOptions<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EgressOptions")
            .field("deny_hosts", &self.deny_hosts)
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

/// Addresses in audit rows and messages are cut to this many UTF-16 code
/// units, the unit the other SDKs count in.
pub const MAX_RECORDED_URL_LENGTH: usize = 2048;

/// `url` cut to [`MAX_RECORDED_URL_LENGTH`], never inside a character.
#[must_use]
pub fn cut_url(url: &str) -> String {
    let mut units = 0usize;
    for (offset, c) in url.char_indices() {
        units += c.len_utf16();
        if units > MAX_RECORDED_URL_LENGTH {
            return url.get(..offset).unwrap_or(url).to_string();
        }
    }
    url.to_string()
}

fn millis_since(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// What one request came to: the result of its reader, or a redirect to
/// follow.
enum Step<T> {
    Value(T),
    Redirect(String),
}

/// The recording egress of one run.
pub struct Egress<'a> {
    transport: &'a dyn FetchTransport,
    deny_hosts: &'a [String],
    limits: ResolvedLimits,
    cancel: Option<&'a dyn Fn() -> bool>,
    run_deadline: Option<Instant>,
    content_bytes: Cell<u64>,
    content_requests: Cell<u64>,
    audit: RefCell<Vec<HttpCallRecord>>,
}

impl std::fmt::Debug for Egress<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Egress")
            .field("deny_hosts", &self.deny_hosts)
            .field("limits", &self.limits)
            .field("content_bytes", &self.content_bytes.get())
            .field("content_requests", &self.content_requests.get())
            .finish_non_exhaustive()
    }
}

/// Wrap a transport into the recording egress of one run. The run's clock
/// starts here: `limits.run_timeout_ms` counts from this call.
///
/// The limits are taken as they are; a caller that received them from
/// outside judges them first.
#[must_use]
pub fn wrap_fetch_outbound<'a>(
    transport: &'a dyn FetchTransport,
    options: EgressOptions<'a>,
) -> Egress<'a> {
    let limits = resolve_limits(&options.limits);
    Egress {
        transport,
        deny_hosts: options.deny_hosts,
        limits,
        cancel: options.cancel,
        run_deadline: limits
            .run_timeout_ms
            .and_then(|ms| Instant::now().checked_add(Duration::from_millis(ms))),
        content_bytes: Cell::new(0),
        content_requests: Cell::new(0),
        audit: RefCell::new(Vec::new()),
    }
}

impl<'a> Egress<'a> {
    /// The limits of the run, every default filled in.
    #[must_use]
    pub const fn limits(&self) -> &ResolvedLimits {
        &self.limits
    }

    /// The hosts the run never contacts.
    #[must_use]
    pub const fn deny_hosts(&self) -> &'a [String] {
        self.deny_hosts
    }

    /// The audit rows written so far, one per request, in the order the
    /// requests were made.
    #[must_use]
    pub fn audit_trail(&self) -> Vec<HttpCallRecord> {
        self.audit.borrow().clone()
    }

    /// The audit rows of the run. The egress is used up.
    #[must_use]
    pub fn into_audit_trail(self) -> Vec<HttpCallRecord> {
        self.audit.into_inner()
    }

    /// Whether the caller gave the run up. Asked wherever a run could go on
    /// without a request: a run that was given up has no outcome.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.cancel.is_some_and(|cancel| cancel())
    }

    fn run_time_is_up(&self) -> Option<OutboundError> {
        let deadline = self.run_deadline?;
        let value = self.limits.run_timeout_ms?;
        (Instant::now() >= deadline).then_some(OutboundError::RunLimit {
            limit: RunLimitKind::RunTimeoutMs,
            value,
        })
    }

    /// Whether the run may go on. Work that costs time without a request asks
    /// here before it starts.
    ///
    /// # Errors
    ///
    /// [`OutboundError::Cancelled`] when the caller gave the run up, and
    /// [`OutboundError::RunLimit`] when the time of the run is up.
    pub fn check_run(&self) -> Result<(), OutboundError> {
        if self.is_cancelled() {
            return Err(OutboundError::Cancelled);
        }
        self.run_time_is_up().map_or(Ok(()), Err)
    }

    /// As [`Egress::check_run`], and the time of one call as well.
    fn check_call(&self, url: &str, call_deadline: Option<Instant>) -> Result<(), OutboundError> {
        self.check_run()?;
        match call_deadline {
            Some(deadline) if Instant::now() >= deadline => Err(OutboundError::Timeout {
                url: cut_url(url),
                timeout_ms: self.limits.explorer_timeout_ms,
            }),
            _ => Ok(()),
        }
    }

    /// The content requests the run may still make, redirect hops included,
    /// or `None` when `limits.max_fetch_attempts` is switched off. For a
    /// caller that has to share them out between several sources.
    #[must_use]
    pub fn content_requests_left(&self) -> Option<u64> {
        self.limits
            .max_fetch_attempts
            .map(|most| most.saturating_sub(self.content_requests.get()))
    }

    fn record(
        &self,
        url: &str,
        request: &EgressRequest<'_>,
        status: Option<u16>,
        bytes: u64,
        duration_ms: u64,
    ) {
        self.audit.borrow_mut().push(HttpCallRecord {
            url: cut_url(url),
            method: request.method,
            status,
            bytes,
            duration_ms,
            purpose: request.purpose,
        });
    }

    /// What refuses a request before it is sent, and the byte ceiling of the
    /// call with whether that ceiling is what is left of the run's budget.
    fn admit(&self, url: &str, request: &EgressRequest<'_>) -> Result<(u64, bool), OutboundError> {
        let protocol = url::Url::parse(url)
            .map(|parsed| parsed.scheme().to_string())
            .ok();
        if !matches!(protocol.as_deref(), Some("http" | "https")) {
            return Err(OutboundError::UnsupportedProtocol {
                protocol: protocol
                    .map(|scheme| format!("{scheme}:"))
                    .unwrap_or_default(),
                url: cut_url(url),
            });
        }
        if let Some(host) = denied_host_of(url, self.deny_hosts) {
            return Err(OutboundError::DenyHost {
                host,
                url: cut_url(url),
            });
        }
        if let Some(over) = self.run_time_is_up() {
            return Err(over);
        }
        let mut ceiling = request
            .max_bytes
            .map_or(self.limits.max_fetch_bytes, |own| {
                own.min(self.limits.max_fetch_bytes)
            });
        let mut ceiling_is_run_budget = false;
        if request.purpose != HttpPurpose::Cardano {
            if let Some(most) = self.limits.max_fetch_attempts {
                if self.content_requests.get() >= most {
                    return Err(OutboundError::RunLimit {
                        limit: RunLimitKind::MaxFetchAttempts,
                        value: most,
                    });
                }
            }
            if let Some(budget) = self.limits.max_total_fetch_bytes {
                let left = budget.saturating_sub(self.content_bytes.get());
                if left == 0 {
                    return Err(OutboundError::RunLimit {
                        limit: RunLimitKind::MaxTotalFetchBytes,
                        value: budget,
                    });
                }
                if left < ceiling {
                    ceiling = left;
                    ceiling_is_run_budget = true;
                }
            }
            self.content_requests
                .set(self.content_requests.get().saturating_add(1));
        }
        Ok((ceiling, ceiling_is_run_budget))
    }

    /// One request: what refuses it, what bounds it, its reader, its audit
    /// row. `read` is taken only for an answer that is not a redirect to
    /// follow.
    fn send<T, F>(
        &self,
        url: &str,
        request: &EgressRequest<'_>,
        read: &mut Option<F>,
    ) -> Result<Step<T>, OutboundError>
    where
        F: FnOnce(&mut EgressAnswer<'_>) -> Result<T, BodyFailed>,
    {
        // A run that was given up on makes no request and leaves no row.
        if self.is_cancelled() {
            return Err(OutboundError::Cancelled);
        }
        let started = Instant::now();
        let (ceiling, ceiling_is_run_budget) = match self.admit(url, request) {
            Ok(admitted) => admitted,
            Err(refusal) => {
                self.record(url, request, None, 0, millis_since(started));
                return Err(refusal);
            }
        };

        // A call to an explorer has a time limit as a whole.
        let call_deadline = (request.purpose == HttpPurpose::Cardano)
            .then(|| started.checked_add(Duration::from_millis(self.limits.explorer_timeout_ms)))
            .flatten();
        let deadline = match (self.run_deadline, call_deadline) {
            (Some(run), Some(call)) => Some(run.min(call)),
            (run, call) => run.or(call),
        };

        let ranged: Vec<(String, String)>;
        let headers = match request.range_from {
            None => request.headers,
            Some(from) => {
                ranged = request
                    .headers
                    .iter()
                    .cloned()
                    .chain([
                        // The offsets of a range count the bytes of the
                        // content, so the answer must come as those bytes
                        // and in no encoding of them.
                        ("accept-encoding".to_string(), "identity".to_string()),
                        ("range".to_string(), format!("bytes={from}-")),
                    ])
                    .collect();
                &ranged
            }
        };
        let answer = self.transport.fetch(
            url,
            &TransportRequest {
                method: request.method,
                headers,
                body: request.body,
                connect_timeout: Duration::from_millis(self.limits.connect_timeout_ms),
                idle_timeout: Duration::from_millis(self.limits.idle_timeout_ms),
                deadline,
            },
        );
        let answer = match answer {
            Ok(answer) => answer,
            Err(failure) => {
                self.record(url, request, None, 0, millis_since(started));
                // When the run or the call is over anyway, that is the
                // answer: the transport only happened to notice it.
                return Err(self.check_call(url, call_deadline).err().unwrap_or(failure));
            }
        };

        let status = answer.status;
        let follows = (300..400).contains(&status) && follows_redirects(request.purpose);
        if let (true, Some(location)) = (follows, answer.location.as_ref()) {
            // The body of a redirect is not read; dropping the answer closes
            // it.
            self.record(url, request, Some(status), 0, millis_since(started));
            return Ok(Step::Redirect(location.clone()));
        }

        let mut seen = EgressAnswer {
            status,
            content_range: answer.content_range,
            content_length: answer.content_length,
            body: EgressBody {
                egress: self,
                request,
                url,
                reader: answer.body,
                buffer: Vec::new(),
                call_deadline,
                ceiling,
                ceiling_is_run_budget,
                total: answer.content_length,
                bytes: 0,
                ended: false,
                failure: None,
            },
        };
        let outcome = read.take().map(|read| read(&mut seen));
        let EgressBody {
            bytes,
            failure,
            reader,
            ..
        } = seen.body;
        // Whatever is left of the body is not wanted: the connection closes
        // here, before anything else happens.
        drop(reader);
        let outcome = match (failure, outcome) {
            (Some(failure), _) => {
                self.record(url, request, None, bytes, millis_since(started));
                return Err(failure);
            }
            (None, outcome) => outcome,
        };
        self.record(url, request, Some(status), bytes, millis_since(started));
        // The call was ended while the reader was busy with something else.
        self.check_call(url, call_deadline)?;
        match outcome {
            Some(Ok(value)) => Ok(Step::Value(value)),
            // A reader is handed out once, and only a body can fail it.
            Some(Err(_)) | None => Err(OutboundError::Transport {
                url: cut_url(url),
                message: "the answer was not read".to_string(),
            }),
        }
    }

    /// One request, redirects already followed. `read` receives the answer
    /// and its result is the result of the call.
    ///
    /// # Errors
    ///
    /// The request was refused, failed or was ended by a limit, or the body
    /// failed while `read` was reading it: a body that failed fails the call
    /// with that failure, whatever the reader made of it.
    pub fn ask<T, F>(
        &self,
        url: &str,
        request: &EgressRequest<'_>,
        read: F,
    ) -> Result<T, OutboundError>
    where
        F: FnOnce(&mut EgressAnswer<'_>) -> Result<T, BodyFailed>,
    {
        let mut read = Some(read);
        let mut current = url.to_string();
        let mut current_request = *request;
        let mut hop = 0usize;
        loop {
            let location = match self.send(&current, &current_request, &mut read)? {
                Step::Value(value) => return Ok(value),
                Step::Redirect(location) => location,
            };
            let next = if hop < MAX_REDIRECT_HOPS {
                redirect_target(
                    request.purpose,
                    self.deny_hosts,
                    url,
                    &current,
                    Some(&location),
                )
            } else {
                None
            };
            let Some(next) = next else {
                // The hop that is not made has a row of its own.
                self.record(&location, request, None, 0, 0);
                return Err(OutboundError::RedirectRefused {
                    url: cut_url(&location),
                    message: if hop < MAX_REDIRECT_HOPS {
                        "the answer redirects to an address that is not followed: only https, \
                         only the host the fetch started from or a subdomain of it"
                            .to_string()
                    } else {
                        format!(
                            "the answer is redirect number {}; at most {MAX_REDIRECT_HOPS} are \
                             followed",
                            hop + 1
                        )
                    },
                });
            };
            // Headers were meant for the host that was asked first.
            if !same_host_and_port(&next, url) {
                current_request.headers = &[];
            }
            current = next;
            hop += 1;
        }
    }
}

/// Whether two addresses name the same host and port, the default port of
/// the scheme counting as written out.
fn same_host_and_port(a: &str, b: &str) -> bool {
    let (Ok(a), Ok(b)) = (url::Url::parse(a), url::Url::parse(b)) else {
        return false;
    };
    a.host_str() == b.host_str() && a.port_or_known_default() == b.port_or_known_default()
}
