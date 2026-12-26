//! The typed failures of an outbound call.

/// A limit of the whole run. Once one is reached no later call of the run can
/// succeed either, so the caller stops asking.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunLimitKind {
    /// `limits.run_timeout_ms`: the time of the run is up.
    RunTimeoutMs,
    /// `limits.max_total_fetch_bytes`: the content bytes of the run.
    MaxTotalFetchBytes,
    /// `limits.max_fetch_attempts`: the content requests of the run.
    MaxFetchAttempts,
}

impl RunLimitKind {
    /// The name of the field of the limits that sets this limit.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            RunLimitKind::RunTimeoutMs => "run_timeout_ms",
            RunLimitKind::MaxTotalFetchBytes => "max_total_fetch_bytes",
            RunLimitKind::MaxFetchAttempts => "max_fetch_attempts",
        }
    }

    /// What reaching the limit at `value` means, as a sentence part.
    fn reached(self, value: u64) -> String {
        match self {
            RunLimitKind::RunTimeoutMs => {
                format!("the run reached its time limit of {value} ms (limits.run_timeout_ms)")
            }
            RunLimitKind::MaxTotalFetchBytes => format!(
                "the run reached its limit of {value} content bytes (limits.max_total_fetch_bytes)"
            ),
            RunLimitKind::MaxFetchAttempts => format!(
                "the run reached its limit of {value} content requests (limits.max_fetch_attempts)"
            ),
        }
    }
}

/// Why an outbound call did not give its answer.
///
/// The same type serves a transport, the recording egress of a verification
/// run and the HTTP client. [`OutboundError::code`] is the stable token of a
/// kind and [`OutboundError::message`] the sentence a report quotes.
#[derive(Debug, thiserror::Error)]
pub enum OutboundError {
    /// The target host is on the deny list. Nothing was sent.
    #[error("SERVICE_INDEPENDENCE_VIOLATION: host \"{host}\" is in denyHosts (url={url})")]
    DenyHost {
        /// The canonical form of the host that matched an entry.
        host: String,
        /// The address that was refused.
        url: String,
    },
    /// The address is not one that is called: only `http` and `https` are.
    #[error("UNSUPPORTED_PROTOCOL: \"{protocol}\" not in {{http:, https:}} (url={url})")]
    UnsupportedProtocol {
        /// The scheme with its colon, or empty when the text is no address.
        protocol: String,
        /// The address that was refused.
        url: String,
    },
    /// The body of an answer is larger than the call accepts. Reading stopped
    /// there.
    #[error("OUTBOUND_BODY_TOO_LARGE: response exceeded {limit_bytes} bytes (url={url})")]
    BodyTooLarge {
        /// The address that answered.
        url: String,
        /// The ceiling that was crossed.
        limit_bytes: u64,
    },
    /// A limit of the whole run was reached.
    #[error("RUN_LIMIT_REACHED: {}", limit.reached(*value))]
    RunLimit {
        /// Which limit.
        limit: RunLimitKind,
        /// The value the limit was set to.
        value: u64,
    },
    /// The answer is a redirect that is not followed.
    #[error("OUTBOUND_REDIRECT_REFUSED: {message} (url={url})")]
    RedirectRefused {
        /// Where the answer points.
        url: String,
        /// Why that address is not asked.
        message: String,
    },
    /// The request failed on the way: no connection, or an answer that broke
    /// off.
    #[error("OUTBOUND_TRANSPORT: {message} (url={url})")]
    Transport {
        /// The address that was asked.
        url: String,
        /// What the transport reported.
        message: String,
    },
    /// The exchange did not finish within the time limit it was given. Unlike
    /// the other kinds this says nothing about the far side: the same request
    /// may well succeed when sent again.
    #[error("OUTBOUND_TIMEOUT: no complete response within {timeout_ms} ms (url={url})")]
    Timeout {
        /// The address that was asked.
        url: String,
        /// The limit that was reached, in milliseconds.
        timeout_ms: u64,
    },
    /// The far side went silent: no connection, no header or no further byte
    /// of the body for as long as the call waits for one.
    #[error("OUTBOUND_TIMEOUT: no byte of the response within {timeout_ms} ms (url={url})")]
    Idle {
        /// The address that was asked.
        url: String,
        /// The longest silence the call accepts, in milliseconds.
        timeout_ms: u64,
    },
    /// The request cannot succeed as it is set up: the HTTP client could not
    /// be built, a header value or the URL is not valid, or the server's TLS
    /// identity was not accepted. Sending it again unchanged fails the same
    /// way, so a caller that retries network faults must not retry this one.
    #[error("OUTBOUND_CONFIGURATION: {message} (url={url})")]
    Configuration {
        /// The address the request was meant for.
        url: String,
        /// What was wrong.
        message: String,
    },
    /// The caller gave the run up.
    #[error("OUTBOUND_CANCELLED: the caller gave the run up")]
    Cancelled,
}

impl OutboundError {
    /// The stable token of this kind of failure.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            OutboundError::DenyHost { .. } => "SERVICE_INDEPENDENCE_VIOLATION",
            OutboundError::UnsupportedProtocol { .. } => "UNSUPPORTED_PROTOCOL",
            OutboundError::BodyTooLarge { .. } => "OUTBOUND_BODY_TOO_LARGE",
            OutboundError::RunLimit { .. } => "RUN_LIMIT_REACHED",
            OutboundError::RedirectRefused { .. } => "OUTBOUND_REDIRECT_REFUSED",
            OutboundError::Transport { .. } => "OUTBOUND_TRANSPORT",
            OutboundError::Timeout { .. } | OutboundError::Idle { .. } => "OUTBOUND_TIMEOUT",
            OutboundError::Configuration { .. } => "OUTBOUND_CONFIGURATION",
            OutboundError::Cancelled => "OUTBOUND_CANCELLED",
        }
    }

    /// What happened, as one sentence part without the token and the address:
    /// the form a report quotes next to the address it already names.
    #[must_use]
    pub fn message(&self) -> String {
        match self {
            OutboundError::DenyHost { host, .. } => format!("the host {host} is on the deny list"),
            OutboundError::UnsupportedProtocol { .. } => {
                "only http and https addresses are called".to_string()
            }
            OutboundError::BodyTooLarge { limit_bytes, .. } => {
                format!("the answer is larger than {limit_bytes} bytes")
            }
            OutboundError::RunLimit { limit, value } => limit.reached(*value),
            OutboundError::RedirectRefused { message, .. }
            | OutboundError::Transport { message, .. }
            | OutboundError::Configuration { message, .. } => message.clone(),
            OutboundError::Timeout { timeout_ms, .. } => {
                format!("no complete answer within {timeout_ms} ms")
            }
            OutboundError::Idle { timeout_ms, .. } => {
                format!("no byte of the answer within {timeout_ms} ms")
            }
            OutboundError::Cancelled => "the caller gave the run up".to_string(),
        }
    }
}
