//! The gateway-agnostic HTTP client and its configuration.
//!
//! The client targets any Label 309 gateway. The caller supplies the target
//! directly, mirroring the reference SDKs:
//!
//! - `base_url` is required: the FULL base including the gateway's version
//!   segment (e.g. `https://host/api/vN`, or a proxied `https://host/prefix/api/vN`).
//!   It is used verbatim (one trailing slash stripped) and the resource suffix
//!   (`/records`, `/poe/quote`, …) is appended to it, so the version lives in the
//!   configured base and a future gateway version is reached by configuring it.
//!   The client never infers or defaults a host, so it is bound to no specific
//!   deployment.
//! - `api_key` is an optional opaque bearer, forwarded as
//!   `Authorization: Bearer <key>`. It is never parsed, because a third-party
//!   gateway may issue keys in its own format; the one thing it must be is a
//!   value a request header can carry, which is visible ASCII only. With no
//!   key the client is anonymous and limited to read-only endpoints.
//!
//! - `timeouts` bounds every request; the defaults suit a gateway that may
//!   take minutes to store an upload.
//!
//! A missing or empty `base_url`, and an `api_key` with a space, a line break
//! or any other character outside visible ASCII, raise
//! [`InvalidClientConfigError`] from the constructor.

use std::sync::Arc;

use crate::client::account::AccountNamespace;
use crate::client::http::{is_header_value, not_a_header_value, ClientTimeouts, NamespaceConfig};
use crate::client::poe::PoeNamespace;
use crate::client::records::RecordsNamespace;
use crate::client::retry::{Clock, ThreadSleepClock};
use crate::client::transport::{ClientTransport, ReqwestClientTransport, StreamingTransport};

/// Raised synchronously from the client constructor when the config cannot be
/// resolved into a usable client.
///
/// Two things trigger it: a missing or empty `base_url` (the client targets
/// no default host, so the caller must name the gateway explicitly), and an
/// `api_key` that a request header cannot carry. The message never contains
/// the key.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct InvalidClientConfigError(pub String);

impl InvalidClientConfigError {
    /// The stable discriminator code for this error.
    pub const CODE: &'static str = "INVALID_CLIENT_CONFIG";
}

/// Configuration for [`Label309Client`].
#[derive(Clone, Default)]
pub struct Label309ClientConfig {
    /// The bearer credential, forwarded verbatim as `Authorization: Bearer …`.
    ///
    /// An opaque token, never parsed. It may contain visible ASCII characters
    /// only: a key with a space, a line break or any other character is
    /// refused by the constructor. Omit it for an anonymous, read-only client.
    pub api_key: Option<String>,
    /// The gateway base URL, including its version segment (e.g.
    /// `https://host/api/vN`). Required; used verbatim with one trailing slash
    /// stripped, then the resource suffix is appended.
    pub base_url: Option<String>,
    /// How long a request may take. The defaults are 60 seconds for a request
    /// and 330 seconds as the base for one that stores content.
    pub timeouts: ClientTimeouts,
}

impl std::fmt::Debug for Label309ClientConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The key is a credential: its presence is shown, its value never.
        f.debug_struct("Label309ClientConfig")
            .field("api_key", &self.api_key.as_ref().map(|_| "<redacted>"))
            .field("base_url", &self.base_url)
            .field("timeouts", &self.timeouts)
            .finish()
    }
}

/// Resolve the base URL from the config: `base_url` is required and non-empty.
///
/// Leading/trailing ASCII whitespace is trimmed first, so a whitespace-only
/// base is rejected here and the surviving value matches the other SDKs
/// byte-for-byte before [`strip_trailing_slash`] runs.
fn resolve_base_url(config: &Label309ClientConfig) -> Result<String, InvalidClientConfigError> {
    match config.base_url.as_deref().map(str::trim) {
        Some(base_url) if !base_url.is_empty() => Ok(base_url.to_string()),
        _ => Err(InvalidClientConfigError(
            "Label309Client: base_url is required. Pass the full gateway base URL \
             including its version segment (e.g. https://host/api/vN) \
             (the api_key is an optional opaque bearer; omit it for read-only access)."
                .to_string(),
        )),
    }
}

/// Strip at most one trailing slash from a base URL.
fn strip_trailing_slash(url: &str) -> String {
    url.strip_suffix('/').unwrap_or(url).to_string()
}

/// The gateway-agnostic Label 309 HTTP client.
///
/// The client owns the outbound transport and
/// hands out the namespaces ([`poe`](Self::poe), [`records`](Self::records),
/// [`account`](Self::account)), each borrowing the client for the duration of a
/// call.
pub struct Label309Client {
    api_key: Option<String>,
    base_url: String,
    timeouts: ClientTimeouts,
    transport: Box<dyn ClientTransport>,
    stream_transport: Option<Box<dyn StreamingTransport>>,
    clock: Box<dyn Clock>,
}

impl std::fmt::Debug for Label309Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The key is a credential: its presence is shown, its value never.
        f.debug_struct("Label309Client")
            .field("api_key", &self.api_key.as_ref().map(|_| "<redacted>"))
            .field("base_url", &self.base_url)
            .field("timeouts", &self.timeouts)
            .field("streaming", &self.stream_transport.is_some())
            .finish_non_exhaustive()
    }
}

impl Label309Client {
    /// Construct a client from a config, using the production reqwest transport.
    /// One transport serves both the buffered calls and the event-stream APIs,
    /// so they share its connections.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidClientConfigError`] when `base_url` is missing or
    /// empty, or when `api_key` cannot travel in a request header.
    pub fn new(config: Label309ClientConfig) -> Result<Self, InvalidClientConfigError> {
        let transport = Arc::new(ReqwestClientTransport::new());
        Self::with_transports(
            config,
            Box::new(Arc::clone(&transport)),
            Box::new(transport),
        )
    }

    /// Construct a client with a caller-supplied buffered transport (e.g. a test
    /// stub) and no streaming transport: the event-stream APIs return
    /// [`PoeEventsError::StreamingUnsupported`](crate::client::PoeEventsError::StreamingUnsupported).
    /// Use [`with_transports`](Self::with_transports) to supply both.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidClientConfigError`] when `base_url` is missing or
    /// empty, or when `api_key` cannot travel in a request header.
    pub fn with_transport(
        config: Label309ClientConfig,
        transport: Box<dyn ClientTransport>,
    ) -> Result<Self, InvalidClientConfigError> {
        let base_url = strip_trailing_slash(&resolve_base_url(&config)?);
        if config
            .api_key
            .as_deref()
            .is_some_and(|key| !is_header_value(key))
        {
            return Err(InvalidClientConfigError(not_a_header_value("api_key")));
        }
        Ok(Self {
            api_key: config.api_key,
            base_url,
            timeouts: config.timeouts,
            transport,
            stream_transport: None,
            clock: Box::new(ThreadSleepClock),
        })
    }

    /// Construct a client with caller-supplied buffered AND streaming
    /// transports, enabling the event-stream APIs over a custom stack.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidClientConfigError`] when `base_url` is missing or
    /// empty, or when `api_key` cannot travel in a request header.
    pub fn with_transports(
        config: Label309ClientConfig,
        transport: Box<dyn ClientTransport>,
        stream_transport: Box<dyn StreamingTransport>,
    ) -> Result<Self, InvalidClientConfigError> {
        let mut client = Self::with_transport(config, transport)?;
        client.stream_transport = Some(stream_transport);
        Ok(client)
    }

    /// Replace the clock the client waits on: the pause before a retry, between
    /// two polls of an upload attempt, and before an event-stream reconnect.
    /// The default blocks the thread; a test passes one that records the
    /// requested waits and returns at once.
    #[must_use]
    pub fn with_clock(mut self, clock: Box<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// The resolved gateway base URL (one trailing slash stripped).
    #[must_use]
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Build the shared per-namespace config borrowing this client.
    fn namespace_config(&self) -> NamespaceConfig<'_> {
        NamespaceConfig {
            api_key: self.api_key.clone(),
            base_url: self.base_url.clone(),
            timeouts: self.timeouts,
            transport: self.transport.as_ref(),
            stream_transport: self.stream_transport.as_deref(),
            clock: self.clock.as_ref(),
        }
    }

    /// The `poe` namespace (quote / uploads / publish / publish-batch + the
    /// high-level helpers).
    #[must_use]
    pub fn poe(&self) -> PoeNamespace<'_> {
        PoeNamespace::new(self.namespace_config())
    }

    /// The `records` namespace (record list + fetch).
    #[must_use]
    pub fn records(&self) -> RecordsNamespace<'_> {
        RecordsNamespace::new(self.namespace_config())
    }

    /// The `account` namespace (account balance read).
    #[must_use]
    pub fn account(&self) -> AccountNamespace<'_> {
        AccountNamespace::new(self.namespace_config())
    }
}
