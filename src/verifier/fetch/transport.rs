//! The transport: one HTTP request, one answer, its body as a stream.
//!
//! A transport never follows a redirect, never retries, and never decides how
//! much of a body is read: it reports the status, the Location and
//! Content-Range headers, and hands out the body as a reader. Whoever asks
//! reads the stream, counts it and stops at a byte ceiling. A caller that
//! supplies its own transport implements this same contract.
//!
//! The time limits of a call are the transport's to keep. A read that blocks
//! cannot be ended from outside, so a transport must fail a wait for the
//! answer, and every read of its body, that lasts longer than
//! [`TransportRequest::idle_timeout`], and should not start a wait that would
//! pass [`TransportRequest::deadline`].
//!
//! What the body hands out is compared with the content a record names. A
//! transport therefore asks for the content as it is, and either undoes an
//! encoding the answer names or fails the read: encoded bytes that reach the
//! reader look like the wrong content. The offsets of a request with a `range`
//! header count bytes of the content, so there an answer must not be encoded at
//! all: the egress says so in the request, with `accept-encoding: identity`, and
//! a transport must not take that header away or decode behind it.

use std::io::Read;
use std::time::{Duration, Instant};

use super::errors::OutboundError;

/// What a call of a verification run is for: an explorer, an Arweave gateway,
/// an IPFS gateway.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpPurpose {
    /// A chain explorer: transaction bytes, block facts, the tip.
    Cardano,
    /// An Arweave gateway: the content behind an `ar://` address.
    Arweave,
    /// An IPFS gateway: the content behind an `ipfs://` address.
    Ipfs,
}

impl HttpPurpose {
    /// The token of this purpose in an audit row, identical across the SDKs.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            HttpPurpose::Cardano => "cardano",
            HttpPurpose::Arweave => "arweave",
            HttpPurpose::Ipfs => "ipfs",
        }
    }
}

/// The HTTP methods a request may carry.
///
/// A verification run sends `GET` and `POST`. `PUT` and `DELETE` are what the
/// resumable upload of the HTTP client adds: a chunk is uploaded with a
/// positional `PUT` and a session abandoned with a `DELETE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpMethod {
    /// HTTP `GET`.
    Get,
    /// HTTP `POST`.
    Post,
    /// HTTP `PUT`.
    Put,
    /// HTTP `DELETE`.
    Delete,
}

impl HttpMethod {
    /// The method as it is written on the wire and in an audit row.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            HttpMethod::Get => "GET",
            HttpMethod::Post => "POST",
            HttpMethod::Put => "PUT",
            HttpMethod::Delete => "DELETE",
        }
    }
}

/// One request, as a transport receives it. Its `Debug` output names the
/// headers without their values, which may be credentials, and gives the size of
/// the body.
#[derive(Clone, Copy)]
pub struct TransportRequest<'a> {
    /// The method.
    pub method: HttpMethod,
    /// The request headers, as name and value.
    pub headers: &'a [(String, String)],
    /// The request body, when the request has one.
    pub body: Option<&'a str>,
    /// How long establishing the connection may take.
    pub connect_timeout: Duration,
    /// The longest silence the call accepts: no header, then no body byte.
    pub idle_timeout: Duration,
    /// The moment after which the answer is of no use to the caller, when
    /// there is one. A transport need not watch it while it reads, but should
    /// not start a wait that would pass it.
    pub deadline: Option<Instant>,
}

impl std::fmt::Debug for TransportRequest<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let names: Vec<&str> = self.headers.iter().map(|(name, _)| name.as_str()).collect();
        f.debug_struct("TransportRequest")
            .field("method", &self.method)
            .field("header_names", &names)
            .field("body_bytes", &self.body.map(str::len))
            .field("connect_timeout", &self.connect_timeout)
            .field("idle_timeout", &self.idle_timeout)
            .field("deadline", &self.deadline)
            .finish()
    }
}

impl TransportRequest<'_> {
    /// A request without headers and body that waits 10 s for a connection
    /// and 30 s for a byte.
    #[must_use]
    pub const fn new(method: HttpMethod) -> Self {
        Self {
            method,
            headers: &[],
            body: None,
            connect_timeout: Duration::from_secs(10),
            idle_timeout: Duration::from_secs(30),
            deadline: None,
        }
    }
}

/// The answer to one request.
pub struct TransportAnswer {
    /// The HTTP status.
    pub status: u16,
    /// The Location header of the answer, when it carries one.
    pub location: Option<String>,
    /// The Content-Range header of the answer, when it carries one.
    pub content_range: Option<String>,
    /// The size the answer announces for its body, when it announces one and
    /// the body is not compressed on the way. A body that announces more
    /// than the call accepts is not read.
    pub content_length: Option<u64>,
    /// The body, after any content decoding. It is read at most once, and
    /// dropping it closes the connection when the rest is not wanted. A read
    /// that waited longer than the idle limit fails with
    /// [`std::io::ErrorKind::TimedOut`]. A read fills at most the buffer it
    /// is given, so a body that is decoded on the way is decoded piece by
    /// piece and never ahead of its reader.
    pub body: Box<dyn Read + Send>,
}

impl TransportAnswer {
    /// An answer that carries `body` and no header of interest.
    #[must_use]
    pub fn new(status: u16, body: Vec<u8>) -> Self {
        Self {
            status,
            location: None,
            content_range: None,
            content_length: None,
            body: super::body::body_of_bytes(body),
        }
    }
}

impl std::fmt::Debug for TransportAnswer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TransportAnswer")
            .field("status", &self.status)
            .field("location", &self.location)
            .field("content_range", &self.content_range)
            .field("content_length", &self.content_length)
            .finish_non_exhaustive()
    }
}

/// A network transport: performs one request and hands out the answer.
///
/// The production implementation, `ReqwestTransport`, ships behind the
/// `client` feature; with that feature off a caller supplies its own. A test
/// supplies one that answers from memory.
pub trait FetchTransport: Send + Sync {
    /// Perform one request. A redirect answer is returned like any other.
    ///
    /// # Errors
    ///
    /// The failure of the request before its answer: no connection, a time
    /// limit, a request that cannot be sent as it is set up.
    fn fetch(
        &self,
        url: &str,
        request: &TransportRequest<'_>,
    ) -> Result<TransportAnswer, OutboundError>;
}

#[cfg(feature = "client")]
pub use production::ReqwestTransport;

/// The transport of a run whose caller names none: the production one.
#[cfg(feature = "client")]
pub(crate) fn default_transport() -> ReqwestTransport {
    ReqwestTransport::new()
}

/// The transport of a run whose caller names none, in a build without one
/// of its own: every request fails and says why.
#[cfg(not(feature = "client"))]
pub(crate) fn default_transport() -> NoTransport {
    NoTransport
}

#[cfg(not(feature = "client"))]
pub(crate) struct NoTransport;

#[cfg(not(feature = "client"))]
impl FetchTransport for NoTransport {
    fn fetch(
        &self,
        url: &str,
        _request: &TransportRequest<'_>,
    ) -> Result<TransportAnswer, OutboundError> {
        Err(OutboundError::Configuration {
            url: url.to_string(),
            message: "this build has no transport of its own: supply `fetch_outbound`, or \
                      build with the `client` feature"
                .to_string(),
        })
    }
}

#[cfg(feature = "client")]
mod production {
    use std::collections::HashMap;
    use std::io::Read;
    use std::net::IpAddr;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use reqwest::dns::{Addrs, Resolve, Resolving};

    use super::{FetchTransport, HttpMethod, TransportAnswer, TransportRequest};
    use crate::client::transport::names_this_machine;
    use crate::poe_standard::quote_for_message;
    use crate::verifier::fetch::errors::OutboundError;

    /// Resolves one host name to one address and refuses every other name.
    struct PinnedResolver {
        host: String,
        addr: IpAddr,
    }

    impl Resolve for PinnedResolver {
        fn resolve(&self, name: reqwest::dns::Name) -> Resolving {
            let want = self.host.to_lowercase();
            let got = name.as_str().to_lowercase();
            let addr = self.addr;
            Box::pin(async move {
                if got == want {
                    let socket = std::net::SocketAddr::new(addr, 0);
                    let iter: Addrs = Box::new(std::iter::once(socket));
                    Ok(iter)
                } else {
                    Err(format!("PinnedResolver: refused to resolve unexpected host {got}").into())
                }
            })
        }
    }

    /// The production transport, on blocking `reqwest`.
    ///
    /// It follows no redirect and reads no body: the answer carries the
    /// response as a reader. The idle limit of a request is kept here: the
    /// wait for the response headers and every read of the body fail when
    /// they last longer than [`TransportRequest::idle_timeout`], however long
    /// the whole body takes. A request that starts with less time than that
    /// left to its [`TransportRequest::deadline`] ends at the deadline.
    ///
    /// A body is handed out as the bytes that crossed the wire. Every request
    /// asks for the content as it is (`accept-encoding: identity`), and the
    /// decoders of `reqwest` are switched off, also when another crate of the
    /// build turns their features on: so nothing expands between the socket
    /// and the reader, and a read returns at most the buffer it was given. An
    /// answer that names another content encoding all the same keeps its
    /// status and headers, and reading its body fails.
    ///
    /// A proxy the environment names is used for every host but this machine:
    /// a request to `localhost`, to an address in 127.0.0.0/8 or to `::1` is
    /// always sent directly.
    ///
    /// With [`ReqwestTransport::pinned`] the transport connects one host name
    /// to one address and refuses every other name, and uses no proxy.
    #[derive(Default)]
    pub struct ReqwestTransport {
        pinned: Option<(String, IpAddr)>,
        /// One client per route and pair of limits, built when a request
        /// first needs it. A client keeps its connections, so the calls of a
        /// run share them.
        clients: Mutex<HashMap<ClientKey, reqwest::blocking::Client>>,
    }

    /// What is fixed when a client is built.
    #[derive(Clone, Copy, PartialEq, Eq, Hash)]
    struct ClientKey {
        /// Whether requests go out directly, past any proxy.
        direct: bool,
        connect_timeout: Duration,
        idle_timeout: Duration,
    }

    impl ReqwestTransport {
        /// A transport on the system resolver.
        #[must_use]
        pub fn new() -> Self {
            Self::default()
        }

        /// A transport that connects `hostname` to `addr` and nothing else.
        ///
        /// For a URL a stranger supplied, after
        /// [`assert_webhook_url_safe`](crate::verifier::fetch::assert_webhook_url_safe)
        /// accepted `addr`: the connection then goes to exactly the address
        /// that was judged.
        #[must_use]
        pub fn pinned(hostname: impl Into<String>, addr: IpAddr) -> Self {
            Self {
                pinned: Some((hostname.into(), addr)),
                clients: Mutex::default(),
            }
        }

        fn client(
            &self,
            url: &str,
            request: &TransportRequest<'_>,
        ) -> Result<reqwest::blocking::Client, OutboundError> {
            let configuration = |message: String| OutboundError::Configuration {
                url: url.to_string(),
                message,
            };
            let key = ClientKey {
                direct: self.pinned.is_some() || names_this_machine(url),
                connect_timeout: request.connect_timeout,
                idle_timeout: request.idle_timeout,
            };
            let mut clients = self
                .clients
                .lock()
                .map_err(|_| configuration("the HTTP clients are not available".to_string()))?;
            if let Some(client) = clients.get(&key) {
                return Ok(client.clone());
            }
            let mut builder = reqwest::blocking::Client::builder()
                .connect_timeout(key.connect_timeout)
                // The limit of a blocking client holds for the wait for the
                // headers and then for each read of the body on its own: a
                // limit on silence. The limit of a single request is another
                // thing, it ends the whole exchange.
                .timeout(key.idle_timeout)
                // A body that was decoded on the way would be counted after
                // it expanded, and a range of it would not be a range of the
                // content.
                .no_gzip()
                .no_brotli()
                .no_zstd()
                .no_deflate()
                .redirect(reqwest::redirect::Policy::none())
                // One call is one request, also in a build where another
                // crate turns HTTP/2 on and its refusals could be retried.
                .retry(reqwest::retry::never());
            if let Some((host, addr)) = &self.pinned {
                builder = builder.dns_resolver(Arc::new(PinnedResolver {
                    host: host.clone(),
                    addr: *addr,
                }));
            }
            // A request to this machine, or to a pinned address, that was
            // handed to a proxy would go wherever the proxy sends it.
            if key.direct {
                builder = builder.no_proxy();
            }
            let client = builder.build().map_err(|e| configuration(e.to_string()))?;
            clients.insert(key, client.clone());
            Ok(client)
        }
    }

    impl std::fmt::Debug for ReqwestTransport {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("ReqwestTransport")
                .field("pinned", &self.pinned)
                .finish_non_exhaustive()
        }
    }

    fn millis(duration: Duration) -> u64 {
        u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
    }

    /// The body of a response. A read that `reqwest` ended at its time limit
    /// is reported as timed out, which is how the reader of a body tells a
    /// silence from a connection that broke.
    struct ResponseBody(reqwest::blocking::Response);

    /// The body of an answer in a content encoding that is not read.
    struct EncodedBody(String);

    impl Read for EncodedBody {
        fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                format!(
                    "the answer is in a content encoding that is not read: {}",
                    self.0
                ),
            ))
        }
    }

    /// The content encoding of an answer, `None` for a body that is sent as it
    /// is.
    fn foreign_encoding(headers: &reqwest::header::HeaderMap) -> Option<String> {
        let mut stated = headers
            .get_all(reqwest::header::CONTENT_ENCODING)
            .iter()
            .map(|value| String::from_utf8_lossy(value.as_bytes()));
        stated
            .find(|value| {
                value.split(',').any(|coding| {
                    let coding = coding.trim();
                    !coding.is_empty() && !coding.eq_ignore_ascii_case("identity")
                })
            })
            .map(|value| quote_for_message(&value))
    }

    /// Whether a request to `url` goes to the pinned address. A URL that names
    /// an address and no host is never resolved, so the resolver alone would
    /// let it through.
    fn leads_to_the_pin(url: &str, host: &str, addr: IpAddr) -> bool {
        let Ok(url) = url::Url::parse(url) else {
            return false;
        };
        match url.host() {
            Some(url::Host::Domain(name)) => name.eq_ignore_ascii_case(host),
            Some(url::Host::Ipv4(ip)) => IpAddr::V4(ip) == addr.to_canonical(),
            Some(url::Host::Ipv6(ip)) => ip.to_canonical() == addr.to_canonical(),
            None => false,
        }
    }

    impl Read for ResponseBody {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.0.read(buf).map_err(|error| {
                let timed_out = error
                    .get_ref()
                    .and_then(|inner| inner.downcast_ref::<reqwest::Error>())
                    .is_some_and(reqwest::Error::is_timeout);
                if timed_out && error.kind() != std::io::ErrorKind::TimedOut {
                    std::io::Error::new(std::io::ErrorKind::TimedOut, error.to_string())
                } else {
                    error
                }
            })
        }
    }

    /// The size an answer announces for a body that is sent as it is.
    fn announced_length(headers: &reqwest::header::HeaderMap) -> Option<u64> {
        let announced = headers
            .get(reqwest::header::CONTENT_LENGTH)?
            .to_str()
            .ok()?;
        if announced.is_empty()
            || announced.len() > 15
            || !announced.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        announced.parse().ok()
    }

    impl FetchTransport for ReqwestTransport {
        fn fetch(
            &self,
            url: &str,
            request: &TransportRequest<'_>,
        ) -> Result<TransportAnswer, OutboundError> {
            if let Some((host, addr)) = &self.pinned {
                if !leads_to_the_pin(url, host, *addr) {
                    return Err(OutboundError::Configuration {
                        url: url.to_string(),
                        message: format!("this transport connects to {host} and to no other host"),
                    });
                }
            }
            // The time left to the deadline, when it is shorter than the
            // silence the call accepts.
            let left = request
                .deadline
                .map(|deadline| deadline.saturating_duration_since(Instant::now()))
                .filter(|left| *left < request.idle_timeout);
            if left.is_some_and(|left| left.is_zero()) {
                return Err(OutboundError::Timeout {
                    url: url.to_string(),
                    timeout_ms: 0,
                });
            }
            let wait = left.unwrap_or(request.idle_timeout);
            let client = self.client(url, request)?;
            let method = match request.method {
                HttpMethod::Get => reqwest::Method::GET,
                HttpMethod::Post => reqwest::Method::POST,
                HttpMethod::Put => reqwest::Method::PUT,
                HttpMethod::Delete => reqwest::Method::DELETE,
            };
            let mut builder = client.request(method, url);
            if let Some(left) = left {
                builder = builder.timeout(left);
            }
            for (name, value) in request.headers {
                builder = builder.header(name.as_str(), value.as_str());
            }
            let names_an_encoding = request
                .headers
                .iter()
                .any(|(name, _)| name.eq_ignore_ascii_case("accept-encoding"));
            if !names_an_encoding {
                builder = builder.header(reqwest::header::ACCEPT_ENCODING, "identity");
            }
            if let Some(body) = request.body {
                builder = builder.body(body.to_owned());
            }
            let response = builder.send().map_err(|error| {
                if error.is_timeout() {
                    OutboundError::Idle {
                        url: url.to_string(),
                        timeout_ms: millis(if error.is_connect() {
                            request.connect_timeout.min(wait)
                        } else {
                            wait
                        }),
                    }
                } else if error.is_builder() {
                    OutboundError::Configuration {
                        url: url.to_string(),
                        message: error.to_string(),
                    }
                } else {
                    OutboundError::Transport {
                        url: url.to_string(),
                        message: describe(&error),
                    }
                }
            })?;

            // A header that comes more than once reads as its values in one
            // list. A Content-Range or a Location of two values is then
            // neither of them, and is not taken for the first.
            let header = |name: reqwest::header::HeaderName| {
                let values: Option<Vec<&str>> = response
                    .headers()
                    .get_all(name)
                    .iter()
                    .map(|value| value.to_str().ok())
                    .collect();
                values
                    .filter(|values| !values.is_empty())
                    .map(|values| values.join(", "))
            };
            let encoding = foreign_encoding(response.headers());
            Ok(TransportAnswer {
                status: response.status().as_u16(),
                location: header(reqwest::header::LOCATION),
                content_range: header(reqwest::header::CONTENT_RANGE),
                content_length: if encoding.is_none() {
                    announced_length(response.headers())
                } else {
                    None
                },
                body: match encoding {
                    Some(encoding) => Box::new(EncodedBody(encoding)),
                    None => Box::new(ResponseBody(response)),
                },
            })
        }
    }

    /// A failed request with the causes `reqwest` keeps behind its own
    /// sentence, which alone says only that sending failed.
    fn describe(error: &reqwest::Error) -> String {
        let mut text = error.to_string();
        let mut source = std::error::Error::source(error);
        while let Some(cause) = source {
            let cause_text = cause.to_string();
            if !text.contains(&cause_text) {
                text.push_str(": ");
                text.push_str(&cause_text);
            }
            source = cause.source();
        }
        text
    }
}
