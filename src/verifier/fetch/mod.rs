//! The network layer of the verifier: one transport contract, one recording
//! egress, the deny list and the limits of a run.
//!
//! - [`FetchTransport`] performs one request and hands out the answer with
//!   its body as a stream. It follows no redirect and bounds nothing but
//!   time. `ReqwestTransport` is the production implementation, behind the
//!   `client` feature.
//! - [`wrap_fetch_outbound`] turns a transport into the [`Egress`] of one
//!   run: it refuses a denied host, follows the redirects an Arweave gateway
//!   needs, counts and bounds every body while it is read, keeps the limits
//!   of the run ([`VerifyLimits`]) and writes one [`HttpCallRecord`] per
//!   request.
//! - [`parse_content_range`] reads the header that says which bytes an
//!   answer to a range request carries.
//! - [`matches_deny_list`] is the deny list: a filter on host names and IP
//!   literals as they are written in a URL. It does not resolve names.
//! - [`assert_webhook_url_safe`] is another guard, for a URL a stranger
//!   supplied: it resolves the name and judges the addresses, so that the
//!   connection can be pinned to the address that was judged.
//!
//! [`OutboundError`] is the failure of an outbound call for all of these and
//! for the HTTP client.

mod body;
mod content_range;
mod deny_hosts;
mod egress;
mod errors;
mod limits;
mod redirect;
mod transport;
mod webhook;

pub use body::{body_of_bytes, collect_body};
pub use content_range::{parse_content_range, parse_unsatisfied_range, ContentRange};
pub use deny_hosts::{canonical_host, denied_host_of, matches_deny_list, DENY_HOSTS_DEFAULT};
pub use egress::{
    cut_url, wrap_fetch_outbound, BodyFailed, BodyProgress, Egress, EgressAnswer, EgressBody,
    EgressOptions, EgressRequest, HttpCallRecord, MAX_RECORDED_URL_LENGTH,
};
pub use errors::{OutboundError, RunLimitKind};
pub use limits::{
    resolve_limits, Limit, ResolvedLimits, VerifyLimits, DEFAULT_OUTBOUND_MAX_BYTES,
    EXPLORER_ANSWER_MAX_BYTES,
};
pub use redirect::{
    follows_redirects, max_requests_of_one_fetch, redirect_target, MAX_REDIRECT_HOPS,
};
pub(crate) use transport::default_transport;
#[cfg(feature = "client")]
pub use transport::ReqwestTransport;
pub use transport::{FetchTransport, HttpMethod, HttpPurpose, TransportAnswer, TransportRequest};
pub use webhook::{
    assert_webhook_url_safe, is_blocked_ip, is_blocked_ip_str, AssertWebhookUrlSafeOptions,
    AssertWebhookUrlSafeResult, BlockedRange, ResolveHost, ResolvedRecord, SystemResolver,
    WebhookUrlUnsafeError, WebhookUrlUnsafeReason, BLOCKED_IPV4_RANGES, BLOCKED_IPV6_RANGES,
};
