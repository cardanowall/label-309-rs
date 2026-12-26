//! Where a redirect answer may lead.
//!
//! Arweave gateways answer `{gateway}/{txid}` with a redirect to a sandbox
//! subdomain of themselves, so a content fetch has to follow redirects to
//! succeed at all. Every other call treats a redirect as an ordinary answer
//! that is not the one it asked for.
//!
//! A redirect is followed only over https and only to the host the fetch
//! STARTED from, or a subdomain of it. Anchoring on the first host, not on
//! the previous hop, keeps the allowed set from drifting along a chain.

use super::deny_hosts::{canonical_host, matches_deny_list};
use super::transport::HttpPurpose;

/// A redirect chain longer than this is refused.
pub const MAX_REDIRECT_HOPS: usize = 5;

/// Whether a redirect answer to a call of this purpose is followed at all.
#[must_use]
pub const fn follows_redirects(purpose: HttpPurpose) -> bool {
    matches!(purpose, HttpPurpose::Arweave)
}

/// The most requests one fetch of this purpose can come to: the first, and
/// every redirect that is followed.
#[must_use]
pub const fn max_requests_of_one_fetch(purpose: HttpPurpose) -> usize {
    if follows_redirects(purpose) {
        1 + MAX_REDIRECT_HOPS
    } else {
        1
    }
}

/// A backslash, white space or a control character in a Location is read
/// differently by different URL parsers: such a target is not followed.
fn unsafe_in_location(c: char) -> bool {
    c == '\\' || c.is_whitespace() || c == '\u{feff}' || c.is_control()
}

/// The address of the next request after a redirect answer, or `None` when
/// the answer is not followed.
///
/// `start_url` is the address the fetch started from, `from_url` the address
/// that answered with the redirect, and `location` its Location header.
#[must_use]
pub fn redirect_target<S: AsRef<str>>(
    purpose: HttpPurpose,
    deny_hosts: &[S],
    start_url: &str,
    from_url: &str,
    location: Option<&str>,
) -> Option<String> {
    if !follows_redirects(purpose) {
        return None;
    }
    let location = location?;
    if location.is_empty() || location.chars().any(unsafe_in_location) {
        return None;
    }
    let start = url::Url::parse(start_url).ok()?;
    let target = url::Url::parse(from_url).ok()?.join(location).ok()?;
    if start.scheme() != "https" || target.scheme() != "https" {
        return None;
    }
    if !target.username().is_empty() || target.password().is_some() {
        return None;
    }
    let start_host = canonical_host(start.host_str()?);
    let target_host = canonical_host(target.host_str()?);
    if target_host != start_host && !target_host.ends_with(&format!(".{start_host}")) {
        return None;
    }
    if matches_deny_list(&target_host, deny_hosts) {
        return None;
    }
    Some(target.into())
}
