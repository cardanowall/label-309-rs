//! The deny list: hosts a run must never contact.
//!
//! It is a filter on names and IP literals as they are written in a URL. It
//! does not resolve names, so it cannot see where a name points: keeping a
//! verifier away from an internal network takes a resolver-level control
//! outside this crate.
//!
//! Every spelling of a host is reduced to one canonical form before it is
//! compared, so `2130706433`, `0x7f.1` and `[::ffff:7f00:1]` are all the host
//! `127.0.0.1`, and a name is compared in its ASCII (punycode) form.

use std::net::Ipv4Addr;

/// The loopback entries every run should deny. A deployment adds the hosts it
/// must stay independent of (its own gateway, its own viewer).
pub const DENY_HOSTS_DEFAULT: [&str; 2] = ["localhost", "127.0.0.1"];

/// The canonical form of a host: lower case, without brackets and without one
/// trailing dot, an IPv4 address in dotted decimal whatever notation it was
/// written in, an IPv6 address compressed, an IPv4-mapped IPv6 address as the
/// IPv4 address it stands for. A text that is no host comes back lower-cased.
#[must_use]
pub fn canonical_host(host: &str) -> String {
    let trimmed = host.trim_matches(|c: char| c.is_whitespace() || c == '\u{feff}');
    let bare = trimmed
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(trimmed);
    // The URL parser knows every notation of an address and the ASCII form of
    // an international name.
    let as_url = if bare.contains(':') {
        format!("http://[{bare}]/")
    } else {
        format!("http://{bare}/")
    };
    match url::Url::parse(&as_url)
        .ok()
        .as_ref()
        .and_then(url::Url::host)
    {
        Some(url::Host::Domain(name)) => name.strip_suffix('.').unwrap_or(name).to_string(),
        Some(url::Host::Ipv4(address)) => address.to_string(),
        Some(url::Host::Ipv6(address)) => match address.to_ipv4_mapped() {
            Some(mapped) => mapped.to_string(),
            // The serialisation of the URL standard, which is not the one of
            // the address type for every address.
            None => url::Host::<String>::Ipv6(address)
                .to_string()
                .trim_matches(|c| c == '[' || c == ']')
                .to_string(),
        },
        None => bare.strip_suffix('.').unwrap_or(bare).to_lowercase(),
    }
}

fn is_loopback_ipv4(host: &str) -> bool {
    host.parse::<Ipv4Addr>()
        .is_ok_and(|address| address.octets()[0] == 127)
}

/// What an entry of `localhost` stands for besides the name itself: its
/// subdomains, the loopback and unspecified addresses of both families, and
/// the link-local address cloud platforms serve instance metadata on.
fn is_local_target(host: &str) -> bool {
    host.ends_with(".localhost")
        || is_loopback_ipv4(host)
        || host == "0.0.0.0"
        || host == "::1"
        || host == "::"
        || host == "169.254.169.254"
}

/// Whether `host` is on the deny list.
///
/// An entry is a host name or an IP literal in any spelling, or `*.name` for
/// every subdomain of `name` (the name itself is a separate entry). The entry
/// `localhost` also covers `*.localhost`, 127.0.0.0/8, `0.0.0.0`, `::1`, `::`
/// and `169.254.169.254`; the entry `127.0.0.1` covers 127.0.0.0/8.
#[must_use]
pub fn matches_deny_list<S: AsRef<str>>(host: &str, deny_hosts: &[S]) -> bool {
    let target = canonical_host(host);
    for entry in deny_hosts {
        let entry = entry.as_ref();
        if let Some(parent) = entry.strip_prefix("*.") {
            if target.ends_with(&format!(".{}", canonical_host(parent))) {
                return true;
            }
            continue;
        }
        let denied = canonical_host(entry);
        if target == denied
            || (denied == "localhost" && is_local_target(&target))
            || (denied == "127.0.0.1" && is_loopback_ipv4(&target))
        {
            return true;
        }
    }
    false
}

/// The canonical host of `url` when it is on the deny list, otherwise `None`.
/// A text that is no address has no host and is not on the list.
#[must_use]
pub fn denied_host_of<S: AsRef<str>>(url: &str, deny_hosts: &[S]) -> Option<String> {
    if deny_hosts.is_empty() {
        return None;
    }
    let parsed = url::Url::parse(url).ok()?;
    let host = parsed.host_str()?;
    matches_deny_list(host, deny_hosts).then(|| canonical_host(host))
}
