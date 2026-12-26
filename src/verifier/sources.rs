//! The sources of a claim: the places its bytes may be fetched from.
//!
//! The URIs of a claim are alternative sources for the same bytes. Planning
//! turns them into requests: each address once, at every gateway of its
//! scheme in the order of the chain, and sets aside the URIs this deployment
//! does not fetch. Nothing here judges bytes or reports anything: the plan,
//! the one request and the pass over denied gateways below are the parts
//! every reader of content is built from.

use crate::poe_standard::parse_cid;
use crate::verifier::cid::{content_address_of, ContentAddress};
use crate::verifier::fetch::{
    denied_host_of, BodyFailed, BodyProgress, Egress, EgressAnswer, EgressRequest, HttpMethod,
    HttpPurpose, OutboundError,
};
use crate::verifier::input::Gateways;
use crate::verifier::ipfs_path::ipfs_request_path;

/// One request of a source: the gateway it goes to and the full address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceRequest {
    /// The base address of the gateway, as the caller spelled it.
    pub gateway: String,
    /// The address that is asked.
    pub url: String,
}

/// One address of a claim, and where to ask for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source {
    /// The position of the URI in the claim's list.
    pub uri_index: usize,
    /// The URI as the record carries it.
    pub uri: String,
    /// [`HttpPurpose::Arweave`] or [`HttpPurpose::Ipfs`].
    pub purpose: HttpPurpose,
    /// One request per gateway, in the order of the chain.
    pub requests: Vec<SourceRequest>,
    /// The digest the address itself names over the bytes, when it names
    /// one: fetched bytes that have it are provably the ones the URI points
    /// to.
    pub address: Option<ContentAddress>,
}

/// A URI this deployment does not fetch, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeclinedUri {
    /// The position of the URI in the claim's list.
    pub uri_index: usize,
    /// The URI as the record carries it.
    pub uri: String,
    /// The reason, as the rest of a sentence about the URI.
    pub why: &'static str,
}

/// What the URIs of a claim come to.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SourcePlan {
    /// The addresses that are asked, in the order of the URIs.
    pub sources: Vec<Source>,
    /// The URIs that are not asked.
    pub declined: Vec<DeclinedUri>,
}

/// The scheme of a URI in lower case and what follows `://`, when the URI
/// begins with a scheme.
fn split_scheme(uri: &str) -> Option<(String, &str)> {
    let (scheme, rest) = uri.split_once("://")?;
    let mut characters = scheme.chars();
    let first = characters.next()?;
    let well_formed = first.is_ascii_alphabetic()
        && characters.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '.' | '-'));
    well_formed.then(|| (scheme.to_ascii_lowercase(), rest))
}

fn is_arweave_txid(text: &str) -> bool {
    text.len() == 43
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
}

/// The sources of a claim, each address once: a later URI that names the
/// same scheme, address and path as an earlier one is left out. Only the
/// scheme is folded to lower case; the rest of a URI is a case-sensitive
/// content address.
#[must_use]
pub fn plan_sources(uris: &[String], gateways: &Gateways) -> SourcePlan {
    let mut plan = SourcePlan::default();
    let mut seen: Vec<(HttpPurpose, &str)> = Vec::new();
    for (uri_index, uri) in uris.iter().enumerate() {
        let mut decline = |why: &'static str| {
            plan.declined.push(DeclinedUri {
                uri_index,
                uri: uri.clone(),
                why,
            });
        };
        let Some((scheme, rest)) = split_scheme(uri) else {
            decline("it is not an ar:// or ipfs:// content address");
            continue;
        };

        if scheme == "ar" && is_arweave_txid(rest) {
            if seen.contains(&(HttpPurpose::Arweave, rest)) {
                continue;
            }
            seen.push((HttpPurpose::Arweave, rest));
            plan.sources.push(Source {
                uri_index,
                uri: uri.clone(),
                purpose: HttpPurpose::Arweave,
                requests: gateways
                    .arweave
                    .iter()
                    .map(|gateway| SourceRequest {
                        gateway: gateway.clone(),
                        url: format!("{gateway}/{rest}"),
                    })
                    .collect(),
                address: None,
            });
            continue;
        }
        if scheme == "ipfs" {
            let (cid, path) = match rest.find('/') {
                Some(slash) => rest.split_at(slash),
                None => (rest, ""),
            };
            if parse_cid(cid).is_none() {
                decline("it names no CID a record may carry");
                continue;
            }
            // The CID and the path together, as they stand in the URI.
            if seen.contains(&(HttpPurpose::Ipfs, rest)) {
                continue;
            }
            seen.push((HttpPurpose::Ipfs, rest));
            if gateways.ipfs.is_empty() {
                decline("no IPFS gateway is configured");
                continue;
            }
            let Some(request_path) = ipfs_request_path(path) else {
                decline(
                    "a gateway could read its path as a place outside the content the CID names",
                );
                continue;
            };
            plan.sources.push(Source {
                uri_index,
                uri: uri.clone(),
                purpose: HttpPurpose::Ipfs,
                // A CID of the profile is letters and digits only, so it
                // stands in a path as it is.
                requests: gateways
                    .ipfs
                    .iter()
                    .map(|gateway| SourceRequest {
                        gateway: gateway.clone(),
                        url: format!("{gateway}/ipfs/{cid}{request_path}"),
                    })
                    .collect(),
                address: content_address_of(cid, path),
            });
            continue;
        }
        decline("it is not an ar:// or ipfs:// content address");
    }
    plan
}

/// How far the body of one request of a source has been read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SourceProgress<'a> {
    /// The bytes of this answer so far.
    pub received: u64,
    /// The size the answer announced, when it announced one.
    pub total: Option<u64>,
    /// The gateway that is being read.
    pub gateway: &'a str,
}

/// How one request of a source is made.
#[derive(Clone, Copy, Default)]
pub struct AskOptions<'a> {
    /// Ask for the bytes from this offset on.
    pub from: Option<u64>,
    /// A lower byte ceiling than `limits.max_fetch_bytes` for this request.
    pub max_bytes: Option<u64>,
    /// Hears of every piece of the body the reader takes.
    pub on_progress: Option<&'a dyn Fn(SourceProgress<'_>)>,
}

impl std::fmt::Debug for AskOptions<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AskOptions")
            .field("from", &self.from)
            .field("max_bytes", &self.max_bytes)
            .field("on_progress", &self.on_progress.map(|_| "..."))
            .finish()
    }
}

/// One request of a source, through the egress of the run: its deny list,
/// its redirects, its limits and its audit rows apply. `read` receives the
/// answer and its result is the result of the call.
///
/// # Errors
///
/// As [`Egress::ask`].
pub fn ask_source<T, F>(
    egress: &Egress<'_>,
    source: &Source,
    request: &SourceRequest,
    options: &AskOptions<'_>,
    read: F,
) -> Result<T, OutboundError>
where
    F: FnOnce(&mut EgressAnswer<'_>) -> Result<T, BodyFailed>,
{
    let gateway = request.gateway.as_str();
    let on_piece = |piece: BodyProgress| {
        if let Some(on_progress) = options.on_progress {
            on_progress(SourceProgress {
                received: piece.received,
                total: piece.total,
                gateway,
            });
        }
    };
    let mut asked = EgressRequest::new(HttpMethod::Get, source.purpose);
    asked.range_from = options.from;
    asked.max_bytes = options.max_bytes;
    if options.on_progress.is_some() {
        asked.on_piece = Some(&on_piece);
    }
    egress.ask(&request.url, &asked, read)
}

/// A request of a plan whose gateway is on the deny list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeniedRequest<'s> {
    /// The source the request belongs to.
    pub source: &'s Source,
    /// The request that is not made.
    pub request: &'s SourceRequest,
    /// The denied host, in its canonical spelling.
    pub host: String,
}

/// The requests of a plan that would go to a host on the deny list. Each is
/// handed to the egress, which refuses it before anything is sent and writes
/// its audit row, so a run shows what it was set up to ask and did not.
///
/// # Errors
///
/// The egress ended the pass for another reason than the deny list: the
/// caller gave the run up.
pub fn refuse_denied_requests<'s>(
    egress: &Egress<'_>,
    sources: &'s [Source],
) -> Result<Vec<DeniedRequest<'s>>, OutboundError> {
    let mut denied = Vec::new();
    for source in sources {
        for request in &source.requests {
            if denied_host_of(&request.url, egress.deny_hosts()).is_none() {
                continue;
            }
            let refused = ask_source(egress, source, request, &AskOptions::default(), |_| Ok(()));
            match refused {
                Err(OutboundError::DenyHost { host, .. }) => denied.push(DeniedRequest {
                    source,
                    request,
                    host,
                }),
                Err(other) => return Err(other),
                // The egress holds the same list, so it refuses what this
                // pass picked.
                Ok(()) => {}
            }
        }
    }
    Ok(denied)
}
