//! The bytes of a claim, fetched into storage of the caller.
//!
//! A record names its content by hashes and by addresses. The verifier
//! checks the one against the other and keeps nothing; [`download_content`]
//! is for the caller that wants the bytes. It asks the same plan of sources
//! through the same egress, writes what arrives into a target piece by
//! piece, and says how it ended. It is not a verdict about a record.
//!
//! What makes it more than one request:
//!
//! - a body that breaks off is continued where it stopped: at the same
//!   gateway while that gets the download on, then at the next source. A
//!   gateway that keeps breaking off after a few bytes is left, and so is
//!   one whose next request would be taken from the gateways still to be
//!   asked: one bad gateway must not cost the call the good one behind it.
//!   When the requests that were kept back kept a gateway from starting at
//!   its first byte, the round they were kept for runs, on an empty target;
//! - a continuation is used only when the answer says that it starts at the
//!   offset that was asked and belongs to content of the size named before.
//!   One that brings less than the rest is continued in its turn. Otherwise
//!   the target is emptied and that source starts from its first byte, once;
//! - complete content that is not the expected one puts its gateway out
//!   when every byte came from that gateway. Bytes of several gateways, or
//!   of an earlier call, leave nobody to blame: everything is fetched again,
//!   each gateway on its own;
//! - bytes that are what an address provably names, and still not the
//!   expected content, say that the record is wrong. No other source is
//!   asked.
//!
//! However a call ends, the target holds exactly the first `received` bytes
//! that were delivered, in order, and a later call can go on from there.
//! Nothing of the content is held in memory beyond the piece in hand, so
//! `limits.max_fetch_bytes` can be raised to any size.
//!
//! ```no_run
//! use std::fs::OpenOptions;
//!
//! use cardanowall::verifier::{
//!     download_content, verify_tx, DownloadContentOptions, DownloadExpected, DownloadOutcome,
//!     Verdict, VerifyTxInput,
//! };
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! // The record first, without its content.
//! let mut input = VerifyTxInput::new("<tx hash>");
//! input.fetch_content = false;
//! let report = verify_tx(&input)?;
//! let items = report.record.as_ref().and_then(|record| record.items.as_deref());
//! let (Verdict::Valid, Some([item, ..])) = (report.verdict, items) else {
//!     return Err("nothing to download".into());
//! };
//!
//! // Opened for reading as well: the bytes of an earlier call are read back.
//! let mut file = OpenOptions::new()
//!     .read(true)
//!     .write(true)
//!     .create(true)
//!     .truncate(true)
//!     .open("content.bin")?;
//! let result = download_content(
//!     item.uris.as_deref().unwrap_or_default(),
//!     DownloadExpected::Hashes(&item.hashes),
//!     &mut file,
//!     &DownloadContentOptions::default(),
//! )?;
//! match &result.outcome {
//!     DownloadOutcome::Complete { gateway, .. } => {
//!         println!("{} bytes from {gateway}", result.received);
//!     }
//!     // The file holds the first `received` bytes. A later call that
//!     // passes them as `resume_from` goes on from there.
//!     other => eprintln!("{other:?} after {} bytes", result.received),
//! }
//! # Ok(())
//! # }
//! ```

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};

use crate::hash::{DualHasher, BLAKE2B_256_ID, SHA2_256_ID};
use crate::poe_standard::quote_for_message;
use crate::verifier::digests::{digests_are_at, digests_match_hashes};
use crate::verifier::fetch::{
    default_transport, max_requests_of_one_fetch, parse_content_range, parse_unsatisfied_range,
    resolve_limits, wrap_fetch_outbound, BodyFailed, Egress, EgressAnswer, EgressOptions,
    FetchTransport, HttpCallRecord, OutboundError, RunLimitKind, VerifyLimits,
};
use crate::verifier::input::{check_gateways, check_limits, VerifierInputError};
use crate::verifier::sources::{
    ask_source, plan_sources, refuse_denied_requests, AskOptions, Source, SourcePlan, SourceRequest,
};
use crate::verifier::types::CallbackError;

// -----------------------------------------------------------------------------
// The target
// -----------------------------------------------------------------------------

/// Where the content goes: a file, a buffer, anything that can take bytes at
/// a position, be cut short, and hand back what it took.
///
/// [`std::fs::File`] is one, opened for reading and writing. An error of any
/// method ends the call with that error, as [`DownloadError::Target`].
pub trait DownloadTarget {
    /// Stores the whole `piece` at `position`, or fails: a target that took
    /// a part of it has to be given the rest before this returns. Pieces
    /// come in order and without gaps: `position` is always the number of
    /// bytes the target holds.
    ///
    /// # Errors
    ///
    /// The target did not take the whole piece.
    fn write_all_at(&mut self, piece: &[u8], position: u64) -> io::Result<()>;

    /// Cuts the target to its first `length` bytes.
    ///
    /// # Errors
    ///
    /// The target could not be cut.
    fn truncate(&mut self, length: u64) -> io::Result<()>;

    /// Reads the bytes from `position` on into `buffer`: at least one, at
    /// most `buffer.len()`, and says how many. Asked only for bytes the
    /// target holds, in two cases: the bytes of an earlier call that
    /// `resume_from` names, and the whole content for a judge.
    ///
    /// # Errors
    ///
    /// The target could not be read.
    fn read_at(&mut self, buffer: &mut [u8], position: u64) -> io::Result<usize>;
}

impl DownloadTarget for File {
    fn write_all_at(&mut self, piece: &[u8], position: u64) -> io::Result<()> {
        self.seek(SeekFrom::Start(position))?;
        self.write_all(piece)
    }

    fn truncate(&mut self, length: u64) -> io::Result<()> {
        self.set_len(length)
    }

    fn read_at(&mut self, buffer: &mut [u8], position: u64) -> io::Result<usize> {
        self.seek(SeekFrom::Start(position))?;
        loop {
            match self.read(buffer) {
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                read => return read,
            }
        }
    }
}

/// What reading bytes back from a target came to when it did not give them.
enum ReadBack {
    /// The target failed.
    Failed(io::Error),
    /// The target does not hold the bytes: it handed out none, or more than
    /// it was asked for. `held` is how many it gave before.
    Short { held: u64 },
}

/// The next bytes the target holds from `position` on: at least one, at most
/// `buffer.len()`.
fn read_held(
    target: &mut dyn DownloadTarget,
    position: u64,
    buffer: &mut [u8],
) -> Result<usize, ReadBack> {
    match target.read_at(buffer, position) {
        Ok(read) if read == 0 || read > buffer.len() => Err(ReadBack::Short { held: position }),
        Ok(read) => Ok(read),
        Err(error) => Err(ReadBack::Failed(error)),
    }
}

/// The content in the target, as a judge reads it.
struct HeldContent<'t> {
    target: &'t mut dyn DownloadTarget,
    position: u64,
    length: u64,
    /// Why the target did not hand the content out. It ends the call.
    failure: Option<DownloadError>,
}

impl Read for HeldContent<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.failure.is_some() {
            return Err(io::Error::other("the target did not hand out the content"));
        }
        let left = self.length - self.position;
        let asked = usize::try_from(left).map_or(buffer.len(), |left| left.min(buffer.len()));
        if asked == 0 {
            return Ok(0);
        }
        let room = buffer.get_mut(..asked).unwrap_or_default();
        // The judge is told that the reading failed; the call itself ends
        // with what the target did.
        let (failure, told) = match read_held(&mut *self.target, self.position, room) {
            Ok(read) => {
                self.position += read as u64;
                return Ok(read);
            }
            Err(ReadBack::Failed(error)) => {
                let told = io::Error::new(error.kind(), error.to_string());
                (DownloadError::Target(error), told)
            }
            Err(ReadBack::Short { held }) => {
                let error = VerifierInputError::new(
                    "target",
                    format!(
                        "hands out no more than {held} of the {} bytes that were written to it",
                        self.length
                    ),
                );
                let told = io::Error::new(io::ErrorKind::UnexpectedEof, error.to_string());
                (DownloadError::Input(error), told)
            }
        };
        self.failure = Some(failure);
        Err(told)
    }
}

// -----------------------------------------------------------------------------
// The call and its result
// -----------------------------------------------------------------------------

/// Decides whether complete content is the expected one, for content whose
/// hash no record carries (the ciphertext of a sealed item). It receives the
/// content, read from the target, and its length in bytes.
///
/// `Ok(true)` accepts the content. `Ok(false)` refuses it, and the next
/// source is tried: another gateway, or the next URI when these bytes are
/// the ones the address names, because then every gateway has the same. When
/// it fails, the call ends with its error ([`DownloadError::Judge`]) and the
/// target keeps the content: a judge that cannot decide, for want of the
/// right key, does not cost a second download.
pub type DownloadJudge<'a> = dyn Fn(&mut dyn Read, u64) -> Result<bool, CallbackError> + 'a;

/// What tells the right bytes from wrong ones.
#[derive(Clone, Copy)]
pub enum DownloadExpected<'a> {
    /// The `hashes` of the record's item. Every algorithm this SDK computes
    /// (`sha2-256`, `blake2b-256`) must match, and at least one of them must
    /// be there; an algorithm it does not compute is left out. The digests
    /// are computed while the bytes arrive.
    Hashes(&'a [(String, Vec<u8>)]),
    /// A judge of the caller (see [`DownloadJudge`]).
    Judge(&'a DownloadJudge<'a>),
}

impl std::fmt::Debug for DownloadExpected<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Hashes(hashes) => f.debug_tuple("Hashes").field(hashes).finish(),
            Self::Judge(_) => f.write_str("Judge(..)"),
        }
    }
}

/// How far a download is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DownloadProgress<'a> {
    /// The bytes in the target. It goes back to 0 when the target was
    /// emptied.
    pub received: u64,
    /// The size of the whole content, when the answer that is being read
    /// names it.
    pub total: Option<u64>,
    /// The gateway that is being read.
    pub gateway: &'a str,
}

/// Hears of each piece after it was written to the target. It is not called
/// after the call ended.
pub type OnDownloadProgress<'a> = dyn for<'p> Fn(DownloadProgress<'p>) + 'a;

/// How a download reaches its sources. Every member has a default:
/// `DownloadContentOptions::default()` asks the Arweave gateways the verifier
/// asks, fetches no `ipfs://` address, and starts on an empty target.
#[derive(Default)]
pub struct DownloadContentOptions<'a> {
    /// The target already holds this many bytes of the content, from an
    /// earlier call that reported them as `received`. They are read back
    /// and hashed, and anything the target holds beyond them is cut off.
    /// Default 0: the target is emptied.
    pub resume_from: u64,
    /// Arweave gateways, asked in order. Absent or empty means the gateways
    /// the verifier asks.
    pub arweave_gateway_chain: Option<Vec<String>>,
    /// IPFS gateways, asked in order. Absent means `ipfs://` is not fetched.
    pub ipfs_gateway_chain: Option<Vec<String>>,
    /// Hosts that are never contacted.
    pub deny_hosts: Option<Vec<String>>,
    /// The limits of the call. `max_fetch_bytes` is the largest content
    /// that is accepted, however many requests it arrives in.
    pub limits: VerifyLimits,
    /// Hears of each written piece (see [`OnDownloadProgress`]).
    pub on_progress: Option<&'a OnDownloadProgress<'a>>,
    /// Asked before every request and between the pieces of a body whether
    /// the caller gave the call up. A call that was given up ends with
    /// [`DownloadError::Cancelled`], and one that starts so makes no request
    /// and does not touch the target.
    pub cancel: Option<&'a dyn Fn() -> bool>,
    /// The transport every request goes through. Absent means the
    /// production transport (with the `client` feature).
    pub fetch_outbound: Option<&'a dyn FetchTransport>,
}

/// Why a source did not deliver the content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DownloadFailureReason {
    /// The URI is not fetched at all: it is not `ar://` or `ipfs://`, or
    /// there is no gateway for it.
    Declined,
    /// The gateway is on the deny list and was not contacted.
    Denied,
    /// No usable answer, or a body that broke off and was not continued.
    Unreachable,
    /// Complete content that is not the expected one.
    Refused,
    /// More bytes than `limits.max_fetch_bytes`.
    TooLarge,
}

/// One source that did not deliver the content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownloadFailure {
    /// The URI as the caller gave it.
    pub uri: String,
    /// The gateway. `None` for [`DownloadFailureReason::Declined`], where
    /// none was chosen.
    pub gateway: Option<String>,
    /// Why.
    pub reason: DownloadFailureReason,
    /// The host on the deny list, for [`DownloadFailureReason::Denied`].
    pub host: Option<String>,
    /// What happened, for a person to read.
    pub message: String,
}

/// The limit that ended a download.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DownloadLimit {
    /// `limits.max_fetch_bytes`: no source delivered the content, and at
    /// least one had more bytes than are accepted.
    MaxFetchBytes,
    /// A limit of the whole call was reached, and no further source was
    /// asked.
    Run(RunLimitKind),
}

/// How a download ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DownloadOutcome {
    /// The target holds the expected content.
    Complete {
        /// The URI that delivered its last byte.
        uri: String,
        /// The gateway that did.
        gateway: String,
    },
    /// `uri` is an address that names its bytes, a gateway delivered exactly
    /// those, and they do not have the expected hashes. The record
    /// contradicts itself; the target is empty. Never with a judge, whose
    /// refusal is no statement about the record.
    RecordMismatch {
        /// The address whose bytes are not the expected content.
        uri: String,
        /// The gateway that delivered them.
        gateway: String,
    },
    /// No source delivered the content. The failures say why.
    Unavailable,
    /// A limit ended the call.
    Limit(DownloadLimit),
}

/// What a download came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownloadResult {
    /// How it ended.
    pub outcome: DownloadOutcome,
    /// The bytes the target holds: the first `received` bytes that were
    /// delivered, in order. After [`DownloadOutcome::Complete`] it is the
    /// size of the content. After any other outcome a later call may pass
    /// it as `resume_from`.
    pub received: u64,
    /// The sources that did not deliver the content, in the order of the
    /// URIs and then of the gateways. A gateway is listed with what it did
    /// last.
    pub failures: Vec<DownloadFailure>,
    /// Every request of the call.
    pub audit_trail: Vec<HttpCallRecord>,
}

/// Why a download ended without a result: a fault of the caller's own side.
#[derive(Debug, thiserror::Error)]
pub enum DownloadError {
    /// An argument is not usable. Nothing was asked of the network, unless
    /// the argument is the target: that it does not hand out what was written
    /// to it shows only when the judge reads the content.
    #[error(transparent)]
    Input(#[from] VerifierInputError),
    /// The target failed. The error is the target's own.
    #[error("the target failed: {0}")]
    Target(#[source] io::Error),
    /// The judge failed. The target keeps the content it was shown.
    #[error("the judge failed: {0}")]
    Judge(#[source] CallbackError),
    /// The caller gave the call up. A call that was given up has no result.
    #[error("the download was cancelled")]
    Cancelled,
}

/// Fetch the bytes of a claim into `target`.
///
/// `uris` are the `uris` of the claim: alternative sources of the same
/// bytes. `expected` tells the right bytes from wrong ones.
///
/// The result is a value for everything the caller has to decide on. What is
/// the caller's own fault is an error.
///
/// # Errors
///
/// [`DownloadError::Input`] for an argument that cannot be used, before any
/// request (a target that loses what was written to it shows later); [`DownloadError::Target`] and [`DownloadError::Judge`] with the
/// error of the target or of the judge; [`DownloadError::Cancelled`] when the
/// caller gave the call up.
pub fn download_content(
    uris: &[String],
    expected: DownloadExpected<'_>,
    target: &mut dyn DownloadTarget,
    options: &DownloadContentOptions<'_>,
) -> Result<DownloadResult, DownloadError> {
    check_limits(&options.limits)?;
    let max_fetch_bytes = resolve_limits(&options.limits).max_fetch_bytes;
    if options.resume_from > max_fetch_bytes {
        return Err(VerifierInputError::new(
            "resume_from",
            format!("must be at most limits.max_fetch_bytes ({max_fetch_bytes})"),
        )
        .into());
    }
    let expected = check_expected(expected)?;
    let gateways = check_gateways(
        options.arweave_gateway_chain.as_deref(),
        options.ipfs_gateway_chain.as_deref(),
    )?;

    let cancelled = || options.cancel.is_some_and(|cancel| cancel());
    if cancelled() {
        return Err(DownloadError::Cancelled);
    }
    let default;
    let transport: &dyn FetchTransport = match options.fetch_outbound {
        Some(transport) => transport,
        None => {
            default = default_transport();
            &default
        }
    };
    let egress = wrap_fetch_outbound(
        transport,
        EgressOptions {
            deny_hosts: options.deny_hosts.as_deref().unwrap_or_default(),
            limits: options.limits,
            cancel: options.cancel,
        },
    );
    let plan = plan_sources(uris, &gateways);
    let download = Download {
        egress: &egress,
        target,
        on_progress: options.on_progress,
        plan: &plan,
        max_fetch_bytes,
        received: options.resume_from,
        digests: DualHasher::new(),
        writers: Vec::new(),
        from_earlier_call: false,
        named_total: None,
        end_is_known: true,
        expected_total: None,
        failed: Vec::new(),
        out: Vec::new(),
        refused_addresses: Vec::new(),
        mixing: true,
        queue: Vec::new(),
    };
    let ended = download.run(&expected);
    // A call that was given up has no outcome, however far it got, also
    // when a part of the caller failed because of the same cancelling.
    if cancelled() {
        return Err(DownloadError::Cancelled);
    }
    let ended = ended?;
    Ok(DownloadResult {
        outcome: ended.outcome,
        received: ended.received,
        failures: ended.failures,
        audit_trail: egress.into_audit_trail(),
    })
}

// -----------------------------------------------------------------------------
// Input
// -----------------------------------------------------------------------------

/// The size of every digest this SDK computes over content.
const CONTENT_DIGEST_LENGTH: usize = 32;

/// What the bytes are judged by, checked.
enum Expected<'a> {
    Hashes(Vec<(String, Vec<u8>)>),
    Judge(&'a DownloadJudge<'a>),
}

/// The hashes this SDK computes, out of those the caller names. A name it
/// does not know is left out: it could neither confirm nor refute anything.
fn check_expected(expected: DownloadExpected<'_>) -> Result<Expected<'_>, VerifierInputError> {
    let hashes = match expected {
        DownloadExpected::Judge(judge) => return Ok(Expected::Judge(judge)),
        DownloadExpected::Hashes(hashes) => hashes,
    };
    let mut computed = Vec::new();
    for (alg, digest) in hashes {
        if !matches!(alg.as_str(), SHA2_256_ID | BLAKE2B_256_ID) {
            continue;
        }
        if digest.len() != CONTENT_DIGEST_LENGTH {
            return Err(VerifierInputError::new(
                format!("expected.hashes.{alg}"),
                format!("must be exactly {CONTENT_DIGEST_LENGTH} bytes"),
            ));
        }
        computed.push((alg.clone(), digest.clone()));
    }
    if computed.is_empty() {
        return Err(VerifierInputError::new(
            "expected.hashes",
            format!("names no hash algorithm this SDK computes ({SHA2_256_ID}, {BLAKE2B_256_ID})"),
        ));
    }
    Ok(Expected::Hashes(computed))
}

// -----------------------------------------------------------------------------
// The download
// -----------------------------------------------------------------------------

/// Bytes of an earlier call are read back in pieces of this size.
const READ_BACK_PIECE: usize = 1024 * 1024;

/// A request that broke off after fewer new bytes than this did not get the
/// download on.
const SHORT_REQUEST_BYTES: u64 = 64 * 1024;
/// After this many of them in a row a gateway is left.
const SHORT_REQUESTS_IN_A_ROW: u32 = 3;

/// One gateway of one source. Two candidates are the same when their request
/// is the same one of the plan.
#[derive(Clone, Copy)]
struct Candidate<'r> {
    source: &'r Source,
    request: &'r SourceRequest,
}

impl Candidate<'_> {
    fn asks(self, request: &SourceRequest) -> bool {
        std::ptr::eq(self.request, request)
    }

    /// The requests one ask of this gateway is counted as when requests are
    /// kept back: the most it can take. `limits.max_fetch_attempts` counts
    /// redirect hops, and a gateway that redirects as often as it may must
    /// not use up what was kept for the others.
    fn requests_of_one_ask(self) -> u64 {
        max_requests_of_one_fetch(self.source.purpose) as u64
    }
}

/// What a gateway did last, when it did not deliver the content.
struct Failure {
    reason: DownloadFailureReason,
    host: Option<String>,
    message: String,
}

impl Failure {
    fn of(reason: DownloadFailureReason, message: impl Into<String>) -> Self {
        Self {
            reason,
            host: None,
            message: message.into(),
        }
    }
}

/// What one request came to.
enum Attempt {
    /// The body ended: the target holds complete content.
    Ended,
    /// An answer to a request for a range that cannot be used as one.
    UnusableRange(String),
    /// No usable answer, or a body that broke off.
    Failed(String),
    TooLarge,
    Limit(RunLimitKind),
}

/// What asking one gateway came to, however many requests it took.
enum Visit {
    Ended,
    /// It delivers nothing further. What it delivered stays in the target.
    GaveUp {
        message: String,
        /// It could not continue what the target holds, and its start from
        /// the first byte was not made, only for lack of requests.
        start_kept_back: bool,
    },
    TooLarge,
    Limit(RunLimitKind),
}

/// A download without its audit trail.
struct Ended {
    outcome: DownloadOutcome,
    received: u64,
    failures: Vec<DownloadFailure>,
}

/// One call: the target, what is known of the bytes in it, and what became
/// of each gateway.
struct Download<'r, 'a> {
    egress: &'r Egress<'a>,
    target: &'r mut dyn DownloadTarget,
    on_progress: Option<&'a OnDownloadProgress<'a>>,
    plan: &'r SourcePlan,
    max_fetch_bytes: u64,

    /// The bytes in the target.
    received: u64,
    /// The digests of those bytes.
    digests: DualHasher,
    /// Whose bytes the target holds: the gateways of this call,
    writers: Vec<&'r SourceRequest>,
    /// and an earlier call.
    from_earlier_call: bool,
    /// The size of the whole content as answers to range requests named it.
    named_total: Option<u64>,
    /// Whether the answer that ended last said that the content ends there:
    /// a whole body does, a range only when the size of the whole was named.
    end_is_known: bool,
    /// The size the answer that is being read lets expect.
    expected_total: Option<u64>,

    /// What each gateway did last, when it did not deliver the content.
    failed: Vec<(&'r SourceRequest, Failure)>,
    /// Gateways whose own content is known not to be the expected one,
    out: Vec<&'r SourceRequest>,
    /// and addresses whose content the judge refused, whoever serves it.
    refused_addresses: Vec<&'r Source>,
    /// While set, a gateway continues what the target holds, whoever
    /// delivered it. After content that nobody could be blamed for was
    /// refused, every gateway starts on an empty target.
    mixing: bool,
    /// The gateways of the round, in the order they are asked.
    queue: Vec<Candidate<'r>>,
}

impl<'r> Download<'r, '_> {
    fn failures(&self) -> Vec<DownloadFailure> {
        let declined = self.plan.declined.iter().map(|declined| {
            let failure = DownloadFailure {
                uri: declined.uri.clone(),
                gateway: None,
                reason: DownloadFailureReason::Declined,
                host: None,
                message: format!("not fetched: {}", declined.why),
            };
            (declined.uri_index, failure)
        });
        let failed = self.plan.sources.iter().flat_map(|source| {
            source.requests.iter().filter_map(move |request| {
                let (_, failure) = self
                    .failed
                    .iter()
                    .find(|(failed, _)| std::ptr::eq(*failed, request))?;
                let failure = DownloadFailure {
                    uri: source.uri.clone(),
                    gateway: Some(request.gateway.clone()),
                    reason: failure.reason,
                    host: failure.host.clone(),
                    message: failure.message.clone(),
                };
                Some((source.uri_index, failure))
            })
        });
        let mut rows: Vec<(usize, DownloadFailure)> = declined.chain(failed).collect();
        // In the order of the URIs. The sort keeps the gateways of one URI
        // in the order of their chain.
        rows.sort_by_key(|(uri_index, _)| *uri_index);
        rows.into_iter().map(|(_, failure)| failure).collect()
    }

    fn ended(&self, outcome: DownloadOutcome) -> Ended {
        Ended {
            outcome,
            received: self.received,
            failures: self.failures(),
        }
    }

    fn fail(&mut self, request: &'r SourceRequest, failure: Failure) {
        self.forget_failure(request);
        self.failed.push((request, failure));
    }

    fn forget_failure(&mut self, request: &SourceRequest) {
        self.failed
            .retain(|(failed, _)| !std::ptr::eq(*failed, request));
    }

    fn put_out(&mut self, request: &'r SourceRequest, failure: Failure) {
        self.out.push(request);
        self.fail(request, failure);
    }

    fn may_deliver(&self, candidate: Candidate<'_>) -> bool {
        !self.out.iter().any(|request| candidate.asks(request))
            && !self
                .refused_addresses
                .iter()
                .any(|source| std::ptr::eq(*source, candidate.source))
    }

    /// Empties the target: nobody vouches for what it held.
    fn empty(&mut self) -> Result<(), DownloadError> {
        if self.received > 0 {
            self.target.truncate(0).map_err(DownloadError::Target)?;
        }
        self.received = 0;
        self.digests = DualHasher::new();
        self.writers.clear();
        self.from_earlier_call = false;
        self.named_total = None;
        Ok(())
    }

    /// Every gateway starts on an empty target from here on.
    fn start_from_zero(&mut self) -> Result<(), DownloadError> {
        self.empty()?;
        self.mixing = false;
        let still_asked = self
            .queue
            .iter()
            .copied()
            .filter(|candidate| self.may_deliver(*candidate))
            .collect();
        self.queue = still_asked;
        Ok(())
    }

    /// Reads the bytes of an earlier call back and hashes them: they count
    /// like any others, and nothing is taken on trust. `Some` when a limit
    /// of the call ended the reading.
    fn hash_resumed(&mut self) -> Result<Option<RunLimitKind>, DownloadError> {
        let resumed = self.received;
        let piece =
            usize::try_from(resumed).map_or(READ_BACK_PIECE, |all| all.min(READ_BACK_PIECE));
        let mut buffer = vec![0u8; piece];
        let mut position = 0u64;
        while position < resumed {
            let asked = usize::try_from(resumed - position).map_or(piece, |left| left.min(piece));
            let room = buffer.get_mut(..asked).unwrap_or_default();
            let read =
                read_held(&mut *self.target, position, room).map_err(|failure| match failure {
                    ReadBack::Failed(error) => DownloadError::Target(error),
                    ReadBack::Short { held } => DownloadError::Input(VerifierInputError::new(
                        "resume_from",
                        format!("is {resumed}, but the target hands out no more than {held} bytes"),
                    )),
                })?;
            match self.egress.check_run() {
                Ok(()) => {}
                Err(OutboundError::RunLimit { limit, .. }) => return Ok(Some(limit)),
                Err(_) => return Err(DownloadError::Cancelled),
            }
            self.digests.update(room.get(..read).unwrap_or_default());
            position += read as u64;
        }
        self.from_earlier_call = true;
        Ok(None)
    }

    fn write(&mut self, piece: &[u8], candidate: Candidate<'r>) -> io::Result<()> {
        self.target.write_all_at(piece, self.received)?;
        self.digests.update(piece);
        self.received += piece.len() as u64;
        if !self.writers.iter().any(|writer| candidate.asks(writer)) {
            self.writers.push(candidate.request);
        }
        if let Some(on_progress) = self.on_progress {
            on_progress(DownloadProgress {
                received: self.received,
                total: self.expected_total,
                gateway: &candidate.request.gateway,
            });
        }
        Ok(())
    }

    /// Reads the answer to a request for the bytes from `from` on into the
    /// target. An error of the target goes into `fault`.
    fn take(
        &mut self,
        answer: &mut EgressAnswer<'_>,
        candidate: Candidate<'r>,
        from: u64,
        fault: &mut Option<io::Error>,
    ) -> Result<Attempt, BodyFailed> {
        // Where the content ends, as far as an answer to a range request
        // says it.
        let mut named_end = 0;
        if from == 0 {
            // Only an answer of 200 has a body that could be the bytes.
            if answer.status != 200 {
                let message = format!("answered HTTP {}", answer.status);
                return Ok(Attempt::Failed(message));
            }
            self.expected_total = answer.content_length;
            self.end_is_known = true;
        } else {
            if answer.status == 416
                && parse_unsatisfied_range(answer.content_range.as_deref()) == Some(from)
                && self.named_total.is_none_or(|named| named == from)
            {
                // The content of this gateway ends where the target does:
                // there is nothing left to fetch, only to judge.
                self.named_total = Some(from);
                self.end_is_known = true;
                return Ok(Attempt::Ended);
            }
            if matches!(answer.status, 200 | 416) {
                return Ok(Attempt::UnusableRange(format!(
                    "answered HTTP {} when asked for the bytes from {from} on",
                    answer.status
                )));
            }
            if answer.status != 206 {
                let message = format!("answered HTTP {}", answer.status);
                return Ok(Attempt::Failed(message));
            }
            let named_total = self.named_total;
            let range = parse_content_range(answer.content_range.as_deref()).filter(|range| {
                let another_total =
                    matches!((range.total, named_total), (Some(total), Some(named)) if total != named);
                range.start == from && !another_total
            });
            let Some(range) = range else {
                let carried = answer.content_range.as_deref().map_or_else(
                    || "no Content-Range".to_string(),
                    |header| format!("the Content-Range {}", quote_for_message(header)),
                );
                return Ok(Attempt::UnusableRange(format!(
                    "answered a request for the bytes from {from} on with {carried}"
                )));
            };
            self.named_total = range.total.or(named_total);
            named_end = self.named_total.unwrap_or(range.end + 1);
            self.end_is_known = self.named_total.is_some();
            // The announced length of a range is that of the range.
            self.expected_total = self.named_total.or_else(|| {
                answer
                    .content_length
                    .map(|length| from.saturating_add(length))
            });
        }
        while let Some(piece) = answer.body.next_piece()? {
            if let Err(error) = self.write(piece, candidate) {
                // Nothing further is read of a body the target does not
                // take. What the request came to is the target's error.
                *fault = Some(error);
                break;
            }
        }
        // A server may answer with less than it was asked for. That is not
        // the whole content, and not a content the gateway stands for.
        Ok(if self.received < named_end {
            Attempt::Failed(format!(
                "its answer ended after {} of {named_end} bytes",
                self.received
            ))
        } else {
            Attempt::Ended
        })
    }

    /// One request: for everything from the first byte the target lacks.
    fn attempt(&mut self, candidate: Candidate<'r>) -> Result<Attempt, DownloadError> {
        let egress = self.egress;
        let from = self.received;
        let options = AskOptions {
            from: (from > 0).then_some(from),
            // The limit is on the content, so a continuation may bring what
            // is left of it.
            max_bytes: Some(self.max_fetch_bytes - from),
            on_progress: None,
        };
        // What the target did while the body was written to it.
        let mut fault = None;
        let asked = ask_source(
            egress,
            candidate.source,
            candidate.request,
            &options,
            |answer| self.take(answer, candidate, from, &mut fault),
        );
        // The request the target interrupted says nothing about the gateway,
        // whatever became of it.
        if let Some(fault) = fault {
            return Err(DownloadError::Target(fault));
        }
        match asked {
            Ok(attempt) => Ok(attempt),
            Err(OutboundError::Cancelled) => Err(DownloadError::Cancelled),
            Err(OutboundError::RunLimit { limit, .. }) => Ok(Attempt::Limit(limit)),
            Err(OutboundError::BodyTooLarge { .. }) => Ok(Attempt::TooLarge),
            Err(other) => Ok(Attempt::Failed(format!(
                "failed: {}",
                quote_for_message(&other.message())
            ))),
        }
    }

    /// Whether the call can afford one more request to `candidate`, the
    /// gateway at `position` of the round.
    ///
    /// Every gateway is asked once whatever is left. It is asked again only
    /// when that leaves one ask, at its longest, for each gateway that may
    /// still have its turn: those after it in this round, and, while bytes
    /// are mixed, all that are not out, for the round from 0 that may
    /// follow.
    fn may_ask_again(&self, candidate: Candidate<'_>, position: usize) -> bool {
        let Some(left) = self.egress.content_requests_left() else {
            return true;
        };
        let after_it = self.queue.iter().skip(position + 1);
        let next_round = self.queue.iter().filter(|_| self.mixing);
        let kept_back: u64 = after_it
            .chain(next_round)
            .filter(|other| self.may_deliver(**other))
            .map(|other| other.requests_of_one_ask())
            .sum();
        left >= candidate.requests_of_one_ask().saturating_add(kept_back)
    }

    /// One gateway, asked until it delivered the end of the content or is
    /// left.
    fn visit(&mut self, candidate: Candidate<'r>, position: usize) -> Result<Visit, DownloadError> {
        const KEPT: &str = "the requests that are left are kept for the other gateways";
        let mut started_again = false;
        let mut short_in_a_row = 0;
        loop {
            let before = self.received;
            let message = match self.attempt(candidate)? {
                Attempt::Ended => return Ok(Visit::Ended),
                Attempt::TooLarge => return Ok(Visit::TooLarge),
                Attempt::Limit(limit) => return Ok(Visit::Limit(limit)),
                Attempt::Failed(message) => message,
                Attempt::UnusableRange(message) => {
                    // What the target holds and what this gateway serves do
                    // not fit together. The gateway gets one start from its
                    // first byte; one that then cannot continue its own body
                    // is passed over.
                    if started_again {
                        return Ok(Visit::GaveUp {
                            message,
                            start_kept_back: false,
                        });
                    }
                    if !self.may_ask_again(candidate, position) {
                        return Ok(Visit::GaveUp {
                            message: format!("{message}; {KEPT}"),
                            start_kept_back: true,
                        });
                    }
                    started_again = true;
                    self.empty()?;
                    continue;
                }
            };
            let gave_up = |message: String| {
                Ok(Visit::GaveUp {
                    message,
                    start_kept_back: false,
                })
            };
            let brought = self.received - before;
            if brought == 0 {
                return gave_up(message);
            }
            // A gateway that delivered something is asked again at once, for
            // the rest, unless it only trickles or the other gateways would
            // pay for it.
            short_in_a_row = if brought < SHORT_REQUEST_BYTES {
                short_in_a_row + 1
            } else {
                0
            };
            if short_in_a_row == SHORT_REQUESTS_IN_A_ROW {
                return gave_up(format!(
                    "kept breaking off: {SHORT_REQUESTS_IN_A_ROW} requests in a row brought \
                     less than {SHORT_REQUEST_BYTES} bytes each"
                ));
            }
            if !self.may_ask_again(candidate, position) {
                return gave_up(format!("kept breaking off: {KEPT}"));
            }
        }
    }

    /// What the caller's judge says to the content in the target.
    fn judged(&mut self, judge: &DownloadJudge<'_>) -> Result<bool, DownloadError> {
        if self.egress.is_cancelled() {
            return Err(DownloadError::Cancelled);
        }
        let mut content = HeldContent {
            target: &mut *self.target,
            position: 0,
            length: self.received,
            failure: None,
        };
        let verdict = judge(&mut content, self.received);
        // What the target did while the judge read is the target's, whatever
        // the judge made of it.
        if let Some(failure) = content.failure {
            return Err(failure);
        }
        verdict.map_err(DownloadError::Judge)
    }

    fn run(mut self, expected: &Expected<'_>) -> Result<Ended, DownloadError> {
        let plan = self.plan;
        if self.received > 0 {
            if let Some(limit) = self.hash_resumed()? {
                return Ok(self.ended(DownloadOutcome::Limit(DownloadLimit::Run(limit))));
            }
        }
        // Whatever lies beyond is not part of this content.
        self.target
            .truncate(self.received)
            .map_err(DownloadError::Target)?;

        // Only a call that was given up ends this pass.
        let denied = refuse_denied_requests(self.egress, &plan.sources)
            .map_err(|_| DownloadError::Cancelled)?;
        for refused in denied {
            let message = format!("the host {} is on the deny list", refused.host);
            self.fail(
                refused.request,
                Failure {
                    reason: DownloadFailureReason::Denied,
                    host: Some(refused.host),
                    message,
                },
            );
        }
        self.queue = plan
            .sources
            .iter()
            .flat_map(|source| {
                source
                    .requests
                    .iter()
                    .map(move |request| Candidate { source, request })
            })
            .filter(|candidate| !self.failed.iter().any(|(denied, _)| candidate.asks(denied)))
            .collect();

        // A gateway could not continue what the target holds and was not
        // asked from its first byte, because the requests for that were kept
        // for the round from 0.
        let mut start_kept_back = false;
        let mut next = 0;
        loop {
            let Some(candidate) = self.queue.get(next).copied() else {
                // What the target holds kept a gateway from delivering, and
                // the round the requests were kept for has not run: it runs
                // now. A gateway that was only left while it continued does
                // not bring this about: its bytes may be good, and they stay
                // for a later call.
                if !self.mixing || !start_kept_back {
                    break;
                }
                self.start_from_zero()?;
                next = 0;
                continue;
            };
            let Candidate { source, request } = candidate;
            if !self.may_deliver(candidate) {
                next += 1;
                continue;
            }
            if !self.mixing {
                self.empty()?;
            }
            self.forget_failure(request);

            match self.visit(candidate, next)? {
                Visit::Ended => {}
                Visit::Limit(limit) => {
                    return Ok(self.ended(DownloadOutcome::Limit(DownloadLimit::Run(limit))));
                }
                Visit::GaveUp {
                    message,
                    start_kept_back: kept_back,
                } => {
                    self.fail(
                        request,
                        Failure::of(DownloadFailureReason::Unreachable, message),
                    );
                    start_kept_back |= kept_back;
                    next += 1;
                    continue;
                }
                Visit::TooLarge => {
                    // This gateway's own answer ran past the limit, whatever
                    // came before it.
                    let message = format!(
                        "delivered more than {} bytes (limits.max_fetch_bytes)",
                        self.max_fetch_bytes
                    );
                    self.put_out(
                        request,
                        Failure::of(DownloadFailureReason::TooLarge, message),
                    );
                    self.empty()?;
                    next += 1;
                    continue;
                }
            }

            let computed = std::mem::take(&mut self.digests).finish();
            let accepted = match expected {
                Expected::Hashes(hashes) => digests_match_hashes(&computed, hashes),
                Expected::Judge(judge) => self.judged(*judge)?,
            };
            let delivered_by = || (source.uri.clone(), request.gateway.clone());
            if accepted {
                let (uri, gateway) = delivered_by();
                return Ok(self.ended(DownloadOutcome::Complete { uri, gateway }));
            }
            // Bytes that are what their address names are the record's own,
            // whoever delivered them: no gateway could serve others for it.
            let bound = source
                .address
                .as_ref()
                .is_some_and(|address| digests_are_at(&computed, address));
            let alone =
                !self.from_earlier_call && self.writers.iter().all(|writer| candidate.asks(writer));
            self.empty()?;
            if bound {
                if matches!(expected, Expected::Hashes(_)) {
                    let (uri, gateway) = delivered_by();
                    return Ok(self.ended(DownloadOutcome::RecordMismatch { uri, gateway }));
                }
                self.refused_addresses.push(source);
                self.put_out(
                    request,
                    Failure::of(
                        DownloadFailureReason::Refused,
                        "delivered the bytes the address names, and the judge refused them",
                    ),
                );
                next += 1;
                continue;
            }
            if alone {
                let failure = if self.end_is_known {
                    Failure::of(
                        DownloadFailureReason::Refused,
                        "delivered other bytes than the expected content",
                    )
                } else {
                    Failure::of(
                        DownloadFailureReason::Unreachable,
                        "what it delivered is not the expected content, and it never said how \
                         large the content is: the end may be missing",
                    )
                };
                self.put_out(request, failure);
                next += 1;
                continue;
            }
            self.start_from_zero()?;
            next = 0;
        }

        let too_large = self
            .failed
            .iter()
            .any(|(_, failure)| failure.reason == DownloadFailureReason::TooLarge);
        Ok(self.ended(if too_large {
            DownloadOutcome::Limit(DownloadLimit::MaxFetchBytes)
        } else {
            DownloadOutcome::Unavailable
        }))
    }
}
