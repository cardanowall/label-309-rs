//! Obtaining the bytes of a claim: the one walk behind item content, Merkle
//! leaves lists and sealed ciphertext.
//!
//! The URIs of a claim are alternative sources for the same bytes. Each is
//! asked at the gateways of its scheme, and every copy that arrives is handed
//! to the claim's own judge. What a copy that fails the judge means depends
//! on whose bytes it is:
//!
//! - attributable bytes (supplied by the caller, or fetched for a content
//!   address they were verified against) are the record's own: the record is
//!   condemned;
//! - any other fetched bytes say something about the gateway only: a
//!   warning, and the walk goes on.
//!
//! The outcome must not depend on the order the record lists its URIs in,
//! nor on the order of the gateways. So nothing a single source does ends the
//! walk early except evidence about the record itself: a denied gateway is
//! reported wherever it stands, and after the claim is satisfied the walk
//! still visits the sources whose bytes can be attributed, because one of
//! them could condemn the record.
//!
//! Two sources are passed over for reasons of this deployment alone: a fetch
//! cut at the byte ceiling, and a URI the deployment declines. What they are
//! worth is known only at the end. While the claim is open (nothing arrived,
//! or nothing that could be judged), each is the reason a source that might
//! have settled it was not used: an error about the run. Once the claim is
//! settled they changed nothing, and an error would contradict a claim that
//! was checked: the cut fetch is one more failed attempt, the declined URI
//! is not mentioned.
//!
//! A limit of the whole run ends the walk and every later one, wherever it
//! is reached: in a request, or while a copy is judged.

use std::borrow::Borrow;
use std::cell::RefCell;

use crate::poe_standard::{quote_for_message, ErrorCode, PathSegment};
use crate::verifier::digests::Taking;
use crate::verifier::fetch::{denied_host_of, Egress, OutboundError};
use crate::verifier::input::Gateways;
use crate::verifier::issues::{at, key, IssueSink};
use crate::verifier::sources::{
    ask_source, plan_sources, refuse_denied_requests, AskOptions, Source, SourceProgress,
};
use crate::verifier::types::{OnProgress, ProgressClaim, VerifyProgress, VerifyRunError};

/// What the claims of one run share.
pub struct ClaimContext<'r, 'a> {
    /// The egress of the run.
    pub egress: &'r Egress<'a>,
    /// The gateways content is fetched from.
    pub gateways: &'r Gateways,
    /// Whether bytes that were not supplied may be fetched.
    pub fetch_content: bool,
    /// Hears of every piece of a content body the run reads.
    pub on_progress: Option<&'a OnProgress<'a>>,
    /// Where the walk reports what it finds about single sources.
    pub issues: &'r IssueSink,
    /// Set when a limit of the whole run was reached: what it says goes into
    /// every later claim.
    run_limit: RefCell<Option<String>>,
}

impl<'r, 'a> ClaimContext<'r, 'a> {
    /// The context of a run that has reached no limit yet.
    #[must_use]
    pub fn new(
        egress: &'r Egress<'a>,
        gateways: &'r Gateways,
        fetch_content: bool,
        on_progress: Option<&'a OnProgress<'a>>,
        issues: &'r IssueSink,
    ) -> Self {
        Self {
            egress,
            gateways,
            fetch_content,
            on_progress,
            issues,
            run_limit: RefCell::new(None),
        }
    }

    /// What the limit of the whole run that was reached says, when one was.
    #[must_use]
    pub fn run_limit(&self) -> Option<String> {
        self.run_limit.borrow().clone()
    }

    fn reach_run_limit(&self, message: String) {
        *self.run_limit.borrow_mut() = Some(message);
    }

    /// Whether the run may go on with work that takes time without a
    /// request: a judge asks before it starts such work.
    ///
    /// # Errors
    ///
    /// The caller gave the run up, or the time of the run is over.
    pub fn check_run(&self) -> Result<(), RunStopped> {
        match self.egress.check_run() {
            Ok(()) => Ok(()),
            Err(OutboundError::Cancelled) => Err(RunStopped::Cancelled),
            Err(limit) => Err(RunStopped::Limit(limit.message())),
        }
    }
}

/// Why a judge could not finish its work.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunStopped {
    /// A limit of the whole run was reached; the text says which.
    Limit(String),
    /// The caller gave the run up.
    Cancelled,
}

/// A claim of the record that is about bytes: `items[index]` or
/// `merkle[index]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Claim {
    /// The record field of the claim.
    pub kind: ProgressClaim,
    /// Its position in that field.
    pub index: usize,
}

impl Claim {
    /// The path of the claim in the record.
    #[must_use]
    pub fn path(&self) -> Vec<PathSegment> {
        vec![key(self.kind.as_str()), at(self.index)]
    }

    /// The path of one URI of the claim.
    #[must_use]
    pub fn uri_path(&self, uri_index: usize) -> Vec<PathSegment> {
        vec![
            key(self.kind.as_str()),
            at(self.index),
            key("uris"),
            at(uri_index),
        ]
    }
}

/// What a claim makes of one copy of its bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Judgement<A, F> {
    /// The copy satisfies the claim.
    Accept(A),
    /// The copy does not satisfy the claim.
    Reject {
        /// The code of the failure.
        code: ErrorCode,
        /// What failed, for a person.
        message: String,
        /// Marks a failure that a wrong credential of the caller explains as
        /// well as wrong bytes do: it counts against the bytes only once
        /// another copy proved the credential right.
        unsure: bool,
    },
    /// A finding that no other copy of the bytes could change.
    Final(F),
}

/// What the walk of a claim came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClaimOutcome<A, F> {
    /// A copy satisfied the claim.
    Accepted(A),
    /// Attributable bytes failed the claim.
    Condemned {
        /// The code of the failure.
        code: ErrorCode,
        /// What failed, for a person.
        message: String,
        /// Whether another source satisfied the claim.
        accepted: bool,
    },
    /// A finding that no other copy of the bytes could change.
    Final(F),
    /// Bytes arrived and failed in a way the caller's credential may explain.
    Undecided {
        /// The code of the failure.
        code: ErrorCode,
        /// What failed, for a person.
        message: String,
    },
    /// No copy settled the claim.
    Unavailable {
        /// Which limit of the whole run is the reason, when one is.
        limit: Option<String>,
    },
    /// Nothing was supplied and nothing was to be fetched.
    NotAttempted,
}

/// What one request of a source brought.
enum Brought<T> {
    Taken(T),
    Status(u16),
}

/// A failure that a wrong credential may explain, kept until the walk knows
/// whether the credential is right.
struct Unsure<'s> {
    source: &'s Source,
    code: ErrorCode,
    message: String,
    bound: bool,
}

/// Decides on what was kept of one copy: accepted, rejected, or a finding no
/// other copy could change. It ends with [`RunStopped`] when the run ended
/// while it worked.
pub type Judge<'w, S, A, F> = dyn FnMut(&S) -> Result<Judgement<A, F>, RunStopped> + 'w;

/// The arguments of [`walk_claim`].
pub struct ClaimWalk<'w, T: Taking, A, F> {
    /// The claim whose bytes are obtained.
    pub claim: Claim,
    /// The URIs of the claim.
    pub uris: &'w [String],
    /// Bytes the caller supplied for this claim: they are used instead of
    /// the URIs.
    pub supplied: Option<&'w [u8]>,
    /// What the bytes are, for messages: "content", "leaves list",
    /// "ciphertext".
    pub what: &'w str,
    /// What is kept of a copy while it arrives.
    pub taking: &'w T,
    /// Decides on what was kept.
    pub judge: &'w mut Judge<'w, T::Seen, A, F>,
}

/// Obtain the bytes of one claim and have them judged.
///
/// What the walk itself reports about a single source goes to the path of
/// that URI inside the claim (`items[i].uris[j]`). The end state is returned
/// for the caller to report. Supplied bytes are taken the same way as
/// fetched ones.
///
/// # Errors
///
/// [`VerifyRunError::Cancelled`] when the caller gave the run up: a run that
/// was given up has no outcome.
pub fn walk_claim<T: Taking, A, F>(
    ctx: &ClaimContext<'_, '_>,
    walk: ClaimWalk<'_, T, A, F>,
) -> Result<ClaimOutcome<A, F>, VerifyRunError> {
    let ClaimWalk {
        claim,
        uris,
        supplied,
        what,
        taking,
        judge,
    } = walk;
    // The caller may have given up while an earlier claim was judged.
    if ctx.egress.is_cancelled() {
        return Err(VerifyRunError::Cancelled);
    }

    // A judge that works for its answer may find the time of the run up.
    // That is the limit of the run like any other: `None`, and the walk is
    // over.
    let mut judged = |taken: &T::Seen| -> Result<Option<Judgement<A, F>>, VerifyRunError> {
        match judge(taken) {
            Ok(judgement) => Ok(Some(judgement)),
            Err(RunStopped::Cancelled) => Err(VerifyRunError::Cancelled),
            Err(RunStopped::Limit(message)) => {
                ctx.reach_run_limit(message);
                Ok(None)
            }
        }
    };

    if let Some(supplied) = supplied {
        let Some(held) = taking.take_held(supplied, &|| ctx.egress.is_cancelled()) else {
            return Err(VerifyRunError::Cancelled);
        };
        return Ok(match judged(&held)? {
            None => ClaimOutcome::Unavailable {
                limit: ctx.run_limit(),
            },
            Some(Judgement::Accept(value)) => ClaimOutcome::Accepted(value),
            Some(Judgement::Final(value)) => ClaimOutcome::Final(value),
            Some(Judgement::Reject {
                code,
                message,
                unsure: true,
            }) => ClaimOutcome::Undecided { code, message },
            Some(Judgement::Reject { code, message, .. }) => ClaimOutcome::Condemned {
                code,
                message,
                accepted: false,
            },
        });
    }
    if !ctx.fetch_content {
        return Ok(ClaimOutcome::NotAttempted);
    }

    let plan = plan_sources(uris, ctx.gateways);
    let deny_hosts = ctx.egress.deny_hosts();

    let follow = |progress: SourceProgress<'_>| {
        if let Some(on_progress) = ctx.on_progress {
            on_progress(VerifyProgress {
                claim: claim.kind,
                index: claim.index,
                received: progress.received,
                total: progress.total,
                gateway: progress.gateway,
            });
        }
    };
    let follow: &dyn Fn(SourceProgress<'_>) = &follow;
    let options = AskOptions {
        from: None,
        max_bytes: None,
        on_progress: if ctx.on_progress.is_some() {
            Some(follow)
        } else {
            None
        },
    };

    // A gateway on the deny list is reported for every source that would use
    // it, whether or not the walk gets that far.
    let denied = match refuse_denied_requests(ctx.egress, &plan.sources) {
        Ok(denied) => denied,
        // Only a run that was given up ends this pass.
        Err(_) => return Err(VerifyRunError::Cancelled),
    };
    for refused in denied {
        ctx.issues.add(
            ErrorCode::ServiceIndependenceViolation,
            claim.uri_path(refused.source.uri_index),
            format!(
                "the {what} of {} would be fetched from {}, which is on the deny list",
                quote_for_message(&refused.source.uri),
                refused.host
            ),
        );
    }

    // Fetches that were cut at the byte ceiling, reported when the walk is
    // over.
    let mut cut: Vec<(usize, String)> = Vec::new();

    let blames_provider = |source: &Source, code: ErrorCode| {
        ctx.issues.add(
            ErrorCode::UriProviderIntegrityMismatch,
            claim.uri_path(source.uri_index),
            format!(
                "the {what} served for {} fails the record ({}) and cannot be shown to be what \
                 the address names: this speaks against the gateway, not the record",
                quote_for_message(&source.uri),
                code.code()
            ),
        );
    };

    let mut visit = || -> Result<ClaimOutcome<A, F>, VerifyRunError> {
        let mut accepted: Option<A> = None;
        let mut unsure: Vec<Unsure<'_>> = Vec::new();

        'walk: for source in &plan.sources {
            for request in &source.requests {
                if ctx.run_limit.borrow().is_some() {
                    break 'walk;
                }
                // Once the claim is satisfied, only bytes that can be
                // attributed to their address are still of interest.
                if accepted.is_some() && source.address.is_none() {
                    continue 'walk;
                }
                if denied_host_of(&request.url, deny_hosts).is_some() {
                    continue;
                }

                let from = format!(
                    "the fetch of {} from {}",
                    quote_for_message(&source.uri),
                    request.gateway
                );
                let failed = |why: String| {
                    ctx.issues.add(
                        ErrorCode::UriFetchFailed,
                        claim.uri_path(source.uri_index),
                        format!("{from} {why}"),
                    );
                };
                // Only an answer of 200 has a body that could be the bytes.
                let asked = ask_source(ctx.egress, source, request, &options, |answer| {
                    Ok(if answer.status == 200 {
                        Brought::Taken(taking.take(&mut answer.body)?)
                    } else {
                        Brought::Status(answer.status)
                    })
                });
                let taken = match asked {
                    Ok(Brought::Taken(taken)) => taken,
                    Ok(Brought::Status(status)) => {
                        failed(format!("answered HTTP {status}"));
                        continue;
                    }
                    Err(error) => {
                        // The caller gave up: the run has no outcome.
                        if ctx.egress.is_cancelled() {
                            return Err(VerifyRunError::Cancelled);
                        }
                        match error {
                            OutboundError::Cancelled => return Err(VerifyRunError::Cancelled),
                            OutboundError::RunLimit { .. } => {
                                ctx.reach_run_limit(error.message());
                                break 'walk;
                            }
                            OutboundError::BodyTooLarge { limit_bytes, .. } => {
                                cut.push((
                                    source.uri_index,
                                    format!(
                                        "{from} was aborted at the {limit_bytes}-byte ceiling \
                                         (limits.max_fetch_bytes)"
                                    ),
                                ));
                            }
                            other => {
                                failed(format!("failed: {}", quote_for_message(&other.message())))
                            }
                        }
                        continue;
                    }
                };
                let seen: &T::Seen = taken.borrow();

                let Some(judgement) = judged(seen)? else {
                    break 'walk;
                };
                let (code, message, is_unsure) = match judgement {
                    Judgement::Final(value) => return Ok(ClaimOutcome::Final(value)),
                    Judgement::Accept(value) => {
                        if accepted.is_none() {
                            accepted = Some(value);
                        }
                        // The claim is satisfied. Whether the address
                        // contradicts it is settled too, unless this gateway
                        // served the right content for an address that names
                        // other bytes: the next one may serve those.
                        match &source.address {
                            Some(address) if !taking.is_at(seen, address) => continue,
                            _ => continue 'walk,
                        }
                    }
                    Judgement::Reject {
                        code,
                        message,
                        unsure,
                    } => (code, message, unsure),
                };
                // A copy that fails the claim: its address decides whose
                // fault it is.
                let bound = source
                    .address
                    .as_ref()
                    .is_some_and(|address| taking.is_at(seen, address));
                if is_unsure {
                    unsure.push(Unsure {
                        source,
                        code,
                        message,
                        bound,
                    });
                    // Bound bytes are the same at every gateway.
                    if bound {
                        continue 'walk;
                    }
                    continue;
                }
                if bound {
                    return Ok(ClaimOutcome::Condemned {
                        code,
                        message,
                        accepted: accepted.is_some(),
                    });
                }
                blames_provider(source, code);
            }
        }

        if let Some(value) = accepted {
            // The credential is proven right, so a copy it could not open is
            // wrong bytes: the record's own when they are bound to their
            // address.
            if let Some(position) = unsure.iter().position(|failure| failure.bound) {
                let provable = unsure.swap_remove(position);
                return Ok(ClaimOutcome::Condemned {
                    code: provable.code,
                    message: provable.message,
                    accepted: true,
                });
            }
            for failure in &unsure {
                blames_provider(failure.source, failure.code);
            }
            return Ok(ClaimOutcome::Accepted(value));
        }

        Ok(match unsure.into_iter().next() {
            Some(first) => ClaimOutcome::Undecided {
                code: first.code,
                message: first.message,
            },
            None => ClaimOutcome::Unavailable {
                limit: ctx.run_limit(),
            },
        })
    };

    let outcome = visit()?;
    let open = matches!(
        outcome,
        ClaimOutcome::Unavailable { .. } | ClaimOutcome::Undecided { .. }
    );
    for (uri_index, message) in cut {
        ctx.issues.add(
            if open {
                ErrorCode::ContentFetchLimitExceeded
            } else {
                ErrorCode::UriFetchFailed
            },
            claim.uri_path(uri_index),
            message,
        );
    }
    if open {
        for declined in &plan.declined {
            ctx.issues.add(
                ErrorCode::UriTargetForbidden,
                claim.uri_path(declined.uri_index),
                format!(
                    "{} is not fetched: {}",
                    quote_for_message(&declined.uri),
                    declined.why
                ),
            );
        }
    }
    Ok(outcome)
}

/// The message of a claim that a limit left unchecked.
#[must_use]
pub fn limit_message(what: &str, limit: &str) -> String {
    format!("the {what} was not obtained: {limit}")
}
