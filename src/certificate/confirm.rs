//! Confirming a certificate: the file's math, then its anchor on chain.
//!
//! [`verify_inclusion_certificate`](super::verify_inclusion_certificate)
//! settles what the file can settle alone. This is the step after it: the
//! transaction the file names is read from chain explorers the caller chooses,
//! its bytes are bound to its hash, the record it carries is validated, and
//! the commitment, the block time and the network are held against the file.
//!
//! Nothing the file says about where to look is used: its `explorer_urls` are
//! the producer's word, and a producer who invents a root can invent a page
//! that shows it.

use serde_json::Value;

use crate::poe_standard::{validate_poe_record, ErrorCode, ValidateResult, ValidatorOptions};
use crate::verifier::fetch::{
    default_transport, wrap_fetch_outbound, Egress, EgressOptions, FetchTransport, VerifyLimits,
};
use crate::verifier::input::{check_explorers, check_limits, ExplorerSettings};
use crate::verifier::resolve::{resolve_through_egress, ResolvedTx};
use crate::verifier::tx_record::{record_body_carried_by, CarriedRecordBody};
use crate::verifier::types::{
    CardanoNetwork, VerifyRunError, CONFIRMATION_DEPTH_THRESHOLD_DEFAULT,
};

use super::anchor::{compare_certificate_with_chain, AnchorRecord, AnchorTransaction};
use super::read::read_inclusion_certificate;
use super::types::{
    InclusionCertificateChain, InclusionCertificateConfirmReason as Reason,
    InclusionCertificateConfirmResult, InclusionCertificateConfirmState as State,
    InclusionCertificateVerifyResult,
};
use super::verify::{rejected, verify_certificate_math};

/// How a confirmation reaches the chain. Every member has a default:
/// `ConfirmInclusionCertificateOptions::default()` asks the public Koios
/// endpoint of mainnet.
#[derive(Default)]
pub struct ConfirmInclusionCertificateOptions<'a> {
    /// The network the run reads the transaction from. Default mainnet: a
    /// certificate of another network is confirmed only when its network is
    /// named here.
    pub cardano_network: CardanoNetwork,
    /// Koios-compatible explorer addresses, asked in order. Absent means the
    /// public Koios endpoint of [`cardano_network`](Self::cardano_network).
    pub cardano_gateway_chain: Option<Vec<String>>,
    /// Adds the Blockfrost endpoint of the network after the Koios chain.
    pub blockfrost_project_id: Option<String>,
    /// How many explorers must serve the transaction and name the same
    /// block. Defaults to 1.
    pub min_explorers: Option<u32>,
    /// Blocks the transaction must be deep before the file is confirmed.
    /// Defaults to [`CONFIRMATION_DEPTH_THRESHOLD_DEFAULT`].
    pub confirmation_depth_threshold: Option<u32>,
    /// How long the run waits and how much it reads.
    pub limits: VerifyLimits,
    /// Hosts the run never contacts. A filter on names and IP literals.
    pub deny_hosts: Option<Vec<String>>,
    /// Asked before every request and between the pieces of an answer
    /// whether the caller gave the run up. A run that was given up ends with
    /// [`VerifyRunError::Cancelled`], never with a result.
    pub cancel: Option<&'a dyn Fn() -> bool>,
    /// The transport every request of the run goes through. Absent means the
    /// production transport (with the `client` feature).
    pub fetch_outbound: Option<&'a dyn FetchTransport>,
}

/// Verify a certificate's math and confirm its anchor on chain.
///
/// `input` is the parsed JSON of a certificate file, or anything else. A file
/// whose math fails is [`Rejected`](State::Rejected) without a network call.
/// Otherwise the transaction is read from the explorers of `options`, with
/// the quorum and the binding to the transaction hash of the verifier, and
/// the answer says what the chain carries:
///
/// - [`Confirmed`](State::Confirmed): the record of the transaction commits
///   to the file's root with the file's tree size, on the file's network, at
///   the file's block time, and the transaction is at least
///   `confirmation_depth_threshold` deep;
/// - [`Rejected`](State::Rejected): the chain contradicts the file (see
///   `reason`);
/// - [`Unconfirmed`](State::Unconfirmed): this run could not establish
///   either.
///
/// `chain` says what the run found: the block time, slot and depth are those
/// the explorers in `sources` state, never the file's, and `network` is the
/// one the run was asked to read.
///
/// # Errors
///
/// [`VerifyRunError::Input`] for an option that cannot be worked with, before
/// any call, and [`VerifyRunError::Cancelled`] when the caller gave the run
/// up.
pub fn confirm_inclusion_certificate(
    input: &Value,
    options: &ConfirmInclusionCertificateOptions<'_>,
) -> Result<InclusionCertificateConfirmResult, VerifyRunError> {
    let settings = check_explorers(
        options.cardano_network,
        options.cardano_gateway_chain.as_deref(),
        options.blockfrost_project_id.as_deref(),
        options.min_explorers,
    )?;
    check_limits(&options.limits)?;
    let threshold = options
        .confirmation_depth_threshold
        .unwrap_or(CONFIRMATION_DEPTH_THRESHOLD_DEFAULT);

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
    let confirmed = confirm_through_egress(input, &settings, threshold, &egress)?;
    // A run that was given up has no result, whatever it had come to.
    if egress.is_cancelled() {
        return Err(VerifyRunError::Cancelled);
    }
    Ok(InclusionCertificateConfirmResult {
        state: confirmed.state,
        math: confirmed.math,
        reason: confirmed.reason,
        chain: confirmed.chain,
        audit_trail: egress.into_audit_trail(),
    })
}

/// A confirmation without its audit trail.
struct Confirmed {
    state: State,
    math: InclusionCertificateVerifyResult,
    reason: Option<Reason>,
    chain: Option<InclusionCertificateChain>,
}

fn confirm_through_egress(
    input: &Value,
    settings: &ExplorerSettings,
    threshold: u32,
    egress: &Egress<'_>,
) -> Result<Confirmed, VerifyRunError> {
    let without_chain = |state, math, reason| Confirmed {
        state,
        math,
        reason,
        chain: None,
    };
    let certificate = match read_inclusion_certificate(input) {
        Ok(certificate) => certificate,
        Err(rejection) => return Ok(without_chain(State::Rejected, rejected(rejection), None)),
    };
    let math = verify_certificate_math(&certificate);
    if !math.ok {
        return Ok(without_chain(State::Rejected, math, None));
    }

    let resolved = match resolve_through_egress(&certificate.anchor.tx_hash, settings, egress)? {
        Ok(resolved) => resolved,
        Err(failure) => {
            return Ok(without_chain(
                State::Unconfirmed,
                math,
                Some(reason_of(failure.code)),
            ));
        }
    };

    let record = record_of(&resolved);
    let comparison = compare_certificate_with_chain(
        &certificate,
        &AnchorTransaction {
            network: resolved.network,
            record: match &record {
                CarriedRecord::Absent => AnchorRecord::Absent,
                CarriedRecord::Invalid => AnchorRecord::Invalid,
                CarriedRecord::Valid(record) => {
                    AnchorRecord::Valid(record.merkle.as_deref().unwrap_or_default())
                }
            },
            block_time: resolved.block_time,
            confirmation_depth: resolved.confirmation_depth,
        },
        threshold,
    );
    Ok(Confirmed {
        state: comparison.state,
        math,
        reason: comparison.reason,
        chain: comparison
            .merkle_index
            .map(|merkle_index| InclusionCertificateChain {
                tx_hash: resolved.tx_hash,
                network: resolved.network,
                merkle_index,
                block_time: resolved.block_time,
                block_slot: resolved.block_slot,
                confirmation_depth: resolved.confirmation_depth,
                sources: resolved.sources,
            }),
    })
}

/// Why a transaction that could not be read leaves the file unconfirmed.
fn reason_of(code: ErrorCode) -> Reason {
    match code {
        ErrorCode::TxNotFound => Reason::TxNotFound,
        ErrorCode::TxIntegrityMismatch => Reason::TxIntegrityMismatch,
        // An explorer on the deny list was not asked: for this run it is one
        // more explorer that gave no answer.
        _ => Reason::ProviderUnavailable,
    }
}

/// The record of the anchor transaction, validated as any public verifier
/// reads it.
enum CarriedRecord {
    Absent,
    /// What keeps the metadata from being a valid record does not matter
    /// here: a file anchored in it is refused either way.
    Invalid,
    Valid(Box<crate::poe_standard::PoeRecord>),
}

fn record_of(resolved: &ResolvedTx) -> CarriedRecord {
    let body = match record_body_carried_by(&resolved.slices) {
        CarriedRecordBody::Carried(body) => body,
        CarriedRecordBody::Absent => return CarriedRecord::Absent,
        CarriedRecordBody::Malformed(_) | CarriedRecordBody::Unassembled(_) => {
            return CarriedRecord::Invalid;
        }
    };
    match validate_poe_record(&body, &ValidatorOptions::default()) {
        ValidateResult::Ok { record, .. } => CarriedRecord::Valid(record),
        ValidateResult::Fail { .. } => CarriedRecord::Invalid,
    }
}
