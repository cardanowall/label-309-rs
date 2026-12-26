//! The Label 309 standalone verifier: the pipeline of a public and of a
//! recipient verifier.
//!
//! [`verify_tx`] goes through these steps; a step whose outcome decides the
//! rest ends the run with a report:
//!
//! 1. Check every argument. An argument that cannot be worked with is an
//!    error of the call, raised before anything is asked of the network.
//! 2. Resolve the transaction through the explorers (the raw transaction,
//!    never a JSON reading of it) and bind its bytes to the requested hash:
//!    blake2b-256 over the body against the hash, blake2b-256 over the
//!    auxiliary data against the body's `auxiliary_data_hash`. A transaction
//!    nobody serves, or bytes that are not the transaction asked for, make
//!    the run `unverifiable`: that is a statement about the explorers, never
//!    about the record.
//! 3. Read the record body the transaction carries under metadata label 309.
//!    None is `METADATA_NOT_FOUND`, `failed`: the bound transaction itself
//!    proves the absence.
//! 4. Validate the record structurally, as a recipient verifier when the run
//!    will decrypt (it holds a keyring and its profile admits decryption)
//!    and as a public verifier otherwise.
//! 5. Compare the depth with the threshold. Below it the verdict is
//!    `pending` and nothing else is checked: a result computed against a
//!    transaction that may yet be orphaned must not be presented as final.
//! 6. Verify the record signatures.
//! 7. Check each item: the content of a plain item, the ciphertext and
//!    plaintext of a sealed one.
//! 8. Check each Merkle commitment against its leaves list.
//! 9. Report: the verdict, the issues sorted by path and registry order, one
//!    entry per item and per commitment, and a row for every request made.
//!
//! [`verify_resolved`] runs steps 3 to 9 over a record body and chain facts
//! the caller already holds, and asks no explorer.
//!
//! A run the caller gave up has no report: it ends with
//! [`VerifyRunError::Cancelled`], however far it got.

use subtle::ConstantTimeEq;

use crate::poe_standard::{
    validate_poe_record, ErrorCode, PathSegment, PoeRecord, Severity, ValidateResult,
    ValidatorOptions, ValidatorRole,
};
use crate::verifier::cbor_walker::{
    bind_transaction_bytes, unwrap_auxiliary_data, BoundTransaction, TxSlices,
};
use crate::verifier::content::ClaimContext;
use crate::verifier::decrypt::decrypt_item;
use crate::verifier::fetch::{
    default_transport, wrap_fetch_outbound, Egress, EgressOptions, FetchTransport,
};
use crate::verifier::input::{
    check_caller_chain_facts, check_explorers, check_run_input, CallerChainFacts, ExplorerSettings,
    RunInput, RunSettings,
};
use crate::verifier::issues::{at, key, IssueSink};
use crate::verifier::items::check_item_content;
use crate::verifier::merkle::check_merkle_commit;
use crate::verifier::profile::out_of_profile_issues;
use crate::verifier::resolve::resolve_through_egress;
use crate::verifier::signatures::{report_signature_checks, verify_record_signatures};
use crate::verifier::tx_body::{
    is_on_network, network_of_tx_body, other_network_message, slot_is_within_validity_interval,
};
use crate::verifier::tx_record::{record_body_carried_by, CarriedRecordBody};
use crate::verifier::tx_witnesses::{decode_tx_summary, decode_tx_witnesses};
use crate::verifier::types::{
    CardanoNetwork, ChainFactSource, ContentCheck, ItemReportEntry, MerkleReportEntry, Profile,
    SignatureCheck, TxDescription, Verdict, VerifierIssue, VerifyReport, VerifyResolvedInput,
    VerifyRunError, VerifyTxInput,
};

/// When the transaction was included and how deep it lies, and who said so.
struct ChainFacts {
    confirmation_depth: u64,
    block_time: u64,
    block_slot: Option<u64>,
    sources: Vec<ChainFactSource>,
}

/// One run: its settings, the egress every request goes through, and what is
/// known about the transaction so far.
struct Run<'r, 'i, 'a> {
    settings: &'r RunSettings<'i, 'a>,
    egress: Egress<'r>,
    chain: Option<ChainFacts>,
    tx_description: TxDescription,
}

/// The parts of a report that come from the record.
#[derive(Default)]
struct ReportBody {
    items: Vec<ItemReportEntry>,
    merkle: Vec<MerkleReportEntry>,
    record: Option<PoeRecord>,
    signatures: Option<Vec<SignatureCheck>>,
}

fn report(
    run: &Run<'_, '_, '_>,
    verdict: Verdict,
    issues: Vec<VerifierIssue>,
    body: ReportBody,
) -> VerifyReport {
    let settings = run.settings;
    let chain = run.chain.as_ref();
    VerifyReport {
        tx_hash: settings.tx_hash.clone(),
        verdict,
        profile: settings.profile,
        network: settings.cardano_network.id(),
        confirmation_threshold: settings.confirmation_threshold,
        confirmation_depth: chain.map(|chain| chain.confirmation_depth),
        block_time: chain.map(|chain| chain.block_time),
        block_slot: chain.and_then(|chain| chain.block_slot),
        chain_fact_sources: chain.map(|chain| chain.sources.clone()),
        issues,
        items: body.items,
        merkle: body.merkle,
        audit_trail: run.egress.audit_trail(),
        record: body.record,
        record_signatures: body.signatures.filter(|checks| !checks.is_empty()),
        tx_witnesses: run.tx_description.tx_witnesses.clone(),
        tx_summary: run.tx_description.tx_summary.clone(),
        metadata_labels: run.tx_description.metadata_labels.clone(),
    }
}

/// The report of a run that ends on one finding about the whole transaction.
fn ends_with(run: &Run<'_, '_, '_>, code: ErrorCode, message: impl Into<String>) -> VerifyReport {
    let issues = IssueSink::new();
    issues.add(code, Vec::new(), message);
    report(
        run,
        issues.verdict(),
        issues.sorted(),
        ReportBody::default(),
    )
}

/// A run that was given up has no outcome, however far it got: the caller is
/// asked before the run and once more before its outcome is handed over, so
/// that a failure the caller's own cancelling caused is not reported as one.
fn unless_cancelled<T>(
    cancel: Option<&dyn Fn() -> bool>,
    run: impl FnOnce() -> Result<T, VerifyRunError>,
) -> Result<T, VerifyRunError> {
    let cancelled = || cancel.is_some_and(|cancel| cancel());
    if cancelled() {
        return Err(VerifyRunError::Cancelled);
    }
    let outcome = run();
    if cancelled() {
        return Err(VerifyRunError::Cancelled);
    }
    outcome
}

fn start_run<'r, 'i, 'a>(
    settings: &'r RunSettings<'i, 'a>,
    transport: &'r dyn FetchTransport,
) -> Run<'r, 'i, 'a> {
    Run {
        settings,
        egress: wrap_fetch_outbound(
            transport,
            EgressOptions {
                deny_hosts: settings.deny_hosts,
                limits: settings.limits,
                cancel: settings.cancel,
            },
        ),
        chain: None,
        tx_description: TxDescription::default(),
    }
}

/// Verify the record a transaction carries: resolve the transaction through
/// the explorers, bind it to its hash, and check every claim of the record
/// the profile reads.
///
/// # Errors
///
/// [`VerifyRunError::Input`] for an argument that cannot be worked with,
/// raised before anything is asked of the network;
/// [`VerifyRunError::Cancelled`] when the caller gave the run up; and
/// [`VerifyRunError::Callback`] when `on_plaintext` failed. Everything a run
/// finds about the record, the explorers or the gateways is in the report.
pub fn verify_tx(input: &VerifyTxInput<'_>) -> Result<VerifyReport, VerifyRunError> {
    let settings = check_run_input(RunInput {
        tx_hash: &input.tx_hash,
        profile: input.profile,
        cardano_network: input.cardano_network,
        confirmation_depth_threshold: input.confirmation_depth_threshold,
        arweave_gateway_chain: input.arweave_gateway_chain.as_deref(),
        ipfs_gateway_chain: input.ipfs_gateway_chain.as_deref(),
        deny_hosts: input.deny_hosts.as_deref(),
        fetch_content: input.fetch_content,
        limits: input.limits,
        decryption: input.decryption.as_deref(),
        ciphertext_bytes: input.ciphertext_bytes.as_ref(),
        merkle_leaves: input.merkle_leaves.as_ref(),
        cancel: input.cancel,
        on_progress: input.on_progress,
        on_plaintext: input.on_plaintext,
        fetch_outbound: input.fetch_outbound,
    })?;
    let explorers = check_explorers(
        input.cardano_network,
        input.cardano_gateway_chain.as_deref(),
        input.blockfrost_project_id.as_deref(),
        input.min_explorers,
    )?;
    unless_cancelled(settings.cancel, || verify_fetched(&settings, &explorers))
}

fn verify_fetched(
    settings: &RunSettings<'_, '_>,
    explorers: &ExplorerSettings,
) -> Result<VerifyReport, VerifyRunError> {
    let default;
    let transport: &dyn FetchTransport = match settings.fetch_outbound {
        Some(transport) => transport,
        None => {
            default = default_transport();
            &default
        }
    };
    let mut run = start_run(settings, transport);

    let resolved = match resolve_through_egress(&settings.tx_hash, explorers, &run.egress)? {
        Ok(resolved) => resolved,
        Err(failure) => return Ok(ends_with(&run, failure.code, failure.message)),
    };
    run.chain = Some(ChainFacts {
        confirmation_depth: resolved.confirmation_depth,
        block_time: resolved.block_time,
        block_slot: Some(resolved.block_slot),
        sources: resolved.sources,
    });
    run.tx_description = describe_transaction(&resolved.slices, settings.cardano_network);
    verify_bound_transaction(run, &resolved.slices, None)
}

/// Verify a record whose body and chain facts the caller already holds. No
/// explorer is asked: depth, block time and slot are the caller's word, and
/// the report says so.
///
/// With `tx_cbor` the run also checks that the transaction is the one the
/// hash names, that it belongs to the network of the run, that the stated
/// slot lies within its validity interval, and that `metadata_cbor` is the
/// label 309 metadata it carries. Without it nothing binds the record body
/// to the transaction.
///
/// # Errors
///
/// As [`verify_tx`].
pub fn verify_resolved(input: &VerifyResolvedInput<'_>) -> Result<VerifyReport, VerifyRunError> {
    let settings = check_run_input(RunInput {
        tx_hash: &input.tx_hash,
        profile: input.profile,
        cardano_network: input.cardano_network,
        confirmation_depth_threshold: input.confirmation_depth_threshold,
        arweave_gateway_chain: input.arweave_gateway_chain.as_deref(),
        ipfs_gateway_chain: input.ipfs_gateway_chain.as_deref(),
        deny_hosts: input.deny_hosts.as_deref(),
        fetch_content: input.fetch_content,
        limits: input.limits,
        decryption: input.decryption.as_deref(),
        ciphertext_bytes: input.ciphertext_bytes.as_ref(),
        merkle_leaves: input.merkle_leaves.as_ref(),
        cancel: input.cancel,
        on_progress: input.on_progress,
        on_plaintext: input.on_plaintext,
        fetch_outbound: input.fetch_outbound,
    })?;
    let stated =
        check_caller_chain_facts(input.confirmation_depth, input.block_time, input.block_slot)?;
    unless_cancelled(settings.cancel, || {
        verify_supplied(
            &settings,
            &stated,
            &input.metadata_cbor,
            input.tx_cbor.as_deref(),
        )
    })
}

fn verify_supplied(
    settings: &RunSettings<'_, '_>,
    stated: &CallerChainFacts,
    metadata_cbor: &[u8],
    tx_cbor: Option<&[u8]>,
) -> Result<VerifyReport, VerifyRunError> {
    let default;
    let transport: &dyn FetchTransport = match settings.fetch_outbound {
        Some(transport) => transport,
        None => {
            default = default_transport();
            &default
        }
    };
    let mut run = start_run(settings, transport);
    run.chain = Some(ChainFacts {
        confirmation_depth: stated.confirmation_depth,
        block_time: stated.block_time,
        block_slot: stated.block_slot,
        sources: vec![ChainFactSource::Caller {
            confirmation_depth: stated.confirmation_depth,
            block_time: stated.block_time,
            block_slot: stated.block_slot,
        }],
    });
    let Some(tx_cbor) = tx_cbor else {
        return verify_record_body(&run, metadata_cbor);
    };

    let slices = match bind_transaction_bytes(&settings.tx_hash, tx_cbor) {
        BoundTransaction::Bound(slices) => slices,
        BoundTransaction::Unreadable(message) | BoundTransaction::Mismatch(message) => {
            return Ok(ends_with(&run, ErrorCode::TxIntegrityMismatch, message));
        }
    };
    let body_network = network_of_tx_body(&slices.tx_body);
    if let Some(named) = body_network {
        if !is_on_network(body_network, settings.cardano_network) {
            return Ok(ends_with(
                &run,
                ErrorCode::TxIntegrityMismatch,
                other_network_message(named, settings.cardano_network),
            ));
        }
    }
    // The slot is the caller's word, and the transaction says when it could
    // be included at all: a slot outside that interval is not the slot of
    // this transaction.
    if let Some(slot) = stated.block_slot {
        if !slot_is_within_validity_interval(&slices.tx_body, slot) {
            return Ok(ends_with(
                &run,
                ErrorCode::TxIntegrityMismatch,
                format!(
                    "the supplied slot {slot} is outside the validity interval of the supplied \
                     transaction itself"
                ),
            ));
        }
    }
    run.tx_description = describe_transaction(&slices, settings.cardano_network);
    verify_bound_transaction(run, &slices, Some(metadata_cbor))
}

/// Verify the record a bound transaction carries. `expected_body` is the
/// record body the caller supplied beside the transaction, when it did.
fn verify_bound_transaction(
    mut run: Run<'_, '_, '_>,
    slices: &TxSlices,
    expected_body: Option<&[u8]>,
) -> Result<VerifyReport, VerifyRunError> {
    let body = match record_body_carried_by(slices) {
        CarriedRecordBody::Carried(body) => body,
        CarriedRecordBody::Malformed(message) => {
            return Ok(ends_with(&run, ErrorCode::MalformedCbor, message));
        }
        CarriedRecordBody::Absent => {
            return Ok(ends_with(
                &run,
                ErrorCode::MetadataNotFound,
                "the transaction is the requested one and carries no metadata under label 309",
            ));
        }
        CarriedRecordBody::Unassembled(issue) => {
            return Ok(report(
                &run,
                Verdict::Failed,
                vec![issue],
                ReportBody::default(),
            ));
        }
    };

    if let Some(expected) = expected_body {
        if body.ct_eq(expected).unwrap_u8() != 1 {
            // The transaction is described only beside the record it
            // carries: here the two the caller supplied do not belong
            // together.
            run.tx_description = TxDescription::default();
            return Ok(ends_with(
                &run,
                ErrorCode::TxIntegrityMismatch,
                "the supplied record body is not the label 309 metadata of the supplied \
                 transaction",
            ));
        }
    }
    verify_record_body(&run, &body)
}

const fn not_checked_item() -> ItemReportEntry {
    ItemReportEntry {
        content_check: ContentCheck::NotChecked,
        decryption: None,
    }
}

fn enc_path(index: usize) -> Vec<PathSegment> {
    vec![key("items"), at(index), key("enc")]
}

fn verify_record_body(
    run: &Run<'_, '_, '_>,
    record_body: &[u8],
) -> Result<VerifyReport, VerifyRunError> {
    let settings = run.settings;
    let confirmation_depth = run
        .chain
        .as_ref()
        .map_or(0, |chain| chain.confirmation_depth);

    // A run that will decrypt reads the record as a recipient does; any
    // other run reads it as the public does.
    let has_keyring = !settings.keyring.is_empty();
    let decrypts = has_keyring && settings.profile.at_least(Profile::RecipientSealed);
    let options = ValidatorOptions {
        role: if decrypts {
            ValidatorRole::RecipientOrStrict
        } else {
            ValidatorRole::Public
        },
        ..ValidatorOptions::default()
    };
    let (record, warnings, info) = match validate_poe_record(record_body, &options) {
        ValidateResult::Ok {
            record,
            warnings,
            info,
        } => (*record, warnings, info),
        ValidateResult::Fail { issues } => {
            return Ok(report(
                run,
                Verdict::Failed,
                issues.iter().map(VerifierIssue::from).collect(),
                ReportBody::default(),
            ));
        }
    };
    let issues = IssueSink::new();
    issues.push_all(&warnings);
    issues.push_all(&info);

    let item_count = record.items.as_ref().map_or(0, Vec::len);
    let commit_count = record.merkle.as_ref().map_or(0, Vec::len);

    if confirmation_depth < u64::from(settings.confirmation_threshold) {
        issues.add(
            ErrorCode::InsufficientConfirmations,
            Vec::new(),
            format!(
                "the transaction is {confirmation_depth} blocks deep and the threshold is {}; \
                 signatures, content and decryption were not checked",
                settings.confirmation_threshold
            ),
        );
        return Ok(report(
            run,
            Verdict::Pending,
            issues.sorted(),
            ReportBody {
                items: (0..item_count).map(|_| not_checked_item()).collect(),
                merkle: (0..commit_count)
                    .map(|_| MerkleReportEntry {
                        content_check: ContentCheck::NotChecked,
                    })
                    .collect(),
                record: Some(record),
                signatures: None,
            },
        ));
    }

    issues.push_all_issues(out_of_profile_issues(&record, settings.profile));

    let mut signatures = None;
    if settings.profile.at_least(Profile::Signed)
        && record.sigs.as_ref().is_some_and(|sigs| !sigs.is_empty())
    {
        let checks = verify_record_signatures(&record, settings.cardano_network);
        report_signature_checks(&checks, &issues);
        signatures = Some(checks);
    }

    let ctx = ClaimContext::new(
        &run.egress,
        &settings.gateways,
        settings.fetch_content,
        settings.on_progress,
        &issues,
    );

    // Something the caller supplied and the run has no use for is said, once
    // per place, and changes nothing else.
    let unused = |path: Vec<PathSegment>, message: String| {
        issues.add_once(ErrorCode::OutOfProfileSkipped, path, message);
    };

    let items = record.items.as_deref().unwrap_or_default();
    let mut item_entries: Vec<ItemReportEntry> = Vec::with_capacity(items.len());
    for (index, item) in items.iter().enumerate() {
        if item.enc.is_none() {
            item_entries.push(ItemReportEntry {
                content_check: check_item_content(item, index, &ctx)?,
                decryption: None,
            });
            continue;
        }
        let supplied = settings
            .ciphertext_bytes
            .and_then(|supplied| supplied.get(&index))
            .map(Vec::as_slice);
        if !decrypts {
            if has_keyring {
                unused(
                    enc_path(index),
                    format!(
                        "the keyring is not used: decryption takes the profile \
                         'recipient-sealed' and the run has '{}'",
                        settings.profile.as_str()
                    ),
                );
            } else if supplied.is_some() {
                unused(
                    enc_path(index),
                    "the supplied ciphertext is not used: the run has no keyring".to_string(),
                );
            }
            item_entries.push(not_checked_item());
            continue;
        }
        let result = decrypt_item(
            item,
            index,
            &settings.keyring.recipient_secret_keys,
            &settings.keyring.passphrases,
            supplied,
            settings.on_plaintext,
            &ctx,
        )?;
        if supplied.is_some()
            && result.decryption.code == Some(ErrorCode::WrongDecryptionInputShape)
        {
            unused(
                enc_path(index),
                "the supplied ciphertext is not used: the keyring holds no credential of the \
                 kind the item takes"
                    .to_string(),
            );
        }
        item_entries.push(ItemReportEntry {
            content_check: result.content_check,
            decryption: Some(result.decryption),
        });
    }
    if let Some(supplied) = settings.ciphertext_bytes {
        for index in supplied.keys() {
            let is_sealed_item = items.get(*index).is_some_and(|item| item.enc.is_some());
            if !is_sealed_item {
                unused(
                    enc_path(*index),
                    format!(
                        "the supplied ciphertext is not used: the record has no sealed item at \
                         index {index}"
                    ),
                );
            }
        }
    }

    let commits = record.merkle.as_deref().unwrap_or_default();
    let mut merkle_outcomes = Vec::with_capacity(commits.len());
    for (index, commit) in commits.iter().enumerate() {
        let supplied = settings
            .merkle_leaves
            .and_then(|supplied| supplied.get(&index))
            .map(Vec::as_slice);
        merkle_outcomes.push(check_merkle_commit(
            commit,
            index,
            supplied,
            !items.is_empty(),
            &ctx,
        )?);
    }
    if let Some(supplied) = settings.merkle_leaves {
        for index in supplied.keys() {
            if *index >= commits.len() {
                unused(
                    vec![key("merkle"), at(*index)],
                    format!(
                        "the supplied leaves list is not used: the record has no commitment at \
                         index {index}"
                    ),
                );
            }
        }
    }

    // A leaves list nobody serves is a warning beside a content commitment
    // that was verified, and an error when the record has nothing else that
    // was: then no claim of the record was checked at all.
    let another_is_verified = item_entries
        .iter()
        .any(|entry| entry.content_check == ContentCheck::Checked)
        || merkle_outcomes
            .iter()
            .any(|outcome| outcome.content_check == ContentCheck::Checked);
    for outcome in &merkle_outcomes {
        let Some(path) = &outcome.unavailable else {
            continue;
        };
        if another_is_verified {
            issues.add(
                ErrorCode::MerkleLeavesUnavailable,
                path.clone(),
                "the leaves list could not be obtained; another content commitment of the \
                 record was verified",
            );
        } else {
            issues.add_as(
                ErrorCode::MerkleLeavesUnavailable,
                path.clone(),
                "the leaves list could not be obtained, and no content commitment of the \
                 record was verified",
                Some(Severity::Error),
                None,
            );
        }
    }

    let merkle = merkle_outcomes
        .iter()
        .map(|outcome| MerkleReportEntry {
            content_check: outcome.content_check,
        })
        .collect();
    let verdict = issues.verdict();
    let sorted = issues.sorted();
    Ok(report(
        run,
        verdict,
        sorted,
        ReportBody {
            items: item_entries,
            merkle,
            record: Some(record),
            signatures,
        },
    ))
}

/// What the transaction itself says beside the record: its witnesses, a
/// summary of its body, and every metadata label it carries.
///
/// This describes the transaction and decides nothing: a part that cannot be
/// read is left out of the report.
fn describe_transaction(slices: &TxSlices, network: CardanoNetwork) -> TxDescription {
    let metadata_labels = match &slices.aux_data {
        None => Some(Vec::new()),
        Some(aux) => unwrap_auxiliary_data(aux)
            .ok()
            .map(|unwrapped| unwrapped.labels),
    };
    TxDescription {
        tx_witnesses: decode_tx_witnesses(&slices.witness_set, &slices.tx_body).ok(),
        tx_summary: decode_tx_summary(&slices.tx_body, &slices.witness_set, network).ok(),
        metadata_labels,
    }
}
