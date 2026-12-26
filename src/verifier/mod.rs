//! Public and recipient verifiers over Cardano transaction metadata.
//!
//! The verifier checks a Label 309 record drawn from the metadata of a
//! Cardano transaction without trusting the publisher, an operator or any
//! issuer server: it needs the transaction, a public blockchain explorer and,
//! for the content claims, a copy of the content.
//!
//! [`verify_tx`] resolves a transaction through the explorers and verifies
//! the record it carries; [`verify_resolved`] verifies a record body and
//! chain facts the caller already holds. Both return a [`VerifyReport`], or a
//! [`VerifyRunError`] when an argument is unusable, the caller gave the run
//! up or a callback of the caller failed.
//!
//! The verifier keeps none of the bytes it checks. [`download_content`] is
//! for the caller that wants them: it fetches the content of a claim into a
//! file or any other target, across gateways and broken connections, and
//! holds it against the hashes of the record or a judge of the caller.
//!
//! The parts of the pipeline are usable on their own:
//!
//! - [`fetch`]: the one way out to the network. A recording egress over a
//!   transport that hands out a stream: the protocol and deny-host checks,
//!   redirects, the ceilings on one body and on the whole run, the time
//!   limits, and a row of the audit trail for every request. It also holds
//!   the address guard for webhook targets a user names.
//! - [`input`]: the checks of what a caller passes in (the transaction hash,
//!   limits, gateways, explorers).
//! - [`resolve`]: a transaction from the explorers, bound to its hash.
//! - [`cbor_walker`], [`tx_body`], [`tx_record`], [`tx_witnesses`]: reading
//!   a transaction byte for byte, and the record body it carries.
//! - [`sources`]: where the bytes of a claim can be asked for, and asking
//!   one source.
//! - [`digests`], [`cid`], [`ipfs_path`]: digests taken while a body
//!   arrives, the bytes a CID names, and the path of an `ipfs://` URI.
//! - [`content`], [`items`], [`merkle`], [`decrypt`]: the walk over the
//!   copies of a claim, and the three kinds of claim.
//! - [`download`]: the bytes of a claim into storage of the caller.
//! - [`signatures`], [`profile`], [`issues`], [`serialize`]: record
//!   signatures, the profile ladder, the issue list and the JSON form of a
//!   report.

pub mod cbor_walker;
pub mod cid;
pub mod content;
pub mod decrypt;
pub mod digests;
pub mod download;
pub mod fetch;
pub mod input;
pub mod ipfs_path;
pub mod issues;
pub mod items;
pub mod merkle;
pub mod profile;
pub mod resolve;
pub mod serialize;
pub mod signatures;
pub mod sources;
pub mod tx_body;
pub mod tx_record;
pub mod tx_witnesses;
pub mod types;
pub mod verify;

pub use crate::poe_standard::{parse_cid, ParsedCid};
pub use cbor_walker::{
    bind_transaction, bind_transaction_bytes, extract_auxiliary_data_hash,
    extract_label_309_metadata, reassemble_label_309_value, slice_tx, unwrap_auxiliary_data,
    BoundTransaction, CarriageError, TxBindingError, TxSlices, UnwrappedAux,
};
pub use cid::{
    bytes_are_at, content_address_of, verify_ipfs_cid_binding, CidBindingOutcome, ContentAddress,
    ContentAddressAlg,
};
pub use content::{
    limit_message, walk_claim, Claim, ClaimContext, ClaimOutcome, ClaimWalk, Judge, Judgement,
    RunStopped,
};
pub use decrypt::{decrypt_item, ItemDecryptionResult};
pub use digests::{digests_are_at, digests_match_hashes, digests_of, AsDigests, InMemory, Taking};
pub use download::{
    download_content, DownloadContentOptions, DownloadError, DownloadExpected, DownloadFailure,
    DownloadFailureReason, DownloadJudge, DownloadLimit, DownloadOutcome, DownloadProgress,
    DownloadResult, DownloadTarget, OnDownloadProgress,
};
pub use input::{
    blockfrost_url, check_explorers, check_gateways, check_limits, check_tx_hash, koios_url,
    Explorer, ExplorerSettings, Gateways, VerifierInputError, ARWEAVE_GATEWAY_DEFAULTS,
};
pub use ipfs_path::ipfs_request_path;
pub use issues::{default_issue_class, IssueClass, IssueSink};
pub use items::check_item_content;
pub use merkle::{check_merkle_commit, MerkleCommitOutcome};
pub use profile::{detect_conformance_profile, out_of_profile_issues, profile_at_least};
pub use resolve::{
    resolve_cardano_tx, resolve_through_egress, ResolveCardanoTxInput, ResolveFailure,
    ResolveOutcome, ResolvedTx,
};
pub use serialize::{record_value_to_json, verify_report_to_dict};
pub use signatures::{report_signature_checks, verify_record_signatures};
pub use sources::{
    ask_source, plan_sources, refuse_denied_requests, AskOptions, DeclinedUri, DeniedRequest,
    Source, SourcePlan, SourceProgress, SourceRequest,
};
pub use tx_body::{
    is_on_network, network_of_tx_body, other_network_message, slot_is_within_validity_interval,
    BodyNetwork,
};
pub use tx_record::{record_body_carried_by, CarriedRecordBody};
pub use tx_witnesses::{decode_tx_summary, decode_tx_witnesses};
pub use types::{
    compare_verifier_issues, CallbackError, CardanoNetwork, ChainFactSource, ContentCheck,
    Decryption, DecryptionOutcome, ExplorerProvider, ItemReportEntry, MerkleReportEntry,
    OnPlaintext, OnProgress, Profile, ProgressClaim, SigFailureReason, SignatureCheck, SignerType,
    TxDescription, Verdict, VerifierIssue, VerifyProgress, VerifyReport, VerifyResolvedInput,
    VerifyRunError, VerifyTxInput, VerifyTxOutput, VerifyTxSummary, VerifyTxWitness,
    CONFIRMATION_DEPTH_THRESHOLD_DEFAULT, DEFAULT_PROFILE,
};
pub use verify::{verify_resolved, verify_tx};
