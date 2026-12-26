//! Type surface for the Label 309 Inclusion Certificate.
//!
//! An inclusion certificate is a downloadable, self-contained, standalone-
//! verifiable proof that one or more content hashes were committed as leaves of
//! an RFC 9162 (Certificate Transparency) SHA-256 Merkle tree whose root was
//! published on Cardano under metadata label 309. Each item embeds its full
//! sibling path, so the inclusion math re-verifies forever from the file alone.
//!
//! Three kinds of value live here:
//!
//! - the *input* shapes ([`CertificateAnchor`], [`CertificateMerkle`],
//!   [`CertificateTarget`]) the builder consumes, with raw byte values;
//! - the certificate *file* ([`InclusionCertificateV1`] and friends), with hex
//!   string values and the member names of the file, exactly as it sits on
//!   disk: what the builder emits and what the reader hands back; and
//! - the *answers*: the result of recomputing a file's math, and the result
//!   of confirming its anchor on chain.

use serde::Serialize;

use crate::poe_standard::PathSegment;
use crate::verifier::fetch::HttpCallRecord;
use crate::verifier::types::{CardanoNetwork, ChainFactSource};

/// Length in bytes of every leaf digest and the Merkle root (SHA-256).
pub(crate) const DIGEST_LENGTH: usize = 32;

/// The blockchain anchor: the Cardano transaction whose Label 309 record carries
/// the Merkle root.
///
/// Every time/height/slot value here is asserted by the public blockchain (via
/// explorers), never cryptographically bound by the certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateAnchor {
    /// The anchoring chain: `"cardano"`.
    pub chain: String,
    /// Cardano network name, e.g. `"mainnet"` or `"preprod"`.
    pub network: String,
    /// Transaction hash, 64 lowercase hex characters.
    pub tx_hash: String,
    /// The Cardano metadata label: `309`.
    pub metadata_label: u64,
    /// Block time in POSIX seconds, as asserted by the explorer.
    pub block_time: u64,
    /// Optional block height, explorer-asserted.
    pub block_height: Option<u64>,
    /// Optional slot number, explorer-asserted.
    pub slot: Option<u64>,
    /// Confirmation count snapshot at generation; informational, not a claim.
    pub confirmations_at_generation: Option<u64>,
    /// Links the producer chose. They are the producer's word, so they are
    /// never the place to confirm the anchor: that is an explorer the
    /// verifier picks.
    pub explorer_urls: Option<Vec<String>>,
}

/// The Merkle commitment the certificate proves inclusion against.
///
/// `root` is the raw 32-byte tree head; `tree_size` is the on-chain
/// `leaf_count`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateMerkle {
    /// Tree algorithm identifier; only `"rfc9162-sha256"` is supported.
    pub tree_alg: String,
    /// The raw 32-byte tree root.
    pub root: [u8; DIGEST_LENGTH],
    /// Number of leaves in the tree (the on-chain `leaf_count`).
    pub tree_size: usize,
    /// Optional `ar://` source reference for the off-chain leaves-list.
    pub leaves_list_uri: Option<String>,
    /// Optional convenience HTTPS mirror of the leaves-list.
    pub leaves_list_url: Option<String>,
}

/// One target the caller wants proven: a committed content hash (a leaf) plus an
/// optional human label and the algorithm used to hash a file into the leaf.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateTarget {
    /// The 32-byte content hash that was committed as a leaf.
    pub leaf: [u8; DIGEST_LENGTH],
    /// How a file is hashed to reproduce `leaf` (e.g. `"sha2-256"`).
    pub leaf_alg: Option<String>,
    /// Optional user note / filename.
    pub label: Option<String>,
    /// Which leaf of the list is meant, counted from 0. Two files with the same
    /// content are two leaves with one hash; without an index the first of them
    /// is certified. A target whose `leaf` is not what the list holds there is
    /// reported as not found.
    pub index: Option<usize>,
}

/// The anchor block of the certificate file.
///
/// A member the file does not carry is `None` and is left out of the
/// serialised JSON.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InclusionCertificateAnchor {
    /// The anchoring chain: `"cardano"`.
    pub chain: String,
    /// The Cardano network name.
    pub network: String,
    /// The anchoring transaction hash, 64 lowercase hex characters.
    pub tx_hash: String,
    /// The Cardano metadata label: `309`.
    pub metadata_label: u64,
    /// POSIX seconds, `0 ..= 253402300799` (the years 1970 to 9999).
    pub block_time: u64,
    /// The `YYYY-MM-DDTHH:MM:SS.000Z` rendering of `block_time`.
    pub block_time_iso: String,
    /// Optional block height, `0 ..= 2^53 - 1`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block_height: Option<u64>,
    /// Optional slot number, `0 ..= 2^53 - 1`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub slot: Option<u64>,
    /// Optional confirmation snapshot, `0 ..= 2^53 - 1`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub confirmations_at_generation: Option<u64>,
    /// Optional links the producer chose.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub explorer_urls: Option<Vec<String>>,
}

/// The Merkle block of the certificate file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InclusionCertificateMerkle {
    /// The tree algorithm identifier: `"rfc9162-sha256"`.
    pub tree_alg: String,
    /// Hex of the raw 32-byte root; the builder emits lowercase.
    pub root: String,
    /// Number of leaves in the tree, `1 ..= 2^32 - 1`.
    pub tree_size: usize,
    /// Optional `ar://` source reference for the leaves-list.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub leaves_list_uri: Option<String>,
    /// Optional convenience HTTPS mirror of the leaves-list.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub leaves_list_url: Option<String>,
}

/// One certificate item: a leaf, its position, and the sibling path that
/// recomputes the root.
///
/// `verified` and `error` are the producer's own account of the item; a
/// verifier never reads them as a verdict and recomputes the proof instead. A
/// target absent from the tree is still emitted, with `verified: false`, an
/// empty `proof` and an explanatory `error`.
///
/// Fields are declared in the normative key order so the serialised JSON is
/// stable across the parity twins: `leaf`, `leaf_alg?`, `index`, `proof`,
/// `verified`, `label?`, `error?`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InclusionCertificateItem {
    /// Hex of the committed content hash; the builder emits lowercase.
    pub leaf: String,
    /// Optional algorithm used to hash a file into `leaf`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub leaf_alg: Option<String>,
    /// The leaf's position in the tree. A producer writes `-1` for a target
    /// it did not find.
    pub index: i64,
    /// Sibling hashes, leaf to root, as hex; empty for a single-leaf tree.
    pub proof: Vec<String>,
    /// The producer's verdict at generation; never trusted on re-verification.
    pub verified: bool,
    /// Optional user note / filename.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// The producer's reason for an item it could not prove.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Human/machine-readable statement of how to check the certificate. A file
/// need not carry any of its members.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InclusionCertificateVerification {
    /// The verification method, recorded verbatim.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    /// The independent tools that re-verify the certificate without the issuer.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub independent_tools: Option<Vec<String>>,
    /// Whether validating the claim requires trusting the issuing service;
    /// the builder emits `false`: the proof recomputes from public data.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requires_issuer_trust: Option<bool>,
    /// Who asserts the certificate's time value (the chain).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub time_asserted_by: Option<String>,
}

/// The Label 309 inclusion certificate, JSON form.
///
/// It serialises to the certificate file. Reading a file is not
/// deserialising it: [`read_inclusion_certificate`](super::read_inclusion_certificate)
/// holds the rules of the format, and is the one way from a JSON value to
/// this type.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InclusionCertificateV1 {
    /// The format literal (`label-309-inclusion-certificate-v1`).
    pub format: String,
    /// Generation timestamp; informational only, never trusted by a verifier.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub generated_at: Option<String>,
    /// The blockchain anchor block.
    pub anchor: InclusionCertificateAnchor,
    /// The Merkle commitment block.
    pub merkle: InclusionCertificateMerkle,
    /// At least one item.
    pub items: Vec<InclusionCertificateItem>,
    /// The plain-language claim.
    pub claim: String,
    /// The verification block.
    pub verification: InclusionCertificateVerification,
}

/// Why a value is not a certificate this version reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InclusionCertificateRejectionReason {
    /// The value is not a JSON object. (A block inside the certificate that
    /// is not one is an [`InvalidField`](Self::InvalidField).)
    NotAnObject,
    /// A member the format requires is absent or `null`.
    MissingField,
    /// A member holds a value of the wrong type or outside its range.
    InvalidField,
    /// `format` is text, and not the format this version reads.
    UnsupportedFormat,
    /// `merkle.tree_alg` is text, and not `rfc9162-sha256`.
    UnsupportedTreeAlg,
    /// `anchor.chain` is not `cardano`, or `anchor.metadata_label` is not 309.
    UnsupportedAnchor,
    /// `items` is an empty list.
    NoItems,
}

impl InclusionCertificateRejectionReason {
    /// The stable token of the reason, identical across the SDKs.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotAnObject => "NOT_AN_OBJECT",
            Self::MissingField => "MISSING_FIELD",
            Self::InvalidField => "INVALID_FIELD",
            Self::UnsupportedFormat => "UNSUPPORTED_FORMAT",
            Self::UnsupportedTreeAlg => "UNSUPPORTED_TREE_ALG",
            Self::UnsupportedAnchor => "UNSUPPORTED_ANCHOR",
            Self::NoItems => "NO_ITEMS",
        }
    }
}

/// The first defect of a value that is not a readable certificate. `path`
/// leads from the certificate to the field: a key is a member name, an index
/// an array position, and the empty path is the certificate itself.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("not an inclusion certificate: {} at {}", .reason.as_str(), shown_path(.path))]
pub struct InclusionCertificateRejection {
    /// What is wrong.
    pub reason: InclusionCertificateRejectionReason,
    /// Where.
    pub path: Vec<PathSegment>,
}

fn shown_path(path: &[PathSegment]) -> String {
    if path.is_empty() {
        return "the certificate itself".to_string();
    }
    path.iter()
        .map(|segment| match segment {
            PathSegment::Key(name) => name.clone(),
            PathSegment::Index(index) => index.to_string(),
        })
        .collect::<Vec<_>>()
        .join(".")
}

/// Why an item does not prove inclusion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InclusionCertificateItemReason {
    /// `index` is not a position of a tree of `tree_size` leaves.
    IndexOutOfRange,
    /// `leaf` is not 32 bytes of hex.
    InvalidLeaf,
    /// A `proof` entry is not 32 bytes of hex.
    InvalidProof,
    /// The proof folds to another root than `merkle.root`.
    RootMismatch,
    /// The producer itself recorded the target as absent (`verified: false`,
    /// an `error`, an empty `proof`) and the recomputation agrees that
    /// nothing is proven.
    NotInTree,
}

impl InclusionCertificateItemReason {
    /// The stable token of the reason, identical across the SDKs.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::IndexOutOfRange => "INDEX_OUT_OF_RANGE",
            Self::InvalidLeaf => "INVALID_LEAF",
            Self::InvalidProof => "INVALID_PROOF",
            Self::RootMismatch => "ROOT_MISMATCH",
            Self::NotInTree => "NOT_IN_TREE",
        }
    }
}

/// The recomputed verdict of one item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InclusionCertificateItemVerdict {
    /// The item's `index`, as the certificate carries it.
    pub index: i64,
    /// The item's `leaf` text exactly as the certificate carries it.
    pub leaf: String,
    /// Whether the item's proof folds to `merkle.root`.
    pub verified: bool,
    /// Present exactly when `verified` is false.
    pub reason: Option<InclusionCertificateItemReason>,
}

/// Result of [`verify_inclusion_certificate`](super::verify_inclusion_certificate).
///
/// A value that is not a readable certificate has `rejection`, no items and no
/// anchor. A readable one has a verdict per item, in file order, and `ok` is
/// true only when every item recomputes to `merkle.root`.
///
/// `ok` speaks about the file's arithmetic alone. Whether `merkle.root` is on
/// chain in the transaction the file names, and when, is `anchor_claim`: the
/// file's own word until
/// [`confirm_inclusion_certificate`](super::confirm_inclusion_certificate)
/// has checked it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InclusionCertificateVerifyResult {
    /// `true` only when every item verified.
    pub ok: bool,
    /// The per-item verdicts, in certificate order.
    pub items: Vec<InclusionCertificateItemVerdict>,
    /// The anchor as the file states it. `None` when the file could not be
    /// read.
    pub anchor_claim: Option<CertificateAnchor>,
    /// Why the value is not a certificate, when it is not one.
    pub rejection: Option<InclusionCertificateRejection>,
}

/// What a confirmation came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InclusionCertificateConfirmState {
    /// The file is wrong. Its math fails, or the chain contradicts it.
    Rejected,
    /// The file may be right, but this run could not establish it.
    Unconfirmed,
    /// The math holds and the chain carries the root the file names, in the
    /// transaction, tree size, block time and network the file names.
    Confirmed,
}

impl InclusionCertificateConfirmState {
    /// The stable token of the state, identical across the SDKs.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Rejected => "rejected",
            Self::Unconfirmed => "unconfirmed",
            Self::Confirmed => "confirmed",
        }
    }
}

/// Why a certificate with sound math is not confirmed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InclusionCertificateConfirmReason {
    /// Rejected: the transaction is on another network than `anchor.network`.
    NetworkMismatch,
    /// Rejected: the transaction carries no label 309 metadata.
    MetadataNotFound,
    /// Rejected: its label 309 metadata is not a valid record.
    RecordInvalid,
    /// Rejected: no `merkle[]` commitment of the record has this root.
    RootNotInRecord,
    /// Rejected: the root is committed, with another `leaf_count`.
    TreeSizeMismatch,
    /// Rejected: the block time is not `anchor.block_time`.
    BlockTimeMismatch,
    /// Unconfirmed: no configured explorer knows the transaction.
    TxNotFound,
    /// Unconfirmed: no configured explorer gave a usable answer.
    ProviderUnavailable,
    /// Unconfirmed: an explorer served bytes of another transaction.
    TxIntegrityMismatch,
    /// Unconfirmed: the transaction is not deep enough yet.
    InsufficientConfirmations,
}

impl InclusionCertificateConfirmReason {
    /// The stable token of the reason, identical across the SDKs.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NetworkMismatch => "NETWORK_MISMATCH",
            Self::MetadataNotFound => "METADATA_NOT_FOUND",
            Self::RecordInvalid => "RECORD_INVALID",
            Self::RootNotInRecord => "ROOT_NOT_IN_RECORD",
            Self::TreeSizeMismatch => "TREE_SIZE_MISMATCH",
            Self::BlockTimeMismatch => "BLOCK_TIME_MISMATCH",
            Self::TxNotFound => "TX_NOT_FOUND",
            Self::ProviderUnavailable => "PROVIDER_UNAVAILABLE",
            Self::TxIntegrityMismatch => "TX_INTEGRITY_MISMATCH",
            Self::InsufficientConfirmations => "INSUFFICIENT_CONFIRMATIONS",
        }
    }
}

/// What the chain says about the anchor. Every value is read from the chain in
/// this run; none is copied from the file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InclusionCertificateChain {
    /// The transaction, in lower case.
    pub tx_hash: String,
    /// The network the run read the transaction from.
    pub network: CardanoNetwork,
    /// Position in the record's `merkle[]` of the commitment the file proves
    /// against.
    pub merkle_index: usize,
    /// POSIX seconds UTC: the time T in "existed on or before T".
    pub block_time: u64,
    /// The slot of the including block.
    pub block_slot: u64,
    /// Depth in blocks, the smallest any agreeing explorer states; the tip
    /// block has depth 1.
    pub confirmation_depth: u64,
    /// Every explorer that served these facts, in the order asked, and what
    /// each said.
    pub sources: Vec<ChainFactSource>,
}

/// Result of [`confirm_inclusion_certificate`](super::confirm_inclusion_certificate).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InclusionCertificateConfirmResult {
    /// What the confirmation came to.
    pub state: InclusionCertificateConfirmState,
    /// The file's own arithmetic, as
    /// [`verify_inclusion_certificate`](super::verify_inclusion_certificate)
    /// reports it.
    pub math: InclusionCertificateVerifyResult,
    /// `None` when confirmed, and when the math alone rejected the file.
    pub reason: Option<InclusionCertificateConfirmReason>,
    /// Present once the commitment the file proves against was found in the
    /// record.
    pub chain: Option<InclusionCertificateChain>,
    /// Every network call of the run.
    pub audit_trail: Vec<HttpCallRecord>,
}
