//! Label 309 Inclusion Certificate: a self-contained proof of inclusion, and
//! the two steps that check one.
//!
//! An inclusion certificate states that one or more content hashes were
//! committed as leaves of an RFC 9162 (Certificate Transparency) SHA-256 Merkle
//! tree whose root was published on Cardano under metadata label 309. Each item
//! embeds its full sibling path. The timestamp authority is the Cardano
//! transaction's block time, asserted by the public blockchain, not by any key
//! the issuer holds.
//!
//! A certificate makes two claims, and each has its own check:
//!
//! - *Inclusion*: every leaf sits at its index of a tree with the root the
//!   file names. [`verify_inclusion_certificate`] settles it from the file
//!   alone, with no network call, forever.
//! - *Anchoring*: that root is in the label 309 record of the transaction the
//!   file names, with the same tree size, on the network and at the block time
//!   the file states. [`confirm_inclusion_certificate`] settles it by reading
//!   the transaction from chain explorers the caller chooses. Until it has
//!   run, the anchor is only the file's word.
//!
//! ```
//! use cardanowall::certificate::{
//!     verify_inclusion_certificate, InclusionCertificateRejectionReason,
//! };
//!
//! // Any JSON value gets an answer: a file that is not a certificate is
//! // told apart from a certificate whose proofs fail.
//! let not_a_certificate = serde_json::json!({ "format": "something-else" });
//! let result = verify_inclusion_certificate(&not_a_certificate);
//! assert!(!result.ok);
//! let rejection = result.rejection.expect("why the value is no certificate");
//! assert_eq!(
//!     rejection.reason,
//!     InclusionCertificateRejectionReason::UnsupportedFormat
//! );
//! ```
//!
//! ```no_run
//! use cardanowall::certificate::{
//!     confirm_inclusion_certificate, ConfirmInclusionCertificateOptions,
//!     InclusionCertificateConfirmState,
//! };
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let file: serde_json::Value = serde_json::from_str(&std::fs::read_to_string("proof.json")?)?;
//!
//! // The explorers of mainnet, unless the options say otherwise.
//! let options = ConfirmInclusionCertificateOptions::default();
//! let confirmation = confirm_inclusion_certificate(&file, &options)?;
//! match (confirmation.state, &confirmation.chain) {
//!     (InclusionCertificateConfirmState::Confirmed, Some(chain)) => {
//!         // Read from the chain in this run, not from the file.
//!         println!("block time {}, {} blocks deep", chain.block_time, chain.confirmation_depth);
//!     }
//!     (state, _) => eprintln!("{state:?}: {:?}", confirmation.reason),
//! }
//! # Ok(())
//! # }
//! ```
//!
//! Surface:
//!
//! - [`read_inclusion_certificate`]: any JSON value to a typed certificate, or
//!   the first defect and where it is.
//! - [`verify_inclusion_certificate`]: the reader plus the recomputation of
//!   every item; a verdict per item with the reason of a failure.
//! - [`confirm_inclusion_certificate`]: the math plus the anchor on chain;
//!   `confirmed`, `rejected` or `unconfirmed`, with the reason and the chain
//!   facts the run read.
//! - [`build_inclusion_certificate`]: compute and self-verify per-target
//!   proofs and emit the certificate; what it emits, the reader accepts.
//! - [`encode_cose_inclusion_proof`] / [`encode_ietf_inclusion_proof`]: the
//!   per-item COSE / RFC 9162 aligned CBOR proof, and the bare IETF
//!   inclusion-proof byte string on its own. Both recompute the item first.
//! - the format / claim / verification string constants, emitted verbatim.
//!
//! Every byte and every verdict here is reproduced by the TypeScript
//! (`@cardanowall/sdk-ts`) and Python (`cardanowall-sdk`) certificate twins and
//! is pinned against the shared cross-implementation test vectors.

mod anchor;
mod build;
mod confirm;
mod constants;
mod cose;
mod field_rules;
mod read;
mod types;
mod verify;

pub use build::{build_inclusion_certificate, BuildCertificateError};
pub use confirm::{confirm_inclusion_certificate, ConfirmInclusionCertificateOptions};
pub use constants::{
    CERTIFICATE_CLAIM, CERTIFICATE_INDEPENDENT_TOOLS, CERTIFICATE_TIME_ASSERTED_BY,
    CERTIFICATE_TREE_ALG, CERTIFICATE_VERIFICATION_METHOD, INCLUSION_CERTIFICATE_FORMAT_V1,
    METADATA_LABEL_309, VDS_RFC9162_SHA256,
};
pub use cose::{encode_cose_inclusion_proof, encode_ietf_inclusion_proof, CoseInclusionProofError};
pub use read::read_inclusion_certificate;
pub use types::{
    CertificateAnchor, CertificateMerkle, CertificateTarget, InclusionCertificateAnchor,
    InclusionCertificateChain, InclusionCertificateConfirmReason,
    InclusionCertificateConfirmResult, InclusionCertificateConfirmState, InclusionCertificateItem,
    InclusionCertificateItemReason, InclusionCertificateItemVerdict, InclusionCertificateMerkle,
    InclusionCertificateRejection, InclusionCertificateRejectionReason, InclusionCertificateV1,
    InclusionCertificateVerification, InclusionCertificateVerifyResult,
};
pub use verify::verify_inclusion_certificate;
