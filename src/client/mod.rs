//! Gateway-agnostic HTTP client for the Label 309 service surface.
//!
//! The client targets any Label 309 gateway: the caller passes an explicit
//! `base_url` and an opaque bearer key, and every request is built through the
//! verifier's single outbound egress
//! ([`crate::verifier::fetch`]) so the deny-host policy, the protocol/method
//! allowlist, the bounded response-body cap, and the audit trail all apply.
//!
//! The surface mirrors the TypeScript and Python SDKs:
//!
//! - [`Label309Client`] — construction (required `base_url` + optional
//!   opaque bearer) and the three namespaces.
//! - [`PoeNamespace`] — quote, multipart uploads, publish, publish-batch, the
//!   high-level [`publish_content`](PoeNamespace::publish_content) /
//!   `publish_prehashed` / `publish_sealed` / `publish_merkle` helpers, and the
//!   lifecycle event-stream surface ([`events`](PoeNamespace::events) /
//!   [`wait`](PoeNamespace::wait)).
//! - [`RecordsNamespace`] — record list and fetch.
//! - [`AccountNamespace`] — account balance read.
//! - The RFC 7807 / RFC 9457 [`ProblemDetails`] parser and the full typed
//!   [`Label309HttpError`] catalogue, with an unknown-code fallback to
//!   [`HttpErrorKind::Other`].
//! - The off-host signing helpers ([`prepare_sig_structure`] / `assemble_*`),
//!   which reuse [`crate::cose`] and never see the integrator's private key.

pub mod account;
pub mod errors;
pub mod events;
pub mod http;
pub mod label309_client;
pub mod off_host_sign;
pub mod poe;
pub mod publish;
pub mod records;
pub mod resumable;
pub mod sealed;
pub mod transport;
pub mod types;

pub use account::AccountNamespace;
pub use errors::{
    parse_http_error, HttpErrorKind, Label309HttpError, ParseHttpErrorArgs, ProblemDetails,
    ProblemErrorEntry,
};
pub use events::{
    PoeEventStream, PoeEventsError, PoeEventsOptions, PoeStatusSnapshot, PoeStreamEvent,
    PoeWaitError, PoeWaitInput, PoeWaitTarget, DEFAULT_EVENTS_BACKOFF,
};
pub use http::{ClientError, NamespaceConfig};
pub use label309_client::{InvalidClientConfigError, Label309Client, Label309ClientConfig};
pub use off_host_sign::{
    assemble_cose_sign1, assemble_cose_sign1_hashed, build_to_sign, prepare_sig_structure,
    prepare_sig_structure_hashed, AssembledCoseSign1, OffHostSignError, PreparedSigStructure,
    PreparedSigStructureHashed,
};
pub use poe::PoeNamespace;
pub use publish::{
    publish_content, publish_merkle, publish_prehashed, PartialUploadError, PublishError,
    PublishHelperError, Signer, SignerError,
};
pub use records::RecordsNamespace;
pub use resumable::{
    abandon_session, upload_resumable, ResumableUploadError, DEFAULT_RESUMABLE_CHUNK_BYTES,
    DEFAULT_RESUMABLE_THRESHOLD_BYTES,
};
pub use sealed::{
    encode_passphrase_sealed_record, encode_sealed_record, passphrase_seal_prepare,
    passphrase_seal_prepare_with_rng, passphrase_sealed_record, publish_passphrase_sealed,
    publish_sealed, quote_prepared_passphrase_seal, quote_prepared_seal, seal_prepare,
    seal_prepare_with_rng, sealed_record, submit_passphrase_sealed, submit_sealed,
    PassphraseKdfParams, PassphraseSealPrepareInput, PreparedPassphraseItem,
    PreparedPassphraseSeal, PreparedSeal, PreparedSealItem, PreparedSealJsonError,
    PublishPassphraseSealedInput, QuotePreparedPassphraseSealInput, QuotePreparedSealInput,
    SealPrepareError, SealPrepareInput, SealPrepareItem, SealedSubmission,
    SubmitPassphraseSealedInput, SubmitSealedError, SubmitSealedInput, UploadReceipt,
    PREPARED_SEAL_JSON_VERSION,
};
pub use transport::{
    ClientResponse, ClientTransport, MultipartField, RequestBody, ReqwestClientTransport,
    ResponseHeaders, StreamOpenOptions, StreamingResponse, StreamingTransport,
};
pub use types::{
    AccountBalance, ConformanceProfile, MerkleLeaf, PoeItemResponse, PoeStatus, PublishBatchEntry,
    PublishBatchFailureEntry, PublishBatchFailureError, PublishBatchInput, PublishBatchResponse,
    PublishBatchResultEntry, PublishBatchSuccessEntry, PublishContentInput, PublishInput,
    PublishMerkleInput, PublishMerkleResponse, PublishPrehashedInput, PublishResponse,
    PublishSealedInput, QuoteBreakdown, QuoteInput, QuoteResponse, RecordResource, RecordSignature,
    RecordsCountInput, RecordsCountResponse, RecordsListInput, RecordsListResponse,
    ResumableSource, ResumableUploadInput, ResumableUploadResult, SealedKemChoice,
    SupportedHashAlg, UploadAttemptStatus, UploadEntry, UploadError, UploadProgress,
    UploadSessionChunkAck, UploadSessionCreated, UploadSessionDeduplicated, UploadSessionStatus,
    UploadsInput, UploadsResponse,
};
