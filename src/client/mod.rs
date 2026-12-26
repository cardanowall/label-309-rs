//! Gateway-agnostic HTTP client for the Label 309 service surface.
//!
//! The client targets any Label 309 gateway: the caller passes an explicit
//! `base_url` and an opaque bearer key. Every request passes the same checks
//! before it is sent as a call of the verifier does (only `http` and `https`,
//! and the deny list of [`crate::verifier::fetch`]), follows no redirect, and
//! reads an answer no further than a fixed size.
//!
//! The surface mirrors the TypeScript and Python SDKs:
//!
//! - [`Label309Client`]: construction (required `base_url` + optional
//!   opaque bearer) and the three namespaces.
//! - [`PoeNamespace`]: quote, multipart uploads, publish, publish-batch, the
//!   high-level [`publish_content`](PoeNamespace::publish_content) /
//!   `publish_prehashed` / `publish_sealed` / `publish_merkle` helpers, and the
//!   lifecycle event-stream surface ([`events`](PoeNamespace::events) /
//!   [`wait`](PoeNamespace::wait)).
//!
//! # What the client repeats, and what it never does
//!
//! A request that fails for a passing reason (a network fault, a reached time
//! limit, HTTP 408, 429 or 5xx) is sent again only where a second send cannot
//! cost anything: the requests of an upload a helper drives (a single-shot
//! upload, a chunk, a session status read, a session completion, an attempt
//! read). Those wait 250 ms, 500 ms, 1 s, then 2 s between tries, never less
//! than a valid `Retry-After`, up to [`DEFAULT_MAX_RETRIES`] retries. A quote,
//! a publish, a batch publish, the raw `uploads` call and the creation of an
//! upload session are sent exactly once; whether to send them again is the
//! caller's decision.
//!
//! The client never invents an `Idempotency-Key`. It sends one only where the
//! caller supplies it.
//!
//! Every request has a time limit ([`ClientTimeouts`]); a reached limit is
//! [`OutboundError::Timeout`](crate::verifier::fetch::OutboundError::Timeout).
//! A 2xx answer the client cannot use is a [`MalformedResponseError`], never
//! a value with holes in it.
//!
//! - [`RecordsNamespace`]: record list and fetch.
//! - [`AccountNamespace`]: account balance read.
//! - The RFC 7807 / RFC 9457 [`ProblemDetails`] parser and the full typed
//!   [`Label309HttpError`] catalogue, with an unknown-code fallback to
//!   [`HttpErrorKind::Other`].
//! - The off-host signing helpers ([`prepare_sig_structure`] / `assemble_*`),
//!   which reuse [`crate::cose`] and never see the integrator's private key.
//! - [`testing`]: preparing a seal from random bytes the caller supplies,
//!   for tests and vectors only.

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
mod retry;
pub mod sealed;
pub mod testing;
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
pub use http::{ClientError, ClientTimeouts, MalformedResponseError, NamespaceConfig};
pub use label309_client::{InvalidClientConfigError, Label309Client, Label309ClientConfig};
pub use off_host_sign::{
    assemble_cose_sign1, assemble_cose_sign1_hashed, build_to_sign, prepare_sig_structure,
    prepare_sig_structure_hashed, AssembledCoseSign1, OffHostSignError, PreparedSigStructure,
    PreparedSigStructureHashed,
};
pub use poe::PoeNamespace;
pub use publish::{
    price_after_storing, price_while_storing, publish_content, publish_merkle, publish_prehashed,
    FileToStore, PartialUploadError, PublishError, PublishHelperError, Signer, SignerError,
    StoredForPublish, StoringForPublish,
};
pub use records::RecordsNamespace;
pub use resumable::{
    abandon_session, upload_resumable, ResumableUploadError, ResumableUploadErrorKind,
    DEFAULT_RESUMABLE_CHUNK_BYTES, DEFAULT_RESUMABLE_THRESHOLD_BYTES,
};
pub use retry::{Clock, ThreadSleepClock, DEFAULT_MAX_RETRIES};
pub use sealed::{
    encode_passphrase_sealed_record, encode_sealed_record, passphrase_seal_prepare,
    passphrase_sealed_record, publish_passphrase_sealed, publish_sealed,
    quote_prepared_passphrase_seal, quote_prepared_seal, seal_prepare, sealed_record,
    submit_passphrase_sealed, submit_sealed, AnyPreparedSeal, PassphraseKdfParams,
    PassphraseSealPrepareInput, PreparedPassphraseItem, PreparedPassphraseSeal, PreparedSeal,
    PreparedSealItem, PreparedSealJsonError, PublishPassphraseSealedInput,
    QuotePreparedPassphraseSealInput, QuotePreparedSealInput, SealPrepareError, SealPrepareInput,
    SealPrepareItem, SealedSubmission, SealedUploadSession, SubmitPassphraseSealedInput,
    SubmitSealedError, SubmitSealedInput, UploadReceipt, UploadSessionCallback, UploadedCallback,
    UploadedCallbackError, PREPARED_PASSPHRASE_SEAL_JSON_VERSION, PREPARED_SEAL_JSON_VERSION,
};
pub use transport::{
    parse_retry_after, ClientResponse, ClientTransport, MultipartField, RequestBody,
    ReqwestClientTransport, ResponseHeaders, StreamOpenOptions, StreamingResponse,
    StreamingTransport, MAX_RETRY_AFTER_SECONDS,
};
pub use types::{
    AccountBalance, ConformanceProfile, MerkleLeaf, PoeItemResponse, PoeStatus, PublishBatchEntry,
    PublishBatchFailureEntry, PublishBatchFailureError, PublishBatchInput, PublishBatchResponse,
    PublishBatchResultEntry, PublishBatchSuccessEntry, PublishContentInput, PublishInput,
    PublishMerkleInput, PublishMerkleResponse, PublishPrehashedInput, PublishResponse,
    PublishSealedInput, QuoteBreakdown, QuoteInput, QuoteResponse, RecordResource,
    RecordsCountInput, RecordsCountResponse, RecordsListInput, RecordsListResponse,
    ResumableSource, ResumableUploadInput, ResumableUploadResult, SealedKemChoice,
    SupportedHashAlg, UploadAttemptStatus, UploadEntry, UploadError, UploadProgress,
    UploadSessionChunkAck, UploadSessionCreated, UploadSessionDeduplicated, UploadSessionStatus,
    UploadsInput, UploadsResponse,
};
