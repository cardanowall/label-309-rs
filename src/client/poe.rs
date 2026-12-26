//! The `client.poe.*` namespace: the mutating `/poe/*` surface.
//!
//! Paths below are relative to the configured `base_url`, which carries the
//! gateway's version segment (e.g. `https://host/api/vN`).
//!
//! Low-level wrappers:
//!
//! - `POST /poe/quote` — lock a USD price for a publish.
//! - `POST /poe/uploads` — multipart binary upload to a storage backend.
//! - `POST /poe/publish` — submit one finalised record.
//! - `POST /poe/publish-batch` — submit 1..50 finalised records.
//!
//! Each of the four is one request, sent once. The client never repeats them
//! on its own: only the caller knows whether a second quote or a second
//! publish is wanted. The helpers below repeat what is safe to repeat (see
//! [`upload_resumable`](PoeNamespace::upload_resumable)).
//!
//! Plus the high-level helpers ([`publish_content`](PoeNamespace::publish_content)
//! and siblings) that compose hashing, sealing, Merkle commitment, optional
//! signing, uploads, and publish into a single call.

use crate::client::events::{
    wait_for_poe, PoeEventStream, PoeEventsError, PoeEventsOptions, PoeStatusSnapshot,
    PoeWaitError, PoeWaitInput,
};
use crate::client::http::{decode, ClientError, NamespaceConfig};
use crate::client::publish::{
    post_publish, post_quote, publish_content, publish_merkle, publish_prehashed,
    PublishHelperError,
};
use crate::client::resumable::{
    abandon_session, post_uploads, upload_resumable, ResumableUploadError, UploadFile,
    UPLOADS_ENDPOINT,
};
use crate::client::sealed::{
    publish_passphrase_sealed, publish_sealed, quote_prepared_passphrase_seal, quote_prepared_seal,
    submit_passphrase_sealed, submit_sealed, PublishPassphraseSealedInput,
    QuotePreparedPassphraseSealInput, QuotePreparedSealInput, SealedSubmission,
    SubmitPassphraseSealedInput, SubmitSealedError, SubmitSealedInput,
};
use crate::client::types::{
    PublishBatchInput, PublishBatchResponse, PublishContentInput, PublishInput, PublishMerkleInput,
    PublishMerkleResponse, PublishPrehashedInput, PublishResponse, PublishSealedInput, QuoteInput,
    QuoteResponse, ResumableUploadInput, ResumableUploadResult, UploadsInput, UploadsResponse,
};

const PUBLISH_BATCH_ENDPOINT: &str = "/poe/publish-batch";

/// The `client.poe.*` namespace.
#[derive(Debug)]
pub struct PoeNamespace<'t> {
    config: NamespaceConfig<'t>,
}

impl<'t> PoeNamespace<'t> {
    /// Construct the namespace over a resolved config.
    #[must_use]
    pub fn new(config: NamespaceConfig<'t>) -> Self {
        Self { config }
    }

    /// Request an opaque price lock for an upcoming `/publish` call.
    ///
    /// The gateway prices the described publish from the supplied byte counts,
    /// records the lock, and returns a sealed price token: `quote_id`, the total
    /// `amount` in `currency`, and an `expires_at`. The gateway's pricing
    /// internals are deliberately NOT part of the response. Pass the returned
    /// `quote_id` to a publish call.
    ///
    /// # Errors
    ///
    /// Returns a typed [`ClientError`] on any non-2xx response (e.g.
    /// [`HttpErrorKind::ServiceUnavailable`](crate::client::HttpErrorKind::ServiceUnavailable)
    /// when the gateway cannot price the quote).
    pub fn quote(&self, input: &QuoteInput) -> Result<QuoteResponse, ClientError> {
        post_quote(&self.config, input)
    }

    /// Upload 1..32 binary files to a storage backend.
    ///
    /// Returns one entry per file, each one of three kinds: stored (the URI
    /// and content hash), refused (a per-file error), or accepted (the same
    /// bytes are already being stored, and the entry names the attempt that
    /// will have the outcome). The entries are returned as the gateway sent
    /// them; nothing is retried, followed or raised for a single file. To get
    /// a URI in one call, use [`upload_resumable`](Self::upload_resumable).
    ///
    /// Storage is charged when the bytes are stored, not at publish.
    ///
    /// # Errors
    ///
    /// Returns a typed [`ClientError`] on an HTTP-level failure (auth, rate
    /// limit, malformed request), and [`ClientError::Malformed`] on a 2xx whose
    /// body is not a list of such entries.
    pub fn uploads(&self, input: &UploadsInput) -> Result<UploadsResponse, ClientError> {
        let files: Vec<UploadFile<'_>> = input
            .data
            .iter()
            .map(|bytes| UploadFile {
                bytes,
                content_type: "application/octet-stream",
            })
            .collect();
        let response = post_uploads(
            &self.config,
            &input.target,
            &files,
            input.idempotency_key.as_deref(),
        )?;
        decode(&response, UPLOADS_ENDPOINT)
    }

    /// Upload one blob, automatically choosing the single-shot or resumable
    /// (chunked) path by size.
    ///
    /// A source at or below the threshold (default 48 MiB) goes out as one
    /// single-shot `POST /poe/uploads`. A larger source
    /// runs the content-addressed session flow: it declares the whole-file
    /// SHA-256 + size up front (unlocking dedup + affordability before any bytes
    /// flow), `PUT`s each chunk under its own integrity digest, and `complete`s
    /// the session, which assembles the file and hands it into the gateway's
    /// normal storage pipeline. The whole-file hash is streamed, so a multi-GB
    /// source is never buffered in memory.
    ///
    /// Every request of the upload except the session create is sent again
    /// after a transient failure (a network fault, a reached time limit, HTTP
    /// 408, 429 or 5xx), up to [`ResumableUploadInput::max_retries`] times with
    /// a growing pause. A single-shot answer of "already being stored" is
    /// followed to its outcome, so the result always carries a URI.
    ///
    /// An upload that stops for a reason other than a cancel or a refusal
    /// leaves its session on the gateway and returns
    /// [`ResumableUploadErrorKind::Interrupted`](crate::client::ResumableUploadErrorKind::Interrupted)
    /// naming it. Resume by passing that id in
    /// [`ResumableUploadInput::resume_session_id`] with the same source: the
    /// helper fetches the session, sends only the chunks the server is still
    /// missing, and completes. A source of another size is refused before
    /// anything is sent.
    ///
    /// A caller that knows the SHA-256 of the source passes it as
    /// [`ResumableUploadInput::expected_sha256`]. A fresh upload compares it
    /// with the bytes it is about to send, before the first request; a resume
    /// compares it with the digest the session was opened for, without
    /// reading the source again. On a mismatch no content is sent, no session
    /// is opened, and nothing is stored or charged.
    ///
    /// The threshold and the client's intended chunk size are both options
    /// defaulting to 48 MiB (comfortably under the ~100 MB body cap a CDN/proxy
    /// commonly imposes); the server's authoritative `max_chunk_bytes` from the
    /// create response always clamps the effective chunk size down when it is
    /// tighter. Chunks are sent sequentially.
    ///
    /// # Errors
    ///
    /// Returns [`ResumableUploadError`]: what went wrong
    /// ([`ResumableUploadErrorKind`](crate::client::ResumableUploadErrorKind)),
    /// and the session and attempt the upload had reached.
    pub fn upload_resumable(
        &self,
        input: &ResumableUploadInput,
    ) -> Result<ResumableUploadResult, ResumableUploadError> {
        upload_resumable(&self.config, input)
    }

    /// Abandon a resumable-upload session (`DELETE /poe/uploads/sessions/{sid}`).
    ///
    /// Idempotent: a session that is already gone or expired (`404`/`410`) is
    /// treated as successfully abandoned. Use this to discard an interrupted
    /// session that will not be resumed, or to send the delete again when
    /// [`ResumableUploadError::abandon_error`] reports that
    /// [`upload_resumable`](Self::upload_resumable) could not delete a session
    /// itself.
    ///
    /// # Errors
    ///
    /// Returns a typed [`ClientError`] on any non-2xx response other than
    /// `404`/`410`.
    pub fn abandon_upload_session(&self, session_id: &str) -> Result<(), ClientError> {
        abandon_session(&self.config, session_id)
    }

    /// Submit one finalised canonical-CBOR record.
    ///
    /// Returns 202 (`dedup_hit: false`) on freshly enqueued records, or 200
    /// (`dedup_hit: true`) when the same record bytes were previously submitted
    /// by this account.
    ///
    /// The record goes out as given. To publish a signed record, put the
    /// signature into the record's `sigs` before encoding it (the publish
    /// helpers and [`assemble_cose_sign1`](crate::client::assemble_cose_sign1)
    /// do that).
    ///
    /// # Errors
    ///
    /// Returns a typed [`ClientError`] on any non-2xx response,
    /// [`ClientError::Malformed`] on a 2xx without an id and a status, and
    /// [`ClientError::PoeFailed`] when the gateway answers with a record that
    /// failed for good (the same bytes were published before and did not make
    /// it; nothing new was submitted).
    pub fn publish(&self, input: &PublishInput) -> Result<PublishResponse, ClientError> {
        post_publish(
            &self.config,
            &input.record,
            &input.quote_id,
            input.idempotency_key.as_deref(),
        )
    }

    /// Submit 1..50 finalised records as independent transactions.
    ///
    /// Each entry carries its own `quote_id`. Returns 200 with `results[]` —
    /// per-record errors land alongside successes without rolling back, and
    /// each success keeps its own status, a failed one included.
    ///
    /// # Errors
    ///
    /// Returns a typed [`ClientError`] on any non-2xx response (e.g.
    /// [`HttpErrorKind::BatchEmpty`](crate::client::HttpErrorKind::BatchEmpty) /
    /// [`HttpErrorKind::BatchTooLarge`](crate::client::HttpErrorKind::BatchTooLarge)),
    /// and [`ClientError::Malformed`] on a 2xx without a `results` list.
    pub fn publish_batch(
        &self,
        input: &PublishBatchInput,
    ) -> Result<PublishBatchResponse, ClientError> {
        let records: Vec<serde_json::Value> = input
            .records
            .iter()
            .map(|entry| {
                serde_json::json!({
                    "record": hex::encode(&entry.record),
                    "quote_id": entry.quote_id,
                })
            })
            .collect();
        let response = self.config.post_json(
            PUBLISH_BATCH_ENDPOINT,
            &serde_json::json!({ "records": records }),
            input.idempotency_key.as_deref(),
        )?;
        decode(&response, PUBLISH_BATCH_ENDPOINT)
    }

    /// High-level hash-only publish: hash the content, build a single-item
    /// record, optionally sign, and submit. No storage round-trip.
    ///
    /// # Errors
    ///
    /// Returns [`PublishHelperError`] on validation, signer, or HTTP failure.
    pub fn publish_content(
        &self,
        input: &PublishContentInput<'_>,
    ) -> Result<PublishResponse, PublishHelperError> {
        publish_content(&self.config, input)
    }

    /// High-level publish from a precomputed digest.
    ///
    /// # Errors
    ///
    /// Returns [`PublishHelperError`] on validation, signer, or HTTP failure.
    pub fn publish_prehashed(
        &self,
        input: &PublishPrehashedInput<'_>,
    ) -> Result<PublishResponse, PublishHelperError> {
        publish_prehashed(&self.config, input)
    }

    /// One-shot sealed-PoE publish: seal, quote, upload, and submit
    /// ([`seal_prepare`](crate::client::sealed::seal_prepare) +
    /// [`submit_sealed`](Self::submit_sealed) in one call).
    ///
    /// # Errors
    ///
    /// Returns [`SubmitSealedError`], which hands back the prepared seal and
    /// the work done so far. Retry with the same input and the error put
    /// into [`PublishSealedInput::retry`]; calling this again without it
    /// would seal anew and store a second ciphertext.
    pub fn publish_sealed(
        &self,
        input: &PublishSealedInput<'_>,
    ) -> Result<SealedSubmission, Box<SubmitSealedError>> {
        publish_sealed(&self.config, input)
    }

    /// Price a prepared seal without uploading anything — the two-phase
    /// flow's price preview.
    ///
    /// # Errors
    ///
    /// Returns [`PublishHelperError`] on a signer-shape or HTTP failure.
    pub fn quote_prepared_seal(
        &self,
        input: &QuotePreparedSealInput<'_>,
    ) -> Result<QuoteResponse, PublishHelperError> {
        quote_prepared_seal(&self.config, input)
    }

    /// Submit a prepared seal: quote → price cap → per-item uploads (skipping
    /// validated receipts, continuing an unfinished session) → quote refresh →
    /// price cap against what was charged → encode, or the record bytes
    /// passed in → publish.
    ///
    /// # Errors
    ///
    /// Returns [`SubmitSealedError`], which holds the prepared seal, the
    /// receipts of the ciphertexts already stored, an unfinished upload
    /// session and, once they existed, the record bytes. The retry is the
    /// same input with those three added
    /// ([`uploaded`](SubmitSealedInput::uploaded),
    /// [`upload_session`](SubmitSealedInput::upload_session),
    /// [`record_bytes`](SubmitSealedInput::record_bytes)).
    pub fn submit_sealed(
        &self,
        input: &SubmitSealedInput<'_>,
    ) -> Result<SealedSubmission, Box<SubmitSealedError>> {
        submit_sealed(&self.config, input)
    }

    /// One-shot passphrase-sealed publish: seal under a passphrase, quote,
    /// upload, and submit
    /// ([`passphrase_seal_prepare`](crate::client::sealed::passphrase_seal_prepare)
    /// + [`submit_passphrase_sealed`](Self::submit_passphrase_sealed) in one call).
    ///
    /// # Errors
    ///
    /// Returns [`SubmitSealedError`], which hands back the prepared seal and
    /// the work done so far. Retry with the same input and the error put
    /// into [`PublishPassphraseSealedInput::retry`]; calling this again
    /// without it would seal anew and store a second ciphertext.
    pub fn publish_passphrase_sealed(
        &self,
        input: &PublishPassphraseSealedInput<'_>,
    ) -> Result<SealedSubmission, Box<SubmitSealedError>> {
        publish_passphrase_sealed(&self.config, input)
    }

    /// Price a prepared passphrase seal without uploading anything — the
    /// two-phase passphrase flow's price preview.
    ///
    /// # Errors
    ///
    /// Returns [`PublishHelperError`] on a signer-shape, supersedes, or HTTP
    /// failure.
    pub fn quote_prepared_passphrase_seal(
        &self,
        input: &QuotePreparedPassphraseSealInput<'_>,
    ) -> Result<QuoteResponse, PublishHelperError> {
        quote_prepared_passphrase_seal(&self.config, input)
    }

    /// Submit a prepared passphrase seal: quote → price cap → per-item uploads
    /// (skipping validated receipts, continuing an unfinished session) → quote
    /// refresh → price cap against what was charged → encode, or the record
    /// bytes passed in → publish.
    ///
    /// # Errors
    ///
    /// Returns [`SubmitSealedError`], which holds the prepared seal, the
    /// receipts of the ciphertexts already stored, an unfinished upload
    /// session and, once they existed, the record bytes. The retry is the
    /// same input with those three added, as for
    /// [`submit_sealed`](Self::submit_sealed).
    pub fn submit_passphrase_sealed(
        &self,
        input: &SubmitPassphraseSealedInput<'_>,
    ) -> Result<SealedSubmission, Box<SubmitSealedError>> {
        submit_passphrase_sealed(&self.config, input)
    }

    /// High-level Merkle-batch publish: commit N leaves under one root, quote
    /// internally, upload the leaves-list, and submit.
    ///
    /// # Errors
    ///
    /// Returns [`PublishHelperError`] on validation, crypto, signer, upload,
    /// price-cap, or HTTP failure.
    pub fn publish_merkle(
        &self,
        input: &PublishMerkleInput<'_>,
    ) -> Result<PublishMerkleResponse, PublishHelperError> {
        publish_merkle(&self.config, input)
    }

    /// Subscribe to a record's lifecycle event stream
    /// (`GET /poe/events/{poe_id}`).
    ///
    /// The subscription delivers the initial `state` snapshot and every
    /// subsequent lifecycle event, reconnecting with jittered backoff and
    /// `Last-Event-ID` resume across disconnects. Keep-alive frames never
    /// surface. No connection is opened until the first
    /// [`next_event`](PoeEventStream::next_event) pull.
    ///
    /// # Errors
    ///
    /// Returns [`PoeEventsError::StreamingUnsupported`] when the client was
    /// constructed without a streaming transport.
    pub fn events(
        &self,
        poe_id: &str,
        options: PoeEventsOptions,
    ) -> Result<PoeEventStream<'t>, PoeEventsError> {
        PoeEventStream::open(&self.config, poe_id, options)
    }

    /// Block until the record reaches the target lifecycle state, a terminal
    /// failure, or the timeout, and return its final snapshot.
    ///
    /// A `confirmed` record satisfies both targets. Statuses are normalized
    /// before comparison ([`PoeStatus::normalized`](crate::client::PoeStatus::normalized)),
    /// so a raw engine `submitted` counts toward
    /// [`PoeWaitTarget::Submitted`](crate::client::PoeWaitTarget::Submitted).
    ///
    /// # Errors
    ///
    /// Returns [`PoeWaitError::Failed`] (carrying the last snapshot) when the
    /// record fails terminally, [`PoeWaitError::TimedOut`] (carrying the last
    /// snapshot seen, if any) when the timeout elapses first, and
    /// [`PoeWaitError::Events`] on a non-retryable stream failure.
    pub fn wait(
        &self,
        poe_id: &str,
        input: &PoeWaitInput,
    ) -> Result<PoeStatusSnapshot, PoeWaitError> {
        wait_for_poe(&self.config, poe_id, input)
    }
}
