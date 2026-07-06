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
//! Plus the high-level helpers ([`publish_content`](PoeNamespace::publish_content)
//! and siblings) that compose hashing, sealing, Merkle commitment, optional
//! signing, uploads, and publish into a single call.

use crate::client::events::{
    wait_for_poe, PoeEventStream, PoeEventsError, PoeEventsOptions, PoeStatusSnapshot,
    PoeWaitError, PoeWaitInput,
};
use crate::client::http::{
    decode, json_headers, multipart_headers, send, ClientError, NamespaceConfig,
};
use crate::client::publish::{
    post_quote, publish_content, publish_merkle, publish_prehashed, PublishHelperError,
};
use crate::client::resumable::{abandon_session, upload_resumable, ResumableUploadError};
use crate::client::sealed::{
    publish_passphrase_sealed, publish_sealed, quote_prepared_passphrase_seal, quote_prepared_seal,
    submit_passphrase_sealed, submit_sealed, PublishPassphraseSealedInput,
    QuotePreparedPassphraseSealInput, QuotePreparedSealInput, SealedSubmission,
    SubmitPassphraseSealedInput, SubmitSealedError, SubmitSealedInput,
};
use crate::client::transport::{MultipartField, RequestBody};
use crate::client::types::{
    PublishBatchInput, PublishBatchResponse, PublishContentInput, PublishInput, PublishMerkleInput,
    PublishMerkleResponse, PublishPrehashedInput, PublishResponse, PublishSealedInput, QuoteInput,
    QuoteResponse, ResumableUploadInput, ResumableUploadResult, UploadsInput, UploadsResponse,
};
use crate::verifier::fetch::HttpMethod;

/// The `client.poe.*` namespace.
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
    /// Returns one entry per file — successful entries carry the URI + content
    /// hash, failed entries carry a per-file error so the caller can retry just
    /// the failed indices. Per-file failures inside a 200 are NOT raised here
    /// (the high-level helpers escalate them).
    ///
    /// # Errors
    ///
    /// Returns a typed [`ClientError`] on an HTTP-level failure (auth, rate
    /// limit, malformed request).
    pub fn uploads(&self, input: &UploadsInput) -> Result<UploadsResponse, ClientError> {
        let mut fields = vec![MultipartField {
            name: "target".to_string(),
            filename: None,
            content_type: None,
            value: input.target.as_bytes().to_vec(),
        }];
        for (idx, bytes) in input.data.iter().enumerate() {
            fields.push(MultipartField {
                name: format!("file_{idx}"),
                filename: Some(format!("file_{idx}.bin")),
                content_type: Some("application/octet-stream".to_string()),
                value: bytes.clone(),
            });
        }
        let url = format!("{}/poe/uploads", self.config.base_url);
        let headers = multipart_headers(
            self.config.api_key.as_deref(),
            input.idempotency_key.as_deref(),
        );
        let response = send(
            self.config.transport,
            &url,
            HttpMethod::Post,
            &headers,
            &RequestBody::Multipart(fields),
        )?;
        decode(&response.body)
    }

    /// Upload one blob, automatically choosing the single-shot or resumable
    /// (chunked) path by size.
    ///
    /// A source at or below the threshold (default 48 MiB) rides the existing
    /// single-shot [`uploads`](Self::uploads) path unchanged. A larger source
    /// runs the content-addressed session flow: it declares the whole-file
    /// SHA-256 + size up front (unlocking dedup + affordability before any bytes
    /// flow), `PUT`s each chunk under its own integrity digest, and `complete`s
    /// the session, which assembles the file and hands it into the gateway's
    /// normal storage pipeline. The whole-file hash is streamed, so a multi-GB
    /// source is never buffered in memory.
    ///
    /// Resume an interrupted upload by passing the original `session_id` in
    /// [`ResumableUploadInput::resume_session_id`]: the helper fetches the
    /// session, re-sends only the chunks the server is still missing, and
    /// completes.
    ///
    /// The threshold and the client's intended chunk size are both options
    /// defaulting to 48 MiB (comfortably under the ~100 MB body cap a CDN/proxy
    /// commonly imposes); the server's authoritative `max_chunk_bytes` from the
    /// create response always clamps the effective chunk size down when it is
    /// tighter. Chunks are sent sequentially with per-chunk retry; see the module
    /// docs for the rationale.
    ///
    /// # Errors
    ///
    /// Returns [`ResumableUploadError`] on a read failure, a create-time funding
    /// rejection, a terminal upload failure, a malformed response, or an
    /// HTTP/transport error.
    pub fn upload_resumable(
        &self,
        input: &ResumableUploadInput,
    ) -> Result<ResumableUploadResult, ResumableUploadError> {
        upload_resumable(&self.config, input)
    }

    /// Abandon a resumable-upload session (`DELETE /poe/uploads/sessions/{sid}`).
    ///
    /// Idempotent: a session that is already gone or expired (`404`/`410`) is
    /// treated as successfully abandoned. Use this to discard a session a
    /// cancelled or aborted upload left behind — [`upload_resumable`](Self::upload_resumable)
    /// already attempts the abandon on its own cancel path, so this is for an
    /// out-of-band discard or a retry of a
    /// [`ResumableUploadError::AbandonFailed`].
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
    /// # Errors
    ///
    /// Returns a typed [`ClientError`] on any non-2xx response.
    pub fn publish(&self, input: &PublishInput) -> Result<PublishResponse, ClientError> {
        let mut body = serde_json::Map::new();
        body.insert(
            "record".to_string(),
            serde_json::Value::String(hex::encode(&input.record)),
        );
        body.insert(
            "quote_id".to_string(),
            serde_json::Value::String(input.quote_id.clone()),
        );
        if let Some(sigs) = &input.signatures {
            body.insert("signatures".to_string(), signatures_to_json(sigs));
        }
        let url = format!("{}/poe/publish", self.config.base_url);
        let headers = json_headers(
            self.config.api_key.as_deref(),
            input.idempotency_key.as_deref(),
        );
        let response = send(
            self.config.transport,
            &url,
            HttpMethod::Post,
            &headers,
            &RequestBody::Json(
                serde_json::to_string(&serde_json::Value::Object(body))
                    .expect("publish body serialises"),
            ),
        )?;
        let dedup_hit = response.status == 200;
        let mut parsed: PublishResponse = decode(&response.body)?;
        parsed.dedup_hit = dedup_hit;
        Ok(parsed)
    }

    /// Submit 1..50 finalised records as independent transactions.
    ///
    /// Each entry carries its own `quote_id`. Returns 200 with `results[]` —
    /// per-record errors land alongside successes without rolling back.
    ///
    /// # Errors
    ///
    /// Returns a typed [`ClientError`] on any non-2xx response (e.g.
    /// [`HttpErrorKind::BatchEmpty`](crate::client::HttpErrorKind::BatchEmpty) /
    /// [`HttpErrorKind::BatchTooLarge`](crate::client::HttpErrorKind::BatchTooLarge)).
    pub fn publish_batch(
        &self,
        input: &PublishBatchInput,
    ) -> Result<PublishBatchResponse, ClientError> {
        let records: Vec<serde_json::Value> = input
            .records
            .iter()
            .map(|r| {
                let mut entry = serde_json::Map::new();
                entry.insert(
                    "record".to_string(),
                    serde_json::Value::String(hex::encode(&r.record)),
                );
                entry.insert(
                    "quote_id".to_string(),
                    serde_json::Value::String(r.quote_id.clone()),
                );
                if let Some(sigs) = &r.signatures {
                    entry.insert("signatures".to_string(), signatures_to_json(sigs));
                }
                serde_json::Value::Object(entry)
            })
            .collect();
        let body = serde_json::json!({ "records": records });
        let url = format!("{}/poe/publish-batch", self.config.base_url);
        let headers = json_headers(
            self.config.api_key.as_deref(),
            input.idempotency_key.as_deref(),
        );
        let response = send(
            self.config.transport,
            &url,
            HttpMethod::Post,
            &headers,
            &RequestBody::Json(serde_json::to_string(&body).expect("batch body serialises")),
        )?;
        decode(&response.body)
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
    /// Returns [`SubmitSealedError`]; a failure after any completed upload
    /// carries the finished receipts.
    pub fn publish_sealed(
        &self,
        input: &PublishSealedInput<'_>,
    ) -> Result<SealedSubmission, SubmitSealedError> {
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
    /// validated receipts) → quote refresh → encode → publish.
    ///
    /// # Errors
    ///
    /// Returns [`SubmitSealedError`]; a failure after any completed upload
    /// carries the finished receipts for resume.
    pub fn submit_sealed(
        &self,
        input: &SubmitSealedInput<'_>,
    ) -> Result<SealedSubmission, SubmitSealedError> {
        submit_sealed(&self.config, input)
    }

    /// One-shot passphrase-sealed publish: seal under a passphrase, quote,
    /// upload, and submit
    /// ([`passphrase_seal_prepare`](crate::client::sealed::passphrase_seal_prepare)
    /// + [`submit_passphrase_sealed`](Self::submit_passphrase_sealed) in one call).
    ///
    /// # Errors
    ///
    /// Returns [`SubmitSealedError`]; a failure after any completed upload
    /// carries the finished receipts.
    pub fn publish_passphrase_sealed(
        &self,
        input: &PublishPassphraseSealedInput<'_>,
    ) -> Result<SealedSubmission, SubmitSealedError> {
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
    /// (skipping validated receipts) → quote refresh → encode → publish.
    ///
    /// # Errors
    ///
    /// Returns [`SubmitSealedError`]; a failure after any completed upload
    /// carries the finished receipts for resume.
    pub fn submit_passphrase_sealed(
        &self,
        input: &SubmitPassphraseSealedInput<'_>,
    ) -> Result<SealedSubmission, SubmitSealedError> {
        submit_passphrase_sealed(&self.config, input)
    }

    /// High-level Merkle-batch publish: commit N leaves under one root, quote
    /// internally, upload the leaves-list, and submit.
    ///
    /// # Errors
    ///
    /// Returns [`PublishHelperError`] on validation, crypto, signer,
    /// partial-upload, price-cap, or HTTP failure.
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

/// Lower the path-2 wallet signature sidecars to their JSON wire shape.
fn signatures_to_json(sigs: &[crate::client::types::RecordSignature]) -> serde_json::Value {
    serde_json::Value::Array(
        sigs.iter()
            .map(|s| {
                let mut map = serde_json::Map::new();
                map.insert(
                    "cose_sign1".to_string(),
                    serde_json::Value::String(s.cose_sign1.clone()),
                );
                if let Some(key) = &s.cose_key {
                    map.insert(
                        "cose_key".to_string(),
                        serde_json::Value::String(key.clone()),
                    );
                }
                serde_json::Value::Object(map)
            })
            .collect(),
    )
}
