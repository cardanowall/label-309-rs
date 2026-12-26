# Changelog

All notable changes to the Label 309 Rust SDK are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

> **Pre-1.0 notice.** `cardanowall` is pre-1.0. The API, wire format, and
> conformance vectors may change in backward-incompatible ways until a 1.0
> release. Pre-1.0 versions do not carry the stability guarantees of
> [Semantic Versioning](https://semver.org/).

## [0.13.0] - 2026-12-26

### Security

- Deeply nested CBOR is an error instead of a stack overflow. An overflow aborts the whole process, and a record small enough to fit in a transaction could cause one in any program that validates records it did not create. The decoders and the encoder accept at most 64 levels of nested arrays and maps, the same bound in all three SDKs, and answer `MALFORMED_CBOR` past it; the transaction walk no longer recurses. Memory is reserved for what the input holds, not for the length it declares.
- `assemble_cose_sign1` and `assemble_cose_sign1_hashed` verify the signature against the record and the public key, and return `OffHostSignError::SignatureInvalid` when it does not hold. A signer that answered for another key or other bytes used to produce a record signature nobody could verify.
- A sealed publish compares the digest and the length the gateway names for a stored ciphertext with the ciphertext itself, and the place it names with the form of an Arweave URI. It refuses to publish a record that would point at other bytes or nowhere.
- An API key or an idempotency key with a space, a control character or a letter outside ASCII is refused by an error that does not contain it.
- Requests to `localhost`, `127.0.0.0/8` and `::1` never go through a proxy from the environment, which could read the API key.
- Sealing and opening hold the content against the item's `hashes` themselves. Sealing a content that is not the one the record names is refused with `CONTENT_HASH_MISMATCH` before anything is encrypted, and opening returns no plaintext for one. The comparison used to be left to the caller, so a sender could publish digests of one file and deliver another.
- A stream seal holds its last chunk back until the whole input was hashed. A file that changed while it was sealed gives a ciphertext without an end, which no reader accepts, and an error.
- The public sealing functions take no content key, nonce, salt or ephemeral secret any more: these are drawn from the operating system on every call. A repeated one reveals the sealed content. The variants that reproduce published vectors, `ecies_sealed_poe_wrap_with_rng` and `seal_stream_with_rng` (formerly `ecies_sealed_poe_seal_stream_with_rng`), are in `sealed_poe::testing`, together with `RandomSource`.
- Opening with a passphrase refuses Argon2id parameters above a ceiling (2 GiB of memory, 16 passes, 8 lanes) before it allocates anything, with `ENC_PASSPHRASE_PARAMS_EXCEED_POLICY`. The record chooses these numbers, so a hostile one could exhaust the reader. `PassphraseOpenLimits` changes the ceiling. A saved passphrase seal with such parameters is refused when it is read back.
- A verification is bounded as a whole. `limits` names seven bounds (`connect_timeout_ms`, `idle_timeout_ms`, `explorer_timeout_ms`, `run_timeout_ms`, `max_fetch_bytes`, `max_total_fetch_bytes` and `max_fetch_attempts`), each with a default. The record decides how many URIs it names, so it used to decide how long a run took and how much it read.
- Text that comes from a record, a certificate or a server is quoted in every message: control characters and marks that change the direction of text are written as escapes, and long text is cut. A record could rewrite the terminal or the log line that showed it. `quote_for_message` is public.
- The deny list compares hosts in one canonical form. An IPv4 address written as a number, in hex or octal, or as IPv6 (`::ffff:127.0.0.1`) is the address it stands for, and an entry `localhost` covers every loopback address and every name under it. The list judges names and IP literals: it does not resolve names.
- A Merkle leaves list with more values than a list of its size can hold is refused as `SCHEMA_MERKLE_LEAVES_MALFORMED` before it is decoded. A gateway could serve one made of one-byte values, and reading it took gigabytes of memory.
- Every upload draws its multipart boundary at random. It was the same in every request, so a file that contained it was cut there.
- The pinned transport refuses a URL that names another address. Such a URL is never resolved, and the pin acted on names alone.
- The `Debug` output of a request, of an upload body and of an explorer leaves out header values, contents and the Blockfrost project id. The copies a run makes of recipient keys and passphrases are wiped when it ends.

### Breaking

- The balance carried by `HttpErrorKind::InsufficientFunds` is `Option<i64>` instead of `Option<u64>`: a balance can be negative, and the unsigned field turned a negative one into `None`.
- `verifier::decode_tx_witnesses` returns a `Result`. A witness set that is not one well-formed CBOR item is an error, as in the TypeScript and Python SDKs, where an empty list used to hide it.
- A header map with no canonical encoding is `CoseSign1BuildError::Header`, with the code `MALFORMED_CBOR`. It used to be reported as a missing signer.
- Sealing refuses a recipient key that fails validation with `INVALID_RECIPIENT_KEY` for both KEMs: an ML-KEM key outside the modulus, and an X25519 key that is a small-order point. The first used to be `KEM_EPK_LENGTH_MISMATCH`; a hybrid key with a small-order X25519 half used to be accepted.
- `ClientTransport::send` takes a time limit, and `RequestBody` and `MultipartField` borrow their bytes.
- `Label309ClientConfig` has a `timeouts` field. It implements `Default`, so `..Default::default()` completes a literal.
- `ResumableUploadError` is a struct: `kind` says what went wrong, `session_id` and `attempt_id` where the upload stood, and `resumable_session()` names a session worth continuing. A failed delete is `abandon_error` and no longer hides the reason the upload stopped. The kinds include `SessionCallback`, for a caller who could not record the session of a sealed upload.
- The sealed helpers return `Box<SubmitSealedError>`, and `SubmitPassphraseSealedInput` and `QuotePreparedPassphraseSealInput` are aliases of the generic structs.
- The sealed and Merkle helpers take no `idempotency_key`, and `upload_idempotency_key` is gone. The SDK no longer invents idempotency keys: a key derived from the content made a gateway repeat its first answer for a day, a passing refusal included. The same bytes are stored and paid for once without a key.
- `signatures` is gone from `PublishInput` and `PublishBatchEntry`, with the `RecordSignature` type. A record carries its signatures itself; no gateway read the field.
- `UploadSessionStatus::missing` and `expires_at` are `Option`s: a gateway may leave them out. Without the list, the missing chunks are the ones not in `received`.
- `RecordResource::tx_hash` is an `Option`: a record that is not yet in a transaction has none. `RecordsListInput` has more filters and implements `Default`.
- `UploadEntry` has an `Accepted` variant. The helpers follow such an upload to the end; code that calls `uploads` itself has to handle it. `ResumableUploadResult::sha256` and `bytes` are always present.
- `UploadReceipt`, `SubmitSealedInput`, `PublishSealedInput` and `PublishPassphraseSealedInput` have new fields for the retry of a failed publish: `charged_usd_micros`, `record_bytes` and `retry`.
- `ClientError::Decode` is replaced by `Malformed` and `PoeFailed`. `PublishHelperError`, `PublishError`, `PoeWaitError`, `OffHostSignError`, and `OutboundError` have new variants.
- `StreamOpenOptions::total_timeout` is replaced by `idle_timeout`, and `NamespaceConfig` no longer exposes its request helpers.
- `QuoteInput` names the size of each file: `file_sizes: Vec<u64>` takes the place of `file_bytes_total`. For one file write `vec![size]`, for a hash-only record `vec![]`. The total is worked out from the list. The type is no longer `Copy`.
- `ecies_sealed_poe_wrap_secure` is `ecies_sealed_poe_wrap`, and `WrapArgs::kem` is a `SealedKem`, not an `Option`. `WrapArgs` no longer implements `Default`.
- The stream functions are `seal_stream`, `unwrap_stream`, `passphrase_seal_stream` and `passphrase_open_stream`. The two that open return `Ok(())` only when the whole item opened and matched its `hashes`, and otherwise a `SealedStreamError` with the reason; `StreamUnwrapOutcome` and `PassphraseStreamOpenOutcome` are gone, so an outcome nobody read can no longer be missed.
- `UnwrapFailureReason` is `SealedOpenFailureReason`, with a new `ContentHashMismatch`. `UnwrapKeys` and `TrialDecryptKeys` are one type, `RecipientSecretKeys`.
- The passphrase functions take one `PassphraseSealedEnvelope` instead of separate fields, and `EncScheme1::passphrase_envelope` builds it from a record. `passphrase_sealed_poe_seal` draws the salt and the nonce itself and returns them in the envelope beside the ciphertext. `PassphraseOpenResult::Rejected` is `NotOpened`, with a reason.
- A name in `hashes` that the registry does not know (`UNSUPPORTED_HASH_ALG`), a digest of the wrong length (`HASH_DIGEST_LENGTH_MISMATCH`) and an empty map (`ENC_REQUIRES_CONTENT_HASH`) are refused on seal, open and trial decryption, before any key work.
- `encode_poe_record` and `encode_record_body_for_signing` take `EncodeRecordOptions`, validate what they wrote, and return the validator's issues for a record a verifier would reject. The signing helpers do the same. A record with a critical extension is written when the options name it.
- `PublishHelperError` has an `InvalidRecord` variant.
- `seal_prepare_with_rng` and `passphrase_seal_prepare_with_rng` moved to `client::testing`. A seal prepared with a given random generator can be opened by whoever can repeat it, so they serve tests and vectors only.
- `OffHostSignError::RecordNotEncodable` is `InvalidRecord`, and `build_label309_sig_structure` takes `hashed: bool`. The error codes `EncSlotsRequired`, `EncSlotsMacRequired`, `InvalidEnvelopeShape`, `IoError` and `Cancelled` are gone from `EciesSealedPoeErrorCode`: I/O errors and a cancellation are variants of `SealedStreamError`.
- A key that does not open a sealed item no longer condemns the record. `WRONG_RECIPIENT_KEY`, a passphrase that does not fit, and a credential of the wrong shape end the run as `unverifiable`: they say something about the reader, not about the record. The verdict was `failed`.
- The arguments of `verify_tx` and `verify_resolved` are checked before the first request, and one that cannot be used is a `VerifierInputError` that names the `field`. Both return `Result<VerifyReport, VerifyRunError>`.
- The byte ceiling of one fetch is `limits.max_fetch_bytes`; it was `max_fetch_bytes` on the input.
- A transport given as `fetch_outbound` performs one request and hands out the body as a stream. It never follows a redirect, never retries and enforces no byte limit: the verifier does all three around it, and records one audit row for each request, a followed or refused redirect included.
- `verify_inclusion_certificate` takes any JSON value and answers with a value for each: a file that is not a certificate has a `rejection` with a `reason` and a `path`, and a failed item has a `reason` from a closed list instead of free text. Fields the format calls optional may be absent.
- `encode_cose_inclusion_proof` and `encode_ietf_inclusion_proof` recompute the item and refuse one that does not fold to the root. They believed the `verified` member of the file.
- In the JSON form of a report (`verify_report_to_dict`) a map with a key that is not text is a list of `[key, value]` pairs, and an integer above 2^53 - 1 is its decimal digits as text, metadata labels and the bounds of the validity interval included.
- `verify_record_bytes(record_body, block_info, input)` is `verify_resolved(&VerifyResolvedInput)`: the input holds the record body (`metadata_cbor`) and the block facts as well, and `BlockInfo` is gone. A confirmation depth is a `u64`, in the report too. `ZeroConfirmationDepthError` is a `VerifierInputError`.
- `FetchTransport::fetch` takes a `TransportRequest` and returns a `TransportAnswer`: `status`, `location`, `content_range`, `content_length` and a `body` to read. Gone with the former transport: `GatewayFetcher`, `ContentFetchPolicy`, `FetchOutboundOptions`, `FetchOutboundResult`, `fetch_outbound`, `default_transport`, `parse_http_method`, `WrapFetchOutboundConfig`, `RetryConfig`, `Jitter`, `RandomJitter`, `DEFAULT_RETRYABLE_STATUSES`, `DEFAULT_TIMEOUT_MS`, `ReqwestTransport::with_deny_hosts`, `gateway_redirect_allowed`, `KOIOS_MAINNET_URL`, `BLOCKFROST_MAINNET_HOST`, `HttpPurpose::{Https, Webhook}` and `OutboundError::{Exhausted, UnsupportedMethod, WebhookPurposeRejected}`. The bounds of a run are in `VerifyLimits`, `wrap_fetch_outbound` builds the bounded egress the verifier uses, `Clock` lives in `client`, and `ARWEAVE_GATEWAY_DEFAULTS` in `verifier`.
- The steps of the verifier changed with it. `check_item_content`, `check_merkle_commit` and `decrypt_item` take one `ClaimContext`, and `resolve_cardano_tx` one `ResolveCardanoTxInput`; a `ResolvedTx` names its `sources`. `walk_blob_sources`, `AcquiredBlob`, `BlobWalkEnd`, `SourceDecision`, `MerkleUnavailable`, `provider_mismatch_path`, `VerifyTxInput::threshold` and `VerifyTxInput::has_keyring` are gone, and so is `recompute_item_hashes`: `sealed_poe::content_matches_hashes` does the same. `verify_ipfs_cid_binding` takes the path of the URI, not whether there is one.
- The numbers of a certificate that cannot be negative (`block_time`, `block_height`, `slot`, `confirmations_at_generation`) are `u64`. `generated_at` and the members of `verification` are optional, and so is `anchor_claim` of a result. `BuildCertificateError` and `CoseInclusionProofError` have other variants: a certificate without a target, or with an anchor or a transaction hash the format does not allow, is not built.
- `passphrase_params_ceiling` of `ValidatorOptions` is a `sealed_poe::PassphraseParams`, with the same members as the former `Argon2ParamsCeiling`. Its default is `sealed_poe::PASSPHRASE_ARGON2_CEILING`; it was `DEFAULT_PASSPHRASE_PARAMS_CEILING`.
- The four stream functions have new names: `ecies_sealed_poe_seal_stream` with `StreamSealArgs` is `seal_stream` with `SealStreamArgs`, `ecies_sealed_poe_unwrap_stream` with `StreamUnwrapArgs` is `unwrap_stream` with `UnwrapStreamArgs`, `passphrase_sealed_poe_seal_stream` with `PassphraseStreamSealArgs` is `passphrase_seal_stream` with `PassphraseSealStreamArgs`, and `passphrase_sealed_poe_open_stream` with `PassphraseStreamOpenArgs` is `passphrase_open_stream` with `PassphraseOpenStreamArgs`.

### Changed

- A publish of several files tells the gateway the size of each one when it asks for a price. A gateway that stores small files free of charge applies that to every file, so a bare total, which counts as one file, was priced too high.
- The parts of a price are described as gateways compute them: `storage_usd_micros` is storage with the operator's margin on it, `service_usd_micros` is the margin on the network fee.
- The content of an item that is not sealed is hashed while it arrives and is not held, so `limits.max_fetch_bytes` can be raised to any size. A download has no time limit of its own: a slow and steady one succeeds.
- Several copies of a passphrase-sealed item cost one key derivation for each passphrase, and none before a ciphertext that could be one is in hand.

### Added

- `cbor::MAX_NESTING_DEPTH`.
- `poe_standard::parse_cid` and `poe_standard::ParsedCid`, the parser behind the validator. `verifier` exports the same function instead of a second parser with rules of its own, which panicked on a CID with a non-ASCII character. `ParsedCid::digest` is a `[u8; 32]`.
- `cose::detach_cose_sign1` turns the result of a CIP-30 `signData` call into a record signature. It sets the payload to `null` and keeps the signed header bytes exactly as the wallet wrote them.
- `HttpErrorKind::AccountInArrears`, returned when a gateway refuses a publish because the account owes money from a reversed payment. It carries the negative balance and the top-up URL.
- `ClientTimeouts`: `request` (60 seconds) and `upload` (330 seconds). Every request has a limit, and one that carries a body gets more time in proportion to its size.
- A failed sealed publish can be continued. `SubmitSealedError` carries the prepared seal, the receipts of what is stored, the unfinished upload session, and the record bytes; the submit input takes the receipts, the session and the record bytes back, and the one-shot inputs take the error itself (`with_retry`). Bytes that were assembled once are published as they are, so a publish that got through and only lost its answer is not paid for twice. `with_on_uploaded` hands out each receipt before anything else is spent.
- `PreparedPassphraseSeal::to_json` and `from_json`: a passphrase seal can be saved between the two phases, as a recipient seal already could. The document never holds the passphrase.
- Filters of the record feed: signer, scheme, and block and time windows.
- `MalformedResponseError`, returned when a gateway answers with success but without what the call needs.
- `with_on_upload_session` of `SubmitSealedInput` is told the upload session of a ciphertext that travels in chunks before its first chunk is sent, so a caller who stores it can go on with a long upload after the process was killed. An error it returns stops the upload there and is reported with the session.
- `CertificateTarget` takes an `index`: of several leaves with one hash, as files with the same content have, it names the one that is meant. Without it the first is certified, as before.
- `Label309Client::with_clock`, `parse_retry_after`, `DEFAULT_MAX_RETRIES`, and `MAX_RETRY_AFTER_SECONDS`.
- An upload takes `expected_sha256`. A new upload compares it with the bytes it is about to send, a resume with the digest the session was opened for, and a mismatch is refused with `SourceMismatch` before any content is sent. A file that changed after the caller hashed it is therefore not stored and charged.
- Upload results carry the charge the gateway names, as `charged_usd_micros`.
- `derive_passphrase_cek` and `open_with_passphrase_cek` split opening with a passphrase in two, so that several copies of one ciphertext cost one key derivation.
- `content_matches_hashes`.
- An `INVALID_RECIPIENT_KEY` error has the `index` of the key in the list.
- `encode_signed_record_body`, the signed bytes of a record that was already validated.
- `kdf::argon2id_v13`, the Argon2id call behind the passphrase path.
- The plaintext of a sealed item reaches the caller through `on_plaintext`: once, after the item was decrypted and matched the `hashes` of the record. It never stands in the report.
- `download_content` fetches the content a record points to into storage of the caller. It checks the content while it arrives, goes on where a connection broke off or an earlier call ended, passes over a gateway that serves other bytes, and says how it ended. Content of any size is never held in memory.
- `confirm_inclusion_certificate` holds an inclusion certificate against the chain: the transaction it names must carry its root, for a tree of its size, in a block of its time, on the network of the run. `read_inclusion_certificate` turns any JSON value into a typed certificate or names the first thing that keeps it from being one.
- `min_explorers`: how many explorers must serve the transaction and agree on its block. `chain_fact_sources` in the report names everyone who stated the chain facts, or says that they are the caller's word.
- `cancel` ends a verification, a download or a confirmation with `Cancelled`: no further request is made. `on_progress` is called for every piece of content that arrives.

### Fixed

- A record signature whose protected header is not in canonical form verifies. The standard signs the header bytes exactly as published, and some wallets and signing devices write them in another valid form; such an honest signature was reported as `MALFORMED_SIG_COSE_SIGN1`. Labels must still be unique integers or text strings.
- Structural validation reports every problem of a record at once. A field of the wrong type used to hide all problems with algorithms, lengths, URIs, and signatures anywhere else in the record. An entry or an envelope of the wrong shape is still reported for its shape alone.
- An `ipfs://` URI is held to the CID profile exactly. A base32 CID with padding, a spare character or set trailing bits, a CID whose numbers are not in their shortest form, and a path after a CIDv0 are `INVALID_URI`; they used to pass.
- A `merkle[]` entry without `leaf_count` is `SCHEMA_MISSING_REQUIRED`, as in the TypeScript and Python SDKs.
- A text that canonical CBOR cannot carry is an error instead of a panic, in the `leaf_alg` of an inclusion certificate and in the hash names of a sealed item.
- The leaves-list decoder refuses a document with a key the format does not define and a `leaf_count` outside 1 to 4294967295, both as `SCHEMA_MERKLE_LEAVES_MALFORMED`.
- A text string that starts with a byte-order mark is `MALFORMED_CBOR`, as the canonical profile requires, and the encoder refuses to write one.
- The elements of the label 309 chunk array are judged in the order they stand, so all three SDKs report the same code for an array with more than one defect.
- The transaction summary accepts the set tag only where the ledger defines a set, counts a map only for the redeemers, and leaves out a `network_id` that is neither 0 nor 1.
- The verifier reads every transaction encoding the ledger accepts. A transaction carrying indefinite-length CBOR outside the record, which Plutus data and long lists commonly do, was reported as unreadable although its record was sound. The record itself must still be definite-length.
- `tx_witnesses` and the script count understand sets tagged 258, so the signers of a Conway transaction are listed, and count redeemers in their map form.
- The transaction summary and signers are read field by field. Deep Plutus data, or one malformed witness, no longer hides the rest.
- Bytes after the transaction are refused as `MALFORMED_CBOR`.
- An upload is no longer cut off after 10 seconds. The limit covered sending the body, so a file did not get through an ordinary home connection, and a gateway that needed longer to store a finished upload was reported as a failure.
- A dropped connection, a timeout, and HTTP 408, 429, and 5xx no longer end an upload. The step is repeated with growing pauses that respect `Retry-After`, and an upload that still fails keeps its session, so it continues from the missing chunks. HTTP 401, 402, and 403 keep the session too.
- A file whose storage the gateway finishes later is followed to its receipt instead of being reported as a failure.
- A quote that expired is not replaced by a more expensive one behind the caller's back. The quote passed in is the price cap unless `max_usd_micros` sets another. Before each upload of a sealed publish and again before the publish itself, the cap is compared with what storage was charged so far, plus a forecast for the files still to be stored, plus what the publish will charge; it used to be compared with the total of the new quote, which let the sum go over it. `price_while_storing` gives that sum to a caller who stores content himself, and `price_after_storing` the one after the last file.
- A quote in another currency than USD is refused with `PublishError::InvalidQuoteAmount` wherever its numbers are compared: with `max_usd_micros`, with a quote passed in, in `price_while_storing` and in `price_after_storing`. Its amounts were read as micro-USD.
- Waiting for a record gives up after its deadline, also on a connection that keeps sending and never completes an event, replaces a connection that has been silent for 90 seconds, and waits out a gateway that is briefly unavailable.
- The API key does not appear in the debug form of the client configuration.
- An upload session is deleted only when the gateway says the session itself is over. Any other refusal, a reused idempotency key included, leaves it in place, and the failure names it.
- An upload session is used only when its chunks add up to the file. A session that names other chunks than its own size gives, a chunk above 1 GiB or more than 1 000 000 chunks is refused before anything is sent into it, and so is an answer about the session that lists a chunk it does not have.
- The answer that says an upload is stored must name the digest and the length of what was sent and, on Arweave, a valid address; otherwise the upload ends with `ResumableUploadErrorKind::InvalidReceipt` and returns no address. The caller of the upload helper used to get whatever the gateway named.
- A page of the record feed that does not say whether more follow (`has_more`), or says so and gives no `next_cursor`, is a `MalformedResponseError`. It was read as the last page, which ended a scan early.
- `poe().wait` no longer panics on a `timeout` so long that the clock cannot name its end.
- An answer to a new upload session is read by what it says, not by its HTTP status: only `deduplicated: true` means that the bytes were already stored.
- A repeated upload request sends the bytes of the first attempt, even when the caller has changed the buffer.
- Content that the storage provider refuses (`storage-rejected`) ends the upload session: it is deleted and not offered for a resume, which could only end the same way.
- Sealing refuses what a reader would refuse, more than 1024 slots or more than 65536 bytes of envelope, before anything is encrypted (`ENC_SLOTS_TOO_MANY`, `ENC_ENVELOPE_TOO_LARGE`).
- The record signature builder signs the hashed form when the unprotected header says `"hashed": true`. It signed the plain form, which no verifier accepts under that header.
- A saved prepared seal whose envelope goes beyond 1024 slots or 65536 bytes is refused when it is read back. It used to be refused only after its files had been stored and paid for.
- The stream functions flush their target before they return `Ok`. A write that failed only when a buffer was emptied went unnoticed.
- The order of `uris` and of gateways no longer changes the verdict. A URI the run declines, such as an `ipfs://` one without `ipfs_gateway_chain`, used to make a record `unverifiable` although another URI had delivered the content.
- With `cardano_network` set to `preprod` the default explorers are those of preprod. They were those of mainnet, so a preprod record was not found and a mainnet one was reported as preprod. A transaction whose bytes belong to another network is `TX_NOT_FOUND`.
- A record signature under an algorithm this verifier does not check is `SIGNATURE_UNSUPPORTED` (info) and takes nothing from the record. It was judged by its key first and failed the record.
- `fetch_content: false` with a keyring leaves sealed items `not_checked`, without an error.
- `verify_resolved` with `tx_cbor` binds the record body to that transaction. The transaction of another record could stand in the report beside `valid`.
- A leaves list in the format of a transparency-log checkpoint is `MERKLE_UNSUPPORTED`, no longer a malformed list.
- The path of an `ipfs://` URI is encoded segment by segment, and a path that would leave its CID is declined.
- Ciphertext, leaves or credentials that were supplied and not used are named in the report as `OUT_OF_PROFILE_SKIPPED` (info).
- The confirmation depth is counted from the two heights an explorer states, as the standard defines it. A `num_confirmations` in the answer of a Koios endpoint used to take its place, and endpoints do not count it alike.
- An explorer that answers with incomplete or contradictory facts, or with those of another transaction, is passed over and the next one is asked.
- The status of a gateway error is the HTTP status of its answer. The `status` member of the error document was preferred, so a proxy that answered 503 with the document of a refusal made an outage look final.
- A leaves list of another tree with another number of leaves is `SCHEMA_MERKLE_LEAF_COUNT_MISMATCH`, as in the other SDKs.
- Every request asks for the content as it is (`accept-encoding: identity`), and the body of an answer in another content encoding is not read. Its compressed bytes were compared with the hash of the content, and an honest gateway was reported as serving something else.
- An event stream stays open for as long as the gateway sends anything. It was opened anew every 90 seconds, because the limit on silence ended the whole exchange.

## [0.12.0] - 2026-07-28

### Breaking

- The size estimator's `ItemShape` carries an explicit `EncShape` instead of a bare optional KEM, because a passphrase envelope and a KEM envelope encode to very different widths. A recipient-sealed item is now `EncShape::Kem { kem, recipient_count }` and a passphrase-sealed item is `EncShape::Passphrase`; an unsealed item still carries `None`.

### Added

- Streaming passphrase sealing and opening — `passphrase_sealed_poe_seal_stream` and `passphrase_sealed_poe_open_stream`, the streaming twins of the buffered passphrase pair. They drive the same segmented-STREAM seam and the same KDF and commitment helpers as the buffered functions, so their output is byte-identical to the buffered path at any read granularity, and a multi-gigabyte payload never has to be held in memory. The open stream fills a 48-byte lookahead before running Argon2id, preserving the buffered path's pre-KDF rejection of a too-short blob, and compares the commitment in constant time before opening any chunk.
- The estimator prices the 4-key passphrase envelope, charged from the crypto layer's authoritative Argon2id and salt floor constants rather than numbers pinned in the estimator.

### Changed

- A known-answer test pins the passphrase CEK derivation and the passphrase commitment to the conformance vector's inputs, so a drift in the Argon2id parameters or in a dependency fails a test rather than silently changing what the SDK produces.

## [0.11.0] - 2026-07-06

### Added

- Passphrase two-phase sealed publishing on a dedicated surface — `passphrase_seal_prepare` then `submit_passphrase_sealed` (or the one-shot `publish_passphrase_sealed`). Every item's content-encryption key is wrapped by an Argon2id-derived key (`PassphraseKdfParams`) so anyone holding the passphrase can open the record, and `quote_prepared_passphrase_seal` / `passphrase_sealed_record` / `encode_passphrase_sealed_record` give the passphrase path the same quote-preview / offline-prepare / air-gap seams as the recipient path.
- Multi-hash sealed prepare — a sealed item can be prepared under several hash algorithms at once, and `supersedes` / `uris` are carried on the Merkle and content inputs, mirroring the sealed input.

### Changed

- Secret-bearing sealed and verifier types now carry a redacting `Debug`: a recipient key bundle, a prepared seal, and the decrypted-plaintext types render a count-only summary instead of their bytes, so a `{:?}` log line or a formatted error can no longer leak a recipient private key or a sealed plaintext. Field access is untouched.
- Fetch-set URI validation is single-sourced at the sealed receipt seam, so the SDK and CLI reject the same non-fetch-set URIs identically.

## [0.10.0] - 2026-07-05

### Breaking

- The sealed helper is now two-phase and the one-shot loses `quote_id`. `publish_sealed` takes a multi-item `PublishSealedInput` (`PublishSealedInput::new(items, recipients).with_max_usd_micros(..)`) and quotes the exact size internally under an optional USD cap; there is no separate quote step and no `quote_id`. `publish_merkle` likewise quotes internally (`PublishMerkleInput::new(..).with_leaf_alg(..).with_max_usd_micros(..)`, no `quote_id`) and its response carries the published record bytes. The new and reworked input structs are `#[non_exhaustive]` with builder constructors.
- The inclusion-certificate `verification.requires_trust_in_cardanowall` field is renamed `requires_issuer_trust`.

### Added

- Two-phase sealed publishing in `client::sealed`. `seal_prepare` encrypts every item offline and returns the portable, fingerprinted `prepared_seal_json_v1` artifact (`to_json` / `from_json`); `submit_sealed` runs the online half (internal exact-size quote, refresh-if-stale, upload, publish). It returns `Err(SubmitSealedError)` carrying validated `UploadReceipt`s after a paid upload, so a retry resumes via `.with_uploaded(..)` without re-encrypting or re-paying storage. `quote_prepared_seal` previews the price; `sealed_record` / `encode_sealed_record` are the air-gap seams. `SealedSubmission` returns the record bytes, URIs, receipts, and quote.
- `publish_merkle` carries an optional `leaf_alg` through to the leaves list.

### Changed

- `PreparedSeal::from_json` accepts only the exact canonical serialization of `prepared_seal_json_v1`; non-canonical encodings (a null optional member, a duplicate key, reordered keys) are rejected identically across the three SDKs.

## [0.9.0] - 2026-07-03

### Added

- `PoeNamespace::events` and `PoeNamespace::wait` — follow the gateway's `GET /poe/events/{poe_id}` SSE stream until the record reaches the requested state (`PoeWaitTarget::Submitted | Confirmed`). Spec-correct SSE parsing (buffered id commits, 64 KiB line / 256 KiB event caps), reconnect backoff with `last-event-id` resume, `Retry-After` floors, and status normalization; a failed record yields `PoeWaitError::Failed` with the snapshot, a deadline yields `TimedOut` with the last snapshot. The wait deadline bounds every connection attempt, including a silent open connection.
- `StreamingTransport` — an opt-in streaming seam alongside the unchanged `ClientTransport`, with a default implementation for the built-in reqwest transport and `Label309Client::with_transports` to supply both explicitly.
- `estimate` module — exact upper-bound record-size arithmetic for item, Merkle, and sealed record shapes, for quoting before the final record bytes exist. Saturating end to end; pinned to the same cross-SDK parity constants as the TypeScript and Python implementations.

### Changed

- `NamespaceConfig` gains a `stream_transport` field; code constructing it as a struct literal must add the new field. `Label309Client::with_transport` keeps its signature — clients built that way return `StreamingUnsupported` for streaming subscriptions.

## [0.8.0] - 2026-07-02

### Breaking

- `AssertWebhookUrlSafeOptions` now carries two independent loosening axes instead of one. `allow_http_scheme` permits `http://` targets and nothing else; resolved addresses are still range-checked against the blocked-IP list. `allow_private_for_tests` relaxes only the loopback/private/link-local/metadata IP blocklist; `https` is still required. Previously the single opt-in silently disabled the entire blocklist as soon as a caller needed plain HTTP. Migration: if you set the old flag to reach a local listener in tests, set `allow_private_for_tests: true`; if you set it to reach a plain-HTTP endpoint, set `allow_http_scheme: true`.

### Changed

- The `OutboundError::WebhookPurposeRejected` message now points at `assert_webhook_url_safe` plus a pinned connection instead of a `fetch_webhook` function that does not exist in this crate.

## [0.7.1] - 2026-06-18

### Fixed

- Arweave content retrieval now fetches through the `turbo-gateway.com` fast-finality gateway and follows the gateway's same-domain sandbox-subdomain redirects. The redirect follow is SSRF-safe: it only targets the same registrable domain, re-checks the deny-host list on every hop, requires `https`, and caps the chain at three hops. The dead default gateways `ar-io.net` and `g8way.io` are removed.

## [0.7.0] - 2026-06-16

### Added

- Label 309 **inclusion certificates**: build and verify a self-contained, standalone-verifiable proof that a content hash was committed as a leaf of an RFC 9162 SHA-256 Merkle tree whose root was published on Cardano under metadata label 309, plus the COSE / RFC 9162-aligned CBOR proof and the bare IETF inclusion-proof encoding — byte-identical with the TypeScript and Python SDKs.
- Streaming sealed-PoE seal/open for the segmented `chacha20-poly1305-stream64k` content layer, and a resumable upload client with progress, cancel, and abandon.

### Breaking

- Client base URLs now carry the full versioned API root (e.g. `https://gateway.example.com/api/v1`); the client appends only bare resource suffixes. Update your configuration to include the version segment.
- `records::verify` has been removed. A Label 309 verdict must never require trusting a gateway; use this crate's standalone verifier instead.

### Changed

- Dependencies modernized: `sha3` 0.11 → 0.12 (with the `shake` XOF), `getrandom` 0.2 → 0.4, and `toml` 0.8 → 1.x, plus patch bumps to `zeroize`, `uuid`, and `rust_decimal`. No API or wire-format change.

## [0.6.0] - 2026-06-13

### Fixed

- Mixed-case CIDv1 URIs are rejected. The multibase body is decoded verbatim against the case its prefix advertises (`b`/`B` base32, `f`/`F` base16) instead of being case-folded, so a non-canonical CID no longer validates — keeping the verdict in lockstep with the TypeScript and Python SDKs.

## [0.5.0] - 2026-06-12

### Breaking

- `records::verify` no longer accepts `decryption` entries. Recipient verification — decrypting sealed items and re-checking plaintext hashes — is a local operation of the verifier; the HTTP client never transmits decryption credentials to any gateway. Hosted verify endpoints act as public verifiers only.

### Fixed

- `verify_uris` was never accepted by conforming gateways; the verify request now carries the correct `fetch_content` flag.

## [0.4.0] - 2026-06-11

### Changed

- **BREAKING (wire format):** The sealed-PoE construction is finalized: nonce-salted key derivation, a content-hash-bound slot transcript, segmented STREAM content encryption (`chacha20-poly1305-stream64k`), an in-ciphertext passphrase commitment, and passphrase normalization pinned to Unicode 16.0 NFKC. Records sealed by earlier releases do not decrypt or verify under 0.4.0, and vice versa.
- **BREAKING (wire format):** Record fields are de-chunked: `kem_ct` is a single byte string, URIs are plain text strings, and COSE fields are single byte strings. The only remaining chunking is the ledger-imposed ≤64-byte segmentation of the whole record body for transport.
- **BREAKING (verifier):** The verifier returns a four-state verdict (`valid` | `pending` | `unverifiable` | `failed`) and a reworked report schema (camelCase fields, positional `items`/`merkle` results, severity-tagged issues). It enforces transaction-hash and auxiliary-data binding, never fabricates confirmation depth, never follows redirects, and treats a deny-host violation as terminal on the resolve path and per-attempt on the content path. Bytes that fail a URI's own content address are attributed to the provider as `URI_PROVIDER_INTEGRITY_MISMATCH`, distinct from a content-hash failure.
- The structural validator accepts options — supported critical extensions, verifier role, resource bounds, and a passphrase-parameter ceiling — and the error-code registry now holds 76 codes.
- Conformance vectors regenerated under the finalized wire format; transaction vectors are fully bound (transaction hash and auxiliary-data hash).

### Added

- Identity-seed string encoding: `encode_identity_seed` / `parse_identity_seed` for the checksummed `L309-SEED-1…` form (HRP `l309-seed-`, rendered uppercase), with raw-hex input accepted; pinned by a cross-SDK conformance vector.
- New conformance families: carriage, Cardano, KDF, Unicode normalization, seed encoding, and recipient-scan negatives.

## [0.3.0] - 2026-06-06

### Changed

- **BREAKING (wire format):** Implemented the finalized sealed-PoE scheme-1 construction: `slots_mac` now authenticates a header-bound slots transcript hash, content is encrypted under an HKDF-derived `payload_key` (never the CEK directly) with structured AAD on both the recipient-slots and passphrase paths, and the X-Wing per-slot KEK salt binds the reassembled `kem_ct` and the recipient public key. Envelopes sealed under 0.2.0 do not decrypt under 0.3.0.
- **BREAKING:** `slots_to_mac_cbor()` is replaced by the new `sealed_poe::transcript` module (`canonicalize_slots`, `compute_slots_hash`, `ad_content_slots`, `ad_content_passphrase`, `slots_payload_key`, `passphrase_payload_key`, `xwing_kek_salt`).
- Hardened recipient decryption: explicit all-zero X25519 shared-secret rejection folded into a constant-time `kem_ok` bit, CEK-conflict detection across matching slots, per-slot KEK-uniqueness checks, and slot-count / envelope-size bounds enforced before any cryptographic work.
- Passphrase decryption pins the `cardano-poe-pw-norm-v1` normalization profile (NFKC, Unicode 16.0 `White_Space` collapse, trim) and enforces a 4096-byte pre-KDF input cap.

### Added

- A default-on `client` cargo feature gating the HTTP transport: `--no-default-features` yields a transport-free SDK (callers supply their own fetch transport) and drops the `reqwest` dependency.
- Error codes `ENC_SLOTS_DUPLICATE_KEM_MATERIAL`, `ENC_SLOTS_TOO_MANY`, and `ENC_ENVELOPE_TOO_LARGE`, with structural-validator checks that mirror the decrypt-layer bounds.
- Conformance coverage for the finalized construction: transcript, hybrid-KEK-salt, and passphrase-path KATs plus duplicate-KEM-material negatives, byte-identical with the TypeScript and Python SDKs.

## [0.2.0] - 2026-06-04

### Changed

- **BREAKING:** Public API renamed `Cip309*` → `Label309*` (`Cip309Client` → `Label309Client`, `build_cip309_sig_structure` → `build_label309_sig_structure`, `cose_sign1_cip309_*` → `cose_sign1_label309_*`), matching the standard's rename to **Label 309**. No wire-format changes.

## [0.1.0] - 2026-06-02

### Added

- Initial public release of the Label 309 Rust SDK (crate `cardanowall`).
- Byte-parity with the TypeScript and Python SDKs against the shared conformance vectors.
