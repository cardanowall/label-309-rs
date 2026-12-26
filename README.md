# cardanowall — Rust SDK for the Label 309 Proof-of-Existence standard

`cardanowall` is the Rust implementation of the Label 309 Proof-of-Existence (PoE)
toolkit: a standalone structural validator, a public verifier, a recipient
verifier with sealed-PoE decryption, and a gateway-agnostic HTTP client. It is a
**byte-parity sibling** of the TypeScript (`@cardanowall/sdk-ts`) and Python
(`cardanowall-sdk`) SDKs — it independently reproduces the same canonical-CBOR
bytes, validation verdicts, and cryptographic outputs, proven against the same
shared cross-implementation test vectors.

Nothing in this crate trusts a publisher or an issuer server. A proof verifies
from a Cardano transaction's metadata, an optional copy of the content bytes, and
a public blockchain explorer. The HTTP layer is blocking (`reqwest` in blocking
mode) and secure-by-default: every outbound call flows through one egress point
that enforces a protocol/method allowlist, a deny-host policy, bounded response
bodies and timeouts, and an SSRF guard for user-supplied URLs.

The companion `cardanowall` CLI binary is a separate crate built on top of this
SDK.

## What it is

- **A standalone verifier** with three roles, all service-independent:
  - **Structural validator**: `poe_standard::validate_poe_record`, a pure
    function over canonical-CBOR bytes. No I/O, no signatures, no decryption.
  - **Public verifier**: `verifier::verify_tx` resolves a transaction, extracts
    the label-309 record, validates it structurally, verifies record-level
    signatures, and fetches and checks the content the record points to.
  - **Recipient verifier**: the public verifier plus a keyring (recipient
    private keys, passphrases): decrypts a sealed PoE and recomputes plaintext
    hashes.
- **A gateway-agnostic client** (`client::Label309Client`) for any Label 309
  gateway: you pass an explicit base URL and an optional opaque bearer key.
- **The cryptographic building blocks** — hash, KDF, COSE, sealed-PoE,
  recipient encoding, Merkle, and seed-derived identity helpers.

## Install

Add it from crates.io:

```bash
cargo add cardanowall
```

Or track the source repository directly:

```toml
[dependencies]
cardanowall = { git = "https://github.com/cardanowall/label-309-rs" }
```

The crate requires the OS CSPRNG for the secure-by-default sealed-PoE wrap and
uses `rustls` for TLS (no system OpenSSL needed).

## Quick start

### Hash content (byte-identical across the SDK family)

```rust
use cardanowall::hash::{dual_hash, SHA2_256_ID, BLAKE2B_256_ID};
use cardanowall::hex;

let digests = dual_hash(b"contract v3");
println!("{} = {}", SHA2_256_ID, hex::encode(&digests.sha256));
println!("{} = {}", BLAKE2B_256_ID, hex::encode(&digests.blake2b256));
```

For large or streamed input, `hash::dual_hash_stream` computes both digests
without holding the whole input in memory.

### Validate a record structurally (pure, no I/O)

```rust
use cardanowall::poe_standard::{validate_poe_record, ValidateResult, ValidatorOptions};

// `record_bytes` is the canonical-CBOR record, reassembled from the
// label-309 bytes-chunk array (records are tag-259-wrapped on the wire).
match validate_poe_record(&record_bytes, &ValidatorOptions::default()) {
    ValidateResult::Ok { record, warnings, info } => {
        // The record is structurally sound; warnings and info never fail it.
        println!("valid record, {} warning(s), {} info", warnings.len(), info.len());
        let _ = record;
    }
    ValidateResult::Fail { issues } => {
        for issue in issues {
            eprintln!("{}: {}", issue.code.code(), issue.message);
        }
    }
}
```

### Encode a record

`encode_poe_record` reads its own output back through the structural validator
and returns `InvalidRecordError` (its `issues` are the validator's list) for a
record a verifier would reject, so nothing invalid leaves as bytes:

```rust
use cardanowall::poe_standard::{encode_poe_record, EncodeRecordOptions};

let record_bytes = encode_poe_record(&record, &EncodeRecordOptions::default())?;
```

A record that lists a critical extension in `crit` is written only when the
caller names that extension in `EncodeRecordOptions::supported_critical_extensions`.
`encode_record_body_for_signing` gives the body a signature covers (the record
without `sigs`), checked the same way; `encode_signed_record_body` gives the
same bytes without the check, for a verifier that re-encodes a record it has
already validated. To learn the size of a record that is not complete yet, encode
`record.to_cbor()` with `cbor::encode_canonical_cbor`: nothing is judged there.

### Verify a record (standalone: no gateway, no issuer trust)

`verify_tx` reads the transaction from a public chain explorer, binds its bytes
to the hash, takes the label 309 metadata out of it, runs the structural
validator, compares the confirmation depth, verifies the record signatures, and
fetches and checks the content the record points to. It contacts the explorers
and storage gateways of the run and nothing else.

```rust
use cardanowall::verifier::{verify_tx, Verdict, VerifyTxInput};

let input = VerifyTxInput::new("<64 hex characters>");
let report = verify_tx(&input)?;

let exit = report.verdict.exit_code(); // 0 valid, 1 failed, 2 unverifiable, 3 pending
match report.verdict {
    Verdict::Valid => println!("valid"),
    Verdict::Pending => println!("not deep enough yet: {:?}", report.confirmation_depth),
    Verdict::Unverifiable => eprintln!("this run could not establish it"),
    Verdict::Failed => eprintln!("the record is wrong"),
}
// report.record            the decoded Label 309 record
// report.issues            every finding: code, severity, path, message
// report.items, .merkle    one content check per claim
// report.audit_trail       one row per network call of the run
```

`Failed` says the record is wrong, whoever verifies it, with one exception:
beside `SERVICE_INDEPENDENCE_VIOLATION` it speaks of the hosts this run was set
up to use. `Unverifiable` says this
run could not establish something (an explorer or a gateway did not answer, a
limit was reached, a key was not the right one) and another run may. `Pending`
says the transaction is not yet as deep as `confirmation_depth_threshold`
(default 15).

`verify_tx` returns `Err` in three cases only, and none of them is a statement
about the record: an argument was refused before any request was made
(`VerifyRunError::Input`, which names the `field`), the caller gave the run up
(`Cancelled`), or a callback of the caller failed (`Callback`). Everything a
record, an explorer or a gateway can do ends in a report.

Where the run goes is yours to say. Each list is asked in order:

| Field                   | Default                                                                                    |
| ----------------------- | ------------------------------------------------------------------------------------------ |
| `cardano_network`       | `Mainnet` (or `Preprod`)                                                                   |
| `cardano_gateway_chain` | the public Koios endpoint of the network                                                   |
| `blockfrost_project_id` | none; when given, Blockfrost is asked after the Koios chain                                |
| `min_explorers`         | 1; that many explorers must serve the transaction and agree on its block                   |
| `arweave_gateway_chain` | `ARWEAVE_GATEWAY_DEFAULTS`                                                                 |
| `ipfs_gateway_chain`    | none: without one, an `ipfs://` URI is declined                                            |
| `deny_hosts`            | none; hosts the run must not contact (see below)                                           |
| `fetch_content`         | `true`; `false` fetches no content: a claim whose bytes you did not supply is `NotChecked` |

Nothing is sent to a host of `deny_hosts`, and a run that is set up to use one
is `Failed` with `SERVICE_INDEPENDENCE_VIOLATION`. A listed explorer ends the
run before any explorer is asked. A listed storage gateway does not end it: it
is reported at each URI it would have served, and the other gateways and claims
are checked all the same. The list compares names and IP literals and does not
resolve names.

When you already hold the record body and the facts of its block, for instance
from an index, `verify_resolved` runs the same pipeline without asking an
explorer:

```rust
use cardanowall::verifier::{verify_resolved, VerifyResolvedInput};

let input = VerifyResolvedInput::new(tx_hash, metadata_cbor, confirmation_depth, block_time);
let report = verify_resolved(&input)?;
```

The report says that the chain facts are the caller's word
(`chain_fact_sources`). Set `tx_cbor` as well and the body is bound to the
transaction.

#### Sealed records: reading what was sent to you

A sealed item is opened with a keyring. The keyring belongs to the run: every
credential is tried on every sealed item, so there is no index to pair them. The
plaintext reaches you through `on_plaintext`, and only there: it is called once
for an item, after the item was decrypted and its plaintext matched the hashes
of the record, and never for any other outcome. The run waits for it before it
goes on, and when it returns an error, the run ends with
`VerifyRunError::Callback` carrying that error.

```rust
use cardanowall::verifier::{verify_tx, CallbackError, Decryption, VerifyTxInput};

let write = |item_index: usize, plaintext: &[u8]| -> Result<(), CallbackError> {
    std::fs::write(format!("item-{item_index}.bin"), plaintext)?;
    Ok(())
};
let mut input = VerifyTxInput::new("<tx hash>");
input.decryption = Some(vec![Decryption::Recipient {
    recipient_secret_key: my_secret_key, // an X25519 scalar or an X-Wing seed
}]); // or Decryption::Passphrase { passphrase }
input.on_plaintext = Some(&write);
let report = verify_tx(&input)?;
// report.items[0]: content_check Checked, decryption { decrypted: true, plaintext_hash_ok: Some(true) }
```

By then the transaction is bound to its hash and deep enough, the record is
well formed, and the plaintext has the hashes the record names. The verdict is
not in yet: a signature may not hold, and a later item may still fail. Where
you rely on more than the content of that one item, keep the plaintext apart
until the report says `valid`. The report never carries plaintext. Ciphertext
you already hold goes in as `ciphertext_bytes` (item index to bytes), a leaves
list as `merkle_leaves` (index of the commitment to bytes); supplied bytes are
used instead of the URIs.

#### Limits, stopping a run, following it

```rust
use std::sync::atomic::{AtomicBool, Ordering};
use cardanowall::verifier::fetch::Limit;
use cardanowall::verifier::{verify_tx, VerifyProgress, VerifyTxInput};

let stop = AtomicBool::new(false);
let cancel = || stop.load(Ordering::Relaxed);
let follow = |p: VerifyProgress<'_>| {
    println!("{:?}[{}] {}/{:?} from {}", p.claim, p.index, p.received, p.total, p.gateway);
};

let mut input = VerifyTxInput::new(tx_hash);
input.limits.max_fetch_bytes = Some(8 * 1024 * 1024 * 1024);
input.limits.max_total_fetch_bytes = Limit::Unlimited;
input.limits.run_timeout_ms = Limit::Unlimited;
input.cancel = Some(&cancel);
input.on_progress = Some(&follow);
let report = verify_tx(&input)?;
```

| Limit                   | Default               | What it bounds                                                   |
| ----------------------- | --------------------- | ---------------------------------------------------------------- |
| `connect_timeout_ms`    | 10 000                | reaching the server                                              |
| `idle_timeout_ms`       | 30 000                | the longest silence inside one call                              |
| `explorer_timeout_ms`   | 30 000                | one whole call to an explorer                                    |
| `run_timeout_ms`        | 600 000               | the whole run; `Limit::Unlimited` for no limit                   |
| `max_fetch_bytes`       | 64 MiB                | one fetch                                                        |
| `max_total_fetch_bytes` | 8 x `max_fetch_bytes` | all content bytes of the run; `Limit::Unlimited` for no limit    |
| `max_fetch_attempts`    | 256                   | all content requests of the run; `Limit::Unlimited` for no limit |

A download has no time limit of its own: one that is slow and steady succeeds.
The content of an item without `enc` is hashed while it arrives and is never
held, so `max_fetch_bytes` can be raised to any size for it without a cost in
memory. A Merkle leaves list and the ciphertext of a sealed item are held in
memory whole, each up to `max_fetch_bytes`.

An answer that announces more than `max_fetch_bytes` is not read, and one that
turns out to have more is cut there. Neither ends the claim: the next
gateway and the next URI are asked. When nothing else settles the claim, that
fetch is reported at its URI as `CONTENT_FETCH_LIMIT_EXCEEDED`. A limit of the
whole run ends that claim and every later one with the same code.

`cancel` is asked before every request, between the pieces of a body, before
each key derivation and before a callback is called. Once it answers `true` the
run ends with `VerifyRunError::Cancelled` and never with a report, and no
further request is made. The transport is blocking: a read that waits for a
silent server ends at `idle_timeout_ms`, and that is when such a run returns.
`on_progress` is called after each piece of a content body (never for an
explorer, a redirect or supplied bytes); `received` starts again when another
source is read, and `total` is there when the source announced a size. Neither
changes anything in the report.

A build without the `client` feature has no transport of its own: supply one in
`fetch_outbound` (any `FetchTransport`), or every request of the run fails and
the report says so.

### Download the content a record points to

`verify_tx` checks content and keeps none of it. `download_content` is for when
you want the bytes. It asks the `uris` of a claim at the same gateways and under
the same deny list, limits and audit trail as the verifier, writes what arrives
into a target of yours, and checks it against the `hashes` of the record while
it arrives. A connection that drops is continued where it stopped. A gateway
that serves other bytes is passed over, and so is one that keeps breaking off
after a few bytes: three requests in a row that each bring less than 64 KiB, or
a request that the gateways still to be asked would have to pay for out of
`limits.max_fetch_attempts`.

```rust
use std::fs::OpenOptions;
use cardanowall::verifier::fetch::Limit;
use cardanowall::verifier::{
    download_content, verify_tx, DownloadContentOptions, DownloadExpected, DownloadOutcome,
    DownloadProgress, Verdict, VerifyTxInput,
};

let mut input = VerifyTxInput::new("<tx hash>");
input.fetch_content = false;
let report = verify_tx(&input)?;
let items = report.record.as_ref().and_then(|record| record.items.as_deref());
let (Verdict::Valid, Some([item, ..])) = (report.verdict, items) else {
    return Err("nothing to download".into());
};

// Opened for reading as well: the bytes of an earlier call are read back.
let mut file = OpenOptions::new()
    .read(true)
    .write(true)
    .create(true)
    .truncate(true)
    .open("content.bin")?;
let follow = |p: DownloadProgress<'_>| {
    println!("{}/{:?} from {}", p.received, p.total, p.gateway);
};
let mut options = DownloadContentOptions::default();
options.limits.max_fetch_bytes = Some(8 * 1024 * 1024 * 1024);
options.limits.max_total_fetch_bytes = Limit::Unlimited;
options.limits.run_timeout_ms = Limit::Unlimited;
options.on_progress = Some(&follow);

let result = download_content(
    item.uris.as_deref().unwrap_or_default(),
    DownloadExpected::Hashes(&item.hashes),
    &mut file,
    &options,
)?;
match &result.outcome {
    DownloadOutcome::Complete { gateway, .. } => {
        println!("{} bytes from {gateway}", result.received);
    }
    other => eprintln!("{other:?} after {} bytes", result.received),
}
```

The result is a value for everything you have to decide on:

| `outcome`                         | What it says                                                                                                                                                                                                                 | The target holds           |
| --------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------- |
| `Complete { uri, gateway }`       | The expected content arrived. `uri` and `gateway` name the source of its last byte.                                                                                                                                          | the content                |
| `RecordMismatch { uri, gateway }` | `uri` is an address that names its bytes (an `ipfs://` URI with a raw CID), a gateway delivered exactly those, and they do not have the hashes you passed. The record contradicts itself. Never with a judge.                | nothing                    |
| `Unavailable`                     | No source delivered the content.                                                                                                                                                                                             | the first `received` bytes |
| `Limit(limit)`                    | `DownloadLimit::MaxFetchBytes`: no source delivered the content and at least one had more bytes than are accepted. `DownloadLimit::Run(..)` with `RunTimeoutMs`, `MaxTotalFetchBytes` or `MaxFetchAttempts`: the call ended. | the first `received` bytes |

Every result also carries `failures`, one `DownloadFailure { uri, gateway,
reason, host, message }` for each source that did not deliver (`Declined`: the
URI is not fetched at all; `Denied`: the gateway is on the deny list, `host`
names it; `Unreachable`; `Refused`: complete content that is not the expected
one; `TooLarge`), and the `audit_trail` of the call. After anything but
`Complete`, a later call with the same target and `resume_from` set to
`result.received` goes on from there. The bytes of the earlier call are read
back and hashed with the rest, so nothing is taken on trust, and when they turn
out to be wrong everything is fetched again.

What is your own to fix is an `Err(DownloadError)` instead: `Input` for an
argument that cannot be used (it names the `field`, and nothing was asked of the
network), `Target` with the `io::Error` of the target as it was, `Judge` with
the error of the judge, and `Cancelled` when `cancel` answered `true`. A call
that was cancelled has no result. `limits.max_fetch_bytes` is the largest
content that is accepted, however many requests it arrives in. The content is
never held in memory.

A target is anything that implements `DownloadTarget`: `write_all_at(piece,
position)` (stores the whole piece or fails; pieces come in order, `position`
is always the size so far), `truncate(length)` and `read_at(buffer, position)`
(at least one byte, at most `buffer.len()`; asked only for the bytes
`resume_from` names and for a judge). `std::fs::File` is one. To go on in a
file that exists, open it without `truncate(true)`. A target of your own over
something that may take only a part of a piece gives it the rest before it
returns, as `write_all` does. In memory, for content that is small enough to
hold:

```rust
use std::io;
use cardanowall::verifier::DownloadTarget;

#[derive(Default)]
struct Held(Vec<u8>);

impl DownloadTarget for Held {
    fn write_all_at(&mut self, piece: &[u8], position: u64) -> io::Result<()> {
        let start = position as usize;
        let end = start + piece.len();
        if self.0.len() < end {
            self.0.resize(end, 0);
        }
        self.0[start..end].copy_from_slice(piece);
        Ok(())
    }

    fn truncate(&mut self, length: u64) -> io::Result<()> {
        self.0.truncate(length as usize);
        Ok(())
    }

    fn read_at(&mut self, buffer: &mut [u8], position: u64) -> io::Result<usize> {
        let held = self.0.get(position as usize..).unwrap_or_default();
        let count = held.len().min(buffer.len());
        buffer[..count].copy_from_slice(&held[..count]);
        Ok(count)
    }
}
```

The ciphertext of a sealed item has no hash in the record. For it, pass a judge
in place of the hashes. It is called for each complete content that arrives, read
back from the target, until it accepts one or the sources are used up:

```rust
use std::io::Read;
use cardanowall::verifier::{download_content, CallbackError, DownloadExpected};

let judge = |content: &mut dyn Read, length: u64| -> Result<bool, CallbackError> {
    // Ok(true): this is the ciphertext. Ok(false): other bytes, ask the next
    // source. Err when you cannot tell, for instance for want of the right
    // key: the call ends with your error and the target keeps the content.
    let mut ciphertext = Vec::with_capacity(length as usize);
    content.read_to_end(&mut ciphertext)?;
    Ok(opens_with_my_key(&ciphertext))
};
let mut held = Held::default();
let sealed = download_content(uris, DownloadExpected::Judge(&judge), &mut held, &options)?;
```

`cancel` and `on_progress` are those of the verifier: `cancel` is asked before
every request and between the pieces of a body, `on_progress` hears of each
piece after it was written, with the size of the whole content when the answer
names it.

### Inclusion certificates

An inclusion certificate is a JSON file that proves that a content hash is a
leaf of a Merkle tree whose root a Label 309 record committed on chain. Checking
one takes two steps, and they answer different questions.

```rust
use cardanowall::certificate::{
    confirm_inclusion_certificate, verify_inclusion_certificate,
    ConfirmInclusionCertificateOptions, InclusionCertificateConfirmState,
};

let file: serde_json::Value = serde_json::from_str(&text)?;

// 1. The file alone: is it a certificate, and does every proof fold to the
//    root it names?
let math = verify_inclusion_certificate(&file);
// math.ok, math.items (index, leaf, verified, reason), math.anchor_claim,
// math.rejection

// 2. The chain: does the transaction the file names carry that root, for a
//    tree of that size, in a block of that time, on that network?
let options = ConfirmInclusionCertificateOptions::default(); // mainnet
let confirmation = confirm_inclusion_certificate(&file, &options)?;
// confirmation.state, .reason, .math, .chain, .audit_trail
if let (InclusionCertificateConfirmState::Confirmed, Some(chain)) =
    (confirmation.state, &confirmation.chain)
{
    println!("block time {}, {} blocks deep", chain.block_time, chain.confirmation_depth);
}
```

`verify_inclusion_certificate` takes any JSON value, makes no network call and
fails for nothing a file can contain: a value that is not a certificate comes
back with `rejection` (its `reason` and the `path` of the defect). Every item is
recomputed, and an item that fails says why in `reason`. `ok` speaks about the
arithmetic alone. Whatever the file says about itself is the word of whoever
produced it: the `verified` of an item, and `anchor_claim` with its transaction,
its block time and its `explorer_urls`. Show these as claims, never as facts,
and do not send anyone to the links of the file to confirm it.

`confirm_inclusion_certificate` reads the transaction from explorers you choose,
with the options of `verify_tx` (`cardano_network`, `cardano_gateway_chain`,
`blockfrost_project_id`, `min_explorers`, `confirmation_depth_threshold`,
`deny_hosts`, `limits`, `cancel`, `fetch_outbound`). It binds the bytes of the
transaction to its hash, validates the record it carries and looks for the
commitment by root and algorithm. It returns `Err(VerifyRunError)` for an option
that cannot be used, before any request, and for a run that was cancelled;
everything a file, an explorer or the chain can do ends in a result.

| `state`       | What it says                                                 | `reason` (`as_str()`)                                                                                                                            |
| ------------- | ------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------ |
| `Confirmed`   | The math holds and the chain carries what the file names.    | none                                                                                                                                             |
| `Rejected`    | The file is wrong: its math fails, or the chain contradicts. | none (see `math`), `NETWORK_MISMATCH`, `METADATA_NOT_FOUND`, `RECORD_INVALID`, `ROOT_NOT_IN_RECORD`, `TREE_SIZE_MISMATCH`, `BLOCK_TIME_MISMATCH` |
| `Unconfirmed` | This run could not establish it. Another run may.            | `TX_NOT_FOUND`, `PROVIDER_UNAVAILABLE`, `TX_INTEGRITY_MISMATCH`, `INSUFFICIENT_CONFIRMATIONS`                                                    |

A file whose math fails is rejected without a network call. The time to show is
`chain.block_time`: it is read from the chain in this run, like
`chain.block_slot`, `chain.confirmation_depth` and `chain.sources` (what each
explorer said). `chain` is there once the commitment was found in the record.

`read_inclusion_certificate` gives the typed file (`InclusionCertificateV1`) or
the first defect that keeps a value from being one. A producer makes the file
with `build_inclusion_certificate(&anchor, &merkle, &leaves, &targets,
generated_at)`, which refuses an empty list of targets and a root the leaves do
not hash to. A target with an `index` names one of several equal leaves.
`encode_cose_inclusion_proof(&item, &merkle, &anchor)` gives the CBOR proof of
one item; it recomputes the item first and refuses one that does not fold to the
root.

### Seal and open content yourself

The client publishes sealed records for you (see below). The construction is
also available on its own, for a caller that stores the ciphertext itself:

```rust
use std::collections::BTreeMap;
use cardanowall::hash::sha256;
use cardanowall::sealed_poe::{
    ecies_sealed_poe_unwrap, ecies_sealed_poe_wrap, RecipientSecretKeys, SealedKem,
    UnwrapResult, WrapArgs,
};

let hashes = BTreeMap::from([("sha2-256".to_string(), sha256(&content).to_vec())]);
// The KEM is named on every seal. Prefer `Mlkem768X25519` (hybrid post-quantum,
// 1216-byte keys); `X25519` seals to classical 32-byte keys.
let sealed = ecies_sealed_poe_wrap(WrapArgs {
    plaintext: &content,
    hashes: &hashes,
    recipient_public_keys: &[recipient_public_key],
    kem: SealedKem::Mlkem768X25519,
})?;

match ecies_sealed_poe_unwrap(
    &sealed.envelope,
    &sealed.ciphertext,
    &hashes,
    RecipientSecretKeys::Single(&recipient_secret),
    None,
)? {
    // The content the record names: it matched every digest in `hashes`.
    UnwrapResult::Matched { plaintext } => drop(plaintext),
    // WrongRecipientKey, TamperedHeader, TamperedCiphertext or
    // ContentHashMismatch; no plaintext is returned.
    UnwrapResult::NotMatched { reason } => eprintln!("not opened: {reason:?}"),
}
```

Sealing and opening check the content against `hashes` themselves. Sealing
refuses a plaintext that does not match the digests (`EciesSealedPoeError` with
code `CONTENT_HASH_MISMATCH`) before anything is encrypted, and opening never
hands back a plaintext other than the one the record names. A name in `hashes`
that the registry does not know, or a digest of the wrong length, is refused on
both sides before any key work. Sealing takes as many recipients as a reader
accepts (1024 slots and 65536 bytes of envelope, which is 695 classical or 55
hybrid recipients) and refuses more before anything is encrypted; a Cardano
transaction carries less than that. `passphrase_sealed_poe_seal` /
`passphrase_sealed_poe_open` are the same pair for a shared passphrase; opening
refuses Argon2id parameters above `PassphraseOpenLimits` before any memory is
spent.

Content keys, nonces, salts and ephemeral secrets are always drawn fresh from
the operating-system CSPRNG. The variants that take fixed ones, for reproducing
published vectors, live in `sealed_poe::testing`, and the prepares that take a
random source (`seal_prepare_with_rng`, `passphrase_seal_prepare_with_rng`) in
`client::testing`. A seal made with them is predictable, so they are not for
production code and their output never belongs in a published record.

`seal_stream` / `unwrap_stream` (and `passphrase_seal_stream` /
`passphrase_open_stream`) do the same over `Read` and `Write`, chunk by chunk,
without holding the content in memory:

```rust
use cardanowall::sealed_poe::{unwrap_stream, RecipientSecretKeys, UnwrapStreamArgs};

let opened = unwrap_stream(UnwrapStreamArgs {
    envelope: &envelope,
    ciphertext: ciphertext_source,       // impl Read
    plaintext_out: &mut temporary_file,  // impl Write
    hashes: &hashes,
    keys: RecipientSecretKeys::Single(&recipient_secret),
    cancel: None,
});
match opened {
    Ok(()) => rename_into_place(temporary_file)?,
    // `SealedStreamError` names the reason, or keeps the `io::Error` of the
    // source or the target as it is.
    Err(error) => {
        remove(temporary_file)?;
        return Err(error.into());
    }
}
```

Plaintext written by a stream opener is tentative until the call has returned.
It returns `Ok(())` only when every chunk authenticated, the last one was marked
last, and the whole plaintext matched `hashes`; in every other case it returns a
`SealedStreamError`. So write to a private temporary file and rename it into
place only after `Ok(())`, and delete it otherwise. A stream that returns
without an error has flushed its target, so the failed last write of a buffering
writer is reported instead of being lost when the writer is dropped. On the
sealing side the last sealed chunk is held back until the whole input has been
hashed: a ciphertext that was written without an error is complete and matches
`hashes` (a file that changed while it was being sealed fails the seal), and one
that failed has no end and no reader accepts it.

### Sign a record off-host from a master seed

The seed-derived signer holds the Ed25519 secret in-memory and exposes only the
public key and the 64-byte signature, so the gateway never sees a private key:

```rust
use cardanowall::client::Signer;
use cardanowall::seed_derive::signer_from_seed;

let seed = [0u8; 32];                       // the 32-byte master identity seed
let signer = signer_from_seed(&seed)?;       // SeedDeriveError on wrong length
let pubkey = signer.signer_pubkey();         // raw 32-byte Ed25519 public key
let signature = signer.sign(&sig_structure_bytes)?; // 64-byte Ed25519 signature
```

`seed_derive::derive_ed25519_keypair`, `derive_x25519_keypair`, and
`derive_mlkem768x25519_keypair` (hybrid post-quantum X-Wing) expose the same
deterministic identity keys directly.

For a signer that works away from this process (a wallet, an HSM),
`client::prepare_sig_structure` gives the bytes to sign and
`client::assemble_cose_sign1` folds the signature into the record's `sigs`
entry, with the CIP-8 hashed-mode pair `prepare_sig_structure_hashed` /
`assemble_cose_sign1_hashed`. All four refuse a record the structural validator
rejects (`InvalidRecordError`); a record that lists a critical extension in
`crit` is signed only when the `EncodeRecordOptions` passed in names it.

### Talk to a gateway (any Label 309 deployment)

The client targets no default host. You name the gateway with an explicit
`base_url`, the version of the API included. The optional `api_key` is an opaque
bearer, forwarded verbatim as `Authorization: Bearer …` (never validated or
parsed). With no key the client is anonymous and read-only.

```rust
use cardanowall::client::{Label309Client, Label309ClientConfig};

let client = Label309Client::new(Label309ClientConfig {
    base_url: Some("https://gateway.example/api/v1".to_string()),
    api_key: Some("opaque-bearer-token".to_string()),
    ..Label309ClientConfig::default()
})?;

let balance = client.account().balance()?;        // AccountBalance
let record = client.records().get("aabbccdd…")?;  // RecordResource, by tx hash
```

`cardanowall.com` is one example deployment; this SDK works against any gateway
that implements the Label 309 surface. A missing or empty `base_url` is the one
illegal config: the constructor returns `InvalidClientConfigError`.

The remaining field, `timeouts`, holds the two time limits of a request (60 s,
and 330 s for a request that stores a file); an upload gets more time the larger
its body is. The requests of an upload a helper drives (a single-shot upload, a
chunk, a session status read, a session completion, an attempt read) are sent
again after a passing failure (a network error, a timeout, 408, 429, 5xx), up to
four times, waiting at least as long as the gateway's `Retry-After` asks.
`quote`, `uploads`, `publish` and `publish_batch` are sent exactly once; whether
to send them again is the caller's decision.

The built-in transport uses a proxy the environment names (`HTTP_PROXY`,
`HTTPS_PROXY`, `ALL_PROXY`, less the hosts in `NO_PROXY`) for every host except
this machine: a request to `localhost`, to an address in 127.0.0.0/8 or to `::1`
is always sent directly, so a gateway on the same machine is never reached
through a proxy. A transport you plug in decides for itself.

### Publish a proof

Publishing runs through the gateway, which owns the whole priced pipeline —
quote, storage upload, Cardano submission. The `poe` namespace exposes it as a
handful of one-call helpers; the SDK builds the canonical-CBOR record
client-side and never holds a chain key.

For a hash-only anchor, `client.poe().publish_content(...)` /
`publish_prehashed(...)` take a `quote_id` from `client.poe().quote(...)`.
`PublishContentInput` co-hashes the content under several algorithms via
`hash_algs` (e.g. `sha2-256` + `blake2b-256`, bound into one item), and both
content inputs accept optional `uris` (already-pinned `ar://` / `ipfs://`
content mirrors) and a `supersedes` link to an earlier record. The sealed-PoE
and Merkle helpers below quote **internally** from an exact-width record-size
estimate, so there is no quote id to thread through.

#### Sealed PoE — two phases with crash-safe resume

Sealing is randomized and the ciphertext upload is paid work, so a naive
encrypt-then-publish call re-encrypts and re-pays on every retry. The two-phase
surface splits at that seam: `seal_prepare` is pure and offline and yields a
portable artifact you can persist; `submit_sealed` does the online quote →
upload → publish. When it fails, the `SubmitSealedError` holds what the retry
needs: the prepared seal, an `UploadReceipt` for each ciphertext already stored,
the session of a chunked upload that was interrupted, and the record bytes once
they existed.

```rust
use cardanowall::client::{
    seal_prepare, PreparedSeal, SealPrepareInput, SealPrepareItem, SubmitSealedInput,
};

// Phase 1 — pure, offline: hash + encrypt every item to the recipient set.
let content = b"contract v3".to_vec();
let prepared = seal_prepare(&SealPrepareInput::new(
    vec![SealPrepareItem::new(&content)],
    vec![recipient],                          // 1216-byte X-Wing key (or 32-byte X25519)
))?;

// The artifact is portable: persist it as canonical `prepared_seal_json_v1`, so
// a crash before the upload never forces a re-encrypt.
let json = prepared.to_json();
let prepared = PreparedSeal::from_json(&json)?;   // reloads + verifies the fingerprint and the envelope bounds

// Phase 2 — online: quote internally, cap the spend, upload, publish. On a
// failure, the retry is the same input plus the three things the error holds,
// now or in a later run that restored them from disk.
let mut input = SubmitSealedInput::new(&prepared).with_max_usd_micros(2_000_000); // ≤ $2.00
let submission = match client.poe().submit_sealed(&input) {
    Ok(submission) => submission,
    Err(err) => {
        input.uploaded = err.uploads;             // ciphertexts already stored and paid for
        input.upload_session = err.upload_session; // a chunked upload that was cut short
        input.record_bytes = err.record_bytes;     // the record, once it was assembled
        client.poe().submit_sealed(&input)?
    }
};

println!(
    "published {} ({} record bytes on chain)",
    submission.response.id,
    submission.record_bytes.len(),
);
```

Always pass all three. When it is not known whether a publish went through,
`record_bytes` is what keeps the retry from paying twice: the gateway recognises
a record it already has, and a record assembled again may have other bytes,
because a signer need not sign the same way twice. Without `record_bytes` the
retry runs with the same signer, `supersedes` and price cap as the first call.

A killed process leaves no error to read `record_bytes` from. The next run then
assembles the record again, which gives the same bytes as long as the signer
gives the same signature. If yours does not (a remote signer may randomise), let
it store each signature before it returns it, and return the stored one when it
is asked to sign the same bytes again.

To survive a killed process as well, store the prepared seal before the submit
and pass `with_on_uploaded(...)`: the callback gets each receipt as soon as that
upload is final, before the next one starts. A large ciphertext travels in
chunks, and `with_on_upload_session(...)` gets its session before the first one:
passed back as `upload_session`, it continues the upload from the chunks the
gateway holds.

A quote passed in with `with_quote(...)` is a price the user has seen, so it is
also the cap unless `with_max_usd_micros(...)` sets one. The cap is checked
against the quote before anything is stored, and then before each further upload
and before the publish, against what storage was charged so far, plus a forecast
for the files still to be stored, plus what the publish will charge. One upload
can still cost more than was quoted for it, because the gateway names its charge
afterwards; nothing further is spent then.

`client.poe().quote_prepared_seal(...)` prices a prepared seal without uploading
anything (a UI price preview), and `client.poe().publish_sealed(...)` is the
one-shot wrapper for when nothing needs to survive a crash. Its error carries
the prepared seal it made, and the retry is the same call with that error put
into the input (`input.retry = Some(err)`, or `input.with_retry(err)`): it never
encrypts, stores or publishes twice. For an air-gapped
flow, `sealed_record` / `encode_sealed_record` assemble and encode the record
from prepared material plus the uploaded URIs with no network at all.

#### Passphrase-sealed PoE

To deliver to someone who has no Label 309 identity, seal to a **shared
passphrase** instead of recipient keys: anyone who knows it can open the record,
with no delivery address involved. The two-phase `passphrase_seal_prepare` +
`submit_passphrase_sealed` surface (and the `quote_prepared_passphrase_seal`
preview) mirrors the recipient flow: the same receipts, upload session and
record bytes on failure, the same `SealedSubmission` result, and a portable form
of its own (`PreparedPassphraseSeal::to_json` / `from_json`, which never holds
the passphrase). Here is the one-shot wrapper, with the same `retry`, co-hashing
the item under both algorithms:

```rust
use cardanowall::client::{PublishPassphraseSealedInput, SealPrepareItem, SupportedHashAlg};

// Read the passphrase from the environment (or a prompt) — never a
// source-embedded literal.
let content = b"quarterly numbers".to_vec();
let passphrase = std::env::var("SEAL_PASSPHRASE")?;

let submission = client.poe().publish_passphrase_sealed(
    &PublishPassphraseSealedInput::new(vec![SealPrepareItem::new(&content)], passphrase)
        .with_hash_algs(vec![SupportedHashAlg::Sha2_256, SupportedHashAlg::Blake2b256])
        .with_max_usd_micros(500_000),        // ≤ $0.50
)?;
println!("sealed to a passphrase: {}", submission.response.id);
```

A recipient opens it by supplying the passphrase to the verifier
(`Decryption::Passphrase { passphrase }` in the `VerifyTxInput` keyring); the
passphrase joins the same keyring as any recipient key and is tried against
every sealed item.

#### Merkle batch

`publish_merkle` commits N leaf hashes under one RFC 9162 root, uploads the
canonical leaves-list, and binds the root + leaf count. It quotes internally and
enforces the price cap, before the upload and again once the leaves-list is
stored; the response carries the exact published record bytes.

A caller who stores content with `upload_resumable` and publishes it in a second
call gets the same sum from `price_after_storing`: what the storage was charged
plus what the publish will charge, to hold against the agreed price before
publishing. With several files, `price_while_storing` gives it before each
upload: a file that is not stored yet, or was stored before this publish, counts
with its share of the quoted storage.

```rust
use cardanowall::client::{MerkleLeaf, PublishMerkleInput};

let leaves = vec![
    MerkleLeaf::Hex("11".repeat(32)),         // 64-hex leaf digests
    MerkleLeaf::Hex("22".repeat(32)),
];
let published = client.poe().publish_merkle(
    &PublishMerkleInput::new(leaves)
        .with_leaf_alg("sha2-256")            // advisory: how the leaves were hashed
        .with_max_usd_micros(1_000_000),      // ≤ $1.00
)?;
println!("root {} over {} leaves", published.root, published.leaf_count);
```

## API overview

| Module                       | Surface                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| ---------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `hash`                       | `sha256`, `blake2b256`, `dual_hash`, `dual_hash_stream`; `SHA2_256_ID`, `BLAKE2B_256_ID`                                                                                                                                                                                                                                                                                                                                                                                             |
| `poe_standard`               | `validate_poe_record`, `encode_poe_record`, `encode_record_body_for_signing`, `encode_signed_record_body`; `PoeRecord`, `EncodeRecordOptions`, `InvalidRecordError`, `ValidateResult`, `ValidatorOptions`, `ErrorCode`                                                                                                                                                                                                                                                               |
| `verifier`                   | `verify_tx`, `verify_resolved`, `VerifyTxInput`, `VerifyResolvedInput`, `VerifyReport`, `VerifyRunError`, `Verdict`, `Profile`, `Decryption`, `VerifyProgress`; `fetch::VerifyLimits`, `fetch::FetchTransport`; `verify_record_signatures`, `extract_label_309_metadata`, `resolve_cardano_tx`, `verify_report_to_dict`; `download_content`, `DownloadContentOptions`, `DownloadExpected`, `DownloadTarget`, `DownloadResult`, `DownloadOutcome`, `DownloadFailure`, `DownloadError` |
| `certificate`                | `verify_inclusion_certificate`, `confirm_inclusion_certificate`, `ConfirmInclusionCertificateOptions`, `read_inclusion_certificate`, `build_inclusion_certificate`, `encode_cose_inclusion_proof`, `encode_ietf_inclusion_proof`; `InclusionCertificateV1`, `InclusionCertificateVerifyResult`, `InclusionCertificateConfirmResult`, and the constants a certificate carries verbatim                                                                                                |
| `client`                     | `Label309Client`, `Label309ClientConfig`; namespaces `poe()` / `records()` / `account()`; publish helpers (`publish_content` with `hash_algs` co-hashing + `uris`, `publish_merkle`, two-phase `seal_prepare` + `submit_sealed`, and the passphrase seal `passphrase_seal_prepare` + `submit_passphrase_sealed` / one-shot `publish_passphrase_sealed`), `Signer`, off-host signing helpers, `Label309HttpError`, `ProblemDetails`                                                   |
| `seed_derive`                | `signer_from_seed`, `derive_ed25519_keypair`, `derive_x25519_keypair`, `derive_mlkem768x25519_keypair`                                                                                                                                                                                                                                                                                                                                                                               |
| `sealed_poe`                 | `ecies_sealed_poe_wrap`, `ecies_sealed_poe_unwrap`, `ecies_sealed_poe_trial_decrypt`, `seal_stream` / `unwrap_stream`, the passphrase pair and its streams, `SealedStreamError`, envelope/slots/kem/aead; `testing` holds the seals with fixed secrets, for reproducing published vectors only                                                                                                                                                                                       |
| `recipient`                  | `encode_age_x25519_recipient`, `encode_age_xwing_recipient`, `parse_age_recipient`, bech32 helpers                                                                                                                                                                                                                                                                                                                                                                                   |
| `merkle`                     | `merkle_root`, `merkle_inclusion_proof`, `verify_inclusion`, `encode_leaves_list` / `decode_leaves_list`                                                                                                                                                                                                                                                                                                                                                                             |
| `kdf`                        | `hkdf_sha256`, `argon2id_v13`                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| `cbor`, `cose`, `hex`, `ids` | canonical CBOR, COSE_Sign1, hex, wire identifiers                                                                                                                                                                                                                                                                                                                                                                                                                                    |

The crate denies `unsafe_code` and missing docs; `cargo doc` is the exhaustive,
always-current reference.

### Conformance profiles

The verifier reports a record at the highest profile it could check, in strict
superset order: `core` (hash / uris / merkle) → `signed` (adds record-level
`sigs[]`) → `sealed` (adds the `enc` envelope structure) → `recipient-sealed`
(adds byte-level decryption with a recipient key, the default). A lower-profile
verifier that meets a higher-profile field emits an info issue and continues; it
never reports the record invalid.

## Cross-implementation parity

This crate is a **byte-parity twin** of `@cardanowall/sdk-ts` and
`cardanowall-sdk` (Python). The three implementations are tested against the same
shared known-answer-test vectors and a captured mainnet record corpus:

- the **canonical CBOR** of an encoded record is identical bit-for-bit;
- `validate_poe_record` returns the **same verdict and error codes**;
- `verify_tx`'s report serialises (via `verify_report_to_dict`) to the
  **same JSON document** the TS and Python SDKs emit for the same transaction:
  the same members with the same values (the order of an object's members is
  not part of it);
- the **seed-derivation** `info` labels and outputs match, so one master seed
  yields the same identity keys in every SDK;
- the sealed-PoE wrap/unwrap and the X-Wing (ML-KEM-768 + X25519) hybrid KEM
  produce identical wire bytes.

Picking Rust, TypeScript, or Python is an ergonomics decision, not a
compatibility one.

## Standard and service independence

A Label 309 proof is verifiable with no cooperation from whoever published it:

1. fetch the transaction's label-309 metadata from any public Cardano explorer;
2. reassemble and structurally validate the record (`validate_poe_record`);
3. verify record-level signatures, fetch the content the record points to and
   compare it with the record's hashes and, for a sealed PoE, decrypt with the
   recipient key and recompute plaintext hashes.

`verify_tx` performs all three. No issuer server is contacted, and a deny-host
policy lets a verifier prove this by blocking any vendor host outright. The
records are stored on-chain as a CBOR bytes-chunk array under metadata label 309
(tag-259-wrapped); reassemble before validating — the helpers in `poe_standard`
do this for you.

## Relation to the other packages

- **`@cardanowall/crypto-core`** — closed-catalogue cryptographic primitives
  (hash, KDF, signature, KEM, AEAD, CBOR, COSE, sealed-PoE, Merkle, recipient
  encoding, seed derivation). The portable building blocks.
- **`@cardanowall/poe-standard`** — the Label 309 wire-format library: record
  schema, canonical-CBOR encoder, pure structural validator, error-code
  catalogue.
- **`@cardanowall/sdk-ts`** — the browser + Node TypeScript SDK: verifier,
  agnostic client, off-host signing, seed-derived identity helpers.
- **`cardanowall-sdk`** — the Python SDK: a byte-identical parity twin of
  `sdk-ts`.
- **`cardanowall` (this crate)** — the Rust SDK: the byte-parity twin in Rust,
  blocking HTTP, secure-by-default egress. The `cardanowall` CLI is a separate
  crate built on it.

## License

Apache-2.0.
