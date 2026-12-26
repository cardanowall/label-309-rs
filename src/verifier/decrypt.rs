//! The claim of a sealed item: its ciphertext opens with a credential of the
//! keyring, and the plaintext has every digest the item commits to.
//!
//! The ciphertext is obtained like every other claim's bytes (the copy the
//! caller supplied, or the copies the item's URIs point to), and each copy is
//! opened with every credential of the shape the item takes: recipient keys
//! for an item sealed to slots, passphrases for one sealed to a passphrase.
//!
//! What a copy that does not open means depends on what failed:
//!
//! - no slot accepts a key, or the authenticated header does not hold: that
//!   is decided by what is on chain, so no other copy could change it;
//! - the plaintext is not the content the item's hashes name: the copy
//!   opened under the authenticated envelope, which attributes it to the
//!   record by itself, so the walk ends and the record is condemned;
//! - the stream is broken: wrong bytes, held against the record when they
//!   are attributable and against the gateway otherwise;
//! - on the passphrase path, a key that does not reproduce the commitment at
//!   the head of the blob: a mistyped passphrase and an altered blob look the
//!   same, so this counts against the bytes only once another copy proved a
//!   passphrase right.
//!
//! A key is derived from a passphrase only when a copy is in hand that could
//! be a ciphertext at all, once per passphrase for the item, and only after
//! the run was asked whether it still stands: Argon2id is the one expensive
//! step, and a record must not be able to make a verifier run it for nothing.
//!
//! The crypto layer owns both paths whole: normalization, Argon2id, the
//! constant-time commitment check, the chunked open, and the comparison of
//! the plaintext with the item's hashes.

use std::collections::BTreeMap;

use zeroize::Zeroizing;

use crate::cbor::CborValue;
use crate::poe_standard::{EncScheme1, EncryptionEnvelope, ErrorCode, ItemEntry, PathSegment};
use crate::sealed_poe::{
    derive_passphrase_cek, ecies_sealed_poe_unwrap, normalize_passphrase, open_with_passphrase_cek,
    sealed_envelope_from_parsed, DerivePassphraseCekArgs, EciesSealedPoeError,
    EciesSealedPoeErrorCode, ParsedEnvelope, ParsedSlot, PassphraseCekOpenArgs,
    PassphraseCekOpenResult, PassphraseOpenLimits, PassphraseSealedEnvelope, RecipientSecretKeys,
    SealedOpenFailureReason, UnwrapResult,
};
use crate::verifier::content::{
    walk_claim, Claim, ClaimContext, ClaimOutcome, ClaimWalk, Judgement, RunStopped,
};
use crate::verifier::digests::InMemory;
use crate::verifier::issues::{key, IssueClass};
use crate::verifier::types::{
    ContentCheck, DecryptionOutcome, OnPlaintext, ProgressClaim, VerifyRunError,
};

/// What the check of one sealed item came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ItemDecryptionResult {
    /// The status of the item's content claim.
    pub content_check: ContentCheck,
    /// What decryption came to.
    pub decryption: DecryptionOutcome,
}

/// The plaintext of an item that opened. It is wiped when it is dropped and
/// never printed.
struct Plaintext(Zeroizing<Vec<u8>>);

/// A credential or an envelope the crypto layer refuses to work with.
struct InputFailure {
    code: ErrorCode,
    message: String,
}

/// What opening one copy with one credential set came to.
enum OpenOutcome {
    /// The copy opened and the plaintext is the content the hashes name.
    Opened(Plaintext),
    /// Every key and tag held, and the plaintext is another content.
    OtherPlaintext,
    /// No slot accepts a key of the keyring.
    NotARecipient,
    /// A slot opened, and the authenticated header does not hold.
    HeaderAltered,
    /// The key does not reproduce the commitment at the head of the blob.
    KeyCommitmentMismatch,
    /// The bytes are not an intact ciphertext.
    StreamBroken,
    /// The crypto layer refused the input. `None` stands for a refusal that
    /// is already on the list of the item.
    Refused(Option<InputFailure>),
}

/// A finding that ends the walk of the item. Three are about the envelope
/// and the credential, which no other copy of the ciphertext changes: no
/// slot accepts a key, the authenticated header does not hold, the crypto
/// layer refuses the input. The fourth is about a copy that opened under the
/// authenticated envelope to another plaintext: the envelope itself
/// attributes that copy to the record.
enum Final {
    OtherPlaintext,
    NotARecipient,
    HeaderAltered,
    Refused(Option<InputFailure>),
}

/// Codes of the wire registry pass through; every other refusal of the
/// crypto layer means the key could not be derived.
fn refusal(error: &EciesSealedPoeError) -> InputFailure {
    let code = match error.code {
        EciesSealedPoeErrorCode::EncPassphraseUnnormalizable => {
            ErrorCode::EncPassphraseUnnormalizable
        }
        EciesSealedPoeErrorCode::EncPassphraseEmpty => ErrorCode::EncPassphraseEmpty,
        _ => ErrorCode::KdfDerivationFailed,
    };
    InputFailure {
        code,
        message: error.message.clone(),
    }
}

/// The key path of an envelope: slots, or a passphrase.
fn is_slots_path(enc: &EncryptionEnvelope) -> bool {
    match enc {
        EncryptionEnvelope::Scheme1(scheme1) => scheme1.slots.is_some(),
        EncryptionEnvelope::Opaque(CborValue::Map(entries)) => entries.iter().any(|entry| {
            matches!(entry, (CborValue::Text(name), CborValue::Array(_)) if name == "slots")
        }),
        EncryptionEnvelope::Opaque(_) => false,
    }
}

fn to_parsed_envelope(enc: &EncScheme1) -> ParsedEnvelope {
    ParsedEnvelope {
        scheme: i64::try_from(enc.scheme).ok(),
        aead: Some(enc.aead.clone()),
        kem: enc.kem.clone(),
        nonce: Some(enc.nonce.clone()),
        slots: enc.slots.as_ref().map(|slots| {
            slots
                .iter()
                .map(|slot| ParsedSlot {
                    epk: slot.epk.clone(),
                    kem_ct: slot.kem_ct.clone(),
                    wrap: slot.wrap.clone(),
                })
                .collect()
        }),
        slots_mac: enc.slots_mac.clone(),
    }
}

type Hashes = BTreeMap<String, Vec<u8>>;

fn open_with_recipient_keys(
    enc: &EncryptionEnvelope,
    hashes: &Hashes,
    ciphertext: &[u8],
    secret_keys: &[Vec<u8>],
) -> OpenOutcome {
    // An envelope this verifier cannot read as a sealed one never opens,
    // whatever the bytes are.
    let envelope = match enc {
        EncryptionEnvelope::Scheme1(scheme1) => {
            sealed_envelope_from_parsed(&to_parsed_envelope(scheme1))
        }
        EncryptionEnvelope::Opaque(_) => None,
    };
    let Some(envelope) = envelope else {
        return OpenOutcome::HeaderAltered;
    };
    let unwrapped = ecies_sealed_poe_unwrap(
        &envelope,
        ciphertext,
        hashes,
        RecipientSecretKeys::Multi(secret_keys),
        None,
    );
    match unwrapped {
        Err(error) => OpenOutcome::Refused(Some(refusal(&error))),
        Ok(UnwrapResult::Matched { plaintext }) => {
            OpenOutcome::Opened(Plaintext(Zeroizing::new(plaintext)))
        }
        Ok(UnwrapResult::NotMatched { reason }) => match reason {
            SealedOpenFailureReason::WrongRecipientKey => OpenOutcome::NotARecipient,
            SealedOpenFailureReason::TamperedHeader => OpenOutcome::HeaderAltered,
            SealedOpenFailureReason::TamperedCiphertext => OpenOutcome::StreamBroken,
            SealedOpenFailureReason::ContentHashMismatch => OpenOutcome::OtherPlaintext,
        },
    }
}

/// The commitment (32 bytes) and the tag of the one chunk an empty plaintext
/// seals to (16 bytes): no blob of the passphrase path is shorter.
const SHORTEST_PASSPHRASE_BLOB: usize = 32 + 16;

#[cfg(test)]
thread_local! {
    /// How many keys this thread derived from a passphrase.
    pub(crate) static KEY_DERIVATIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Derive the key of one passphrase: the one expensive step of the path.
fn derive_key(
    envelope: Option<&PassphraseSealedEnvelope>,
    passphrase: &str,
) -> Result<Zeroizing<[u8; 32]>, InputFailure> {
    #[cfg(test)]
    KEY_DERIVATIONS.with(|count| count.set(count.get() + 1));
    let Some(envelope) = envelope else {
        return Err(InputFailure {
            code: ErrorCode::KdfDerivationFailed,
            message: "the envelope does not carry a complete set of key-derivation parameters"
                .to_string(),
        });
    };
    derive_passphrase_cek(DerivePassphraseCekArgs {
        envelope,
        passphrase,
        limits: PassphraseOpenLimits::default(),
    })
    .map_err(|error| refusal(&error))
}

fn open_with_key(
    envelope: &PassphraseSealedEnvelope,
    hashes: &Hashes,
    blob: &[u8],
    cek: &[u8; 32],
) -> OpenOutcome {
    let opened = open_with_passphrase_cek(PassphraseCekOpenArgs {
        envelope,
        cek,
        blob,
        hashes,
    });
    match opened {
        Err(error) => OpenOutcome::Refused(Some(refusal(&error))),
        Ok(PassphraseCekOpenResult::Opened { plaintext }) => {
            OpenOutcome::Opened(Plaintext(Zeroizing::new(plaintext)))
        }
        Ok(PassphraseCekOpenResult::ContentHashMismatch) => OpenOutcome::OtherPlaintext,
        Ok(PassphraseCekOpenResult::KeyCommitmentFailed) => OpenOutcome::KeyCommitmentMismatch,
        Ok(PassphraseCekOpenResult::BlobFailed) => OpenOutcome::StreamBroken,
    }
}

const STREAM_BROKEN: &str =
    "the bytes are not an intact ciphertext of this item: they do not decrypt";
const TYPO_OR_TAMPERING: &str =
    "no passphrase of the keyring opens the ciphertext: either the passphrase is wrong, or the \
     ciphertext was altered. The bytes cannot tell the two apart";

/// What the outcomes of every credential over one copy mean together. One
/// success outweighs every failure; a finding about the item itself
/// outweighs one about the bytes.
fn judge_copy(outcomes: Vec<OpenOutcome>) -> Judgement<Plaintext, Final> {
    let mut opened = None;
    let mut other_plaintext = false;
    let mut header_altered = false;
    let mut not_a_recipient = false;
    let mut refused: Option<Option<InputFailure>> = None;
    let mut stream_broken = false;
    for outcome in outcomes {
        match outcome {
            OpenOutcome::Opened(plaintext) => {
                opened.get_or_insert(plaintext);
            }
            OpenOutcome::OtherPlaintext => other_plaintext = true,
            OpenOutcome::HeaderAltered => header_altered = true,
            OpenOutcome::NotARecipient => not_a_recipient = true,
            OpenOutcome::Refused(failure) => {
                refused.get_or_insert(failure);
            }
            OpenOutcome::StreamBroken => stream_broken = true,
            OpenOutcome::KeyCommitmentMismatch => {}
        }
    }
    if let Some(plaintext) = opened {
        return Judgement::Accept(plaintext);
    }
    if other_plaintext {
        return Judgement::Final(Final::OtherPlaintext);
    }
    if header_altered {
        return Judgement::Final(Final::HeaderAltered);
    }
    if not_a_recipient {
        return Judgement::Final(Final::NotARecipient);
    }
    if let Some(failure) = refused {
        return Judgement::Final(Final::Refused(failure));
    }
    Judgement::Reject {
        code: ErrorCode::TamperedCiphertext,
        message: if stream_broken {
            STREAM_BROKEN
        } else {
            TYPO_OR_TAMPERING
        }
        .to_string(),
        unsure: !stream_broken,
    }
}

/// Report the refusals of the item: one issue per code, in the order of the
/// registry, each with the first message of that code. Returns the first
/// code.
fn report_refused(
    refused: &[InputFailure],
    enc_path: &[PathSegment],
    ctx: &ClaimContext<'_, '_>,
) -> Option<ErrorCode> {
    let mut codes: Vec<ErrorCode> = Vec::new();
    for failure in refused {
        if !codes.contains(&failure.code) {
            codes.push(failure.code);
        }
    }
    codes.sort_by_key(|code| code.registry_index());
    for code in &codes {
        if let Some(first) = refused.iter().find(|failure| failure.code == *code) {
            ctx.issues
                .add(*code, enc_path.to_vec(), first.message.clone());
        }
    }
    codes.first().copied()
}

const fn unopened(code: ErrorCode) -> ItemDecryptionResult {
    ItemDecryptionResult {
        content_check: ContentCheck::NotChecked,
        decryption: DecryptionOutcome {
            decrypted: false,
            plaintext_hash_ok: None,
            code: Some(code),
        },
    }
}

const NOT_LOOKED_AT: ItemDecryptionResult = ItemDecryptionResult {
    content_check: ContentCheck::NotChecked,
    decryption: DecryptionOutcome {
        decrypted: false,
        plaintext_hash_ok: None,
        code: None,
    },
};

/// Check the sealed item at `item_index` with the keyring of the run:
/// obtain its ciphertext (the copy the caller supplied, or the copies its
/// URIs point to), open it, and hand the plaintext to `on_plaintext` once it
/// matched every digest the item commits to. What is found is reported to
/// the issues of `ctx`.
///
/// # Errors
///
/// [`VerifyRunError::Cancelled`] when the caller gave the run up, and
/// [`VerifyRunError::Callback`] when `on_plaintext` failed.
pub fn decrypt_item(
    item: &ItemEntry,
    item_index: usize,
    recipient_secret_keys: &[Vec<u8>],
    passphrases: &[String],
    supplied: Option<&[u8]>,
    on_plaintext: Option<&OnPlaintext<'_>>,
    ctx: &ClaimContext<'_, '_>,
) -> Result<ItemDecryptionResult, VerifyRunError> {
    let claim = Claim {
        kind: ProgressClaim::Items,
        index: item_index,
    };
    let item_path = claim.path();
    let mut enc_path = claim.path();
    enc_path.push(key("enc"));
    let Some(enc) = &item.enc else {
        // A plain item has nothing to open.
        return Ok(NOT_LOOKED_AT);
    };
    let slots = is_slots_path(enc);

    let holds_none = if slots {
        recipient_secret_keys.is_empty()
    } else {
        passphrases.is_empty()
    };
    if holds_none {
        ctx.issues.add(
            ErrorCode::WrongDecryptionInputShape,
            enc_path,
            if slots {
                "the item is sealed to recipient keys and the keyring holds none"
            } else {
                "the item is sealed to a passphrase and the keyring holds none"
            },
        );
        return Ok(unopened(ErrorCode::WrongDecryptionInputShape));
    }
    if supplied.is_none() && !ctx.fetch_content {
        return Ok(NOT_LOOKED_AT);
    }

    // A passphrase the profile refuses is refused before anything is
    // fetched: no ciphertext could make it usable.
    let mut refused: Vec<InputFailure> = Vec::new();
    let mut usable: Vec<&str> = Vec::new();
    if !slots {
        for passphrase in passphrases {
            match normalize_passphrase(passphrase) {
                Ok(_) => usable.push(passphrase),
                Err(error) => refused.push(refusal(&error)),
            }
        }
        if usable.is_empty() {
            let code = report_refused(&refused, &enc_path, ctx);
            return Ok(unopened(code.unwrap_or(ErrorCode::KdfDerivationFailed)));
        }
    }

    let hashes: Hashes = item.hashes.iter().cloned().collect();
    let passphrase_envelope = match enc {
        EncryptionEnvelope::Scheme1(scheme1) => scheme1.passphrase_envelope(),
        EncryptionEnvelope::Opaque(_) => None,
    };

    // The key of each usable passphrase, derived when a copy first needs it:
    // `None` while it was not asked for, `Some(None)` once it was refused.
    let mut keys: Vec<Option<Option<Zeroizing<[u8; 32]>>>> = usable.iter().map(|_| None).collect();

    let mut judge = |blob: &[u8]| -> Result<Judgement<Plaintext, Final>, RunStopped> {
        if slots {
            return Ok(judge_copy(vec![open_with_recipient_keys(
                enc,
                &hashes,
                blob,
                recipient_secret_keys,
            )]));
        }
        // Too short to be a ciphertext under any key: no key is derived for
        // it.
        if blob.len() < SHORTEST_PASSPHRASE_BLOB {
            return Ok(judge_copy(vec![OpenOutcome::StreamBroken]));
        }
        let mut outcomes: Vec<OpenOutcome> = Vec::new();
        for (passphrase, known) in usable.iter().zip(keys.iter_mut()) {
            if known.is_none() {
                // Argon2id takes time and memory: the run is asked first
                // whether it still stands.
                ctx.check_run()?;
                *known = Some(match derive_key(passphrase_envelope.as_ref(), passphrase) {
                    Ok(cek) => Some(cek),
                    Err(failure) => {
                        refused.push(failure);
                        None
                    }
                });
            }
            let (Some(Some(cek)), Some(envelope)) = (known.as_ref(), passphrase_envelope.as_ref())
            else {
                continue;
            };
            let outcome = open_with_key(envelope, &hashes, blob, cek);
            // A key that reproduces the commitment is the right one,
            // whatever the rest of the blob then turns out to be.
            let is_another_key = matches!(outcome, OpenOutcome::KeyCommitmentMismatch);
            outcomes.push(outcome);
            if !is_another_key {
                break;
            }
        }
        if outcomes.is_empty() {
            // No passphrase gave a key: the refusals are on the list.
            outcomes.push(OpenOutcome::Refused(None));
        }
        Ok(judge_copy(outcomes))
    };

    let outcome = walk_claim(
        ctx,
        ClaimWalk {
            claim,
            uris: item.uris.as_deref().unwrap_or_default(),
            supplied,
            what: "ciphertext",
            taking: &InMemory,
            judge: &mut judge,
        },
    )?;

    Ok(match outcome {
        ClaimOutcome::Accepted(plaintext) => {
            if ctx.egress.is_cancelled() {
                return Err(VerifyRunError::Cancelled);
            }
            if let Some(on_plaintext) = on_plaintext {
                if let Err(failure) = on_plaintext(item_index, plaintext.0.as_slice()) {
                    // A caller that gave the run up and then failed gave the
                    // run up.
                    return Err(if ctx.egress.is_cancelled() {
                        VerifyRunError::Cancelled
                    } else {
                        VerifyRunError::Callback(failure)
                    });
                }
            }
            ItemDecryptionResult {
                content_check: ContentCheck::Checked,
                decryption: DecryptionOutcome {
                    decrypted: true,
                    plaintext_hash_ok: Some(true),
                    code: None,
                },
            }
        }
        ClaimOutcome::Condemned { code, message, .. } => {
            ctx.issues
                .add_as(code, enc_path, message, None, Some(IssueClass::Record));
            ItemDecryptionResult {
                content_check: ContentCheck::Mismatched,
                decryption: DecryptionOutcome {
                    decrypted: false,
                    plaintext_hash_ok: None,
                    code: Some(code),
                },
            }
        }
        ClaimOutcome::Final(Final::OtherPlaintext) => {
            ctx.issues.add(
                ErrorCode::UriIntegrityMismatch,
                item_path,
                "the ciphertext decrypts, and the plaintext does not have the digests the item \
                 commits to: what was sealed is not what the record claims",
            );
            ItemDecryptionResult {
                content_check: ContentCheck::Mismatched,
                decryption: DecryptionOutcome {
                    decrypted: true,
                    plaintext_hash_ok: Some(false),
                    code: Some(ErrorCode::UriIntegrityMismatch),
                },
            }
        }
        ClaimOutcome::Final(Final::NotARecipient) => {
            ctx.issues.add(
                ErrorCode::WrongRecipientKey,
                enc_path,
                "no slot of the item accepts a recipient key of the keyring: the key is not a \
                 recipient of this item",
            );
            unopened(ErrorCode::WrongRecipientKey)
        }
        ClaimOutcome::Final(Final::HeaderAltered) => {
            ctx.issues.add(
                ErrorCode::TamperedHeader,
                enc_path,
                "a slot opened, and the authenticated header of the envelope does not hold",
            );
            unopened(ErrorCode::TamperedHeader)
        }
        ClaimOutcome::Final(Final::Refused(failure)) => {
            refused.extend(failure);
            let code = report_refused(&refused, &enc_path, ctx);
            unopened(code.unwrap_or(ErrorCode::KdfDerivationFailed))
        }
        ClaimOutcome::Undecided { code, message } => {
            report_refused(&refused, &enc_path, ctx);
            ctx.issues
                .add_as(code, enc_path, message, None, Some(IssueClass::Run));
            unopened(code)
        }
        ClaimOutcome::Unavailable { limit } => {
            report_refused(&refused, &enc_path, ctx);
            let (code, message) = match limit {
                Some(limit) => (
                    ErrorCode::ContentFetchLimitExceeded,
                    format!("the ciphertext was not opened: {limit}"),
                ),
                None => (
                    ErrorCode::CiphertextUnavailable,
                    "no ciphertext was supplied and no URI of the item yielded one that opens; \
                     decryption could not proceed"
                        .to_string(),
                ),
            };
            ctx.issues.add(code, item_path, message);
            unopened(code)
        }
        ClaimOutcome::NotAttempted => NOT_LOOKED_AT,
    })
}

#[cfg(test)]
mod key_derivation_tests {
    //! One key derivation costs a good part of a second and 64 MiB. A record
    //! decides how many items it has and a gateway how many copies it
    //! serves, so the number of derivations must follow from the keyring and
    //! the items alone, and none may begin once the run is over. The counter
    //! is per thread, and a test runs on one.

    use std::cell::Cell;
    use std::collections::BTreeMap;

    use super::{decrypt_item, KEY_DERIVATIONS};
    use crate::hash::sha256;
    use crate::poe_standard::{
        EncScheme1, EncryptionEnvelope, ErrorCode, ItemEntry, PassphraseBlock,
    };
    use crate::sealed_poe::{passphrase_sealed_poe_seal, PassphraseParams, PassphraseSealArgs};
    use crate::verifier::content::ClaimContext;
    use crate::verifier::fetch::{
        wrap_fetch_outbound, EgressOptions, FetchTransport, Limit, OutboundError, TransportAnswer,
        TransportRequest, VerifyLimits,
    };
    use crate::verifier::input::Gateways;
    use crate::verifier::issues::IssueSink;
    use crate::verifier::types::{ContentCheck, VerifyRunError};

    const PASSPHRASE: &str = "the passphrase";
    const PLAINTEXT: &[u8] = b"sealed to a passphrase";
    const GATEWAY: &str = "https://gw.example";

    fn txid(fill: char) -> String {
        std::iter::repeat_n(fill, 43).collect()
    }

    /// An item sealed to [`PASSPHRASE`] that lists `uris`, and its blob.
    fn sealed(uris: &[String]) -> (ItemEntry, Vec<u8>) {
        let hashes = BTreeMap::from([("sha2-256".to_string(), sha256(PLAINTEXT).to_vec())]);
        let sealed = passphrase_sealed_poe_seal(PassphraseSealArgs {
            plaintext: PLAINTEXT,
            hashes: &hashes,
            passphrase: PASSPHRASE,
            params: Some(PassphraseParams {
                m: 65536,
                t: 3,
                p: 1,
            }),
        })
        .expect("the seal");
        let kdf = &sealed.envelope.passphrase;
        let enc = EncryptionEnvelope::Scheme1(EncScheme1 {
            scheme: 1,
            aead: sealed.envelope.aead.clone(),
            nonce: sealed.envelope.nonce.clone(),
            kem: None,
            slots: None,
            slots_mac: None,
            passphrase: Some(PassphraseBlock {
                alg: kdf.alg.clone(),
                salt: kdf.salt.clone(),
                params: vec![
                    ("m".to_string(), kdf.params.m),
                    ("t".to_string(), kdf.params.t),
                    ("p".to_string(), kdf.params.p),
                ],
            }),
        });
        let item = ItemEntry {
            hashes: hashes.into_iter().collect(),
            uris: (!uris.is_empty()).then(|| uris.to_vec()),
            enc: Some(enc),
        };
        (item, sealed.blob)
    }

    /// A network that knows the listed addresses.
    struct Serves {
        routes: Vec<(String, Vec<u8>)>,
    }

    impl FetchTransport for Serves {
        fn fetch(
            &self,
            url: &str,
            _request: &TransportRequest<'_>,
        ) -> Result<TransportAnswer, OutboundError> {
            self.routes
                .iter()
                .find(|(served, _)| served == url)
                .map(|(_, body)| TransportAnswer::new(200, body.clone()))
                .ok_or_else(|| OutboundError::Transport {
                    url: url.to_string(),
                    message: "connection refused".to_string(),
                })
        }
    }

    /// What one call of `decrypt_item` came to, and how many keys it derived.
    struct Outcome {
        result: Result<(ContentCheck, Option<ErrorCode>), VerifyRunError>,
        derivations: usize,
        codes: Vec<&'static str>,
    }

    fn open(
        item: &ItemEntry,
        passphrases: &[&str],
        supplied: Option<&[u8]>,
        routes: Vec<(String, Vec<u8>)>,
        limits: VerifyLimits,
        cancel: Option<&dyn Fn() -> bool>,
        before: impl FnOnce(),
    ) -> Outcome {
        let transport = Serves { routes };
        let egress = wrap_fetch_outbound(
            &transport,
            EgressOptions {
                deny_hosts: &[],
                limits,
                cancel,
            },
        );
        let gateways = Gateways {
            arweave: vec![GATEWAY.to_string()],
            ipfs: Vec::new(),
        };
        let issues = IssueSink::new();
        let ctx = ClaimContext::new(&egress, &gateways, true, None, &issues);
        let passphrases: Vec<String> = passphrases.iter().map(|p| (*p).to_string()).collect();
        before();
        KEY_DERIVATIONS.with(|count| count.set(0));
        let result = decrypt_item(item, 0, &[], &passphrases, supplied, None, &ctx)
            .map(|outcome| (outcome.content_check, outcome.decryption.code));
        Outcome {
            result,
            derivations: KEY_DERIVATIONS.with(Cell::get),
            codes: issues
                .sorted()
                .iter()
                .map(|issue| issue.code.code())
                .collect(),
        }
    }

    fn default_limits() -> VerifyLimits {
        VerifyLimits::default()
    }

    #[test]
    fn a_key_is_derived_once_for_each_passphrase_that_is_tried() {
        let (item, blob) = sealed(&[]);
        // The right passphrase comes last: every one before it is tried.
        let all = open(
            &item,
            &["wrong", "wrong too", PASSPHRASE],
            Some(&blob),
            Vec::new(),
            default_limits(),
            None,
            || {},
        );
        assert_eq!(all.result.expect("an outcome").0, ContentCheck::Checked);
        assert_eq!(all.derivations, 3);

        // The right passphrase comes first: no other key is derived.
        let first = open(
            &item,
            &[PASSPHRASE, "wrong", "wrong too"],
            Some(&blob),
            Vec::new(),
            default_limits(),
            None,
            || {},
        );
        assert_eq!(first.result.expect("an outcome").0, ContentCheck::Checked);
        assert_eq!(first.derivations, 1);
    }

    #[test]
    fn copies_of_one_item_share_the_keys_however_many_a_record_lists() {
        let uris: Vec<String> = ('a'..='f')
            .map(|fill| format!("ar://{}", txid(fill)))
            .collect();
        let (item, blob) = sealed(&uris);
        // Five copies whose stream is broken, and the good one last.
        let mut broken = blob.clone();
        if let Some(last) = broken.last_mut() {
            *last ^= 0x01;
        }
        let routes: Vec<(String, Vec<u8>)> = ('a'..='f')
            .map(|fill| {
                let body = if fill == 'f' { &blob } else { &broken };
                (format!("{GATEWAY}/{}", txid(fill)), body.clone())
            })
            .collect();
        let outcome = open(
            &item,
            &["wrong", PASSPHRASE],
            None,
            routes,
            default_limits(),
            None,
            || {},
        );
        assert_eq!(outcome.result.expect("an outcome").0, ContentCheck::Checked);
        assert_eq!(
            outcome.derivations, 2,
            "six copies were judged with the keys of two passphrases"
        );
    }

    #[test]
    fn bytes_too_short_to_be_a_ciphertext_cost_no_derivation() {
        let (item, blob) = sealed(&[]);
        let short = blob.get(..47).expect("a blob of 48 bytes or more");
        let outcome = open(
            &item,
            &["wrong", PASSPHRASE],
            Some(short),
            Vec::new(),
            default_limits(),
            None,
            || {},
        );
        assert_eq!(outcome.derivations, 0);
        let (check, code) = outcome.result.expect("an outcome");
        assert_eq!(check, ContentCheck::Mismatched);
        assert_eq!(code, Some(ErrorCode::TamperedCiphertext));
    }

    #[test]
    fn the_shortest_ciphertext_costs_one_derivation_and_a_byte_less_costs_none() {
        let uri = format!("ar://{}", txid('a'));
        let (item, blob) = sealed(std::slice::from_ref(&uri));
        let serving = |length: usize| {
            let head = blob.get(..length).expect("a blob of 48 bytes or more");
            vec![(format!("{GATEWAY}/{}", txid('a')), head.to_vec())]
        };

        // 47 bytes cannot hold the commitment and the tag of one chunk, under
        // any key.
        let short = open(
            &item,
            &["wrong", PASSPHRASE],
            None,
            serving(47),
            default_limits(),
            None,
            || {},
        );
        assert_eq!(short.derivations, 0);
        assert_eq!(
            short.result.expect("an outcome"),
            (
                ContentCheck::NotChecked,
                Some(ErrorCode::CiphertextUnavailable)
            )
        );

        // 48 bytes can, so the key is derived to find out.
        let shortest = open(
            &item,
            &[PASSPHRASE],
            None,
            serving(48),
            default_limits(),
            None,
            || {},
        );
        assert_eq!(shortest.derivations, 1);
    }

    #[test]
    fn no_key_is_derived_once_the_caller_gave_the_run_up() {
        let (item, blob) = sealed(&[]);
        let given_up = Cell::new(false);
        let cancel = || given_up.get();
        let outcome = open(
            &item,
            &[PASSPHRASE],
            Some(&blob),
            Vec::new(),
            default_limits(),
            Some(&cancel),
            || given_up.set(true),
        );
        assert_eq!(outcome.derivations, 0);
        assert!(matches!(outcome.result, Err(VerifyRunError::Cancelled)));
    }

    #[test]
    fn no_key_is_derived_once_the_time_of_the_run_is_over() {
        let (item, blob) = sealed(&[]);
        let limits = VerifyLimits {
            run_timeout_ms: Limit::At(1),
            ..VerifyLimits::default()
        };
        let outcome = open(
            &item,
            &["wrong", PASSPHRASE],
            Some(&blob),
            Vec::new(),
            limits,
            None,
            || std::thread::sleep(std::time::Duration::from_millis(20)),
        );
        assert_eq!(outcome.derivations, 0);
        let (check, code) = outcome.result.expect("an outcome");
        assert_eq!(check, ContentCheck::NotChecked);
        assert_eq!(code, Some(ErrorCode::ContentFetchLimitExceeded));
        assert_eq!(outcome.codes, ["CONTENT_FETCH_LIMIT_EXCEEDED"]);
    }
}
