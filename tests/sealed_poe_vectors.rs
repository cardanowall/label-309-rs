//! Readers of the shared sealed-PoE vectors that pin the order of the checks,
//! the content verdict, the resource bounds and the way a stream ends:
//! `sealed-poe/check-order.json`, `sealed-poe/content-hashes.json`,
//! `sealed-poe/resource-bounds.json` and `sealed-poe/stream-endings.json`.
//!
//! Every vector runs through the buffered function and through its stream
//! twin, and the two must agree: a mistake in the arguments is a typed refusal
//! of the call, anything decided by keys or content is a reason.

mod common;

use std::collections::BTreeMap;
use std::io::Read;

use cardanowall::cbor::{encode_canonical_cbor, CborValue};
use cardanowall::sealed_poe::testing::{ecies_sealed_poe_wrap_deterministic, FixedSealSecrets};
use cardanowall::sealed_poe::{
    content_matches_hashes, derive_passphrase_cek, ecies_sealed_poe_trial_decrypt,
    ecies_sealed_poe_unwrap, ecies_sealed_poe_wrap, item_hashes_hash, passphrase_open_stream,
    passphrase_seal_stream, passphrase_sealed_poe_open, passphrase_sealed_poe_seal, seal_stream,
    unwrap_stream, DerivePassphraseCekArgs, EciesSealedPoeError, PassphraseOpenArgs,
    PassphraseOpenResult, PassphraseOpenStreamArgs, PassphraseSealArgs, PassphraseSealStreamArgs,
    RecipientSecretKeys, SealStreamArgs, SealedEnvelope, SealedKem, SealedOpenFailureReason,
    SealedSlots, SealedStreamError, UnwrapResult, UnwrapStreamArgs, WrapArgs,
    MAX_DECODED_ENVELOPE_BYTES, MAX_SLOTS, PASSPHRASE_ARGON2_CEILING,
};
use common::{
    crypto_core_fixtures, hashes_of, hex_list_of, hex_of, passphrase_envelope_of,
    passphrase_limits_of, passphrase_params_of, read_fixture_json, reason_of, sealed_envelope_of,
};
use serde_json::Value;

fn corpus(name: &str) -> Value {
    read_fixture_json(&crypto_core_fixtures().join("sealed-poe").join(name))
}

fn vectors<'a>(corpus: &'a Value, key: &str) -> &'a [Value] {
    corpus[key]
        .as_array()
        .unwrap_or_else(|| panic!("`{key}` must be a list"))
}

fn name(v: &Value) -> &str {
    v["name"].as_str().expect("name")
}

/// What a call came to, in the words of the vectors.
#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    /// The call was refused with a typed error.
    Refused { code: String, index: Option<usize> },
    /// The item did not open.
    NotOpened(SealedOpenFailureReason),
    /// The item opened to this plaintext.
    Opened(Vec<u8>),
    /// The seal was made.
    Sealed,
}

fn refused(error: &EciesSealedPoeError) -> Outcome {
    Outcome::Refused {
        code: error.code().to_string(),
        index: error.index,
    }
}

fn stream_ending(error: SealedStreamError) -> Outcome {
    match error {
        SealedStreamError::Refused(error) => refused(&error),
        SealedStreamError::NotOpened(reason) => Outcome::NotOpened(reason),
        other => panic!("unexpected stream ending: {other}"),
    }
}

/// The outcome a vector expects. One without a code or a reason expects the
/// plaintext it states (`sealed` vectors, which state none, expect the seal).
fn expected_of(v: &Value) -> Outcome {
    if let Some(code) = v["expected_error_code"].as_str() {
        return Outcome::Refused {
            code: code.to_string(),
            index: v["expected_index"]
                .as_u64()
                .map(|index| usize::try_from(index).expect("index")),
        };
    }
    if let Some(reason) = v["expected_reason"].as_str() {
        return Outcome::NotOpened(reason_of(reason));
    }
    if v.get("expected_plaintext_hex").is_some() {
        return Outcome::Opened(hex_of(v, "expected_plaintext_hex"));
    }
    Outcome::Sealed
}

/// A source that hands out at most `size` bytes per read, so that the result
/// is shown not to depend on how the bytes are cut, and that counts how often
/// it was asked.
struct Reads<'a> {
    rest: &'a [u8],
    size: usize,
    calls: usize,
}

impl<'a> Reads<'a> {
    fn new(bytes: &'a [u8], size: usize) -> Self {
        Self {
            rest: bytes,
            size,
            calls: 0,
        }
    }
}

impl Read for Reads<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.calls += 1;
        let n = self.rest.len().min(self.size).min(buf.len());
        buf[..n].copy_from_slice(&self.rest[..n]);
        self.rest = &self.rest[n..];
        Ok(n)
    }
}

/// Whether an outcome is settled before the source is needed: every refusal
/// of the call or of the envelope, and a key that fits no slot or a changed
/// header, which the slots alone decide. Only what the bytes themselves show
/// (a tampered body, other content) comes later.
fn settled_before_reading(outcome: &Outcome) -> bool {
    match outcome {
        Outcome::Refused { code, .. } => code != "CONTENT_HASH_MISMATCH",
        Outcome::NotOpened(reason) => matches!(
            reason,
            SealedOpenFailureReason::WrongRecipientKey | SealedOpenFailureReason::TamperedHeader
        ),
        Outcome::Opened(_) | Outcome::Sealed => false,
    }
}

/// A stream that ended for a reason it knew before reading has not asked its
/// source for a byte.
fn assert_stage(outcome: &Outcome, source: &Reads<'_>) {
    if settled_before_reading(outcome) {
        assert_eq!(
            source.calls, 0,
            "{outcome:?} came after the source was read"
        );
    }
}

// ---------------------------------------------------------------------------
// Slots path
// ---------------------------------------------------------------------------

fn secrets_of(v: &Value) -> Vec<Vec<u8>> {
    if v.get("recipient_secrets_hex").is_some() {
        hex_list_of(v, "recipient_secrets_hex")
    } else {
        vec![hex_of(v, "recipient_secret_hex")]
    }
}

/// Open through the stream: how it ended, and the plaintext handed out.
fn open_stream(
    envelope: &SealedEnvelope,
    ciphertext: &[u8],
    hashes: &BTreeMap<String, Vec<u8>>,
    secrets: &[Vec<u8>],
    read_size: usize,
) -> (Outcome, Vec<u8>) {
    let mut source = Reads::new(ciphertext, read_size);
    let mut released = Vec::new();
    let ended = unwrap_stream(UnwrapStreamArgs {
        envelope,
        ciphertext: &mut source,
        plaintext_out: &mut released,
        hashes,
        keys: RecipientSecretKeys::Multi(secrets),
        cancel: None,
    });
    let outcome = match ended {
        Ok(()) => Outcome::Opened(released.clone()),
        Err(error) => stream_ending(error),
    };
    assert_stage(&outcome, &source);
    (outcome, released)
}

fn check_open(v: &Value) {
    let envelope = sealed_envelope_of(&v["envelope"]);
    let ciphertext = hex_of(v, "ciphertext_hex");
    let hashes = hashes_of(v);
    let secrets = secrets_of(v);
    let expected = expected_of(v);

    let buffered = match ecies_sealed_poe_unwrap(
        &envelope,
        &ciphertext,
        &hashes,
        RecipientSecretKeys::Multi(&secrets),
        None,
    ) {
        Ok(UnwrapResult::Matched { plaintext }) => Outcome::Opened(plaintext),
        Ok(UnwrapResult::NotMatched { reason }) => Outcome::NotOpened(reason),
        Err(error) => refused(&error),
    };
    assert_eq!(buffered, expected, "{}: buffered", name(v));

    let (streamed, _) = open_stream(&envelope, &ciphertext, &hashes, &secrets, 4096);
    assert_eq!(streamed, expected, "{}: stream", name(v));
}

/// The KEM a seal vector names, as the public parser reads it.
fn kem_of(v: &Value) -> Result<SealedKem, EciesSealedPoeError> {
    v["kem"].as_str().expect("kem").parse()
}

fn check_seal(v: &Value, recipients: &[Vec<u8>]) {
    let hashes = hashes_of(v);
    let plaintext = hex_of(v, "plaintext_hex");
    let expected = expected_of(v);
    let kem = match kem_of(v) {
        Ok(kem) => kem,
        // A seal takes its KEM by type, so a name outside the registry never
        // reaches it: the parser's refusal is the outcome of the call.
        Err(unsupported) => {
            assert_eq!(refused(&unsupported), expected, "{}", name(v));
            return;
        }
    };
    let sealed_slots = |envelope: &SealedEnvelope| {
        assert_eq!(envelope.slots.len(), recipients.len(), "{}", name(v));
        Outcome::Sealed
    };

    let buffered = match ecies_sealed_poe_wrap(WrapArgs {
        plaintext: &plaintext,
        hashes: &hashes,
        recipient_public_keys: recipients,
        kem,
    }) {
        Ok(sealed) => sealed_slots(&sealed.envelope),
        Err(error) => refused(&error),
    };
    assert_eq!(buffered, expected, "{}: buffered", name(v));

    let mut source = Reads::new(&plaintext, 4096);
    let mut ciphertext = Vec::new();
    let streamed = match seal_stream(SealStreamArgs {
        plaintext: &mut source,
        ciphertext_out: &mut ciphertext,
        hashes: &hashes,
        recipient_public_keys: recipients,
        kem,
        cancel: None,
    }) {
        Ok(envelope) => sealed_slots(&envelope),
        Err(error) => stream_ending(error),
    };
    assert_stage(&streamed, &source);
    assert_eq!(streamed, expected, "{}: stream", name(v));
}

// ---------------------------------------------------------------------------
// Passphrase path
// ---------------------------------------------------------------------------

/// Open a passphrase blob through the stream: how it ended, and the plaintext
/// handed out.
fn passphrase_stream(
    v: &Value,
    envelope: &Value,
    blob: &[u8],
    passphrase: &str,
    hashes: &BTreeMap<String, Vec<u8>>,
    read_size: usize,
) -> (Outcome, Vec<u8>) {
    let mut source = Reads::new(blob, read_size);
    let mut released = Vec::new();
    let ended = passphrase_open_stream(PassphraseOpenStreamArgs {
        envelope: &passphrase_envelope_of(envelope),
        blob: &mut source,
        plaintext_out: &mut released,
        passphrase,
        hashes,
        limits: passphrase_limits_of(v),
        cancel: None,
    });
    let outcome = match ended {
        Ok(()) => Outcome::Opened(released.clone()),
        Err(error) => stream_ending(error),
    };
    assert_stage(&outcome, &source);
    (outcome, released)
}

fn check_passphrase_open(v: &Value) {
    let envelope = passphrase_envelope_of(&v["envelope"]);
    let blob = hex_of(v, "ciphertext_hex");
    let passphrase = v["passphrase"].as_str().expect("passphrase");
    let hashes = hashes_of(v);
    let expected = expected_of(v);

    let buffered = match passphrase_sealed_poe_open(PassphraseOpenArgs {
        envelope: &envelope,
        blob: &blob,
        passphrase,
        hashes: &hashes,
        limits: passphrase_limits_of(v),
    }) {
        Ok(PassphraseOpenResult::Opened { plaintext }) => Outcome::Opened(plaintext),
        Ok(PassphraseOpenResult::NotOpened { reason }) => Outcome::NotOpened(reason),
        Err(error) => refused(&error),
    };
    assert_eq!(buffered, expected, "{}: buffered", name(v));

    let (streamed, _) = passphrase_stream(v, &v["envelope"], &blob, passphrase, &hashes, 4096);
    assert_eq!(streamed, expected, "{}: stream", name(v));
}

fn check_passphrase_seal(v: &Value) {
    let hashes = hashes_of(v);
    let plaintext = hex_of(v, "plaintext_hex");
    let passphrase = v["passphrase"].as_str().expect("passphrase");
    let params = Some(passphrase_params_of(&v["params"]));
    let expected = expected_of(v);

    let buffered = match passphrase_sealed_poe_seal(PassphraseSealArgs {
        plaintext: &plaintext,
        hashes: &hashes,
        passphrase,
        params,
    }) {
        Ok(_) => Outcome::Sealed,
        Err(error) => refused(&error),
    };
    assert_eq!(buffered, expected, "{}: buffered", name(v));

    let mut source = Reads::new(&plaintext, 4096);
    let mut blob = Vec::new();
    let streamed = match passphrase_seal_stream(PassphraseSealStreamArgs {
        plaintext: &mut source,
        blob_out: &mut blob,
        hashes: &hashes,
        passphrase,
        params,
        cancel: None,
    }) {
        Ok(_) => Outcome::Sealed,
        Err(error) => stream_ending(error),
    };
    assert_stage(&streamed, &source);
    assert_eq!(streamed, expected, "{}: stream", name(v));
}

// ---------------------------------------------------------------------------
// check-order.json
// ---------------------------------------------------------------------------

/// The one vector a typed seal cannot be asked. It names a KEM outside the
/// registry next to an unregistered hash and expects the hash to be judged
/// first; a seal takes its KEM as a type, so the name is refused where the
/// caller parses it and the hashes are never reached.
const KEM_REFUSED_BEFORE_THE_SEAL: &str = "unregistered-hash+kem";

#[test]
fn check_order_the_first_of_two_faults_decides() {
    let corpus = corpus("check-order.json");
    for v in vectors(&corpus, "open_vectors") {
        check_open(v);
    }
    let mut not_asked = Vec::new();
    for v in vectors(&corpus, "seal_vectors") {
        if name(v) == KEM_REFUSED_BEFORE_THE_SEAL {
            let refusal = kem_of(v).expect_err("a KEM outside the registry");
            assert_eq!(refusal.code(), "UNSUPPORTED_KEM_ALG");
            not_asked.push(name(v));
            continue;
        }
        check_seal(v, &hex_list_of(v, "recipient_publics_hex"));
    }
    assert_eq!(not_asked, [KEM_REFUSED_BEFORE_THE_SEAL]);
    for v in vectors(&corpus, "passphrase_open_vectors") {
        check_passphrase_open(v);
    }
    for v in vectors(&corpus, "passphrase_seal_vectors") {
        check_passphrase_seal(v);
    }
}

// ---------------------------------------------------------------------------
// content-hashes.json
// ---------------------------------------------------------------------------

#[test]
fn content_hashes_the_map_is_judged_the_same_way_everywhere() {
    let corpus = corpus("content-hashes.json");
    // An envelope whose only possible complaint is about the hashes it is
    // read against.
    let first = &vectors(&corpus, "open_vectors")[0];
    let any_envelope = sealed_envelope_of(&first["envelope"]);
    let any_key = secrets_of(first);

    for v in vectors(&corpus, "hashes_vectors") {
        let hashes = hashes_of(v);
        let expected = v["expected_error_code"].as_str();
        let code = |error: EciesSealedPoeError| error.code();

        assert_eq!(
            item_hashes_hash(&hashes).err().map(code),
            expected,
            "{}: the hash of the map",
            name(v)
        );
        assert_eq!(
            ecies_sealed_poe_trial_decrypt(
                &any_envelope,
                &hashes,
                RecipientSecretKeys::Multi(&any_key),
                None
            )
            .err()
            .map(code),
            expected,
            "{}: trial decryption",
            name(v)
        );
        // Sealing judges the map before its other arguments: here, no
        // recipient.
        assert_eq!(
            ecies_sealed_poe_wrap(WrapArgs {
                plaintext: &[],
                hashes: &hashes,
                recipient_public_keys: &[],
                kem: SealedKem::X25519,
            })
            .err()
            .map(code),
            Some(expected.unwrap_or("ENC_SLOTS_EMPTY")),
            "{}: sealing",
            name(v)
        );
    }
}

/// Every name is judged before any length. The shared vector with both faults
/// names `md5` next to a short `sha2-256` digest, and a map that is walked in
/// sorted order meets `md5` first whichever rule it follows; here the
/// unregistered name is the one that sorts last.
#[test]
fn content_hashes_every_name_is_judged_before_any_length() {
    let hashes = BTreeMap::from([
        ("blake2b-256".to_string(), vec![0x11; 31]),
        ("sha3-256".to_string(), vec![0x22; 32]),
    ]);
    assert_eq!(
        item_hashes_hash(&hashes).err().map(|error| error.code()),
        Some("UNSUPPORTED_HASH_ALG")
    );
    assert_eq!(
        ecies_sealed_poe_wrap(WrapArgs {
            plaintext: &[],
            hashes: &hashes,
            recipient_public_keys: &[],
            kem: SealedKem::X25519,
        })
        .err()
        .map(|error| error.code()),
        Some("UNSUPPORTED_HASH_ALG")
    );
}

#[test]
fn content_hashes_content_is_held_against_every_digest() {
    let corpus = corpus("content-hashes.json");
    for v in vectors(&corpus, "content_vectors") {
        assert_eq!(
            content_matches_hashes(&hashes_of(v), &hex_of(v, "content_hex")).expect("a valid map"),
            v["expected_matches"].as_bool().expect("expected_matches"),
            "{}",
            name(v)
        );
    }
}

#[test]
fn content_hashes_only_the_content_named_is_sealed_and_opened() {
    let corpus = corpus("content-hashes.json");
    for v in vectors(&corpus, "seal_vectors") {
        let recipients = hex_list_of(v, "recipient_publics_hex");
        check_seal(v, &recipients);
        // With every secret fixed the verdict is the same: nothing is derived
        // from content that is not the one named.
        let hashes = hashes_of(v);
        let error = ecies_sealed_poe_wrap_deterministic(
            WrapArgs {
                plaintext: &hex_of(v, "plaintext_hex"),
                hashes: &hashes,
                recipient_public_keys: &recipients,
                kem: SealedKem::X25519,
            },
            FixedSealSecrets {
                cek: &hex_of(v, "cek_hex"),
                nonce: &hex_of(v, "nonce_hex"),
                ephemeral_secrets: &hex_list_of(v, "ephemeral_secrets_hex"),
            },
        )
        .expect_err(name(v));
        assert_eq!(
            refused(&error),
            expected_of(v),
            "{}: fixed secrets",
            name(v)
        );
    }
    for v in vectors(&corpus, "passphrase_seal_vectors") {
        check_passphrase_seal(v);
    }
    for v in vectors(&corpus, "open_vectors") {
        check_open(v);
    }
    for v in vectors(&corpus, "passphrase_open_vectors") {
        check_passphrase_open(v);
    }
}

// ---------------------------------------------------------------------------
// resource-bounds.json
// ---------------------------------------------------------------------------

#[test]
fn resource_bounds_the_reference_bounds_are_the_ones_enforced() {
    let reference = &corpus("resource-bounds.json")["reference"];
    assert_eq!(reference["max_slots"].as_u64(), Some(MAX_SLOTS as u64));
    assert_eq!(
        reference["max_envelope_bytes"].as_u64(),
        Some(MAX_DECODED_ENVELOPE_BYTES as u64)
    );
    assert_eq!(
        passphrase_params_of(&reference["argon2id_ceiling"]),
        PASSPHRASE_ARGON2_CEILING
    );
}

/// The canonical CBOR of an envelope as a record carries it.
fn envelope_cbor(envelope: &SealedEnvelope) -> Vec<u8> {
    let entry = |key: &str, value: CborValue| (CborValue::Text(key.to_string()), value);
    let slots = match &envelope.slots {
        SealedSlots::X25519(slots) => slots
            .iter()
            .map(|slot| {
                CborValue::Map(vec![
                    entry("epk", CborValue::bytes(slot.epk.clone())),
                    entry("wrap", CborValue::bytes(slot.wrap.clone())),
                ])
            })
            .collect(),
        SealedSlots::Mlkem768X25519(slots) => slots
            .iter()
            .map(|slot| {
                CborValue::Map(vec![
                    entry("kem_ct", CborValue::bytes(slot.kem_ct.clone())),
                    entry("wrap", CborValue::bytes(slot.wrap.clone())),
                ])
            })
            .collect(),
    };
    encode_canonical_cbor(&CborValue::Map(vec![
        entry("scheme", CborValue::int(envelope.scheme)),
        entry("aead", CborValue::Text(envelope.aead.clone())),
        entry("kem", CborValue::Text(envelope.kem.clone())),
        entry("nonce", CborValue::bytes(envelope.nonce.clone())),
        entry("slots", CborValue::Array(slots)),
        entry("slots_mac", CborValue::bytes(envelope.slots_mac.clone())),
    ]))
    .expect("canonical CBOR")
}

#[test]
fn resource_bounds_slots_and_size_when_opening() {
    let corpus = corpus("resource-bounds.json");
    for v in vectors(&corpus, "open_vectors") {
        // The size the vector states is the canonical encoding of the
        // envelope.
        let envelope = sealed_envelope_of(&v["envelope"]);
        assert_eq!(
            Some(envelope.slots.len() as u64),
            v["slot_count"].as_u64(),
            "{}",
            name(v)
        );
        assert_eq!(
            Some(envelope_cbor(&envelope).len() as u64),
            v["envelope_bytes"].as_u64(),
            "{}",
            name(v)
        );
        check_open(v);
    }
}

#[test]
fn resource_bounds_number_of_recipients_when_sealing() {
    let corpus = corpus("resource-bounds.json");
    for v in vectors(&corpus, "seal_vectors") {
        let count = usize::try_from(v["recipient_count"].as_u64().expect("recipient_count"))
            .expect("count");
        check_seal(v, &vec![hex_of(v, "recipient_public_hex"); count]);
    }
}

#[test]
fn resource_bounds_argon2id_limits() {
    let corpus = corpus("resource-bounds.json");
    for v in vectors(&corpus, "passphrase_open_vectors") {
        check_passphrase_open(v);
        // Deriving the key alone enforces the same limits.
        if v["expected_error_code"].is_string() {
            let error = derive_passphrase_cek(DerivePassphraseCekArgs {
                envelope: &passphrase_envelope_of(&v["envelope"]),
                passphrase: v["passphrase"].as_str().expect("passphrase"),
                limits: passphrase_limits_of(v),
            })
            .expect_err(name(v));
            assert_eq!(refused(&error), expected_of(v), "{}: key alone", name(v));
        }
    }
    for v in vectors(&corpus, "passphrase_seal_vectors") {
        check_passphrase_seal(v);
    }
}

// ---------------------------------------------------------------------------
// stream-endings.json
// ---------------------------------------------------------------------------

/// The ciphertext of a path after the vector's transforms, in order.
fn transformed(ciphertext: &[u8], v: &Value) -> Vec<u8> {
    let mut bytes = ciphertext.to_vec();
    for transform in v["transforms"].as_array().expect("transforms") {
        let number = |key: &str| {
            usize::try_from(transform[key].as_u64().unwrap_or_else(|| panic!("{key}")))
                .expect("offset")
        };
        match transform["kind"].as_str().expect("kind") {
            "flip_byte" => bytes[number("offset")] ^= 0x01,
            "truncate_to" => bytes.truncate(number("length")),
            "append_hex" => bytes.extend_from_slice(&hex_of(transform, "bytes_hex")),
            other => panic!("unknown transform {other}"),
        }
    }
    bytes
}

/// The ending a stream vector expects: the whole plaintext, or a reason.
fn expected_ending(v: &Value, plaintext: &[u8]) -> Outcome {
    match v["expected_reason"].as_str() {
        Some(reason) => Outcome::NotOpened(reason_of(reason)),
        None => Outcome::Opened(plaintext.to_vec()),
    }
}

fn released_of(v: &Value, key: &str) -> usize {
    usize::try_from(v[key].as_u64().unwrap_or_else(|| panic!("{key}"))).expect("length")
}

#[test]
fn stream_endings_slots_path() {
    let corpus = corpus("stream-endings.json");
    let plaintext = hex_of(&corpus, "plaintext_hex");
    let hashes = hashes_of(&corpus);
    let path = &corpus["slots"];
    let ciphertext = hex_of(path, "ciphertext_hex");

    for v in vectors(path, "vectors") {
        let mut envelope = sealed_envelope_of(&path["envelope"]);
        if v.get("slots_mac_hex").is_some() {
            envelope.slots_mac = hex_of(v, "slots_mac_hex");
        }
        let secrets = if v.get("recipient_secrets_hex").is_some() {
            hex_list_of(v, "recipient_secrets_hex")
        } else {
            hex_list_of(path, "recipient_secrets_hex")
        };
        let body = transformed(&ciphertext, v);
        let expected = expected_ending(v, &plaintext);
        let released = released_of(v, "expected_plaintext_released");

        // The result does not depend on how the ciphertext is cut into reads.
        for read_size in [1024, 65536, 65537, 1 << 20] {
            let (ending, handed_out) = open_stream(&envelope, &body, &hashes, &secrets, read_size);
            assert_eq!(ending, expected, "{} at {read_size}", name(v));
            assert_eq!(
                handed_out,
                plaintext[..released],
                "{} at {read_size}: plaintext handed out",
                name(v)
            );
        }

        // A buffered opener reports the same reason and returns no plaintext.
        let buffered = ecies_sealed_poe_unwrap(
            &envelope,
            &body,
            &hashes,
            RecipientSecretKeys::Multi(&secrets),
            None,
        )
        .expect("a well-formed call");
        let buffered = match buffered {
            UnwrapResult::Matched { plaintext } => Outcome::Opened(plaintext),
            UnwrapResult::NotMatched { reason } => Outcome::NotOpened(reason),
        };
        assert_eq!(buffered, expected, "{}: buffered", name(v));
    }
}

#[test]
fn stream_endings_passphrase_path() {
    let corpus = corpus("stream-endings.json");
    let plaintext = hex_of(&corpus, "plaintext_hex");
    let hashes = hashes_of(&corpus);
    let path = &corpus["passphrase"];
    let blob = hex_of(path, "ciphertext_hex");

    for (i, v) in vectors(path, "vectors").iter().enumerate() {
        let passphrase = v["passphrase"]
            .as_str()
            .or(path["passphrase"].as_str())
            .expect("passphrase");
        let body = transformed(&blob, v);
        let expected = expected_ending(v, &plaintext);
        let released = released_of(v, "expected_plaintext_released");

        // Every opening derives the key again, so each vector takes one read
        // size, and the sizes go round the vectors.
        let read_size = [47, 1024, 65537, 1 << 20][i % 4];
        let (ending, handed_out) =
            passphrase_stream(v, &path["envelope"], &body, passphrase, &hashes, read_size);
        assert_eq!(ending, expected, "{} at {read_size}", name(v));
        assert_eq!(
            handed_out,
            plaintext[..released],
            "{} at {read_size}: plaintext handed out",
            name(v)
        );

        let buffered = match passphrase_sealed_poe_open(PassphraseOpenArgs {
            envelope: &passphrase_envelope_of(&path["envelope"]),
            blob: &body,
            passphrase,
            hashes: &hashes,
            limits: passphrase_limits_of(v),
        })
        .expect("a well-formed call")
        {
            PassphraseOpenResult::Opened { plaintext } => Outcome::Opened(plaintext),
            PassphraseOpenResult::NotOpened { reason } => Outcome::NotOpened(reason),
        };
        assert_eq!(buffered, expected, "{}: buffered", name(v));
    }
}

/// A file that changed between hashing and sealing is content the hashes do
/// not name: the seal fails, and the last chunk never reaches the target, so
/// what was written is not a complete stream.
#[test]
fn stream_endings_a_seal_of_other_content_holds_the_last_chunk_back() {
    let corpus = corpus("stream-endings.json");
    let plaintext = hex_of(&corpus, "plaintext_hex");

    for v in vectors(&corpus, "seal_vectors") {
        let hashes = hashes_of(v);
        let mut written = Vec::new();
        let ended = match v["path"].as_str().expect("path") {
            "slots" => seal_stream(SealStreamArgs {
                plaintext: Reads::new(&plaintext, 4096),
                ciphertext_out: &mut written,
                hashes: &hashes,
                recipient_public_keys: &hex_list_of(v, "recipient_publics_hex"),
                kem: v["kem"].as_str().expect("kem").parse().expect("kem"),
                cancel: None,
            })
            .map(|_| ()),
            "passphrase" => passphrase_seal_stream(PassphraseSealStreamArgs {
                plaintext: Reads::new(&plaintext, 4096),
                blob_out: &mut written,
                hashes: &hashes,
                passphrase: v["passphrase"].as_str().expect("passphrase"),
                params: Some(passphrase_params_of(&v["params"])),
                cancel: None,
            })
            .map(|_| ()),
            other => panic!("unknown path {other}"),
        };
        assert_eq!(
            ended.map_err(stream_ending),
            Err(expected_of(v)),
            "{}",
            name(v)
        );
        assert_eq!(
            written.len(),
            released_of(v, "expected_ciphertext_released"),
            "{}: ciphertext written",
            name(v)
        );
    }
}
