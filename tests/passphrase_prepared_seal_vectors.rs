//! Pins the passphrase prepared-seal cross-SDK parity vector
//! (`tests/fixtures/prepared-seal/single-item-passphrase.json`): the
//! byte-deterministic derivations a deterministic `passphrase_seal_prepare`
//! run produces. The passphrase artifact has no portable `to_json` form (its
//! content key is delivered through an Argon2id-stretched passphrase, not
//! per-recipient KEM slots, so there is nothing recipient-blind to serialize),
//! so this vector pins the values the TypeScript and Python twins must
//! reproduce byte-for-byte: the prepare fingerprint, each `item_id`, each
//! deterministic upload key, and the assembled record bytes.
#![cfg(feature = "client")]

use cardanowall::client::{
    encode_passphrase_sealed_record, passphrase_seal_prepare_with_rng, passphrase_sealed_record,
    PassphraseKdfParams, PassphraseSealPrepareInput, SealPrepareItem, SupportedHashAlg,
};
use cardanowall::poe_standard::EncryptionEnvelope;
use cardanowall::sealed_poe::{
    passphrase_sealed_poe_open, PassphraseOpenArgs, PassphraseOpenResult,
};

/// The counter byte source the fixture declares: byte `n` is
/// `(start + n) mod 256`. The passphrase prepare draws it in item order —
/// salt (16 bytes) then nonce (24 bytes) per item.
fn counter_rng(start: u64) -> impl FnMut(&mut [u8]) {
    let mut state = start;
    move |buf: &mut [u8]| {
        for byte in buf.iter_mut() {
            *byte = (state & 0xff) as u8;
            state = state.wrapping_add(1);
        }
    }
}

fn fixture(name: &str) -> serde_json::Value {
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/prepared-seal")
        .join(name);
    let bytes = std::fs::read(&path)
        .unwrap_or_else(|e| panic!("failed to read fixture {}: {e}", path.display()));
    serde_json::from_slice(&bytes)
        .unwrap_or_else(|e| panic!("failed to parse fixture {}: {e}", path.display()))
}

fn string_array(value: &serde_json::Value) -> Vec<String> {
    value
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect()
}

fn parse_alg(name: &str) -> SupportedHashAlg {
    match name {
        "sha2-256" => SupportedHashAlg::Sha2_256,
        "blake2b-256" => SupportedHashAlg::Blake2b256,
        other => panic!("unknown hash alg {other:?}"),
    }
}

/// One item sealed under a shared passphrase at the Argon2id producer defaults
/// (`m = 65536`, `t = 3`, `p = 4`). Pins the prepare fingerprint, the item
/// identity, the deterministic upload key, and the assembled record bytes, then
/// recovers the plaintext through a round-trip open — so a divergence in the
/// passphrase seal, the fingerprint recipe, the upload-key format, or the
/// record assembly surfaces here and in the mirrored TypeScript / Python twins.
#[test]
fn single_item_passphrase_vector_is_pinned() {
    let vector = fixture("single-item-passphrase.json");
    assert_eq!(
        vector["deterministic_rng"]["type"].as_str(),
        Some("counter-u8")
    );
    let rng_start = vector["deterministic_rng"]["start"].as_u64().unwrap();

    let hash_algs: Vec<SupportedHashAlg> =
        if let Some(arr) = vector.get("hash_algs").and_then(|v| v.as_array()) {
            arr.iter().map(|v| parse_alg(v.as_str().unwrap())).collect()
        } else {
            vec![parse_alg(vector["hash_alg"].as_str().unwrap())]
        };

    let passphrase = vector["passphrase"].as_str().unwrap().to_string();
    let params = PassphraseKdfParams {
        m: vector["params"]["m"].as_u64().unwrap(),
        t: vector["params"]["t"].as_u64().unwrap(),
        p: vector["params"]["p"].as_u64().unwrap(),
    };
    // The vector pins the product defaults; assert that so a future default
    // change is a deliberate, visible edit rather than a silent drift.
    assert_eq!(params, PassphraseKdfParams::default());

    let plaintexts: Vec<Vec<u8>> = string_array(&vector["plaintexts_hex"])
        .iter()
        .map(|h| hex::decode(h).unwrap())
        .collect();
    let input = PassphraseSealPrepareInput::new(
        plaintexts.iter().map(|p| SealPrepareItem::new(p)).collect(),
        passphrase.clone(),
    )
    .with_hash_algs(hash_algs)
    .with_params(params);
    let mut rng = counter_rng(rng_start);
    let prepared = passphrase_seal_prepare_with_rng(&input, &mut rng).unwrap();

    let expected = &vector["expected"];
    assert_eq!(
        prepared.prepared_sha256(),
        expected["prepared_sha256"].as_str().unwrap(),
        "the prepare fingerprint must match byte-for-byte"
    );
    assert_eq!(
        prepared
            .items()
            .iter()
            .map(|i| i.item_id().to_string())
            .collect::<Vec<_>>(),
        string_array(&expected["item_ids"])
    );
    assert_eq!(
        (0..prepared.items().len())
            .map(|i| prepared.upload_idempotency_key(i))
            .collect::<Vec<_>>(),
        string_array(&expected["upload_idempotency_keys"])
    );

    // The record bytes for the pinned uris, unsigned, no supersedes — matching
    // the recipient vectors' shape.
    let uris = string_array(&vector["uris"]);
    assert!(vector["supersedes"].is_null());
    assert!(vector["signers"].is_null());
    let record = encode_passphrase_sealed_record(&prepared, &uris, None, None).unwrap();
    assert_eq!(
        hex::encode(record),
        expected["record_hex"].as_str().unwrap()
    );

    // Round-trip: recover every plaintext by pulling the KDF inputs straight
    // from the assembled record's `enc` block — the same fields a recipient
    // reads off-chain — and opening the prepared ciphertext with the passphrase.
    let object = passphrase_sealed_record(&prepared, &uris, None).unwrap();
    let entries = object.items.as_ref().unwrap();
    for (index, (item, entry)) in prepared.items().iter().zip(entries).enumerate() {
        let EncryptionEnvelope::Scheme1(enc) = entry.enc.as_ref().unwrap() else {
            panic!("passphrase enc must be scheme-1");
        };
        let pw = enc.passphrase.as_ref().unwrap();
        let param = |name: &str| pw.params.iter().find(|(n, _)| n == name).unwrap().1;
        let result = passphrase_sealed_poe_open(PassphraseOpenArgs {
            blob: item.ciphertext(),
            passphrase: &passphrase,
            aead: &enc.aead,
            alg: &pw.alg,
            salt: &pw.salt,
            m: param("m"),
            t: param("t"),
            p: param("p"),
            nonce: &enc.nonce,
            hashes: item.hashes(),
        })
        .unwrap();
        assert_eq!(
            result,
            PassphraseOpenResult::Opened {
                plaintext: plaintexts[index].clone()
            },
            "the passphrase must recover the sealed plaintext"
        );
    }
}
