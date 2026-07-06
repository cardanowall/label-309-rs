//! Pins the prepared-seal cross-SDK parity vectors
//! (`tests/fixtures/prepared-seal/`): the exact `prepared_seal_json_v1`
//! serialization, the fingerprint, the per-item derivations, and the record
//! bytes a deterministic `seal_prepare` run produces. The TypeScript and
//! Python SDKs assert byte-identical values from mirrored copies of the same
//! fixtures, so the portable artifact cannot drift between implementations.
#![cfg(feature = "client")]

use cardanowall::client::{
    encode_sealed_record, seal_prepare_with_rng, PreparedSeal, SealPrepareInput, SealPrepareItem,
    SealedKemChoice, SupportedHashAlg,
};
use cardanowall::seed_derive::{derive_mlkem768x25519_keypair, derive_x25519_keypair};

/// The counter byte source the fixtures declare: byte `n` is
/// `(start + n) mod 256`.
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

fn run_vector(name: &str) {
    let vector = fixture(name);
    assert_eq!(
        vector["deterministic_rng"]["type"].as_str(),
        Some("counter-u8")
    );
    let rng_start = vector["deterministic_rng"]["start"].as_u64().unwrap();

    // A fixture pins its hash claim either as a single `hash_alg` (the default
    // single-hash vectors) or a plural `hash_algs` array (the co-hash vector);
    // both drive the same multi-hash prepare path.
    let parse_alg = |name: &str| match name {
        "sha2-256" => SupportedHashAlg::Sha2_256,
        "blake2b-256" => SupportedHashAlg::Blake2b256,
        other => panic!("unknown hash alg {other:?}"),
    };
    let hash_algs: Vec<SupportedHashAlg> =
        if let Some(arr) = vector.get("hash_algs").and_then(|v| v.as_array()) {
            arr.iter().map(|v| parse_alg(v.as_str().unwrap())).collect()
        } else {
            vec![parse_alg(vector["hash_alg"].as_str().unwrap())]
        };

    // Recipient keys derive from the pinned seeds — both are in the fixture
    // so a twin without the derivation helpers can use the keys directly.
    let kem = match vector["kem"].as_str().unwrap() {
        "x25519" => SealedKemChoice::X25519,
        "mlkem768x25519" => SealedKemChoice::Mlkem768X25519,
        other => panic!("unknown kem {other:?}"),
    };
    let seeds = string_array(&vector["recipient_seeds_hex"]);
    let pinned_keys = string_array(&vector["recipient_public_keys_hex"]);
    let recipients: Vec<Vec<u8>> = seeds
        .iter()
        .map(|seed_hex| {
            let seed: [u8; 32] = hex::decode(seed_hex).unwrap().try_into().unwrap();
            match kem {
                SealedKemChoice::X25519 => {
                    derive_x25519_keypair(&seed).unwrap().public_key.to_vec()
                }
                SealedKemChoice::Mlkem768X25519 => derive_mlkem768x25519_keypair(&seed)
                    .unwrap()
                    .public_key
                    .to_vec(),
            }
        })
        .collect();
    assert_eq!(
        recipients.iter().map(hex::encode).collect::<Vec<_>>(),
        pinned_keys,
        "derived recipient keys must match the pinned keys"
    );

    let plaintexts: Vec<Vec<u8>> = string_array(&vector["plaintexts_hex"])
        .iter()
        .map(|h| hex::decode(h).unwrap())
        .collect();
    let input = SealPrepareInput::new(
        plaintexts.iter().map(|p| SealPrepareItem::new(p)).collect(),
        recipients,
    )
    .with_kem(kem)
    .with_hash_algs(hash_algs);
    let mut rng = counter_rng(rng_start);
    let prepared = seal_prepare_with_rng(&input, &mut rng).unwrap();

    let expected = &vector["expected"];
    assert_eq!(
        prepared.to_json(),
        expected["prepared_seal_json"].as_str().unwrap(),
        "the portable serialization must match byte-for-byte"
    );
    assert_eq!(
        prepared.prepared_sha256(),
        expected["prepared_sha256"].as_str().unwrap()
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

    // The record bytes for the pinned uris, unsigned, no supersedes.
    let uris = string_array(&vector["uris"]);
    assert!(vector["supersedes"].is_null());
    assert!(vector["signers"].is_null());
    let record = encode_sealed_record(&prepared, &uris, None, None).unwrap();
    assert_eq!(
        hex::encode(record),
        expected["record_hex"].as_str().unwrap()
    );

    // The pinned serialization also round-trips through the parser with its
    // fingerprint verified.
    let parsed = PreparedSeal::from_json(expected["prepared_seal_json"].as_str().unwrap()).unwrap();
    assert_eq!(parsed, prepared);
}

#[test]
fn single_item_hybrid_vector_is_pinned() {
    run_vector("single-item-mlkem768x25519.json");
}

#[test]
fn multi_item_classical_vector_is_pinned() {
    run_vector("multi-item-x25519.json");
}

/// Multiple items sealed to three hybrid recipients: the only vector that
/// drives the `n >= 3` slot shuffle (rejection-sampled draws) together with
/// per-slot X-Wing eseeds, so a shuffle or eseed divergence surfaces as a
/// serialization mismatch here and in the mirrored TypeScript / Python twins.
#[test]
fn multi_item_hybrid_shuffle_vector_is_pinned() {
    run_vector("multi-item-hybrid.json");
}

/// One hybrid item co-hashed under sha2-256 AND blake2b-256: the only vector
/// that drives the multi-hash sealed prepare path. Co-hashing changes the
/// item's `hashes` map (two entries), the slots MAC (the hash map binds into
/// it), the record bytes, and the prepared fingerprint — so a divergence in any
/// of them surfaces here and in the mirrored TypeScript / Python twins.
#[test]
fn single_item_cohash_hybrid_vector_is_pinned() {
    run_vector("single-item-cohash-mlkem768x25519.json");
}
