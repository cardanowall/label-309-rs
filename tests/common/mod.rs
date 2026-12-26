//! Shared test helpers: resolve the cross-implementation fixture trees by path.
//!
//! These fixtures are the canonical cross-implementation conformance vectors,
//! vendored under `tests/fixtures/` so this crate verifies byte-parity entirely
//! on its own. They are byte-identical to the vectors the TypeScript and Python
//! SDKs load, so passing them proves cross-implementation agreement.
//!
//! This is a shared support module included by multiple integration-test
//! binaries. Each binary uses only the subset of helpers it needs, so the
//! unused-on-this-build helpers are expected; the allow keeps the shared API
//! whole without per-binary noise.
#![allow(dead_code)]

pub mod chain;
pub mod net;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use cardanowall::sealed_poe::{
    Mlkem768X25519Slot, PassphraseKdf, PassphraseOpenLimits, PassphraseParams,
    PassphraseSealedEnvelope, SealedEnvelope, SealedOpenFailureReason, SealedSlots, X25519Slot,
    KEM_MLKEM768X25519,
};
use serde_json::Value;

/// Absolute path to the `crypto-core` fixture tree (the source of truth).
pub fn crypto_core_fixtures() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/crypto-core")
}

/// Absolute path to the Python SDK fixture tree (a byte-identical mirror).
pub fn sdk_py_fixtures() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/sdk-py")
}

/// Absolute path to the TypeScript SDK fixture tree (additional goldens).
pub fn sdk_ts_fixtures() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/sdk-ts")
}

/// Absolute path to the standard's conformance tree, for fixture areas that
/// have no package-local mirror.
pub fn label309_conformance() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/conformance")
}

/// Read and parse a JSON fixture file.
///
/// Panics with a path-tagged message if the file cannot be read or parsed,
/// which surfaces a missing or malformed vector immediately in the failing test.
pub fn read_fixture_json(path: &Path) -> serde_json::Value {
    let bytes = std::fs::read(path)
        .unwrap_or_else(|e| panic!("failed to read fixture {}: {e}", path.display()));
    serde_json::from_slice(&bytes)
        .unwrap_or_else(|e| panic!("failed to parse fixture {}: {e}", path.display()))
}

/// The bytes of the hexadecimal string under `key`.
pub fn hex_of(v: &Value, key: &str) -> Vec<u8> {
    let text = v[key]
        .as_str()
        .unwrap_or_else(|| panic!("field `{key}` must be a string: {v}"));
    cardanowall::hex::decode(text).unwrap_or_else(|e| panic!("bad hex in `{key}`: {e}"))
}

/// The bytes of every hexadecimal string in the list under `key`.
pub fn hex_list_of(v: &Value, key: &str) -> Vec<Vec<u8>> {
    v[key]
        .as_array()
        .unwrap_or_else(|| panic!("field `{key}` must be a list: {v}"))
        .iter()
        .map(|item| cardanowall::hex::decode(item.as_str().expect("hex text")).expect("hex"))
        .collect()
}

/// A vector's `hashes` object: algorithm name to digest.
pub fn hashes_of(v: &Value) -> BTreeMap<String, Vec<u8>> {
    v["hashes"]
        .as_object()
        .unwrap_or_else(|| panic!("field `hashes` must be an object: {v}"))
        .iter()
        .map(|(alg, digest)| {
            let digest = digest.as_str().expect("hex digest");
            (
                alg.clone(),
                cardanowall::hex::decode(digest).expect("hex digest"),
            )
        })
        .collect()
}

/// A vector's slots-path `envelope` object. The slot family follows `kem`
/// (anything but the hybrid name reads as the classical family, so that an
/// unregistered name reaches the code under test), and a slot field the
/// vector leaves out reads as empty bytes.
pub fn sealed_envelope_of(env: &Value) -> SealedEnvelope {
    let kem = env["kem"].as_str().expect("kem").to_string();
    let field = |slot: &Value, key: &str| {
        if slot.get(key).is_some() {
            hex_of(slot, key)
        } else {
            Vec::new()
        }
    };
    let slots = env["slots"].as_array().expect("slots");
    let slots = if kem == KEM_MLKEM768X25519 {
        SealedSlots::Mlkem768X25519(
            slots
                .iter()
                .map(|slot| Mlkem768X25519Slot {
                    kem_ct: field(slot, "kem_ct_hex"),
                    wrap: field(slot, "wrap_hex"),
                })
                .collect(),
        )
    } else {
        SealedSlots::X25519(
            slots
                .iter()
                .map(|slot| X25519Slot {
                    epk: field(slot, "epk_hex"),
                    wrap: field(slot, "wrap_hex"),
                })
                .collect(),
        )
    };
    SealedEnvelope {
        scheme: env["scheme"].as_i64().expect("scheme"),
        aead: env["aead"].as_str().expect("aead").to_string(),
        kem,
        nonce: hex_of(env, "nonce_hex"),
        slots,
        slots_mac: hex_of(env, "slots_mac_hex"),
    }
}

/// A `{m, t, p}` object.
pub fn passphrase_params_of(params: &Value) -> PassphraseParams {
    PassphraseParams {
        m: params["m"].as_u64().expect("params.m"),
        t: params["t"].as_u64().expect("params.t"),
        p: params["p"].as_u64().expect("params.p"),
    }
}

/// A vector's passphrase-path `envelope` object.
pub fn passphrase_envelope_of(env: &Value) -> PassphraseSealedEnvelope {
    let kdf = &env["passphrase"];
    PassphraseSealedEnvelope {
        scheme: env["scheme"].as_i64().expect("scheme"),
        aead: env["aead"].as_str().expect("aead").to_string(),
        nonce: hex_of(env, "nonce_hex"),
        passphrase: PassphraseKdf {
            alg: kdf["alg"].as_str().expect("passphrase.alg").to_string(),
            salt: hex_of(kdf, "salt_hex"),
            params: passphrase_params_of(&kdf["params"]),
        },
    }
}

/// A vector's optional `limits` object; a vector without one reads with the
/// reference limits.
pub fn passphrase_limits_of(v: &Value) -> PassphraseOpenLimits {
    let limit = |key: &str| v["limits"].get(key).map(|n| n.as_u64().expect("limit"));
    PassphraseOpenLimits {
        max_memory_kib: limit("max_memory_kib"),
        max_iterations: limit("max_iterations"),
        max_parallelism: limit("max_parallelism"),
    }
}

/// The failure reason a vector names.
pub fn reason_of(name: &str) -> SealedOpenFailureReason {
    match name {
        "WRONG_RECIPIENT_KEY" => SealedOpenFailureReason::WrongRecipientKey,
        "TAMPERED_HEADER" => SealedOpenFailureReason::TamperedHeader,
        "TAMPERED_CIPHERTEXT" => SealedOpenFailureReason::TamperedCiphertext,
        "CONTENT_HASH_MISMATCH" => SealedOpenFailureReason::ContentHashMismatch,
        other => panic!("unknown reason {other}"),
    }
}
