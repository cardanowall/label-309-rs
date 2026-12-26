//! Regression: no secret-bearing type in the sealed or verifier path prints its
//! secret through `Debug`. A `format!("{:?}", ..)` in a log line, an error
//! chain, or a panic backtrace must never surface a passphrase, a recipient
//! private key, a content-encryption key, or a recovered plaintext.
//!
//! Prevents re-introducing a `#[derive(Debug)]` on any of these types.

use cardanowall::sealed_poe::{
    PassphraseOpenResult, RecipientKeyBundle, TrialDecryptResult, UnwrapResult,
};
use cardanowall::verifier::fetch::{HttpMethod, TransportRequest};
use cardanowall::verifier::{check_explorers, CardanoNetwork, Decryption};

/// A byte a derived `Vec<u8>`/array `Debug` would print as the decimal `173`,
/// repeated so the leaked form is always `"173, 173"` — a sequence that can
/// never appear in a redacted rendering.
const SECRET_BYTE: u8 = 0xAD;
const LEAK_MARKER: &str = "173, 173";

#[test]
fn decryption_debug_redacts_the_passphrase_and_the_recipient_key() {
    let pass = format!(
        "{:?}",
        Decryption::Passphrase {
            passphrase: "topsecret".into(),
        }
    );
    assert!(!pass.contains("topsecret"), "passphrase leaked: {pass}");
    assert!(pass.contains("redacted"), "no redaction marker: {pass}");
    assert!(pass.contains("Decryption::Passphrase"));

    let recipient = format!(
        "{:?}",
        Decryption::Recipient {
            recipient_secret_key: vec![SECRET_BYTE; 32],
        }
    );
    assert!(
        !recipient.contains(LEAK_MARKER),
        "recipient key bytes leaked: {recipient}"
    );
    assert!(recipient.contains("redacted"), "no redaction: {recipient}");
    assert!(recipient.contains("Decryption::Recipient"));
}

#[test]
fn recipient_key_bundle_debug_redacts_every_key_and_seed() {
    let dbg = format!(
        "{:?}",
        RecipientKeyBundle {
            x25519_private_keys: vec![vec![SECRET_BYTE; 32]],
            mlkem768x25519_secret_seeds: vec![vec![SECRET_BYTE; 32], vec![SECRET_BYTE; 32]],
        }
    );
    assert!(!dbg.contains(LEAK_MARKER), "key material leaked: {dbg}");
    assert!(dbg.contains("redacted"), "no redaction: {dbg}");
    // The counts stay observable so a bundle is still useful to log.
    assert!(
        dbg.contains("1 key(s)") && dbg.contains("2 seed(s)"),
        "{dbg}"
    );
}

#[test]
fn trial_decrypt_match_debug_redacts_the_cek_but_keeps_the_slot_index() {
    let dbg = format!(
        "{:?}",
        TrialDecryptResult::Match {
            slot_idx: 3,
            cek: vec![SECRET_BYTE; 32],
        }
    );
    assert!(!dbg.contains(LEAK_MARKER), "cek leaked: {dbg}");
    assert!(dbg.contains("redacted"), "no redaction: {dbg}");
    // The non-secret accepted-slot index remains debuggable.
    assert!(dbg.contains("slot_idx") && dbg.contains('3'), "{dbg}");
    assert_eq!(
        format!("{:?}", TrialDecryptResult::NoMatch),
        "TrialDecryptResult::NoMatch"
    );
}

#[test]
fn unwrap_and_passphrase_open_debug_redact_the_recovered_plaintext() {
    let unwrap = format!(
        "{:?}",
        UnwrapResult::Matched {
            plaintext: vec![SECRET_BYTE; 24],
        }
    );
    assert!(!unwrap.contains(LEAK_MARKER), "plaintext leaked: {unwrap}");
    assert!(
        unwrap.contains("redacted") && unwrap.contains("24 byte(s)"),
        "{unwrap}"
    );

    let opened = format!(
        "{:?}",
        PassphraseOpenResult::Opened {
            plaintext: vec![SECRET_BYTE; 24],
        }
    );
    assert!(!opened.contains(LEAK_MARKER), "plaintext leaked: {opened}");
    assert!(
        opened.contains("redacted") && opened.contains("24 byte(s)"),
        "{opened}"
    );
}

#[test]
fn the_explorer_credential_is_not_printed() {
    let settings = check_explorers(
        CardanoNetwork::Mainnet,
        None,
        Some("mainnet-project-credential"),
        None,
    )
    .expect("explorers");
    let printed = format!("{settings:?}");
    assert!(
        !printed.contains("mainnet-project-credential"),
        "project id leaked: {printed}"
    );
    assert!(printed.contains("redacted"), "no redaction: {printed}");

    let headers = [(
        "project_id".to_string(),
        "mainnet-project-credential".to_string(),
    )];
    let mut request = TransportRequest::new(HttpMethod::Post);
    request.headers = &headers;
    request.body = Some("the-body-of-the-request");
    let printed = format!("{request:?}");
    assert!(
        !printed.contains("mainnet-project-credential"),
        "header value leaked: {printed}"
    );
    assert!(
        !printed.contains("the-body-of-the-request"),
        "body leaked: {printed}"
    );
    assert!(printed.contains("project_id"), "{printed}");
}
