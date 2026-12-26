//! Sealed items under the recipient role: the ciphertext is obtained, opened
//! with the keyring and the plaintext compared with the digests of the item.
//!
//! Every case runs the whole verifier over a record body, a keyring and a
//! scripted network. The passphrase cases derive real Argon2id keys at the
//! smallest work the profile admits.

mod common;

use std::cell::RefCell;
use std::collections::BTreeMap;

use cardanowall::poe_standard::{ErrorCode, ItemEntry, PoeRecord};
use cardanowall::verifier::{
    verify_report_to_dict, verify_resolved, verify_tx, CallbackError, ContentCheck, Decryption,
    DecryptionOutcome, ItemReportEntry, Profile, Verdict, VerifyReport, VerifyResolvedInput,
    VerifyRunError, VerifyTxInput,
};

use common::chain::{
    ar, at_gateway, at_ipfs, body_of, ipfs_uri, issue_lines, item_of, koios_serving,
    other_content_under_a_passphrase, permutations, recipient_key, record_of, resolved_input,
    seal_other_content_to_keys, seal_to_keys, seal_to_passphrase, tx_carrying, Sealed, GATEWAY,
    IPFS, KOIOS,
};
use common::net::{Net, Reply};

const PLAINTEXT: &[u8] = b"the plaintext the item commits to";
const OTHER_PLAINTEXT: &[u8] = b"some other plaintext";
const PASSPHRASE: &str = "correct horse battery staple";

/// The recipient the items are sealed to, and two keys that are none.
const RECIPIENT: u8 = 1;
const STRANGER: u8 = 2;
const ANOTHER_STRANGER: u8 = 3;

fn key_of(n: u8) -> Decryption {
    Decryption::Recipient {
        recipient_secret_key: recipient_key(n),
    }
}

fn passphrase_of(passphrase: &str) -> Decryption {
    Decryption::Passphrase {
        passphrase: passphrase.to_string(),
    }
}

fn routes(served: &[(String, &[u8])]) -> Net {
    Net::of(
        served
            .iter()
            .map(|(url, body)| (url.clone(), Reply::ok(body)))
            .collect(),
    )
}

/// A run over `record` against `net` with one Arweave and one IPFS gateway.
fn run<'a>(
    record: &PoeRecord,
    net: &'a Net,
    adjust: impl FnOnce(&mut VerifyResolvedInput<'a>),
) -> VerifyReport {
    let mut input = resolved_input(record);
    input.ipfs_gateway_chain = Some(vec![IPFS.to_string()]);
    input.fetch_outbound = Some(net);
    adjust(&mut input);
    verify_resolved(&input).expect("a report")
}

fn supplied(index: usize, bytes: &[u8]) -> Option<BTreeMap<usize, Vec<u8>>> {
    Some(BTreeMap::from([(index, bytes.to_vec())]))
}

fn broken(bytes: &[u8]) -> Vec<u8> {
    let mut out = bytes.to_vec();
    let last = out.len() - 1;
    out[last] ^= 0x01;
    out
}

fn entry(
    check: ContentCheck,
    decrypted: bool,
    hash_ok: Option<bool>,
    code: Option<ErrorCode>,
) -> ItemReportEntry {
    ItemReportEntry {
        content_check: check,
        decryption: Some(DecryptionOutcome {
            decrypted,
            plaintext_hash_ok: hash_ok,
            code,
        }),
    }
}

fn opened() -> ItemReportEntry {
    entry(ContentCheck::Checked, true, Some(true), None)
}

fn unopened(check: ContentCheck, code: ErrorCode) -> ItemReportEntry {
    entry(check, false, None, Some(code))
}

// ---------------------------------------------------------------------------
// An item sealed to recipient keys
// ---------------------------------------------------------------------------

fn sealed_item() -> Sealed {
    seal_to_keys(PLAINTEXT, &[RECIPIENT], &[ar('a')])
}

#[test]
fn an_item_opens_for_a_recipient_from_the_supplied_ciphertext_and_without_a_request() {
    let sealed = sealed_item();
    let net = routes(&[(at_gateway('a'), &sealed.ciphertext)]);
    let report = run(&record_of(vec![sealed.item.clone()]), &net, |input| {
        input.decryption = Some(vec![key_of(RECIPIENT)]);
        input.ciphertext_bytes = supplied(0, &sealed.ciphertext);
    });
    assert_eq!(report.verdict, Verdict::Valid);
    assert_eq!(report.items, [opened()]);
    assert!(net.urls().is_empty());
}

#[test]
fn an_item_opens_whichever_place_the_right_key_has_in_the_keyring() {
    let sealed = sealed_item();
    let record = record_of(vec![sealed.item.clone()]);
    for keys in permutations(&[STRANGER, RECIPIENT, ANOTHER_STRANGER]) {
        let net = routes(&[(at_gateway('a'), &sealed.ciphertext)]);
        let report = run(&record, &net, |input| {
            input.decryption = Some(keys.iter().map(|n| key_of(*n)).collect());
        });
        assert_eq!(report.verdict, Verdict::Valid, "{keys:?}");
        assert!(report.issues.is_empty(), "{keys:?}");
    }
}

#[test]
fn a_key_that_is_no_recipient_leaves_the_run_without_a_verdict_on_the_record() {
    let sealed = sealed_item();
    let report = run(
        &record_of(vec![sealed.item.clone()]),
        &Net::silent(),
        |input| {
            input.decryption = Some(vec![key_of(STRANGER)]);
            input.ciphertext_bytes = supplied(0, &sealed.ciphertext);
        },
    );
    assert_eq!(report.verdict, Verdict::Unverifiable);
    assert_eq!(
        report.items,
        [unopened(
            ContentCheck::NotChecked,
            ErrorCode::WrongRecipientKey
        )]
    );
    assert_eq!(
        issue_lines(&report),
        ["WRONG_RECIPIENT_KEY error items.0.enc"]
    );
}

#[test]
fn supplied_ciphertext_that_the_right_key_cannot_open_condemns_the_record() {
    let sealed = sealed_item();
    let report = run(
        &record_of(vec![sealed.item.clone()]),
        &Net::silent(),
        |input| {
            input.decryption = Some(vec![key_of(RECIPIENT)]);
            input.ciphertext_bytes = supplied(0, &broken(&sealed.ciphertext));
        },
    );
    assert_eq!(report.verdict, Verdict::Failed);
    assert_eq!(
        report.items,
        [unopened(
            ContentCheck::Mismatched,
            ErrorCode::TamperedCiphertext
        )]
    );
    assert_eq!(
        issue_lines(&report),
        ["TAMPERED_CIPHERTEXT error items.0.enc"]
    );
}

#[test]
fn ciphertext_from_a_gateway_that_the_right_key_cannot_open_speaks_against_the_gateway() {
    let sealed = sealed_item();
    let altered = broken(&sealed.ciphertext);
    let net = routes(&[(at_gateway('a'), &altered)]);
    let report = run(&record_of(vec![sealed.item.clone()]), &net, |input| {
        input.decryption = Some(vec![key_of(RECIPIENT)]);
    });
    assert_eq!(report.verdict, Verdict::Unverifiable);
    assert_eq!(
        report.items,
        [unopened(
            ContentCheck::NotChecked,
            ErrorCode::CiphertextUnavailable
        )]
    );
    assert_eq!(
        issue_lines(&report),
        [
            "CIPHERTEXT_UNAVAILABLE error items.0",
            "URI_PROVIDER_INTEGRITY_MISMATCH warning items.0.uris.0",
        ]
    );
}

#[test]
fn ciphertext_that_does_not_open_condemns_the_record_when_it_is_verified_against_its_address() {
    let sealed = sealed_item();
    let altered = broken(&sealed.ciphertext);
    let mut item = sealed.item.clone();
    item.uris = Some(vec![ipfs_uri(&altered)]);
    let net = routes(&[(at_ipfs(&altered), &altered)]);
    let report = run(&record_of(vec![item]), &net, |input| {
        input.decryption = Some(vec![key_of(RECIPIENT)]);
    });
    assert_eq!(report.verdict, Verdict::Failed);
    assert_eq!(
        issue_lines(&report),
        ["TAMPERED_CIPHERTEXT error items.0.enc"]
    );
}

#[test]
fn a_good_copy_is_found_behind_a_bad_one_in_either_order_of_the_uris() {
    let sealed = sealed_item();
    let altered = broken(&sealed.ciphertext);
    for uris in permutations(&[ar('a'), ar('b')]) {
        let mut item = sealed.item.clone();
        item.uris = Some(uris);
        let net = routes(&[
            (at_gateway('a'), &altered),
            (at_gateway('b'), &sealed.ciphertext),
        ]);
        let report = run(&record_of(vec![item]), &net, |input| {
            input.decryption = Some(vec![key_of(RECIPIENT)]);
        });
        assert_eq!(report.verdict, Verdict::Valid);
        assert_eq!(report.items[0].content_check, ContentCheck::Checked);
    }
}

#[test]
fn plaintext_without_the_digests_of_the_item_fails_the_record_whoever_served_it() {
    // The envelope is bound to the digests the item names; what it seals is
    // something else.
    let sealed = seal_other_content_to_keys(OTHER_PLAINTEXT, PLAINTEXT, &[RECIPIENT], &[ar('a')]);
    let net = routes(&[(at_gateway('a'), &sealed.ciphertext)]);
    let seen = RefCell::new(Vec::new());
    let on_plaintext = |index: usize, _: &[u8]| -> Result<(), CallbackError> {
        seen.borrow_mut().push(index);
        Ok(())
    };
    let report = run(&record_of(vec![sealed.item.clone()]), &net, |input| {
        input.decryption = Some(vec![key_of(RECIPIENT)]);
        input.on_plaintext = Some(&on_plaintext);
    });
    assert!(seen.borrow().is_empty(), "plaintext that was not verified");
    assert_eq!(report.verdict, Verdict::Failed);
    assert_eq!(
        report.items,
        [entry(
            ContentCheck::Mismatched,
            true,
            Some(false),
            Some(ErrorCode::UriIntegrityMismatch)
        )]
    );
    assert_eq!(
        issue_lines(&report),
        ["URI_INTEGRITY_MISMATCH error items.0"]
    );
}

#[test]
fn ciphertext_that_cannot_be_obtained_leaves_the_item_unchecked() {
    let sealed = sealed_item();
    let report = run(
        &record_of(vec![sealed.item.clone()]),
        &Net::silent(),
        |input| {
            input.decryption = Some(vec![key_of(RECIPIENT)]);
        },
    );
    assert_eq!(report.verdict, Verdict::Unverifiable);
    assert_eq!(
        issue_lines(&report),
        [
            "CIPHERTEXT_UNAVAILABLE error items.0",
            "URI_FETCH_FAILED warning items.0.uris.0",
        ]
    );
}

#[test]
fn ciphertext_above_the_byte_ceiling_leaves_the_item_unchecked_and_its_uri_says_why() {
    let sealed = sealed_item();
    let net = routes(&[(at_gateway('a'), &sealed.ciphertext)]);
    let report = run(&record_of(vec![sealed.item.clone()]), &net, |input| {
        input.decryption = Some(vec![key_of(RECIPIENT)]);
        input.limits.max_fetch_bytes = Some(sealed.ciphertext.len() as u64 - 1);
    });
    assert_eq!(report.verdict, Verdict::Unverifiable);
    assert_eq!(
        report.items,
        [unopened(
            ContentCheck::NotChecked,
            ErrorCode::CiphertextUnavailable
        )]
    );
    assert_eq!(
        issue_lines(&report),
        [
            "CIPHERTEXT_UNAVAILABLE error items.0",
            "CONTENT_FETCH_LIMIT_EXCEEDED error items.0.uris.0",
        ]
    );
}

#[test]
fn with_fetching_off_and_nothing_supplied_a_sealed_item_is_not_looked_at() {
    let sealed = sealed_item();
    let net = routes(&[(at_gateway('a'), &sealed.ciphertext)]);
    let report = run(&record_of(vec![sealed.item.clone()]), &net, |input| {
        input.decryption = Some(vec![key_of(RECIPIENT)]);
        input.fetch_content = false;
    });
    assert_eq!(report.verdict, Verdict::Valid);
    assert_eq!(
        report.items,
        [entry(ContentCheck::NotChecked, false, None, None)]
    );
    assert!(report.issues.is_empty());
    assert!(net.urls().is_empty());
}

#[test]
fn a_keyring_of_passphrases_cannot_open_it_and_supplied_ciphertext_is_reported_as_unused() {
    let sealed = sealed_item();
    let report = run(
        &record_of(vec![sealed.item.clone()]),
        &Net::silent(),
        |input| {
            input.decryption = Some(vec![passphrase_of("a passphrase")]);
            input.ciphertext_bytes = supplied(0, &sealed.ciphertext);
        },
    );
    assert_eq!(report.verdict, Verdict::Unverifiable);
    assert_eq!(
        report.items,
        [unopened(
            ContentCheck::NotChecked,
            ErrorCode::WrongDecryptionInputShape
        )]
    );
    assert_eq!(
        issue_lines(&report),
        [
            "WRONG_DECRYPTION_INPUT_SHAPE error items.0.enc",
            "OUT_OF_PROFILE_SKIPPED info items.0.enc",
        ]
    );
}

#[test]
fn ciphertext_supplied_for_an_item_that_is_not_sealed_is_reported_as_unused() {
    let sealed = sealed_item();
    let plain = ItemEntry {
        uris: None,
        enc: None,
        ..sealed.item.clone()
    };
    let report = run(
        &record_of(vec![sealed.item.clone(), plain]),
        &Net::silent(),
        |input| {
            input.decryption = Some(vec![key_of(RECIPIENT)]);
            input.ciphertext_bytes = Some(BTreeMap::from([
                (0, sealed.ciphertext.clone()),
                (1, sealed.ciphertext.clone()),
                (5, sealed.ciphertext.clone()),
            ]));
        },
    );
    assert_eq!(report.verdict, Verdict::Valid);
    assert_eq!(
        issue_lines(&report),
        [
            "OUT_OF_PROFILE_SKIPPED info items.1.enc",
            "OUT_OF_PROFILE_SKIPPED info items.5.enc",
        ]
    );
}

// ---------------------------------------------------------------------------
// An item sealed to a passphrase
// ---------------------------------------------------------------------------

fn passphrase_item() -> Sealed {
    seal_to_passphrase(PLAINTEXT, PASSPHRASE, &[ar('a')])
}

#[test]
fn an_item_opens_with_the_passphrase_whichever_place_it_has_in_the_keyring() {
    let sealed = passphrase_item();
    let record = record_of(vec![sealed.item.clone()]);
    for keyring in permutations(&["not the passphrase", PASSPHRASE]) {
        let net = routes(&[(at_gateway('a'), &sealed.ciphertext)]);
        let report = run(&record, &net, |input| {
            input.decryption = Some(keyring.iter().map(|p| passphrase_of(p)).collect());
        });
        assert_eq!(report.verdict, Verdict::Valid);
        assert_eq!(report.items, [opened()]);
        assert!(report.issues.is_empty());
    }
}

#[test]
fn a_wrong_passphrase_is_not_told_from_altered_ciphertext_and_the_record_is_not_blamed() {
    let sealed = passphrase_item();
    let report = run(
        &record_of(vec![sealed.item.clone()]),
        &Net::silent(),
        |input| {
            input.decryption = Some(vec![passphrase_of("not the passphrase")]);
            input.ciphertext_bytes = supplied(0, &sealed.ciphertext);
        },
    );
    assert_eq!(report.verdict, Verdict::Unverifiable);
    assert_eq!(
        report.items,
        [unopened(
            ContentCheck::NotChecked,
            ErrorCode::TamperedCiphertext
        )]
    );
    assert_eq!(
        issue_lines(&report),
        ["TAMPERED_CIPHERTEXT error items.0.enc"]
    );
}

#[test]
fn the_record_is_blamed_once_the_passphrase_is_proven_right_and_the_stream_is_broken() {
    let sealed = passphrase_item();
    let report = run(
        &record_of(vec![sealed.item.clone()]),
        &Net::silent(),
        |input| {
            input.decryption = Some(vec![passphrase_of(PASSPHRASE)]);
            input.ciphertext_bytes = supplied(0, &broken(&sealed.ciphertext));
        },
    );
    assert_eq!(report.verdict, Verdict::Failed);
    assert_eq!(
        report.items,
        [unopened(
            ContentCheck::Mismatched,
            ErrorCode::TamperedCiphertext
        )]
    );
}

#[test]
fn a_copy_at_its_own_content_address_stands_against_the_record_once_another_one_opened() {
    // No passphrase opens bytes with another key commitment. Alone they leave
    // the item undecided; beside a copy that opened they are wrong bytes, and
    // the address says that the record itself names them.
    let foreign = [0x37; 100];
    let mut sealed = passphrase_item();
    for uris in permutations(&[ar('a'), ipfs_uri(&foreign)]) {
        sealed.item.uris = Some(uris);
        let net = routes(&[
            (at_gateway('a'), &sealed.ciphertext),
            (at_ipfs(&foreign), &foreign),
        ]);
        let report = run(&record_of(vec![sealed.item.clone()]), &net, |input| {
            input.decryption = Some(vec![passphrase_of(PASSPHRASE)]);
        });
        assert_eq!(report.verdict, Verdict::Failed);
        assert_eq!(
            issue_lines(&report),
            ["TAMPERED_CIPHERTEXT error items.0.enc"]
        );
    }

    // Where nothing shows that the address names them, the gateway is at
    // fault.
    sealed.item.uris = Some(vec![ar('b'), ar('a')]);
    let net = routes(&[
        (at_gateway('b'), &foreign),
        (at_gateway('a'), &sealed.ciphertext),
    ]);
    let report = run(&record_of(vec![sealed.item.clone()]), &net, |input| {
        input.decryption = Some(vec![passphrase_of(PASSPHRASE)]);
    });
    assert_eq!(report.verdict, Verdict::Valid);
    assert_eq!(
        issue_lines(&report),
        ["URI_PROVIDER_INTEGRITY_MISMATCH warning items.0.uris.0"]
    );
}

#[test]
fn plaintext_under_a_passphrase_without_the_digests_of_the_item_fails_the_record() {
    let (sealed, passphrase) = other_content_under_a_passphrase(&[ar('a')]);
    let net = routes(&[(at_gateway('a'), &sealed.ciphertext)]);
    let seen = RefCell::new(Vec::new());
    let on_plaintext = |index: usize, _: &[u8]| -> Result<(), CallbackError> {
        seen.borrow_mut().push(index);
        Ok(())
    };
    let report = run(&record_of(vec![sealed.item.clone()]), &net, |input| {
        input.decryption = Some(vec![
            passphrase_of("not the passphrase"),
            passphrase_of(&passphrase),
        ]);
        input.on_plaintext = Some(&on_plaintext);
    });
    assert!(seen.borrow().is_empty());
    assert_eq!(report.verdict, Verdict::Failed);
    assert_eq!(
        report.items,
        [entry(
            ContentCheck::Mismatched,
            true,
            Some(false),
            Some(ErrorCode::UriIntegrityMismatch)
        )]
    );
    assert_eq!(
        issue_lines(&report),
        ["URI_INTEGRITY_MISMATCH error items.0"]
    );
}

#[test]
fn a_passphrase_that_is_empty_after_normalisation_is_refused_before_anything_is_fetched() {
    let sealed = passphrase_item();
    let net = routes(&[(at_gateway('a'), &sealed.ciphertext)]);
    let report = run(&record_of(vec![sealed.item.clone()]), &net, |input| {
        input.decryption = Some(vec![passphrase_of("  \u{3000} ")]);
    });
    assert!(net.urls().is_empty());
    assert_eq!(report.verdict, Verdict::Unverifiable);
    assert_eq!(
        report.items,
        [unopened(
            ContentCheck::NotChecked,
            ErrorCode::EncPassphraseEmpty
        )]
    );
    assert_eq!(
        issue_lines(&report),
        ["ENC_PASSPHRASE_EMPTY error items.0.enc"]
    );
}

#[test]
fn a_refused_passphrase_is_of_no_interest_beside_one_that_opens_the_item() {
    let sealed = passphrase_item();
    let report = run(
        &record_of(vec![sealed.item.clone()]),
        &Net::silent(),
        |input| {
            input.decryption = Some(vec![passphrase_of(" "), passphrase_of(PASSPHRASE)]);
            input.ciphertext_bytes = supplied(0, &sealed.ciphertext);
        },
    );
    assert_eq!(report.verdict, Verdict::Valid);
    assert!(report.issues.is_empty());
}

#[test]
fn a_keyring_of_recipient_keys_cannot_open_an_item_sealed_to_a_passphrase() {
    let sealed = passphrase_item();
    let net = routes(&[(at_gateway('a'), &sealed.ciphertext)]);
    let report = run(&record_of(vec![sealed.item.clone()]), &net, |input| {
        input.decryption = Some(vec![key_of(RECIPIENT)]);
    });
    assert_eq!(report.verdict, Verdict::Unverifiable);
    assert_eq!(
        issue_lines(&report),
        ["WRONG_DECRYPTION_INPUT_SHAPE error items.0.enc"]
    );
}

// ---------------------------------------------------------------------------
// The plaintext callback
// ---------------------------------------------------------------------------

const PLAIN: &[u8] = b"a plain item between two sealed ones";
const SECOND_PLAINTEXT: &[u8] = b"the plaintext of the second sealed item";

/// Two sealed items with a plain one between them, and the network that
/// serves all three.
fn three_items() -> (PoeRecord, Vec<(String, Reply)>) {
    let first = seal_to_keys(PLAINTEXT, &[RECIPIENT], &[ar('a')]);
    let second = seal_to_keys(SECOND_PLAINTEXT, &[RECIPIENT], &[ar('b')]);
    let record = record_of(vec![
        first.item,
        item_of(PLAIN, &[ipfs_uri(PLAIN)]),
        second.item,
    ]);
    let served = vec![
        (at_gateway('a'), Reply::ok(&first.ciphertext)),
        (at_ipfs(PLAIN), Reply::ok(PLAIN)),
        (at_gateway('b'), Reply::ok(&second.ciphertext)),
    ];
    (record, served)
}

#[test]
fn the_callback_receives_each_sealed_item_once_in_order_and_the_run_waits_for_it() {
    let (record, served) = three_items();
    let events = RefCell::new(Vec::new());
    let net = Net::of(served);
    let on_plaintext = |index: usize, plaintext: &[u8]| -> Result<(), CallbackError> {
        // What the network was asked so far: the next item is not touched
        // before this one was handed over.
        events
            .borrow_mut()
            .push((index, plaintext.to_vec(), net.urls().len()));
        Ok(())
    };
    let report = run(&record, &net, |input| {
        input.decryption = Some(vec![key_of(RECIPIENT)]);
        input.on_plaintext = Some(&on_plaintext);
    });
    assert_eq!(report.verdict, Verdict::Valid);
    assert_eq!(
        *events.borrow(),
        [
            (0, PLAINTEXT.to_vec(), 1),
            (2, SECOND_PLAINTEXT.to_vec(), 3),
        ]
    );
    assert_eq!(
        net.urls(),
        [at_gateway('a'), at_ipfs(PLAIN), at_gateway('b')]
    );
}

#[test]
fn the_callback_is_the_only_place_plaintext_appears_the_report_carries_none() {
    let (record, served) = three_items();
    let net = Net::of(served);
    let on_plaintext = |_: usize, _: &[u8]| -> Result<(), CallbackError> { Ok(()) };
    let report = run(&record, &net, |input| {
        input.decryption = Some(vec![key_of(RECIPIENT)]);
        input.on_plaintext = Some(&on_plaintext);
    });
    let written = verify_report_to_dict(&report).to_string();
    for plaintext in [PLAINTEXT, SECOND_PLAINTEXT] {
        assert!(!written.contains(&hex::encode(plaintext)));
        assert!(!written.contains(std::str::from_utf8(plaintext).expect("text")));
    }
    assert_eq!(
        report.items,
        [
            opened(),
            ItemReportEntry {
                content_check: ContentCheck::Checked,
                decryption: None
            },
            opened(),
        ]
    );
}

#[test]
fn the_callback_is_called_by_the_run_that_starts_from_a_transaction_hash_as_well() {
    let (record, mut served) = three_items();
    let (tx_hash, tx) = tx_carrying(&body_of(&record), &[]);
    served.extend(koios_serving(KOIOS, &tx_hash, &tx, 50));
    let net = Net::of(served);
    let seen = RefCell::new(Vec::new());
    let on_plaintext = |index: usize, _: &[u8]| -> Result<(), CallbackError> {
        seen.borrow_mut().push(index);
        Ok(())
    };
    let mut input = VerifyTxInput::new(&tx_hash);
    input.cardano_gateway_chain = Some(vec![KOIOS.to_string()]);
    input.arweave_gateway_chain = Some(vec![GATEWAY.to_string()]);
    input.ipfs_gateway_chain = Some(vec![IPFS.to_string()]);
    input.decryption = Some(vec![key_of(RECIPIENT)]);
    input.on_plaintext = Some(&on_plaintext);
    input.fetch_outbound = Some(&net);
    let report = verify_tx(&input).expect("a report");
    assert_eq!(report.verdict, Verdict::Valid);
    assert_eq!(*seen.borrow(), [0, 2]);
}

#[test]
fn the_callback_receives_the_plaintext_of_an_item_sealed_to_a_passphrase() {
    let sealed = seal_to_passphrase(PLAINTEXT, PASSPHRASE, &[]);
    let received = RefCell::new(Vec::new());
    let on_plaintext = |_: usize, plaintext: &[u8]| -> Result<(), CallbackError> {
        received.borrow_mut().push(plaintext.to_vec());
        Ok(())
    };
    let report = run(
        &record_of(vec![sealed.item.clone()]),
        &Net::silent(),
        |input| {
            input.decryption = Some(vec![passphrase_of(PASSPHRASE)]);
            input.ciphertext_bytes = supplied(0, &sealed.ciphertext);
            input.on_plaintext = Some(&on_plaintext);
        },
    );
    assert_eq!(report.verdict, Verdict::Valid);
    assert_eq!(*received.borrow(), [PLAINTEXT.to_vec()]);
}

/// A callback for the runs in which it must stay silent.
fn never(_: usize, _: &[u8]) -> Result<(), CallbackError> {
    panic!("the callback must not be called")
}

#[test]
fn the_callback_is_not_called_while_the_transaction_is_not_deep_enough() {
    let (record, served) = three_items();
    let net = Net::of(served);
    let report = run(&record, &net, |input| {
        input.decryption = Some(vec![key_of(RECIPIENT)]);
        input.confirmation_depth = 3;
        input.on_plaintext = Some(&never);
    });
    assert_eq!(report.verdict, Verdict::Pending);
    assert!(net.urls().is_empty());
}

#[test]
fn the_callback_is_not_called_for_a_key_that_is_not_a_recipient() {
    let (record, served) = three_items();
    let net = Net::of(served);
    let report = run(&record, &net, |input| {
        input.decryption = Some(vec![key_of(STRANGER)]);
        input.on_plaintext = Some(&never);
    });
    let codes: Vec<Option<ErrorCode>> = report
        .items
        .iter()
        .map(|item| item.decryption.as_ref().and_then(|d| d.code))
        .collect();
    assert_eq!(
        codes,
        [
            Some(ErrorCode::WrongRecipientKey),
            None,
            Some(ErrorCode::WrongRecipientKey)
        ]
    );
}

#[test]
fn the_callback_is_not_called_for_a_ciphertext_that_does_not_open() {
    let sealed = sealed_item();
    let altered = broken(&sealed.ciphertext);
    let net = routes(&[(at_gateway('a'), &altered)]);
    let report = run(&record_of(vec![sealed.item.clone()]), &net, |input| {
        input.decryption = Some(vec![key_of(RECIPIENT)]);
        input.on_plaintext = Some(&never);
    });
    assert_eq!(report.items[0].content_check, ContentCheck::NotChecked);
}

/// One copy opens and another, which is at the address the record names for
/// it, does not: the record is condemned, and plaintext of a condemned item
/// is handed to nobody, whichever copy was read first.
#[test]
fn the_callback_is_not_called_for_an_item_of_which_a_copy_bound_to_its_address_does_not_open() {
    let sealed = sealed_item();
    let altered = broken(&sealed.ciphertext);
    for uris in permutations(&[ar('a'), ipfs_uri(&altered)]) {
        let mut item = sealed.item.clone();
        item.uris = Some(uris);
        let net = routes(&[
            (at_gateway('a'), &sealed.ciphertext),
            (at_ipfs(&altered), &altered),
        ]);
        let report = run(&record_of(vec![item]), &net, |input| {
            input.decryption = Some(vec![key_of(RECIPIENT)]);
            input.on_plaintext = Some(&never);
        });
        assert_eq!(report.verdict, Verdict::Failed);
        assert_eq!(report.items[0].content_check, ContentCheck::Mismatched);
    }
}

#[test]
fn the_callback_is_not_called_without_decryption_under_a_lower_profile_or_without_a_keyring() {
    let (record, served) = three_items();
    let lower = Net::of(served.clone());
    let lower = run(&record, &lower, |input| {
        input.decryption = Some(vec![key_of(RECIPIENT)]);
        input.profile = Profile::Core;
        input.on_plaintext = Some(&never);
    });
    let no_keyring = Net::of(served);
    let no_keyring = run(&record, &no_keyring, |input| {
        input.decryption = Some(Vec::new());
        input.on_plaintext = Some(&never);
    });
    for report in [lower, no_keyring] {
        assert!(report.items.iter().all(|item| item.decryption.is_none()));
    }
}

#[test]
fn a_callback_that_fails_ends_the_run_with_its_error_and_no_later_item_is_touched() {
    let (record, served) = three_items();
    let net = Net::of(served);
    let on_plaintext =
        |_: usize, _: &[u8]| -> Result<(), CallbackError> { Err("the disk is full".into()) };
    let mut input = resolved_input(&record);
    input.ipfs_gateway_chain = Some(vec![IPFS.to_string()]);
    input.decryption = Some(vec![key_of(RECIPIENT)]);
    input.on_plaintext = Some(&on_plaintext);
    input.fetch_outbound = Some(&net);
    match verify_resolved(&input) {
        Err(VerifyRunError::Callback(error)) => assert_eq!(error.to_string(), "the disk is full"),
        Err(other) => panic!("expected the error of the callback, got {other}"),
        Ok(report) => panic!("expected an error, got a {:?} report", report.verdict),
    }
    assert_eq!(net.urls(), [at_gateway('a')]);
}
