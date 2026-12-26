//! What a caller hears of a run while it goes on, and how it gives one up.
//!
//! `on_progress` hears of every piece of a content body. `cancel` is asked
//! before every request, between the pieces of a body, between two claims and
//! before a callback is called; a run that was given up ends with
//! `VerifyRunError::Cancelled` and never with a report, and whatever it had
//! open is closed by the time it returns.

mod common;

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::io::Read;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;

use cardanowall::merkle::{encode_leaves_list, merkle_root};
use cardanowall::poe_standard::{MerkleCommit, PoeRecord};
use cardanowall::verifier::fetch::{
    FetchTransport, OutboundError, TransportAnswer, TransportRequest,
};
use cardanowall::verifier::{
    verify_report_to_dict, verify_resolved, verify_tx, CallbackError, ContentCheck, Decryption,
    ProgressClaim, Verdict, VerifyProgress, VerifyReport, VerifyResolvedInput, VerifyRunError,
    VerifyTxInput,
};
use serde_json::{json, Value};

use common::chain::{
    ar, at_gateway, body_of, item_of, koios_serving, recipient_key, record_of, record_with_merkle,
    resolved_input, seal_to_keys, tx_carrying, txid, GATEWAY, KOIOS,
};
use common::net::{Net, Reply};

const CONTENT: &[u8] = b"0123456789";

fn item() -> PoeRecord {
    record_of(vec![item_of(CONTENT, &[ar('a')])])
}

/// What a body in pieces is asked to do besides handing out its bytes.
#[derive(Clone, Default)]
struct Pieces {
    /// Fail the read that would hand out the piece after this many.
    break_after: Option<usize>,
    /// Called before every piece but the first.
    between: Option<Arc<dyn Fn() + Send + Sync>>,
    /// How many bodies were handed out, and how many of them were dropped.
    opened: Arc<AtomicUsize>,
    closed: Arc<AtomicUsize>,
}

/// A body that hands out `size` bytes at a time.
struct InPieces {
    bytes: Vec<u8>,
    at: usize,
    size: usize,
    sent: usize,
    options: Pieces,
}

impl Read for InPieces {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        if self.sent > 0 {
            if let Some(between) = &self.options.between {
                between();
            }
        }
        if Some(self.sent) == self.options.break_after {
            return Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionReset,
                "the connection was reset",
            ));
        }
        let count = buffer.len().min(self.size).min(self.bytes.len() - self.at);
        buffer[..count].copy_from_slice(&self.bytes[self.at..self.at + count]);
        self.at += count;
        if count > 0 {
            self.sent += 1;
        }
        Ok(count)
    }
}

impl Drop for InPieces {
    fn drop(&mut self) {
        self.options.closed.fetch_add(1, Ordering::SeqCst);
    }
}

/// HTTP 200 with `bytes` in pieces of `size`, announcing its length when
/// `announce` is set.
fn in_pieces(bytes: &[u8], size: usize, announce: bool, options: &Pieces) -> Reply {
    let bytes = bytes.to_vec();
    let options = options.clone();
    Reply::stream(announce.then_some(bytes.len() as u64), move || {
        options.opened.fetch_add(1, Ordering::SeqCst);
        Box::new(InPieces {
            bytes: bytes.clone(),
            at: 0,
            size,
            sent: 0,
            options: options.clone(),
        })
    })
}

fn run<'a>(
    record: &PoeRecord,
    net: &'a Net,
    adjust: impl FnOnce(&mut VerifyResolvedInput<'a>),
) -> Result<VerifyReport, VerifyRunError> {
    let mut input = resolved_input(record);
    input.fetch_outbound = Some(net);
    adjust(&mut input);
    verify_resolved(&input)
}

/// One call of the progress callback, with nothing borrowed.
type Heard = (ProgressClaim, usize, u64, Option<u64>, String);

fn heard(progress: &VerifyProgress<'_>) -> Heard {
    (
        progress.claim,
        progress.index,
        progress.received,
        progress.total,
        progress.gateway.to_string(),
    )
}

// ---------------------------------------------------------------------------
// The progress callback
// ---------------------------------------------------------------------------

#[test]
fn progress_hears_of_every_piece_of_a_content_body_with_the_size_the_source_announced() {
    let net = Net::new(|_| in_pieces(CONTENT, 4, true, &Pieces::default()));
    let seen = RefCell::new(Vec::new());
    let on_progress = |progress: VerifyProgress<'_>| seen.borrow_mut().push(heard(&progress));
    let report = run(&item(), &net, |input| {
        input.on_progress = Some(&on_progress)
    })
    .expect("a report");
    assert_eq!(report.verdict, Verdict::Valid);
    let at = |received: u64| {
        (
            ProgressClaim::Items,
            0,
            received,
            Some(10),
            GATEWAY.to_string(),
        )
    };
    assert_eq!(*seen.borrow(), [at(4), at(8), at(10)]);
}

#[test]
fn progress_starts_again_from_nothing_when_another_source_is_read() {
    let one = "https://one.example";
    let two = "https://two.example";
    let net = Net::new(move |asked| {
        let options = Pieces {
            break_after: asked.url.starts_with(one).then_some(2),
            ..Pieces::default()
        };
        in_pieces(CONTENT, 4, false, &options)
    });
    let seen = RefCell::new(Vec::new());
    let on_progress = |progress: VerifyProgress<'_>| {
        seen.borrow_mut().push((
            progress.gateway.to_string(),
            progress.received,
            progress.total,
        ));
    };
    let report = run(&item(), &net, |input| {
        input.arweave_gateway_chain = Some(vec![one.to_string(), two.to_string()]);
        input.on_progress = Some(&on_progress);
    })
    .expect("a report");
    assert_eq!(report.verdict, Verdict::Valid);
    let of = |gateway: &str, received: u64| (gateway.to_string(), received, None);
    assert_eq!(
        *seen.borrow(),
        [of(one, 4), of(one, 8), of(two, 4), of(two, 8), of(two, 10)]
    );
}

#[test]
fn progress_names_the_claim_the_bytes_belong_to_an_item_its_ciphertext_a_leaves_list() {
    let sealed = seal_to_keys(b"sealed", &[1], &[ar('b')]);
    let leaves = [[1u8; 32], [2u8; 32]];
    let root = merkle_root(&leaves).expect("a root");
    let leaves_list = encode_leaves_list(&leaves, &root, None).expect("a leaves list");
    let record = record_with_merkle(
        vec![item_of(CONTENT, &[ar('a')]), sealed.item.clone()],
        vec![MerkleCommit {
            alg: "rfc9162-sha256".to_string(),
            root: root.to_vec(),
            leaf_count: 2,
            uris: Some(vec![ar('L')]),
        }],
    );
    let net = Net::of(vec![
        (at_gateway('a'), Reply::ok(CONTENT)),
        (at_gateway('b'), Reply::ok(&sealed.ciphertext)),
        (at_gateway('L'), Reply::ok(&leaves_list)),
    ]);
    let seen = RefCell::new(Vec::new());
    let on_progress = |progress: VerifyProgress<'_>| {
        let at = (progress.claim, progress.index);
        if !seen.borrow().contains(&at) {
            seen.borrow_mut().push(at);
        }
    };
    let report = run(&record, &net, |input| {
        input.decryption = Some(vec![Decryption::Recipient {
            recipient_secret_key: recipient_key(1),
        }]);
        input.on_progress = Some(&on_progress);
    })
    .expect("a report");
    assert_eq!(report.verdict, Verdict::Valid);
    assert_eq!(
        *seen.borrow(),
        [
            (ProgressClaim::Items, 0),
            (ProgressClaim::Items, 1),
            (ProgressClaim::Merkle, 0)
        ]
    );
}

#[test]
fn progress_hears_nothing_of_explorer_answers_redirects_and_supplied_bytes() {
    let leaves = [[1u8; 32]];
    let root = merkle_root(&leaves).expect("a root");
    let record = record_with_merkle(
        vec![item_of(CONTENT, &[ar('a')])],
        vec![MerkleCommit {
            alg: "rfc9162-sha256".to_string(),
            root: root.to_vec(),
            leaf_count: 1,
            uris: None,
        }],
    );
    let (tx_hash, tx) = tx_carrying(&body_of(&record), &[]);
    let sandbox = format!("https://sandbox.gw.example/{}", txid('a'));
    let mut served = koios_serving(KOIOS, &tx_hash, &tx, 50);
    served.push((at_gateway('a'), Reply::Redirect(302, sandbox.clone())));
    served.push((sandbox, Reply::ok(CONTENT)));
    let net = Net::of(served);

    let seen = RefCell::new(Vec::new());
    let on_progress = |progress: VerifyProgress<'_>| seen.borrow_mut().push(heard(&progress));
    let mut input = VerifyTxInput::new(&tx_hash);
    input.cardano_gateway_chain = Some(vec![KOIOS.to_string()]);
    input.arweave_gateway_chain = Some(vec![GATEWAY.to_string()]);
    input.merkle_leaves = Some(BTreeMap::from([(
        0,
        encode_leaves_list(&leaves, &root, None).expect("a leaves list"),
    )]));
    input.on_progress = Some(&on_progress);
    input.fetch_outbound = Some(&net);
    let report = verify_tx(&input).expect("a report");
    assert_eq!(report.verdict, Verdict::Valid);
    assert_eq!(report.merkle[0].content_check, ContentCheck::Checked);
    assert_eq!(
        *seen.borrow(),
        [(ProgressClaim::Items, 0, 10, Some(10), GATEWAY.to_string())]
    );
}

/// The JSON form of a report without the one member no two runs agree on.
fn written(report: &VerifyReport) -> Value {
    let mut json = verify_report_to_dict(report);
    for row in json["auditTrail"].as_array_mut().expect("auditTrail") {
        row["durationMs"] = json!(0);
    }
    json
}

#[test]
fn the_callbacks_leave_the_report_as_it_is_without_them() {
    let net = Net::new(|_| in_pieces(CONTENT, 4, true, &Pieces::default()));
    let plain = run(&item(), &net, |_| {}).expect("a report");
    let cancel = || false;
    let on_progress = |_: VerifyProgress<'_>| {};
    let followed = run(&item(), &net, |input| {
        input.cancel = Some(&cancel);
        input.on_progress = Some(&on_progress);
    })
    .expect("a report");
    assert_eq!(written(&followed), written(&plain));
}

// ---------------------------------------------------------------------------
// A run that is given up
// ---------------------------------------------------------------------------

fn is_cancelled(outcome: Result<VerifyReport, VerifyRunError>) -> bool {
    matches!(outcome, Err(VerifyRunError::Cancelled))
}

#[test]
fn a_run_given_up_before_it_began_makes_no_request_and_gives_no_report() {
    let net = Net::new(|_| Reply::ok(CONTENT));
    let cancel = || true;

    assert!(is_cancelled(run(&item(), &net, |input| {
        input.cancel = Some(&cancel);
    })));

    let mut from_hash = VerifyTxInput::new("ab".repeat(32));
    from_hash.cancel = Some(&cancel);
    from_hash.fetch_outbound = Some(&net);
    assert!(is_cancelled(verify_tx(&from_hash)));

    // A record whose only item this run could not open at all.
    let sealed = seal_to_keys(b"for somebody else", &[1], &[]);
    assert!(is_cancelled(run(
        &record_of(vec![sealed.item]),
        &net,
        |input| {
            input.cancel = Some(&cancel);
        }
    )));
    assert!(net.urls().is_empty());
}

/// An argument that is refused is refused first: the caller hears what was
/// wrong with the call, also when it has given the run up already.
#[test]
fn an_argument_that_is_refused_is_reported_before_the_run_is_found_given_up() {
    let net = Net::new(|_| Reply::ok(CONTENT));
    let cancel = || true;
    let mut input = VerifyTxInput::new("not a hash");
    input.cancel = Some(&cancel);
    input.fetch_outbound = Some(&net);
    assert!(matches!(verify_tx(&input), Err(VerifyRunError::Input(_))));
    assert!(net.urls().is_empty());
}

#[test]
fn a_run_given_up_between_two_pieces_of_a_body_ends_closes_the_body_and_asks_nobody_else() {
    let given_up = Arc::new(AtomicBool::new(false));
    let options = Pieces {
        between: Some({
            let given_up = Arc::clone(&given_up);
            Arc::new(move || given_up.store(true, Ordering::SeqCst))
        }),
        ..Pieces::default()
    };
    let served = options.clone();
    let net = Net::new(move |_| in_pieces(CONTENT, 4, false, &served));
    let cancel = || given_up.load(Ordering::SeqCst);
    let outcome = run(&item(), &net, |input| {
        input.cancel = Some(&cancel);
        input.arweave_gateway_chain =
            Some(vec![GATEWAY.to_string(), "https://two.example".to_string()]);
    });
    assert!(is_cancelled(outcome));
    assert_eq!(net.urls(), [at_gateway('a')]);
    assert_eq!(options.opened.load(Ordering::SeqCst), 1);
    assert_eq!(
        options.closed.load(Ordering::SeqCst),
        1,
        "the body outlived the run"
    );
}

#[test]
fn a_run_given_up_while_an_explorer_is_asked_ends_without_a_verdict() {
    let given_up = Arc::new(AtomicBool::new(false));
    let net = Net::new({
        let given_up = Arc::clone(&given_up);
        move |_| {
            given_up.store(true, Ordering::SeqCst);
            Reply::json(&json!([]))
        }
    });
    let cancel = || given_up.load(Ordering::SeqCst);
    let mut input = VerifyTxInput::new("ab".repeat(32));
    input.cardano_gateway_chain = Some(vec![KOIOS.to_string()]);
    input.cancel = Some(&cancel);
    input.fetch_outbound = Some(&net);
    assert!(is_cancelled(verify_tx(&input)));
    assert_eq!(net.urls().len(), 1);
}

#[test]
fn a_run_given_up_between_two_claims_ends_before_supplied_bytes_of_the_next_are_used() {
    let first = seal_to_keys(b"first", &[1], &[]);
    let second = seal_to_keys(b"second", &[1], &[]);
    let record = record_of(vec![first.item.clone(), second.item.clone()]);
    let given_up = Cell::new(false);
    let cancel = || given_up.get();
    let opened = RefCell::new(Vec::new());
    let on_plaintext = |index: usize, _: &[u8]| -> Result<(), CallbackError> {
        opened.borrow_mut().push(index);
        given_up.set(true);
        Ok(())
    };
    let outcome = run(&record, &Net::silent(), |input| {
        input.cancel = Some(&cancel);
        input.decryption = Some(vec![Decryption::Recipient {
            recipient_secret_key: recipient_key(1),
        }]);
        input.ciphertext_bytes = Some(BTreeMap::from([
            (0, first.ciphertext.clone()),
            (1, second.ciphertext.clone()),
        ]));
        input.on_plaintext = Some(&on_plaintext);
    });
    assert!(is_cancelled(outcome));
    assert_eq!(*opened.borrow(), [0]);
}

/// A caller that gives the run up may well make its own callback fail by
/// doing so, for example by closing the file the callback writes to. What
/// it hears is that the run was given up, which is what it did.
#[test]
fn giving_up_is_the_reason_a_run_ends_with_when_it_made_a_callback_fail() {
    let sealed = seal_to_keys(b"first", &[1], &[]);
    let given_up = Cell::new(false);
    let cancel = || given_up.get();
    let on_plaintext = |_: usize, _: &[u8]| -> Result<(), CallbackError> {
        given_up.set(true);
        Err("the file was closed".into())
    };
    let outcome = run(
        &record_of(vec![sealed.item.clone()]),
        &Net::silent(),
        |input| {
            input.cancel = Some(&cancel);
            input.decryption = Some(vec![Decryption::Recipient {
                recipient_secret_key: recipient_key(1),
            }]);
            input.ciphertext_bytes = Some(BTreeMap::from([(0, sealed.ciphertext.clone())]));
            input.on_plaintext = Some(&on_plaintext);
        },
    );
    assert!(is_cancelled(outcome));
}

/// A run that was given up after its last claim was judged is given up all
/// the same: a report is what a caller that still wants one gets.
#[test]
fn a_run_given_up_while_its_last_body_ends_gives_no_report() {
    let given_up = Arc::new(AtomicBool::new(false));
    let options = Pieces {
        between: Some({
            let given_up = Arc::clone(&given_up);
            // The read after the last piece: the body is whole by then.
            let reads = AtomicUsize::new(0);
            Arc::new(move || {
                if reads.fetch_add(1, Ordering::SeqCst) == 2 {
                    given_up.store(true, Ordering::SeqCst);
                }
            })
        }),
        ..Pieces::default()
    };
    let net = Net::new(move |_| in_pieces(CONTENT, 4, false, &options));
    let cancel = || given_up.load(Ordering::SeqCst);
    let outcome = run(&item(), &net, |input| input.cancel = Some(&cancel));
    assert!(
        given_up.load(Ordering::SeqCst),
        "the body was read to its end"
    );
    assert!(is_cancelled(outcome));
}

/// The transport of a caller that ends its own calls when the caller gives up.
struct GivesUpItself;

impl FetchTransport for GivesUpItself {
    fn fetch(
        &self,
        _url: &str,
        _request: &TransportRequest<'_>,
    ) -> Result<TransportAnswer, OutboundError> {
        Err(OutboundError::Cancelled)
    }
}

/// Such a transport may know of it before `cancel` is asked again: the run is
/// given up, and not one without a usable explorer.
#[test]
fn a_call_the_transport_reports_as_given_up_ends_the_run() {
    let mut input = VerifyTxInput::new("ab".repeat(32));
    input.fetch_outbound = Some(&GivesUpItself);
    assert!(matches!(verify_tx(&input), Err(VerifyRunError::Cancelled)));
}

/// A body whose every read is interrupted by a signal.
struct Interrupted(Arc<AtomicUsize>);

impl Read for Interrupted {
    fn read(&mut self, _buffer: &mut [u8]) -> std::io::Result<usize> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Err(std::io::ErrorKind::Interrupted.into())
    }
}

/// An interrupted read is asked again, and not past the point where the run was
/// given up.
#[test]
fn a_body_that_is_interrupted_without_end_does_not_hold_a_run_that_was_given_up() {
    let reads = Arc::new(AtomicUsize::new(0));
    let served = Arc::clone(&reads);
    let net = Net::new(move |_| {
        let reads = Arc::clone(&served);
        Reply::stream(None, move || Box::new(Interrupted(Arc::clone(&reads))))
    });
    let cancel = || reads.load(Ordering::SeqCst) >= 100;
    let outcome = run(&item(), &net, |input| input.cancel = Some(&cancel));
    assert!(matches!(outcome, Err(VerifyRunError::Cancelled)));
    assert_eq!(reads.load(Ordering::SeqCst), 100);
}
