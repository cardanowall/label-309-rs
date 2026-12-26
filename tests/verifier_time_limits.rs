//! A run ends within its limits whatever a server does.
//!
//! The servers here are real sockets on this machine that go silent, send a
//! byte at a time, never finish or drop the connection, and the run goes
//! through the production transport. Every case is given a few seconds: a
//! run that outlasts them hangs on the server, which is the fault looked for.

#![cfg(feature = "client")]

mod common;

use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use cardanowall::hash::sha256;
use cardanowall::poe_standard::{ItemEntry, PoeRecord};
use cardanowall::verifier::fetch::{HttpPurpose, Limit};
use cardanowall::verifier::{
    resolve_cardano_tx, verify_resolved, verify_tx, ChainFactSource, ContentCheck,
    ResolveCardanoTxInput, Verdict, VerifyReport, VerifyResolvedInput, VerifyRunError,
    VerifyTxInput,
};
use serde_json::json;

use common::chain::{ar, body_of, issue_codes, issue_lines, record_of, tx_carrying, BLOCK_TIME};

const SOON: Duration = Duration::from_secs(4);

/// The outcome of `run`, which must be there soon.
fn within<T>(run: impl FnOnce() -> T) -> T {
    let started = Instant::now();
    let outcome = run();
    assert!(
        started.elapsed() < SOON,
        "the run took {:?}",
        started.elapsed()
    );
    outcome
}

// ---------------------------------------------------------------------------
// Servers
// ---------------------------------------------------------------------------

/// A server on this machine. Each connection is handled on a thread of its
/// own by `handler`, which receives the path that was asked for.
struct Server {
    url: String,
    requests: Arc<AtomicUsize>,
}

fn serve(handler: impl Fn(&str, TcpStream) + Send + Sync + 'static) -> Server {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port");
    let url = format!("http://{}", listener.local_addr().expect("an address"));
    let requests = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&requests);
    let handler = Arc::new(handler);
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            let handler = Arc::clone(&handler);
            let counted = Arc::clone(&counted);
            thread::spawn(move || {
                let mut buffer = [0u8; 8192];
                let read = stream.read(&mut buffer).unwrap_or(0);
                if read == 0 {
                    return;
                }
                counted.fetch_add(1, Ordering::SeqCst);
                let request = String::from_utf8_lossy(&buffer[..read]).into_owned();
                let path = request.split(' ').nth(1).unwrap_or("/").to_string();
                handler(&path, stream);
            });
        }
    });
    Server { url, requests }
}

/// Holds the connection and never says a word.
fn silent(_: &str, stream: TcpStream) {
    thread::sleep(Duration::from_secs(30));
    drop(stream);
}

const STREAM_HEAD: &[u8] =
    b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nConnection: close\r\n\r\n";

/// Sends `pieces` pieces of `piece_bytes` bytes, one every `every`, and ends
/// the answer after the last one unless `finish` is false. Returns once the
/// client is gone.
fn drip(mut stream: TcpStream, pieces: usize, piece_bytes: usize, every: Duration, finish: bool) {
    if stream.write_all(STREAM_HEAD).is_err() {
        return;
    }
    let piece = vec![0x5a; piece_bytes];
    for _ in 0..pieces {
        thread::sleep(every);
        if stream
            .write_all(&piece)
            .and_then(|()| stream.flush())
            .is_err()
        {
            return;
        }
    }
    if !finish {
        thread::sleep(Duration::from_secs(30));
    }
}

/// HTTP 200 with `body` as JSON.
fn answer_json(mut stream: TcpStream, body: &serde_json::Value) {
    let body = body.to_string();
    let _ = stream.write_all(
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .as_bytes(),
    );
}

// ---------------------------------------------------------------------------
// Records
// ---------------------------------------------------------------------------

/// A record of one item that commits to `content` and lists `uris`.
fn record_for(content: &[u8], uris: Vec<String>) -> PoeRecord {
    record_of(vec![ItemEntry {
        hashes: vec![("sha2-256".to_string(), sha256(content).to_vec())],
        uris: Some(uris),
        enc: None,
    }])
}

/// A run over `record` with `gateway` as the one Arweave gateway.
fn stated(record: &PoeRecord, gateway: &str) -> VerifyResolvedInput<'static> {
    let mut input = VerifyResolvedInput::new("00".repeat(32), body_of(record), 50, BLOCK_TIME);
    input.arweave_gateway_chain = Some(vec![gateway.to_string()]);
    input
}

fn report_of(outcome: Result<VerifyReport, VerifyRunError>) -> VerifyReport {
    outcome.expect("a report")
}

// ---------------------------------------------------------------------------
// An explorer that misbehaves
// ---------------------------------------------------------------------------

#[test]
fn an_explorer_that_never_answers_ends_the_run_unverifiable_at_the_explorer_limit() {
    let explorer = serve(silent);
    let mut input = VerifyTxInput::new("ab".repeat(32));
    input.cardano_gateway_chain = Some(vec![explorer.url.clone()]);
    input.limits.explorer_timeout_ms = Some(150);
    let report = report_of(within(|| verify_tx(&input)));
    assert_eq!(report.verdict, Verdict::Unverifiable);
    assert_eq!(issue_codes(&report), ["PROVIDER_UNAVAILABLE"]);
    assert_eq!(report.audit_trail.len(), 1);
    assert_eq!(report.audit_trail[0].status, None);
    assert_eq!(report.audit_trail[0].purpose, HttpPurpose::Cardano);
}

#[test]
fn an_explorer_that_answers_a_byte_at_a_time_is_in_time_with_each_byte_and_not_with_the_answer() {
    let explorer = serve(|_, stream| drip(stream, 10_000, 1, Duration::from_millis(20), true));
    let mut input = VerifyTxInput::new("ab".repeat(32));
    input.cardano_gateway_chain = Some(vec![explorer.url.clone()]);
    input.limits.explorer_timeout_ms = Some(200);
    input.limits.idle_timeout_ms = Some(100);
    let report = report_of(within(|| verify_tx(&input)));
    assert_eq!(report.verdict, Verdict::Unverifiable);
    assert_eq!(issue_codes(&report), ["PROVIDER_UNAVAILABLE"]);
}

#[test]
fn a_second_explorer_is_asked_after_the_first_ran_out_of_time() {
    let record = record_for(b"", vec![ar('a')]);
    let (tx_hash, tx) = tx_carrying(&body_of(&record), &[]);
    let stuck = serve(silent);
    let good = serve({
        let tx_hash = tx_hash.clone();
        move |path, stream| {
            let body = if path == "/tx_cbor" {
                json!([{ "tx_hash": tx_hash, "cbor": hex::encode(&tx) }])
            } else if path == "/tip" {
                json!([{ "block_height": 50 }])
            } else {
                json!([{
                    "tx_hash": tx_hash,
                    "tx_timestamp": BLOCK_TIME,
                    "absolute_slot": 99,
                    "block_height": 1,
                }])
            };
            answer_json(stream, &body);
        }
    });
    let mut input = ResolveCardanoTxInput::new(&tx_hash);
    input.cardano_gateway_chain = Some(vec![stuck.url.clone(), good.url.clone()]);
    input.limits.explorer_timeout_ms = Some(150);
    let outcome = within(|| resolve_cardano_tx(&input)).expect("an outcome");
    let resolved = outcome.result.expect("the transaction");
    assert_eq!(resolved.confirmation_depth, 50);
    match resolved.sources.as_slice() {
        [ChainFactSource::Explorer { url, .. }] => assert_eq!(*url, good.url),
        other => panic!("expected the explorer that answered, got {other:?}"),
    }
}

#[test]
fn the_whole_run_has_a_deadline_of_its_own_whatever_the_single_limits_allow() {
    let explorers = [serve(silent), serve(silent), serve(silent)];
    let mut input = VerifyTxInput::new("ab".repeat(32));
    input.cardano_gateway_chain = Some(explorers.iter().map(|e| e.url.clone()).collect());
    input.limits.explorer_timeout_ms = Some(60_000);
    input.limits.run_timeout_ms = Limit::At(200);
    let report = report_of(within(|| verify_tx(&input)));
    assert_eq!(report.verdict, Verdict::Unverifiable);
    assert_eq!(issue_codes(&report), ["PROVIDER_UNAVAILABLE"]);
    assert_eq!(report.audit_trail.len(), 1);
}

// ---------------------------------------------------------------------------
// A content gateway that misbehaves
// ---------------------------------------------------------------------------

#[test]
fn a_gateway_that_never_answers_fails_as_a_source_once_the_connect_and_idle_limits_passed() {
    let gateway = serve(silent);
    let mut input = stated(&record_for(b"", vec![ar('a')]), &gateway.url);
    input.limits.connect_timeout_ms = Some(100);
    input.limits.idle_timeout_ms = Some(100);
    let report = report_of(within(|| verify_resolved(&input)));
    assert_eq!(report.verdict, Verdict::Unverifiable);
    assert_eq!(
        issue_codes(&report),
        ["CONTENT_UNAVAILABLE", "URI_FETCH_FAILED"]
    );
}

#[test]
fn a_gateway_that_stops_in_the_middle_of_a_body_fails_as_a_source_at_the_idle_limit() {
    let gateway = serve(|_, stream| drip(stream, 3, 16, Duration::from_millis(5), false));
    let mut input = stated(&record_for(b"", vec![ar('a')]), &gateway.url);
    input.limits.idle_timeout_ms = Some(150);
    let report = report_of(within(|| verify_resolved(&input)));
    assert_eq!(report.verdict, Verdict::Unverifiable);
    assert_eq!(
        issue_codes(&report),
        ["CONTENT_UNAVAILABLE", "URI_FETCH_FAILED"]
    );
    // What it sent before it stopped was read and is counted.
    assert_eq!(report.audit_trail[0].bytes, 48);
    assert_eq!(report.audit_trail[0].status, None);
}

/// A body that never ends, a byte at a time: no limit on silence ever
/// applies, and the deadline of the run ends the claim. The run then holds
/// nothing of the exchange: the server finds the connection gone.
#[test]
fn a_body_that_never_finishes_ends_at_the_run_deadline_and_its_connection_is_closed() {
    let gone = Arc::new(AtomicBool::new(false));
    let gateway = serve({
        let gone = Arc::clone(&gone);
        move |_, stream| {
            drip(stream, usize::MAX, 1, Duration::from_millis(10), true);
            gone.store(true, Ordering::SeqCst);
        }
    });
    let mut input = stated(&record_for(b"", vec![ar('a')]), &gateway.url);
    input.limits.run_timeout_ms = Limit::At(250);
    let report = report_of(within(|| verify_resolved(&input)));
    assert_eq!(report.verdict, Verdict::Unverifiable);
    assert_eq!(issue_codes(&report), ["CONTENT_FETCH_LIMIT_EXCEEDED"]);

    let waited = Instant::now();
    while !gone.load(Ordering::SeqCst) && waited.elapsed() < Duration::from_secs(3) {
        thread::sleep(Duration::from_millis(10));
    }
    assert!(
        gone.load(Ordering::SeqCst),
        "the connection outlived the run"
    );
}

#[test]
fn a_large_download_that_is_slow_but_steady_succeeds_though_it_outlasts_every_single_limit() {
    const PIECES: usize = 40;
    const PIECE_BYTES: usize = 64 * 1024;
    // Far above the pause between two pieces, so that a busy machine does
    // not turn a pause into silence, and below what the pauses add up to.
    const ONE_LIMIT_MS: u64 = 1200;
    let content = vec![0x5a; PIECES * PIECE_BYTES];
    let gateway =
        serve(|_, stream| drip(stream, PIECES, PIECE_BYTES, Duration::from_millis(35), true));
    let mut input = stated(&record_for(&content, vec![ar('a')]), &gateway.url);
    input.limits.connect_timeout_ms = Some(ONE_LIMIT_MS);
    input.limits.idle_timeout_ms = Some(ONE_LIMIT_MS);
    let started = Instant::now();
    let report = report_of(verify_resolved(&input));
    assert_eq!(issue_lines(&report), [""; 0]);
    assert_eq!(report.verdict, Verdict::Valid);
    assert_eq!(report.items[0].content_check, ContentCheck::Checked);
    assert!(started.elapsed() > Duration::from_millis(ONE_LIMIT_MS));
}

// ---------------------------------------------------------------------------
// A gateway that keeps breaking off
// ---------------------------------------------------------------------------

/// Announces 1500 bytes, sends 1000 and drops the connection.
fn break_off(_: &str, mut stream: TcpStream) {
    let mut answer =
        b"HTTP/1.1 200 OK\r\nContent-Length: 1500\r\nConnection: close\r\n\r\n".to_vec();
    answer.extend_from_slice(&[0x61; 1000]);
    let _ = stream.write_all(&answer);
    let _ = stream.flush();
    // The pause lets the bytes reach the client before the connection goes.
    thread::sleep(Duration::from_millis(30));
}

#[test]
fn every_broken_download_is_counted_until_the_byte_limit_of_the_run_stops_the_run() {
    let uris: Vec<String> = ['C', 'D', 'E', 'F', 'G'].into_iter().map(ar).collect();
    let gateway = serve(break_off);
    let mut input = stated(&record_for(b"", uris), &gateway.url);
    input.limits.max_fetch_bytes = Some(2000);
    input.limits.max_total_fetch_bytes = Limit::At(2500);
    let report = report_of(within(|| verify_resolved(&input)));

    // Two downloads of 1000 bytes fit; the third is cut one byte past the
    // 500 that were left, and nobody is asked after that.
    assert_eq!(gateway.requests.load(Ordering::SeqCst), 3);
    assert_eq!(
        report
            .audit_trail
            .iter()
            .map(|call| (call.status, call.bytes))
            .collect::<Vec<_>>(),
        [(None, 1000), (None, 1000), (None, 501)]
    );
    assert_eq!(report.verdict, Verdict::Unverifiable);
    assert_eq!(report.items[0].content_check, ContentCheck::NotChecked);
    assert_eq!(
        issue_lines(&report),
        [
            "CONTENT_FETCH_LIMIT_EXCEEDED error items.0",
            "URI_FETCH_FAILED warning items.0.uris.0",
            "URI_FETCH_FAILED warning items.0.uris.1",
        ]
    );
}

// ---------------------------------------------------------------------------
// The caller gives up
// ---------------------------------------------------------------------------

/// A read that waits for a silent server cannot be ended from outside: it
/// ends at the limit on silence, and the run then finds that it was given
/// up. What the caller gets is that, and never a report that blames the
/// explorer.
#[test]
fn a_run_given_up_against_a_silent_server_ends_as_given_up_and_not_with_a_report() {
    let explorer = serve(silent);
    let given_up = Arc::new(AtomicBool::new(false));
    thread::spawn({
        let given_up = Arc::clone(&given_up);
        move || {
            thread::sleep(Duration::from_millis(50));
            given_up.store(true, Ordering::SeqCst);
        }
    });
    let cancel = || given_up.load(Ordering::SeqCst);
    let mut input = VerifyTxInput::new("ab".repeat(32));
    input.cardano_gateway_chain = Some(vec![explorer.url.clone()]);
    input.limits.idle_timeout_ms = Some(300);
    input.cancel = Some(&cancel);
    let outcome = within(|| verify_tx(&input));
    assert!(matches!(outcome, Err(VerifyRunError::Cancelled)));
}
