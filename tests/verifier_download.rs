//! `download_content`: the vectors the three SDKs share, each one call
//! against a script of gateway answers, and what only this language can
//! show: the arguments it refuses, a judge that reads through `Read`, a
//! real connection into a real file.

mod common;

use std::cell::RefCell;
use std::io::{self, Read};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use cardanowall::hash::{blake2b256, sha256};
use cardanowall::verifier::fetch::{
    parse_content_range, parse_unsatisfied_range, ContentRange, FetchTransport, HttpPurpose, Limit,
    OutboundError, RunLimitKind, TransportAnswer, TransportRequest, VerifyLimits,
};
use cardanowall::verifier::{
    download_content, CallbackError, DownloadContentOptions, DownloadError, DownloadExpected,
    DownloadFailureReason, DownloadLimit, DownloadOutcome, DownloadProgress, DownloadResult,
    DownloadTarget, ARWEAVE_GATEWAY_DEFAULTS,
};
use serde_json::{json, Value};

use common::chain::{ar, txid, GATEWAY};
use common::read_fixture_json;

// ---------------------------------------------------------------------------
// A script of gateway answers
// ---------------------------------------------------------------------------

/// What a body does after its last piece.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Then {
    /// It ends.
    #[default]
    Ends,
    /// The connection is lost.
    BreaksOff,
    /// Nothing more arrives, and the idle limit of the transport runs out.
    GoesSilent,
    /// The caller cancels, and the read fails for it.
    Cancels,
}

/// One answer of a script.
#[derive(Clone, Default)]
struct Answer {
    /// `None`: the request gets no answer.
    status: Option<u16>,
    location: Option<String>,
    content_range: Option<String>,
    content_length: Option<u64>,
    /// The body, in the pieces it arrives in.
    pieces: Vec<Vec<u8>>,
    then: Then,
}

impl Answer {
    /// HTTP 200 with `body` in one piece.
    fn whole(body: &[u8]) -> Self {
        Self {
            status: Some(200),
            pieces: vec![body.to_vec()],
            ..Self::default()
        }
    }

    /// HTTP 206 with `body` in one piece, as the range `content_range`.
    fn range(content_range: &str, body: &[u8]) -> Self {
        Self {
            status: Some(206),
            content_range: Some(content_range.to_string()),
            pieces: vec![body.to_vec()],
            ..Self::default()
        }
    }
}

/// What one request asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Asked {
    url: String,
    range: Option<String>,
    accept_encoding: Option<String>,
}

/// A transport that gives request number n answer number n, whatever it
/// asks, and remembers what was asked.
struct Script {
    answers: Vec<Answer>,
    asked: Mutex<Vec<Asked>>,
    cancelled: Arc<AtomicBool>,
}

impl Script {
    fn of(answers: Vec<Answer>) -> Self {
        Self {
            answers,
            asked: Mutex::new(Vec::new()),
            cancelled: Arc::new(AtomicBool::new(false)),
        }
    }

    fn asked(&self) -> Vec<Asked> {
        self.asked.lock().expect("lock").clone()
    }

    /// The address of every request, with its range when it asked for one.
    fn requests(&self) -> Vec<(String, Option<String>)> {
        self.asked()
            .into_iter()
            .map(|asked| (asked.url, asked.range))
            .collect()
    }

    fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }
}

impl FetchTransport for Script {
    fn fetch(
        &self,
        url: &str,
        request: &TransportRequest<'_>,
    ) -> Result<TransportAnswer, OutboundError> {
        let header = |name: &str| {
            request
                .headers
                .iter()
                .find(|(key, _)| key.eq_ignore_ascii_case(name))
                .map(|(_, value)| value.clone())
        };
        let mut asked = self.asked.lock().expect("lock");
        let answer = self.answers.get(asked.len());
        asked.push(Asked {
            url: url.to_string(),
            range: header("range"),
            accept_encoding: header("accept-encoding"),
        });
        let no_answer = |message: &str| OutboundError::Transport {
            url: url.to_string(),
            message: message.to_string(),
        };
        let answer = answer.ok_or_else(|| no_answer("a request the script does not know"))?;
        let status = answer.status.ok_or_else(|| no_answer("no connection"))?;
        Ok(TransportAnswer {
            status,
            location: answer.location.clone(),
            content_range: answer.content_range.clone(),
            content_length: answer.content_length,
            body: Box::new(Pieces {
                pieces: answer.pieces.clone(),
                next: 0,
                at: 0,
                then: answer.then,
                cancelled: Arc::clone(&self.cancelled),
            }),
        })
    }
}

/// A body that arrives in pieces: one read hands out at most one of them.
struct Pieces {
    pieces: Vec<Vec<u8>>,
    next: usize,
    at: usize,
    then: Then,
    cancelled: Arc<AtomicBool>,
}

impl Read for Pieces {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let Some(piece) = self.pieces.get(self.next) else {
            return match self.then {
                Then::Ends => Ok(0),
                Then::BreaksOff => Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "the connection was lost",
                )),
                Then::GoesSilent => Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "no byte within the idle limit",
                )),
                Then::Cancels => {
                    self.cancelled.store(true, Ordering::SeqCst);
                    Err(io::Error::other("the caller cancelled"))
                }
            };
        };
        let left = &piece[self.at..];
        let count = left.len().min(buffer.len());
        buffer[..count].copy_from_slice(&left[..count]);
        self.at += count;
        if self.at == piece.len() {
            self.next += 1;
            self.at = 0;
        }
        Ok(count)
    }
}

// ---------------------------------------------------------------------------
// A target in memory
// ---------------------------------------------------------------------------

/// A target that behaves like a file: a write changes the bytes it covers
/// and nothing else.
#[derive(Default)]
struct Memory {
    held: Vec<u8>,
    writes: usize,
    /// The write, counted from 1, that fails.
    fails_at_write: Option<usize>,
}

impl Memory {
    fn holding(bytes: &[u8]) -> Self {
        Self {
            held: bytes.to_vec(),
            ..Self::default()
        }
    }
}

const TARGET_IS_FULL: &str = "the target is full";

impl DownloadTarget for Memory {
    fn write_all_at(&mut self, piece: &[u8], position: u64) -> io::Result<()> {
        self.writes += 1;
        if self.fails_at_write == Some(self.writes) {
            return Err(io::Error::new(io::ErrorKind::StorageFull, TARGET_IS_FULL));
        }
        let start = usize::try_from(position).expect("a position in memory");
        let end = start + piece.len();
        if end > self.held.len() {
            self.held.resize(end, 0);
        }
        self.held[start..end].copy_from_slice(piece);
        Ok(())
    }

    fn truncate(&mut self, length: u64) -> io::Result<()> {
        self.held
            .truncate(usize::try_from(length).expect("a length in memory"));
        Ok(())
    }

    fn read_at(&mut self, buffer: &mut [u8], position: u64) -> io::Result<usize> {
        let start = usize::try_from(position)
            .expect("a position in memory")
            .min(self.held.len());
        let left = &self.held[start..];
        let count = left.len().min(buffer.len());
        buffer[..count].copy_from_slice(&left[..count]);
        Ok(count)
    }
}

// ---------------------------------------------------------------------------
// The shared vectors
// ---------------------------------------------------------------------------

fn vectors() -> Value {
    read_fixture_json(
        &std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/verifier/download.json"),
    )
}

fn list<'v>(value: &'v Value, key: &str) -> &'v [Value] {
    value
        .get(key)
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default()
}

fn texts(value: &Value) -> Vec<String> {
    value
        .as_array()
        .expect("a list of texts")
        .iter()
        .map(|entry| entry.as_str().expect("text").to_string())
        .collect()
}

fn text_at(value: &Value, key: &str) -> Option<String> {
    value.get(key).and_then(Value::as_str).map(str::to_string)
}

/// Bytes as the file writes them: text, or one text many times.
fn bytes_of(part: &Value) -> Vec<u8> {
    match part.as_str() {
        Some(text) => text.as_bytes().to_vec(),
        None => {
            let text = part["repeat"].as_str().expect("the text to repeat");
            let times = part["times"].as_u64().expect("a number of times");
            text.repeat(usize::try_from(times).expect("a number of times"))
                .into_bytes()
        }
    }
}

fn answer_of(exchange: &Value) -> Answer {
    Answer {
        status: exchange["status"]
            .as_u64()
            .map(|status| u16::try_from(status).expect("a status")),
        location: text_at(exchange, "location"),
        content_range: text_at(exchange, "contentRange"),
        content_length: exchange.get("contentLength").and_then(Value::as_u64),
        pieces: list(exchange, "body").iter().map(bytes_of).collect(),
        then: if exchange.get("breaksOff").is_some() {
            Then::BreaksOff
        } else if exchange.get("cancel").is_some() {
            Then::Cancels
        } else {
            Then::Ends
        },
    }
}

/// The limits of a vector. An absent limit is the default, `null` no limit.
fn limits_of(limits: Option<&Value>) -> VerifyLimits {
    let mut out = VerifyLimits::default();
    let Some(limits) = limits else {
        return out;
    };
    for (name, value) in limits.as_object().expect("limits") {
        let limit = value.as_u64().map_or(Limit::Unlimited, Limit::At);
        match name.as_str() {
            "maxFetchBytes" => out.max_fetch_bytes = Some(value.as_u64().expect("a size")),
            "maxTotalFetchBytes" => out.max_total_fetch_bytes = limit,
            "maxFetchAttempts" => out.max_fetch_attempts = limit,
            other => panic!("the replay does not know the limit {other}"),
        }
    }
    out
}

/// A result in the words of the vectors, without the messages and the audit
/// trail.
fn told(result: &DownloadResult) -> Value {
    let mut told = match &result.outcome {
        DownloadOutcome::Complete { uri, gateway } => {
            json!({ "outcome": "complete", "uri": uri, "gateway": gateway })
        }
        DownloadOutcome::RecordMismatch { uri, gateway } => {
            json!({ "outcome": "recordMismatch", "uri": uri, "gateway": gateway })
        }
        DownloadOutcome::Unavailable => json!({ "outcome": "unavailable" }),
        DownloadOutcome::Limit(limit) => json!({
            "outcome": "limit",
            "limit": match limit {
                DownloadLimit::MaxFetchBytes => "maxFetchBytes",
                DownloadLimit::Run(RunLimitKind::MaxTotalFetchBytes) => "maxTotalFetchBytes",
                DownloadLimit::Run(RunLimitKind::MaxFetchAttempts) => "maxFetchAttempts",
                DownloadLimit::Run(RunLimitKind::RunTimeoutMs) => "runTimeoutMs",
            },
        }),
    };
    told["received"] = json!(result.received);
    told["failures"] = result
        .failures
        .iter()
        .map(|failure| {
            let mut row = json!({
                "uri": failure.uri,
                "reason": match failure.reason {
                    DownloadFailureReason::Declined => "declined",
                    DownloadFailureReason::Denied => "denied",
                    DownloadFailureReason::Unreachable => "unreachable",
                    DownloadFailureReason::Refused => "refused",
                    DownloadFailureReason::TooLarge => "tooLarge",
                },
            });
            if let Some(gateway) = &failure.gateway {
                row["gateway"] = json!(gateway);
            }
            if let Some(host) = &failure.host {
                row["host"] = json!(host);
            }
            assert!(!failure.message.is_empty(), "a failure says what happened");
            row
        })
        .collect();
    told
}

const JUDGE_HAS_NO_KEY: &str = "the judge has no key";

/// One vector: the call it describes, and everything it says about its end.
fn replay(vector: &Value) {
    let input = &vector["input"];
    let ends = &vector["ends"];
    let script = Script::of(list(vector, "exchanges").iter().map(answer_of).collect());
    let mut target = Memory {
        held: input["target"].as_str().unwrap_or("").as_bytes().to_vec(),
        writes: 0,
        fails_at_write: input
            .get("targetFailsAtWrite")
            .and_then(Value::as_u64)
            .map(|write| usize::try_from(write).expect("a write")),
    };

    let hashes: Vec<(String, Vec<u8>)> = input["expected"]
        .get("hashes")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .map(|(alg, digest)| {
            let digest = cardanowall::hex::decode(digest.as_str().expect("a digest in hex"));
            (alg.clone(), digest.expect("a digest in hex"))
        })
        .collect();
    let judge = |content: &mut dyn Read, length: u64| -> Result<bool, CallbackError> {
        let judge = &input["expected"]["judge"];
        if judge.get("fails").is_some() {
            return Err(JUDGE_HAS_NO_KEY.into());
        }
        let mut whole = Vec::new();
        content.read_to_end(&mut whole)?;
        assert_eq!(whole.len() as u64, length);
        Ok(judge["accepts"].as_str().map(str::as_bytes) == Some(whole.as_slice()))
    };
    let expected = if input["expected"].get("hashes").is_some() {
        DownloadExpected::Hashes(&hashes)
    } else {
        DownloadExpected::Judge(&judge)
    };

    if input.get("cancelled").is_some() {
        script.cancelled.store(true, Ordering::SeqCst);
    }
    let cancel = || script.is_cancelled();
    let progress = RefCell::new(Vec::new());
    let on_progress = |step: DownloadProgress<'_>| {
        progress
            .borrow_mut()
            .push((step.received, step.total, step.gateway.to_string()));
    };
    let options = DownloadContentOptions {
        resume_from: input["resumeFrom"].as_u64().unwrap_or(0),
        arweave_gateway_chain: Some(texts(&input["arweaveGatewayChain"])),
        ipfs_gateway_chain: input.get("ipfsGatewayChain").map(texts),
        deny_hosts: input.get("denyHosts").map(texts),
        limits: limits_of(input.get("limits")),
        on_progress: Some(&on_progress),
        cancel: Some(&cancel),
        fetch_outbound: Some(&script),
    };
    let outcome = download_content(&texts(&input["uris"]), expected, &mut target, &options);

    match (ends.get("error").and_then(Value::as_str), outcome) {
        (None, Ok(result)) => {
            let mut stated = ends.clone();
            let stated_fields = stated.as_object_mut().expect("an end");
            stated_fields.remove("target");
            stated_fields.remove("progress");
            assert_eq!(told(&result), stated);
            // Every request that was made has its row, in order. A gateway
            // that was refused before a request has one too.
            let requested: Vec<&str> = list(vector, "exchanges")
                .iter()
                .filter_map(|exchange| exchange["url"].as_str())
                .collect();
            let rows: Vec<&str> = result
                .audit_trail
                .iter()
                .map(|row| row.url.as_str())
                .filter(|url| requested.contains(url))
                .take(requested.len())
                .collect();
            assert_eq!(rows, requested, "the rows of the audit trail");
        }
        (Some("input"), Err(DownloadError::Input(error))) => {
            // The vectors name an argument as TypeScript spells it.
            let field = ends["field"].as_str().expect("a field");
            assert_eq!(error.field, field.replace("resumeFrom", "resume_from"));
        }
        (Some("target"), Err(DownloadError::Target(error))) => {
            // The error of the target, as the target made it.
            assert_eq!(error.kind(), io::ErrorKind::StorageFull);
            assert_eq!(error.to_string(), TARGET_IS_FULL);
        }
        (Some("judge"), Err(DownloadError::Judge(error))) => {
            assert_eq!(error.to_string(), JUDGE_HAS_NO_KEY);
        }
        (Some("cancel"), Err(DownloadError::Cancelled)) => {}
        (stated, outcome) => panic!("the call ended with {outcome:?}, the vector says {stated:?}"),
    }

    let stated_requests: Vec<(String, Option<String>)> = list(vector, "exchanges")
        .iter()
        .map(|exchange| {
            let url = exchange["url"].as_str().expect("an address").to_string();
            (url, text_at(exchange, "range"))
        })
        .collect();
    assert_eq!(script.requests(), stated_requests, "the requests");

    let stated_target = match ends["target"].as_array() {
        Some(parts) => parts.iter().flat_map(bytes_of).collect(),
        None => bytes_of(&ends["target"]),
    };
    // Too long to print: compared as a whole.
    assert!(
        target.held == stated_target,
        "the target holds {} bytes, the vector says {}",
        target.held.len(),
        stated_target.len()
    );

    let stated_progress: Vec<(u64, Option<u64>, String)> = list(ends, "progress")
        .iter()
        .map(|step| {
            (
                step["received"].as_u64().expect("received"),
                step.get("total").and_then(Value::as_u64),
                step["gateway"].as_str().expect("a gateway").to_string(),
            )
        })
        .collect();
    assert_eq!(progress.into_inner(), stated_progress, "the progress");
}

#[test]
fn every_download_vector_ends_as_it_says() {
    let file = vectors();
    let cases = list(&file, "vectors");
    assert!(cases.len() >= 74, "the vectors are all there");
    // Every vector is replayed, so that one run names all that fail.
    let failed: Vec<&str> = cases
        .iter()
        .filter_map(|vector| {
            let name = vector["name"].as_str().expect("a name");
            catch_unwind(AssertUnwindSafe(|| replay(vector))).err()?;
            eprintln!("the panic above is of the vector {name}");
            Some(name)
        })
        .collect();
    assert!(
        failed.is_empty(),
        "vectors that ended otherwise: {failed:#?}"
    );
}

#[test]
fn the_content_range_of_an_answer_is_read_as_the_vectors_say() {
    let file = vectors();
    let cases = list(&file, "contentRanges");
    assert!(cases.len() >= 19, "the cases are all there");
    for case in cases {
        let header = case["header"].as_str().expect("a header");
        let stated = case["range"].as_object().map(|range| ContentRange {
            start: range["start"].as_u64().expect("start"),
            end: range["end"].as_u64().expect("end"),
            total: range["total"].as_u64(),
        });
        assert_eq!(parse_content_range(Some(header)), stated, "{header:?}");
    }
    assert_eq!(parse_content_range(None), None);
    let cases = list(&file, "unsatisfiedRanges");
    assert!(cases.len() >= 17, "the cases are all there");
    for case in cases {
        let header = case["header"].as_str().expect("a header");
        let size = case["size"].as_u64();
        assert_eq!(parse_unsatisfied_range(Some(header)), size, "{header:?}");
    }
    assert_eq!(parse_unsatisfied_range(None), None);
}

// ---------------------------------------------------------------------------
// Beyond the vectors
// ---------------------------------------------------------------------------

const CONTENT: &[u8] = b"alpha beta gamma delta";

/// The `hashes` of an item: algorithm names and digests.
type Hashes = [(String, Vec<u8>)];

fn hashes_of(content: &[u8]) -> Vec<(String, Vec<u8>)> {
    vec![
        ("sha2-256".to_string(), sha256(content).to_vec()),
        ("blake2b-256".to_string(), blake2b256(content).to_vec()),
    ]
}

/// The address the one gateway of these tests serves the content at.
fn at_gateway() -> String {
    format!("{GATEWAY}/{}", txid('a'))
}

/// Options for one `ar://` URI at [`GATEWAY`], answered by `script`.
fn asking(script: &Script) -> DownloadContentOptions<'_> {
    DownloadContentOptions {
        arweave_gateway_chain: Some(vec![GATEWAY.to_string()]),
        fetch_outbound: Some(script),
        ..DownloadContentOptions::default()
    }
}

#[test]
fn an_argument_that_cannot_be_used_is_refused_before_anything_else_happens() {
    let good = hashes_of(CONTENT);
    let short = vec![("blake2b-256".to_string(), vec![0xab; 31])];
    let unknown = vec![("md5".to_string(), vec![0xab; 16])];
    type Adjust = fn(&mut DownloadContentOptions<'_>);
    let cases: [(&str, &Hashes, Adjust); 7] = [
        ("resume_from", good.as_slice(), |options| {
            options.resume_from = 11;
            options.limits.max_fetch_bytes = Some(10);
        }),
        ("expected.hashes.blake2b-256", short.as_slice(), |_| {}),
        ("expected.hashes", unknown.as_slice(), |_| {}),
        ("expected.hashes", &[], |_| {}),
        ("arweave_gateway_chain[0]", good.as_slice(), |options| {
            options.arweave_gateway_chain = Some(vec!["gw.example".to_string()]);
        }),
        ("ipfs_gateway_chain[0]", good.as_slice(), |options| {
            options.ipfs_gateway_chain = Some(vec!["ftp://ipfs.example".to_string()]);
        }),
        ("limits.max_fetch_bytes", good.as_slice(), |options| {
            options.limits.max_fetch_bytes = Some(0);
        }),
    ];
    for (field, hashes, adjust) in cases {
        let script = Script::of(vec![Answer::whole(CONTENT)]);
        let mut target = Memory::holding(b"what the target held");
        let mut options = asking(&script);
        adjust(&mut options);
        let outcome = download_content(
            &[ar('a')],
            DownloadExpected::Hashes(hashes),
            &mut target,
            &options,
        );
        match outcome {
            Err(DownloadError::Input(error)) => assert_eq!(error.field, field),
            other => panic!("{field}: the call ended with {other:?}"),
        }
        assert!(script.asked().is_empty(), "{field}: a request was made");
        assert_eq!(target.held, b"what the target held", "{field}");
    }
}

#[test]
fn the_gateways_of_the_verifier_are_asked_when_none_are_named() {
    let script = Script::of(vec![Answer::whole(CONTENT)]);
    let hashes = hashes_of(CONTENT);
    let mut target = Memory::default();
    let options = DownloadContentOptions {
        fetch_outbound: Some(&script),
        ..DownloadContentOptions::default()
    };
    let result = download_content(
        &[ar('a')],
        DownloadExpected::Hashes(&hashes),
        &mut target,
        &options,
    )
    .expect("a result");
    assert_eq!(
        result.outcome,
        DownloadOutcome::Complete {
            uri: ar('a'),
            gateway: ARWEAVE_GATEWAY_DEFAULTS[0].to_string(),
        }
    );
    let first = format!("{}/{}", ARWEAVE_GATEWAY_DEFAULTS[0], txid('a'));
    assert_eq!(script.requests(), [(first, None)]);
}

#[test]
fn a_body_that_goes_silent_is_continued_like_one_that_broke_off() {
    let script = Script::of(vec![
        Answer {
            then: Then::GoesSilent,
            ..Answer::whole(&CONTENT[..6])
        },
        Answer::range("bytes 6-21/22", &CONTENT[6..]),
    ]);
    let hashes = hashes_of(CONTENT);
    let mut target = Memory::default();
    let result = download_content(
        &[ar('a')],
        DownloadExpected::Hashes(&hashes),
        &mut target,
        &asking(&script),
    )
    .expect("a result");
    assert!(matches!(result.outcome, DownloadOutcome::Complete { .. }));
    assert_eq!(
        script.requests(),
        [
            (at_gateway(), None),
            (at_gateway(), Some("bytes=6-".to_string())),
        ]
    );
    assert_eq!(target.held, CONTENT);
}

#[test]
fn a_request_for_a_range_asks_for_the_bytes_as_they_are_stored() {
    let script = Script::of(vec![
        Answer {
            then: Then::BreaksOff,
            ..Answer::whole(&CONTENT[..6])
        },
        Answer::range("bytes 6-21/22", &CONTENT[6..]),
    ]);
    let hashes = hashes_of(CONTENT);
    let result = download_content(
        &[ar('a')],
        DownloadExpected::Hashes(&hashes),
        &mut Memory::default(),
        &asking(&script),
    )
    .expect("a result");
    assert!(matches!(result.outcome, DownloadOutcome::Complete { .. }));
    // An encoding chosen by the gateway would make the offsets of the
    // answer those of the encoded bytes.
    let encodings: Vec<Option<String>> = script
        .asked()
        .into_iter()
        .map(|asked| asked.accept_encoding)
        .collect();
    assert_eq!(encodings, [None, Some("identity".to_string())]);
}

#[test]
fn the_judge_reads_the_content_from_the_target_with_its_length() {
    let script = Script::of(vec![Answer::whole(CONTENT)]);
    let seen = RefCell::new(Vec::new());
    let judge = |content: &mut dyn Read, length: u64| -> Result<bool, CallbackError> {
        // In reads smaller than the content, and once more at its end.
        let mut whole = Vec::new();
        let mut room = [0u8; 5];
        loop {
            let read = content.read(&mut room)?;
            if read == 0 {
                break;
            }
            whole.extend_from_slice(&room[..read]);
        }
        assert_eq!(content.read(&mut room)?, 0);
        seen.borrow_mut().push((whole, length));
        Ok(true)
    };
    let result = download_content(
        &[ar('a')],
        DownloadExpected::Judge(&judge),
        &mut Memory::default(),
        &asking(&script),
    )
    .expect("a result");
    assert!(matches!(result.outcome, DownloadOutcome::Complete { .. }));
    assert_eq!(result.received, 22);
    assert_eq!(seen.into_inner(), [(CONTENT.to_vec(), 22)]);
}

/// A target that takes what it is given and hands back what `read` says.
struct Unreadable<F: FnMut() -> io::Result<usize>> {
    memory: Memory,
    read: F,
}

impl<F: FnMut() -> io::Result<usize>> DownloadTarget for Unreadable<F> {
    fn write_all_at(&mut self, piece: &[u8], position: u64) -> io::Result<()> {
        self.memory.write_all_at(piece, position)
    }

    fn truncate(&mut self, length: u64) -> io::Result<()> {
        self.memory.truncate(length)
    }

    fn read_at(&mut self, _: &mut [u8], _: u64) -> io::Result<usize> {
        (self.read)()
    }
}

/// Reads the content to its end and accepts it, whatever the reading came to.
fn accepts_unread(content: &mut dyn Read, _: u64) -> Result<bool, CallbackError> {
    let _ = io::copy(content, &mut io::sink());
    Ok(true)
}

/// Reads the content to its end and fails when the reading fails.
fn reads_all(content: &mut dyn Read, _: u64) -> Result<bool, CallbackError> {
    io::copy(content, &mut io::sink())?;
    Ok(true)
}

#[test]
fn a_target_that_does_not_hand_back_what_was_written_to_it_is_an_error_whatever_the_judge_says() {
    type Judge = fn(&mut dyn Read, u64) -> Result<bool, CallbackError>;
    for judge in [accepts_unread as Judge, reads_all as Judge] {
        let script = Script::of(vec![Answer::whole(CONTENT)]);
        let mut forgetful = Unreadable {
            memory: Memory::default(),
            read: || Ok(0),
        };
        let outcome = download_content(
            &[ar('a')],
            DownloadExpected::Judge(&judge),
            &mut forgetful,
            &asking(&script),
        );
        match outcome {
            Err(DownloadError::Input(error)) => assert_eq!(error.field, "target"),
            other => panic!("the call ended with {other:?}"),
        }

        let script = Script::of(vec![Answer::whole(CONTENT)]);
        let mut broken = Unreadable {
            memory: Memory::default(),
            read: || Err(io::Error::new(io::ErrorKind::PermissionDenied, "locked")),
        };
        let outcome = download_content(
            &[ar('a')],
            DownloadExpected::Judge(&judge),
            &mut broken,
            &asking(&script),
        );
        match outcome {
            Err(DownloadError::Target(error)) => {
                assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
                assert_eq!(error.to_string(), "locked");
            }
            other => panic!("the call ended with {other:?}"),
        }
        // The content the judge could not read stays where it is.
        assert_eq!(broken.memory.held, CONTENT);
    }
}

#[test]
fn a_call_that_is_cancelled_while_the_judge_decides_has_no_outcome() {
    for judge_fails in [false, true] {
        let script = Script::of(vec![Answer::whole(CONTENT), Answer::whole(CONTENT)]);
        let judge = |_: &mut dyn Read, _: u64| -> Result<bool, CallbackError> {
            script.cancelled.store(true, Ordering::SeqCst);
            if judge_fails {
                return Err("the judge was interrupted".into());
            }
            Ok(false)
        };
        let cancel = || script.is_cancelled();
        let mut options = asking(&script);
        options.arweave_gateway_chain = Some(vec![
            GATEWAY.to_string(),
            "https://other.example".to_string(),
        ]);
        options.cancel = Some(&cancel);
        let outcome = download_content(
            &[ar('a')],
            DownloadExpected::Judge(&judge),
            &mut Memory::default(),
            &options,
        );
        assert!(
            matches!(outcome, Err(DownloadError::Cancelled)),
            "the call ended with {outcome:?}"
        );
        assert_eq!(script.asked().len(), 1, "nothing is asked after the cancel");
    }
}

#[test]
fn every_request_has_its_row_in_the_audit_trail_also_the_one_that_was_refused() {
    let script = Script::of(vec![
        Answer {
            then: Then::BreaksOff,
            ..Answer::whole(&CONTENT[..6])
        },
        Answer::range("bytes 6-21/22", &CONTENT[6..]),
    ]);
    let hashes = hashes_of(CONTENT);
    let mut options = asking(&script);
    options.arweave_gateway_chain = Some(vec![
        "https://denied.example".to_string(),
        GATEWAY.to_string(),
    ]);
    options.deny_hosts = Some(vec!["denied.example".to_string()]);
    let result = download_content(
        &[ar('a')],
        DownloadExpected::Hashes(&hashes),
        &mut Memory::default(),
        &options,
    )
    .expect("a result");
    assert!(matches!(result.outcome, DownloadOutcome::Complete { .. }));
    let rows: Vec<(&str, Option<u16>, u64, HttpPurpose)> = result
        .audit_trail
        .iter()
        .map(|row| (row.url.as_str(), row.status, row.bytes, row.purpose))
        .collect();
    let denied = format!("https://denied.example/{}", txid('a'));
    assert_eq!(
        rows,
        [
            (denied.as_str(), None, 0, HttpPurpose::Arweave),
            (at_gateway().as_str(), None, 6, HttpPurpose::Arweave),
            (at_gateway().as_str(), Some(206), 16, HttpPurpose::Arweave),
        ]
    );
    // The denied gateway is named, with its host, and was never contacted.
    let named: Vec<(DownloadFailureReason, Option<&str>)> = result
        .failures
        .iter()
        .map(|failure| (failure.reason, failure.host.as_deref()))
        .collect();
    assert_eq!(
        named,
        [(DownloadFailureReason::Denied, Some("denied.example"))]
    );
    assert_eq!(script.asked().len(), 2);
}

// ---------------------------------------------------------------------------
// A real connection and a real file
// ---------------------------------------------------------------------------

#[cfg(feature = "client")]
mod over_a_real_connection {
    use std::fs::{File, OpenOptions};
    use std::io::{Read, Write};
    use std::net::{Ipv4Addr, TcpListener, TcpStream};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread;

    use cardanowall::verifier::{
        download_content, DownloadContentOptions, DownloadExpected, DownloadOutcome,
    };

    use super::common::chain::ar;
    use super::hashes_of;

    /// 300 000 bytes with no period a wrong offset could hide in.
    fn content() -> Vec<u8> {
        (0..300_000usize)
            .map(|i| ((i * 31 + (i >> 8)) & 0xff) as u8)
            .collect()
    }

    /// A file of this test run that is removed when the test ends.
    struct Scratch {
        path: PathBuf,
    }

    impl Scratch {
        fn new(name: &str) -> Self {
            let file = format!("cardanowall-download-{}-{name}.bin", std::process::id());
            Self {
                path: std::env::temp_dir().join(file),
            }
        }

        fn open(&self) -> File {
            OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(true)
                .open(&self.path)
                .expect("a file to download into")
        }

        fn bytes(&self) -> Vec<u8> {
            std::fs::read(&self.path).expect("the downloaded file")
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
        }
    }

    /// The headers of one request that matter here.
    #[derive(Debug, Clone, PartialEq, Eq)]
    struct Seen {
        range: Option<String>,
        accept_encoding: Option<String>,
    }

    /// The head of the request on `stream`, read to its end.
    fn head_of(stream: &mut TcpStream) -> Option<String> {
        let mut head = Vec::new();
        let mut room = [0u8; 4096];
        while !head.windows(4).any(|window| window == b"\r\n\r\n") {
            let read = stream.read(&mut room).ok()?;
            if read == 0 {
                return None;
            }
            head.extend_from_slice(&room[..read]);
        }
        Some(String::from_utf8_lossy(&head).into_owned())
    }

    fn header(head: &str, name: &str) -> Option<String> {
        head.lines().find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.eq_ignore_ascii_case(name)
                .then(|| value.trim().to_string())
        })
    }

    /// A gateway on this machine that drops the connection in the middle of
    /// its first answer and serves ranges afterwards, unless `ranges_fail`
    /// says otherwise.
    struct FlakyGateway {
        url: String,
        seen: Arc<Mutex<Vec<Seen>>>,
        ranges_fail: Arc<AtomicBool>,
    }

    impl FlakyGateway {
        fn start(content: Vec<u8>, ranges_fail: bool) -> Self {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port");
            let url = format!("http://{}", listener.local_addr().expect("an address"));
            let seen = Arc::new(Mutex::new(Vec::new()));
            let ranges_fail = Arc::new(AtomicBool::new(ranges_fail));
            let gateway = Self {
                url,
                seen: Arc::clone(&seen),
                ranges_fail: Arc::clone(&ranges_fail),
            };
            thread::spawn(move || {
                for stream in listener.incoming() {
                    let Ok(mut stream) = stream else { break };
                    let Some(head) = head_of(&mut stream) else {
                        continue;
                    };
                    let asked = Seen {
                        range: header(&head, "range"),
                        accept_encoding: header(&head, "accept-encoding"),
                    };
                    seen.lock().expect("lock").push(asked.clone());
                    let answer = match asked.range.as_deref().map(offset_of) {
                        None => {
                            // The whole length is announced, a third of it
                            // is sent, and the connection goes.
                            let mut answer = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                content.len()
                            )
                            .into_bytes();
                            answer.extend_from_slice(&content[..100_000]);
                            answer
                        }
                        Some(_) if ranges_fail.load(Ordering::SeqCst) => {
                            b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()
                        }
                        Some(from) => {
                            let mut answer = format!(
                                "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {from}-{}/{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                content.len() - 1,
                                content.len(),
                                content.len() - from
                            )
                            .into_bytes();
                            answer.extend_from_slice(&content[from..]);
                            answer
                        }
                    };
                    let _ = stream.write_all(&answer).and_then(|()| stream.flush());
                }
            });
            gateway
        }

        fn seen(&self) -> Vec<Seen> {
            self.seen.lock().expect("lock").clone()
        }
    }

    /// The offset of `bytes=<offset>-`.
    fn offset_of(range: &str) -> usize {
        range
            .strip_prefix("bytes=")
            .and_then(|rest| rest.strip_suffix('-'))
            .and_then(|offset| offset.parse().ok())
            .unwrap_or_else(|| panic!("a range from an offset on, not {range:?}"))
    }

    #[test]
    fn a_dropped_connection_is_continued_with_a_range_request_and_the_file_is_written_once_in_order(
    ) {
        let content = content();
        let gateway = FlakyGateway::start(content.clone(), false);
        let scratch = Scratch::new("continued");
        let mut file = scratch.open();
        let hashes = hashes_of(&content);
        let options = DownloadContentOptions {
            arweave_gateway_chain: Some(vec![gateway.url.clone()]),
            ..DownloadContentOptions::default()
        };
        let result = download_content(
            &[ar('a')],
            DownloadExpected::Hashes(&hashes),
            &mut file,
            &options,
        )
        .expect("a result");
        drop(file);

        assert_eq!(
            result.outcome,
            DownloadOutcome::Complete {
                uri: ar('a'),
                gateway: gateway.url.clone(),
            }
        );
        assert_eq!(result.received, content.len() as u64);
        assert!(scratch.bytes() == content, "the file is the content");
        let seen = gateway.seen();
        assert_eq!(seen.len(), 2, "{seen:?}");
        assert_eq!(seen[0].range, None);
        let resumed_at = offset_of(seen[1].range.as_deref().expect("a range"));
        assert!(
            (1..=100_000).contains(&resumed_at),
            "resumed at {resumed_at}"
        );
        assert_eq!(seen[1].accept_encoding.as_deref(), Some("identity"));
    }

    #[test]
    fn a_later_call_goes_on_from_the_bytes_an_earlier_one_left_in_the_file() {
        let content = content();
        let gateway = FlakyGateway::start(content.clone(), true);
        let scratch = Scratch::new("resumed");
        let mut file = scratch.open();
        let hashes = hashes_of(&content);
        let mut options = DownloadContentOptions {
            arweave_gateway_chain: Some(vec![gateway.url.clone()]),
            ..DownloadContentOptions::default()
        };

        let first = download_content(
            &[ar('a')],
            DownloadExpected::Hashes(&hashes),
            &mut file,
            &options,
        )
        .expect("a result");
        assert_eq!(first.outcome, DownloadOutcome::Unavailable);
        assert!(first.received > 0);
        assert_eq!(
            file.metadata().expect("the file").len(),
            first.received,
            "the file holds what was received"
        );

        gateway.ranges_fail.store(false, Ordering::SeqCst);
        options.resume_from = first.received;
        let second = download_content(
            &[ar('a')],
            DownloadExpected::Hashes(&hashes),
            &mut file,
            &options,
        )
        .expect("a result");
        drop(file);
        assert!(matches!(second.outcome, DownloadOutcome::Complete { .. }));
        assert!(scratch.bytes() == content, "the file is the content");
        // The later call asked for the rest only.
        let last = gateway.seen().pop().expect("a request");
        assert_eq!(last.range, Some(format!("bytes={}-", first.received)));
    }
}
