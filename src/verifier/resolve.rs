//! Resolving a transaction: an ordered chain of explorers (Koios-compatible
//! endpoints, then Blockfrost when a project id is given), with the bytes of
//! every answer bound to the requested hash before anything is read out of
//! them.
//!
//! The raw transaction is fetched, never an explorer's JSON rendering of its
//! metadata: a rendering loses the exact bytes a signature was made over.
//!
//! What the binding establishes is certain: these bytes are the transaction.
//! What it cannot establish is stated by the explorer: that the transaction
//! is in a block, at which height, slot and time. Those chain facts are
//! checked for shape and against the transaction itself, and `min_explorers`
//! lets a caller require that several explorers agree on them.
//!
//! When nobody serves, the outcome follows the strongest evidence seen:
//!
//! - `TX_INTEGRITY_MISMATCH`: an explorer served bytes of another
//!   transaction;
//! - `TX_NOT_FOUND`: an explorer answered that it knows no such transaction;
//! - `PROVIDER_UNAVAILABLE`: no explorer gave a usable answer.
//!
//! One explorer's "not found" is not the chain's, so the others are still
//! asked.

use serde_json::Value;

use crate::poe_standard::{quote_for_message, ErrorCode};
use crate::verifier::cbor_walker::{bind_transaction_bytes, BoundTransaction, TxSlices};
use crate::verifier::fetch::{
    collect_body, default_transport, denied_host_of, wrap_fetch_outbound, Egress, EgressOptions,
    EgressRequest, FetchTransport, HttpCallRecord, HttpMethod, HttpPurpose, OutboundError,
    VerifyLimits, EXPLORER_ANSWER_MAX_BYTES,
};
use crate::verifier::input::{
    check_explorers, check_limits, check_tx_hash, Explorer, ExplorerSettings, MAX_BLOCK_TIME,
    MAX_SAFE_INTEGER,
};
use crate::verifier::tx_body::{
    is_on_network, network_of_tx_body, other_network_message, slot_is_within_validity_interval,
};
use crate::verifier::types::{CardanoNetwork, ChainFactSource, ExplorerProvider, VerifyRunError};

/// What [`resolve_cardano_tx`] takes.
pub struct ResolveCardanoTxInput<'a> {
    /// 64 hexadecimal characters, in either case.
    pub tx_hash: String,
    /// The network the transaction is looked for on.
    pub cardano_network: CardanoNetwork,
    /// Koios-compatible base addresses, asked in order. Absent means the
    /// public Koios endpoint of the network.
    pub cardano_gateway_chain: Option<Vec<String>>,
    /// Adds the Blockfrost endpoint of the network after the Koios chain.
    pub blockfrost_project_id: Option<String>,
    /// How many explorers must serve the transaction and agree on its block
    /// time and slot. They are asked in order until that many agree.
    /// Defaults to 1.
    pub min_explorers: Option<u32>,
    /// How long the resolution waits (see [`VerifyLimits`]).
    pub limits: VerifyLimits,
    /// Hosts that are never contacted.
    pub deny_hosts: Option<Vec<String>>,
    /// Asked whether the caller gave the resolution up.
    pub cancel: Option<&'a dyn Fn() -> bool>,
    /// The transport every request goes through. Absent means the production
    /// transport (with the `client` feature).
    pub fetch_outbound: Option<&'a dyn FetchTransport>,
}

impl ResolveCardanoTxInput<'_> {
    /// A transaction hash, looked for on mainnet at the default explorer.
    #[must_use]
    pub fn new(tx_hash: impl Into<String>) -> Self {
        Self {
            tx_hash: tx_hash.into(),
            cardano_network: CardanoNetwork::Mainnet,
            cardano_gateway_chain: None,
            blockfrost_project_id: None,
            min_explorers: None,
            limits: VerifyLimits::default(),
            deny_hosts: None,
            cancel: None,
            fetch_outbound: None,
        }
    }
}

/// A transaction that is bound to its hash, with the chain facts the
/// explorers stated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedTx {
    /// Lower case.
    pub tx_hash: String,
    /// The network the run asked about. A transaction whose own body names
    /// another one is not resolved; a body that names none does not confirm
    /// it.
    pub network: CardanoNetwork,
    /// The raw transaction, bound to `tx_hash`.
    pub tx_cbor: Vec<u8>,
    /// Its body, witness set and auxiliary data, byte for byte.
    pub slices: TxSlices,
    /// Depth in blocks, the smallest that the explorers which agree state:
    /// depth 1 is the tip block.
    pub confirmation_depth: u64,
    /// POSIX seconds UTC.
    pub block_time: u64,
    /// The slot of the including block.
    pub block_slot: u64,
    /// Every explorer that served the chain facts, in the order asked. One
    /// whose block differs from `block_time` and `block_slot` was outvoted.
    pub sources: Vec<ChainFactSource>,
}

/// Why no transaction was resolved.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{}: {message}", code.code())]
pub struct ResolveFailure {
    /// `TX_NOT_FOUND`, `PROVIDER_UNAVAILABLE`, `TX_INTEGRITY_MISMATCH`, or
    /// `SERVICE_INDEPENDENCE_VIOLATION` when an explorer of the run is on
    /// the deny list.
    pub code: ErrorCode,
    /// What happened, for a person.
    pub message: String,
}

/// What a resolution came to, with one row per request it made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolveOutcome {
    /// The transaction, or why there is none.
    pub result: Result<ResolvedTx, ResolveFailure>,
    /// Every request, in the order they were made, whatever its outcome.
    pub audit_trail: Vec<HttpCallRecord>,
}

/// Fetch a transaction from the configured explorers, bind its bytes to the
/// hash, and read its chain facts.
///
/// # Errors
///
/// [`VerifyRunError::Input`] for an argument that cannot be worked with, and
/// [`VerifyRunError::Cancelled`] when the caller gave the resolution up.
/// Every other outcome is returned.
pub fn resolve_cardano_tx(
    input: &ResolveCardanoTxInput<'_>,
) -> Result<ResolveOutcome, VerifyRunError> {
    let tx_hash = check_tx_hash(&input.tx_hash)?;
    let settings = check_explorers(
        input.cardano_network,
        input.cardano_gateway_chain.as_deref(),
        input.blockfrost_project_id.as_deref(),
        input.min_explorers,
    )?;
    check_limits(&input.limits)?;

    let default;
    let transport: &dyn FetchTransport = match input.fetch_outbound {
        Some(transport) => transport,
        None => {
            default = default_transport();
            &default
        }
    };
    let egress = wrap_fetch_outbound(
        transport,
        EgressOptions {
            deny_hosts: input.deny_hosts.as_deref().unwrap_or_default(),
            limits: input.limits,
            cancel: input.cancel,
        },
    );
    let result = resolve_through_egress(&tx_hash, &settings, &egress)?;
    // A resolution that was given up has no outcome, whatever it had come to.
    if egress.is_cancelled() {
        return Err(VerifyRunError::Cancelled);
    }
    Ok(ResolveOutcome {
        result,
        audit_trail: egress.into_audit_trail(),
    })
}

/// What one explorer came to.
enum Attempt {
    Served(Box<Served>),
    NotFound(String),
    IntegrityMismatch(String),
    Unusable(String),
}

struct Served {
    tx_cbor: Vec<u8>,
    slices: TxSlices,
    url: String,
    provider: ExplorerProvider,
    confirmation_depth: u64,
    block_time: u64,
    block_slot: u64,
}

impl Served {
    fn names_the_block_of(&self, other: &Served) -> bool {
        self.block_time == other.block_time && self.block_slot == other.block_slot
    }

    fn source(&self) -> ChainFactSource {
        ChainFactSource::Explorer {
            provider: self.provider,
            url: self.url.clone(),
            confirmation_depth: self.confirmation_depth,
            block_time: self.block_time,
            block_slot: self.block_slot,
        }
    }
}

/// Why an explorer is passed over.
enum Passed {
    /// An answer that is not complete and consistent.
    Unusable(String),
    /// The request itself failed.
    Outbound(OutboundError),
}

impl From<OutboundError> for Passed {
    fn from(error: OutboundError) -> Self {
        Passed::Outbound(error)
    }
}

fn unusable<T>(message: impl Into<String>) -> Result<T, Passed> {
    Err(Passed::Unusable(message.into()))
}

fn failure(code: ErrorCode, message: String) -> Result<ResolvedTx, ResolveFailure> {
    Err(ResolveFailure { code, message })
}

/// The resolver on an egress the caller already holds, so that one run has
/// one clock and one audit trail.
///
/// # Errors
///
/// [`VerifyRunError::Cancelled`] when the caller gave the run up: that is
/// not an answer of any kind.
pub fn resolve_through_egress(
    tx_hash: &str,
    settings: &ExplorerSettings,
    egress: &Egress<'_>,
) -> Result<Result<ResolvedTx, ResolveFailure>, VerifyRunError> {
    let ExplorerSettings {
        cardano_network,
        explorers,
        min_explorers,
    } = settings;

    // A denied explorer ends the run wherever it stands in the chain: without
    // this pass it would do so only when no earlier explorer served. The call
    // is made so that the egress refuses and records it.
    let mut refusal: Option<String> = None;
    for explorer in explorers {
        if denied_host_of(&explorer.url, egress.deny_hosts()).is_none() {
            continue;
        }
        match first_request(explorer, tx_hash, egress) {
            Err(error @ OutboundError::DenyHost { .. }) => {
                refusal.get_or_insert_with(|| error.message());
            }
            Err(OutboundError::Cancelled) => return Err(VerifyRunError::Cancelled),
            // The egress holds the same list, so it refuses what this pass
            // picked.
            Err(_) | Ok(_) => {}
        }
    }
    if let Some(message) = refusal {
        return Ok(failure(ErrorCode::ServiceIndependenceViolation, message));
    }

    let mut served: Vec<Served> = Vec::new();
    // How many name the same block as the one that answered last.
    let mut agreeing = 0usize;
    let mut integrity_mismatch: Option<String> = None;
    let mut not_found: Option<String> = None;
    let mut passed_over: Vec<String> = Vec::new();
    for explorer in explorers {
        let attempt = match ask_explorer(explorer, tx_hash, *cardano_network, egress) {
            Ok(attempt) => attempt,
            Err(passed) => {
                // The caller gave up, which its own transport may be the
                // first to notice: that is not an answer of any kind.
                if egress.is_cancelled()
                    || matches!(passed, Passed::Outbound(OutboundError::Cancelled))
                {
                    return Err(VerifyRunError::Cancelled);
                }
                let why = match passed {
                    Passed::Unusable(message) => message,
                    // The time of the run is up: no later explorer can
                    // answer either.
                    Passed::Outbound(limit @ OutboundError::RunLimit { .. }) => {
                        return Ok(failure(ErrorCode::ProviderUnavailable, limit.message()));
                    }
                    Passed::Outbound(
                        error @ (OutboundError::Timeout { .. }
                        | OutboundError::Idle { .. }
                        | OutboundError::BodyTooLarge { .. }),
                    ) => error.message(),
                    // What a transport of the caller reports is text this
                    // verifier did not write.
                    Passed::Outbound(error) => format!(
                        "the request failed: {}",
                        quote_for_message(&error.message())
                    ),
                };
                Attempt::Unusable(format!("{}: {why}", explorer.url))
            }
        };
        match attempt {
            Attempt::Served(answer) => {
                agreeing = 1 + served
                    .iter()
                    .filter(|other| other.names_the_block_of(&answer))
                    .count();
                served.push(*answer);
            }
            Attempt::IntegrityMismatch(detail) => {
                integrity_mismatch.get_or_insert(detail);
            }
            Attempt::NotFound(detail) => {
                not_found.get_or_insert(detail);
            }
            Attempt::Unusable(detail) => passed_over.push(detail),
        }
        if agreeing == *min_explorers {
            break;
        }
    }

    let stated = served
        .iter()
        .map(|answer| {
            format!(
                "{} (time {}, slot {})",
                answer.url, answer.block_time, answer.block_slot
            )
        })
        .collect::<Vec<_>>()
        .join(", ");
    let Some(last) = served.last() else {
        if let Some(detail) = integrity_mismatch {
            return Ok(failure(
                ErrorCode::TxIntegrityMismatch,
                format!("no explorer served bytes that are transaction {tx_hash}: {detail}"),
            ));
        }
        if let Some(detail) = not_found {
            return Ok(failure(
                ErrorCode::TxNotFound,
                format!("no explorer knows transaction {tx_hash}: {detail}"),
            ));
        }
        return Ok(failure(
            ErrorCode::ProviderUnavailable,
            passed_over.join("; "),
        ));
    };
    if served.len() < *min_explorers {
        let silent: Vec<String> = integrity_mismatch
            .into_iter()
            .chain(not_found)
            .chain(passed_over)
            .collect();
        return Ok(failure(
            ErrorCode::ProviderUnavailable,
            format!(
                "{min_explorers} explorers must serve the transaction, {} did: {stated}; the \
                 others: {}",
                served.len(),
                silent.join("; ")
            ),
        ));
    }
    if agreeing < *min_explorers {
        return Ok(failure(
            ErrorCode::ProviderUnavailable,
            format!("the explorers disagree on the block of the transaction: {stated}"),
        ));
    }

    // Those that agree name the block of the one that answered last; the
    // bytes are those of the first of them.
    let confirmation_depth = served
        .iter()
        .filter(|answer| answer.names_the_block_of(last))
        .map(|answer| answer.confirmation_depth)
        .min()
        .unwrap_or(last.confirmation_depth);
    let (block_time, block_slot) = (last.block_time, last.block_slot);
    let sources: Vec<ChainFactSource> = served.iter().map(Served::source).collect();
    let first = served
        .into_iter()
        .find(|answer| answer.block_time == block_time && answer.block_slot == block_slot);
    let Some(first) = first else {
        // The last one names its own block, so there is always one.
        return Ok(failure(
            ErrorCode::ProviderUnavailable,
            "no explorer served the transaction".to_string(),
        ));
    };
    Ok(Ok(ResolvedTx {
        tx_hash: tx_hash.to_string(),
        network: *cardano_network,
        tx_cbor: first.tx_cbor,
        slices: first.slices,
        confirmation_depth,
        block_time,
        block_slot,
        sources,
    }))
}

/// One answer of an explorer, in memory.
struct ExplorerAnswer {
    status: u16,
    bytes: Vec<u8>,
}

/// One request to an explorer. The size of the answer is bounded before
/// anything is parsed, and only an answer of 200 has a body this resolver
/// reads.
fn ask(
    egress: &Egress<'_>,
    url: &str,
    method: HttpMethod,
    headers: &[(String, String)],
    body: Option<&str>,
) -> Result<ExplorerAnswer, OutboundError> {
    let mut request = EgressRequest::new(method, HttpPurpose::Cardano);
    request.headers = headers;
    request.body = body;
    request.max_bytes = Some(EXPLORER_ANSWER_MAX_BYTES);
    egress.ask(url, &request, |answer| {
        Ok(ExplorerAnswer {
            status: answer.status,
            bytes: if answer.status == 200 {
                collect_body(&mut answer.body)?
            } else {
                Vec::new()
            },
        })
    })
}

fn header(name: &str, value: &str) -> (String, String) {
    (name.to_string(), value.to_string())
}

fn json_headers() -> [(String, String); 2] {
    [
        header("content-type", "application/json"),
        header("accept", "application/json"),
    ]
}

fn blockfrost_headers(explorer: &Explorer) -> [(String, String); 2] {
    [
        header(
            "project_id",
            explorer.project_id.as_deref().unwrap_or_default(),
        ),
        header("accept", "application/json"),
    ]
}

/// The body of a Koios request about one transaction. The hash is 64
/// hexadecimal characters, so it stands in JSON text as it is.
fn koios_body(tx_hash: &str) -> String {
    format!("{{\"_tx_hashes\":[\"{tx_hash}\"]}}")
}

fn first_request(
    explorer: &Explorer,
    tx_hash: &str,
    egress: &Egress<'_>,
) -> Result<ExplorerAnswer, OutboundError> {
    match explorer.provider {
        ExplorerProvider::Koios => ask(
            egress,
            &format!("{}/tx_cbor", explorer.url),
            HttpMethod::Post,
            &json_headers(),
            Some(&koios_body(tx_hash)),
        ),
        ExplorerProvider::Blockfrost => ask(
            egress,
            &format!("{}/txs/{tx_hash}/cbor", explorer.url),
            HttpMethod::Get,
            &blockfrost_headers(explorer),
            None,
        ),
    }
}

/// What an explorer said about the block of the transaction, as it said it.
struct StatedFacts {
    block_time: Option<Value>,
    block_slot: Option<Value>,
    block_height: Option<Value>,
    tip_height: Option<Value>,
}

fn ask_explorer(
    explorer: &Explorer,
    tx_hash: &str,
    cardano_network: CardanoNetwork,
    egress: &Egress<'_>,
) -> Result<Attempt, Passed> {
    let at = |detail: &str| format!("{}: {detail}", explorer.url);

    // 1. The bytes.
    let cbor_answer = first_request(explorer, tx_hash, egress)?;
    let cbor_hex = match explorer.provider {
        ExplorerProvider::Koios => {
            let Value::Array(mut rows) = json_of(&cbor_answer, "tx_cbor")? else {
                return unusable("tx_cbor did not answer with a list");
            };
            if rows.is_empty() {
                return Ok(Attempt::NotFound(at("knows no such transaction")));
            }
            object_of(rows.swap_remove(0), "tx_cbor")?.remove("cbor")
        }
        ExplorerProvider::Blockfrost => {
            if cbor_answer.status == 404 {
                return Ok(Attempt::NotFound(at("knows no such transaction")));
            }
            object_of(
                json_of(&cbor_answer, "the transaction bytes")?,
                "the transaction bytes",
            )?
            .remove("cbor")
        }
    };
    let tx_cbor = bytes_of_hex(cbor_hex.as_ref())?;

    // 2. They are bound to the hash before anything else is asked or read.
    let slices = match bind_transaction_bytes(tx_hash, &tx_cbor) {
        BoundTransaction::Bound(slices) => slices,
        BoundTransaction::Unreadable(message) => return unusable(message),
        BoundTransaction::Mismatch(message) => {
            return Ok(Attempt::IntegrityMismatch(at(&message)));
        }
    };

    // 3. A transaction of another network is not the one this run looks for.
    if let Some(body_network) = network_of_tx_body(&slices.tx_body) {
        if !is_on_network(Some(body_network), cardano_network) {
            return Ok(Attempt::NotFound(at(&other_network_message(
                body_network,
                cardano_network,
            ))));
        }
    }

    // 4. The chain facts. Every request is made before a value is judged. Depth
    // is counted from the two heights: a number of confirmations that an
    // explorer states itself is not read, because explorers do not count it
    // alike.
    let stated = match explorer.provider {
        ExplorerProvider::Koios => koios_facts(explorer, tx_hash, egress)?,
        ExplorerProvider::Blockfrost => blockfrost_facts(explorer, tx_hash, egress)?,
    };

    let tip = natural_number(stated.tip_height.as_ref(), "the tip height")?;
    let block = natural_number(stated.block_height.as_ref(), "the block height")?;
    // Both are at most 2^53 - 1, so the sum cannot overflow.
    let Some(confirmation_depth) = tip
        .checked_sub(block)
        .and_then(|above| above.checked_add(1))
    else {
        return unusable("the tip is reported below the block of the transaction");
    };
    let block_time = natural_number(stated.block_time.as_ref(), "the block time")?;
    if block_time > MAX_BLOCK_TIME {
        return unusable("the block time is past the year 9999");
    }
    let block_slot = natural_number(stated.block_slot.as_ref(), "the block slot")?;
    if !slot_is_within_validity_interval(&slices.tx_body, block_slot) {
        return unusable(format!(
            "slot {block_slot} is outside the validity interval of the transaction itself"
        ));
    }

    Ok(Attempt::Served(Box::new(Served {
        tx_cbor,
        slices,
        url: explorer.url.clone(),
        provider: explorer.provider,
        confirmation_depth,
        block_time,
        block_slot,
    })))
}

/// Whether an entry that names its transaction as `stated` is about another
/// one than `tx_hash`. An entry that names none is taken as the answer to
/// the question.
fn is_about_another(stated: Option<&Value>, tx_hash: &str) -> bool {
    match stated {
        None | Some(Value::Null) => false,
        Some(Value::String(named)) => named != tx_hash,
        Some(_) => true,
    }
}

fn koios_facts(
    explorer: &Explorer,
    tx_hash: &str,
    egress: &Egress<'_>,
) -> Result<StatedFacts, Passed> {
    let info_answer = ask(
        egress,
        &format!("{}/tx_info", explorer.url),
        HttpMethod::Post,
        &json_headers(),
        Some(&koios_body(tx_hash)),
    )?;
    let Value::Array(rows) = json_of(&info_answer, "tx_info")? else {
        return unusable("tx_info did not answer with a list");
    };
    // The bytes are bound to the hash and these facts are not, so an entry
    // that names another transaction is not one of them. Every entry has to
    // be an object, the ones behind the answer included.
    let mut info = None;
    for row in rows {
        let row = object_of(row, "tx_info")?;
        if info.is_none() && !is_about_another(row.get("tx_hash"), tx_hash) {
            info = Some(row);
        }
    }
    let Some(mut info) = info else {
        return unusable("tx_info has no entry for a transaction whose bytes were served");
    };
    let tip_answer = ask(
        egress,
        &format!("{}/tip", explorer.url),
        HttpMethod::Get,
        &[header("accept", "application/json")],
        None,
    )?;
    let first_tip = match json_of(&tip_answer, "tip")? {
        Value::Array(mut tip_rows) if !tip_rows.is_empty() => tip_rows.swap_remove(0),
        _ => return unusable("tip has no entry"),
    };
    Ok(StatedFacts {
        block_time: info.remove("tx_timestamp"),
        block_slot: info.remove("absolute_slot"),
        block_height: info.remove("block_height"),
        tip_height: object_of(first_tip, "tip")?.remove("block_height"),
    })
}

fn blockfrost_facts(
    explorer: &Explorer,
    tx_hash: &str,
    egress: &Egress<'_>,
) -> Result<StatedFacts, Passed> {
    let headers = blockfrost_headers(explorer);
    let tx_answer = ask(
        egress,
        &format!("{}/txs/{tx_hash}", explorer.url),
        HttpMethod::Get,
        &headers,
        None,
    )?;
    let mut tx = object_of(json_of(&tx_answer, "the transaction")?, "the transaction")?;
    if is_about_another(tx.get("hash"), tx_hash) {
        return unusable("it describes another transaction");
    }
    let tip_answer = ask(
        egress,
        &format!("{}/blocks/latest", explorer.url),
        HttpMethod::Get,
        &headers,
        None,
    )?;
    let mut tip = object_of(
        json_of(&tip_answer, "the latest block")?,
        "the latest block",
    )?;
    Ok(StatedFacts {
        block_time: tx.remove("block_time"),
        block_slot: tx.remove("slot"),
        block_height: tx.remove("block_height"),
        tip_height: tip.remove("height"),
    })
}

/// The JSON value of an answer. A byte order mark before it is not part of
/// the text.
fn json_of(answer: &ExplorerAnswer, what: &str) -> Result<Value, Passed> {
    if answer.status != 200 {
        return unusable(format!("{what} answered HTTP {}", answer.status));
    }
    let text = answer
        .bytes
        .strip_prefix(b"\xEF\xBB\xBF")
        .unwrap_or(&answer.bytes);
    serde_json::from_slice(text).or_else(|_| unusable(format!("{what} did not answer with JSON")))
}

fn object_of(value: Value, what: &str) -> Result<serde_json::Map<String, Value>, Passed> {
    match value {
        Value::Object(members) => Ok(members),
        _ => unusable(format!("{what} did not answer with an object")),
    }
}

/// A JSON number with an integral value from 0 to 2^53 - 1. `1700000000.0`
/// is one; a number written as text is not.
fn natural_number(value: Option<&Value>, what: &str) -> Result<u64, Passed> {
    let number = match value {
        Some(Value::Number(number)) => number,
        _ => return unusable(format!("{what} is not a whole number from 0 to 2^53 - 1")),
    };
    let natural = match number.as_u64() {
        Some(whole) => Some(whole),
        // A number written with a fraction or an exponent, or minus zero.
        None => number.as_f64().and_then(|float| {
            let whole = float.is_finite() && float.fract() == 0.0 && float >= 0.0;
            // Within these bounds the conversion is exact.
            (whole && float <= MAX_SAFE_INTEGER as f64).then_some(float as u64)
        }),
    };
    match natural {
        Some(whole) if whole <= MAX_SAFE_INTEGER => Ok(whole),
        _ => unusable(format!("{what} is not a whole number from 0 to 2^53 - 1")),
    }
}

fn bytes_of_hex(value: Option<&Value>) -> Result<Vec<u8>, Passed> {
    let decoded = match value {
        Some(Value::String(text)) => crate::hex::decode(text).ok(),
        _ => None,
    };
    decoded.map_or_else(
        || unusable("the transaction bytes are not hexadecimal text"),
        Ok,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_whole_number_is_the_one_its_digits_say_however_it_is_written() {
        for text in [
            "9007199254740991",
            "9007199254740991.0",
            "9.007199254740991e15",
            "90071992547409910e-1",
        ] {
            let value: Value = serde_json::from_str(text).expect("a number");
            let read = natural_number(Some(&value), "the height").ok();
            assert_eq!(read, Some(MAX_SAFE_INTEGER), "{text}");
        }
    }
}
