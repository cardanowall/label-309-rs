//! Input validation: every argument of a run is checked once, before
//! anything else happens.
//!
//! A value the verifier cannot work with is the caller's mistake, and it is
//! reported as one: [`VerifierInputError`] is returned before the first
//! network call, so a bad credential or a mistyped address is never read as a
//! statement about a record.
//!
//! The checks of gateways, limits and explorers are public on their own, so
//! that every operation that reads from the network judges its arguments by
//! the same rules.

use std::collections::BTreeMap;

use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use crate::verifier::fetch::{canonical_host, FetchTransport, Limit, VerifyLimits};
use crate::verifier::types::{
    CardanoNetwork, Decryption, ExplorerProvider, OnPlaintext, OnProgress, Profile,
    CONFIRMATION_DEPTH_THRESHOLD_DEFAULT,
};

/// An argument of a run is not usable. `field` names it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{field} {message}")]
pub struct VerifierInputError {
    /// The argument, by the name it has on the input: `tx_hash`,
    /// `limits.max_fetch_bytes`, `arweave_gateway_chain[1]`.
    pub field: String,
    /// What is wrong with it.
    pub message: String,
}

impl VerifierInputError {
    /// The stable token of this kind of failure.
    pub const CODE: &'static str = "INVALID_INPUT";

    /// Build the error for one argument.
    #[must_use]
    pub fn new(field: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            field: field.into(),
            message: message.into(),
        }
    }

    /// The stable token of this kind of failure.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        Self::CODE
    }
}

/// Arweave has public gateways a verifier may ask by default. IPFS has none
/// on purpose: an IPFS gateway is not the producer's storage provider, and a
/// silent default would tie the verifier to a host the record never named.
pub const ARWEAVE_GATEWAY_DEFAULTS: [&str; 3] = [
    "https://turbo-gateway.com",
    "https://arweave.net",
    "https://permagate.io",
];

/// The public Koios endpoint of a network.
#[must_use]
pub const fn koios_url(network: CardanoNetwork) -> &'static str {
    match network {
        CardanoNetwork::Mainnet => "https://api.koios.rest/api/v1",
        CardanoNetwork::Preprod => "https://preprod.koios.rest/api/v1",
    }
}

/// The Blockfrost endpoint of a network.
#[must_use]
pub const fn blockfrost_url(network: CardanoNetwork) -> &'static str {
    match network {
        CardanoNetwork::Mainnet => "https://cardano-mainnet.blockfrost.io/api/v0",
        CardanoNetwork::Preprod => "https://cardano-preprod.blockfrost.io/api/v0",
    }
}

/// The latest second of the year 9999: no block time lies beyond it.
pub const MAX_BLOCK_TIME: u64 = 253_402_300_799;

/// The largest integer every implementation of the verifier carries exactly:
/// `2^53 - 1`. Counts and times of a run stay within it, so that a report
/// reads the same everywhere.
pub const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;

/// A transaction hash as a run uses it: 64 hexadecimal characters, in lower
/// case.
///
/// # Errors
///
/// `tx_hash` is not 64 hexadecimal characters.
pub fn check_tx_hash(value: &str) -> Result<String, VerifierInputError> {
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(VerifierInputError::new(
            "tx_hash",
            "must be 64 hexadecimal characters",
        ));
    }
    Ok(value.to_ascii_lowercase())
}

/// Every limit that is set must be a positive integer of at most `2^53 - 1`.
///
/// # Errors
///
/// A limit is zero or too large; `field` is `limits.<name>`.
pub fn check_limits(limits: &VerifyLimits) -> Result<(), VerifierInputError> {
    let positive = |name: &str, value: u64, may_be_off: bool| {
        if (1..=MAX_SAFE_INTEGER).contains(&value) {
            return Ok(());
        }
        Err(VerifierInputError::new(
            format!("limits.{name}"),
            if may_be_off {
                "must be a positive integer, or Limit::Unlimited for no limit"
            } else {
                "must be a positive integer"
            },
        ))
    };
    let fixed = [
        ("connect_timeout_ms", limits.connect_timeout_ms),
        ("idle_timeout_ms", limits.idle_timeout_ms),
        ("explorer_timeout_ms", limits.explorer_timeout_ms),
    ];
    for (name, value) in fixed {
        if let Some(value) = value {
            positive(name, value, false)?;
        }
    }
    if let Limit::At(value) = limits.run_timeout_ms {
        positive("run_timeout_ms", value, true)?;
    }
    if let Some(value) = limits.max_fetch_bytes {
        positive("max_fetch_bytes", value, false)?;
    }
    if let Limit::At(value) = limits.max_total_fetch_bytes {
        positive("max_total_fetch_bytes", value, true)?;
    }
    if let Limit::At(value) = limits.max_fetch_attempts {
        positive("max_fetch_attempts", value, true)?;
    }
    Ok(())
}

/// A base address is where requests are built from: anything it carried
/// beyond scheme, host, port and path would be sent along or silently
/// dropped. Returns the address without trailing slashes, and what it
/// reaches.
fn check_base_url(field: &str, value: &str) -> Result<(String, String), VerifierInputError> {
    let parsed = url::Url::parse(value)
        .ok()
        .filter(|url| matches!(url.scheme(), "http" | "https"));
    let Some(parsed) = parsed else {
        return Err(VerifierInputError::new(
            field,
            "must be an http or https address",
        ));
    };
    if !parsed.username().is_empty() || parsed.password().is_some_and(|word| !word.is_empty()) {
        return Err(VerifierInputError::new(field, "must not carry credentials"));
    }
    if value.contains('?') || value.contains('#') {
        return Err(VerifierInputError::new(
            field,
            "must not carry a query or a fragment",
        ));
    }
    // What the address reaches, whatever spelling it was written in: a scheme
    // or a host in capitals and a port that is the default one change
    // nothing. So do the `.` and `..` of a path, which are resolved here as
    // they are in a request. The rest of the path is compared as it is,
    // because a server may tell its spellings apart.
    let port = parsed
        .port_or_known_default()
        .map(|port| port.to_string())
        .unwrap_or_default();
    let reached = format!(
        "{}://{} {port} {}",
        parsed.scheme(),
        canonical_host(parsed.host_str().unwrap_or_default()),
        parsed.path().trim_end_matches('/'),
    );
    Ok((value.trim_end_matches('/').to_string(), reached))
}

/// The base addresses of a list, without trailing slashes, in order. Two
/// spellings of one address are one entry, the first of them.
fn check_base_urls(field: &str, values: &[String]) -> Result<Vec<String>, VerifierInputError> {
    let mut bases: Vec<String> = Vec::with_capacity(values.len());
    let mut reached: Vec<String> = Vec::with_capacity(values.len());
    for (index, value) in values.iter().enumerate() {
        let (base, reaches) = check_base_url(&format!("{field}[{index}]"), value)?;
        if !reached.contains(&reaches) {
            reached.push(reaches);
            bases.push(base);
        }
    }
    Ok(bases)
}

/// The gateways content is fetched from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Gateways {
    /// Base addresses of Arweave gateways, without a trailing slash, in the
    /// order they are asked.
    pub arweave: Vec<String>,
    /// Base addresses of IPFS gateways, likewise. None means `ipfs://` is not
    /// fetched.
    pub ipfs: Vec<String>,
}

/// Check the two gateway chains of a call. An empty Arweave chain means "the
/// defaults", as an absent one does.
///
/// # Errors
///
/// An entry is not an `http` or `https` address, or carries credentials, a
/// query or a fragment; `field` is `arweave_gateway_chain[i]` or
/// `ipfs_gateway_chain[i]`.
pub fn check_gateways(
    arweave_gateway_chain: Option<&[String]>,
    ipfs_gateway_chain: Option<&[String]>,
) -> Result<Gateways, VerifierInputError> {
    let arweave = match arweave_gateway_chain {
        Some(chain) => check_base_urls("arweave_gateway_chain", chain)?,
        None => Vec::new(),
    };
    Ok(Gateways {
        arweave: if arweave.is_empty() {
            ARWEAVE_GATEWAY_DEFAULTS
                .iter()
                .map(|gateway| (*gateway).to_string())
                .collect()
        } else {
            arweave
        },
        ipfs: match ipfs_gateway_chain {
            Some(chain) => check_base_urls("ipfs_gateway_chain", chain)?,
            None => Vec::new(),
        },
    })
}

/// One explorer of a run. Its `Debug` output says whether there is a project
/// id, which is a credential, and not what it is.
#[derive(Clone, PartialEq, Eq)]
pub struct Explorer {
    /// Which interface it speaks.
    pub provider: ExplorerProvider,
    /// The base address, without a trailing slash.
    pub url: String,
    /// The Blockfrost project id, sent with every request to it.
    pub project_id: Option<String>,
}

impl std::fmt::Debug for Explorer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Explorer")
            .field("provider", &self.provider)
            .field("url", &self.url)
            .field(
                "project_id",
                &self.project_id.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

/// The explorers a run reads a transaction from, checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExplorerSettings {
    /// The network the run verifies.
    pub cardano_network: CardanoNetwork,
    /// In the order they are asked: the Koios chain, then Blockfrost.
    pub explorers: Vec<Explorer>,
    /// How many explorers must serve the transaction and agree on its block.
    pub min_explorers: usize,
}

/// Check the explorers of a call.
///
/// An absent Koios chain is the public Koios endpoint of the network; a
/// Blockfrost project id adds the Blockfrost endpoint of the network after
/// the chain. `min_explorers` defaults to 1.
///
/// # Errors
///
/// An address is not usable, the project id is empty, there is no explorer at
/// all, or `min_explorers` is zero or larger than the number of different
/// explorers.
pub fn check_explorers(
    cardano_network: CardanoNetwork,
    cardano_gateway_chain: Option<&[String]>,
    blockfrost_project_id: Option<&str>,
    min_explorers: Option<u32>,
) -> Result<ExplorerSettings, VerifierInputError> {
    let koios = match cardano_gateway_chain {
        Some(chain) => check_base_urls("cardano_gateway_chain", chain)?,
        None => vec![koios_url(cardano_network).to_string()],
    };
    let mut explorers: Vec<Explorer> = koios
        .into_iter()
        .map(|url| Explorer {
            provider: ExplorerProvider::Koios,
            url,
            project_id: None,
        })
        .collect();
    if let Some(project_id) = blockfrost_project_id {
        if project_id.is_empty() {
            return Err(VerifierInputError::new(
                "blockfrost_project_id",
                "must be a non-empty text",
            ));
        }
        explorers.push(Explorer {
            provider: ExplorerProvider::Blockfrost,
            url: blockfrost_url(cardano_network).to_string(),
            project_id: Some(project_id.to_string()),
        });
    }
    if explorers.is_empty() {
        return Err(VerifierInputError::new(
            "cardano_gateway_chain",
            "is empty and no blockfrost_project_id is given: there is no explorer to ask",
        ));
    }
    let min_explorers = min_explorers.unwrap_or(1);
    if min_explorers == 0 {
        return Err(VerifierInputError::new(
            "min_explorers",
            "must be a positive integer",
        ));
    }
    let wanted = usize::try_from(min_explorers).unwrap_or(usize::MAX);
    if wanted > explorers.len() {
        return Err(VerifierInputError::new(
            "min_explorers",
            format!(
                "is {min_explorers}, but only {} different explorers are configured",
                explorers.len()
            ),
        ));
    }
    Ok(ExplorerSettings {
        cardano_network,
        explorers,
        min_explorers: wanted,
    })
}

/// The credentials of a run, each once. They are copies of the caller's, wiped
/// when the run is over.
pub(crate) struct Keyring {
    pub(crate) recipient_secret_keys: Vec<Vec<u8>>,
    pub(crate) passphrases: Vec<String>,
}

impl Keyring {
    pub(crate) fn is_empty(&self) -> bool {
        self.recipient_secret_keys.is_empty() && self.passphrases.is_empty()
    }
}

impl Drop for Keyring {
    fn drop(&mut self) {
        self.recipient_secret_keys.zeroize();
        self.passphrases.zeroize();
    }
}

// A credential listed twice is one credential: each is tried once.
fn check_keyring(decryption: Option<&[Decryption]>) -> Result<Keyring, VerifierInputError> {
    let mut keyring = Keyring {
        recipient_secret_keys: Vec::new(),
        passphrases: Vec::new(),
    };
    for (index, credential) in decryption.unwrap_or_default().iter().enumerate() {
        match credential {
            Decryption::Recipient {
                recipient_secret_key,
            } => {
                if recipient_secret_key.len() != 32 {
                    return Err(VerifierInputError::new(
                        format!("decryption[{index}].recipient_secret_key"),
                        "must be exactly 32 bytes",
                    ));
                }
                let known = keyring
                    .recipient_secret_keys
                    .iter()
                    .any(|known| bool::from(known.as_slice().ct_eq(recipient_secret_key)));
                if !known {
                    keyring
                        .recipient_secret_keys
                        .push(recipient_secret_key.clone());
                }
            }
            Decryption::Passphrase { passphrase } => {
                if !keyring.passphrases.contains(passphrase) {
                    keyring.passphrases.push(passphrase.clone());
                }
            }
        }
    }
    Ok(keyring)
}

/// What both entry points take, as the caller wrote it.
pub(crate) struct RunInput<'i, 'a> {
    pub(crate) tx_hash: &'i str,
    pub(crate) profile: Profile,
    pub(crate) cardano_network: CardanoNetwork,
    pub(crate) confirmation_depth_threshold: Option<u32>,
    pub(crate) arweave_gateway_chain: Option<&'i [String]>,
    pub(crate) ipfs_gateway_chain: Option<&'i [String]>,
    pub(crate) deny_hosts: Option<&'i [String]>,
    pub(crate) fetch_content: bool,
    pub(crate) limits: VerifyLimits,
    pub(crate) decryption: Option<&'i [Decryption]>,
    pub(crate) ciphertext_bytes: Option<&'i BTreeMap<usize, Vec<u8>>>,
    pub(crate) merkle_leaves: Option<&'i BTreeMap<usize, Vec<u8>>>,
    pub(crate) cancel: Option<&'a dyn Fn() -> bool>,
    pub(crate) on_progress: Option<&'a OnProgress<'a>>,
    pub(crate) on_plaintext: Option<&'a OnPlaintext<'a>>,
    pub(crate) fetch_outbound: Option<&'a dyn FetchTransport>,
}

/// The same, checked and with every default filled in.
pub(crate) struct RunSettings<'i, 'a> {
    /// Lower case.
    pub(crate) tx_hash: String,
    pub(crate) profile: Profile,
    pub(crate) cardano_network: CardanoNetwork,
    pub(crate) confirmation_threshold: u32,
    pub(crate) gateways: Gateways,
    pub(crate) deny_hosts: &'i [String],
    pub(crate) fetch_content: bool,
    pub(crate) limits: VerifyLimits,
    pub(crate) keyring: Keyring,
    pub(crate) ciphertext_bytes: Option<&'i BTreeMap<usize, Vec<u8>>>,
    pub(crate) merkle_leaves: Option<&'i BTreeMap<usize, Vec<u8>>>,
    pub(crate) cancel: Option<&'a dyn Fn() -> bool>,
    pub(crate) on_progress: Option<&'a OnProgress<'a>>,
    pub(crate) on_plaintext: Option<&'a OnPlaintext<'a>>,
    pub(crate) fetch_outbound: Option<&'a dyn FetchTransport>,
}

pub(crate) fn check_run_input<'i, 'a>(
    input: RunInput<'i, 'a>,
) -> Result<RunSettings<'i, 'a>, VerifierInputError> {
    let gateways = check_gateways(input.arweave_gateway_chain, input.ipfs_gateway_chain)?;
    let tx_hash = check_tx_hash(input.tx_hash)?;
    check_limits(&input.limits)?;
    Ok(RunSettings {
        tx_hash,
        profile: input.profile,
        cardano_network: input.cardano_network,
        confirmation_threshold: input
            .confirmation_depth_threshold
            .unwrap_or(CONFIRMATION_DEPTH_THRESHOLD_DEFAULT),
        gateways,
        deny_hosts: input.deny_hosts.unwrap_or_default(),
        fetch_content: input.fetch_content,
        limits: input.limits,
        keyring: check_keyring(input.decryption)?,
        ciphertext_bytes: input.ciphertext_bytes,
        merkle_leaves: input.merkle_leaves,
        cancel: input.cancel,
        on_progress: input.on_progress,
        on_plaintext: input.on_plaintext,
        fetch_outbound: input.fetch_outbound,
    })
}

/// Chain facts stated by the caller, checked.
pub(crate) struct CallerChainFacts {
    pub(crate) confirmation_depth: u64,
    pub(crate) block_time: u64,
    pub(crate) block_slot: Option<u64>,
}

pub(crate) fn check_caller_chain_facts(
    confirmation_depth: u64,
    block_time: u64,
    block_slot: Option<u64>,
) -> Result<CallerChainFacts, VerifierInputError> {
    // A transaction in a block has depth = tip - block + 1, so at least 1.
    if !(1..=MAX_SAFE_INTEGER).contains(&confirmation_depth) {
        return Err(VerifierInputError::new(
            "confirmation_depth",
            "must be an integer of at least 1: a transaction in the tip block has depth 1",
        ));
    }
    if block_time > MAX_BLOCK_TIME {
        return Err(VerifierInputError::new(
            "block_time",
            format!("must be an integer from 0 to {MAX_BLOCK_TIME} (POSIX seconds)"),
        ));
    }
    if block_slot.is_some_and(|slot| slot > MAX_SAFE_INTEGER) {
        return Err(VerifierInputError::new(
            "block_slot",
            format!("must be an integer from 0 to {MAX_SAFE_INTEGER}"),
        ));
    }
    Ok(CallerChainFacts {
        confirmation_depth,
        block_time,
        block_slot,
    })
}
