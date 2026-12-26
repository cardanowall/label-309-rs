//! The limits of one run: how long it waits and how much it reads.

/// A limit of the whole run, which a caller may also switch off.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Limit {
    /// The default of the limit.
    #[default]
    Default,
    /// This value. It must be positive.
    At(u64),
    /// No limit.
    Unlimited,
}

/// The limits of one run. A field left at its default value takes the default
/// of the limit, so `VerifyLimits::default()` is the reference configuration.
///
/// Times are in milliseconds, sizes in bytes. A value of zero is refused as
/// an input error by whatever takes the limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VerifyLimits {
    /// Establishing a connection. Default 10 000.
    pub connect_timeout_ms: Option<u64>,
    /// The longest silence inside one call: no header, then no body byte.
    /// Default 30 000.
    pub idle_timeout_ms: Option<u64>,
    /// One whole call to a chain explorer, whose answers are small. Default
    /// 30 000.
    pub explorer_timeout_ms: Option<u64>,
    /// The whole run, every call included. Default 600 000.
    pub run_timeout_ms: Limit,
    /// The bytes of one fetch. Default 64 MiB. The content of an item without
    /// `enc` is hashed while it arrives and never held, so for such content
    /// this can be raised to any size without a cost in memory. A Merkle
    /// leaves list and the ciphertext of a sealed item are held in memory
    /// whole, up to this many bytes each.
    pub max_fetch_bytes: Option<u64>,
    /// The content bytes of the whole run. Default 8 x `max_fetch_bytes`.
    pub max_total_fetch_bytes: Limit,
    /// The content requests of the whole run, redirect hops included. Default
    /// 256.
    pub max_fetch_attempts: Limit,
}

/// The limits of a run with every default filled in. `None` is a limit that
/// was switched off.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedLimits {
    /// See [`VerifyLimits::connect_timeout_ms`].
    pub connect_timeout_ms: u64,
    /// See [`VerifyLimits::idle_timeout_ms`].
    pub idle_timeout_ms: u64,
    /// See [`VerifyLimits::explorer_timeout_ms`].
    pub explorer_timeout_ms: u64,
    /// See [`VerifyLimits::run_timeout_ms`].
    pub run_timeout_ms: Option<u64>,
    /// See [`VerifyLimits::max_fetch_bytes`].
    pub max_fetch_bytes: u64,
    /// See [`VerifyLimits::max_total_fetch_bytes`].
    pub max_total_fetch_bytes: Option<u64>,
    /// See [`VerifyLimits::max_fetch_attempts`].
    pub max_fetch_attempts: Option<u64>,
}

/// The byte ceiling of one fetch when the caller names none.
pub const DEFAULT_OUTBOUND_MAX_BYTES: u64 = 64 * 1024 * 1024;

/// The ceiling of one explorer answer. The answers are a transaction and a few
/// numbers; anything larger is not an answer this verifier would use.
pub const EXPLORER_ANSWER_MAX_BYTES: u64 = 4 * 1024 * 1024;

const fn resolved(limit: Limit, default: u64) -> Option<u64> {
    match limit {
        Limit::Default => Some(default),
        Limit::At(value) => Some(value),
        Limit::Unlimited => None,
    }
}

/// `limits` with every default filled in. Nothing is judged here: a value
/// that is not allowed is refused where the limits are taken from a caller.
#[must_use]
pub const fn resolve_limits(limits: &VerifyLimits) -> ResolvedLimits {
    let max_fetch_bytes = match limits.max_fetch_bytes {
        Some(value) => value,
        None => DEFAULT_OUTBOUND_MAX_BYTES,
    };
    ResolvedLimits {
        connect_timeout_ms: match limits.connect_timeout_ms {
            Some(value) => value,
            None => 10_000,
        },
        idle_timeout_ms: match limits.idle_timeout_ms {
            Some(value) => value,
            None => 30_000,
        },
        explorer_timeout_ms: match limits.explorer_timeout_ms {
            Some(value) => value,
            None => 30_000,
        },
        run_timeout_ms: resolved(limits.run_timeout_ms, 600_000),
        max_fetch_bytes,
        max_total_fetch_bytes: resolved(
            limits.max_total_fetch_bytes,
            max_fetch_bytes.saturating_mul(8),
        ),
        max_fetch_attempts: resolved(limits.max_fetch_attempts, 256),
    }
}
