//! The `client.records.*` namespace: the open-standard indexer read surface.
//!
//! Paths below are relative to the configured `base_url`, which carries the
//! gateway's version segment (e.g. `https://host/api/vN`):
//!
//! - `GET  /records` → [`list`](RecordsNamespace::list)
//! - `GET  /records/count` → [`count`](RecordsNamespace::count)
//! - `GET  /records/{tx_hash}` → [`get`](RecordsNamespace::get)
//!
//! Auth is optional — chain data is public. When an API key is configured it is
//! forwarded as `Authorization: Bearer …` so the caller's own rows carry their
//! owner-only fields (currently `account_id`) and include the records it has
//! published that are not on chain yet.
//!
//! The feed is blind to recipients: the `sealed` filter selects sealed records
//! as such, never "records addressed to the caller". A reader finds its own by
//! trying to open each sealed record with its key.

use crate::client::http::{encode_path_segment, ClientError, NamespaceConfig};
use crate::client::types::{
    RecordResource, RecordsCountInput, RecordsCountResponse, RecordsListInput, RecordsListResponse,
};

const RECORDS_ENDPOINT: &str = "/records";
const RECORDS_COUNT_ENDPOINT: &str = "/records/count";

/// The filters the list and the count share, borrowed from either input.
struct RecordFilters<'a> {
    signer: Option<&'a str>,
    scheme: Option<u8>,
    sealed: Option<bool>,
    from_block: Option<u64>,
    to_block: Option<u64>,
    from_time: Option<&'a str>,
    to_time: Option<&'a str>,
}

impl RecordFilters<'_> {
    /// Append the set filters to a query, in one fixed order.
    fn append_to(&self, query: &mut Vec<(String, String)>) {
        let mut push = |name: &str, value: Option<String>| {
            if let Some(value) = value {
                query.push((name.to_string(), value));
            }
        };
        push("signer", self.signer.map(str::to_string));
        push("scheme", self.scheme.map(|scheme| scheme.to_string()));
        push(
            "sealed",
            (self.sealed == Some(true)).then(|| "true".to_string()),
        );
        push("from_block", self.from_block.map(|block| block.to_string()));
        push("to_block", self.to_block.map(|block| block.to_string()));
        push("from_time", self.from_time.map(str::to_string));
        push("to_time", self.to_time.map(str::to_string));
    }
}

/// The `client.records.*` namespace.
#[derive(Debug)]
pub struct RecordsNamespace<'t> {
    config: NamespaceConfig<'t>,
}

impl<'t> RecordsNamespace<'t> {
    /// Construct the namespace over a resolved config.
    #[must_use]
    pub fn new(config: NamespaceConfig<'t>) -> Self {
        Self { config }
    }

    /// List records as a paginated [`RecordsListResponse`] whose `data[]`
    /// entries are the same [`RecordResource`] projection [`get`](Self::get)
    /// returns.
    ///
    /// Every filter of [`RecordsListInput`] narrows the page; with none set the
    /// page lists every record the caller may read. `sealed: Some(true)`
    /// selects sealed records, whoever they are addressed to. Page with
    /// `cursor = previous.next_cursor` until `has_more` is `false`.
    ///
    /// A row the caller published that has no transaction yet carries
    /// `tx_hash: None` and its `id`.
    ///
    /// # Errors
    ///
    /// Returns a typed [`ClientError`] on any non-2xx response, and
    /// [`ClientError::Malformed`] on a 2xx without a usable page.
    pub fn list(
        &self,
        input: Option<&RecordsListInput>,
    ) -> Result<RecordsListResponse, ClientError> {
        let mut query: Vec<(String, String)> = Vec::new();
        if let Some(input) = input {
            if let Some(limit) = input.limit {
                query.push(("limit".to_string(), limit.to_string()));
            }
            if let Some(cursor) = &input.cursor {
                query.push(("cursor".to_string(), cursor.clone()));
            }
            RecordFilters {
                signer: input.signer.as_deref(),
                scheme: input.scheme,
                sealed: input.sealed,
                from_block: input.from_block,
                to_block: input.to_block,
                from_time: input.from_time.as_deref(),
                to_time: input.to_time.as_deref(),
            }
            .append_to(&mut query);
        }
        let mut page: RecordsListResponse =
            self.config.get(RECORDS_ENDPOINT, &encode_query(&query))?;
        if page.tip_block_height.is_none() {
            page.tip_block_height = derive_tip_block_height(&page.data);
        }
        Ok(page)
    }

    /// Count the records matching a publisher-scoped filter.
    ///
    /// The count must be scoped to a `signer` (the gateway 422s without one): a
    /// count's cost is the cardinality of the match, which only a signer key
    /// bounds. The remaining filters (`scheme`, `sealed`, the block / time
    /// windows) narrow the count but do not bound it, and share the list route's
    /// grammar.
    ///
    /// # Errors
    ///
    /// Returns a typed [`ClientError`] on any non-2xx response — notably a 422
    /// `validation-failed` if `signer` is absent or not 64 lowercase-hex
    /// characters — and [`ClientError::Malformed`] on a 2xx without a count.
    pub fn count(&self, input: &RecordsCountInput) -> Result<RecordsCountResponse, ClientError> {
        let mut query: Vec<(String, String)> = Vec::new();
        RecordFilters {
            signer: Some(&input.signer),
            scheme: input.scheme,
            sealed: input.sealed,
            from_block: input.from_block,
            to_block: input.to_block,
            from_time: input.from_time.as_deref(),
            to_time: input.to_time.as_deref(),
        }
        .append_to(&mut query);
        self.config
            .get(RECORDS_COUNT_ENDPOINT, &encode_query(&query))
    }

    /// Fetch a record by Cardano transaction hash.
    ///
    /// # Errors
    ///
    /// Returns [`HttpErrorKind::RecordNotFound`](crate::client::HttpErrorKind::RecordNotFound)
    /// for tx hashes the indexer has not seen (or un-anchored rows the caller
    /// does not own), and other typed errors on any non-2xx response.
    pub fn get(&self, tx_hash: &str) -> Result<RecordResource, ClientError> {
        let endpoint = format!("{RECORDS_ENDPOINT}/{}", encode_path_segment(tx_hash));
        self.config.get(&endpoint, "")
    }
}

/// Derive the chain tip from a record page as `max(block_height +
/// num_confirmations - 1)` over the rows that carry a block height. Returns
/// `None` for an empty page or one with no anchored rows.
///
/// Saturating arithmetic keeps a hostile gateway row (e.g.
/// `{block_height: 0, num_confirmations: 0}`) from underflowing — it clamps to
/// `0` rather than panicking in debug or wrapping to `u64::MAX` in release.
fn derive_tip_block_height(records: &[RecordResource]) -> Option<u64> {
    records
        .iter()
        .filter_map(|r| {
            r.block_height
                .map(|bh| bh.saturating_add(r.num_confirmations).saturating_sub(1))
        })
        .max()
}

/// Encode an ordered query into a `key=value&…` string, percent-encoding values
/// the way `URLSearchParams` does (space → `+`, reserved chars escaped).
fn encode_query(pairs: &[(String, String)]) -> String {
    pairs
        .iter()
        .map(|(k, v)| {
            format!(
                "{}={}",
                encode_query_component(k),
                encode_query_component(v)
            )
        })
        .collect::<Vec<_>>()
        .join("&")
}

/// Percent-encode a query component (`URLSearchParams`-style: ` ` → `+`).
fn encode_query_component(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b' ' => out.push('+'),
            b if b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'-' | b'_' | b'.' | b'!' | b'~' | b'*' | b'\'' | b'(' | b')'
                ) =>
            {
                out.push(b as char);
            }
            b => {
                out.push('%');
                out.push_str(&format!("{b:02X}"));
            }
        }
    }
    out
}
