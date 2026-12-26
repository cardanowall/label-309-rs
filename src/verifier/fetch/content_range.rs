//! The Content-Range of an answer to a request for a range.

/// What a Content-Range header says about the body it comes with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContentRange {
    /// The offset of the first byte of the body.
    pub start: u64,
    /// The offset of its last byte.
    pub end: u64,
    /// The size of the whole content, when the answer names it.
    pub total: Option<u64>,
}

/// One to fifteen decimal digits: a number every implementation carries
/// exactly.
fn offset(text: &str) -> Option<u64> {
    if !(1..=15).contains(&text.len()) || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

/// What follows the unit `bytes ` in a header value.
fn after_the_unit(header: Option<&str>) -> Option<&str> {
    // Spaces and tabs around a header value are not part of it.
    let value = header?.trim_matches([' ', '\t']);
    let unit = value.get(..6)?;
    if !unit.eq_ignore_ascii_case("bytes ") {
        return None;
    }
    value.get(6..)
}

/// Reads `bytes <start>-<end>/<total>`, where the total may be `*`. Anything
/// else is `None`: another unit, a range that ends before it starts or beyond
/// the total, the form an unsatisfied range is answered with.
#[must_use]
pub fn parse_content_range(header: Option<&str>) -> Option<ContentRange> {
    let (range, total) = after_the_unit(header)?.split_once('/')?;
    let (start, end) = range.split_once('-')?;
    let (start, end) = (offset(start)?, offset(end)?);
    let total = if total == "*" {
        None
    } else {
        Some(offset(total)?)
    };
    if end < start || total.is_some_and(|total| end >= total) {
        return None;
    }
    Some(ContentRange { start, end, total })
}

/// Reads `bytes */<size>`, which an answer of 416 carries: the size of the
/// whole content, when no byte of it was asked for. Anything else is `None`.
#[must_use]
pub fn parse_unsatisfied_range(header: Option<&str>) -> Option<u64> {
    offset(after_the_unit(header)?.strip_prefix("*/")?)
}
