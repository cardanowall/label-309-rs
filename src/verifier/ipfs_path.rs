//! The path of an `ipfs://<cid>/<path>` URI as it is sent to a gateway.
//!
//! The CID commits to the whole DAG, so a path only chooses among bytes that
//! are already committed. That holds as long as the gateway reads the path
//! the way the URI means it: a segment a server could take for "one level
//! up", a query, or another separator would make it answer for a resource the
//! CID does not name. Such a path is declined; every other segment is
//! percent-encoded on its own.

use std::fmt::Write as _;

/// Characters a path segment may carry as they are (RFC 3986 `pchar`).
const fn is_kept(character: char) -> bool {
    matches!(
        character,
        'A'..='Z'
            | 'a'..='z'
            | '0'..='9'
            | '-' | '.' | '_' | '~' | '!' | '$' | '&' | '\'' | '(' | ')' | '*' | '+' | ',' | ';'
            | '=' | ':' | '@'
    )
}

const fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// One segment, percent-encoded, or `None` when it is declined.
fn encode_segment(segment: &str) -> Option<String> {
    let mut out = String::with_capacity(segment.len());
    // The segment with its valid escapes resolved, to see what a server
    // would: only whether that is `.` or `..` is of interest, so its length
    // and whether every part of it was a dot are all that is kept.
    let mut decoded_length = 0usize;
    let mut decoded_is_dots = true;
    let bytes = segment.as_bytes();
    let mut rest = segment.char_indices();
    while let Some((at, character)) = rest.next() {
        if character == '%' {
            let pair = (
                bytes.get(at + 1).copied().and_then(hex_value),
                bytes.get(at + 2).copied().and_then(hex_value),
            );
            if let (Some(high), Some(low)) = pair {
                let byte = high * 16 + low;
                // An escaped slash or backslash is a separator in disguise,
                // an escaped control character never belongs in a name.
                if byte == 0x2f || byte == 0x5c || byte <= 0x1f || byte == 0x7f {
                    return None;
                }
                out.push_str(segment.get(at..at + 3)?);
                decoded_length += 1;
                decoded_is_dots &= byte == b'.';
                // The two digits are ASCII, so they are two characters.
                rest.next();
                rest.next();
                continue;
            }
        }
        if matches!(character, '\\' | '?' | '#') {
            return None;
        }
        let code_point = character as u32;
        if code_point <= 0x1f || (0x7f..=0x9f).contains(&code_point) {
            return None;
        }
        if is_kept(character) {
            out.push(character);
        } else {
            let mut utf8 = [0u8; 4];
            for byte in character.encode_utf8(&mut utf8).bytes() {
                // Writing into a `String` cannot fail.
                let _ = write!(out, "%{byte:02X}");
            }
        }
        decoded_length += 1;
        decoded_is_dots &= character == '.';
    }
    if decoded_is_dots && (decoded_length == 1 || decoded_length == 2) {
        return None;
    }
    Some(out)
}

/// The request path for the path component of an `ipfs://` URI (empty when
/// the URI has none, otherwise beginning with `/`), or `None` when the path
/// is declined.
#[must_use]
pub fn ipfs_request_path(path: &str) -> Option<String> {
    if path.is_empty() {
        return Some(String::new());
    }
    let mut out = String::with_capacity(path.len());
    for segment in path.get(1..).unwrap_or_default().split('/') {
        out.push('/');
        out.push_str(&encode_segment(segment)?);
    }
    Some(out)
}
