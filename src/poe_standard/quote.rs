//! Text that came from a record, a certificate or the network, made safe to
//! show inside a message.
//!
//! A message is read in terminals, logs and web pages. Text this crate did not
//! write could move the cursor, reorder the line or hide in it, so it is
//! quoted, its control and invisible characters are written as escapes, and it
//! is cut to a length that cannot bury the rest of the message.

use std::fmt::Write as _;

/// How many characters of the text a quotation carries at most.
const MAX_QUOTED_CHARS: usize = 200;

/// Whether a character is written as an escape: the C0 and C1 controls, the
/// characters that set the direction of text, and the ones that occupy no
/// space on the line.
const fn is_escaped(character: char) -> bool {
    matches!(
        character as u32,
        0x00..=0x1f
            | 0x7f..=0x9f
            | 0x061c
            | 0x200b..=0x200f
            | 0x2028..=0x202e
            | 0x2060..=0x206f
            | 0xfeff
            | 0xe0000..=0xe007f
    )
}

/// `text` in double quotes: `"` and `\` behind a backslash, control, bidi and
/// invisible characters as `\u{hex}`, at most 200 characters of the text, with
/// `...` after the closing quote when it was cut.
#[must_use]
pub fn quote_for_message(text: &str) -> String {
    let mut out = String::with_capacity(text.len().min(4 * MAX_QUOTED_CHARS) + 2);
    out.push('"');
    let mut cut = false;
    for (count, character) in text.chars().enumerate() {
        if count == MAX_QUOTED_CHARS {
            cut = true;
            break;
        }
        if character == '"' || character == '\\' {
            out.push('\\');
            out.push(character);
        } else if is_escaped(character) {
            // Writing into a `String` cannot fail.
            let _ = write!(out, "\\u{{{:x}}}", character as u32);
        } else {
            out.push(character);
        }
    }
    out.push('"');
    if cut {
        out.push_str("...");
    }
    out
}
