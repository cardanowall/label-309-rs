//! The value rules of certificate fields. The reader, the builder and the
//! CBOR encoders all ask here, so a file the builder writes is a file the
//! reader accepts, and no rule is spelled twice.

use super::types::DIGEST_LENGTH;

/// The last second of the year 9999: past it the ISO rendering grows a digit.
pub(crate) const MAX_BLOCK_TIME: u64 = crate::verifier::input::MAX_BLOCK_TIME;

/// The on-chain `leaf_count` ceiling, and the largest tree the proof fold is
/// exact for.
pub(crate) const MAX_TREE_SIZE: u64 = 0xffff_ffff;

/// The largest block height, slot or number of confirmations: what a JSON
/// number carries exactly in every implementation.
pub(crate) const MAX_COUNT: u64 = crate::verifier::input::MAX_SAFE_INTEGER;

/// The one chain a certificate of this format is anchored on.
pub(crate) const ANCHOR_CHAIN: &str = "cardano";

/// A Cardano transaction id as a certificate spells it: 64 lowercase hex
/// characters.
pub(crate) fn is_transaction_hash(text: &str) -> bool {
    text.len() == 2 * DIGEST_LENGTH
        && text
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// The 32 bytes a `root`, `leaf` or `proof[]` text stands for, or `None` when
/// it is anything but 64 hex characters. Either letter case reads the same;
/// white space, a `0x` prefix and odd lengths do not read at all.
pub(crate) fn digest_from_hex(text: &str) -> Option<[u8; DIGEST_LENGTH]> {
    if text.len() != 2 * DIGEST_LENGTH {
        return None;
    }
    let nibble = |byte: u8| {
        char::from(byte)
            .to_digit(16)
            .and_then(|n| u8::try_from(n).ok())
    };
    let mut digest = [0u8; DIGEST_LENGTH];
    let (pairs, _) = text.as_bytes().as_chunks::<2>();
    for (slot, &[high, low]) in digest.iter_mut().zip(pairs) {
        *slot = (nibble(high)? << 4) | nibble(low)?;
    }
    Some(digest)
}

/// The one rendering of a block time a certificate may carry:
/// `YYYY-MM-DDTHH:MM:SS.000Z`.
pub(crate) fn block_time_iso(block_time: u64) -> String {
    iso_instant(block_time, 0)
}

/// POSIX seconds and milliseconds as `YYYY-MM-DDTHH:MM:SS.mmmZ` in UTC.
pub(crate) fn iso_instant(seconds: u64, millis: u32) -> String {
    let (year, month, day) = civil_from_days(seconds / 86_400);
    let of_day = seconds % 86_400;
    let (hour, minute, second) = (of_day / 3_600, of_day % 3_600 / 60, of_day % 60);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
}

/// The civil date of a day counted from 1970-01-01, by Howard Hinnant's
/// `civil_from_days`.
fn civil_from_days(days_since_epoch: u64) -> (u64, u64, u64) {
    // Counted from 0000-03-01, a leap day is the last day of a 400-year
    // cycle.
    let z = days_since_epoch + 719_468;
    let era = z / 146_097;
    let doe = z % 146_097; // [0, 146096]
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11], counted from March
    let day = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let month = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = yoe + era * 400 + u64::from(month <= 2);
    (year, month, day)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_block_time_is_rendered_as_javascript_renders_a_date() {
        assert_eq!(block_time_iso(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(block_time_iso(951_782_400), "2000-02-29T00:00:00.000Z");
        assert_eq!(block_time_iso(1_700_000_000), "2023-11-14T22:13:20.000Z");
        assert_eq!(block_time_iso(1_718_539_200), "2024-06-16T12:00:00.000Z");
        assert_eq!(block_time_iso(MAX_BLOCK_TIME), "9999-12-31T23:59:59.000Z");
        assert_eq!(iso_instant(1, 7), "1970-01-01T00:00:01.007Z");
    }

    #[test]
    fn a_digest_is_64_hex_characters_in_either_case_and_nothing_else() {
        let lower = "ab".repeat(32);
        assert_eq!(digest_from_hex(&lower), Some([0xab; 32]));
        assert_eq!(digest_from_hex(&lower.to_uppercase()), Some([0xab; 32]));
        for text in [
            "",
            "ab",
            &"ab".repeat(31),
            &"ab".repeat(33),
            &format!("0x{}", "ab".repeat(31)),
            &format!(" {}", "ab".repeat(31)),
            &format!("+{}", "a".repeat(63)),
            &"zz".repeat(32),
            // 64 bytes that are not 64 characters.
            &"\u{e9}".repeat(32),
        ] {
            assert_eq!(digest_from_hex(text), None, "{text:?}");
        }
    }
}
