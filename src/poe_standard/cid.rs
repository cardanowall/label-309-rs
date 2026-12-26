//! The Label 309 CID profile: which CIDs an `ipfs://` URI may carry.
//!
//! The profile is closed, so a CID has exactly one of these forms:
//!
//! - CIDv0: 46 characters of base58btc holding a sha2-256 multihash;
//! - CIDv1: a multibase prefix (`b`, `B`, `f`, `F`, `z`), then version 1, a
//!   multicodec (raw, dag-pb, dag-cbor), and a multihash (sha2-256 or
//!   blake2b-256).
//!
//! Every encoding rule is held strictly: one case per multibase prefix, no
//! padding, zero trailing bits, varints in their shortest form, and nothing after
//! the digest. Two verifiers can then never disagree about the same URI, and one
//! content address has one spelling per multibase.

/// A CID inside the Label 309 profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedCid {
    /// The CID version (0 or 1).
    pub version: u8,
    /// The multicodec: `0x55` (raw), `0x70` (dag-pb), or `0x71` (dag-cbor).
    pub codec: u64,
    /// The multihash function: `0x12` (sha2-256) or `0xb220` (blake2b-256).
    pub multihash_code: u64,
    /// The multihash digest.
    pub digest: [u8; DIGEST_LENGTH],
}

const DIGEST_LENGTH: usize = 32;
const CODEC_DAG_PB: u8 = 0x70;
/// Every codec of the profile is below `0x80`, so its varint is the byte itself.
const CODECS: [u8; 3] = [0x55, CODEC_DAG_PB, 0x71];

// Each multihash function with its varint code and length exactly as they stand
// before the digest.
const SHA2_256: (u64, &[u8]) = (0x12, &[0x12, DIGEST_LENGTH as u8]);
const BLAKE2B_256: (u64, &[u8]) = (0xb220, &[0xa0, 0xe4, 0x02, DIGEST_LENGTH as u8]);

const CIDV0_LENGTH: usize = 46;
/// base16 of the longest CIDv1, behind its prefix. Nothing longer is decoded.
const MAX_CID_LENGTH: usize = 1 + 2 * (2 + BLAKE2B_256.1.len() + DIGEST_LENGTH);

const BASE32_LOWER: &[u8] = b"abcdefghijklmnopqrstuvwxyz234567";
const BASE32_UPPER: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const BASE16_LOWER: &[u8] = b"0123456789abcdef";
const BASE16_UPPER: &[u8] = b"0123456789ABCDEF";
const BASE58: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/// Decode a CID, or return `None` when it is outside the Label 309 profile.
#[must_use]
pub fn parse_cid(cid: &str) -> Option<ParsedCid> {
    if cid.len() > MAX_CID_LENGTH {
        return None;
    }
    if cid.starts_with("Qm") {
        if cid.len() != CIDV0_LENGTH {
            return None;
        }
        return Some(ParsedCid {
            version: 0,
            codec: u64::from(CODEC_DAG_PB),
            multihash_code: SHA2_256.0,
            digest: digest_after(&decode_base58btc(cid.as_bytes())?, SHA2_256.1)?,
        });
    }
    let bytes = decode_multibase(cid)?;
    let [1, codec, multihash @ ..] = bytes.as_slice() else {
        return None;
    };
    if !CODECS.contains(codec) {
        return None;
    }
    [SHA2_256, BLAKE2B_256]
        .into_iter()
        .find_map(|(multihash_code, header)| {
            Some(ParsedCid {
                version: 1,
                codec: u64::from(*codec),
                multihash_code,
                digest: digest_after(multihash, header)?,
            })
        })
}

/// Whether a CID is inside the Label 309 profile.
#[must_use]
pub fn validate_cid_profile(cid: &str) -> bool {
    parse_cid(cid).is_some()
}

fn digest_after(multihash: &[u8], header: &[u8]) -> Option<[u8; DIGEST_LENGTH]> {
    multihash.strip_prefix(header)?.try_into().ok()
}

/// The body is read in the case its prefix names and never folded into it.
fn decode_multibase(cid: &str) -> Option<Vec<u8>> {
    let (prefix, body) = cid.as_bytes().split_first()?;
    match prefix {
        b'b' => decode_power_of_two(body, BASE32_LOWER, 5),
        b'B' => decode_power_of_two(body, BASE32_UPPER, 5),
        b'f' => decode_power_of_two(body, BASE16_LOWER, 4),
        b'F' => decode_power_of_two(body, BASE16_UPPER, 4),
        b'z' => decode_base58btc(body),
        _ => None,
    }
}

fn index_in(alphabet: &[u8], ch: u8) -> Option<u32> {
    alphabet
        .iter()
        .position(|&a| a == ch)
        .and_then(|i| u32::try_from(i).ok())
}

fn decode_power_of_two(body: &[u8], alphabet: &[u8], bits_per_char: u32) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(body.len());
    let mut buffer = 0u32;
    let mut bits = 0u32;
    for &ch in body {
        buffer = (buffer << bits_per_char) | index_in(alphabet, ch)?;
        bits += bits_per_char;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
        }
    }
    // A whole unused character, or a set bit after the last byte, is an encoding
    // no byte string produces.
    if bits >= bits_per_char || buffer & ((1 << bits) - 1) != 0 {
        return None;
    }
    Some(out)
}

fn decode_base58btc(body: &[u8]) -> Option<Vec<u8>> {
    let mut little_endian: Vec<u8> = Vec::with_capacity(body.len());
    for &ch in body {
        let mut carry = index_in(BASE58, ch)?;
        for byte in &mut little_endian {
            carry += u32::from(*byte) * 58;
            *byte = (carry & 0xff) as u8;
            carry >>= 8;
        }
        if carry > 0 {
            little_endian.push(carry as u8);
        }
    }
    // Each leading '1' stands for a leading zero byte.
    let zeros = body.iter().take_while(|&&ch| ch == b'1').count();
    little_endian.resize(little_endian.len() + zeros, 0);
    little_endian.reverse();
    Some(little_endian)
}
