//! Records, the transactions that carry them, and explorers that serve
//! those transactions.

use std::collections::BTreeMap;

use cardanowall::cbor::{encode_canonical_cbor, CborValue};
use cardanowall::hash::{blake2b256, sha256};
use cardanowall::poe_standard::{
    encode_poe_record, EncScheme1, EncodeRecordOptions, EncryptionEnvelope, ItemEntry,
    MerkleCommit, PassphraseBlock, PoeRecord, Slot,
};
use cardanowall::sealed_poe::testing::{ecies_sealed_poe_wrap_deterministic, FixedSealSecrets};
use cardanowall::sealed_poe::{
    ecies_sealed_poe_wrap, passphrase_sealed_poe_seal, x25519_public_key, PassphraseParams,
    PassphraseSealArgs, PassphraseSealedEnvelope, SealedEnvelope, SealedKem, SealedSlots, WrapArgs,
};
use cardanowall::verifier::{VerifyReport, VerifyResolvedInput};
use serde_json::json;

use super::net::Reply;
use super::{crypto_core_fixtures, hashes_of, hex_of, passphrase_envelope_of, read_fixture_json};

pub const KOIOS: &str = "https://koios.example/api/v1";
pub const GATEWAY: &str = "https://gw.example";
pub const SECOND_GATEWAY: &str = "https://gw2.example";
pub const BLOCK_TIME: u64 = 1_700_000_000;
pub const BLOCK_SLOT: u64 = 1500;

/// A 43-character Arweave transaction id made of one repeated character.
pub fn txid(fill: char) -> String {
    std::iter::repeat_n(fill, 43).collect()
}

/// The `ar://` URI of [`txid`].
pub fn ar(fill: char) -> String {
    format!("ar://{}", txid(fill))
}

/// The address [`GATEWAY`] serves [`ar`] at.
pub fn at_gateway(fill: char) -> String {
    format!("{GATEWAY}/{}", txid(fill))
}

/// A plain item that commits to the SHA-256 digest of `content`.
pub fn item_of(content: &[u8], uris: &[String]) -> ItemEntry {
    ItemEntry {
        hashes: vec![("sha2-256".to_string(), sha256(content).to_vec())],
        uris: (!uris.is_empty()).then(|| uris.to_vec()),
        enc: None,
    }
}

/// A record of the given items.
pub fn record_of(items: Vec<ItemEntry>) -> PoeRecord {
    PoeRecord {
        v: 1,
        items: Some(items),
        ..PoeRecord::default()
    }
}

/// A record of the given Merkle commitments, and of items when there are
/// any.
pub fn record_with_merkle(items: Vec<ItemEntry>, merkle: Vec<MerkleCommit>) -> PoeRecord {
    PoeRecord {
        v: 1,
        items: (!items.is_empty()).then_some(items),
        merkle: Some(merkle),
        ..PoeRecord::default()
    }
}

/// The canonical body of a record.
pub fn body_of(record: &PoeRecord) -> Vec<u8> {
    encode_poe_record(record, &EncodeRecordOptions::default()).expect("the record encodes")
}

/// The label 309 value a record body is carried in: byte strings of at most
/// 64 bytes.
pub fn chunk_array(body: &[u8]) -> CborValue {
    CborValue::Array(
        body.chunks(64)
            .map(|chunk| CborValue::Bytes(chunk.to_vec()))
            .collect(),
    )
}

/// A transaction that carries `record_body` under label 309: the body
/// commits to the auxiliary data under key 7, and carries `body_fields`
/// beside it (keys in ascending order, none of them 7). Returns the
/// transaction hash and the transaction.
pub fn tx_carrying(record_body: &[u8], body_fields: &[(u64, CborValue)]) -> (String, Vec<u8>) {
    let aux = CborValue::Map(vec![(CborValue::Unsigned(309), chunk_array(record_body))]);
    let aux_bytes = encode_canonical_cbor(&aux).expect("the auxiliary data encodes");
    let mut fields: Vec<(u64, CborValue)> = body_fields.to_vec();
    fields.push((7, CborValue::Bytes(blake2b256(&aux_bytes).to_vec())));
    fields.sort_by_key(|(key, _)| *key);
    let body = CborValue::Map(
        fields
            .into_iter()
            .map(|(key, value)| (CborValue::Unsigned(key), value))
            .collect(),
    );
    let body_bytes = encode_canonical_cbor(&body).expect("the body encodes");
    let tx_hash = cardanowall::hex::encode(&blake2b256(&body_bytes));

    // Put together byte by byte, so that the body and the auxiliary data are
    // exactly the bytes hashed above.
    let mut tx: Vec<u8> = vec![0x84];
    tx.extend_from_slice(&body_bytes);
    tx.push(0xa0); // an empty witness set
    tx.push(0xf5); // is_valid
    tx.extend_from_slice(&aux_bytes);
    (tx_hash, tx)
}

/// What a Koios explorer at `base` answers about a transaction that lies
/// `depth` blocks deep.
pub fn koios_serving(base: &str, tx_hash: &str, tx: &[u8], depth: u64) -> Vec<(String, Reply)> {
    vec![
        (
            format!("{base}/tx_cbor"),
            Reply::json(&json!([{ "tx_hash": tx_hash, "cbor": cardanowall::hex::encode(tx) }])),
        ),
        (
            format!("{base}/tx_info"),
            Reply::json(&json!([{
                "tx_hash": tx_hash,
                "tx_timestamp": BLOCK_TIME,
                "absolute_slot": BLOCK_SLOT,
                "block_height": 100,
            }])),
        ),
        (
            format!("{base}/tip"),
            Reply::json(&json!([{ "block_height": 100 + depth - 1 }])),
        ),
    ]
}

/// The input of a run over `record` whose transaction lies 20 blocks deep,
/// with [`GATEWAY`] as the one Arweave gateway.
pub fn resolved_input(record: &PoeRecord) -> VerifyResolvedInput<'static> {
    let mut input = VerifyResolvedInput::new("00".repeat(32), body_of(record), 20, BLOCK_TIME);
    input.arweave_gateway_chain = Some(vec![GATEWAY.to_string()]);
    input
}

/// The issues of a report as `CODE severity path`.
pub fn issue_lines(report: &VerifyReport) -> Vec<String> {
    report
        .issues
        .iter()
        .map(|issue| {
            let path: Vec<String> = issue
                .path
                .iter()
                .map(|segment| match segment {
                    cardanowall::poe_standard::PathSegment::Key(name) => name.clone(),
                    cardanowall::poe_standard::PathSegment::Index(index) => index.to_string(),
                })
                .collect();
            let severity = match issue.severity {
                cardanowall::poe_standard::Severity::Error => "error",
                cardanowall::poe_standard::Severity::Warning => "warning",
                cardanowall::poe_standard::Severity::Info => "info",
            };
            format!("{} {severity} {}", issue.code.code(), path.join("."))
        })
        .collect()
}

/// The codes of the issues of a report, in the order of the report.
pub fn issue_codes(report: &VerifyReport) -> Vec<&'static str> {
    report
        .issues
        .iter()
        .map(|issue| issue.code.code())
        .collect()
}

/// The digests an item commits to, as the crypto layer takes them.
pub fn hashes_of_content(content: &[u8]) -> BTreeMap<String, Vec<u8>> {
    BTreeMap::from([("sha2-256".to_string(), sha256(content).to_vec())])
}

/// The record `enc` block of a slots-path envelope.
pub fn enc_of(envelope: &SealedEnvelope) -> EncryptionEnvelope {
    let slots = match &envelope.slots {
        SealedSlots::X25519(slots) => slots
            .iter()
            .map(|slot| Slot {
                epk: Some(slot.epk.clone()),
                kem_ct: None,
                wrap: Some(slot.wrap.clone()),
            })
            .collect(),
        SealedSlots::Mlkem768X25519(slots) => slots
            .iter()
            .map(|slot| Slot {
                epk: None,
                kem_ct: Some(slot.kem_ct.clone()),
                wrap: Some(slot.wrap.clone()),
            })
            .collect(),
    };
    EncryptionEnvelope::Scheme1(EncScheme1 {
        scheme: 1,
        aead: envelope.aead.clone(),
        nonce: envelope.nonce.clone(),
        kem: Some(envelope.kem.clone()),
        slots: Some(slots),
        slots_mac: Some(envelope.slots_mac.clone()),
        passphrase: None,
    })
}

/// The record `enc` block of a passphrase-path envelope.
pub fn passphrase_enc_of(envelope: &PassphraseSealedEnvelope) -> EncryptionEnvelope {
    let kdf = &envelope.passphrase;
    EncryptionEnvelope::Scheme1(EncScheme1 {
        scheme: 1,
        aead: envelope.aead.clone(),
        nonce: envelope.nonce.clone(),
        kem: None,
        slots: None,
        slots_mac: None,
        passphrase: Some(PassphraseBlock {
            alg: kdf.alg.clone(),
            salt: kdf.salt.clone(),
            params: vec![
                ("m".to_string(), kdf.params.m),
                ("t".to_string(), kdf.params.t),
                ("p".to_string(), kdf.params.p),
            ],
        }),
    })
}

/// A sealed item and the ciphertext that belongs to it.
pub struct Sealed {
    pub item: ItemEntry,
    pub ciphertext: Vec<u8>,
}

/// The recipient secret key number `n` of the tests.
pub fn recipient_key(n: u8) -> Vec<u8> {
    vec![n; 32]
}

/// Seal `plaintext` to the recipient keys `recipients` (see
/// [`recipient_key`]).
pub fn seal_to_keys(plaintext: &[u8], recipients: &[u8], uris: &[String]) -> Sealed {
    let public_keys = public_keys_of(recipients);
    let hashes = hashes_of_content(plaintext);
    let sealed = ecies_sealed_poe_wrap(WrapArgs {
        plaintext,
        hashes: &hashes,
        recipient_public_keys: &public_keys,
        kem: SealedKem::X25519,
    })
    .expect("the seal");
    sealed_with(plaintext, uris, enc_of(&sealed.envelope), sealed.ciphertext)
}

/// An item that commits to `claimed`, with a ciphertext that opens under the
/// item's own envelope to `inside`. No sealing function makes one: a sender
/// who reuses the secrets of one seal for another can.
pub fn seal_other_content_to_keys(
    inside: &[u8],
    claimed: &[u8],
    recipients: &[u8],
    uris: &[String],
) -> Sealed {
    let public_keys = public_keys_of(recipients);
    let ephemeral_secrets: Vec<Vec<u8>> = recipients.iter().map(|n| vec![0x40 + n; 32]).collect();
    let seal = |plaintext: &[u8]| {
        ecies_sealed_poe_wrap_deterministic(
            WrapArgs {
                plaintext,
                hashes: &hashes_of_content(plaintext),
                recipient_public_keys: &public_keys,
                kem: SealedKem::X25519,
            },
            FixedSealSecrets {
                cek: &[0xc1; 32],
                nonce: &[0x24; 24],
                ephemeral_secrets: &ephemeral_secrets,
            },
        )
        .expect("the seal")
    };
    sealed_with(
        claimed,
        uris,
        enc_of(&seal(claimed).envelope),
        seal(inside).ciphertext,
    )
}

/// The smallest Argon2id work the profile admits.
const LEAST_WORK: PassphraseParams = PassphraseParams {
    m: 65536,
    t: 3,
    p: 1,
};

/// Seal `plaintext` to `passphrase`.
pub fn seal_to_passphrase(plaintext: &[u8], passphrase: &str, uris: &[String]) -> Sealed {
    let hashes = hashes_of_content(plaintext);
    let sealed = passphrase_sealed_poe_seal(PassphraseSealArgs {
        plaintext,
        hashes: &hashes,
        passphrase,
        params: Some(LEAST_WORK),
    })
    .expect("the seal");
    sealed_with(
        plaintext,
        uris,
        passphrase_enc_of(&sealed.envelope),
        sealed.blob,
    )
}

/// The twin of [`seal_other_content_to_keys`] for an item sealed to a
/// passphrase, which is returned with it. The key of the stream and the key
/// commitment both depend on the digests of the item, so this one is a
/// published vector and not made here.
pub fn other_content_under_a_passphrase(uris: &[String]) -> (Sealed, String) {
    let corpus = read_fixture_json(&crypto_core_fixtures().join("sealed-poe/content-hashes.json"));
    let vector = corpus["passphrase_open_vectors"]
        .as_array()
        .expect("the vectors")
        .iter()
        .find(|vector| vector["name"] == "passphrase-body-is-other-content")
        .expect("the vector");
    let sealed = Sealed {
        item: ItemEntry {
            hashes: hashes_of(vector).into_iter().collect(),
            uris: Some(uris.to_vec()),
            enc: Some(passphrase_enc_of(&passphrase_envelope_of(
                &vector["envelope"],
            ))),
        },
        ciphertext: hex_of(vector, "ciphertext_hex"),
    };
    let passphrase = vector["passphrase"].as_str().expect("a passphrase");
    (sealed, passphrase.to_string())
}

fn public_keys_of(recipients: &[u8]) -> Vec<Vec<u8>> {
    recipients
        .iter()
        .map(|n| {
            x25519_public_key(&recipient_key(*n))
                .expect("a public key")
                .to_vec()
        })
        .collect()
}

fn sealed_with(
    content: &[u8],
    uris: &[String],
    enc: EncryptionEnvelope,
    ciphertext: Vec<u8>,
) -> Sealed {
    Sealed {
        item: ItemEntry {
            hashes: hashes_of_content(content).into_iter().collect(),
            uris: (!uris.is_empty()).then(|| uris.to_vec()),
            enc: Some(enc),
        },
        ciphertext,
    }
}

/// The one IPFS gateway of the runs that name one.
pub const IPFS: &str = "https://ipfs.example";

/// A CIDv1 of one raw block, in base32: `multihash` is the code of the hash
/// function and the length of the digest as the multihash form writes them.
pub fn raw_cid_under(multihash: &[u8], digest: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut bytes = vec![0x01, 0x55];
    bytes.extend_from_slice(multihash);
    bytes.extend_from_slice(digest);
    let mut text = String::from("b");
    let (mut held, mut bits) = (0u32, 0u32);
    for byte in bytes {
        held = ((held << 8) | u32::from(byte)) & 0xffff;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            text.push(ALPHABET[((held >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        text.push(ALPHABET[((held << (5 - bits)) & 31) as usize] as char);
    }
    text
}

/// The CIDv1 of `content` as one raw block under SHA-256, in base32.
pub fn raw_cid(content: &[u8]) -> String {
    raw_cid_under(&[0x12, 0x20], &sha256(content))
}

/// The CIDv1 of `content` as one raw block under BLAKE2b-256, in base32.
pub fn raw_cid_blake2b(content: &[u8]) -> String {
    raw_cid_under(&[0xa0, 0xe4, 0x02, 0x20], &blake2b256(content))
}

/// The `ipfs://` URI of [`raw_cid`].
pub fn ipfs_uri(content: &[u8]) -> String {
    format!("ipfs://{}", raw_cid(content))
}

/// The address [`IPFS`] serves [`ipfs_uri`] at.
pub fn at_ipfs(content: &[u8]) -> String {
    format!("{IPFS}/ipfs/{}", raw_cid(content))
}

/// Every order of `values`.
pub fn permutations<T: Clone>(values: &[T]) -> Vec<Vec<T>> {
    if values.len() <= 1 {
        return vec![values.to_vec()];
    }
    let mut all = Vec::new();
    for (at, first) in values.iter().enumerate() {
        let mut rest = values.to_vec();
        rest.remove(at);
        for mut tail in permutations(&rest) {
            tail.insert(0, first.clone());
            all.push(tail);
        }
    }
    all
}
