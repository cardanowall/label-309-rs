//! The streaming seal and open (`seal_stream` / `unwrap_stream` and the
//! passphrase pair `passphrase_seal_stream` / `passphrase_open_stream`)
//! against the buffered functions.
//!
//! A stream must produce the bytes the buffered path produces for the same
//! inputs and recover the same plaintext, however its source cuts the bytes
//! into reads. Two oracles pin this:
//!
//! 1. The shared vectors (`wrap-*`, `passphrase-n1`): sealing a vector's
//!    plaintext as a stream gives its `expected_ciphertext_hex`, and opening
//!    that ciphertext as a stream gives `expected_plaintext_hex`.
//! 2. The buffered seal across the chunk-boundary sizes: an empty input, a
//!    last chunk of full size, an exact multiple of the chunk size, and the
//!    lengths next to them.
//!
//! The ways a stream ends early are pinned by the shared `stream-endings`
//! vectors; here are the endings that are the caller's own: a cancelled
//! stream, a source that fails, and a target that fails when it is written to
//! or when it is flushed.

mod common;

use std::cell::Cell;
use std::collections::BTreeMap;
use std::io::{self, BufWriter, Read, Write};

use cardanowall::hash::sha256;
use cardanowall::hex;
use cardanowall::sealed_poe::stream::CHUNK_SIZE;
use cardanowall::sealed_poe::testing::{
    ecies_sealed_poe_wrap_deterministic, passphrase_seal_stream_deterministic,
    passphrase_sealed_poe_seal_deterministic, seal_stream_deterministic, FixedPassphraseSecrets,
    FixedSealSecrets,
};
use cardanowall::sealed_poe::{
    passphrase_open_stream, passphrase_seal_stream, seal_stream, unwrap_stream, x25519_public_key,
    PassphraseOpenLimits, PassphraseOpenStreamArgs, PassphraseParams, PassphraseSealArgs,
    PassphraseSealStreamArgs, PassphraseSealedEnvelope, RecipientSecretKeys, SealStreamArgs,
    SealedEnvelope, SealedKem, SealedStreamError, UnwrapStreamArgs, WrapArgs,
};
use common::{
    crypto_core_fixtures, hashes_of, hex_list_of, hex_of, passphrase_params_of, read_fixture_json,
};
use serde_json::Value;

fn fixture(name: &str) -> Value {
    read_fixture_json(&crypto_core_fixtures().join("sealed-poe").join(name))
}

fn content_hashes(content: &[u8]) -> BTreeMap<String, Vec<u8>> {
    BTreeMap::from([("sha2-256".to_string(), sha256(content).to_vec())])
}

fn patterned(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

/// A source that hands out at most `size` bytes per read, so that the stream
/// is driven across read boundaries that do not line up with the chunk grid.
struct Reads<'a> {
    rest: &'a [u8],
    size: usize,
}

impl<'a> Reads<'a> {
    fn new(bytes: &'a [u8], size: usize) -> Self {
        Self {
            rest: bytes,
            size: size.max(1),
        }
    }
}

impl Read for Reads<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.rest.len().min(self.size).min(buf.len());
        buf[..n].copy_from_slice(&self.rest[..n]);
        self.rest = &self.rest[n..];
        Ok(n)
    }
}

// --------------------------------------------------------------------------
// The shared wrap-* vectors
// --------------------------------------------------------------------------

/// Seal one `wrap-*` vector as a stream at several read sizes and open the
/// pinned ciphertext as a stream: the bytes are the vector's both ways, and
/// the envelope is the one the buffered seal gives.
fn assert_wrap_vector_streams(name: &str, kem: SealedKem) {
    let v = &fixture(name)["vector"];
    let recipients = hex_list_of(v, "recipient_publics_hex");
    let hashes = hashes_of(v);
    let cek = hex_of(v, "cek_hex");
    let nonce = hex_of(v, "nonce_hex");
    let plaintext = hex_of(v, "plaintext_hex");
    let expected_ciphertext = hex_of(v, "expected_ciphertext_hex");
    // The per-slot secrets and the recipient secret are X25519 scalars on the
    // classical path and X-Wing seeds on the hybrid one.
    let (ephemeral_field, secrets_field) = match kem {
        SealedKem::X25519 => ("ephemeral_secrets_hex", "recipient_secrets_hex"),
        SealedKem::Mlkem768X25519 => ("eseeds_hex", "recipient_seeds_hex"),
    };
    let ephemeral_secrets = hex_list_of(v, ephemeral_field);
    let fixed = || FixedSealSecrets {
        cek: &cek,
        nonce: &nonce,
        ephemeral_secrets: &ephemeral_secrets,
    };

    let buffered = ecies_sealed_poe_wrap_deterministic(
        WrapArgs {
            plaintext: &plaintext,
            hashes: &hashes,
            recipient_public_keys: &recipients,
            kem,
        },
        fixed(),
    )
    .expect("buffered wrap");

    for read_size in [1, 7, 31, plaintext.len()] {
        let mut ciphertext = Vec::new();
        let envelope = seal_stream_deterministic(
            SealStreamArgs {
                plaintext: Reads::new(&plaintext, read_size),
                ciphertext_out: &mut ciphertext,
                hashes: &hashes,
                recipient_public_keys: &recipients,
                kem,
                cancel: None,
            },
            fixed(),
        )
        .expect("streaming seal");
        assert_eq!(
            hex::encode(&ciphertext),
            hex::encode(&expected_ciphertext),
            "{name}: ciphertext at read size {read_size}"
        );
        assert_eq!(envelope, buffered.envelope, "{name}: envelope");
    }

    let secret = hex_list_of(v, secrets_field).remove(0);
    for read_size in [1, 7, 65_537, expected_ciphertext.len()] {
        let mut recovered = Vec::new();
        unwrap_stream(UnwrapStreamArgs {
            envelope: &buffered.envelope,
            ciphertext: Reads::new(&expected_ciphertext, read_size),
            plaintext_out: &mut recovered,
            hashes: &hashes,
            keys: RecipientSecretKeys::Single(&secret),
            cancel: None,
        })
        .expect("streaming unwrap");
        assert_eq!(
            recovered,
            hex_of(v, "expected_plaintext_hex"),
            "{name}: plaintext at read size {read_size}"
        );
    }
}

#[test]
fn wrap_x25519_vectors_seal_and_unwrap_byte_identically_when_streamed() {
    assert_wrap_vector_streams("wrap-n3.json", SealedKem::X25519);
    assert_wrap_vector_streams("wrap-n1-empty.json", SealedKem::X25519);
    assert_wrap_vector_streams("wrap-n32.json", SealedKem::X25519);
}

#[test]
fn wrap_hybrid_vectors_seal_and_unwrap_byte_identically_when_streamed() {
    assert_wrap_vector_streams("wrap-hybrid-n1.json", SealedKem::Mlkem768X25519);
    assert_wrap_vector_streams("wrap-hybrid-n3.json", SealedKem::Mlkem768X25519);
}

// --------------------------------------------------------------------------
// Chunk-boundary sizes against the buffered seal
// --------------------------------------------------------------------------

/// One classical recipient and fixed secrets, so that the buffered and the
/// streamed seal of the same content can be compared byte for byte.
struct SlotsInputs {
    secret: [u8; 32],
    recipients: Vec<Vec<u8>>,
    cek: Vec<u8>,
    nonce: Vec<u8>,
    ephemeral_secrets: Vec<Vec<u8>>,
}

impl SlotsInputs {
    fn new() -> Self {
        let secret = [0x09u8; 32];
        Self {
            secret,
            recipients: vec![x25519_public_key(&secret).unwrap().to_vec()],
            cek: vec![0x5a; 32],
            nonce: vec![0x42; 24],
            ephemeral_secrets: vec![vec![0x07; 32]],
        }
    }

    fn fixed(&self) -> FixedSealSecrets<'_> {
        FixedSealSecrets {
            cek: &self.cek,
            nonce: &self.nonce,
            ephemeral_secrets: &self.ephemeral_secrets,
        }
    }

    /// The buffered seal of `plaintext`: the envelope and the ciphertext.
    fn sealed(&self, plaintext: &[u8]) -> (SealedEnvelope, Vec<u8>) {
        let sealed = ecies_sealed_poe_wrap_deterministic(
            WrapArgs {
                plaintext,
                hashes: &content_hashes(plaintext),
                recipient_public_keys: &self.recipients,
                kem: SealedKem::X25519,
            },
            self.fixed(),
        )
        .expect("buffered wrap");
        (sealed.envelope, sealed.ciphertext)
    }
}

const BOUNDARY_SIZES: [usize; 7] = [
    0,
    1,
    CHUNK_SIZE - 1,
    CHUNK_SIZE,
    CHUNK_SIZE + 1,
    2 * CHUNK_SIZE,
    2 * CHUNK_SIZE + 4242,
];

#[test]
fn streamed_ciphertext_equals_buffered_across_the_chunk_boundary_sizes() {
    let inputs = SlotsInputs::new();
    // Read sizes that cut across the chunk grid: tiny, just below, just above
    // and on it.
    let read_sizes = [1, 65_535, 65_537, CHUNK_SIZE, 2 * CHUNK_SIZE];

    for size in BOUNDARY_SIZES {
        let plaintext = patterned(size);
        let hashes = content_hashes(&plaintext);
        let (envelope, buffered) = inputs.sealed(&plaintext);

        for read_size in read_sizes {
            let mut streamed = Vec::new();
            let stream_envelope = seal_stream_deterministic(
                SealStreamArgs {
                    plaintext: Reads::new(&plaintext, read_size),
                    ciphertext_out: &mut streamed,
                    hashes: &hashes,
                    recipient_public_keys: &inputs.recipients,
                    kem: SealedKem::X25519,
                    cancel: None,
                },
                inputs.fixed(),
            )
            .expect("streaming seal");
            assert!(
                streamed == buffered,
                "size {size}, read size {read_size}: ciphertext"
            );
            assert_eq!(stream_envelope, envelope, "size {size}: envelope");

            let mut recovered = Vec::new();
            unwrap_stream(UnwrapStreamArgs {
                envelope: &envelope,
                ciphertext: Reads::new(&buffered, read_size),
                plaintext_out: &mut recovered,
                hashes: &hashes,
                keys: RecipientSecretKeys::Single(&inputs.secret),
                cancel: None,
            })
            .expect("streaming unwrap");
            assert!(
                recovered == plaintext,
                "size {size}, read size {read_size}: plaintext"
            );
        }
    }
}

/// The public streaming seal draws its own secrets; what it writes opens to
/// the content under the envelope it returns.
#[test]
fn the_public_streaming_seal_round_trips() {
    let inputs = SlotsInputs::new();
    let plaintext = patterned(CHUNK_SIZE + 100);
    let hashes = content_hashes(&plaintext);

    let mut ciphertext = Vec::new();
    let envelope = seal_stream(SealStreamArgs {
        plaintext: Reads::new(&plaintext, 4096),
        ciphertext_out: &mut ciphertext,
        hashes: &hashes,
        recipient_public_keys: &inputs.recipients,
        kem: SealedKem::X25519,
        cancel: None,
    })
    .expect("streaming seal");

    let mut recovered = Vec::new();
    unwrap_stream(UnwrapStreamArgs {
        envelope: &envelope,
        ciphertext: Reads::new(&ciphertext, 4096),
        plaintext_out: &mut recovered,
        hashes: &hashes,
        keys: RecipientSecretKeys::Single(&inputs.secret),
        cancel: None,
    })
    .expect("streaming unwrap");
    assert!(recovered == plaintext);
}

// --------------------------------------------------------------------------
// The passphrase path
// --------------------------------------------------------------------------

const PASSPHRASE: &str = "correct horse battery staple";
const PASSPHRASE_SALT: [u8; 16] = [0x55; 16];
const PASSPHRASE_NONCE: [u8; 24] = [0x66; 24];
const FLOOR_PARAMS: PassphraseParams = PassphraseParams {
    m: 65536,
    t: 3,
    p: 1,
};

fn fixed_passphrase_secrets() -> FixedPassphraseSecrets<'static> {
    FixedPassphraseSecrets {
        salt: &PASSPHRASE_SALT,
        nonce: &PASSPHRASE_NONCE,
    }
}

fn open_passphrase_stream(
    envelope: &PassphraseSealedEnvelope,
    blob: &[u8],
    hashes: &BTreeMap<String, Vec<u8>>,
    read_size: usize,
) -> Vec<u8> {
    let mut recovered = Vec::new();
    passphrase_open_stream(PassphraseOpenStreamArgs {
        envelope,
        blob: Reads::new(blob, read_size),
        plaintext_out: &mut recovered,
        passphrase: PASSPHRASE,
        hashes,
        limits: PassphraseOpenLimits::default(),
        cancel: None,
    })
    .expect("streaming passphrase open");
    recovered
}

#[test]
fn passphrase_n1_vector_seals_and_opens_byte_identically_when_streamed() {
    let corpus = fixture("passphrase-n1.json");
    let v = &corpus["vector"];
    let passphrase = v["passphrase"].as_str().expect("passphrase");
    let hashes = hashes_of(v);
    let plaintext = hex_of(v, "plaintext_hex");
    let expected_blob = hex_of(v, "expected_ciphertext_hex");
    let salt = hex_of(v, "salt_hex");
    let nonce = hex_of(v, "nonce_hex");

    let mut blob = Vec::new();
    let envelope = passphrase_seal_stream_deterministic(
        PassphraseSealStreamArgs {
            plaintext: Reads::new(&plaintext, 7),
            blob_out: &mut blob,
            hashes: &hashes,
            passphrase,
            params: Some(passphrase_params_of(&v["params"])),
            cancel: None,
        },
        FixedPassphraseSecrets {
            salt: &salt,
            nonce: &nonce,
        },
    )
    .expect("streaming passphrase seal");
    assert_eq!(hex::encode(&blob), hex::encode(&expected_blob));

    let mut recovered = Vec::new();
    passphrase_open_stream(PassphraseOpenStreamArgs {
        envelope: &envelope,
        blob: Reads::new(&expected_blob, 31),
        plaintext_out: &mut recovered,
        passphrase,
        hashes: &hashes,
        limits: PassphraseOpenLimits::default(),
        cancel: None,
    })
    .expect("streaming passphrase open");
    assert_eq!(recovered, hex_of(v, "expected_plaintext_hex"));
}

#[test]
fn streamed_passphrase_blob_equals_buffered_across_the_chunk_boundary_sizes() {
    // Every seal and every opening derives the key, so each size takes one
    // read size, and the read sizes go round the sizes.
    let read_sizes = [1, 65_535, 65_537, CHUNK_SIZE, 2 * CHUNK_SIZE];

    for (i, size) in BOUNDARY_SIZES.into_iter().enumerate() {
        let read_size = read_sizes[i % read_sizes.len()];
        let plaintext = patterned(size);
        let hashes = content_hashes(&plaintext);
        let buffered = passphrase_sealed_poe_seal_deterministic(
            PassphraseSealArgs {
                plaintext: &plaintext,
                hashes: &hashes,
                passphrase: PASSPHRASE,
                params: Some(FLOOR_PARAMS),
            },
            fixed_passphrase_secrets(),
        )
        .expect("buffered passphrase seal");

        let mut streamed = Vec::new();
        let envelope = passphrase_seal_stream_deterministic(
            PassphraseSealStreamArgs {
                plaintext: Reads::new(&plaintext, read_size),
                blob_out: &mut streamed,
                hashes: &hashes,
                passphrase: PASSPHRASE,
                params: Some(FLOOR_PARAMS),
                cancel: None,
            },
            fixed_passphrase_secrets(),
        )
        .expect("streaming passphrase seal");
        assert!(
            streamed == buffered.blob,
            "size {size}, read size {read_size}: blob"
        );
        assert_eq!(envelope, buffered.envelope, "size {size}: envelope");

        let recovered = open_passphrase_stream(&envelope, &buffered.blob, &hashes, read_size);
        assert!(
            recovered == plaintext,
            "size {size}, read size {read_size}: plaintext"
        );
    }
}

/// The public streaming passphrase seal draws its own salt and nonce and
/// states them, with the default parameters, in the envelope it returns.
#[test]
fn the_public_streaming_passphrase_seal_round_trips() {
    let plaintext = patterned(CHUNK_SIZE + 100);
    let hashes = content_hashes(&plaintext);

    let mut blob = Vec::new();
    let envelope = passphrase_seal_stream(PassphraseSealStreamArgs {
        plaintext: Reads::new(&plaintext, 4096),
        blob_out: &mut blob,
        hashes: &hashes,
        passphrase: PASSPHRASE,
        params: None,
        cancel: None,
    })
    .expect("streaming passphrase seal");
    assert_eq!(envelope.passphrase.params, PassphraseParams::default());

    assert!(open_passphrase_stream(&envelope, &blob, &hashes, 4096) == plaintext);
}

// --------------------------------------------------------------------------
// Endings that are the caller's own
// --------------------------------------------------------------------------

/// The four streams over the same two-chunk content, each run with the given
/// source and target wrappers and cancel closure.
struct Streams {
    inputs: SlotsInputs,
    plaintext: Vec<u8>,
    hashes: BTreeMap<String, Vec<u8>>,
    envelope: SealedEnvelope,
    ciphertext: Vec<u8>,
    passphrase_envelope: PassphraseSealedEnvelope,
    blob: Vec<u8>,
}

impl Streams {
    fn new() -> Self {
        let inputs = SlotsInputs::new();
        let plaintext = patterned(2 * CHUNK_SIZE);
        let hashes = content_hashes(&plaintext);
        let (envelope, ciphertext) = inputs.sealed(&plaintext);
        let sealed = passphrase_sealed_poe_seal_deterministic(
            PassphraseSealArgs {
                plaintext: &plaintext,
                hashes: &hashes,
                passphrase: PASSPHRASE,
                params: Some(FLOOR_PARAMS),
            },
            fixed_passphrase_secrets(),
        )
        .expect("buffered passphrase seal");
        Self {
            inputs,
            plaintext,
            hashes,
            envelope,
            ciphertext,
            passphrase_envelope: sealed.envelope,
            blob: sealed.blob,
        }
    }

    /// Run all four streams; `source` wraps what a stream reads, `target`
    /// stands in for what it writes. Returns how each ended, in the order
    /// seal, unwrap, passphrase seal, passphrase open.
    fn run<'a, R: Read, W: Write>(
        &'a self,
        source: impl Fn(&'a [u8]) -> R,
        target: impl Fn() -> W,
        cancel: Option<&dyn Fn() -> bool>,
    ) -> [Result<(), SealedStreamError>; 4] {
        [
            seal_stream(SealStreamArgs {
                plaintext: source(&self.plaintext),
                ciphertext_out: target(),
                hashes: &self.hashes,
                recipient_public_keys: &self.inputs.recipients,
                kem: SealedKem::X25519,
                cancel,
            })
            .map(|_| ()),
            unwrap_stream(UnwrapStreamArgs {
                envelope: &self.envelope,
                ciphertext: source(&self.ciphertext),
                plaintext_out: target(),
                hashes: &self.hashes,
                keys: RecipientSecretKeys::Single(&self.inputs.secret),
                cancel,
            }),
            passphrase_seal_stream(PassphraseSealStreamArgs {
                plaintext: source(&self.plaintext),
                blob_out: target(),
                hashes: &self.hashes,
                passphrase: PASSPHRASE,
                params: Some(FLOOR_PARAMS),
                cancel,
            })
            .map(|_| ()),
            passphrase_open_stream(PassphraseOpenStreamArgs {
                envelope: &self.passphrase_envelope,
                blob: source(&self.blob),
                plaintext_out: target(),
                passphrase: PASSPHRASE,
                hashes: &self.hashes,
                limits: PassphraseOpenLimits::default(),
                cancel,
            }),
        ]
    }
}

const STREAM_NAMES: [&str; 4] = ["seal", "unwrap", "passphrase seal", "passphrase open"];

#[test]
fn a_cancelled_stream_ends_as_cancelled() {
    let streams = Streams::new();
    let cancel = || true;
    let endings = streams.run(|bytes| Reads::new(bytes, 4096), Vec::new, Some(&cancel));
    for (name, ending) in STREAM_NAMES.iter().zip(endings) {
        assert!(
            matches!(ending, Err(SealedStreamError::Cancelled)),
            "{name}: {ending:?}"
        );
    }
}

/// A source that fails with its own error once `good` bytes were read.
struct FailingSource<'a> {
    reads: Reads<'a>,
    good: usize,
}

impl Read for FailingSource<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.good == 0 {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "the source broke",
            ));
        }
        let limit = buf.len().min(self.good);
        let n = self.reads.read(&mut buf[..limit])?;
        self.good -= n;
        Ok(n)
    }
}

#[test]
fn the_error_of_a_failing_source_passes_through_as_it_is() {
    let streams = Streams::new();
    let endings = streams.run(
        |bytes| FailingSource {
            reads: Reads::new(bytes, 4096),
            good: CHUNK_SIZE + 500,
        },
        Vec::new,
        None,
    );
    for (name, ending) in STREAM_NAMES.iter().zip(endings) {
        let Err(SealedStreamError::Source(error)) = ending else {
            panic!("{name}: {ending:?}");
        };
        assert_eq!(error.kind(), io::ErrorKind::ConnectionReset, "{name}");
        assert_eq!(error.to_string(), "the source broke", "{name}");
    }
}

/// A target that refuses every write with its own error.
struct FullTarget;

impl Write for FullTarget {
    fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
        Err(io::Error::new(
            io::ErrorKind::StorageFull,
            "the target is full",
        ))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn the_error_of_a_failing_target_passes_through_as_it_is() {
    let streams = Streams::new();
    let endings = streams.run(|bytes| Reads::new(bytes, 4096), || FullTarget, None);
    for (name, ending) in STREAM_NAMES.iter().zip(endings) {
        let Err(SealedStreamError::Target(error)) = ending else {
            panic!("{name}: {ending:?}");
        };
        assert_eq!(error.kind(), io::ErrorKind::StorageFull, "{name}");
        assert_eq!(error.to_string(), "the target is full", "{name}");
    }
}

/// A buffering writer takes every chunk and meets its target only when it is
/// flushed. A stream that returned without flushing would report success, and
/// the writer would lose the failure when it is dropped.
#[test]
fn a_write_that_fails_when_the_target_is_flushed_fails_the_stream() {
    let streams = Streams::new();
    let endings = streams.run(
        |bytes| Reads::new(bytes, 4096),
        || BufWriter::with_capacity(4 * CHUNK_SIZE, FullTarget),
        None,
    );
    for (name, ending) in STREAM_NAMES.iter().zip(endings) {
        let Err(SealedStreamError::Target(error)) = ending else {
            panic!("{name}: {ending:?}");
        };
        assert_eq!(error.kind(), io::ErrorKind::StorageFull, "{name}");
    }
}

/// A target that takes every write and counts what it was given and how often
/// it was flushed.
struct Counted<'a> {
    written: &'a Cell<usize>,
    flushes: &'a Cell<usize>,
}

impl Write for Counted<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.written.set(self.written.get() + buf.len());
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.flushes.set(self.flushes.get() + 1);
        Ok(())
    }
}

/// A source one byte short of the whole fails each stream after its first
/// chunk went out: the target holds output that must be discarded, and it is
/// not flushed.
#[test]
fn a_stream_that_fails_does_not_flush_its_target() {
    let streams = Streams::new();
    let written = Cell::new(0);
    let flushes = Cell::new(0);
    let endings = streams.run(
        |bytes| Reads::new(&bytes[..bytes.len() - 1], 4096),
        || Counted {
            written: &written,
            flushes: &flushes,
        },
        None,
    );
    for (name, ending) in STREAM_NAMES.iter().zip(endings) {
        assert!(ending.is_err(), "{name}: {ending:?}");
    }
    assert!(
        written.get() >= 4 * CHUNK_SIZE,
        "every stream wrote a chunk"
    );
    assert_eq!(flushes.get(), 0);
}
