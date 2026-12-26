# Prepared-seal cross-SDK parity vectors

Canonical vectors for the two portable prepared-seal artifacts of the SDKs
and what is derived from them. These files are byte-identical mirrors of
the vectors the Rust and Python SDKs pin; any edit must be mirrored to
those copies in lockstep.

Two ways of sealing share this vector set:

- **Recipient seal** (`single-item-mlkem768x25519`, `multi-item-*`,
  `single-item-cohash-*`): every item sealed to a shared recipient set under
  one KEM, by a deterministic `sealPrepare` run. These pin the
  `prepared_seal_json_v1` artifact. The `single-item-cohash-*` vector hashes
  its item under both `sha2-256` and `blake2b-256`.
- **Passphrase seal** (`single-item-passphrase`): the content key is derived
  from a passphrase with Argon2id, by a deterministic `passphraseSealPrepare`
  run. It pins the `prepared_passphrase_seal_json_v1` artifact. That document
  has no `kem` member, and each item's envelope carries a `passphrase` block
  (`alg`, `params` with `m`, `p`, `t`, and the 16-byte `salt`) in place of
  recipient slots. It never holds the passphrase.

Each vector pins:

- the exact serialization of the artifact (`prepared_seal_json`) — compact
  UTF-8 JSON, keys sorted lexicographically by byte order at every nesting
  level, byte fields as unpadded base64url;
- the `prepared_sha256` fingerprint (lowercase-hex SHA-256 of the canonical
  form with the `prepared_sha256` member omitted);
- each `item_id` (lowercase-hex SHA-256 of that item's ciphertext);
- the canonical record bytes (`record_hex`) assembled from the prepared
  material with the listed `uris`, no `supersedes`, and no signer.

Determinism comes from the counter byte source declared in
`deterministic_rng`: byte `n` of the stream is `(start + n) mod 256`. A
recipient prepare consumes it in item order — content key, nonce, per-slot
KEM material, then the slot-shuffle draws — exactly as the sealed-PoE wrap
draws randomness; a passphrase prepare draws the salt and then the nonce.
Recipient public keys are derived from the listed 32-byte seeds and pinned
alongside them; the passphrase vector lists its `passphrase` and Argon2id
`params` instead.
