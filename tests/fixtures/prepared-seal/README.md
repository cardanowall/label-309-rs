# Prepared-seal cross-SDK parity vectors

Canonical vectors for the SDK-level portable `prepared_seal_json_v1`
artifact and its derivations. The TypeScript and Python SDKs consume
byte-identical copies of these files; any edit here must be mirrored to
those copies in lockstep.

Each vector pins, for a fully deterministic `seal_prepare` run:

- the exact `prepared_seal_json_v1` serialization (`prepared_seal_json`) —
  compact UTF-8 JSON, keys sorted lexicographically by byte order at every
  nesting level, byte fields as unpadded base64url;
- the `prepared_sha256` fingerprint (lowercase-hex SHA-256 of the canonical
  form with the `prepared_sha256` member omitted);
- each `item_id` (lowercase-hex SHA-256 of that item's ciphertext);
- the canonical record bytes (`record_hex`) assembled from the prepared
  material with the listed `uris`, no `supersedes`, and no signer.

Determinism comes from the counter byte source declared in
`deterministic_rng`: byte `n` of the stream is `(start + n) mod 256`. The
prepare consumes it in item order — content key, nonce, per-slot KEM
material, then the slot-shuffle draws — exactly as the sealed-PoE wrap
draws randomness. Recipient public keys are derived from the listed
32-byte seeds and pinned alongside them.

A vector pins its plaintext-hash claim either as a single `hash_alg` string
(the single-hash vectors) or as a plural `hash_algs` array. The co-hash
vector (`single-item-cohash-mlkem768x25519.json`) carries `["sha2-256",
"blake2b-256"]`: the two-entry `hashes` map binds both digests into the
slots MAC, so it changes the slots MAC, the record bytes, and the
`prepared_sha256` fingerprint relative to the single-hash vector over the
same shape.

## The passphrase vector

`single-item-passphrase.json` covers the passphrase seal path: the content
key is delivered through an Argon2id-stretched shared passphrase instead of
per-recipient KEM slots, so the envelope carries a `passphrase` block
(`{alg, salt, params}`) rather than `slots` / `slots_mac` / `kem`.

The prepared passphrase seal has a portable form of its own,
`prepared_passphrase_seal_json_v1`, under the same rules as
`prepared_seal_json_v1`: compact UTF-8 JSON, keys sorted by byte order at
every nesting level, byte fields as unpadded base64url, and the canonical
form as the only accepted one. It holds the ciphertext, the content hashes
and the envelope of each item, and never the passphrase. The vector pins:

- `prepared_seal_json`: the exact `prepared_passphrase_seal_json_v1`
  serialization. Its members are `version`, `items` (each with `item_id`,
  `ciphertext`, `hashes` and `envelope`; the envelope holds `scheme`, `aead`,
  `nonce` and `passphrase` with `alg`, `salt` and the `params` `m`, `t`, `p`)
  and `prepared_sha256`;
- `prepared_sha256`: the lowercase-hex SHA-256 of that canonical form with
  the `prepared_sha256` member omitted;
- `item_ids`: lowercase-hex SHA-256 of each `commitment(32) || STREAM`
  ciphertext blob;
- `record_hex`: the canonical record bytes over the listed `uris`, no
  `supersedes`, no signer.

The vector fixes the shared `passphrase` and the Argon2id `params` at the
producer defaults (`m = 65536`, `t = 3`, `p = 4`); the counter rng is drawn
salt (16 bytes) then nonce (24 bytes) per item. The TypeScript and Python
twins mirror this file byte-for-byte and must reproduce every pinned value.
