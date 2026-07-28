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
- each deterministic upload idempotency key
  (`"seal1-" + prepared_sha256[..32] + "-" + <item index>`);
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
(`{alg, salt, params}`) rather than `slots` / `slots_mac` / `kem`, and there
is no recipient-blind material to serialize. The prepared passphrase artifact
therefore has **no portable `to_json` form**, so this vector pins the
byte-deterministic derivations directly instead of a `prepared_seal_json`
string:

- `prepared_sha256` — the passphrase prepare fingerprint,
  `hex(sha256("prepared_passphrase_seal_v1" || item_id_0 || item_id_1 || …))`,
  where each `item_id` is the item's 64-character lowercase-hex string (the
  domain tag and the ids are hashed as ASCII bytes);
- `item_ids` — lowercase-hex SHA-256 of each `commitment(32) || STREAM`
  ciphertext blob;
- `upload_idempotency_keys` — `"pwseal1-" + prepared_sha256[..32] + "-" + <item index>`
  (the recipient path uses the `seal1-` prefix; the passphrase path uses
  `pwseal1-`);
- `record_hex` — the canonical record bytes over the listed `uris`, no
  `supersedes`, no signer.

The vector fixes the shared `passphrase` and the Argon2id `params` at the
producer defaults (`m = 65536`, `t = 3`, `p = 4`); the counter rng is drawn
salt (16 bytes) then nonce (24 bytes) per item. The TypeScript and Python
twins mirror this file byte-for-byte and must reproduce every pinned value.
