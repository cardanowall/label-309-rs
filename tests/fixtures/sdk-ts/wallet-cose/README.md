# wallet-cose shape vectors

Per-wallet `COSE_Sign1` verification vectors, read by
`tests/wallet-cose/verify-fixtures.kat.test.ts`. Six wallet families (Eternl,
Lace, Nami, Typhon, Yoroi, NuFi) × four variants (`positive`,
`tampered-address`, `missing-address`, `wrong-network-header`) = 24 JSON files.

The files are copies of the `wallet-cose/` area of the Label 309 conformance
corpus, which owns them. The Python SDK carries the same copies.

## What the vectors are

They are **synthetic shape vectors**. Each one models the CIP-30 `signData`
wire form of the inline-`cose_key` signing path, and every key in it is derived
from a pinned label. No wallet build produced any of these bytes, so the files
carry no capture date, wallet version or browser string. What they pin is the
byte shape a verifier must accept or reject, not the behaviour of a particular
wallet release.

| File                                      | Purpose                                                                                                                                                       |
| ----------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `<wallet>-cose.json`                      | Positive: the protected-header `address` is the signer's own stake address. The verifier MUST accept.                                                         |
| `<wallet>-cose-tampered-address.json`     | Negative: the `address` is built from a different key than the one that signs. The verifier MUST report `WALLET_ADDRESS_MISMATCH`.                            |
| `<wallet>-cose-missing-address.json`      | Negative: the protected header has no `address` entry. The verifier MUST report `WALLET_ADDRESS_MISMATCH`.                                                    |
| `<wallet>-cose-wrong-network-header.json` | Negative: the `address` holds the signer's own key hash under the testnet header byte `0xe0`, not `0xe1`. The verifier MUST report `WALLET_ADDRESS_MISMATCH`. |
| `_build-shape-vectors.test.ts`            | The recipe: rebuilds all 24 vectors from the pinned inputs and compares them with the files.                                                                  |

All 24 vectors sign the same record body,
`{v: 1, items: [{hashes: {'sha2-256': <32 × 0x00>}}]}`, so they share
`record_body_cbor_hex` and `to_sign_bytes_hex`.

## Vector JSON

```jsonc
{
  "wallet": "eternl", // one of the six lowercase wallet names
  "kind": "shape-vector",
  "cardano_network": "mainnet",
  "note": "<what the vector pins>",
  "record_body_cbor_hex": "<lowercase hex>",
  "to_sign_bytes_hex": "<lowercase hex; first 25 bytes = utf8('cardano-poe-record-sig-v1')>",
  "stake_addr_hex": "<29 bytes; first byte 0xe1>",
  "stake_addr_bech32": "stake1...",
  "cose_sign1_bytes_hex": "<COSE_Sign1 bytes>",
  "cose_key_bytes_hex": "<COSE_Key bytes>",
  "expected_signer_pubkey_hex": "<32 bytes; the key inside cose_key>",
  "expected_normalized_verdict": {
    "index": 0,
    "signer_pub_hex": "<same as expected_signer_pubkey_hex>",
    "signer_type": "wallet-inline-key",
    "ok": true,
    "reason": null,
  },
}
```

A negative vector adds `tamper_variant` and `derived_from` (the positive file of
the same wallet), names its signer in `tamper_signer_pubkey_hex`, and expects
`ok: false` with `reason: "WALLET_ADDRESS_MISMATCH"`.

## How the bytes are derived

A negative is not a byte mutation of a positive: flipping a byte of a signed
message yields `SIGNATURE_INVALID`, which is a different outcome. Each vector is
signed correctly by its own key, and only the address claim is wrong.

```text
seed = HKDF-SHA-256(
  ikm  = utf8("cardanowall-wallet-cose-tamper-v1"),
  salt = utf8(wallet),            // e.g. utf8("eternl")
  info = utf8(<info string>),     // see the table below
  length = 32,
)
pub  = Ed25519 public key of seed
```

| Variant                | Info strings                                                           |
| ---------------------- | ---------------------------------------------------------------------- |
| `positive`             | `positive-signer` (signs; its Blake2b-224 hash forms the address)      |
| `tampered-address`     | `tamper-signer` (signs), `tamper-address` (its hash forms the address) |
| `missing-address`      | `missing-signer` (signs; no address)                                   |
| `wrong-network-header` | `wrong-network-signer` (signs; its hash under header byte `0xe0`)      |

These inputs are frozen together with the corpus. Changing the IKM, a salt or
an info string changes every vector.

## The recipe (`_build-shape-vectors.test.ts`)

```bash
# Default: rebuild every vector and compare it with the file on disk.
pnpm vitest run tests/fixtures/wallet-cose/_build-shape-vectors.test.ts

# UPDATE=1: write the 24 files instead of comparing.
UPDATE=1 pnpm vitest run tests/fixtures/wallet-cose/_build-shape-vectors.test.ts
```

The default mode runs with the test suite. `UPDATE=1` is only the second half of
a change to the conformance corpus: the corpus owns the bytes, and a copy that
differs from it is wrong.
