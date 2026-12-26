// Recipe for the wallet-cose shape vectors.
//
// The 24 JSON files in this directory are copies of the `wallet-cose/` area of
// the Label 309 conformance corpus. They are synthetic: every key is derived
// from a pinned label, and no wallet build produced any of these bytes. This
// file rebuilds each vector from the inputs listed below.
//
// Two modes:
//   * default (no env): rebuilds every vector and compares it, byte for byte,
//                       with the file on disk.
//   * `UPDATE=1`:       writes the 24 files instead of comparing.
//
// The corpus owns the bytes. The inputs below are frozen with it: changing any
// of them changes every vector, so a rewrite here is only ever the second half
// of a change to the corpus itself.
//   * HKDF-SHA-256 IKM (UTF-8): `cardanowall-wallet-cose-tamper-v1`
//   * Per-wallet salt (UTF-8):  the lowercase wallet name (`eternl`, `lace`,
//                               `nami`, `typhon`, `yoroi`, `nufi`)
//   * Per-vector info (UTF-8):  `positive-signer`, `tamper-signer`,
//                               `tamper-address`, `missing-signer`,
//                               `wrong-network-signer`
//   * Record body: canonical CBOR of
//                  `{ v: 1, items: [{ hashes: { 'sha2-256': <32 × 0x00> } }] }`,
//                  shared by all 24 vectors.
//   * Ed25519 signing is deterministic (RFC 8032 §5.1.6) and canonical CBOR is
//     byte-deterministic (RFC 8949 §4.2.1), so the output has no free input.

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { describe, expect, it } from 'vitest';

import { encodeCanonicalCbor, type CanonicalCborValue } from '@cardanowall/crypto-core/cbor';
import {
  CARDANO_POE_SIG_DOMAIN_PREFIX_BYTES,
  coseSign1Label309Build,
  type CoseHeader,
} from '@cardanowall/crypto-core/cose';
import { blake2b224 } from '@cardanowall/crypto-core/hash';
import { hkdfSha256 } from '@cardanowall/crypto-core/kdf';
import { getPublicKeyEd25519 } from '@cardanowall/crypto-core/sig';
import { encodeRecordBodyForSigning, type PoeRecord } from '@cardanowall/poe-standard';

const UPDATE = process.env['UPDATE'] === '1' || process.env['UPDATE'] === 'true';

const HKDF_IKM = new TextEncoder().encode('cardanowall-wallet-cose-tamper-v1');

const WALLETS = ['eternl', 'lace', 'nami', 'typhon', 'yoroi', 'nufi'] as const;
type Wallet = (typeof WALLETS)[number];

const MAINNET_STAKE_NETWORK_BYTE = 0xe1;
const TESTNET_STAKE_NETWORK_BYTE = 0xe0;
const STAKE_ADDRESS_LENGTH = 29;

const POSITIVE_NOTE =
  'Synthetic deterministic shape-vector: it models the CIP-30 signData wire form of the path-2 (inline cose_key) signing path as this wallet family emits it. The byte shapes are the conformance contract; the bytes were produced from pinned test keys, not captured from a wallet build.';
const TAMPERED_ADDRESS_NOTE =
  'Shape-vector negative: the protected-header address does not recompute from the resolved public key; the verifier MUST reject with WALLET_ADDRESS_MISMATCH.';
const MISSING_ADDRESS_NOTE =
  'Shape-vector negative: a path-2 wallet signature whose protected header carries no address gives the verifier nothing to bind; REQUIRED on the wallet path, rejected with WALLET_ADDRESS_MISMATCH.';
const WRONG_NETWORK_HEADER_NOTE =
  "Shape-vector negative: the expected network header byte is derived from the containing transaction's network (mainnet, 0xe1), never echoed from the record; a testnet-headed (0xe0) address fails the full-29-byte comparison with WALLET_ADDRESS_MISMATCH.";

const HERE = path.dirname(fileURLToPath(import.meta.url));

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

function utf8(s: string): Uint8Array {
  return new TextEncoder().encode(s);
}

function deriveSeed(wallet: Wallet, info: string): Uint8Array {
  return hkdfSha256({ ikm: HKDF_IKM, salt: utf8(wallet), info: utf8(info), length: 32 });
}

function buildCoseKey(pub: Uint8Array): Uint8Array {
  // RFC 9053 §7.2 OKP / Ed25519 COSE_Key.
  return encodeCanonicalCbor(
    new Map<number, unknown>([
      [1, 1],
      [3, -8],
      [-1, 6],
      [-2, pub],
    ]) as unknown as CanonicalCborValue,
  );
}

function buildRecordBodyCbor(): Uint8Array {
  const record: PoeRecord = {
    v: 1,
    items: [{ hashes: { 'sha2-256': new Uint8Array(32) } }],
  };
  return encodeRecordBodyForSigning(record);
}

function buildToSignBytes(recordBodyCbor: Uint8Array): Uint8Array {
  const out = new Uint8Array(CARDANO_POE_SIG_DOMAIN_PREFIX_BYTES.length + recordBodyCbor.length);
  out.set(CARDANO_POE_SIG_DOMAIN_PREFIX_BYTES, 0);
  out.set(recordBodyCbor, CARDANO_POE_SIG_DOMAIN_PREFIX_BYTES.length);
  return out;
}

function stakeAddressFor(pub: Uint8Array, networkByte: number): Uint8Array {
  const out = new Uint8Array(STAKE_ADDRESS_LENGTH);
  out[0] = networkByte;
  out.set(blake2b224(pub), 1);
  return out;
}

// One signer: a seed, its public key, and that key as an inline COSE_Key.
function signerFor(wallet: Wallet, info: string) {
  const seed = deriveSeed(wallet, info);
  const pub = getPublicKeyEd25519({ seed });
  return { seed, pub, pubHex: bytesToHex(pub), coseKeyHex: bytesToHex(buildCoseKey(pub)) };
}

// A path-2 signature over the shared record body. `addressClaim` is the
// `address` entry of the protected header; `null` leaves the entry out.
function signRecordBody(seed: Uint8Array, addressClaim: Uint8Array | null): string {
  const protectedHeader: CoseHeader = new Map<number | string, unknown>([[1, -8]]);
  if (addressClaim !== null) protectedHeader.set('address', addressClaim);
  return bytesToHex(
    coseSign1Label309Build({
      protectedHeader,
      unprotectedHeader: new Map(),
      recordBodyCbor: buildRecordBodyCbor(),
      signerSecretKey: seed,
    }),
  );
}

function verdict(signerPubHex: string, ok: boolean) {
  return {
    index: 0,
    signer_pub_hex: signerPubHex,
    signer_type: 'wallet-inline-key',
    ok,
    reason: ok ? null : 'WALLET_ADDRESS_MISMATCH',
  };
}

// The four vectors of one wallet, keyed by file name. Property order is the
// order of the keys in the JSON files.
function buildWalletVectors(wallet: Wallet): Map<string, unknown> {
  const recordBodyHex = bytesToHex(buildRecordBodyCbor());
  const toSignHex = bytesToHex(buildToSignBytes(buildRecordBodyCbor()));
  const positiveFile = `${wallet}-cose.json`;
  const negativeHead = (variant: string, note: string) => ({
    wallet,
    kind: 'shape-vector',
    tamper_variant: variant,
    derived_from: positiveFile,
    cardano_network: 'mainnet',
    note,
    record_body_cbor_hex: recordBodyHex,
    to_sign_bytes_hex: toSignHex,
  });

  // Positive: the address in the protected header is the signer's own.
  const positive = signerFor(wallet, 'positive-signer');
  const positiveAddress = stakeAddressFor(positive.pub, MAINNET_STAKE_NETWORK_BYTE);

  // The address is built from a different key than the one that signs.
  const tamperSigner = signerFor(wallet, 'tamper-signer');
  const tamperAddressKey = signerFor(wallet, 'tamper-address');
  const tamperedAddress = stakeAddressFor(tamperAddressKey.pub, MAINNET_STAKE_NETWORK_BYTE);

  // No `address` entry in the protected header at all.
  const missingSigner = signerFor(wallet, 'missing-signer');

  // The signer's own key hash under the testnet header byte.
  const wrongNetworkSigner = signerFor(wallet, 'wrong-network-signer');
  const wrongNetworkAddress = stakeAddressFor(wrongNetworkSigner.pub, TESTNET_STAKE_NETWORK_BYTE);

  return new Map<string, unknown>([
    [
      positiveFile,
      {
        wallet,
        kind: 'shape-vector',
        cardano_network: 'mainnet',
        note: POSITIVE_NOTE,
        record_body_cbor_hex: recordBodyHex,
        to_sign_bytes_hex: toSignHex,
        stake_addr_hex: bytesToHex(positiveAddress),
        stake_addr_bech32: bech32Encode('stake', positiveAddress),
        cose_sign1_bytes_hex: signRecordBody(positive.seed, positiveAddress),
        cose_key_bytes_hex: positive.coseKeyHex,
        expected_signer_pubkey_hex: positive.pubHex,
        expected_normalized_verdict: verdict(positive.pubHex, true),
      },
    ],
    [
      `${wallet}-cose-tampered-address.json`,
      {
        ...negativeHead('tampered-address', TAMPERED_ADDRESS_NOTE),
        tamper_signer_pubkey_hex: tamperSigner.pubHex,
        tamper_address_pubkey_hex: tamperAddressKey.pubHex,
        stake_addr_hex: bytesToHex(tamperedAddress),
        cose_sign1_bytes_hex: signRecordBody(tamperSigner.seed, tamperedAddress),
        cose_key_bytes_hex: tamperSigner.coseKeyHex,
        expected_normalized_verdict: verdict(tamperSigner.pubHex, false),
      },
    ],
    [
      `${wallet}-cose-missing-address.json`,
      {
        ...negativeHead('missing-address', MISSING_ADDRESS_NOTE),
        tamper_signer_pubkey_hex: missingSigner.pubHex,
        cose_sign1_bytes_hex: signRecordBody(missingSigner.seed, null),
        cose_key_bytes_hex: missingSigner.coseKeyHex,
        expected_normalized_verdict: verdict(missingSigner.pubHex, false),
      },
    ],
    [
      `${wallet}-cose-wrong-network-header.json`,
      {
        ...negativeHead('wrong-network-header', WRONG_NETWORK_HEADER_NOTE),
        tamper_signer_pubkey_hex: wrongNetworkSigner.pubHex,
        stake_addr_hex: bytesToHex(wrongNetworkAddress),
        cose_sign1_bytes_hex: signRecordBody(wrongNetworkSigner.seed, wrongNetworkAddress),
        cose_key_bytes_hex: wrongNetworkSigner.coseKeyHex,
        expected_normalized_verdict: verdict(wrongNetworkSigner.pubHex, false),
      },
    ],
  ]);
}

// Bech32 (BIP-173, not bech32m), the encoding CIP-19 gives stake addresses.
// Inlined so the recipe depends on nothing beyond the packages under test.
const BECH32_CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';

function bech32Encode(hrp: string, data: Uint8Array): string {
  const fiveBitWords = to5BitWords(data);
  const checksum = bech32CreateChecksum(hrp, fiveBitWords);
  let out = `${hrp}1`;
  for (const w of [...fiveBitWords, ...checksum]) out += BECH32_CHARSET[w];
  return out;
}

function to5BitWords(bytes: Uint8Array): number[] {
  const out: number[] = [];
  let acc = 0;
  let bits = 0;
  for (const b of bytes) {
    acc = (acc << 8) | b;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out.push((acc >> bits) & 0x1f);
    }
  }
  if (bits > 0) out.push((acc << (5 - bits)) & 0x1f);
  return out;
}

function bech32Polymod(values: number[]): number {
  const GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
  let chk = 1;
  for (const v of values) {
    const top = chk >> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (let i = 0; i < 5; i++) if ((top >> i) & 1) chk ^= GEN[i]!;
  }
  return chk;
}

function bech32HrpExpand(hrp: string): number[] {
  const out: number[] = [];
  for (const c of hrp) out.push(c.charCodeAt(0) >> 5);
  out.push(0);
  for (const c of hrp) out.push(c.charCodeAt(0) & 0x1f);
  return out;
}

function bech32CreateChecksum(hrp: string, data: number[]): number[] {
  const values = [...bech32HrpExpand(hrp), ...data];
  const polymod = bech32Polymod([...values, 0, 0, 0, 0, 0, 0]) ^ 1;
  const out: number[] = [];
  for (let i = 0; i < 6; i++) out.push((polymod >> (5 * (5 - i))) & 0x1f);
  return out;
}

describe('wallet-cose shape vectors rebuild from their pinned inputs', () => {
  for (const wallet of WALLETS) {
    for (const [filename, vector] of buildWalletVectors(wallet)) {
      it(filename, () => {
        const rebuilt = `${JSON.stringify(vector, null, 2)}\n`;
        const target = path.join(HERE, filename);
        if (UPDATE) {
          fs.writeFileSync(target, rebuilt, 'utf8');
          return;
        }
        expect(fs.readFileSync(target, 'utf8')).toBe(rebuilt);
      });
    }
  }
});
