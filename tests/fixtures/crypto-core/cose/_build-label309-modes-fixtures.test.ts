// Recipe for cose/sign1-label309-modes.json. Runs only when BUILD_FIXTURES=1:
//
//   BUILD_FIXTURES=1 pnpm exec vitest run packages/crypto-core/tests/fixtures/cose/_build-label309-modes-fixtures.test.ts
//
// The expected bytes are assembled here from the primitives (canonical CBOR,
// Blake2b-224, Ed25519), not through the record-signature helpers the vectors
// pin, so the file stays an oracle for them.

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { describe, it } from 'vitest';

import { encodeCanonicalCbor, type CanonicalCborValue } from '../../../src/cbor/canonical';
import { blake2b224 } from '../../../src/hash/blake2b-256';
import { getPublicKeyEd25519, signEd25519 } from '../../../src/sig/ed25519';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const PY_MIRROR = path.resolve(HERE, '../../../../sdk-py/tests/fixtures/cose');
const RUN = process.env.BUILD_FIXTURES === '1';
const FILE = 'sign1-label309-modes.json';

const hex = (bytes: Uint8Array): string =>
  Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
const bytes = (h: string): Uint8Array =>
  Uint8Array.from(h.match(/../g) ?? [], (pair) => parseInt(pair, 16));
const concat = (...parts: Uint8Array[]): Uint8Array => {
  const out = new Uint8Array(parts.reduce((n, part) => n + part.length, 0));
  let off = 0;
  for (const part of parts) {
    out.set(part, off);
    off += part.length;
  }
  return out;
};

const PREFIX = new TextEncoder().encode('cardano-poe-record-sig-v1');
const SEED = bytes('1111111111111111111111111111111111111111111111111111111111111111');
// A hash-only record body: {"v": 1, "items": [{"hashes": {"sha2-256": ...}}]}.
const RECORD_BODY = bytes(
  'a2617601656974656d7381a166686173686573a168736861322d323536582097a7881ce48f5bf457261797e06e3387a904f0ee70488d3c03090635800320ee',
);

type Unprotected = Array<[string, boolean]>;

function sigStructure(protectedBytes: Uint8Array, hashed: boolean): Uint8Array {
  const toSign = concat(PREFIX, RECORD_BODY);
  return encodeCanonicalCbor([
    'Signature1',
    protectedBytes,
    new Uint8Array(0),
    hashed ? blake2b224(toSign) : toSign,
  ] as CanonicalCborValue);
}

function coseSign1(
  protectedBytes: Uint8Array,
  unprotected: Unprotected,
  signature: Uint8Array,
): Uint8Array {
  return encodeCanonicalCbor([
    protectedBytes,
    new Map<string, boolean>(unprotected),
    null,
    signature,
  ] as CanonicalCborValue);
}

function build(): unknown {
  const publicKey = getPublicKeyEd25519({ seed: SEED });
  const protectedBytes = encodeCanonicalCbor(
    new Map<number, number | Uint8Array>([
      [1, -8],
      [4, publicKey],
    ]) as CanonicalCborValue,
  );
  const common = {
    signer_secret_key_hex: hex(SEED),
    signer_public_key_hex: hex(publicKey),
    protected_header_int_int_pairs: [[1, -8]],
    protected_header_int_bytes_pairs: [[4, hex(publicKey)]],
    record_body_cbor_hex: hex(RECORD_BODY),
  };
  const signed = (unprotected: Unprotected, hashed: boolean) => {
    const structure = sigStructure(protectedBytes, hashed);
    const signature = signEd25519({ seed: SEED, message: structure });
    return { structure, signature, cose: coseSign1(protectedBytes, unprotected, signature) };
  };
  const buildVector = (name: string, note: string, unprotected: Unprotected, hashed: boolean) => {
    const { structure, signature, cose } = signed(unprotected, hashed);
    return {
      name,
      note,
      ...common,
      unprotected_header_text_bool_pairs: unprotected,
      expected_sig_structure_hex: hex(structure),
      expected_signature_hex: hex(signature),
      expected_cose_sign1_hex: hex(cose),
    };
  };
  const ok = { ok: true, signer_key_hex: hex(publicKey), alg: -8 };
  const invalid = { ok: false, error_code: 'SIGNATURE_INVALID' };
  const verifyVector = (name: string, note: string, cose: Uint8Array, expected: unknown) => ({
    name,
    note,
    message_hex: hex(cose),
    detached_record_body_cbor_hex: hex(RECORD_BODY),
    expected_result: expected,
  });

  const plain = signed([], false);
  const hashed = signed([['hashed', true]], true);
  const hashedFalse = signed([['hashed', false]], false);

  return {
    version: 1,
    primitive: 'cose-sign1-label309-modes',
    source:
      'Label 309 record signatures in the two forms of Sig_structure[3]: the to-sign bytes themselves, and their Blake2b-224 digest when the unprotected header carries the text key "hashed" with the boolean true (CIP-8)',
    description:
      'to_sign = utf8("cardano-poe-record-sig-v1") || record_body_cbor. Sig_structure = ["Signature1", protected, h\'\', payload] with payload = to_sign, or Blake2b-224(to_sign) under "hashed": true. A helper that builds a record signature reads the header it is given and signs the structure of that form, so what it produces always verifies; a verifier reads the header it receives. build_vectors: sign with the seed under the given headers and reproduce the structure, the signature and the COSE_Sign1 bytes. verify_vectors: verify message_hex against the detached record body.',
    build_vectors: [
      buildVector('plain-no-flag', 'No "hashed" key: the payload is to_sign.', [], false),
      buildVector(
        'hashed-true',
        '"hashed": true: the payload is the 28-byte digest of to_sign.',
        [['hashed', true]],
        true,
      ),
      buildVector(
        'hashed-false',
        '"hashed": false is the plain form: only the boolean true selects the digest.',
        [['hashed', false]],
        false,
      ),
    ],
    verify_vectors: [
      verifyVector('plain-verifies', 'The plain-no-flag signature.', plain.cose, ok),
      verifyVector('hashed-verifies', 'The hashed-true signature.', hashed.cose, ok),
      verifyVector('hashed-false-verifies', 'The hashed-false signature.', hashedFalse.cose, ok),
      verifyVector(
        'plain-signature-under-hashed-flag',
        'A signature over the plain structure, carried under "hashed": true. The flag is unprotected, so anyone can add it; the signature then covers another structure.',
        coseSign1(protectedBytes, [['hashed', true]], plain.signature),
        invalid,
      ),
      verifyVector(
        'hashed-signature-without-flag',
        'A signature over the digest structure with the flag removed.',
        coseSign1(protectedBytes, [], hashed.signature),
        invalid,
      ),
      verifyVector(
        'hashed-signature-under-false-flag',
        'A signature over the digest structure carried under "hashed": false.',
        coseSign1(protectedBytes, [['hashed', false]], hashed.signature),
        invalid,
      ),
    ],
  };
}

describe('build cose/sign1-label309-modes.json (BUILD_FIXTURES=1 only)', () => {
  it.runIf(RUN)(`writes ${FILE}`, () => {
    const target = path.resolve(HERE, FILE);
    fs.writeFileSync(target, `${JSON.stringify(build(), null, 2)}\n`);
    fs.copyFileSync(target, path.resolve(PY_MIRROR, FILE));
  });
});
