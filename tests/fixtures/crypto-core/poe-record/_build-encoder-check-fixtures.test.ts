// Recipe for poe-record/encoder-check.json: which records a record encoder
// writes and which it refuses. Runs only when BUILD_FIXTURES=1:
//
//   BUILD_FIXTURES=1 pnpm exec vitest run packages/crypto-core/tests/fixtures/poe-record/_build-encoder-check-fixtures.test.ts
//
// Every record is one the corpus already publishes with its verdict under
// validator/ or poe-record/; this file restates that verdict as the answer of
// the encoder. Nothing is taken from an encoder or a validator.

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { describe, it } from 'vitest';

import {
  decodeCanonicalCbor,
  encodeCanonicalCbor,
  type CanonicalCborValue,
} from '../../../src/cbor/canonical';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const TS_FIXTURES = path.resolve(HERE, '..');
const PY_FIXTURES = path.resolve(HERE, '../../../../sdk-py/tests/fixtures');
const RUN = process.env.BUILD_FIXTURES === '1';

const read = <T>(file: string): T =>
  JSON.parse(fs.readFileSync(path.resolve(TS_FIXTURES, file), 'utf8')) as T;
const bytes = (hex: string): Uint8Array =>
  Uint8Array.from(hex.match(/../g) ?? [], (pair) => parseInt(pair, 16));
const toHex = (value: Uint8Array): string =>
  Array.from(value, (b) => b.toString(16).padStart(2, '0')).join('');

interface PublishedRecord {
  name: string;
  cbor_hex: string;
}
function published(file: string, name: string): string {
  const found = read<{ vectors: PublishedRecord[] }>(file).vectors.find((v) => v.name === name);
  if (found === undefined) throw new Error(`${file} has no vector ${name}`);
  return found.cbor_hex;
}

// The record with `sigs` removed, in canonical bytes.
function bodyOf(recordHex: string): string {
  const record = decodeCanonicalCbor(bytes(recordHex)) as Record<string, CanonicalCborValue>;
  if (toHex(encodeCanonicalCbor(record)) !== recordHex) {
    throw new Error('the published record is not canonical');
  }
  const { sigs: _sigs, ...body } = record;
  return toHex(encodeCanonicalCbor(body));
}

interface Case {
  name: string;
  note: string;
  record: string;
  supported?: string[];
  // Error codes of the whole record, and of the record without `sigs` when
  // they differ.
  errors: string[];
  bodyErrors?: string[];
}

function vectorOf(c: Case): unknown {
  const bodyErrors = c.bodyErrors ?? c.errors;
  return {
    name: c.name,
    note: c.note,
    record_cbor_hex: c.record,
    ...(c.supported !== undefined ? { supported_critical_extensions: c.supported } : {}),
    expected_cbor_hex: c.errors.length === 0 ? c.record : null,
    expected_error_codes: [...c.errors].sort(),
    expected_body_cbor_hex: bodyErrors.length === 0 ? bodyOf(c.record) : null,
    expected_body_error_codes: [...bodyErrors].sort(),
  };
}

function encoderCheck(): unknown {
  const maximal = read<{ cbor_hex: string; body_cbor_hex: string }>(
    'poe-record/maximal-record-with-extension-keys.json',
  );
  if (bodyOf(maximal.cbor_hex) !== maximal.body_cbor_hex) {
    throw new Error('the published signing body is not the record without sigs');
  }
  const negative = (name: string): string => published('validator/validator-negative.json', name);
  const positive = (name: string): string => published('validator/validator-positive.json', name);

  const cases: Case[] = [
    {
      name: 'minimal',
      note: 'The smallest record.',
      record: positive('minimal-hash-only'),
      errors: [],
    },
    {
      name: 'sealed-x25519',
      note: 'A sealed item, classical KEM.',
      record: positive('sealed-x25519-shape-valid'),
      errors: [],
    },
    {
      name: 'sealed-hybrid',
      note: 'A sealed item, hybrid KEM.',
      record: positive('sealed-hybrid-shape-valid'),
      errors: [],
    },
    {
      name: 'maximal-with-its-extension-declared',
      note: 'The published maximal record lists the critical extension x-note; a publisher that declares it encodes the record and its signing body.',
      record: maximal.cbor_hex,
      supported: ['x-note'],
      errors: [],
    },
    {
      name: 'maximal-without-declaration',
      note: 'The same record from a publisher that declares no critical extension.',
      record: maximal.cbor_hex,
      errors: ['EXTENSION_UNSUPPORTED_CRITICAL'],
    },
    {
      name: 'maximal-with-another-extension-declared',
      note: 'Declaring another extension does not help.',
      record: maximal.cbor_hex,
      supported: ['x-other'],
      errors: ['EXTENSION_UNSUPPORTED_CRITICAL'],
    },
    {
      name: 'uri-https',
      note: 'A URI scheme outside the fetch set.',
      record: negative('uri-https-forbidden'),
      errors: ['INVALID_URI'],
    },
    {
      name: 'supersedes-31-bytes',
      note: 'A transaction reference of the wrong length.',
      record: negative('supersedes-wrong-length-31'),
      errors: ['SUPERSEDES_TX_INVALID_LENGTH'],
    },
    {
      name: 'passphrase-memory-below-floor',
      note: 'Argon2id memory below the registry floor.',
      record: negative('passphrase-m-below-floor'),
      errors: ['ENC_PASSPHRASE_ARGON2_PARAMS_TOO_LOW'],
    },
    {
      name: 'passphrase-above-reference-ceiling',
      note: 'The encoder applies the reference resource bounds, the Argon2id ceiling included: every other reader would refuse the record.',
      record: negative('passphrase-params-exceed-policy'),
      errors: ['ENC_PASSPHRASE_PARAMS_EXCEED_POLICY'],
    },
    {
      name: 'opaque-envelope',
      note: 'An envelope of an unknown scheme is information in the public reading, which is the one the encoder applies: the record is encoded.',
      record: published('validator/enc-unsupported-roles.json', 'enc-scheme-2-opaque'),
      errors: [],
    },
    {
      name: 'opaque-envelope-without-registered-hash',
      note: 'Two errors, both carried by the refusal.',
      record: published(
        'validator/enc-unsupported-roles.json',
        'enc-scheme-2-content-hash-rule-still-applies',
      ),
      errors: ['ENC_REQUIRES_CONTENT_HASH', 'UNSUPPORTED_HASH_ALG'],
    },
    {
      name: 'signature-of-unregistered-alg',
      note: 'SIGNATURE_UNSUPPORTED is information: it refuses nothing.',
      record: positive('sigs-unrecognized-alg-tagged-info'),
      errors: [],
    },
    {
      name: 'private-key-in-a-signature-entry',
      note: 'The preflight that keeps a private key off the ledger. The signing body has no `sigs`, so it is encoded: entries already on a record are judged when the record is.',
      record: negative('sig-private-key-leaked'),
      errors: ['SIG_PRIVATE_KEY_LEAKED'],
      bodyErrors: [],
    },
    {
      name: 'attached-payload-in-a-signature-entry',
      note: 'The same split for a malformed entry.',
      record: negative('sig-cose-attached-payload'),
      errors: ['MALFORMED_SIG_COSE_SIGN1'],
      bodyErrors: [],
    },
    {
      name: 'faults-in-every-part',
      note: 'Every error of the record is carried by one refusal. The signing body loses the one that sits in `sigs`.',
      record: published('validator/issue-lists.json', 'every-part-is-judged'),
      errors: [
        'SCHEMA_UNKNOWN_FIELD',
        'SCHEMA_TYPE_MISMATCH',
        'UNSUPPORTED_HASH_ALG',
        'INVALID_URI',
        'UNSUPPORTED_MERKLE_COMMIT_ALG',
        'SCHEMA_MERKLE_LEAF_COUNT_INVALID',
        'MALFORMED_SIG_COSE_SIGN1',
        'SUPERSEDES_TX_INVALID_LENGTH',
        'SCHEMA_INVALID_LITERAL',
      ],
      bodyErrors: [
        'SCHEMA_UNKNOWN_FIELD',
        'SCHEMA_TYPE_MISMATCH',
        'UNSUPPORTED_HASH_ALG',
        'INVALID_URI',
        'UNSUPPORTED_MERKLE_COMMIT_ALG',
        'SCHEMA_MERKLE_LEAF_COUNT_INVALID',
        'SUPERSEDES_TX_INVALID_LENGTH',
        'SCHEMA_INVALID_LITERAL',
      ],
    },
  ];

  return {
    version: 1,
    primitive: 'poe-record-encoder-check',
    source:
      'Label 309 record encoders: a record is written only if the structural validator accepts the bytes.',
    description:
      'record_cbor_hex is the record handed to the encoder, given as its canonical CBOR (a language whose record type cannot hold a value skips that case). supported_critical_extensions, when present, is the option of the same name. The record encoder validates its own output as a public verifier with the reference resource bounds would: expected_cbor_hex is the result, equal to record_cbor_hex, or null when the encoder refuses with an error that carries the validator issues, whose error-severity codes are expected_error_codes (sorted). Information-severity issues refuse nothing. expected_body_cbor_hex and expected_body_error_codes are the same for the signing-body encoder, which removes `sigs` first and therefore does not judge signature entries. The complete issue lists, with paths, are pinned under validator/.',
    vectors: cases.map(vectorOf),
  };
}

describe('build the encoder-check vectors (BUILD_FIXTURES=1 only)', () => {
  it.runIf(RUN)('writes poe-record/encoder-check.json', () => {
    for (const root of [TS_FIXTURES, PY_FIXTURES]) {
      fs.writeFileSync(
        path.resolve(root, 'poe-record/encoder-check.json'),
        `${JSON.stringify(encoderCheck(), null, 2)}\n`,
      );
    }
  });
});
