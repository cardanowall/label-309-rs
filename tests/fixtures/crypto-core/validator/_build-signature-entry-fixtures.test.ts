// Recipe for validator/signature-entries.json and cose/cose-key-ed25519.json:
// what a structural validator says about a `sigs` entry, and which inline
// COSE_Key yields an Ed25519 public key. Runs only when BUILD_FIXTURES=1:
//
//   BUILD_FIXTURES=1 pnpm exec vitest run packages/crypto-core/tests/fixtures/validator/_build-signature-entry-fixtures.test.ts
//
// The records are assembled with the canonical encoder alone and every expected
// result is written down here by rule, so the files stay an oracle for the
// validator and the key reader.

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { describe, it } from 'vitest';

import { encodeCanonicalCbor, type CanonicalCborValue } from '../../../src/cbor/canonical';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const TS_FIXTURES = path.resolve(HERE, '..');
const PY_FIXTURES = path.resolve(HERE, '../../../../sdk-py/tests/fixtures');
const RUN = process.env.BUILD_FIXTURES === '1';

type Cbor = CanonicalCborValue;
type Entries = ReadonlyArray<readonly [Cbor, Cbor]>;

const hex = (bytes: Uint8Array): string =>
  Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
const fill = (b: number, n: number): Uint8Array => new Uint8Array(n).fill(b);
const cbor = (value: Cbor): Uint8Array => encodeCanonicalCbor(value);
const map = (entries: Entries): Cbor => new Map(entries);

function write(file: string, value: unknown): void {
  for (const root of [TS_FIXTURES, PY_FIXTURES]) {
    fs.writeFileSync(path.resolve(root, file), `${JSON.stringify(value, null, 2)}\n`);
  }
}

// ---------------------------------------------------------------------------
// Keys
// ---------------------------------------------------------------------------

const X = fill(0x07, 32);
const OKP: Entries = [
  [1, 1],
  [-1, 6],
  [-2, X],
];
// An ES256 public key: kty EC2, crv P-256, x, y.
const EC2: Entries = [
  [1, 2],
  [-1, 1],
  [-2, fill(0x01, 32)],
  [-3, fill(0x02, 32)],
];
// An RSA public key: kty RSA, n, e.
const RSA: Entries = [
  [1, 3],
  [-1, fill(0xc3, 256)],
  [-2, Uint8Array.of(1, 0, 1)],
];
// An algorithm key pair (ML-DSA-65), public half only.
const AKP: Entries = [
  [1, 7],
  [3, -49],
  [-1, fill(0x0a, 48)],
];
const SECRET = fill(0x5e, 32);

// ---------------------------------------------------------------------------
// Entries and records
// ---------------------------------------------------------------------------

const KID = fill(0xd0, 32);
const ADDRESS = fill(0xe1, 29);

interface Sign1Parts {
  protectedHeader: Entries;
  unprotectedHeader?: Entries;
  payload?: Cbor;
}

function sign1(parts: Sign1Parts): Uint8Array {
  return cbor([
    cbor(map(parts.protectedHeader)),
    map(parts.unprotectedHeader ?? []),
    parts.payload ?? null,
    fill(0x55, 64),
  ]);
}

// A wallet-style entry: the algorithm and the address in the protected header,
// the key next to the signature.
const walletSign1 = (alg: Cbor | undefined): Uint8Array =>
  sign1({
    protectedHeader: [...(alg === undefined ? [] : [[1, alg] as const]), ['address', ADDRESS]],
  });
// An entry whose protected `kid` is the key.
const kidSign1 = (alg: Cbor): Uint8Array =>
  sign1({
    protectedHeader: [
      [1, alg],
      [4, KID],
    ],
  });

interface Entry {
  cose_sign1: Uint8Array;
  cose_key?: Uint8Array;
}

const recordOf = (sigs: Entry[]): string =>
  hex(
    cbor({
      v: 1,
      items: [{ hashes: { 'sha2-256': fill(0xab, 32) } }],
      sigs: sigs.map((entry) => ({ ...entry })),
    }),
  );

type Issue = { path: Array<string | number>; code: string; severity: 'error' | 'info' };
const at = (code: string, severity: Issue['severity'], ...tail: Array<string | number>): Issue => ({
  path: ['sigs', 0, ...tail],
  code,
  severity,
});
const LEAKED = at('SIG_PRIVATE_KEY_LEAKED', 'error', 'cose_key');
const MALFORMED_KEY = at('MALFORMED_SIG_COSE_SIGN1', 'error', 'cose_key');
const MALFORMED = at('MALFORMED_SIG_COSE_SIGN1', 'error');
const UNSUPPORTED = at('SIGNATURE_UNSUPPORTED', 'info');
const CONFLICT = at('SIG_ENTRY_KID_COSE_KEY_CONFLICT', 'error');

interface Vector {
  name: string;
  note: string;
  cbor_hex: string;
  expected_valid: boolean;
  expected_issues: Issue[];
}

function vector(name: string, note: string, sigs: Entry[], issues: Issue[]): Vector {
  return {
    name,
    note,
    cbor_hex: recordOf(sigs),
    expected_valid: issues.every((issue) => issue.severity !== 'error'),
    expected_issues: issues,
  };
}

// One entry with an inline key.
const keyed = (
  name: string,
  note: string,
  alg: Cbor | undefined,
  key: Entries | Uint8Array,
  issues: Issue[],
): Vector =>
  vector(
    name,
    note,
    [{ cose_sign1: walletSign1(alg), cose_key: key instanceof Uint8Array ? key : cbor(map(key)) }],
    issues,
  );

function signatureEntries(): unknown {
  const privateKeyVectors: Vector[] = [
    keyed(
      'okp-d-under-eddsa',
      'An Ed25519 key with its private scalar d (label -4).',
      -8,
      [...OKP, [-4, SECRET]],
      [LEAKED],
    ),
    keyed(
      'okp-d-under-ed25519',
      'The same key under the fully specified algorithm -19.',
      -19,
      [...OKP, [-4, SECRET]],
      [LEAKED],
    ),
    keyed(
      'ec2-d-under-es256',
      'An algorithm this standard does not register excuses nothing: the key is read first.',
      -7,
      [...EC2, [-4, SECRET]],
      [LEAKED],
    ),
    keyed(
      'okp-d-without-alg',
      'No alg in the protected header.',
      undefined,
      [...OKP, [-4, SECRET]],
      [LEAKED],
    ),
    keyed('okp-d-under-text-alg', 'A text alg.', 'EdDSA', [...OKP, [-4, SECRET]], [LEAKED]),
    keyed(
      'rsa-d',
      'RSA: the private exponent d is label -3.',
      -257,
      [...RSA, [-3, fill(0xd0, 256)]],
      [LEAKED],
    ),
    ...[-5, -6, -7, -8, -9, -10, -11, -12].map((label) =>
      keyed(
        `rsa-label-minus-${-label}`,
        `RSA: label ${label} holds private key material (q, dP, dQ, qInv, other, r_i, d_i, t_i are -5 to -12).`,
        -257,
        [...RSA, [label, label === -9 ? [] : fill(0xd0, 128)]],
        [LEAKED],
      ),
    ),
    keyed(
      'symmetric-k',
      'A symmetric key is its own secret: label -1 (k).',
      5,
      [
        [1, 4],
        [-1, SECRET],
      ],
      [LEAKED],
    ),
    keyed(
      'akp-priv',
      'An algorithm key pair carries its private key under label -2.',
      -49,
      [...AKP, [-2, SECRET]],
      [LEAKED],
    ),
    keyed(
      'unregistered-kty-label-minus-4',
      'Label -4 is read as private key material under every key type, also one outside the registry.',
      -7,
      [
        [1, 99],
        [-4, SECRET],
      ],
      [LEAKED],
    ),
    keyed(
      'text-kty-label-minus-4',
      'A text key type.',
      -7,
      [
        [1, 'OKP'],
        [-1, 6],
        [-4, SECRET],
      ],
      [LEAKED],
    ),
    keyed(
      'no-kty-label-minus-4',
      'Two faults: the map names no key type and carries label -4. The private material is named, not the shape.',
      -8,
      [
        [-1, 6],
        [-2, X],
        [-4, SECRET],
      ],
      [LEAKED],
    ),
    keyed(
      'symmetric-k-under-eddsa',
      'Two faults: private material, and a key that is no Ed25519 key under an Ed25519 algorithm.',
      -8,
      [
        [1, 4],
        [-1, SECRET],
      ],
      [LEAKED],
    ),
    vector(
      'private-key+undecodable-cose-sign1',
      'Two faults: the key is read before the signature it stands next to.',
      [{ cose_sign1: Uint8Array.of(0xff), cose_key: cbor(map([...OKP, [-4, SECRET]])) }],
      [LEAKED],
    ),
    vector(
      'private-key+attached-payload',
      'Two faults.',
      [
        {
          cose_sign1: sign1({ protectedHeader: [[1, -8]], payload: new Uint8Array(0) }),
          cose_key: cbor(map([...OKP, [-4, SECRET]])),
        },
      ],
      [LEAKED],
    ),
    vector(
      'private-key+kid-conflict',
      'Two faults: an entry reports its first error and is not judged further.',
      [{ cose_sign1: kidSign1(-8), cose_key: cbor(map([...OKP, [-4, SECRET]])) }],
      [LEAKED],
    ),
    vector(
      'private-key-in-the-second-entry',
      'Every entry is judged on its own.',
      [
        { cose_sign1: kidSign1(-8) },
        { cose_sign1: walletSign1(-8), cose_key: cbor(map([...OKP, [-4, SECRET]])) },
      ],
      [{ ...LEAKED, path: ['sigs', 1, 'cose_key'] }],
    ),
  ];

  const publicKeyVectors: Vector[] = [
    keyed(
      'okp-public-under-eddsa',
      'For OKP, label -1 is the curve and -2 the public key: neither is private.',
      -8,
      OKP,
      [],
    ),
    keyed('okp-public-under-ed25519', 'The same key under -19.', -19, OKP, []),
    keyed(
      'ec2-public-under-es256',
      'For EC2, label -3 is the public y coordinate; it is private only for RSA.',
      -7,
      EC2,
      [UNSUPPORTED],
    ),
    keyed(
      'rsa-public-under-rs256',
      'For RSA, labels -1 and -2 are the public modulus and exponent.',
      -257,
      RSA,
      [UNSUPPORTED],
    ),
    keyed(
      'akp-public-under-ml-dsa',
      'For an algorithm key pair, label -1 is the public key.',
      -49,
      AKP,
      [UNSUPPORTED],
    ),
    keyed(
      'hss-lms-public',
      'An HSS-LMS key (kty 5) has no private label of its own.',
      -46,
      [
        [1, 5],
        [-1, fill(0x0b, 60)],
      ],
      [UNSUPPORTED],
    ),
    keyed(
      'text-kty-with-label-minus-1',
      'A text key type selects no list of private labels: only label -4 counts for it.',
      5,
      [
        [1, 'Symmetric'],
        [-1, SECRET],
      ],
      [UNSUPPORTED],
    ),
    keyed(
      'okp-with-other-public-labels',
      'A key id (label 2) and key operations (label 4) are public.',
      -8,
      [...OKP, [2, fill(0x0c, 4)], [4, [2]]],
      [],
    ),
  ];

  const algVectors: Vector[] = [
    vector(
      'kid-entry-under-eddsa',
      'A protected 32-byte kid under -8.',
      [{ cose_sign1: kidSign1(-8) }],
      [],
    ),
    vector('kid-entry-under-ed25519', 'The same under -19.', [{ cose_sign1: kidSign1(-19) }], []),
    vector(
      'no-alg',
      'The protected header carries no alg: no registered algorithm is named, which is not an error.',
      [{ cose_sign1: sign1({ protectedHeader: [[4, KID]] }) }],
      [UNSUPPORTED],
    ),
    vector(
      'alg-in-unprotected-header-only',
      'An alg outside the protected header names nothing.',
      [{ cose_sign1: sign1({ protectedHeader: [[4, KID]], unprotectedHeader: [[1, -8]] }) }],
      [UNSUPPORTED],
    ),
    vector(
      'alg-text',
      'A text alg, even one that spells a registered algorithm.',
      [{ cose_sign1: kidSign1('EdDSA') }],
      [UNSUPPORTED],
    ),
    vector(
      'alg-byte-string',
      'An alg that is neither an integer nor a text.',
      [{ cose_sign1: kidSign1(Uint8Array.of(0x27)) }],
      [UNSUPPORTED],
    ),
    vector(
      'alg-reserved-zero',
      'The reserved label 0.',
      [{ cose_sign1: kidSign1(0) }],
      [UNSUPPORTED],
    ),
    vector('alg-positive-eight', 'Not -8.', [{ cose_sign1: kidSign1(8) }], [UNSUPPORTED]),
    vector(
      'alg-below-64-bit-range',
      'The integer -2^64, which no signed 64-bit type holds.',
      [{ cose_sign1: kidSign1(-(2n ** 64n)) }],
      [UNSUPPORTED],
    ),
    keyed(
      'unregistered-alg-with-ed25519-key',
      'An Ed25519 key next to a signature of another algorithm.',
      -7,
      OKP,
      [UNSUPPORTED],
    ),
    keyed(
      'no-alg-with-ec2-key',
      'Without a registered algorithm the key only has to be a COSE_Key.',
      undefined,
      EC2,
      [UNSUPPORTED],
    ),
  ];

  const keyShapeVectors: Vector[] = [
    keyed('ec2-key-under-eddsa', 'An Ed25519 algorithm asks for an Ed25519 key: kty 1.', -8, EC2, [
      MALFORMED_KEY,
    ]),
    keyed('ec2-key-under-ed25519', 'The same under -19.', -19, EC2, [MALFORMED_KEY]),
    keyed(
      'x25519-curve-under-eddsa',
      'crv must be 6 (Ed25519).',
      -8,
      [
        [1, 1],
        [-1, 4],
        [-2, X],
      ],
      [MALFORMED_KEY],
    ),
    keyed(
      'x-31-bytes-under-eddsa',
      'The public key must be 32 bytes.',
      -8,
      [
        [1, 1],
        [-1, 6],
        [-2, X.subarray(1)],
      ],
      [MALFORMED_KEY],
    ),
    keyed(
      'x-missing-under-ed25519',
      'No public key.',
      -19,
      [
        [1, 1],
        [-1, 6],
      ],
      [MALFORMED_KEY],
    ),
    keyed(
      'key-alg-eddsa',
      'A key that names the algorithm -8 under label 3.',
      -8,
      [...OKP, [3, -8]],
      [],
    ),
    keyed(
      'key-alg-other',
      'A key that names another algorithm under label 3 is structurally a COSE_Key of the right shape. It yields no signer key (see cose/cose-key-ed25519.json), so the entry ends as SIGNER_KEY_UNRESOLVED when the signature is verified.',
      -19,
      [...OKP, [3, -19]],
      [],
    ),
    keyed(
      'key-is-an-array',
      'Under any algorithm the key must be a COSE_Key map.',
      -7,
      cbor([1, 2]),
      [MALFORMED_KEY],
    ),
    keyed(
      'key-has-text-labels-only',
      'A map without the key type label 1.',
      -7,
      cbor({ kty: 'EC2' }),
      [MALFORMED_KEY],
    ),
    keyed('key-without-kty', 'No label 1.', -7, EC2.slice(1), [MALFORMED_KEY]),
    keyed(
      'key-kty-byte-string',
      'A key type that is neither an integer nor a text.',
      -7,
      [[1, Uint8Array.of(2)], ...EC2.slice(1)],
      [MALFORMED_KEY],
    ),
    keyed(
      'key-label-byte-string',
      'A label that is neither an integer nor a text.',
      -7,
      [...EC2, [Uint8Array.of(1), 0]],
      [MALFORMED_KEY],
    ),
    keyed('key-not-cbor', 'Bytes that are no CBOR item.', -7, Uint8Array.of(0xff), [MALFORMED_KEY]),
    keyed(
      'key-with-a-byte-after-it',
      'One complete map and one more byte.',
      -8,
      Uint8Array.of(...cbor(map(OKP)), 0x00),
      [MALFORMED_KEY],
    ),
    keyed(
      'key-with-unsorted-labels',
      'The key is read as canonical CBOR: labels out of order are refused.',
      -8,
      Uint8Array.of(0xa3, 0x20, 0x06, 0x01, 0x01, 0x21, 0x58, 0x20, ...X),
      [MALFORMED_KEY],
    ),
  ];

  const orderVectors: Vector[] = [
    vector(
      'undecodable-key+undecodable-cose-sign1',
      'Two faults: the key is read first.',
      [{ cose_sign1: Uint8Array.of(0xff), cose_key: Uint8Array.of(0xff) }],
      [MALFORMED_KEY],
    ),
    vector(
      'attached-payload+unregistered-alg',
      'Two faults: the detached form is asked before the algorithm is read.',
      [{ cose_sign1: sign1({ protectedHeader: [[1, -7]], payload: new Uint8Array(0) }) }],
      [MALFORMED],
    ),
    vector(
      'key-shape+kid-conflict',
      'Two faults under -8: a key of another type, next to a 32-byte protected kid. The first error ends the entry.',
      [{ cose_sign1: kidSign1(-8), cose_key: cbor(map(EC2)) }],
      [MALFORMED_KEY],
    ),
    vector(
      'kid-conflict',
      'A 32-byte protected kid and an inline key in one entry.',
      [{ cose_sign1: kidSign1(-8), cose_key: cbor(map(OKP)) }],
      [CONFLICT],
    ),
    vector(
      'unregistered-alg+kid-conflict',
      'Two findings: the unregistered algorithm is information and does not end the entry, so the conflict is reported too.',
      [{ cose_sign1: kidSign1(-7), cose_key: cbor(map(EC2)) }],
      [UNSUPPORTED, CONFLICT],
    ),
    vector(
      'kid-of-another-length-with-a-key',
      'A protected kid that is not 32 bytes is not a key, so it does not conflict with an inline one.',
      [
        {
          cose_sign1: sign1({
            protectedHeader: [
              [1, -8],
              [4, ADDRESS],
            ],
          }),
          cose_key: cbor(map(OKP)),
        },
      ],
      [],
    ),
  ];

  return {
    version: 1,
    primitive: 'validator-signature-entries',
    source:
      'Label 309 structural validator, judgement of one `sigs` entry: private key material, the algorithm, the inline key, and the order of the checks.',
    description:
      'Each case pins a reassembled record body (cbor_hex), whether it validates (expected_valid) and the complete, ordered list of issues with their paths and severities (expected_issues, in the form of validator/issue-lists.json). The order of the checks on one entry: (1) an inline cose_key is decoded as canonical CBOR; a map that carries a private key label is SIG_PRIVATE_KEY_LEAKED, whatever else is wrong with the entry. The private labels are -4 under every key type (also an absent, text or unregistered one), and by key type (label 1): RSA (3) -3 to -12, symmetric (4) -1, algorithm key pair (7) -2. (2) The key must be a COSE_Key: a map whose labels are integers or texts and whose label 1 is an integer or a text, else MALFORMED_SIG_COSE_SIGN1 at the key. (3) cose_sign1 must decode as COSE_Sign1 and (4) carry a null payload, else MALFORMED_SIG_COSE_SIGN1 at the entry. (5) A protected alg other than the integers -8 and -19, an absent one included, is SIGNATURE_UNSUPPORTED (info); the entry is judged on. Under -8 and -19 an inline key must be an Ed25519 key (kty 1, crv 6, a 32-byte label -2), else MALFORMED_SIG_COSE_SIGN1 at the key. (6) A 32-byte protected kid next to an inline key is SIG_ENTRY_KID_COSE_KEY_CONFLICT. An entry stops at its first error. Label 3 of the key is not a structural matter: see cose/cose-key-ed25519.json.',
    vectors: [
      ...privateKeyVectors,
      ...publicKeyVectors,
      ...algVectors,
      ...keyShapeVectors,
      ...orderVectors,
    ],
  };
}

function coseKeys(): unknown {
  const key = (name: string, note: string, value: Entries | Uint8Array, resolves: boolean) => ({
    name,
    note,
    cose_key_hex: hex(value instanceof Uint8Array ? value : cbor(map(value))),
    expected_public_key_hex: resolves ? hex(X) : null,
  });
  return {
    version: 1,
    primitive: 'cose-key-ed25519',
    source:
      'Reading the signer key from an inline COSE_Key (the `cose_key` of a `sigs` entry): kty 1 (OKP), crv 6 (Ed25519), a 32-byte label -2, and label 3 (alg), when present, equal to -8.',
    description:
      'expected_public_key_hex is the 32-byte Ed25519 public key the bytes yield, or null when they yield none. A verifier reports an entry whose inline key yields none as SIGNER_KEY_UNRESOLVED. The rule for label 3 is the same whether the signature names -8 or -19.',
    vectors: [
      key('wallet-key', 'The form wallets return: kty, alg, crv, x.', [...OKP, [3, -8]], true),
      key('without-alg', 'Label 3 is optional.', OKP, true),
      key(
        'with-other-public-labels',
        'A key id and key operations do not matter.',
        [...OKP, [2, fill(0x0c, 4)], [4, [2]]],
        true,
      ),
      key(
        'alg-ed25519',
        'Label 3 must be -8; the fully specified -19 is not accepted in a key.',
        [...OKP, [3, -19]],
        false,
      ),
      key('alg-es256', 'Another algorithm.', [...OKP, [3, -7]], false),
      key('alg-text', 'A text alg.', [...OKP, [3, 'EdDSA']], false),
      key(
        'kty-ec2',
        'Not an OKP key.',
        [
          [1, 2],
          [-1, 6],
          [-2, X],
        ],
        false,
      ),
      key(
        'kty-text',
        'A text key type.',
        [
          [1, 'OKP'],
          [-1, 6],
          [-2, X],
        ],
        false,
      ),
      key(
        'kty-missing',
        'No key type.',
        [
          [-1, 6],
          [-2, X],
        ],
        false,
      ),
      key(
        'crv-x25519',
        'Curve 4.',
        [
          [1, 1],
          [-1, 4],
          [-2, X],
        ],
        false,
      ),
      key(
        'crv-ed448',
        'Curve 7.',
        [
          [1, 1],
          [-1, 7],
          [-2, X],
        ],
        false,
      ),
      key(
        'crv-missing',
        'No curve.',
        [
          [1, 1],
          [-2, X],
        ],
        false,
      ),
      key(
        'x-31-bytes',
        'A short key.',
        [
          [1, 1],
          [-1, 6],
          [-2, X.subarray(1)],
        ],
        false,
      ),
      key(
        'x-33-bytes',
        'A long key.',
        [
          [1, 1],
          [-1, 6],
          [-2, Uint8Array.of(...X, 7)],
        ],
        false,
      ),
      key(
        'x-text',
        'A text where the key bytes belong.',
        [
          [1, 1],
          [-1, 6],
          [-2, '07'.repeat(32)],
        ],
        false,
      ),
      key(
        'x-missing',
        'No key bytes.',
        [
          [1, 1],
          [-1, 6],
        ],
        false,
      ),
      key('an-array', 'Not a map.', cbor([1, 6, X]), false),
      key('not-cbor', 'Bytes that are no CBOR item.', Uint8Array.of(0xff), false),
      key(
        'a-byte-after-the-map',
        'One complete map and one more byte.',
        Uint8Array.of(...cbor(map(OKP)), 0x00),
        false,
      ),
      key(
        'unsorted-labels',
        'The key is read as canonical CBOR.',
        Uint8Array.of(0xa3, 0x20, 0x06, 0x01, 0x01, 0x21, 0x58, 0x20, ...X),
        false,
      ),
    ],
  };
}

describe('build the signature-entry vectors (BUILD_FIXTURES=1 only)', () => {
  it.runIf(RUN)('writes validator/signature-entries.json and cose/cose-key-ed25519.json', () => {
    write('validator/signature-entries.json', signatureEntries());
    write('cose/cose-key-ed25519.json', coseKeys());
  });
});
