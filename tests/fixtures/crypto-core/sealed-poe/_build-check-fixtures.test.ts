// Recipe for the vectors that pin what sealing and opening refuse, and in which
// order: check-order.json, content-hashes.json, resource-bounds.json and
// stream-endings.json. Runs only when BUILD_FIXTURES=1:
//
//   BUILD_FIXTURES=1 pnpm exec vitest run packages/crypto-core/tests/fixtures/sealed-poe/_build-check-fixtures.test.ts
//
// Every expected result is written down here by rule, never taken from what
// the functions under test return, so the files stay an oracle for them. Items
// that an honest sender cannot produce (a body that is not the content the
// hashes name) are assembled from the envelope and stream primitives.

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { blake2b } from '@noble/hashes/blake2.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { describe, it } from 'vitest';

import { mlkem768x25519Keygen } from '../../../src/kem/mlkem768x25519';
import { x25519PublicKey } from '../../../src/kem/x25519';
import type { ItemHashes } from '../../../src/sealed-poe/content-hashes';
import type { PassphraseSealedEnvelope } from '../../../src/sealed-poe/passphrase';
import { CHUNK_SIZE, SEALED_CHUNK_SIZE, streamSeal } from '../../../src/sealed-poe/stream';
import {
  buildSealedEnvelope,
  type FixedSealSecrets,
  type SealedEnvelope,
  type SealedKem,
} from '../../../src/sealed-poe/wrap';
import { passphraseSealedPoeSealDeterministic } from '../../../src/testing';

const HERE = path.dirname(fileURLToPath(import.meta.url));
// The corpus owns the vectors; the Python package keeps a copy, like this one.
const MIRRORS = [
  '../../../../../label-309/conformance/sealed-poe',
  '../../../../sdk-py/tests/fixtures/sealed-poe',
].map((dir) => path.resolve(HERE, dir));
const RUN = process.env.BUILD_FIXTURES === '1';

type Json = unknown;

const hex = (bytes: Uint8Array): string =>
  Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
const unhex = (text: string): Uint8Array =>
  Uint8Array.from(text.match(/../g) ?? [], (pair) => parseInt(pair, 16));
const fill = (b: number, n: number): Uint8Array => new Uint8Array(n).fill(b);
const seq = (start: number, n: number): Uint8Array =>
  Uint8Array.from({ length: n }, (_, i) => (start + i) & 0xff);
const utf8 = (text: string): Uint8Array => new TextEncoder().encode(text);
const blake2b256 = (bytes: Uint8Array): Uint8Array => blake2b(bytes, { dkLen: 32 });
const hashesHex = (hashes: ItemHashes): Record<string, string> =>
  Object.fromEntries(Object.entries(hashes).map(([name, digest]) => [name, hex(digest)]));

function write(file: string, value: Json): void {
  const target = path.resolve(HERE, file);
  fs.writeFileSync(target, `${JSON.stringify(value, null, 2)}\n`);
  for (const mirror of MIRRORS) fs.copyFileSync(target, path.resolve(mirror, file));
}

// ---------------------------------------------------------------------------
// Pinned material
// ---------------------------------------------------------------------------

const AEAD = 'chacha20-poly1305-stream64k';
const CONTENT = utf8('label 309 sealed item: order of checks');
const OTHER_CONTENT = utf8('label 309 sealed item: other content!!');
const HASHES: ItemHashes = { 'sha2-256': sha256(CONTENT) };

const X_SECRETS = [fill(0x41, 32), fill(0x42, 32)];
const X_PUBLICS = X_SECRETS.map((secretKey) => x25519PublicKey({ secretKey }));
const H_SEEDS = [fill(0x51, 32), fill(0x52, 32)];
const H_PUBLICS = H_SEEDS.map((seed) => mlkem768x25519Keygen(seed).publicKey);
const STRANGER = fill(0x77, 32);

const fixedFor = (kem: SealedKem, recipients: number): FixedSealSecrets => ({
  cek: fill(0xc1, 32),
  nonce: seq(0x80, 24),
  ephemeralSecrets: Array.from({ length: recipients }, (_, i) =>
    fill(0xe1 + i, kem === 'x25519' ? 32 : 64),
  ),
});

interface SlotJson {
  epk_hex?: string;
  kem_ct_hex?: string;
  wrap_hex: string;
}
interface EnvelopeJson {
  scheme: number;
  aead: string;
  kem: string;
  nonce_hex: string;
  slots: SlotJson[];
  slots_mac_hex: string;
}

function envelopeJson(envelope: SealedEnvelope): EnvelopeJson {
  return {
    scheme: envelope.scheme,
    aead: envelope.aead,
    kem: envelope.kem,
    nonce_hex: hex(envelope.nonce),
    slots:
      envelope.kem === 'x25519'
        ? envelope.slots.map((slot) => ({ epk_hex: hex(slot.epk), wrap_hex: hex(slot.wrap) }))
        : envelope.slots.map((slot) => ({
            kem_ct_hex: hex(slot.kem_ct),
            wrap_hex: hex(slot.wrap),
          })),
    slots_mac_hex: hex(envelope.slots_mac),
  };
}

// An item as it would sit on the wire: the envelope is bound to `claim`, the
// body holds `content`. An honest sender has the two agree; sealing refuses
// anything else, so this goes around it.
function item(
  kem: SealedKem,
  claim: ItemHashes,
  content: Uint8Array,
): { envelope: EnvelopeJson; ciphertext: Uint8Array } {
  const publics = kem === 'x25519' ? X_PUBLICS : H_PUBLICS;
  const { envelope, payloadKey } = buildSealedEnvelope(
    { hashes: claim, recipientPublicKeys: publics, kem },
    fixedFor(kem, publics.length),
  );
  return {
    envelope: envelopeJson(envelope),
    ciphertext: streamSeal({ payloadKey, plaintext: content }),
  };
}

const secretsFor = (kem: SealedKem): string[] =>
  [(kem === 'x25519' ? X_SECRETS : H_SEEDS)[0]!].map(hex);

const flip = (bytes: Uint8Array, at: number): Uint8Array =>
  Uint8Array.from(bytes, (b, i) => (i === at ? b ^ 0x01 : b));
const shortened = (hexString: string): string => hexString.slice(0, -2);

// ---------------------------------------------------------------------------
// Passphrase material (Argon2id at the registry floors)
// ---------------------------------------------------------------------------

const PASSPHRASE = 'correct horse battery staple';
const FLOOR_PARAMS = { m: 65536, t: 3, p: 1 };
const P_SALT = seq(0x30, 16);
const P_NONCE = seq(0x60, 24);

interface PassphraseEnvelopeJson {
  scheme: number;
  aead: string;
  nonce_hex: string;
  passphrase: { alg: string; salt_hex: string; params: { m: number; t: number; p: number } };
}

const passphraseEnvelopeJson = (envelope: PassphraseSealedEnvelope): PassphraseEnvelopeJson => ({
  scheme: envelope.scheme,
  aead: envelope.aead,
  nonce_hex: hex(envelope.nonce),
  passphrase: {
    alg: envelope.passphrase.alg,
    salt_hex: hex(envelope.passphrase.salt),
    params: { ...envelope.passphrase.params },
  },
});

async function passphraseItem(
  content: Uint8Array,
  claim: ItemHashes = { 'sha2-256': sha256(content) },
  params = FLOOR_PARAMS,
): Promise<{ envelope: PassphraseEnvelopeJson; blob: Uint8Array }> {
  const sealed = await passphraseSealedPoeSealDeterministic({
    plaintext: content,
    hashes: claim,
    passphrase: PASSPHRASE,
    params,
    salt: P_SALT,
    nonce: P_NONCE,
  });
  return { envelope: passphraseEnvelopeJson(sealed.envelope), blob: sealed.blob };
}

// The commitment header of a seal of `claimed`, then the body of a seal of
// `actual` under the same key: every chunk authenticates, and the content is
// not the one the hashes name.
async function forgedPassphraseItem(
  claimed: Uint8Array,
  actual: Uint8Array,
): Promise<{ envelope: PassphraseEnvelopeJson; blob: Uint8Array }> {
  const honest = await passphraseItem(claimed);
  const other = await passphraseItem(actual);
  return {
    envelope: honest.envelope,
    blob: Uint8Array.of(...honest.blob.subarray(0, 32), ...other.blob.subarray(32)),
  };
}

// ---------------------------------------------------------------------------
// content-hashes.json
// ---------------------------------------------------------------------------

async function contentHashes(): Promise<Json> {
  const sha = sha256(CONTENT);
  const b2b = blake2b256(CONTENT);
  const otherSha = sha256(OTHER_CONTENT);
  const otherB2b = blake2b256(OTHER_CONTENT);

  const hashesVectors = [
    { name: 'sha2-256-only', hashes: { 'sha2-256': hex(sha) }, expected_error_code: null },
    { name: 'blake2b-256-only', hashes: { 'blake2b-256': hex(b2b) }, expected_error_code: null },
    {
      name: 'both-registered',
      hashes: { 'sha2-256': hex(sha), 'blake2b-256': hex(b2b) },
      expected_error_code: null,
    },
    { name: 'empty-map', hashes: {}, expected_error_code: 'ENC_REQUIRES_CONTENT_HASH' },
    {
      name: 'unregistered-name-only',
      hashes: { md5: hex(fill(1, 16)) },
      expected_error_code: 'UNSUPPORTED_HASH_ALG',
      note: 'Every name is judged: a map with no registered name is refused for the name it does carry, not as empty.',
    },
    {
      name: 'unregistered-name-next-to-a-registered-one',
      hashes: { 'sha2-256': hex(sha), 'sha3-256': hex(fill(2, 32)) },
      expected_error_code: 'UNSUPPORTED_HASH_ALG',
    },
    {
      name: 'registered-name-in-another-case',
      hashes: { 'SHA2-256': hex(sha) },
      expected_error_code: 'UNSUPPORTED_HASH_ALG',
    },
    {
      name: 'digest-31-bytes',
      hashes: { 'sha2-256': hex(sha.subarray(0, 31)) },
      expected_error_code: 'HASH_DIGEST_LENGTH_MISMATCH',
    },
    {
      name: 'digest-33-bytes',
      hashes: { 'blake2b-256': hex(Uint8Array.of(...b2b, 0)) },
      expected_error_code: 'HASH_DIGEST_LENGTH_MISMATCH',
    },
    {
      name: 'empty-digest',
      hashes: { 'sha2-256': '' },
      expected_error_code: 'HASH_DIGEST_LENGTH_MISMATCH',
    },
    {
      name: 'unregistered-name-and-short-digest',
      hashes: { 'sha2-256': hex(sha.subarray(0, 31)), md5: hex(fill(1, 16)) },
      expected_error_code: 'UNSUPPORTED_HASH_ALG',
      note: 'Two faults: the names are judged before the lengths, whatever the order of the entries.',
    },
  ];

  const contentVectors = [
    { name: 'one-digest-matches', hashes: { 'sha2-256': hex(sha) }, expected_matches: true },
    {
      name: 'blake2b-256-alone-matches',
      hashes: { 'blake2b-256': hex(b2b) },
      expected_matches: true,
    },
    {
      name: 'both-digests-match',
      hashes: { 'sha2-256': hex(sha), 'blake2b-256': hex(b2b) },
      expected_matches: true,
    },
    {
      name: 'digest-of-other-content',
      hashes: { 'sha2-256': hex(otherSha) },
      expected_matches: false,
    },
    {
      name: 'first-digest-right-second-wrong',
      hashes: { 'sha2-256': hex(sha), 'blake2b-256': hex(otherB2b) },
      expected_matches: false,
      note: 'Every digest in the map must match.',
    },
    {
      name: 'first-digest-wrong-second-right',
      hashes: { 'sha2-256': hex(otherSha), 'blake2b-256': hex(b2b) },
      expected_matches: false,
    },
    {
      name: 'sha2-256-digest-under-the-blake2b-256-name',
      hashes: { 'blake2b-256': hex(sha) },
      expected_matches: false,
    },
  ].map((vector) => ({ ...vector, content_hex: hex(CONTENT) }));

  const fixed = fixedFor('x25519', 2);
  const sealVectors = [
    { name: 'seal-digest-of-other-content', hashes: { 'sha2-256': hex(otherSha) } },
    {
      name: 'seal-one-of-two-digests-wrong',
      hashes: { 'sha2-256': hex(sha), 'blake2b-256': hex(otherB2b) },
    },
  ].map((vector) => ({
    ...vector,
    kem: 'x25519',
    recipient_publics_hex: X_PUBLICS.map(hex),
    ephemeral_secrets_hex: fixed.ephemeralSecrets.map(hex),
    cek_hex: hex(fixed.cek),
    nonce_hex: hex(fixed.nonce),
    plaintext_hex: hex(CONTENT),
    expected_error_code: 'CONTENT_HASH_MISMATCH',
  }));

  const passphraseSealVectors = [
    {
      name: 'passphrase-seal-digest-of-other-content',
      passphrase: PASSPHRASE,
      salt_hex: hex(P_SALT),
      params: FLOOR_PARAMS,
      nonce_hex: hex(P_NONCE),
      plaintext_hex: hex(CONTENT),
      hashes: { 'sha2-256': hex(otherSha) },
      expected_error_code: 'CONTENT_HASH_MISMATCH',
    },
  ];

  const openVector = (
    name: string,
    kem: SealedKem,
    claim: ItemHashes,
    content: Uint8Array,
    expectedReason: string | null,
    note?: string,
  ) => {
    const sealed = item(kem, claim, content);
    return {
      name,
      ...(note !== undefined ? { note } : {}),
      envelope: sealed.envelope,
      ciphertext_hex: hex(sealed.ciphertext),
      hashes: hashesHex(claim),
      recipient_secrets_hex: secretsFor(kem),
      ...(expectedReason === null
        ? { expected_matched: true, expected_plaintext_hex: hex(content) }
        : { expected_matched: false, expected_reason: expectedReason }),
    };
  };
  const openVectors = [
    openVector(
      'opens-under-both-digests',
      'x25519',
      { 'sha2-256': sha, 'blake2b-256': b2b },
      CONTENT,
      null,
    ),
    openVector('opens-under-blake2b-256-alone', 'x25519', { 'blake2b-256': b2b }, CONTENT, null),
    openVector(
      'hybrid-opens-under-both-digests',
      'mlkem768x25519',
      { 'sha2-256': sha, 'blake2b-256': b2b },
      CONTENT,
      null,
    ),
    openVector(
      'body-is-other-content',
      'x25519',
      { 'sha2-256': sha },
      OTHER_CONTENT,
      'CONTENT_HASH_MISMATCH',
      'The envelope and every chunk authenticate: the sender sealed content the record does not name. No plaintext is returned.',
    ),
    openVector(
      'one-of-two-digests-is-of-other-content',
      'x25519',
      { 'sha2-256': sha, 'blake2b-256': otherB2b },
      CONTENT,
      'CONTENT_HASH_MISMATCH',
    ),
    openVector(
      'hybrid-body-is-other-content',
      'mlkem768x25519',
      { 'blake2b-256': b2b },
      OTHER_CONTENT,
      'CONTENT_HASH_MISMATCH',
    ),
  ];

  const honest = await passphraseItem(CONTENT, { 'sha2-256': sha, 'blake2b-256': b2b });
  const forged = await forgedPassphraseItem(CONTENT, OTHER_CONTENT);
  const passphraseOpenVectors = [
    {
      name: 'passphrase-opens-under-both-digests',
      envelope: honest.envelope,
      ciphertext_hex: hex(honest.blob),
      passphrase: PASSPHRASE,
      hashes: { 'sha2-256': hex(sha), 'blake2b-256': hex(b2b) },
      expected_matched: true,
      expected_plaintext_hex: hex(CONTENT),
    },
    {
      name: 'passphrase-body-is-other-content',
      envelope: forged.envelope,
      ciphertext_hex: hex(forged.blob),
      passphrase: PASSPHRASE,
      hashes: { 'sha2-256': hex(sha) },
      expected_matched: false,
      expected_reason: 'CONTENT_HASH_MISMATCH',
    },
  ];

  return {
    version: 1,
    primitive: 'sealed-poe-content-hashes',
    source:
      "How a sealed item's `hashes` map is judged, and how sealing and opening hold the content against it. Registered names: sha2-256 and blake2b-256, both with 32-byte digests.",
    description:
      'hashes_vectors: the judgement of the map alone, made by every function that takes one (sealing, opening, trial decryption, both key paths) before any key work: first every name (UNSUPPORTED_HASH_ALG), then every digest length (HASH_DIGEST_LENGTH_MISMATCH), then the empty map (ENC_REQUIRES_CONTENT_HASH); null means accepted. content_vectors: whether content_hex is the content the map names; every digest present must match. seal_vectors and passphrase_seal_vectors: sealing content the map does not name is refused with the typed error, and nothing is returned. open_vectors and passphrase_open_vectors: opening returns the plaintext only when it is the content the map names; otherwise the outcome is the reason CONTENT_HASH_MISMATCH, without the plaintext.',
    hashes_vectors: hashesVectors,
    content_vectors: contentVectors,
    seal_vectors: sealVectors,
    passphrase_seal_vectors: passphraseSealVectors,
    open_vectors: openVectors,
    passphrase_open_vectors: passphraseOpenVectors,
  };
}

// ---------------------------------------------------------------------------
// check-order.json: two faults at once
// ---------------------------------------------------------------------------

async function checkOrder(): Promise<Json> {
  const base = item('x25519', HASHES, CONTENT);
  const hybrid = item('mlkem768x25519', HASHES, CONTENT);
  const e = base.envelope;
  const slot0 = e.slots[0]!;
  const slot1 = e.slots[1]!;
  const md5 = { md5: hex(fill(1, 16)) };
  const hashes = hashesHex(HASHES);
  const own = secretsFor('x25519');

  const open = (
    name: string,
    faults: string[],
    change: {
      envelope?: Partial<EnvelopeJson>;
      base?: EnvelopeJson;
      ciphertext?: Uint8Array;
      hashes?: Record<string, string>;
      secrets?: string[];
    },
    expected: { code: string; index?: number } | { reason: string },
  ) => ({
    name,
    faults,
    envelope: { ...(change.base ?? e), ...change.envelope },
    ciphertext_hex: hex(change.ciphertext ?? base.ciphertext),
    hashes: change.hashes ?? hashes,
    recipient_secrets_hex: change.secrets ?? own,
    ...('code' in expected
      ? {
          expected_error_code: expected.code,
          ...(expected.index !== undefined ? { expected_index: expected.index } : {}),
        }
      : { expected_reason: expected.reason }),
  });

  const forged = item('x25519', HASHES, OTHER_CONTENT);
  const alteredMac = hex(flip(unhex(e.slots_mac_hex), 0));
  const hSlot0 = hybrid.envelope.slots[0]!;
  const hSlot1 = hybrid.envelope.slots[1]!;

  const openVectors = [
    open(
      'no-key+empty-hashes',
      ['no recipient secret', 'empty hashes map'],
      { secrets: [], hashes: {} },
      { code: 'INVALID_RECIPIENT_KEY' },
    ),
    open(
      'unregistered-hash+scheme',
      ['unregistered hash name', 'scheme 2'],
      { hashes: md5, envelope: { scheme: 2 } },
      { code: 'UNSUPPORTED_HASH_ALG' },
    ),
    open(
      'short-digest+scheme',
      ['31-byte digest', 'scheme 2'],
      { hashes: { 'sha2-256': shortened(hashes['sha2-256']!) }, envelope: { scheme: 2 } },
      { code: 'HASH_DIGEST_LENGTH_MISMATCH' },
    ),
    open(
      'empty-hashes+aead',
      ['empty hashes map', 'unregistered aead'],
      { hashes: {}, envelope: { aead: 'aes-256-gcm' } },
      { code: 'ENC_REQUIRES_CONTENT_HASH' },
    ),
    open(
      'scheme+aead',
      ['scheme 2', 'unregistered aead'],
      { envelope: { scheme: 2, aead: 'aes-256-gcm' } },
      { code: 'UNSUPPORTED_ENVELOPE_SCHEME' },
    ),
    open(
      'aead+kem',
      ['unregistered aead', 'unregistered kem'],
      { envelope: { aead: 'aes-256-gcm', kem: 'p256' } },
      { code: 'UNSUPPORTED_AEAD_ALG' },
    ),
    open(
      'kem+nonce',
      ['unregistered kem', '23-byte nonce'],
      { envelope: { kem: 'p256', nonce_hex: shortened(e.nonce_hex) } },
      { code: 'UNSUPPORTED_KEM_ALG' },
    ),
    open(
      'nonce+no-slots',
      ['23-byte nonce', 'empty slots'],
      { envelope: { nonce_hex: shortened(e.nonce_hex), slots: [] } },
      { code: 'NONCE_LENGTH_MISMATCH' },
    ),
    open(
      'no-slots+slots-mac',
      ['empty slots', '31-byte slots_mac'],
      { envelope: { slots: [], slots_mac_hex: shortened(e.slots_mac_hex) } },
      { code: 'ENC_SLOTS_EMPTY' },
    ),
    open(
      'wrap-in-slot-0+epk-in-slot-1',
      ['47-byte wrap in slot 0', '31-byte epk in slot 1'],
      {
        envelope: {
          slots: [
            { ...slot0, wrap_hex: shortened(slot0.wrap_hex) },
            { ...slot1, epk_hex: shortened(slot1.epk_hex!) },
          ],
        },
      },
      { code: 'WRAP_LENGTH_MISMATCH' },
    ),
    open(
      'epk+wrap-in-one-slot',
      ['31-byte epk in slot 0', '47-byte wrap in slot 0'],
      {
        envelope: {
          slots: [
            { epk_hex: shortened(slot0.epk_hex!), wrap_hex: shortened(slot0.wrap_hex) },
            slot1,
          ],
        },
      },
      { code: 'KEM_EPK_LENGTH_MISMATCH' },
    ),
    open(
      'duplicate-epk+wrap-in-slot-1',
      ['slots 0 and 1 carry one epk', '49-byte wrap in slot 1'],
      {
        envelope: { slots: [slot0, { epk_hex: slot0.epk_hex!, wrap_hex: `${slot1.wrap_hex}00` }] },
      },
      { code: 'WRAP_LENGTH_MISMATCH' },
    ),
    open(
      'duplicate-epk+slots-mac',
      ['slots 0 and 1 carry one epk', '31-byte slots_mac'],
      {
        envelope: {
          slots: [slot0, { ...slot1, epk_hex: slot0.epk_hex! }],
          slots_mac_hex: shortened(e.slots_mac_hex),
        },
      },
      { code: 'ENC_SLOTS_DUPLICATE_KEM_MATERIAL' },
    ),
    open(
      'slots-mac+secret-key',
      ['31-byte slots_mac', '31-byte recipient secret'],
      { envelope: { slots_mac_hex: shortened(e.slots_mac_hex) }, secrets: [shortened(own[0]!)] },
      { code: 'ENC_SLOTS_MAC_INVALID_LENGTH' },
    ),
    open(
      'secret-key+ciphertext',
      ['31-byte recipient secret after one that opens a slot', 'altered ciphertext'],
      { secrets: [own[0]!, shortened(hex(X_SECRETS[1]!))], ciphertext: flip(base.ciphertext, 0) },
      { code: 'INVALID_RECIPIENT_KEY', index: 1 },
    ),
    open(
      'wrong-key+ciphertext',
      ['a secret that opens no slot', 'altered ciphertext'],
      { secrets: [hex(STRANGER)], ciphertext: flip(base.ciphertext, 0) },
      { reason: 'WRONG_RECIPIENT_KEY' },
    ),
    open(
      'slots-mac-altered+ciphertext',
      ['altered slots_mac', 'altered ciphertext'],
      { envelope: { slots_mac_hex: alteredMac }, ciphertext: flip(base.ciphertext, 0) },
      { reason: 'TAMPERED_HEADER' },
    ),
    open(
      'ciphertext+content',
      ['altered ciphertext', 'body is other content'],
      { base: forged.envelope, ciphertext: flip(forged.ciphertext, 0) },
      { reason: 'TAMPERED_CIPHERTEXT' },
    ),
    open(
      'hybrid-slot-of-the-other-kem+slots-mac',
      ['slot 0 carries epk where the kem defines kem_ct', '31-byte slots_mac'],
      {
        base: hybrid.envelope,
        envelope: {
          slots: [{ epk_hex: slot0.epk_hex!, wrap_hex: hSlot0.wrap_hex }, hSlot1],
          slots_mac_hex: shortened(hybrid.envelope.slots_mac_hex),
        },
        ciphertext: hybrid.ciphertext,
        secrets: secretsFor('mlkem768x25519'),
      },
      { code: 'KEM_CT_LENGTH_MISMATCH' },
    ),
    open(
      'hybrid-duplicate-kem-ct+secret-key',
      ['slots 0 and 1 carry one kem_ct', '31-byte recipient secret'],
      {
        base: hybrid.envelope,
        envelope: { slots: [hSlot0, { ...hSlot1, kem_ct_hex: hSlot0.kem_ct_hex! }] },
        ciphertext: hybrid.ciphertext,
        secrets: [shortened(hex(H_SEEDS[0]!))],
      },
      { code: 'ENC_SLOTS_DUPLICATE_KEM_MATERIAL' },
    ),
  ];
  const smallOrder = hex(fill(0, 32));
  const hybridSmallOrder = hex(Uint8Array.of(...H_PUBLICS[0]!.subarray(0, 1184), ...fill(0, 32)));
  // The first coefficient of the ML-KEM half set to 4095, above the modulus.
  const hybridModulus = hex(
    Uint8Array.from(H_PUBLICS[0]!, (b, i) => (i === 0 ? 0xff : i === 1 ? b | 0x0f : b)),
  );
  const seal = (
    name: string,
    faults: string[],
    args: {
      kem?: string;
      publics?: string[];
      hashes?: Record<string, string>;
      plaintext?: Uint8Array;
    },
    code: string,
    index?: number,
  ) => ({
    name,
    faults,
    kem: args.kem ?? 'x25519',
    recipient_publics_hex: args.publics ?? X_PUBLICS.map(hex),
    plaintext_hex: hex(args.plaintext ?? CONTENT),
    hashes: args.hashes ?? hashes,
    expected_error_code: code,
    ...(index !== undefined ? { expected_index: index } : {}),
  });
  const otherHashes = { 'sha2-256': hex(sha256(OTHER_CONTENT)) };
  const sealVectors = [
    seal(
      'unregistered-hash+kem',
      ['unregistered hash name', 'unregistered kem'],
      { hashes: md5, kem: 'p256' },
      'UNSUPPORTED_HASH_ALG',
    ),
    seal(
      'empty-hashes+no-recipients',
      ['empty hashes map', 'no recipient'],
      { hashes: {}, publics: [] },
      'ENC_REQUIRES_CONTENT_HASH',
    ),
    seal(
      'kem+no-recipients',
      ['unregistered kem', 'no recipient'],
      { kem: 'p256', publics: [] },
      'UNSUPPORTED_KEM_ALG',
    ),
    seal(
      'no-recipients+content',
      ['no recipient', 'hashes of other content'],
      { publics: [], hashes: otherHashes },
      'ENC_SLOTS_EMPTY',
    ),
    seal(
      'short-key+small-order-key',
      ['31-byte key at index 1', 'small-order point at index 2'],
      { publics: [hex(X_PUBLICS[0]!), shortened(hex(X_PUBLICS[1]!)), smallOrder] },
      'INVALID_RECIPIENT_KEY',
      1,
    ),
    seal(
      'small-order-key+short-key',
      ['small-order point at index 0', '31-byte key at index 1'],
      { publics: [smallOrder, shortened(hex(X_PUBLICS[1]!))] },
      'INVALID_RECIPIENT_KEY',
      0,
    ),
    seal(
      'recipient-key+content',
      ['small-order point at index 1', 'hashes of other content'],
      { publics: [hex(X_PUBLICS[0]!), smallOrder], hashes: otherHashes },
      'INVALID_RECIPIENT_KEY',
      1,
    ),
    seal(
      'hybrid-modulus+short-key',
      ['ML-KEM coefficient above the modulus at index 0', '1215-byte key at index 1'],
      { kem: 'mlkem768x25519', publics: [hybridModulus, shortened(hex(H_PUBLICS[1]!))] },
      'INVALID_RECIPIENT_KEY',
      0,
    ),
    seal(
      'hybrid-small-order+modulus',
      ['small-order X25519 half at index 1', 'ML-KEM coefficient above the modulus at index 2'],
      { kem: 'mlkem768x25519', publics: [hex(H_PUBLICS[1]!), hybridSmallOrder, hybridModulus] },
      'INVALID_RECIPIENT_KEY',
      1,
    ),
    seal(
      'hybrid-classical-key',
      ['a 32-byte X25519 key under the hybrid kem'],
      { kem: 'mlkem768x25519', publics: [hex(X_PUBLICS[0]!)] },
      'INVALID_RECIPIENT_KEY',
      0,
    ),
  ];

  const honest = await passphraseItem(CONTENT);
  const pe = honest.envelope;
  const shortBlob = honest.blob.subarray(0, 47);
  const passphraseOpen = (
    name: string,
    faults: string[],
    change: {
      envelope?: Partial<PassphraseEnvelopeJson>;
      block?: Partial<PassphraseEnvelopeJson['passphrase']>;
      blob?: Uint8Array;
      hashes?: Record<string, string>;
      passphrase?: string;
      limits?: Record<string, number>;
    },
    expected: { code: string } | { reason: string },
  ) => ({
    name,
    faults,
    envelope: { ...pe, ...change.envelope, passphrase: { ...pe.passphrase, ...change.block } },
    ciphertext_hex: hex(change.blob ?? honest.blob),
    passphrase: change.passphrase ?? PASSPHRASE,
    hashes: change.hashes ?? hashes,
    ...(change.limits !== undefined ? { limits: change.limits } : {}),
    ...('code' in expected
      ? { expected_error_code: expected.code }
      : { expected_reason: expected.reason }),
  });
  const passphraseOpenVectors = [
    passphraseOpen(
      'limit+empty-hashes',
      ['a limit of zero', 'empty hashes map'],
      { limits: { max_iterations: 0 }, hashes: {} },
      { code: 'INVALID_PASSPHRASE_PARAMS' },
    ),
    passphraseOpen(
      'unregistered-hash+empty-passphrase',
      ['unregistered hash name', 'passphrase of white space only'],
      { hashes: md5, passphrase: ' \t ' },
      { code: 'UNSUPPORTED_HASH_ALG' },
    ),
    passphraseOpen(
      'empty-hashes+unassigned-code-point',
      ['empty hashes map', 'passphrase with an unassigned code point'],
      { hashes: {}, passphrase: 'pass\u0378word' },
      { code: 'ENC_REQUIRES_CONTENT_HASH' },
    ),
    passphraseOpen(
      'empty-passphrase+scheme',
      ['passphrase of white space only', 'scheme 2'],
      { passphrase: ' \t ', envelope: { scheme: 2 } },
      { code: 'ENC_PASSPHRASE_EMPTY' },
    ),
    passphraseOpen(
      'unassigned-code-point+aead',
      ['passphrase with an unassigned code point', 'unregistered aead'],
      { passphrase: 'pass\u0378word', envelope: { aead: 'aes-256-gcm' } },
      { code: 'ENC_PASSPHRASE_UNNORMALIZABLE' },
    ),
    passphraseOpen(
      'scheme+aead',
      ['scheme 2', 'unregistered aead'],
      { envelope: { scheme: 2, aead: 'aes-256-gcm' } },
      { code: 'UNSUPPORTED_ENVELOPE_SCHEME' },
    ),
    passphraseOpen(
      'aead+alg',
      ['unregistered aead', 'unregistered passphrase alg'],
      { envelope: { aead: 'aes-256-gcm' }, block: { alg: 'scrypt' } },
      { code: 'UNSUPPORTED_AEAD_ALG' },
    ),
    passphraseOpen(
      'alg+nonce',
      ['unregistered passphrase alg', '23-byte nonce'],
      { block: { alg: 'scrypt' }, envelope: { nonce_hex: shortened(pe.nonce_hex) } },
      { code: 'ENC_PASSPHRASE_ALG_UNSUPPORTED' },
    ),
    passphraseOpen(
      'nonce+salt',
      ['23-byte nonce', '15-byte salt'],
      {
        envelope: { nonce_hex: shortened(pe.nonce_hex) },
        block: { salt_hex: shortened(pe.passphrase.salt_hex) },
      },
      { code: 'NONCE_LENGTH_MISMATCH' },
    ),
    passphraseOpen(
      'short-salt+floor',
      ['15-byte salt', 'parameters below the floor'],
      { block: { salt_hex: shortened(pe.passphrase.salt_hex), params: { m: 8, t: 1, p: 1 } } },
      { code: 'ENC_PASSPHRASE_SALT_TOO_SHORT' },
    ),
    passphraseOpen(
      'long-salt+ceiling',
      ['65-byte salt', 'parameters above the ceiling'],
      { block: { salt_hex: hex(fill(0x33, 65)), params: { m: 65536, t: 17, p: 1 } } },
      { code: 'ENC_PASSPHRASE_SALT_TOO_LONG' },
    ),
    passphraseOpen(
      'floor+ceiling',
      ['memory below the floor', 'iterations above the ceiling'],
      { block: { params: { m: 8, t: 17, p: 1 } } },
      { code: 'ENC_PASSPHRASE_ARGON2_PARAMS_TOO_LOW' },
    ),
    passphraseOpen(
      'ceiling+short-blob',
      ['iterations above the ceiling', '47-byte blob'],
      { block: { params: { m: 65536, t: 17, p: 1 } }, blob: shortBlob },
      { code: 'ENC_PASSPHRASE_PARAMS_EXCEED_POLICY' },
    ),
    passphraseOpen(
      'short-blob+wrong-passphrase',
      ['47-byte blob', 'wrong passphrase'],
      { blob: shortBlob, passphrase: 'wrong horse' },
      { reason: 'TAMPERED_CIPHERTEXT' },
    ),
  ];

  const passphraseSeal = (
    name: string,
    faults: string[],
    args: {
      hashes?: Record<string, string>;
      passphrase?: string;
      params?: { m: number; t: number; p: number };
    },
    code: string,
  ) => ({
    name,
    faults,
    passphrase: args.passphrase ?? PASSPHRASE,
    params: args.params ?? FLOOR_PARAMS,
    plaintext_hex: hex(CONTENT),
    hashes: args.hashes ?? hashes,
    expected_error_code: code,
  });
  const passphraseSealVectors = [
    passphraseSeal(
      'unregistered-hash+empty-passphrase',
      ['unregistered hash name', 'passphrase of white space only'],
      { hashes: md5, passphrase: ' \t ' },
      'UNSUPPORTED_HASH_ALG',
    ),
    passphraseSeal(
      'empty-passphrase+floor',
      ['passphrase of white space only', 'parameters below the floor'],
      { passphrase: ' \t ', params: { m: 8, t: 1, p: 1 } },
      'ENC_PASSPHRASE_EMPTY',
    ),
    passphraseSeal(
      'floor+ceiling',
      ['memory below the floor', 'iterations above the ceiling'],
      { params: { m: 8, t: 17, p: 1 } },
      'ENC_PASSPHRASE_ARGON2_PARAMS_TOO_LOW',
    ),
    passphraseSeal(
      'ceiling+content',
      ['parallelism above the ceiling', 'hashes of other content'],
      { params: { m: 65536, t: 3, p: 9 }, hashes: otherHashes },
      'ENC_PASSPHRASE_PARAMS_EXCEED_POLICY',
    ),
    passphraseSeal(
      'floor+content',
      ['iterations below the floor', 'hashes of other content'],
      { params: { m: 65536, t: 2, p: 1 }, hashes: otherHashes },
      'ENC_PASSPHRASE_ARGON2_PARAMS_TOO_LOW',
    ),
  ];

  return {
    version: 1,
    primitive: 'sealed-poe-check-order',
    source:
      'The order in which sealing and opening judge what they are given. Every vector carries two faults (`faults` names them in the order of the checks) and expects the outcome of the one that is checked first.',
    description:
      'A mistake in the arguments or in the envelope is a typed error (expected_error_code, with expected_index for a key of a list); everything that depends on keys or content is a reason (expected_reason), returned by a buffered opener and thrown from the plaintext of a stream opener. All typed errors precede any key work. open_vectors, slots path: the shape of the call (exactly one key form, a key list that is not empty), `hashes` (every name, then every digest length, then the empty map), scheme, aead, kem, nonce, slots present, number of slots, size of the envelope, the lengths of each slot in slot order (its KEM field, then wrap), duplicate KEM material, slots_mac, the length of each secret key in list order; then the reasons WRONG_RECIPIENT_KEY, TAMPERED_HEADER, TAMPERED_CIPHERTEXT, CONTENT_HASH_MISMATCH. seal_vectors: `hashes`, kem, recipients present, number of recipients, size of the envelope, each recipient key in list order (its length, a small-order X25519 point, the ML-KEM modulus check), then the content against `hashes`. passphrase_open_vectors: the limits, `hashes`, passphrase normalization, scheme, aead, alg, nonce, salt, the range of each parameter, the floors, the ceiling, then the length of the blob, which is refused before the key derivation. passphrase_seal_vectors: `hashes`, passphrase normalization, the range of each parameter, the floors, the ceiling, then the content against `hashes`. The number of slots and the size of the envelope are pinned by resource-bounds.json.',
    open_vectors: openVectors,
    seal_vectors: sealVectors,
    passphrase_open_vectors: passphraseOpenVectors,
    passphrase_seal_vectors: passphraseSealVectors,
  };
}

// ---------------------------------------------------------------------------
// resource-bounds.json
// ---------------------------------------------------------------------------

async function resourceBounds(): Promise<Json> {
  const slots = (kem: SealedKem, count: number): SlotJson[] =>
    Array.from({ length: count }, (_, i) => {
      const material = new Uint8Array(kem === 'x25519' ? 32 : 1120).fill(0x09);
      material[0] = i & 0xff;
      material[1] = i >> 8;
      const wrap_hex = hex(fill(0xaa, 48));
      return kem === 'x25519'
        ? { epk_hex: hex(material), wrap_hex }
        : { kem_ct_hex: hex(material), wrap_hex };
    });
  const open = (
    name: string,
    kem: SealedKem,
    count: number,
    bytes: number,
    expected: { code: string } | { reason: string },
    note: string,
    spoil?: (envelope: EnvelopeJson) => EnvelopeJson,
  ) => {
    const envelope: EnvelopeJson = {
      scheme: 1,
      aead: AEAD,
      kem,
      nonce_hex: hex(seq(0x80, 24)),
      slots: slots(kem, count),
      slots_mac_hex: hex(fill(0xbb, 32)),
    };
    return {
      name,
      note,
      slot_count: count,
      envelope_bytes: bytes,
      envelope: spoil ? spoil(envelope) : envelope,
      ciphertext_hex: hex(fill(0, 16)),
      hashes: hashesHex(HASHES),
      recipient_secrets_hex: [hex(STRANGER)],
      ...('code' in expected
        ? { expected_error_code: expected.code }
        : { expected_reason: expected.reason }),
    };
  };
  const laterFaults = (envelope: EnvelopeJson): EnvelopeJson => ({
    ...envelope,
    slots: envelope.slots.map((slot, i) =>
      i === 1 ? { ...slot, wrap_hex: slot.wrap_hex.slice(2) } : slot,
    ),
    slots_mac_hex: envelope.slots_mac_hex.slice(2),
  });

  const openVectors = [
    open(
      'x25519-695-slots-fit',
      'x25519',
      695,
      65_469,
      { reason: 'WRONG_RECIPIENT_KEY' },
      'The largest classical envelope within the size bound: it is read, and the key opens none of its slots.',
    ),
    open(
      'x25519-696-slots-too-large',
      'x25519',
      696,
      65_563,
      { code: 'ENC_ENVELOPE_TOO_LARGE' },
      'One slot more: within the slot bound, over the size bound.',
    ),
    open(
      'hybrid-55-slots-fit',
      'mlkem768x25519',
      55,
      65_376,
      { reason: 'WRONG_RECIPIENT_KEY' },
      'The largest hybrid envelope within the size bound.',
    ),
    open(
      'hybrid-56-slots-too-large',
      'mlkem768x25519',
      56,
      66_562,
      { code: 'ENC_ENVELOPE_TOO_LARGE' },
      'One slot more.',
    ),
    open(
      'x25519-1025-slots-too-many',
      'x25519',
      1025,
      96_489,
      { code: 'ENC_SLOTS_TOO_MANY' },
      'Over both bounds: the number of slots is judged before the size.',
    ),
    open(
      'hybrid-56-slots-too-large+slot-and-mac-lengths',
      'mlkem768x25519',
      56,
      66_560,
      { code: 'ENC_ENVELOPE_TOO_LARGE' },
      'Two more faults (a 47-byte wrap in slot 1, a 31-byte slots_mac): the size is judged before the fields of any slot.',
      laterFaults,
    ),
  ];

  const honest = await passphraseItem(CONTENT);
  const shortBlob = hex(honest.blob.subarray(0, 47));
  const params = (m: number, t: number, p: number) => ({ m, t, p });
  const passphraseOpen = (
    name: string,
    note: string,
    p: { m: number; t: number; p: number },
    limits: Record<string, number> | undefined,
    expected: { code: string } | { reason: string } | { plaintext: Uint8Array },
    blob: string = shortBlob,
  ) => ({
    name,
    note,
    envelope: { ...honest.envelope, passphrase: { ...honest.envelope.passphrase, params: p } },
    ciphertext_hex: blob,
    passphrase: PASSPHRASE,
    hashes: hashesHex(HASHES),
    ...(limits !== undefined ? { limits } : {}),
    ...('code' in expected
      ? { expected_error_code: expected.code }
      : 'reason' in expected
        ? { expected_matched: false, expected_reason: expected.reason }
        : { expected_matched: true, expected_plaintext_hex: hex(expected.plaintext) }),
  });
  const refused = { code: 'ENC_PASSPHRASE_PARAMS_EXCEED_POLICY' };
  // A blob below its 48-byte floor is refused after the limits and before the
  // key derivation: the reason shows that the parameters passed the limits,
  // without spending their cost.
  const passed = { reason: 'TAMPERED_CIPHERTEXT' };
  const passphraseOpenVectors = [
    passphraseOpen(
      'at-the-reference-ceiling',
      'Every parameter at the reference ceiling passes it.',
      params(2_097_152, 16, 8),
      undefined,
      passed,
    ),
    passphraseOpen(
      'memory-above-the-ceiling',
      'One KiB more.',
      params(2_097_153, 16, 8),
      undefined,
      refused,
    ),
    passphraseOpen(
      'iterations-above-the-ceiling',
      'One iteration more.',
      params(2_097_152, 17, 8),
      undefined,
      refused,
    ),
    passphraseOpen(
      'parallelism-above-the-ceiling',
      'One lane more.',
      params(2_097_152, 16, 9),
      undefined,
      refused,
    ),
    passphraseOpen(
      'limit-raised',
      'A caller may raise a limit: parameters above the reference ceiling pass.',
      params(4_194_304, 16, 8),
      { max_memory_kib: 4_194_304 },
      passed,
    ),
    passphraseOpen(
      'limit-raised-for-another-parameter',
      'A raised limit lifts only its own parameter.',
      params(2_097_152, 17, 8),
      { max_memory_kib: 4_194_304 },
      refused,
    ),
    passphraseOpen(
      'limit-lowered',
      'A caller may lower a limit below the reference ceiling.',
      params(131_072, 3, 1),
      { max_memory_kib: 65_536 },
      refused,
    ),
    passphraseOpen(
      'limit-lowered-to-the-parameters',
      'Limits equal to the parameters pass: the item opens.',
      FLOOR_PARAMS,
      { max_memory_kib: 65_536, max_iterations: 3, max_parallelism: 1 },
      { plaintext: CONTENT },
      hex(honest.blob),
    ),
    passphraseOpen(
      'limit-below-the-floor',
      'A limit below the registry floor refuses every record: the floor is judged first, so only parameters at or above it reach the limit.',
      FLOOR_PARAMS,
      { max_iterations: 2 },
      refused,
    ),
  ];
  // One valid key, repeated: the bounds count recipients, not distinct ones.
  const seal = (
    name: string,
    note: string,
    kem: SealedKem,
    count: number,
    expected_error_code: string | undefined,
    publicKey: Uint8Array = (kem === 'x25519' ? X_PUBLICS : H_PUBLICS)[0]!,
  ) => ({
    name,
    note,
    kem,
    recipient_count: count,
    recipient_public_hex: hex(publicKey),
    plaintext_hex: hex(CONTENT),
    hashes: hashesHex(HASHES),
    ...(expected_error_code !== undefined ? { expected_error_code } : {}),
  });
  const sealVectors = [
    seal('seal-x25519-695', 'As many as fit: sealed.', 'x25519', 695, undefined),
    seal('seal-x25519-696', 'One more.', 'x25519', 696, 'ENC_ENVELOPE_TOO_LARGE'),
    seal('seal-hybrid-55', 'As many as fit: sealed.', 'mlkem768x25519', 55, undefined),
    seal('seal-hybrid-56', 'One more.', 'mlkem768x25519', 56, 'ENC_ENVELOPE_TOO_LARGE'),
    seal(
      'seal-x25519-1025',
      'Over both bounds: the number of recipients is judged before the size.',
      'x25519',
      1025,
      'ENC_SLOTS_TOO_MANY',
    ),
    seal(
      'seal-x25519-696-short-keys',
      'The keys are 31 bytes long as well: the bounds are judged before any key.',
      'x25519',
      696,
      'ENC_ENVELOPE_TOO_LARGE',
      X_PUBLICS[0]!.subarray(1),
    ),
  ];
  const passphraseSealVectors = [
    { name: 'seal-memory-above-the-ceiling', params: params(2_097_153, 3, 1) },
    { name: 'seal-iterations-above-the-ceiling', params: params(65_536, 17, 1) },
    { name: 'seal-parallelism-above-the-ceiling', params: params(65_536, 3, 9) },
  ].map((vector) => ({
    ...vector,
    passphrase: PASSPHRASE,
    plaintext_hex: hex(CONTENT),
    hashes: hashesHex(HASHES),
    expected_error_code: 'ENC_PASSPHRASE_PARAMS_EXCEED_POLICY',
  }));

  return {
    version: 1,
    primitive: 'sealed-poe-resource-bounds',
    source:
      'The reference bounds a recipient enforces before any key work: at most 1024 slots, at most 65536 bytes of envelope, and the Argon2id ceiling m = 2097152 KiB, t = 16, p = 8.',
    description:
      'open_vectors: the size of a slots-path envelope is the length of the canonical CBOR encoding of the whole `enc` map (keys and length headers included), the same bytes a structural validator measures; envelope_bytes gives it for the envelope as shown. The slots are placeholders: the bounds are judged before any of them is tried, and an envelope within the bounds ends with the reason WRONG_RECIPIENT_KEY. seal_vectors: sealing to recipient_count recipients, each with the key recipient_public_hex, applies the same two bounds before it looks at any key; a vector without an expected_error_code is sealed. passphrase_open_vectors: Argon2id parameters above the limits are refused before any memory is allocated; `limits` (max_memory_kib, max_iterations, max_parallelism; a missing one is the reference value) replaces the reference ceiling when opening. Most cases carry a 47-byte blob, which is refused with the reason TAMPERED_CIPHERTEXT after the limits and before the key derivation, so that passing the limits can be observed without running Argon2id at that cost. passphrase_seal_vectors: sealing enforces the reference ceiling and takes no limits, because a record above it would be refused by every other reader.',
    reference: {
      max_slots: 1024,
      max_envelope_bytes: 65_536,
      argon2id_ceiling: { m: 2_097_152, t: 16, p: 8 },
    },
    open_vectors: openVectors,
    seal_vectors: sealVectors,
    passphrase_open_vectors: passphraseOpenVectors,
    passphrase_seal_vectors: passphraseSealVectors,
  };
}

// ---------------------------------------------------------------------------
// stream-endings.json
// ---------------------------------------------------------------------------

async function streamEndings(): Promise<Json> {
  // Two chunks: one full, one of 100 bytes.
  const plaintext = Uint8Array.from({ length: CHUNK_SIZE + 100 }, (_, i) => (i * 7 + 3) & 0xff);
  const other = Uint8Array.from(plaintext, (b, i) => (i === plaintext.length - 1 ? b ^ 0xff : b));
  const claim: ItemHashes = { 'sha2-256': sha256(plaintext), 'blake2b-256': blake2b256(plaintext) };

  const slotsItem = item('x25519', claim, plaintext);
  const slotsOther = item('x25519', claim, other);
  const passphraseHonest = await passphraseItem(plaintext, claim);
  const passphraseOther = await passphraseItem(other, {
    'sha2-256': sha256(other),
    'blake2b-256': blake2b256(other),
  });

  const body = SEALED_CHUNK_SIZE + 100 + 16; // sealed length of the two chunks
  type Transform =
    | { kind: 'flip_byte'; offset: number }
    | { kind: 'truncate_to'; length: number }
    | { kind: 'append_hex'; bytes_hex: string };
  const endings = (header: number, lastChunk: Uint8Array, lastChunkOfOther: Uint8Array) => {
    const vector = (
      name: string,
      note: string,
      transforms: Transform[],
      reason: string | null,
      released: number,
      extra: Record<string, Json> = {},
    ) => ({
      name,
      note,
      transforms,
      ...extra,
      expected_reason: reason,
      expected_plaintext_released: released,
    });
    return [
      vector(
        'whole',
        'The item as sealed: the stream ends normally after all of the plaintext.',
        [],
        null,
        plaintext.length,
      ),
      vector(
        'altered-first-chunk',
        'One bit of the first chunk.',
        [{ kind: 'flip_byte', offset: header + 3 }],
        'TAMPERED_CIPHERTEXT',
        0,
      ),
      vector(
        'altered-last-chunk',
        'One bit of the last chunk: the first chunk was already handed out.',
        [{ kind: 'flip_byte', offset: header + SEALED_CHUNK_SIZE + 5 }],
        'TAMPERED_CIPHERTEXT',
        CHUNK_SIZE,
      ),
      vector(
        'altered-last-tag',
        'The last byte of the stream.',
        [{ kind: 'flip_byte', offset: header + body - 1 }],
        'TAMPERED_CIPHERTEXT',
        CHUNK_SIZE,
      ),
      vector(
        'cut-after-first-chunk',
        'Cut at the chunk boundary: the first chunk is then the last one of the stream, and it was not sealed as the last.',
        [{ kind: 'truncate_to', length: header + SEALED_CHUNK_SIZE }],
        'TAMPERED_CIPHERTEXT',
        0,
      ),
      vector(
        'cut-inside-last-chunk',
        'One byte short.',
        [{ kind: 'truncate_to', length: header + body - 1 }],
        'TAMPERED_CIPHERTEXT',
        CHUNK_SIZE,
      ),
      vector(
        'cut-inside-first-chunk',
        'Cut in the middle of the first chunk.',
        [{ kind: 'truncate_to', length: header + 1000 }],
        'TAMPERED_CIPHERTEXT',
        0,
      ),
      vector(
        'extra-byte',
        'One byte after the last chunk.',
        [{ kind: 'append_hex', bytes_hex: '00' }],
        'TAMPERED_CIPHERTEXT',
        CHUNK_SIZE,
      ),
      vector(
        'extra-chunk',
        'The last chunk sent twice.',
        [{ kind: 'append_hex', bytes_hex: hex(lastChunk) }],
        'TAMPERED_CIPHERTEXT',
        CHUNK_SIZE,
      ),
      vector(
        'last-chunk-of-other-content',
        'The last chunk replaced by the last chunk of a seal of other content under the same key: every chunk authenticates and the stream is complete, but its content is not the one the hashes name. The last chunk is never handed out.',
        [
          { kind: 'truncate_to', length: header + SEALED_CHUNK_SIZE },
          { kind: 'append_hex', bytes_hex: hex(lastChunkOfOther) },
        ],
        'CONTENT_HASH_MISMATCH',
        CHUNK_SIZE,
      ),
    ];
  };

  const slotsVectors = [
    ...endings(
      0,
      slotsItem.ciphertext.subarray(SEALED_CHUNK_SIZE),
      slotsOther.ciphertext.subarray(SEALED_CHUNK_SIZE),
    ),
    {
      name: 'no-slot-opens',
      note: 'A secret that opens no slot: nothing is handed out.',
      transforms: [],
      recipient_secrets_hex: [hex(STRANGER)],
      expected_reason: 'WRONG_RECIPIENT_KEY',
      expected_plaintext_released: 0,
    },
    {
      name: 'altered-slots-mac',
      note: 'One bit of slots_mac: nothing is handed out.',
      transforms: [],
      slots_mac_hex: hex(flip(unhex(slotsItem.envelope.slots_mac_hex), 0)),
      expected_reason: 'TAMPERED_HEADER',
      expected_plaintext_released: 0,
    },
  ];
  const passphraseVectors = [
    ...endings(
      32,
      passphraseHonest.blob.subarray(32 + SEALED_CHUNK_SIZE),
      passphraseOther.blob.subarray(32 + SEALED_CHUNK_SIZE),
    ),
    {
      name: 'wrong-passphrase',
      note: 'The key does not reproduce the commitment header: nothing is handed out.',
      transforms: [],
      passphrase: 'wrong horse battery staple',
      expected_reason: 'TAMPERED_CIPHERTEXT',
      expected_plaintext_released: 0,
    },
    {
      name: 'altered-commitment-header',
      note: 'One bit of the 32-byte header.',
      transforms: [{ kind: 'flip_byte', offset: 0 }],
      expected_reason: 'TAMPERED_CIPHERTEXT',
      expected_plaintext_released: 0,
    },
    {
      name: 'cut-inside-commitment-header',
      note: 'Shorter than the header and one tag: refused before the key derivation.',
      transforms: [{ kind: 'truncate_to', length: 47 }],
      expected_reason: 'TAMPERED_CIPHERTEXT',
      expected_plaintext_released: 0,
    },
  ];

  const falseClaim = { 'sha2-256': hex(sha256(other)), 'blake2b-256': hex(blake2b256(plaintext)) };
  return {
    version: 1,
    primitive: 'sealed-poe-stream-endings',
    source:
      'How the plaintext of a sealed item ends when it is opened as a stream, on both key paths, and how sealing a stream ends when the content is not the one the hashes name.',
    description:
      'The plaintext is two chunks: 65536 bytes and 100 bytes. `slots` and `passphrase` are the same content sealed on each key path. Each vector applies `transforms` to the ciphertext of its path, in order (flip_byte: XOR the byte at `offset` with 0x01; truncate_to: keep the first `length` bytes; append_hex: append the bytes), and may replace recipient_secrets_hex, slots_mac_hex or passphrase. A stream opener hands out plaintext chunk by chunk; that plaintext is tentative until the stream ends normally, which happens only when every chunk authenticated, the last one was sealed as the last, and the whole content matched every digest in `hashes`. Any other ending is an error carrying expected_reason; null means the normal end. expected_plaintext_released is the number of plaintext bytes handed out before the end, always a prefix of plaintext_hex: every chunk before the faulty one, and never the last chunk of a stream whose content does not match. The result does not depend on how the ciphertext is cut into reads. A buffered opener reports the same reason and returns no plaintext at all. seal_vectors: sealing plaintext_hex as a stream under hashes it does not match fails with the typed error after expected_ciphertext_released bytes: the last chunk is held back until the digests of the whole input matched, so what was written is not a complete stream.',
    plaintext_hex: hex(plaintext),
    hashes: hashesHex(claim),
    slots: {
      envelope: slotsItem.envelope,
      recipient_secrets_hex: secretsFor('x25519'),
      ciphertext_hex: hex(slotsItem.ciphertext),
      vectors: slotsVectors,
    },
    passphrase: {
      envelope: passphraseHonest.envelope,
      passphrase: PASSPHRASE,
      ciphertext_hex: hex(passphraseHonest.blob),
      vectors: passphraseVectors,
    },
    seal_vectors: [
      {
        name: 'slots-seal-content-is-not-the-one-named',
        path: 'slots',
        kem: 'x25519',
        recipient_publics_hex: X_PUBLICS.map(hex),
        hashes: falseClaim,
        expected_error_code: 'CONTENT_HASH_MISMATCH',
        expected_ciphertext_released: SEALED_CHUNK_SIZE,
      },
      {
        name: 'passphrase-seal-content-is-not-the-one-named',
        path: 'passphrase',
        passphrase: PASSPHRASE,
        params: FLOOR_PARAMS,
        hashes: falseClaim,
        expected_error_code: 'CONTENT_HASH_MISMATCH',
        expected_ciphertext_released: 32 + SEALED_CHUNK_SIZE,
      },
    ],
  };
}

describe('build the sealed-poe check vectors (BUILD_FIXTURES=1 only)', () => {
  it.runIf(RUN)(
    'writes check-order.json, content-hashes.json, resource-bounds.json and stream-endings.json',
    async () => {
      write('check-order.json', await checkOrder());
      write('content-hashes.json', await contentHashes());
      write('resource-bounds.json', await resourceBounds());
      write('stream-endings.json', await streamEndings());
    },
    600_000,
  );
});
