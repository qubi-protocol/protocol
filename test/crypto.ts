import assert from 'node:assert/strict';
import {
  decapsulate,
  encapsulate,
  generateKeyPairSync,
  sign,
  verify,
} from 'node:crypto';
import { unwrapKey, wrapKey } from '../dist/protocol/primitives.js';
import type { Check } from './types.js';

const recipientNames = ['Bank', 'Processor', 'Auditor'];
const sources = {
  wrap: { label: 'RFC 3394 §4.6', url: 'https://www.rfc-editor.org/rfc/rfc3394.html#section-4.6' },
  kem: { label: 'NIST FIPS 203', url: 'https://csrc.nist.gov/pubs/fips/203/final' },
  signature: { label: 'NIST FIPS 204', url: 'https://csrc.nist.gov/pubs/fips/204/final' },
};

export const cryptoChecks: Check[] = [
  {
    id: 'aes-wrap-vector',
    group: 'primitives',
    title: 'AES-256 Key Wrap reference vector',
    description: 'Compare both wrap and unwrap to a fixed published test vector.',
    source: sources.wrap,
    run() {
      const inputKey = Buffer.from('00112233445566778899aabbccddeeff000102030405060708090a0b0c0d0e0f', 'hex');
      const testKek = Buffer.from('000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f', 'hex');
      const expected = Buffer.from('28c9f404c4b810f4cbccb35cfb87f8263f5786e2d80ed326cbc7f0e71a99f43bfb988b9b7a02dd21', 'hex');
      assert.deepEqual(wrapKey(testKek, inputKey), expected);
      assert.deepEqual(unwrapKey(testKek, expected), inputKey);
      return 'Matched all 40 published ciphertext bytes and recovered the original 32-byte test input.';
    },
  },
  {
    id: 'ml-kem-round-trip',
    group: 'primitives',
    title: 'ML-KEM-768 key encapsulation',
    description: 'Generate a fresh keypair and confirm both sides independently obtain the same secret.',
    source: sources.kem,
    run() {
      const recipient = generateKeyPairSync('ml-kem-768');
      const { sharedKey, ciphertext } = encapsulate(recipient.publicKey);
      assert.equal(ciphertext.length, 1088);
      assert.equal(sharedKey.length, 32);
      assert.ok(decapsulate(recipient.privateKey, ciphertext).equals(sharedKey), 'The two ML-KEM secrets differed.');
      return 'Encapsulation and decapsulation agreed on a 32-byte secret over a 1,088-byte ciphertext.';
    },
  },
  {
    id: 'ml-dsa-policy-signature',
    group: 'primitives',
    title: 'ML-DSA-65 policy signature',
    description: 'Verify a policy signature and check that changing its version invalidates it.',
    source: sources.signature,
    run() {
      const authority = generateKeyPairSync('ml-dsa-65');
      const policy = Buffer.from(JSON.stringify(['synthetic-reconciliation', 1, recipientNames]));
      const changed = Buffer.from(JSON.stringify(['synthetic-reconciliation', 2, recipientNames]));
      const signature = sign(null, policy, authority.privateKey);
      assert.equal(verify(null, policy, authority.publicKey, signature), true);
      assert.equal(verify(null, changed, authority.publicKey, signature), false);
      return 'The signed version verified. Verification rejected the same signature after the version changed.';
    },
  },
];
