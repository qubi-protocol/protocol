import assert from 'node:assert/strict';
import { diffieHellman, generateKeyPairSync, hkdfSync, randomBytes } from 'node:crypto';
import { auditEnvelope, createPolicy, envelopeDigest, openEnvelope, policyDigest, sealEnvelope } from '@qubi-protocol/sdk';
import { digest, openBody, sealBody, unwrapKey, wrapKey } from '../dist/protocol/primitives.js';
import type { Check } from './types.js';

const sample = Buffer.from('synthetic_reference,status,amount_minor\nCOMPARISON-001,settled,1250\n');
const classicalSuite = 'X25519+HKDF-SHA384+AES-256-KW+AES-256-GCM';

export const comparisonChecks: Check[] = [
  {
    id: 'comparison-x25519',
    group: 'comparison',
    title: 'X25519 file recovery baseline',
    description: 'Use a legitimate locally generated elliptic-curve key to open an encrypted synthetic file.',
    source: { label: 'RFC 7748, X25519 and quantum exposure', url: 'https://www.rfc-editor.org/rfc/rfc7748.html#section-7' },
    run(context, trace = () => {}) {
      const sender = generateKeyPairSync('x25519');
      const recipient = generateKeyPairSync('x25519');
      trace('Generated an X25519 key pair for each side of the local exchange.');

      const senderSecret = diffieHellman({ privateKey: sender.privateKey, publicKey: recipient.publicKey });
      const recipientSecret = diffieHellman({ privateKey: recipient.privateKey, publicKey: sender.publicKey });
      assert.ok(senderSecret.equals(recipientSecret), 'The two X25519 shared secrets differed.');
      trace('The sender and recipient independently derived matching X25519 shared secrets.');

      const salt = randomBytes(32);
      const header = Buffer.concat([
        Buffer.from(classicalSuite + '\0'),
        sender.publicKey.export({ format: 'der', type: 'spki' }),
        recipient.publicKey.export({ format: 'der', type: 'spki' }),
        salt,
      ]);
      const aad = digest(header);
      const senderWrappingKey = Buffer.from(hkdfSync('sha384', senderSecret, salt, aad, 32));
      const recipientWrappingKey = Buffer.from(hkdfSync('sha384', recipientSecret, salt, aad, 32));
      const fileKey = randomBytes(32);
      const wrappedKey = wrapKey(senderWrappingKey, fileKey);
      const body = sealBody(fileKey, sample, aad);
      trace('Wrapped a fresh file key and encrypted the sample with AES-GCM.');

      const recovered = openBody(unwrapKey(recipientWrappingKey, wrappedKey), body, aad);
      assert.ok(recovered.equals(sample), 'The X25519 recipient did not recover the sample.');
      trace('The legitimate recipient verified the authentication tag and recovered the original bytes.');
      return 'The local X25519 round trip passed. In the future-quantum model, recovery of its curve secret would expose this file key.';
    },
  },
  {
    id: 'comparison-qubi',
    group: 'comparison',
    title: 'qubi uses ML-KEM and rejects the X25519 suite',
    description: 'Open the same synthetic file through qubi and test its fixed suite rule with a synthetic X25519 declaration.',
    source: { label: 'NIST FIPS 203, ML-KEM', url: 'https://csrc.nist.gov/pubs/fips/203/final' },
    run(context, trace = () => {}) {
      const authority = generateKeyPairSync('ml-dsa-65');
      const recipient = generateKeyPairSync('ml-kem-768');
      const recipientPublicKeys = [recipient.publicKey];
      const id = 'synthetic-curve-comparison';
      const epoch = 1;
      const { signedPolicy, policyOpening } = createPolicy({
        id,
        epoch,
        signingKey: authority.privateKey,
        recipientPublicKeys,
      });
      const trust = { authorityPublicKey: authority.publicKey, id, epoch, policyDigest: policyDigest(signedPolicy) };
      trace('Signed and pinned a policy authorizing the generated ML-KEM-768 recipient.');

      const envelope = sealEnvelope({ plaintext: sample, signedPolicy, trust, policyOpening, recipientPublicKeys });
      const expectedDigest = envelopeDigest(envelope);
      const recipientPrivateKeys = [recipient.privateKey];
      trace('Sealed the same sample with qubi and pinned the complete envelope digest.');

      const audit = auditEnvelope({ envelope, trust, expectedDigest, policyOpening, recipientPrivateKeys });
      assert.deepEqual(audit, { recipientCount: 1, plaintextBytes: sample.length });
      const opened = openEnvelope({ envelope, trust, expectedDigest, privateKey: recipient.privateKey });
      assert.ok(opened.equals(sample), 'The qubi recipient did not recover the sample.');
      trace('The local auditor verified the wrap and payload. The ML-KEM recipient recovered the original bytes.');

      const fields = JSON.parse(envelope.header.toString('utf8')) as unknown[];
      fields[1] = classicalSuite;
      const variant = { ...envelope, header: Buffer.from(JSON.stringify(fields)) };
      // Re-pin this synthetic variant so the suite rule, rather than the digest, decides the test.
      assert.throws(() => auditEnvelope({
        envelope: variant,
        trust,
        expectedDigest: envelopeDigest(variant),
        policyOpening,
        recipientPrivateKeys,
      }), { message: 'Unsupported suite' });
      trace('The fixed-suite check rejected the synthetic X25519 declaration.');
      return 'qubi opened the same file through ML-KEM and rejected the curve-based suite marker. This checks local behavior under the stated threat model.';
    },
  },
];
