import assert from 'node:assert/strict';
import { encapsulate, generateKeyPairSync, randomBytes, type KeyObject } from 'node:crypto';
import {
  auditEnvelope, createPolicy, envelopeDigest, openEnvelope, policyDigest, sealEnvelope,
  type AuditEnvelopeInput, type Envelope, type GeneratedKeyPair, type OpenEnvelopeInput,
} from '@qubi-protocol/sdk';
import { deriveWrappingKey, digest, sealBody, wrapKey } from '../dist/protocol/primitives.js';
import type { Check, TestContext, Trace } from './types.js';

const scenario = Symbol('qubi envelope conformance');
const id = 'synthetic-reconciliation';
const epoch = 7;
const plaintext = Buffer.from('synthetic_reference,status,amount_minor\nCONFORMANCE-001,settled,1250\n');

function issueAndSeal(authority: GeneratedKeyPair, policyEpoch: number, authorized: GeneratedKeyPair[], recipients: GeneratedKeyPair[], trace?: Trace) {
  const { signedPolicy, policyOpening } = createPolicy({
    id,
    epoch: policyEpoch,
    signingKey: authority.privateKey,
    recipientPublicKeys: authorized.map(({ publicKey }) => publicKey),
  });
  trace?.(`Signed policy epoch ${policyEpoch} with ML-DSA-65 and pinned its digest. The policy commits to ${authorized.length} permitted keys.`);
  const trust = { authorityPublicKey: authority.publicKey, id, epoch: policyEpoch, policyDigest: policyDigest(signedPolicy) };
  const envelope = sealEnvelope({
    plaintext,
    signedPolicy,
    trust,
    policyOpening,
    recipientPublicKeys: recipients.map(({ publicKey }) => publicKey),
  });
  trace?.(`Sealed a ${plaintext.length}-byte export with AES-GCM and wrapped its file key for ${recipients.length} ML-KEM recipients.`);
  return { envelope, policyOpening, trust, expectedDigest: envelopeDigest(envelope) };
}

function makeFixture(trace?: Trace) {
  const authority = generateKeyPairSync('ml-dsa-65');
  const authorized = Array.from({ length: 4 }, () => generateKeyPairSync('ml-kem-768'));
  const recipients = authorized.slice(0, 3);
  trace?.('Generated fresh payment fixture keys for the policy issuer and four test recipients.');
  return {
    ...issueAndSeal(authority, epoch, authorized, recipients, trace),
    authority,
    authorized,
    recipients,
    outsider: generateKeyPairSync('ml-kem-768'),
  };
}

type EnvelopeFixture = ReturnType<typeof makeFixture>;

function fixture(context: TestContext, trace?: Trace): EnvelopeFixture {
  const previous = context[scenario] as EnvelopeFixture | undefined;
  if (previous) return previous;
  const sample = makeFixture(trace);
  context[scenario] = sample;
  return sample;
}

function audit(sample: EnvelopeFixture, overrides: Partial<AuditEnvelopeInput> = {}) {
  return auditEnvelope({
    envelope: sample.envelope,
    trust: sample.trust,
    expectedDigest: sample.expectedDigest,
    policyOpening: sample.policyOpening,
    recipientPrivateKeys: sample.recipients.map(({ privateKey }) => privateKey),
    ...overrides,
  });
}

function open(sample: EnvelopeFixture, privateKey: KeyObject, overrides: Partial<OpenEnvelopeInput> = {}) {
  return openEnvelope({
    envelope: sample.envelope,
    trust: sample.trust,
    expectedDigest: sample.expectedDigest,
    privateKey,
    ...overrides,
  });
}

function rejectsVariant(sample: EnvelopeFixture, envelope: Envelope, message: string, overrides: Partial<AuditEnvelopeInput> = {}) {
  // Pin the variant in the fixture so the targeted inner check must reject it.
  assert.throws(() => audit(sample, { envelope, expectedDigest: envelopeDigest(envelope), ...overrides }), { message });
}

type MutableTestHeader = [string, string, string, string, [string, string, string][]];

function withHeader(envelope: Envelope, update: (header: MutableTestHeader) => void): Envelope {
  const header = JSON.parse(envelope.header.toString('utf8')) as MutableTestHeader;
  update(header);
  return { ...envelope, header: Buffer.from(JSON.stringify(header)) };
}

function fixtureWithWrappedKeys(envelope: Envelope, recipients: { publicKey: KeyObject; fileKey: Buffer }[], bodyKey: Buffer): Envelope {
  const fingerprints = recipients.map(({ publicKey, fileKey }) => ({
    publicKey,
    fileKey,
    fingerprint: digest(publicKey.export({ format: 'der', type: 'spki' })).toString('hex'),
  })).sort((left, right) => left.fingerprint.localeCompare(right.fingerprint));
  const updated = withHeader(envelope, (header) => {
    const artifactId = Buffer.from(header[2], 'hex');
    const policyHash = Buffer.from(header[3], 'hex');
    header[4] = fingerprints.map(({ publicKey, fileKey, fingerprint }, index) => {
      const { sharedKey, ciphertext } = encapsulate(publicKey);
      const wrappingKey = deriveWrappingKey(sharedKey, artifactId, policyHash, index, ciphertext);
      return [fingerprint, ciphertext.toString('hex'), wrapKey(wrappingKey, fileKey).toString('hex')];
    });
  });
  return { ...updated, body: sealBody(bodyKey, plaintext, digest(updated.header)) };
}

export const qubiChecks: Check[] = [
  {
    id: 'qubi-envelope-round-trip',
    group: 'payment',
    title: 'qubi envelope verifies and opens',
    description: 'Seal one export for three of four authorized recipients under a pinned signed policy. Audit the complete header and authenticate the body.',
    run(context, trace) {
      const sample = fixture(context, trace);
      assert.deepEqual(audit(sample), { recipientCount: 3, plaintextBytes: plaintext.length });
      trace?.('The local audit checked the policy signature, every recovery entry, the common key, and the payload tag.');
      for (const recipient of sample.recipients) {
        assert.deepEqual(open(sample, recipient.privateKey), plaintext);
      }
      trace?.('All three recipients independently opened the envelope and recovered identical bytes.');
      return `The audit validated all three entries and the authenticated body. Each recipient recovered the exact synthetic export. Artifact ${sample.expectedDigest.toString('hex').slice(0, 20)}.`;
    },
  },
  {
    id: 'qubi-envelope-witness-coverage',
    group: 'payment',
    title: 'Unlisted recipient and incomplete audit rejected',
    description: 'Try an unrelated recipient key and give the auditor witnesses for only two of the three entries.',
    run(context) {
      const sample = fixture(context);
      assert.throws(() => open(sample, sample.outsider.privateKey), { message: 'Recipient key is not listed' });
      assert.throws(() => audit(sample, {
        recipientPrivateKeys: sample.recipients.slice(0, 2).map(({ privateKey }) => privateKey),
      }), { message: 'Missing recipient witness key' });
      return 'The unrelated recipient could not open the envelope. The audit refused to approve an entry without a matching witness key.';
    },
  },
  {
    id: 'qubi-envelope-policy-pinning',
    group: 'payment',
    title: 'Policy signer, epoch, and digest are pinned',
    description: 'Build valid local envelopes with a different signing key, an old epoch, or a different policy digest.',
    run(context) {
      const sample = fixture(context);
      const otherAuthority = generateKeyPairSync('ml-dsa-65');
      const otherIssuer = issueAndSeal(otherAuthority, epoch, sample.authorized, sample.recipients);
      const outdated = issueAndSeal(sample.authority, epoch - 1, sample.authorized, sample.recipients);
      const otherPolicy = issueAndSeal(sample.authority, epoch, sample.recipients, sample.recipients);
      rejectsVariant(sample, otherIssuer.envelope, 'Untrusted policy signature', { policyOpening: otherIssuer.policyOpening });
      rejectsVariant(sample, outdated.envelope, 'Unexpected policy scope or version', { policyOpening: outdated.policyOpening });
      rejectsVariant(sample, otherPolicy.envelope, 'Unexpected policy digest', { policyOpening: otherPolicy.policyOpening });
      return 'Rejected a policy signed by another authority, a valid signature on an outdated epoch, and a different policy signed at the pinned epoch.';
    },
  },
  {
    id: 'qubi-envelope-artifact-binding',
    group: 'payment',
    title: 'A different valid envelope cannot replace the pinned file',
    description: 'Seal different contents under the same valid signed policy and check both audit and recipient opening against the original digest.',
    run(context) {
      const sample = fixture(context);
      const replacement = sealEnvelope({
        plaintext: Buffer.from('synthetic_reference,status,amount_minor\nCONFORMANCE-002,settled,1300\n'),
        signedPolicy: sample.envelope.signedPolicy,
        trust: sample.trust,
        policyOpening: sample.policyOpening,
        recipientPublicKeys: sample.recipients.map(({ publicKey }) => publicKey),
      });
      assert.throws(() => audit(sample, { envelope: replacement }), { message: 'Envelope digest mismatch' });
      assert.throws(() => open(sample, sample.recipients[0].privateKey, { envelope: replacement }), { message: 'Envelope digest mismatch' });
      return 'A new valid envelope could neither replace the intended export for the auditor nor open under the original digest.';
    },
  },
  {
    id: 'qubi-envelope-private-allow-list',
    group: 'payment',
    title: 'Signed private allowlist controls every recovery entry',
    description: 'Check an altered opening and a well-formed local recovery entry for a key outside the signed policy.',
    run(context) {
      const sample = fixture(context);
      const changedSalt = Buffer.from(sample.policyOpening.salt);
      changedSalt[0] ^= 1;
      assert.throws(() => audit(sample, { policyOpening: { ...sample.policyOpening, salt: changedSalt } }), { message: 'Invalid policy opening' });
      const fileKey = randomBytes(32);
      const outsiderOnly = fixtureWithWrappedKeys(sample.envelope, [{ publicKey: sample.outsider.publicKey, fileKey }], fileKey);
      rejectsVariant(sample, outsiderOnly, 'Recipient is outside the signed policy', { recipientPrivateKeys: [sample.outsider.privateKey] });
      return 'The signed commitment rejected an altered opening. A structurally valid wrap fell outside the allowlist and was rejected.';
    },
  },
  {
    id: 'qubi-envelope-header-grammar',
    group: 'payment',
    title: 'Only the canonical header and fixed suite are accepted',
    description: 'Check a differently serialized header, duplicate or empty recovery entries, and a fixture that declares an unsupported suite.',
    run(context) {
      const sample = fixture(context);
      const spaced = { ...sample.envelope, header: Buffer.concat([sample.envelope.header, Buffer.from('\n')]) };
      rejectsVariant(sample, spaced, 'Invalid envelope header');
      const duplicate = withHeader(sample.envelope, (header) => { header[4] = [header[4][0], header[4][0]]; });
      rejectsVariant(sample, duplicate, 'Invalid envelope header');
      const empty = withHeader(sample.envelope, (header) => { header[4] = []; });
      rejectsVariant(sample, empty, 'Invalid envelope header');
      const otherSuite = withHeader(sample.envelope, (header) => { header[1] = 'unapproved-suite-fixture'; });
      rejectsVariant(sample, otherSuite, 'Unsupported suite');
      return 'Rejected noncanonical bytes, duplicate entries, an empty recipient list, and an unapproved cryptographic suite.';
    },
  },
  {
    id: 'qubi-envelope-common-key',
    group: 'payment',
    title: 'Individually valid wraps must recover the same file key',
    description: 'Build two approved local wraps that recover different keys and use one key to encrypt the body.',
    run(context) {
      const sample = fixture(context);
      const commonKey = randomBytes(32);
      const differentKey = Buffer.from(commonKey);
      differentKey[0] ^= 1;
      const selected = sample.recipients.slice(0, 2);
      const variant = fixtureWithWrappedKeys(sample.envelope, [
        { publicKey: selected[0].publicKey, fileKey: commonKey },
        { publicKey: selected[1].publicKey, fileKey: differentKey },
      ], commonKey);
      rejectsVariant(sample, variant, 'Recovery entries produce different file keys', {
        recipientPrivateKeys: selected.map(({ privateKey }) => privateKey),
      });
      return 'Both permitted entries carried valid keys, but the audit rejected them because the file keys differed.';
    },
  },
  {
    id: 'qubi-envelope-payload-authentication',
    group: 'payment',
    title: 'Payload authentication is required after header approval',
    description: 'Retain the valid header while changing a ciphertext byte or constructing a body encrypted under a different file key.',
    run(context) {
      const sample = fixture(context);
      const alteredBody = Buffer.from(sample.envelope.body);
      alteredBody[12] ^= 1;
      const otherBody = sealBody(randomBytes(32), plaintext, digest(sample.envelope.header));
      for (const body of [alteredBody, otherBody]) {
        const envelope = { ...sample.envelope, body };
        assert.throws(() => audit(sample, { envelope }), { message: 'Envelope digest mismatch' });
        const expectedDigest = envelopeDigest(envelope);
        rejectsVariant(sample, envelope, 'Payload authentication failed');
        assert.throws(() => open(sample, sample.recipients[0].privateKey, { envelope, expectedDigest }), { message: 'Payload authentication failed' });
      }
      return 'The original digest rejected both replacements. With each synthetic variant pinned, the audit and recipient still rejected its body at authentication.';
    },
  },
  {
    id: 'qubi-envelope-header-authentication',
    group: 'payment',
    title: 'Payload is authenticated against its exact header',
    description: 'Pair a valid header with a body sealed under the same file key for a different valid header.',
    run(context) {
      const sample = fixture(context);
      const fileKey = randomBytes(32);
      const recipients = sample.recipients.map((recipient) => ({ ...recipient, fileKey }));
      const first = fixtureWithWrappedKeys(sample.envelope, recipients, fileKey);
      const second = fixtureWithWrappedKeys(sample.envelope, recipients, fileKey);
      assert.ok(!first.header.equals(second.header));
      assert.equal(audit(sample, { envelope: first, expectedDigest: envelopeDigest(first) }).recipientCount, recipients.length);
      assert.equal(audit(sample, { envelope: second, expectedDigest: envelopeDigest(second) }).recipientCount, recipients.length);
      const envelope = { ...first, body: second.body };
      const expectedDigest = envelopeDigest(envelope);
      rejectsVariant(sample, envelope, 'Payload authentication failed');
      assert.throws(() => open(sample, recipients[0].privateKey, { envelope, expectedDigest }), { message: 'Payload authentication failed' });
      return 'Both originals opened with the same file key. The auditor and recipient rejected a body paired with the other header.';
    },
  },
];
