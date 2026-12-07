import {
  createPublicKey, decapsulate, encapsulate, randomBytes, sign, verify, type KeyObject,
} from 'node:crypto';
import {
  deriveWrappingKey, digest, openBody, sealBody, unwrapKey, wrapKey,
} from './primitives.js';
import type {
  AuditEnvelopeInput, CreatePolicyInput, Envelope, EnvelopeAudit, IssuedPolicy, OpenEnvelopeInput,
  PolicyOpening, PolicyTrust, SealEnvelopeInput, SignedObject,
} from './types.js';

const policyFormat = 'qubi/policy/v1';
const headerFormat = 'qubi/envelope/v1';
const suite = 'ML-KEM-768+HKDF-SHA384+AES-256-KW+AES-256-GCM';
const allowlistDomain = Buffer.from('qubi/allowlist/v1\0');
const artifactDomain = Buffer.from('qubi/artifact/v1\0');

function requireValue(passes: unknown, message: string): asserts passes {
  if (!passes) throw new Error(message);
}

function encode(fields: readonly unknown[]): Buffer {
  return Buffer.from(JSON.stringify(fields));
}

function decode(bytes: Buffer, fieldCount: number, message: string): unknown[] {
  let fields: unknown;
  try {
    fields = JSON.parse(bytes.toString('utf8'));
  } catch {
    throw new Error(message);
  }
  requireValue(Array.isArray(fields) && fields.length === fieldCount && encode(fields).equals(bytes), message);
  return fields;
}

function isHex(value: unknown, bytes: number): value is string {
  return typeof value === 'string' && value.length === bytes * 2 && /^[0-9a-f]+$/.test(value);
}

function assertKey(key: KeyObject, algorithm: string, type: 'public' | 'private', message: string): void {
  requireValue(key?.type === type && key.asymmetricKeyType === algorithm, message);
}

function fingerprint(publicKey: KeyObject): string {
  assertKey(publicKey, 'ml-kem-768', 'public', 'Invalid recipient public key');
  return digest(publicKey.export({ format: 'der', type: 'spki' })).toString('hex');
}

function recipientFor(privateKey: KeyObject): string {
  assertKey(privateKey, 'ml-kem-768', 'private', 'Invalid recipient private key');
  return fingerprint(createPublicKey(privateKey));
}

function validScope(id: unknown, epoch: unknown): boolean {
  return typeof id === 'string' && id.length > 0 && typeof epoch === 'number' && Number.isSafeInteger(epoch) && epoch > 0;
}

function allowlistCommitment(opening: PolicyOpening): Buffer {
  const { salt, fingerprints } = opening ?? {};
  requireValue(Buffer.isBuffer(salt) && salt.length === 32 && Array.isArray(fingerprints) && fingerprints.length > 0, 'Invalid policy opening');
  requireValue(fingerprints.every((id, i) => isHex(id, 48) && (i === 0 || fingerprints[i - 1] < id)), 'Invalid policy opening');
  return digest(Buffer.concat([allowlistDomain, salt, encode(fingerprints)]));
}

export function createPolicy({ id, epoch, signingKey, recipientPublicKeys }: CreatePolicyInput): IssuedPolicy {
  requireValue(validScope(id, epoch), 'Invalid policy scope or version');
  assertKey(signingKey, 'ml-dsa-65', 'private', 'Invalid policy signing key');
  const policyOpening = {
    salt: randomBytes(32),
    fingerprints: [...new Set(recipientPublicKeys.map(fingerprint))].sort(),
  };
  const commitment = allowlistCommitment(policyOpening);
  const payload = encode([policyFormat, suite, id, epoch, commitment.toString('hex')]);
  return { signedPolicy: { payload, signature: sign(null, payload, signingKey) }, policyOpening };
}

export function policyDigest(signedPolicy: SignedObject): Buffer {
  return digest(signedPolicy.payload);
}

function verifyPolicy(signedPolicy: SignedObject, trust: PolicyTrust) {
  assertKey(trust?.authorityPublicKey, 'ml-dsa-65', 'public', 'Untrusted policy signature');
  const { payload, signature } = signedPolicy ?? {};
  requireValue(Buffer.isBuffer(payload) && Buffer.isBuffer(signature) && verify(null, payload, trust.authorityPublicKey, signature), 'Untrusted policy signature');
  const [format, policySuite, id, epoch, allowlist] = decode(payload, 5, 'Invalid signed policy');
  requireValue(format === policyFormat && policySuite === suite && validScope(id, epoch) && isHex(allowlist, 48), 'Invalid signed policy');
  requireValue(id === trust.id && epoch === trust.epoch, 'Unexpected policy scope or version');
  const pinnedDigest = policyDigest(signedPolicy);
  requireValue(Buffer.isBuffer(trust.policyDigest) && pinnedDigest.equals(trust.policyDigest), 'Unexpected policy digest');
  return { pinnedDigest, allowlist: Buffer.from(allowlist, 'hex') };
}

function approvedRecipients(policyOpening: PolicyOpening, allowlist: Buffer): Set<string> {
  requireValue(allowlistCommitment(policyOpening).equals(allowlist), 'Invalid policy opening');
  return new Set(policyOpening.fingerprints);
}

// Output commits to the signed policy bytes, its signature, and the complete header and encrypted body.
export function envelopeDigest({ signedPolicy, header, body }: Envelope): Buffer {
  return digest(Buffer.concat([
    artifactDomain,
    policyDigest(signedPolicy),
    digest(signedPolicy.signature),
    digest(header),
    digest(body),
  ]));
}

export function sealEnvelope({ plaintext, signedPolicy, trust, policyOpening, recipientPublicKeys }: SealEnvelopeInput): Envelope {
  requireValue(Buffer.isBuffer(plaintext), 'Plaintext must be bytes');
  const policy = verifyPolicy(signedPolicy, trust);
  const approved = approvedRecipients(policyOpening, policy.allowlist);
  const ids = recipientPublicKeys.map(fingerprint);
  requireValue(ids.length > 0 && new Set(ids).size === ids.length, 'Invalid recipient list');
  requireValue(ids.every((id) => approved.has(id)), 'Recipient is outside the signed policy');

  const fileKey = randomBytes(32);
  const artifactId = randomBytes(32);
  const entries = recipientPublicKeys.map((publicKey, index) => {
    const { sharedKey, ciphertext } = encapsulate(publicKey);
    const wrappingKey = deriveWrappingKey(sharedKey, artifactId, policy.pinnedDigest, index, ciphertext);
    return [ids[index], ciphertext.toString('hex'), wrapKey(wrappingKey, fileKey).toString('hex')];
  });
  const header = encode([headerFormat, suite, artifactId.toString('hex'), policy.pinnedDigest.toString('hex'), entries]);
  return { signedPolicy, header, body: sealBody(fileKey, plaintext, digest(header)) };
}

function readEnvelope(envelope: Envelope, trust: PolicyTrust, expectedDigest: Buffer) {
  const policy = verifyPolicy(envelope?.signedPolicy, trust);
  const { header, body } = envelope;
  requireValue(Buffer.isBuffer(header) && Buffer.isBuffer(body) && body.length >= 28, 'Invalid envelope bytes');
  requireValue(Buffer.isBuffer(expectedDigest) && envelopeDigest(envelope).equals(expectedDigest), 'Envelope digest mismatch');
  const [format, headerSuite, artifactId, boundPolicy, entries] = decode(header, 5, 'Invalid envelope header');
  requireValue(format === headerFormat && isHex(artifactId, 32) && boundPolicy === policy.pinnedDigest.toString('hex'), 'Invalid envelope header');
  requireValue(headerSuite === suite, 'Unsupported suite');
  requireValue(Array.isArray(entries) && entries.length > 0, 'Invalid envelope header');
  const slots = entries.map((entry, index) => {
    requireValue(Array.isArray(entry) && entry.length === 3, 'Invalid envelope header');
    const [id, encapsulation, wrappedKey] = entry;
    requireValue(isHex(id, 48) && isHex(encapsulation, 1088) && isHex(wrappedKey, 40), 'Invalid envelope header');
    return { id, index, encapsulation: Buffer.from(encapsulation, 'hex'), wrappedKey: Buffer.from(wrappedKey, 'hex') };
  });
  requireValue(new Set(slots.map(({ id }) => id)).size === slots.length, 'Invalid envelope header');
  return { ...policy, artifactId: Buffer.from(artifactId, 'hex'), slots, body, aad: digest(header) };
}

type CheckedEnvelope = ReturnType<typeof readEnvelope>;

function recoverFileKey(checked: CheckedEnvelope, slot: CheckedEnvelope['slots'][number], privateKey: KeyObject): Buffer {
  const sharedKey = decapsulate(privateKey, slot.encapsulation);
  const wrappingKey = deriveWrappingKey(sharedKey, checked.artifactId, checked.pinnedDigest, slot.index, slot.encapsulation);
  try {
    return unwrapKey(wrappingKey, slot.wrappedKey);
  } catch {
    throw new Error('File key recovery failed');
  }
}

// The application supplies a trusted digest for an envelope accepted by an audit or equivalent proof.
export function openEnvelope({ envelope, trust, expectedDigest, privateKey }: OpenEnvelopeInput): Buffer {
  const checked = readEnvelope(envelope, trust, expectedDigest);
  const id = recipientFor(privateKey);
  const slot = checked.slots.find((entry) => entry.id === id);
  requireValue(slot, 'Recipient key is not listed');
  return openBody(recoverFileKey(checked, slot, privateKey), checked.body, checked.aad);
}

// This local relation evaluator consumes private witnesses and returns only evidence counts.
export function auditEnvelope({
  envelope, trust, expectedDigest, policyOpening, recipientPrivateKeys,
  expectedPlaintextDigest, requireAllRecipients = false,
}: AuditEnvelopeInput): EnvelopeAudit {
  const checked = readEnvelope(envelope, trust, expectedDigest);
  const approved = approvedRecipients(policyOpening, checked.allowlist);
  requireValue(checked.slots.every((slot) => approved.has(slot.id)), 'Recipient is outside the signed policy');
  if (requireAllRecipients) requireValue(checked.slots.length === approved.size, 'Missing approved recipient recovery entry');
  const witnesses = new Map(recipientPrivateKeys.map((key) => [recipientFor(key), key]));

  let fileKey: Buffer | undefined;
  for (const slot of checked.slots) {
    const privateKey = witnesses.get(slot.id);
    requireValue(privateKey, 'Missing recipient witness key');
    const recovered = recoverFileKey(checked, slot, privateKey);
    fileKey ??= recovered;
    requireValue(recovered.equals(fileKey), 'Recovery entries produce different file keys');
  }
  // readEnvelope has already required at least one valid slot.
  const plaintext = openBody(fileKey!, checked.body, checked.aad);
  if (expectedPlaintextDigest !== undefined) {
    requireValue(Buffer.isBuffer(expectedPlaintextDigest) && digest(plaintext).equals(expectedPlaintextDigest), 'Payload differs from the signed inventory');
  }
  return { recipientCount: checked.slots.length, plaintextBytes: plaintext.length };
}
