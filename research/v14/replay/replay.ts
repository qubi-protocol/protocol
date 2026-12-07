import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash, createPublicKey, verify } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { performance } from 'node:perf_hooks';

const [executable, fixtureDirectory] = process.argv.slice(2);
assert.ok(executable && fixtureDirectory, 'Supply the native verifier and the public fixture directory');
const host = resolve(executable);
const directory = resolve(fixtureDirectory);
const profile = {
  image_id: '92dda4eb733a5a76f12ba0b73d9283181991eb5343fb4998097b9c9b15d1df29',
  parameters: '845fdbd075885618df947dbd97d955440b1eb3b06cdd7146f1b87deed50a2023',
  receipt_format: 'composite',
  segment_limit_po2: 18,
};
const widths = {
  recipient: 1184, plan: 32, seed_matrix: 160, seed_commitment: 128, file_matrix: 98,
  file_commitment: 97, artifact: 32, prepared: 3488, capsule: 1088, wrap: 40, body: 61,
};
const scalar = ['epoch', 'slot', 'limit'] as const;
type ByteField = keyof typeof widths;
type PublicRecord = Record<ByteField, Buffer> & Record<(typeof scalar)[number], number>;
type JsonObject = Record<string, unknown>;

function object(value: unknown, label: string): JsonObject {
  assert(value !== null && typeof value === 'object' && !Array.isArray(value), `invalid ${label}`);
  return value as JsonObject;
}

function text(value: unknown, label: string): string {
  assert(typeof value === 'string', `invalid ${label}`);
  return value;
}

function byteArray(value: unknown, width: number): value is number[] {
  return Array.isArray(value) && value.length === width
    && value.every((byte: unknown) => typeof byte === 'number' && Number.isInteger(byte) && byte >= 0 && byte <= 255);
}

function u32(number: number): Buffer {
  const bytes = Buffer.alloc(4);
  bytes.writeUInt32BE(number);
  return bytes;
}

function frame(tag: string, fields: readonly Buffer[]): Buffer {
  return Buffer.concat([Buffer.from(`qubi/v13/${tag}\0`), ...fields.flatMap((field) => [u32(field.length), field])]);
}

const enrollment = (p: PublicRecord) => frame('enrollment', [
  p.recipient, p.plan, u32(p.epoch), u32(p.limit), p.seed_matrix, p.seed_commitment,
]);
const approval = (p: PublicRecord) => frame('approval', [
  enrollment(p), u32(p.slot), p.artifact, p.file_matrix, p.file_commitment,
]);
const journal = (p: PublicRecord) => frame('receipt', [approval(p), p.capsule, p.wrap, p.body, p.prepared]);

function invoke(command: 'profile' | 'prepare' | 'verify', input: unknown = null, expectedError?: string): unknown {
  const result = spawnSync(host, [command], {
    input: JSON.stringify(input), encoding: 'utf8', maxBuffer: 96 * 1024 * 1024,
  });
  if (result.error) throw result.error;
  if (expectedError) {
    assert.notEqual(result.status, 0, 'Unexpected acceptance');
    assert.ok(result.stderr.includes(expectedError), result.stderr);
    return;
  }
  assert.equal(result.status, 0, result.stderr || `Failed ${command} with ${result.signal}`);
  return JSON.parse(result.stdout);
}

function publicAuditInput(fixture: JsonObject, delivery: JsonObject): PublicRecord {
  const record = object(delivery.record, 'public record');
  const byteFields = Object.keys(widths) as ByteField[];
  assert.deepEqual(Object.keys(record).sort(), [...byteFields, ...scalar].sort(), 'unexpected public fields');
  const byteValues = {} as Record<ByteField, Buffer>;
  for (const field of byteFields) {
    const value = record[field];
    assert(byteArray(value, widths[field]), `invalid public ${field}`);
    byteValues[field] = Buffer.from(value);
  }
  const [epoch, slot, limit] = scalar.map((field) => {
    const value = record[field];
    assert(typeof value === 'number' && Number.isInteger(value) && value >= 0 && value <= 0xffff_ffff);
    return value;
  });
  const p = { ...byteValues, epoch, slot, limit };
  const trust = object(fixture.trust, 'fixture trust pins');
  const owner = createPublicKey(text(trust.owner, 'owner trust pin'));
  const identity = createPublicKey(text(trust.recipientIdentity, 'recipient identity trust pin'));
  const kem = createPublicKey(text(trust.recipientKem, 'recipient KEM trust pin'));
  assert.equal(owner.asymmetricKeyType, 'ml-dsa-65');
  assert.equal(identity.asymmetricKeyType, 'ml-dsa-65');
  assert.equal(kem.asymmetricKeyType, 'ml-kem-768');
  assert.deepEqual(p.recipient, kem.export({ format: 'raw-public' }), 'ML-KEM key differs from trust pin');
  const prepared = invoke('prepare', record.recipient);
  assert(byteArray(prepared, widths.prepared), 'invalid public key preprocessing output');
  assert.deepEqual(p.prepared, Buffer.from(prepared), 'incorrect public key preprocessing');
  assert.deepEqual(p.prepared.subarray(0, 32), createHash('sha3-256').update(p.recipient).digest());
  assert.deepEqual(p.seed_matrix, Buffer.from(text(trust.seedMatrix, 'seed matrix trust pin'), 'base64'), 'seed matrix differs from trust pin');
  assert.deepEqual(p.file_matrix, Buffer.from(text(trust.fileMatrix, 'file matrix trust pin'), 'base64'), 'file matrix differs from trust pin');
  assert.ok(p.slot < p.limit, 'slot outside authenticated limit');
  assert.ok(verify(null, enrollment(p), identity, Buffer.from(text(fixture.recipientSignature, 'recipient signature'), 'base64')), 'invalid recipient enrollment signature');
  assert.ok(verify(null, approval(p), owner, Buffer.from(text(delivery.ownerSignature, 'owner signature'), 'base64')), 'invalid owner approval signature');
  return p;
}

function verifyPublic(fixture: JsonObject, delivery: JsonObject, proof: string, expectedError?: string): number {
  const p = publicAuditInput(fixture, delivery);
  const before = performance.now();
  const result = invoke('verify', { proof, expected_journal: [...journal(p)] }, expectedError);
  if (!expectedError) {
    const verified = object(result, 'native verification result');
    assert.equal(verified.accepted, true);
    assert.equal(verified.image_id, profile.image_id);
  }
  return performance.now() - before;
}

const fixture = object(JSON.parse(readFileSync(join(directory, 'public.json'), 'utf8')), 'public fixture');
assert.deepEqual(fixture.profile, profile);
assert.deepEqual(invoke('profile'), profile);
interface ReplayResult {
  accepted_primary: true;
  rejected_alternate: true;
  receipt_verification_ms: number;
  total_audit_ms: number;
}

const primary = object(fixture.primary, 'primary delivery');
const alternate = object(fixture.alternate, 'alternate delivery');
const results: Record<string, ReplayResult> = {};
for (const arm of ['generic', 'grouped']) {
  const receipt = object(JSON.parse(readFileSync(join(directory, `${arm}-receipt.json`), 'utf8')), 'receipt');
  assert.equal(receipt.image_id, profile.image_id);
  const proof = text(receipt.proof, 'proof encoding');
  const start = performance.now();
  const receiptMs = verifyPublic(fixture, primary, proof);
  const totalMs = performance.now() - start;
  verifyPublic(fixture, alternate, proof, 'literal delivery and approval journal mismatch');
  results[arm] = {
    accepted_primary: true,
    rejected_alternate: true,
    receipt_verification_ms: receiptMs,
    total_audit_ms: totalMs,
  };
}
console.log(JSON.stringify(results, null, 2));
