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
const scalar = ['epoch', 'slot', 'limit'];

function u32(number) {
  const bytes = Buffer.alloc(4);
  bytes.writeUInt32BE(number);
  return bytes;
}

function frame(tag, fields) {
  return Buffer.concat([Buffer.from(`qubi/v13/${tag}\0`), ...fields.flatMap((field) => [u32(field.length), field])]);
}

const enrollment = (p) => frame('enrollment', [
  p.recipient, p.plan, u32(p.epoch), u32(p.limit), p.seed_matrix, p.seed_commitment,
]);
const approval = (p) => frame('approval', [
  enrollment(p), u32(p.slot), p.artifact, p.file_matrix, p.file_commitment,
]);
const journal = (p) => frame('receipt', [approval(p), p.capsule, p.wrap, p.body, p.prepared]);

function invoke(command, input = null, expectedError) {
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

function publicAuditInput(fixture, delivery) {
  const { record } = delivery;
  assert.deepEqual(Object.keys(record).sort(), [...Object.keys(widths), ...scalar].sort(), 'unexpected public fields');
  for (const [field, width] of Object.entries(widths)) {
    assert.ok(Array.isArray(record[field]) && record[field].length === width
      && record[field].every((value) => Number.isInteger(value) && value >= 0 && value <= 255), `invalid public ${field}`);
  }
  for (const field of scalar) {
    assert.ok(Number.isInteger(record[field]) && record[field] >= 0 && record[field] <= 0xffff_ffff);
  }
  const p = Object.fromEntries(Object.entries(record).map(([key, value]) => [key, Array.isArray(value) ? Buffer.from(value) : value]));
  const owner = createPublicKey(fixture.trust.owner);
  const identity = createPublicKey(fixture.trust.recipientIdentity);
  const kem = createPublicKey(fixture.trust.recipientKem);
  assert.equal(owner.asymmetricKeyType, 'ml-dsa-65');
  assert.equal(identity.asymmetricKeyType, 'ml-dsa-65');
  assert.equal(kem.asymmetricKeyType, 'ml-kem-768');
  assert.deepEqual(p.recipient, kem.export({ format: 'raw-public' }), 'ML-KEM key differs from trust pin');
  assert.deepEqual(p.prepared, Buffer.from(invoke('prepare', record.recipient)), 'incorrect public key preprocessing');
  assert.deepEqual(p.prepared.subarray(0, 32), createHash('sha3-256').update(p.recipient).digest());
  assert.deepEqual(p.seed_matrix, Buffer.from(fixture.trust.seedMatrix, 'base64'), 'seed matrix differs from trust pin');
  assert.deepEqual(p.file_matrix, Buffer.from(fixture.trust.fileMatrix, 'base64'), 'file matrix differs from trust pin');
  assert.ok(p.slot < p.limit, 'slot outside authenticated limit');
  assert.ok(verify(null, enrollment(p), identity, Buffer.from(fixture.recipientSignature, 'base64')), 'invalid recipient enrollment signature');
  assert.ok(verify(null, approval(p), owner, Buffer.from(delivery.ownerSignature, 'base64')), 'invalid owner approval signature');
  return p;
}

function verifyPublic(fixture, delivery, proof, expectedError) {
  const p = publicAuditInput(fixture, delivery);
  const before = performance.now();
  const verified = invoke('verify', { proof, expected_journal: [...journal(p)] }, expectedError);
  if (!expectedError) {
    assert.equal(verified.accepted, true);
    assert.equal(verified.image_id, profile.image_id);
  }
  return performance.now() - before;
}

const fixture = JSON.parse(readFileSync(join(directory, 'public.json')));
assert.deepEqual(fixture.profile, profile);
assert.deepEqual(invoke('profile'), profile);
const results = {};
for (const arm of ['generic', 'grouped']) {
  const receipt = JSON.parse(readFileSync(join(directory, `${arm}-receipt.json`)));
  assert.equal(receipt.image_id, profile.image_id);
  const start = performance.now();
  const receiptMs = verifyPublic(fixture, fixture.primary, receipt.proof);
  const totalMs = performance.now() - start;
  verifyPublic(fixture, fixture.alternate, receipt.proof, 'literal delivery and approval journal mismatch');
  results[arm] = {
    accepted_primary: true,
    rejected_alternate: true,
    receipt_verification_ms: receiptMs,
    total_audit_ms: totalMs,
  };
}
console.log(JSON.stringify(results, null, 2));
