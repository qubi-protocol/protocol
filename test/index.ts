import { randomUUID } from 'node:crypto';
import { setImmediate } from 'node:timers/promises';
import { batchChecks } from './batch.js';
import { comparisonChecks } from './comparison.js';
import { cryptoChecks } from './crypto.js';
import { mlKemVectorChecks } from './ml-kem-vector.js';
import { modelChecks } from './model.js';
import { qubiChecks } from './qubi.js';
import { threats } from './threats.js';
import type { CheckEvent, CheckStatus, TestContext } from './types.js';

const groups = [
  {
    id: 'batch',
    title: 'qubi batch protocol',
    description: 'Verify that a batch covers each signed item once, preserves its contents, and grants access through the approved recovery entries.',
  },
  {
    id: 'comparison',
    title: 'Elliptic curves and qubi',
    description: 'Open the same synthetic file through a curve-based setup and through qubi. Verify that qubi refuses a curve-based recovery route.',
  },
  {
    id: 'primitives',
    title: 'Cryptographic primitives',
    description: 'Check published AES Key Wrap and ML-KEM vectors, plus local ML-KEM and ML-DSA behavior.',
  },
  {
    id: 'payment',
    title: 'qubi envelope tests',
    description: 'Seal and audit a synthetic payment file with qubi. Check the signed policy, every recovery entry, and the encrypted payload.',
  },
  {
    id: 'model',
    title: 'Protocol logic',
    description: 'Enumerate a small model of recovery routes, policy checks, and payload authentication.',
  },
];

const reviews = [
  {
    title: 'Quantum threat model',
    summary: 'The comparison assumes a sufficiently capable quantum computer and ordinary classical access to deployed services. AES-GCM is listed for that model. The end-to-end security argument for the proposed envelope and proof is open.',
    source: { label: 'RFC 9771, quantum-secure AEAD', url: 'https://www.rfc-editor.org/rfc/rfc9771.html#section-4.3.8' },
  },
  {
    title: 'Prior art',
    summary: 'Standards cover ML-KEM envelopes, and existing research covers private compliance audits. qubi is testing an exact batch check against an independently signed inventory. Originality of the proposed public proof remains open.',
    source: { label: 'Prior work on independent verification for anonymous recipients', url: 'https://research.monash.edu/en/publications/anonymous-broadcast-encryption-with-an-untrusted-gateway/' },
  },
  {
    title: 'Proof scope',
    summary: 'The local audit checks the complete batch against the signed inventory and opens payloads using generated test keys. A public zero-knowledge proof needs a concrete backend and security parameters.',
    source: { label: 'Quantum soundness research', url: 'https://eprint.iacr.org/2019/834' },
  },
  {
    title: 'Banking and payments',
    summary: 'BIS Project Leap experimentally upgraded bank payment-message encryption and signatures. This lab uses a synthetic reconciliation file to explore an independent check of its recovery policy.',
    source: { label: 'BIS Project Leap', url: 'https://www.bis.org/project/leap' },
  },
];

const checks = [...batchChecks, ...comparisonChecks, ...mlKemVectorChecks, ...cryptoChecks, ...qubiChecks, ...modelChecks];

export const catalog = {
  groups,
  reviews,
  threats,
  checks: checks.map(({ id, group, title, description, source }) => ({ id, group, title, description, source })),
};

export async function runChecks(onEvent: (event: CheckEvent & { elapsedMs: number }) => void) {
  const context: TestContext = {};
  const start = performance.now();
  const runId = randomUUID();
  const total = checks.length;
  let passed = 0;
  const emit = (event: CheckEvent) => onEvent({ ...event, elapsedMs: performance.now() - start });

  emit({ type: 'start', runId, total, startedAt: new Date().toISOString() });
  for (const check of checks) {
    emit({ type: 'check_started', id: check.id });
    await setImmediate();

    const checkStart = performance.now();
    let status: CheckStatus;
    let details: string;
    try {
      details = await check.run(context, (message) => emit({ type: 'trace', id: check.id, message }));
      status = 'pass';
      passed += 1;
    } catch (error) {
      status = 'fail';
      details = error instanceof Error ? error.message : String(error);
    }
    emit({
      type: 'check_finished',
      id: check.id,
      status,
      details,
      durationMs: performance.now() - checkStart,
    });
  }

  const result = { type: 'finish' as const, runId, total, passed, failed: total - passed, durationMs: performance.now() - start };
  emit(result);
  return result;
}
