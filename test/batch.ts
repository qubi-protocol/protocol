import assert from 'node:assert/strict';
import { generateKeyPairSync, type KeyObject } from 'node:crypto';
import {
  auditBatch,
  batchDigest,
  decodeBatch,
  decodeInventory,
  encodeBatch,
  encodeInventory,
  inventoryDigest,
  issueInventory,
  openBatchItem,
  sealBatch,
  policyDigest, sealEnvelope,
  type AuditBatchInput, type Batch, type BatchInputItem, type GeneratedKeyPair,
} from '@qubi-protocol/sdk';
import type { Check, TestContext } from './types.js';

const scenario = Symbol('signed batch conformance');
const batchId = 'settlement-january';
const epoch = 7;

function issueAndSeal({ authority, items, policyEpoch = epoch }: {
  authority: GeneratedKeyPair; items: BatchInputItem[]; policyEpoch?: number;
}) {
  const inventory = decodeInventory(encodeInventory(issueInventory({
    id: batchId,
    epoch: policyEpoch,
    signingKey: authority.privateKey,
    items,
  })));
  const trust = {
    authorityPublicKey: authority.publicKey,
    id: batchId,
    epoch: policyEpoch,
    inventoryDigest: inventoryDigest(inventory.signedInventory),
  };
  const batch = decodeBatch(encodeBatch(sealBatch({ inventory, trust, items })));
  return { inventory, trust, batch, expectedDigest: batchDigest(batch) };
}

type BatchFixture = ReturnType<typeof issueAndSeal> & {
  authority: GeneratedKeyPair;
  items: BatchInputItem[];
  openedBy: { id: string; keys: KeyObject[] }[];
  bank: GeneratedKeyPair;
  auditor: GeneratedKeyPair;
};

function fixture(context: TestContext): BatchFixture {
  const previous = context[scenario] as BatchFixture | undefined;
  if (previous) return previous;
  const authority = generateKeyPairSync('ml-dsa-65');
  const [bank, auditor] = Array.from({ length: 2 }, () => generateKeyPairSync('ml-kem-768'));
  const items = [
    { id: 'ledger', plaintext: Buffer.from('transaction,status\nTEST-101,settled\n'), recipientPublicKeys: [bank.publicKey, auditor.publicKey] },
    { id: 'receipt', plaintext: Buffer.from([0xf0, 0x00, 0x81, 0xff, 0x14]), recipientPublicKeys: [bank.publicKey] },
    { id: 'summary', plaintext: Buffer.from('TEST totals: 3'), recipientPublicKeys: [auditor.publicKey] },
  ];
  const openedBy = [
    { id: 'ledger', keys: [bank.privateKey, auditor.privateKey] },
    { id: 'receipt', keys: [bank.privateKey] },
    { id: 'summary', keys: [auditor.privateKey] },
  ];
  const sample = { ...issueAndSeal({ authority, items }), authority, items, openedBy, bank, auditor };
  context[scenario] = sample;
  return sample;
}

function audit(sample: BatchFixture, overrides: Partial<AuditBatchInput> = {}) {
  return auditBatch({
    batch: sample.batch,
    inventory: sample.inventory,
    trust: sample.trust,
    expectedDigest: sample.expectedDigest,
    recipientPrivateKeys: [sample.bank.privateKey, sample.auditor.privateKey],
    ...overrides,
  });
}

function assertRefusedVariant(sample: BatchFixture, batch: Batch, message: string, overrides: Partial<AuditBatchInput> = {}) {
  // Supply the test artifact's own pin so the named verification rule decides the case.
  const expectedDigest = batchDigest(batch);
  assert.throws(() => audit(sample, { batch, expectedDigest, ...overrides }), { message });
}

function replaceLedger(sample: BatchFixture, plaintext: Buffer, recipientPublicKeys: readonly KeyObject[]): Batch {
  const item = sample.inventory.opening.items.find(({ id }) => id === 'ledger');
  assert(item);
  const { signedPolicy, policyOpening } = item;
  const envelope = sealEnvelope({
    plaintext,
    signedPolicy,
    trust: {
      authorityPublicKey: sample.authority.publicKey,
      id: JSON.stringify([batchId, item.id]),
      epoch,
      policyDigest: policyDigest(signedPolicy),
    },
    policyOpening,
    recipientPublicKeys,
  });
  return {
    ...sample.batch,
    items: sample.batch.items.map((entry) => entry.id === item.id ? { ...entry, envelope } : entry),
  };
}

export const batchChecks: Check[] = [
  {
    id: 'batch-verifies-and-opens',
    group: 'batch',
    title: 'Every signed item verifies and opens',
    description: 'Round-trip the private inventory and encrypted batch through their wire formats, audit all three items, and open each with its intended keys.',
    run(context, trace) {
      const sample = fixture(context);
      assert.deepEqual(encodeInventory(decodeInventory(encodeInventory(sample.inventory))), encodeInventory(sample.inventory));
      assert.deepEqual(encodeBatch(decodeBatch(encodeBatch(sample.batch))), encodeBatch(sample.batch));
      trace?.('Decoded the signed private inventory and the encrypted bundle from their canonical wire bytes.');
      const { itemCount, items } = audit(sample);
      assert.equal(itemCount, 3);
      assert.deepEqual(items, sample.items.map(({ id, plaintext, recipientPublicKeys }) => ({
        id,
        recipientCount: recipientPublicKeys.length,
        plaintextBytes: plaintext.length,
      })));
      trace?.('Verified the pinned owner, the complete item set, each exact recipient roster, and the three original content digests.');
      for (const [index, { id: itemId, keys }] of sample.openedBy.entries()) {
        for (const privateKey of keys) {
          assert.deepEqual(openBatchItem({ batch: sample.batch, trust: sample.trust, expectedDigest: sample.expectedDigest, itemId, privateKey }), sample.items[index].plaintext);
        }
      }
      return 'The auditor accepted three distinct items and four recovery entries. Each approved key opened the exact original bytes for its item.';
    },
  },
  {
    id: 'batch-coverage-is-exact',
    group: 'batch',
    title: 'Omissions, duplicates, and substitutions are rejected',
    description: 'Check a missing report, a duplicate used to keep the count correct, and an item label absent from the inventory.',
    run(context) {
      const sample = fixture(context);
      const [ledger, receipt, summary] = sample.batch.items;
      assertRefusedVariant(sample, { ...sample.batch, items: [ledger, receipt] }, 'Batch coverage mismatch');
      assert.throws(() => batchDigest({ ...sample.batch, items: [ledger, ledger, summary] }), { message: 'Duplicate item ID' });
      assertRefusedVariant(sample, { ...sample.batch, items: [ledger, receipt, { ...summary, id: 'unknown' }] }, 'Batch coverage mismatch');
      return 'The signed inventory caught a missing item and an unknown replacement label. The batch format refused two copies of the same item ID.';
    },
  },
  {
    id: 'batch-binds-original-contents',
    group: 'batch',
    title: 'Valid encryption cannot substitute different contents',
    description: 'Seal different bytes under the same ID and original recipient policy, then check them against the owner’s signed inventory.',
    run(context) {
      const sample = fixture(context);
      const different = Buffer.from('transaction,status\nTEST-102,settled\n');
      const variant = replaceLedger(sample, different, sample.items[0].recipientPublicKeys);
      assert.throws(() => audit(sample, { batch: variant }), { message: 'Batch digest mismatch' });
      assertRefusedVariant(sample, variant, 'Payload differs from the signed inventory');
      return 'The pinned batch digest rejected the replacement. Even with the test variant pinned, its opened bytes differed from the signed original.';
    },
  },
  {
    id: 'batch-binds-exact-recipient-roster',
    group: 'batch',
    title: 'Every intended recipient must have a recovery entry',
    description: 'Keep the original bytes and use a valid policy, but seal the item to only one of its two signed recipients.',
    run(context) {
      const sample = fixture(context);
      const variant = replaceLedger(sample, sample.items[0].plaintext, [sample.bank.publicKey]);
      assertRefusedVariant(sample, variant, 'Missing approved recipient recovery entry');
      assert.throws(() => openBatchItem({
        batch: sample.batch,
        trust: sample.trust,
        expectedDigest: sample.expectedDigest,
        itemId: 'receipt',
        privateKey: sample.auditor.privateKey,
      }), { message: 'Recipient key is not listed' });
      return 'The audit rejected a correctly encrypted item missing its second intended recipient. The auditor’s key could not open a different item reserved for the bank.';
    },
  },
  {
    id: 'batch-pins-issuer-and-epoch',
    group: 'batch',
    title: 'The inventory issuer and epoch are independently pinned',
    description: 'Audit fully sealed local batches under another signing key and an older epoch.',
    run(context) {
      const sample = fixture(context);
      const foreignAuthority = generateKeyPairSync('ml-dsa-65');
      const foreign = issueAndSeal({ authority: foreignAuthority, items: sample.items });
      assertRefusedVariant(sample, foreign.batch, 'Untrusted inventory signature', { inventory: foreign.inventory });
      const stale = issueAndSeal({ authority: sample.authority, items: sample.items, policyEpoch: epoch - 1 });
      assertRefusedVariant(sample, stale.batch, 'Unexpected inventory scope or epoch', { inventory: stale.inventory });
      return 'The verifier refused a valid signature from an untrusted owner and a valid signature from the trusted owner at an outdated epoch.';
    },
  },
  {
    id: 'batch-rejects-unsupported-versions',
    group: 'batch',
    title: 'Unknown versions and unapproved suites fail closed',
    description: 'Change the outer batch version and the encryption suite declaration of a synthetic item.',
    run(context) {
      const sample = fixture(context);
      const wire = JSON.parse(encodeBatch(sample.batch).toString('utf8')) as unknown[];
      wire[0] = 'qubi/batch/unapproved-fixture';
      assert.throws(() => decodeBatch(Buffer.from(JSON.stringify(wire))), { message: 'Unsupported batch version' });

      const [first, ...others] = sample.batch.items;
      const header = JSON.parse(first.envelope.header.toString('utf8')) as unknown[];
      header[1] = 'unapproved-suite-fixture';
      const envelope = { ...first.envelope, header: Buffer.from(JSON.stringify(header)) };
      assertRefusedVariant(sample, { ...sample.batch, items: [{ ...first, envelope }, ...others] }, 'Unsupported suite');
      return 'The decoder rejected the unknown protocol version, and the auditor rejected an unapproved inner suite without falling back.';
    },
  },
];
