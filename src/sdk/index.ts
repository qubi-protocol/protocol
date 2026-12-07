import manifest from '../../package.json' with { type: 'json' };

export { keygen } from '../protocol/keys.js';
export type { GeneratedKeyPair, KeyRole } from '../protocol/keys.js';
export type {
  ApprovalScope, AuditBatchInput, AuditEnvelopeInput, Batch, BatchAudit, BatchInputItem, BatchItem,
  BatchItemAudit, BatchVerificationInput, CreatePolicyInput, Envelope, EnvelopeAudit,
  EnvelopeVerificationInput, Inventory, InventoryOpening, InventoryTrust, IssueInventoryInput,
  IssuedPolicy, OpenBatchItemInput, OpenEnvelopeInput, PolicyOpening, PolicyTrust,
  PrivateInventoryItem, SealBatchInput, SealEnvelopeInput, SignedObject,
} from '../protocol/types.js';

export const version = manifest.version;

export {
  auditEnvelope, createPolicy, envelopeDigest, openEnvelope, policyDigest, sealEnvelope,
} from '../protocol/envelope.js';

export {
  auditBatch, batchDigest, decodeBatch, decodeInventory, encodeBatch, encodeInventory,
  inventoryDigest, issueInventory, openBatchItem, sealBatch,
} from '../protocol/batch.js';
