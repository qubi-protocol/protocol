import type { KeyObject } from 'node:crypto';

export interface SignedObject {
  payload: Buffer;
  signature: Buffer;
}

export interface ApprovalScope {
  id: string;
  epoch: number;
}

export interface PolicyTrust extends ApprovalScope {
  authorityPublicKey: KeyObject;
  policyDigest: Buffer;
}

export interface InventoryTrust extends ApprovalScope {
  authorityPublicKey: KeyObject;
  inventoryDigest: Buffer;
}

export interface PolicyOpening {
  salt: Buffer;
  fingerprints: string[];
}

export interface IssuedPolicy {
  signedPolicy: SignedObject;
  policyOpening: PolicyOpening;
}

export interface Envelope {
  signedPolicy: SignedObject;
  header: Buffer;
  body: Buffer;
}

export interface CreatePolicyInput extends ApprovalScope {
  signingKey: KeyObject;
  recipientPublicKeys: readonly KeyObject[];
}

export interface SealEnvelopeInput extends IssuedPolicy {
  plaintext: Buffer;
  trust: PolicyTrust;
  recipientPublicKeys: readonly KeyObject[];
}

export interface EnvelopeVerificationInput {
  envelope: Envelope;
  trust: PolicyTrust;
  expectedDigest: Buffer;
}

export interface OpenEnvelopeInput extends EnvelopeVerificationInput {
  privateKey: KeyObject;
}

export interface AuditEnvelopeInput extends EnvelopeVerificationInput {
  policyOpening: PolicyOpening;
  recipientPrivateKeys: readonly KeyObject[];
  expectedPlaintextDigest?: Buffer;
  requireAllRecipients?: boolean;
}

export interface EnvelopeAudit {
  recipientCount: number;
  plaintextBytes: number;
}

export interface BatchInputItem {
  id: string;
  plaintext: Buffer;
  recipientPublicKeys: readonly KeyObject[];
}

export interface PrivateInventoryItem extends IssuedPolicy {
  id: string;
  plaintextDigest: Buffer;
}

export interface InventoryOpening {
  salt: Buffer;
  items: PrivateInventoryItem[];
}

export interface Inventory {
  signedInventory: SignedObject;
  opening: InventoryOpening;
}

export interface BatchItem {
  id: string;
  envelope: Envelope;
}

export interface Batch {
  signedInventory: SignedObject;
  items: BatchItem[];
}

export interface IssueInventoryInput extends ApprovalScope {
  signingKey: KeyObject;
  items: readonly BatchInputItem[];
}

export interface SealBatchInput {
  inventory: Inventory;
  trust: InventoryTrust;
  items: readonly BatchInputItem[];
}

export interface BatchVerificationInput {
  batch: Batch;
  trust: InventoryTrust;
  expectedDigest: Buffer;
}

export interface AuditBatchInput extends BatchVerificationInput {
  inventory: Inventory;
  recipientPrivateKeys: readonly KeyObject[];
}

export interface OpenBatchItemInput extends BatchVerificationInput {
  itemId: string;
  privateKey: KeyObject;
}

export interface BatchItemAudit extends EnvelopeAudit {
  id: string;
}

export interface BatchAudit {
  itemCount: number;
  items: BatchItemAudit[];
}
