#!/usr/bin/env node

import { createPrivateKey, createPublicKey, type KeyObject } from 'node:crypto';
import { open, readFile, unlink, type FileHandle } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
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
  keygen as generateKeys,
  type ApprovalScope,
  type BatchInputItem,
  type BatchItemAudit,
  type InventoryTrust,
  type KeyRole,
} from '../sdk/index.js';
import { keyAlgorithms as roles } from '../protocol/keys.js';

const help = `Usage
  qubi demo
  qubi keygen <authority|recipient> <prefix>
  qubi issue <config.json> <inventory.qinv>
  qubi seal <config.json> <batch.qubi>
  qubi audit-local <config.json>
  qubi open <config.json> <output>

Input paths inside a config are relative to that config file. Outputs are
created exclusively. The local audit uses recipient keys as witnesses.`;

function requireObject(value: unknown, label: string): Record<string, unknown> {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    throw new Error(`${label} must be an object`);
  }
  return value as Record<string, unknown>;
}

function requireText(value: unknown, label: string): string {
  if (typeof value !== 'string' || value.trim().length === 0 || value.includes('\0')) {
    throw new Error(`${label} must be a non-empty string`);
  }
  return value;
}

function requireList(value: unknown, label: string): unknown[] {
  if (!Array.isArray(value) || value.length === 0) {
    throw new Error(`${label} must be a non-empty array`);
  }
  return value;
}

function requireDigest(value: unknown, label: string): Buffer {
  if (typeof value !== 'string' || value.length !== 96 || !/^[a-f0-9]+$/i.test(value)) {
    throw new Error(`${label} must be a 48-byte hexadecimal digest`);
  }
  return Buffer.from(value, 'hex');
}

function scope(config: Record<string, unknown>): ApprovalScope {
  const id = requireText(config.id, 'id');
  const epoch = config.epoch;
  if (typeof epoch !== 'number' || !Number.isSafeInteger(epoch) || epoch < 1) {
    throw new Error('epoch must be a positive integer');
  }
  return { id, epoch };
}

async function loadConfig(path: string) {
  const absolutePath = resolve(path);
  const raw = await readFile(absolutePath, 'utf8');
  let config: unknown;
  try {
    config = JSON.parse(raw);
  } catch {
    throw new Error('Configuration could not be parsed as JSON');
  }
  return { config: requireObject(config, 'Configuration'), directory: dirname(absolutePath) };
}

function loadBytes(directory: string, input: unknown, label: string): Promise<Buffer> {
  return readFile(resolve(directory, requireText(input, label)));
}

async function loadKey(directory: string, input: unknown, label: string, role: KeyRole, type: 'public' | 'private'): Promise<KeyObject> {
  const pem = await loadBytes(directory, input, label);
  const expectedLabel = type === 'public' ? 'PUBLIC KEY' : 'PRIVATE KEY';
  const parser = type === 'public' ? createPublicKey : createPrivateKey;
  let result: KeyObject;
  try {
    if (!pem.toString('utf8').trimStart().startsWith(`-----BEGIN ${expectedLabel}-----`)) {
      throw new Error('Unexpected PEM label');
    }
    result = parser(pem);
  } catch {
    throw new Error(`${label} must contain a valid ${expectedLabel} PEM`);
  }
  if (result.asymmetricKeyType !== roles[role]) {
    throw new Error(`${label} must use ${roles[role]}`);
  }
  return result;
}

async function loadItems(directory: string, config: Record<string, unknown>): Promise<BatchInputItem[]> {
  const items = requireList(config.items, 'items');
  return Promise.all(items.map(async (input, index) => {
    const label = `items[${index}]`;
    const item = requireObject(input, label);
    const id = requireText(item.id, `${label}.id`);
    const recipients = requireList(item.recipients, `${label}.recipients`);
    const [plaintext, recipientPublicKeys] = await Promise.all([
      loadBytes(directory, item.file, `${label}.file`),
      Promise.all(recipients.map((path, index) => loadKey(directory, path, `${label}.recipients[${index}]`, 'recipient', 'public'))),
    ]);
    return { id, plaintext, recipientPublicKeys };
  }));
}

async function loadTrust(directory: string, config: Record<string, unknown>): Promise<InventoryTrust> {
  const pin = { ...scope(config), inventoryDigest: requireDigest(config.inventoryDigest, 'inventoryDigest') };
  const authorityPublicKey = await loadKey(directory, config.authority, 'authority', 'authority', 'public');
  return { ...pin, authorityPublicKey };
}

interface OutputFile {
  path: string;
  bytes: string | Buffer;
  mode?: number;
}

async function writeExclusive(outputs: readonly OutputFile[]): Promise<void> {
  const created: (OutputFile & { handle: FileHandle })[] = [];
  try {
    for (const output of outputs) {
      const handle = await open(output.path, 'wx', output.mode ?? 0o600);
      created.push({ ...output, handle });
    }
    for (const { handle, bytes } of created) await handle.writeFile(bytes);
    for (const { handle } of created) await handle.close();
  } catch (error) {
    await Promise.allSettled(created.map(({ handle }) => handle.close()));
    await Promise.allSettled(created.map(({ path }) => unlink(path)));
    throw error;
  }
}

async function keygen(role: string, prefix: string) {
  const { publicKey, privateKey } = generateKeys(role as KeyRole);
  const publicPath = `${prefix}.public.pem`;
  const privatePath = `${prefix}.private.pem`;
  await writeExclusive([
    { path: privatePath, bytes: privateKey.export({ format: 'pem', type: 'pkcs8' }) },
    { path: publicPath, bytes: publicKey.export({ format: 'pem', type: 'spki' }), mode: 0o644 },
  ]);
  return { role, algorithm: roles[role as KeyRole], publicKey: publicPath, privateKey: privatePath };
}

async function issue(configPath: string, output: string) {
  const { directory, config } = await loadConfig(configPath);
  const { id, epoch } = scope(config);
  const [signingKey, items] = await Promise.all([
    loadKey(directory, config.signingKey, 'signingKey', 'authority', 'private'),
    loadItems(directory, config),
  ]);
  const inventory = issueInventory({ id, epoch, signingKey, items });
  await writeExclusive([{ path: output, bytes: encodeInventory(inventory) }]);
  return { inventory: output, id, epoch, inventoryDigest: inventoryDigest(inventory.signedInventory).toString('hex'), itemCount: items.length };
}

async function seal(configPath: string, output: string) {
  const { directory, config } = await loadConfig(configPath);
  const [inventoryBytes, trust, items] = await Promise.all([
    loadBytes(directory, config.inventory, 'inventory'),
    loadTrust(directory, config),
    loadItems(directory, config),
  ]);
  const batch = sealBatch({ inventory: decodeInventory(inventoryBytes), trust, items });
  await writeExclusive([{ path: output, bytes: encodeBatch(batch) }]);
  return { batch: output, expectedDigest: batchDigest(batch).toString('hex'), itemCount: batch.items.length };
}

async function auditLocal(configPath: string) {
  const { directory, config } = await loadConfig(configPath);
  const expectedDigest = requireDigest(config.expectedDigest, 'expectedDigest');
  const keys = requireList(config.recipientKeys, 'recipientKeys');
  const [batchBytes, inventoryBytes, trust, recipientPrivateKeys] = await Promise.all([
    loadBytes(directory, config.batch, 'batch'),
    loadBytes(directory, config.inventory, 'inventory'),
    loadTrust(directory, config),
    Promise.all(keys.map((path, index) => loadKey(directory, path, `recipientKeys[${index}]`, 'recipient', 'private'))),
  ]);
  const { itemCount, items } = auditBatch({
    batch: decodeBatch(batchBytes),
    inventory: decodeInventory(inventoryBytes),
    trust,
    expectedDigest,
    recipientPrivateKeys,
  });
  return { expectedDigest: expectedDigest.toString('hex'), itemCount, items: itemDetails(items) };
}

function itemDetails(items: readonly BatchItemAudit[]): BatchItemAudit[] {
  return items.map(({ id, recipientCount, plaintextBytes }) => ({ id, recipientCount, plaintextBytes }));
}

async function openItem(configPath: string, output: string) {
  const { directory, config } = await loadConfig(configPath);
  const expectedDigest = requireDigest(config.expectedDigest, 'expectedDigest');
  const itemId = requireText(config.itemId, 'itemId');
  const [batchBytes, trust, privateKey] = await Promise.all([
    loadBytes(directory, config.batch, 'batch'),
    loadTrust(directory, config),
    loadKey(directory, config.privateKey, 'privateKey', 'recipient', 'private'),
  ]);
  const plaintext = openBatchItem({ batch: decodeBatch(batchBytes), trust, expectedDigest, itemId, privateKey });
  await writeExclusive([{ path: output, bytes: plaintext }]);
  return { output, itemId, plaintextBytes: plaintext.length };
}

function demo() {
  const authority = generateKeys('authority');
  const first = generateKeys('recipient');
  const second = generateKeys('recipient');
  const id = 'reconciliation';
  const epoch = 1;
  const items = [
    { id: 'report-01', plaintext: Buffer.from('Synthetic report one\n'), recipientPublicKeys: [first.publicKey, second.publicKey] },
    { id: 'report-02', plaintext: Buffer.from('Synthetic report two\n'), recipientPublicKeys: [first.publicKey] },
  ];
  const issued = issueInventory({ id, epoch, signingKey: authority.privateKey, items });
  const trust = { authorityPublicKey: authority.publicKey, id, epoch, inventoryDigest: inventoryDigest(issued.signedInventory) };
  const inventory = decodeInventory(encodeInventory(issued));
  const sealed = sealBatch({ inventory, trust, items });
  const expectedDigest = batchDigest(sealed);
  const batch = decodeBatch(encodeBatch(sealed));
  const audited = auditBatch({ batch, inventory, trust, expectedDigest, recipientPrivateKeys: [first.privateKey, second.privateKey] });
  for (const item of items) {
    const privateKeys = item.id === 'report-01' ? [first.privateKey, second.privateKey] : [first.privateKey];
    for (const privateKey of privateKeys) {
      const opened = openBatchItem({ batch, trust, expectedDigest, itemId: item.id, privateKey });
      if (!opened.equals(item.plaintext)) throw new Error('Demo plaintext did not match its input');
    }
  }
  return {
    mode: 'synthetic local witness audit',
    itemCount: audited.itemCount,
    items: itemDetails(audited.items),
    inventoryDigest: trust.inventoryDigest.toString('hex'),
    expectedDigest: expectedDigest.toString('hex'),
    allOpenedBytesMatch: true,
  };
}

const commands: Record<string, { args: number; run: (...args: string[]) => unknown }> = {
  demo: { args: 0, run: demo },
  keygen: { args: 2, run: keygen },
  issue: { args: 2, run: issue },
  seal: { args: 2, run: seal },
  'audit-local': { args: 1, run: auditLocal },
  open: { args: 2, run: openItem },
};

const [command, ...args] = process.argv.slice(2);
if (command === undefined || command === '--help' || command === '-h') {
  console.log(help);
} else if (!Object.hasOwn(commands, command) || args.length !== commands[command].args) {
  console.error(help);
  process.exitCode = 2;
} else {
  try {
    const result = await commands[command].run(...args);
    console.log(JSON.stringify(result, null, 2));
  } catch (error) {
    console.error(`qubi: ${error instanceof Error ? error.message : 'Command failed'}`);
    process.exitCode = 1;
  }
}
