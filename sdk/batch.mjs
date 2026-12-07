import { randomBytes, sign, verify } from 'node:crypto';
import { auditEnvelope, createPolicy, envelopeDigest, openEnvelope, policyDigest, sealEnvelope } from './envelope.mjs';
import { digest } from './primitives.mjs';

const batchVersion = 'qubi/batch/v1';
const inventoryVersion = 'qubi/inventory/v1';
const privateInventoryVersion = 'qubi/private-inventory/v1';
const inventoryDomain = Buffer.from('qubi/inventory-opening/v1\0');
const batchDomain = Buffer.from('qubi/batch-artifact/v1\0');
const idPattern = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;

function check(condition, message) {
  if (!condition) throw new Error(message);
}

function encode(fields) {
  return Buffer.from(JSON.stringify(fields));
}

function parse(bytes, message) {
  check(Buffer.isBuffer(bytes), message);
  try {
    return JSON.parse(bytes.toString('utf8'));
  } catch {
    throw new Error(message);
  }
}

function tuple(value, length, message) {
  check(Array.isArray(value) && value.length === length, message);
  return value;
}

function validId(id) {
  return typeof id === 'string' && idPattern.test(id);
}

function validEpoch(epoch) {
  return Number.isSafeInteger(epoch) && epoch > 0;
}

function asBytes(value, message, length) {
  check(Buffer.isBuffer(value) && (length === undefined ? value.length > 0 : value.length === length), message);
  return value;
}

function fromHex(value, message, length) {
  check(typeof value === 'string' && value.length % 2 === 0 && /^[0-9a-f]+$/.test(value), message);
  return asBytes(Buffer.from(value, 'hex'), message, length);
}

function signedTuple(signed, message) {
  return [asBytes(signed?.payload, message).toString('hex'), asBytes(signed?.signature, message).toString('hex')];
}

function readSigned(value, message) {
  const [payload, signature] = tuple(value, 2, message);
  return { payload: fromHex(payload, message), signature: fromHex(signature, message) };
}

function indexItems(items) {
  check(Array.isArray(items) && items.length > 0, 'Batch coverage mismatch');
  const indexed = new Map();
  for (const item of items) {
    check(validId(item?.id), 'Invalid item ID');
    check(!indexed.has(item.id), 'Duplicate item ID');
    indexed.set(item.id, item);
  }
  return indexed;
}

function checkOrder(items) {
  indexItems(items);
  check(items.every(({ id }, index) => index === 0 || items[index - 1].id < id), 'Noncanonical item order');
}

function cover(items, expected) {
  const indexed = indexItems(items);
  check(indexed.size === expected.length && expected.every(({ id }) => indexed.has(id)), 'Batch coverage mismatch');
  return indexed;
}

function itemScope(batchId, itemId) {
  return JSON.stringify([batchId, itemId]);
}

function envelopeTrust(trust, item) {
  return {
    authorityPublicKey: trust.authorityPublicKey,
    id: itemScope(trust.id, item.id),
    epoch: trust.epoch,
    policyDigest: policyDigest(item.signedPolicy),
  };
}

function openingTuple(opening) {
  const message = 'Invalid inventory policy opening';
  const { salt, fingerprints } = opening ?? {};
  asBytes(salt, message, 32);
  check(Array.isArray(fingerprints) && fingerprints.length > 0, message);
  check(fingerprints.every((id, i) => typeof id === 'string' && /^[0-9a-f]{96}$/.test(id) && (i === 0 || fingerprints[i - 1] < id)), message);
  return [salt.toString('hex'), fingerprints];
}

function privateItemTuple({ id, plaintextDigest, signedPolicy, policyOpening }) {
  return [
    id,
    asBytes(plaintextDigest, 'Invalid inventory content digest', 48).toString('hex'),
    signedTuple(signedPolicy, 'Invalid inventory item policy'),
    openingTuple(policyOpening),
  ];
}

function commitment(opening) {
  const { salt, items } = opening ?? {};
  asBytes(salt, 'Invalid inventory commitment opening', 32);
  checkOrder(items);
  const records = items.map((item) => {
    const [id, plaintextHex] = privateItemTuple(item);
    return [id, plaintextHex, policyDigest(item.signedPolicy).toString('hex')];
  });
  return digest(Buffer.concat([inventoryDomain, salt, encode(records)]));
}

export function issueInventory({ id, epoch, signingKey, items }) {
  check(validId(id) && validEpoch(epoch), 'Invalid inventory scope or epoch');
  const indexed = indexItems(items);
  const records = [...indexed.keys()].sort().map((itemId) => {
    const { plaintext, recipientPublicKeys } = indexed.get(itemId);
    check(Buffer.isBuffer(plaintext), 'Plaintext must be bytes');
    check(Array.isArray(recipientPublicKeys) && recipientPublicKeys.length > 0, 'Invalid inventory recipient list');
    const { signedPolicy, policyOpening } = createPolicy({
      id: itemScope(id, itemId), epoch, signingKey, recipientPublicKeys,
    });
    check(policyOpening.fingerprints.length === recipientPublicKeys.length, 'Duplicate inventory recipient');
    return { id: itemId, plaintextDigest: digest(plaintext), signedPolicy, policyOpening };
  });
  const opening = { salt: randomBytes(32), items: records };
  const payload = encode([inventoryVersion, id, epoch, commitment(opening).toString('hex')]);
  return { signedInventory: { payload, signature: sign(null, payload, signingKey) }, opening };
}

export function inventoryDigest(signedInventory) {
  return digest(asBytes(signedInventory?.payload, 'Invalid signed inventory'));
}

function verifyInventory(signedInventory, trust) {
  const { authorityPublicKey } = trust ?? {};
  check(authorityPublicKey?.type === 'public' && authorityPublicKey.asymmetricKeyType === 'ml-dsa-65', 'Untrusted inventory signature');
  const payload = asBytes(signedInventory?.payload, 'Invalid signed inventory');
  const signature = asBytes(signedInventory?.signature, 'Invalid signed inventory');
  check(verify(null, payload, authorityPublicKey, signature), 'Untrusted inventory signature');
  const [version, id, epoch, openedDigest] = tuple(parse(payload, 'Invalid signed inventory'), 4, 'Invalid signed inventory');
  check(version === inventoryVersion, 'Unsupported inventory version');
  check(validId(id) && validEpoch(epoch) && encode([version, id, epoch, openedDigest]).equals(payload), 'Invalid signed inventory');
  const committed = fromHex(openedDigest, 'Invalid inventory commitment', 48);
  check(trust.id === id && trust.epoch === epoch, 'Unexpected inventory scope or epoch');
  check(Buffer.isBuffer(trust.inventoryDigest) && inventoryDigest(signedInventory).equals(trust.inventoryDigest), 'Unexpected inventory digest');
  return committed;
}

function verifyOpening(inventory, trust) {
  const committed = verifyInventory(inventory?.signedInventory, trust);
  check(commitment(inventory.opening).equals(committed), 'Invalid inventory commitment opening');
  return inventory.opening.items;
}

export function encodeInventory(inventory) {
  const { signedInventory, opening } = inventory ?? {};
  const { salt, items } = opening ?? {};
  checkOrder(items);
  return encode([
    privateInventoryVersion,
    signedTuple(signedInventory, 'Invalid signed inventory'),
    asBytes(salt, 'Invalid inventory opening salt', 32).toString('hex'),
    items.map(privateItemTuple),
  ]);
}

export function decodeInventory(bytes) {
  const message = 'Invalid private inventory encoding';
  const [version, signed, salt, records] = tuple(parse(bytes, message), 4, message);
  check(version === privateInventoryVersion, 'Unsupported private inventory version');
  check(Array.isArray(records), message);
  const items = records.map((record) => {
    const [id, plaintextHex, policy, opening] = tuple(record, 4, message);
    const [policySalt, fingerprints] = tuple(opening, 2, message);
    return {
      id,
      plaintextDigest: fromHex(plaintextHex, message, 48),
      signedPolicy: readSigned(policy, message),
      policyOpening: { salt: fromHex(policySalt, message, 32), fingerprints },
    };
  });
  const inventory = { signedInventory: readSigned(signed, message), opening: { salt: fromHex(salt, message, 32), items } };
  check(encodeInventory(inventory).equals(bytes), 'Noncanonical private inventory encoding');
  return inventory;
}

export function sealBatch({ inventory, trust, items }) {
  const expected = verifyOpening(inventory, trust);
  const indexed = cover(items, expected);
  const sealed = expected.map((item) => {
    const { plaintext, recipientPublicKeys } = indexed.get(item.id);
    check(Buffer.isBuffer(plaintext), 'Plaintext must be bytes');
    check(digest(plaintext).equals(item.plaintextDigest), 'Inventory content digest mismatch');
    check(Array.isArray(recipientPublicKeys) && recipientPublicKeys.length === item.policyOpening.fingerprints.length, 'Inventory recipient set mismatch');
    const envelope = sealEnvelope({
      plaintext,
      signedPolicy: item.signedPolicy,
      trust: envelopeTrust(trust, item),
      policyOpening: item.policyOpening,
      recipientPublicKeys,
    });
    return { id: item.id, envelope };
  });
  return { signedInventory: inventory.signedInventory, items: sealed };
}

export function encodeBatch(batch) {
  const { signedInventory, items } = batch ?? {};
  checkOrder(items);
  return encode([
    batchVersion,
    signedTuple(signedInventory, 'Invalid signed inventory'),
    items.map(({ id, envelope }) => [
      id,
      signedTuple(envelope?.signedPolicy, 'Invalid envelope policy'),
      asBytes(envelope?.header, 'Invalid envelope header').toString('hex'),
      asBytes(envelope?.body, 'Invalid envelope body').toString('hex'),
    ]),
  ]);
}

export function decodeBatch(bytes) {
  const message = 'Invalid batch encoding';
  const [version, signed, records] = tuple(parse(bytes, message), 3, message);
  check(version === batchVersion, 'Unsupported batch version');
  check(Array.isArray(records), message);
  const items = records.map((record) => {
    const [id, policy, header, body] = tuple(record, 4, message);
    return { id, envelope: { signedPolicy: readSigned(policy, message), header: fromHex(header, message), body: fromHex(body, message) } };
  });
  const batch = { signedInventory: readSigned(signed, message), items };
  check(encodeBatch(batch).equals(bytes), 'Noncanonical batch encoding');
  return batch;
}

export function batchDigest(batch) {
  return digest(Buffer.concat([batchDomain, encodeBatch(batch)]));
}

function verifyBatch(batch, trust, expectedDigest) {
  verifyInventory(batch?.signedInventory, trust);
  check(Buffer.isBuffer(expectedDigest) && batchDigest(batch).equals(expectedDigest), 'Batch digest mismatch');
}

export function auditBatch({ batch, inventory, trust, expectedDigest, recipientPrivateKeys }) {
  verifyBatch(batch, trust, expectedDigest);
  const expected = verifyOpening(inventory, trust);
  const indexed = cover(batch.items, expected);
  const items = expected.map((item) => {
    const { envelope } = indexed.get(item.id);
    const audit = auditEnvelope({
      envelope,
      trust: envelopeTrust(trust, item),
      expectedDigest: envelopeDigest(envelope),
      policyOpening: item.policyOpening,
      recipientPrivateKeys,
      expectedPlaintextDigest: item.plaintextDigest,
      requireAllRecipients: true,
    });
    return { id: item.id, recipientCount: audit.recipientCount, plaintextBytes: audit.plaintextBytes };
  });
  return { itemCount: items.length, items };
}

// The caller supplies the digest from a trusted source after the complete batch has been accepted.
export function openBatchItem({ batch, trust, expectedDigest, itemId, privateKey }) {
  verifyBatch(batch, trust, expectedDigest);
  const item = batch.items.find(({ id }) => id === itemId);
  check(item, 'Unknown batch item');
  const { envelope } = item;
  return openEnvelope({
    envelope,
    trust: envelopeTrust(trust, { id: item.id, signedPolicy: envelope.signedPolicy }),
    expectedDigest: envelopeDigest(envelope),
    privateKey,
  });
}
