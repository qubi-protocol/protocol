import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { AccountRole, address, getAddressEncoder } from '@solana/kit';
import { buildInstruction, canonicalAccount, decodeRecord, PROGRAM_ID, SYSTEM_PROGRAM, versionBytes } from '@qubi-protocol/registry-abi';
import { selectEndpoint } from '../scripts/registry.ts';

const authority = SYSTEM_PROGRAM;
const registry = address('7WUAZ4x3ZhgvVw6AUdL6dYhK1kSdSttx6oBNdoaPT8JY');
const versionAccount = address('Fk35GrWHZHVSqo8V4ZPfb7YU6pdR4wBUePhmDsTQfrn1');
const checkpoint = address('ArzRqtmFdhhGWUma9LLuccLLNrMQpdPRzTFXvzaGCwCX');
const version = 0x12345678;
const recordId = '9ab0'.repeat(16);
const wireSpecDigest = 'aa'.repeat(32);
const verifierId = 'bb'.repeat(32);
const commitment = 'cc'.repeat(32);

test('PDA vectors agree with the native Solana CLI', async () => {
  assert.deepEqual(await canonicalAccount({ kind: 'registry', authority }), { registry, account: registry });
  assert.deepEqual(await canonicalAccount({ kind: 'version', authority, version }), { registry, account: versionAccount });
  assert.deepEqual(await canonicalAccount({ kind: 'checkpoint', authority, recordId }), { registry, account: checkpoint });
});

test('all instructions preserve the Rust wire bytes and ordered account roles', async () => {
  const built = await Promise.all([
    buildInstruction({ kind: 'init', authority }),
    buildInstruction({ kind: 'register', authority, version, wireSpecDigest, verifierId }),
    buildInstruction({ kind: 'append', authority, version, recordId, commitment }),
  ]);
  const signer = AccountRole.WRITABLE_SIGNER;
  const writable = AccountRole.WRITABLE;
  const readonly = AccountRole.READONLY;
  const serialize = ({ instruction }: (typeof built)[number]) => ({
    data: Buffer.from(instruction.data).toString('hex'),
    metas: instruction.accounts.map(({ address, role }) => [address, role]), program: instruction.programAddress,
  });
  assert.deepEqual(built.map(serialize), [
    { program: PROGRAM_ID, data: '00', metas: [[authority, signer], [registry, writable], [SYSTEM_PROGRAM, readonly]] },
    { program: PROGRAM_ID, data: `0178563412${wireSpecDigest}${verifierId}`, metas: [[authority, signer], [registry, readonly], [versionAccount, writable], [SYSTEM_PROGRAM, readonly]] },
    { program: PROGRAM_ID, data: `0278563412${recordId}${commitment}`, metas: [[authority, signer], [registry, readonly], [versionAccount, readonly], [checkpoint, writable], [SYSTEM_PROGRAM, readonly]] },
  ]);
});

test('rejects zero and malformed identifiers or versions before signing', async () => {
  for (const bad of [0, -1, 1.2, 2 ** 32, NaN]) assert.throws(() => versionBytes(bad), /Version must/);
  assert.equal(versionBytes(2 ** 32 - 1).toString('hex'), 'ffffffff');
  await assert.rejects(buildInstruction({ kind: 'register', authority, version, wireSpecDigest: '0'.repeat(64), verifierId }), /Wire spec digest/);
  await assert.rejects(buildInstruction({ kind: 'append', authority, version, recordId: 'bad', commitment }), /Record ID/);
});

const encoder = getAddressEncoder();
const registryBytes = Buffer.from(encoder.encode(registry));
const dataAccount = (data: Uint8Array) => ({ data, owner: PROGRAM_ID, executable: false });

test('decodes exact registry, manifest, and checkpoint account layouts', () => {
  const expected = [
    decodeRecord({ kind: 'registry', authority }, registry, dataAccount(Buffer.concat([Buffer.from('QUBIREG1'), Buffer.from(encoder.encode(authority))]))),
    decodeRecord({ kind: 'version', authority, version }, registry, dataAccount(Buffer.concat([Buffer.from('QUBIVER1'), registryBytes, versionBytes(version), Buffer.from(wireSpecDigest + verifierId, 'hex')]))),
    decodeRecord({ kind: 'checkpoint', authority, recordId, version }, registry, dataAccount(Buffer.concat([Buffer.from('QUBICPT1'), registryBytes, versionBytes(version), Buffer.from(recordId + commitment, 'hex')]))),
  ];
  assert.deepEqual(expected, [
    { kind: 'registry', authority }, { kind: 'version', registry, version, wireSpecDigest, verifierId },
    { kind: 'checkpoint', registry, version, recordId, commitment },
  ]);
});

test('rejects wrong owners, executable accounts, malformed tags, and records for other slots', () => {
  const query = { kind: 'checkpoint', authority, recordId, version } as const;
  const data = Buffer.concat([Buffer.from('QUBICPT1'), registryBytes, versionBytes(version), Buffer.from(recordId + commitment, 'hex')]);
  assert.throws(() => decodeRecord(query, registry, { ...dataAccount(data), owner: SYSTEM_PROGRAM }), /pinned qubi program/);
  assert.throws(() => decodeRecord(query, registry, { ...dataAccount(data), executable: true }), /pinned qubi program/);
  assert.throws(() => decodeRecord(query, registry, dataAccount(data.subarray(0, -1))), /layout/);
  const alteredTag = Buffer.from(data);
  alteredTag[0] |= 0x80;
  assert.throws(() => decodeRecord(query, registry, dataAccount(alteredTag)), /layout/);
  assert.throws(() => decodeRecord({ ...query, recordId: 'dd'.repeat(32) }, registry, dataAccount(data)), /Record ID/);
  assert.throws(() => decodeRecord({ ...query, version: 12 }, registry, dataAccount(data)), /version/);
  assert.throws(() => decodeRecord(query, SYSTEM_PROGRAM, dataAccount(data)), /expected registry/);
});

test('accepts only the pinned Devnet RPC and literal loopback origins', () => {
  assert.deepEqual(selectEndpoint('devnet'), { cluster: 'devnet', url: 'https://api.devnet.solana.com/' });
  assert.equal(selectEndpoint('local', 'http://[::1]:18999').url, 'http://[::1]:18999/');
  assert.throws(() => selectEndpoint(undefined), /Select/);
  assert.throws(() => selectEndpoint('devnet', 'https://api.mainnet.solana.com'), /pinned/);
  assert.throws(() => selectEndpoint('testnet'), /Select/);
  for (const unsafe of ['http://192.168.0.1:8899/', 'http://test@127.0.0.1:8899/', 'http://127.0.0.1:8899/remote', 'http://localhost:8899/']) {
    assert.throws(() => selectEndpoint('local', unsafe), /Local RPC/);
  }
});

test('CLI builds a Devnet instruction offline and requires explicit submission authorization', () => {
  const path = fileURLToPath(new URL('../scripts/registry.ts', import.meta.url));
  const base = ['init', '--cluster', 'devnet', '--authority', authority];
  const offline = spawnSync(process.execPath, [path, ...base], { encoding: 'utf8' });
  assert.equal(offline.status, 0, offline.stderr);
  const output = JSON.parse(offline.stdout);
  assert.equal(output.address, registry);
  assert.equal(output.mode, 'offline instruction');
  assert.equal(output.instruction.dataHex, '00');
  const missingAuthority = spawnSync(process.execPath, [path, ...base, '--submit'], { encoding: 'utf8' });
  assert.equal(missingAuthority.status, 1);
  assert.match(missingAuthority.stderr, /--submit and --keypair/);
});
