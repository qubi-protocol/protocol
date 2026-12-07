// Runs the compiled program against a disposable loopback validator. Simulation disables signature
// verification, so all identities are public fixtures and no signing key is needed.
import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';

const elf = process.argv[2];
assert.ok(elf, 'Pass the path to a compiled SBPF v3 qubi_registry.so');
const program = '8Ycr8zFYo8EK3McFW5erzBkSJWGpXgpF54s6WKB6FoEL';
const authority = 'US517G5965aydkZ46HS38QLi7UQiSojurfbQfKCELFx';
const otherAuthority = 'YMN9Qj5jPNp7j14VPcML1B6xGgcPWVZUGLFU3Mnyfaf';
const system = '11111111111111111111111111111111';
const rpcPort = Number(process.env.QUBI_LOCAL_RPC_PORT ?? 18899);
assert.ok(Number.isInteger(rpcPort) && rpcPort >= 1024 && rpcPort < 65535);
const origin = `http://127.0.0.1:${rpcPort}`;
const scratch = mkdtempSync(join(tmpdir(), 'qubi-registry-test.'));
const config = join(scratch, 'cli.yml');
writeFileSync(config, '\n');

const validator = spawn('solana-test-validator', [
  '--bind-address', '127.0.0.1',
  '--rpc-port', String(rpcPort),
  '--ledger', join(scratch, 'ledger'),
  '--mint', authority,
  '--upgradeable-program', program, resolve(elf), 'none',
  '--warp-slot', '32',
  '--quiet',
], { stdio: ['ignore', 'pipe', 'pipe'] });
let logs = '';
validator.stdout.on('data', (chunk: Buffer) => { logs = (logs + chunk).slice(-4000); });
validator.stderr.on('data', (chunk: Buffer) => { logs = (logs + chunk).slice(-4000); });

type AccountMeta = { address: string; signer: boolean; writable: boolean };
type Instruction = { program: string; accounts: AccountMeta[]; data: Buffer };
type Simulation = {
  err: unknown;
  logs: string[];
  unitsConsumed: number;
  accounts: Array<{ owner: string; data: [string, string] } | null> | null;
};

function decodeAddress(address: string): Buffer {
  const alphabet = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
  let value = 0n;
  for (const character of address) {
    const digit = alphabet.indexOf(character);
    assert.ok(digit >= 0);
    value = value * 58n + BigInt(digit);
  }
  const hex = value.toString(16).padStart(64, '0');
  assert.equal(hex.length, 64);
  return Buffer.from(hex, 'hex');
}

function pda(...seeds: string[]): string {
  const output = execFileSync('solana', [
    '-C', config, '--url', origin, '--output', 'json', 'find-program-derived-address', program, ...seeds,
  ], { encoding: 'utf8' });
  return (JSON.parse(output) as { address: string }).address;
}

function meta(address: string, writable = false, signer = false): AccountMeta {
  return { address, signer, writable };
}

function u32(value: number): Buffer {
  const bytes = Buffer.alloc(4);
  bytes.writeUInt32LE(value);
  return bytes;
}

function lengthByte(length: number): Buffer {
  assert.ok(length >= 0 && length < 128);
  return Buffer.from([length]);
}

function encodeTransaction(instructions: Instruction[]): string {
  const accounts = new Map<string, AccountMeta>([[authority, meta(authority, true, true)]]);
  for (const instruction of instructions) {
    for (const account of [...instruction.accounts, meta(instruction.program)]) {
      const previous = accounts.get(account.address);
      accounts.set(account.address, meta(
        account.address,
        account.writable || previous?.writable,
        account.signer || previous?.signer,
      ));
    }
  }
  const prioritize = (account: AccountMeta) => 2 * Number(!account.signer) + Number(!account.writable);
  const ordered = [...accounts.values()].sort((a, b) => prioritize(a) - prioritize(b));
  const signers = ordered.filter((account) => account.signer);
  const header = Buffer.from([
    signers.length,
    signers.filter((account) => !account.writable).length,
    ordered.filter((account) => !account.signer && !account.writable).length,
  ]);
  const index = (address: string) => {
    const position = ordered.findIndex((account) => account.address === address);
    assert.ok(position >= 0);
    return position;
  };
  return Buffer.concat([
    lengthByte(signers.length),
    Buffer.alloc(64 * signers.length),
    header,
    lengthByte(ordered.length),
    ...ordered.map((account) => decodeAddress(account.address)),
    Buffer.alloc(32), // The test validator replaces the blockhash before execution.
    lengthByte(instructions.length),
    ...instructions.flatMap((instruction) => [
      Buffer.from([index(instruction.program)]),
      lengthByte(instruction.accounts.length),
      Buffer.from(instruction.accounts.map(({ address }) => index(address))),
      lengthByte(instruction.data.length),
      instruction.data,
    ]),
  ]).toString('base64');
}

async function rpc<T>(method: string, params: unknown[] = []): Promise<T> {
  const response = await fetch(origin, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
    signal: AbortSignal.timeout(3000),
  });
  const json = await response.json() as { result?: T; error?: unknown };
  assert.ok(response.ok && 'result' in json, JSON.stringify(json.error));
  return json.result as T;
}

async function simulate(instructions: Instruction[], addresses: string[] = []): Promise<Simulation> {
  const options = {
    encoding: 'base64',
    sigVerify: false,
    replaceRecentBlockhash: true,
    ...(addresses.length && { accounts: { encoding: 'base64', addresses } }),
  };
  const result = await rpc<{ value: Simulation }>('simulateTransaction', [encodeTransaction(instructions), options]);
  return result.value;
}

async function expectRejected(instructions: Instruction[], index: number, error: string) {
  const result = await simulate(instructions);
  assert.deepEqual(result.err, { InstructionError: [index, error] }, result.logs.join('\n'));
}

try {
  const deadline = Date.now() + 25_000;
  for (;;) {
    try {
      assert.equal(validator.exitCode, null);
      await rpc('getLatestBlockhash');
      break;
    } catch {
      if (validator.exitCode !== null || Date.now() > deadline) assert.fail(logs);
      await delay(250);
    }
  }

  const registry = pda('string:registry', `pubkey:${authority}`);
  const manifest = (version: number) => pda('string:version', `pubkey:${registry}`, `u32le:${version}`);
  const id = Buffer.alloc(32, 5);
  const checkpoint = pda('string:checkpoint', `pubkey:${registry}`, `hex:${id.toString('hex')}`);
  const wireDigest = Buffer.alloc(32, 3);
  const verifierId = Buffer.alloc(32, 4);
  const commitment = Buffer.alloc(32, 6);

  const initialize: Instruction = {
    program,
    accounts: [meta(authority, true, true), meta(registry, true), meta(system)],
    data: Buffer.from([0]),
  };
  const register = (version: number): Instruction => ({
    program,
    accounts: [meta(authority, true, true), meta(registry), meta(manifest(version), true), meta(system)],
    data: Buffer.concat([Buffer.from([1]), u32(version), wireDigest, verifierId]),
  });
  const append = (version: number): Instruction => ({
    program,
    accounts: [meta(authority, true, true), meta(registry), meta(manifest(version)), meta(checkpoint, true), meta(system)],
    data: Buffer.concat([Buffer.from([2]), u32(version), id, commitment]),
  });
  const transferLamport: Instruction = {
    program: system,
    accounts: [meta(authority, true, true), meta(checkpoint, true)],
    data: Buffer.concat([u32(2), Buffer.from([1, 0, 0, 0, 0, 0, 0, 0])]),
  };
  const setup = [initialize, register(1)];
  const addresses = [registry, manifest(1), checkpoint];
  const initial = await simulate([...setup, append(1)], addresses);
  assert.equal(initial.err, null, initial.logs.join('\n'));
  const prefunded = await simulate([...setup, transferLamport, append(1)], addresses);
  assert.equal(prefunded.err, null, prefunded.logs.join('\n'));
  for (const result of [initial, prefunded]) {
    assert.deepEqual(result.accounts?.map((account) => account?.owner), [program, program, program]);
    assert.deepEqual(result.accounts?.map((account) => Buffer.from(account!.data[0], 'base64')), [
      Buffer.concat([Buffer.from('QUBIREG1'), decodeAddress(authority)]),
      Buffer.concat([Buffer.from('QUBIVER1'), decodeAddress(registry), u32(1), wireDigest, verifierId]),
      Buffer.concat([Buffer.from('QUBICPT1'), decodeAddress(registry), u32(1), id, commitment]),
    ]);
  }

  await expectRejected([initialize, initialize], 1, 'AccountAlreadyInitialized');
  await expectRejected([...setup, register(1)], 2, 'AccountAlreadyInitialized');
  await expectRejected([...setup, register(2), append(1), append(2)], 4, 'AccountAlreadyInitialized');
  await expectRejected([initialize, append(1)], 1, 'IncorrectProgramId');
  await expectRejected([...setup, { ...append(2), accounts: append(1).accounts }], 2, 'InvalidSeeds');
  await expectRejected([...setup, {
    ...append(1),
    accounts: [meta(otherAuthority, true, true), ...append(1).accounts.slice(1)],
  }], 2, 'InvalidSeeds');
  await expectRejected([{
    ...initialize,
    accounts: [meta(otherAuthority, true), ...initialize.accounts.slice(1)],
  }], 0, 'MissingRequiredSignature');
  await expectRejected([...setup, { ...append(1), data: Buffer.concat([append(1).data, Buffer.from([0])]) }], 2, 'InvalidInstructionData');

  console.log(JSON.stringify({
    validSimulations: 2,
    rejectedSimulations: 8,
    initializedBytes: [40, 108, 108],
    initialComputeUnits: initial.unitsConsumed,
    prefundedComputeUnits: prefunded.unitsConsumed,
  }));
} catch (error) {
  try {
    console.error(readFileSync(join(scratch, 'ledger', 'validator.log'), 'utf8').slice(-8000));
  } catch { /* The validator can stop before opening its log. */ }
  throw error;
} finally {
  if (validator.exitCode === null && validator.signalCode === null) {
    const exit = once(validator, 'exit');
    validator.kill('SIGKILL');
    await exit;
  }
  rmSync(scratch, { recursive: true, force: true });
}
