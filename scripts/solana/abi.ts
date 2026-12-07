import {
  AccountRole, address, getAddressDecoder, getAddressEncoder, getProgramDerivedAddress,
  type AccountMeta, type Address, type Instruction,
} from '@solana/kit';

export const PROGRAM_ID = address('8Ycr8zFYo8EK3McFW5erzBkSJWGpXgpF54s6WKB6FoEL');
export const SYSTEM_PROGRAM = address('11111111111111111111111111111111');
const addressEncoder = getAddressEncoder();
const addressDecoder = getAddressDecoder();

export type RegistryQuery =
  | { kind: 'registry'; authority: Address }
  | { kind: 'version'; authority: Address; version: number }
  | { kind: 'checkpoint'; authority: Address; recordId: string; version?: number };

export type RegistryWrite =
  | { kind: 'init'; authority: Address }
  | { kind: 'register'; authority: Address; version: number; wireSpecDigest: string; verifierId: string }
  | { kind: 'append'; authority: Address; version: number; recordId: string; commitment: string };

export type RegistryRecord =
  | { kind: 'registry'; authority: Address }
  | { kind: 'version'; registry: Address; version: number; wireSpecDigest: string; verifierId: string }
  | { kind: 'checkpoint'; registry: Address; version: number; recordId: string; commitment: string };

type RegistryInstruction = Instruction & { accounts: readonly AccountMeta[]; data: Uint8Array };

export function versionBytes(version: number) {
  if (!Number.isInteger(version) || version < 1 || version > 0xffff_ffff) {
    throw new Error('Version must be an integer from 1 to 4294967295.');
  }
  const bytes = Buffer.alloc(4);
  bytes.writeUInt32LE(version);
  return bytes;
}

function bytes32(hex: string, name: string) {
  if (!/^[0-9a-f]{64}$/i.test(hex) || /^0{64}$/.test(hex)) {
    throw new Error(`${name} must be 32 bytes of nonzero hex.`);
  }
  return Buffer.from(hex, 'hex');
}

async function derivePda(seeds: Array<string | Uint8Array | ReturnType<typeof addressEncoder.encode>>) {
  const [derived] = await getProgramDerivedAddress({ programAddress: PROGRAM_ID, seeds });
  return derived;
}

export async function canonicalAccount(query: RegistryQuery) {
  const registry = await derivePda(['registry', addressEncoder.encode(query.authority)]);
  if (query.kind === 'registry') return { registry, account: registry };
  const registryBytes = addressEncoder.encode(registry);
  const account = query.kind === 'version'
    ? await derivePda(['version', registryBytes, versionBytes(query.version)])
    : await derivePda(['checkpoint', registryBytes, bytes32(query.recordId, 'Record ID')]);
  return { registry, account };
}

export async function buildInstruction(write: RegistryWrite): Promise<{ instruction: RegistryInstruction; target: RegistryQuery; account: Address }> {
  const authority: AccountMeta = { address: write.authority, role: AccountRole.WRITABLE_SIGNER };
  const system: AccountMeta = { address: SYSTEM_PROGRAM, role: AccountRole.READONLY };
  if (write.kind === 'init') {
    const target = { kind: 'registry', authority: write.authority } as const;
    const { account } = await canonicalAccount(target);
    return { target, account, instruction: { programAddress: PROGRAM_ID, accounts: [authority, { address: account, role: AccountRole.WRITABLE }, system], data: Uint8Array.of(0) } };
  }

  const manifest = { kind: 'version', authority: write.authority, version: write.version } as const;
  const { registry, account: version } = await canonicalAccount(manifest);
  const registryMeta: AccountMeta = { address: registry, role: AccountRole.READONLY };
  if (write.kind === 'register') {
    const data = Buffer.concat([Buffer.of(1), versionBytes(write.version), bytes32(write.wireSpecDigest, 'Wire spec digest'), bytes32(write.verifierId, 'Verifier ID')]);
    const accounts = [authority, registryMeta, { address: version, role: AccountRole.WRITABLE }, system];
    return { target: manifest, account: version, instruction: { programAddress: PROGRAM_ID, accounts, data } };
  }

  const target = { kind: 'checkpoint', authority: write.authority, recordId: write.recordId, version: write.version } as const;
  const { account } = await canonicalAccount(target);
  const data = Buffer.concat([Buffer.of(2), versionBytes(write.version), bytes32(write.recordId, 'Record ID'), bytes32(write.commitment, 'Commitment')]);
  const accounts = [authority, registryMeta, { address: version, role: AccountRole.READONLY }, { address: account, role: AccountRole.WRITABLE }, system];
  return { target, account, instruction: { programAddress: PROGRAM_ID, accounts, data } };
}

const layouts = {
  registry: { tag: 'QUBIREG1', size: 40 },
  version: { tag: 'QUBIVER1', size: 108 },
  checkpoint: { tag: 'QUBICPT1', size: 108 },
};

export function decodeRecord(query: RegistryQuery, registry: Address, account: { owner: Address; executable: boolean; data: Uint8Array }): RegistryRecord {
  if (account.owner !== PROGRAM_ID || account.executable) throw new Error('The account is not a data account owned by the pinned qubi program.');
  const data = Buffer.from(account.data);
  const { tag, size } = layouts[query.kind];
  if (data.length !== size || !data.subarray(0, 8).equals(Buffer.from(tag))) throw new Error(`Invalid ${query.kind} account layout.`);
  const storedAddress = addressDecoder.decode(data.subarray(8, 40));
  if (query.kind === 'registry') {
    if (storedAddress !== query.authority) throw new Error('Registry authority does not match the requested authority.');
    return { kind: 'registry', authority: storedAddress };
  }

  if (storedAddress !== registry) throw new Error('Record does not belong to the expected registry.');
  const version = data.readUInt32LE(40);
  if (version === 0 || (query.version !== undefined && version !== query.version)) throw new Error('Record version does not match the requested version.');
  const first = data.toString('hex', 44, 76);
  const second = data.toString('hex', 76, 108);
  if (query.kind === 'version') {
    bytes32(first, 'Wire spec digest');
    bytes32(second, 'Verifier ID');
    return { kind: 'version', registry, version, wireSpecDigest: first, verifierId: second };
  }
  bytes32(first, 'Record ID');
  bytes32(second, 'Commitment');
  if (first !== query.recordId.toLowerCase()) throw new Error('Record ID does not match the requested checkpoint.');
  return { kind: 'checkpoint', registry, version, recordId: first, commitment: second };
}
