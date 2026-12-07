import { readFile } from 'node:fs/promises';
import { setTimeout as wait } from 'node:timers/promises';
import { parseArgs } from 'node:util';
import {
  address, appendTransactionMessageInstruction, createKeyPairSignerFromBytes, createSolanaRpcFromTransport,
  createTransactionMessage, getBase64EncodedWireTransaction, getSignatureFromTransaction, pipe,
  setTransactionMessageFeePayerSigner, setTransactionMessageLifetimeUsingBlockhash, signTransactionMessageWithSigners,
  type Address, type Instruction, type RpcResponse,
} from '@solana/kit';
import { parseJsonWithBigInts, stringifyJsonWithBigInts } from '@solana/rpc-spec-types';
import { buildInstruction, canonicalAccount, decodeRecord, PROGRAM_ID, versionBytes, type RegistryQuery, type RegistryWrite } from '@qubi-protocol/registry-abi';

const DEVNET_ENDPOINT = 'https://api.devnet.solana.com/';
const DEVNET_GENESIS = 'EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG';
const commitment = 'confirmed' as const;

const options = {
  cluster: { type: 'string' }, rpc: { type: 'string' }, authority: { type: 'string' },
  version: { type: 'string' }, 'wire-spec-digest': { type: 'string' }, 'verifier-id': { type: 'string' },
  'record-id': { type: 'string' }, commitment: { type: 'string' },
  keypair: { type: 'string' }, submit: { type: 'boolean' }, help: { type: 'boolean', short: 'h' },
} as const;

const usage = `qubi registry operator (Node 26)

  npm run --silent registry -- init --cluster devnet --authority <address>
  npm run --silent registry -- register --cluster devnet --authority <address> --version <n> --wire-spec-digest <hex> --verifier-id <hex>
  npm run --silent registry -- append --cluster devnet --authority <address> --version <n> --record-id <hex> --commitment <hex>
  npm run --silent registry -- query registry --cluster devnet --authority <address>
  npm run --silent registry -- query version --cluster devnet --authority <address> --version <n>
  npm run --silent registry -- query checkpoint --cluster devnet --authority <address> --record-id <hex> [--version <n>]

Writes print an offline instruction by default. Add --submit --keypair <path> to sign and send.
Queries read finalized records. A confirmed write may take more time to appear.
Use --cluster local [--rpc http://127.0.0.1:8899] with a local test validator.
Only publish digests meant to be public. Every write is visible to the selected cluster.`;

export function selectEndpoint(cluster: string | undefined, endpoint?: string) {
  if (cluster === 'devnet') {
    if (endpoint && new URL(endpoint).href !== DEVNET_ENDPOINT) throw new Error('Devnet requires the pinned official RPC endpoint.');
    return { cluster, url: DEVNET_ENDPOINT } as const;
  }
  if (cluster !== 'local') throw new Error('Select --cluster devnet or --cluster local.');
  const url = new URL(endpoint ?? 'http://127.0.0.1:8899/');
  if (url.protocol !== 'http:' || !['127.0.0.1', '[::1]'].includes(url.hostname)
    || url.username || url.password || url.pathname !== '/' || url.search || url.hash) {
    throw new Error('Local RPC must be an HTTP origin on 127.0.0.1 or [::1].');
  }
  return { cluster, url: url.href } as const;
}

function registryRpc(url: string) {
  return createSolanaRpcFromTransport(async <Response>({ payload, signal }: { payload: unknown; signal?: AbortSignal }) => {
    const response = await fetch(url, {
      method: 'POST', redirect: 'error', signal,
      headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
      body: stringifyJsonWithBigInts(payload),
    });
    if (!response.ok) throw new Error(`Solana RPC returned HTTP ${response.status}.`);
    return parseJsonWithBigInts(await response.text()) as RpcResponse<Response>;
  });
}

async function openRpc(endpoint: ReturnType<typeof selectEndpoint>) {
  const rpc = registryRpc(endpoint.url);
  if (endpoint.cluster === 'devnet') {
    const genesis = await rpc.getGenesisHash().send({ abortSignal: AbortSignal.timeout(12_000) });
    if (String(genesis) !== DEVNET_GENESIS) throw new Error('The RPC genesis hash differs from the pinned Solana Devnet hash.');
  }
  return rpc;
}

async function queryRecord(rpc: ReturnType<typeof registryRpc>, query: RegistryQuery) {
  const { registry, account } = await canonicalAccount(query);
  const { value } = await rpc.getAccountInfo(account, { encoding: 'base64', commitment: 'finalized' }).send({ abortSignal: AbortSignal.timeout(12_000) });
  if (!value) return { address: account, record: null };
  const [encoded, encoding] = value.data;
  const data = Buffer.from(encoded, 'base64');
  if (encoding !== 'base64' || data.toString('base64') !== encoded) throw new Error('Invalid base64 account data returned by RPC.');
  return { address: account, record: decodeRecord(query, registry, { owner: value.owner, executable: value.executable, data }) };
}

async function loadSigner(file: string, authority: Address) {
  const fileBytes = await readFile(file);
  let secret: Uint8Array | undefined;
  try {
    let parsed: unknown;
    try {
      parsed = JSON.parse(fileBytes.toString('utf8'));
    } catch {
      throw new Error('The signing file is not a Solana JSON keypair.');
    }
    if (!Array.isArray(parsed) || parsed.length !== 64 || !parsed.every((entry: unknown) => typeof entry === 'number' && Number.isInteger(entry) && entry >= 0 && entry < 256)) {
      throw new Error('The signing file must contain exactly 64 byte values.');
    }
    secret = Uint8Array.from(parsed);
    const signer = await createKeyPairSignerFromBytes(secret);
    if (signer.address !== authority) throw new Error('The signing key does not match --authority.');
    return signer;
  } finally {
    fileBytes.fill(0);
    secret?.fill(0);
  }
}

async function submit(rpc: ReturnType<typeof registryRpc>, instruction: Instruction, authority: Address, file: string) {
  const signer = await loadSigner(file, authority);
  const abortSignal = AbortSignal.timeout(90_000);
  const { value: lifetime } = await rpc.getLatestBlockhash({ commitment }).send({ abortSignal });
  const message = pipe(
    createTransactionMessage({ version: 'legacy' }),
    (message) => setTransactionMessageFeePayerSigner(signer, message),
    (message) => setTransactionMessageLifetimeUsingBlockhash(lifetime, message),
    (message) => appendTransactionMessageInstruction(instruction, message),
  );
  const signed = await signTransactionMessageWithSigners(message);
  const signature = getSignatureFromTransaction(signed);
  try {
    const sent = await rpc.sendTransaction(getBase64EncodedWireTransaction(signed), { encoding: 'base64', preflightCommitment: commitment, maxRetries: 2n }).send({ abortSignal });
    if (sent !== signature) throw new Error('RPC returned a different transaction signature.');
    for (;;) {
      const { value: [status] } = await rpc.getSignatureStatuses([signature], { searchTransactionHistory: true }).send({ abortSignal });
      if (status?.err) throw new Error('The transaction failed on chain.');
      if (status?.confirmationStatus === 'confirmed' || status?.confirmationStatus === 'finalized') return signature;
      const height = await rpc.getBlockHeight({ commitment }).send({ abortSignal });
      if (!status && height > lifetime.lastValidBlockHeight) throw new Error('The recent blockhash expired before confirmation.');
      await wait(500, undefined, { signal: abortSignal });
    }
  } catch (error) {
    const reason = error instanceof Error ? error.message : 'RPC request failed.';
    throw new Error(`${reason} Check transaction ${signature} before resubmitting.`);
  }
}

function required(value: string | undefined, flag: string) {
  if (!value) throw new Error(`Missing --${flag}.`);
  return value;
}

function parseVersion(value: string | undefined) {
  const text = required(value, 'version');
  const version = /^[1-9][0-9]*$/.test(text) ? Number(text) : NaN;
  versionBytes(version);
  return version;
}

function print(value: unknown) {
  console.log(JSON.stringify(value, null, 2));
}

async function main(args: string[]) {
  const { values, positionals } = parseArgs({ args, options, allowPositionals: true });
  if (values.help) { console.log(usage); return; }
  const [action, kind, extra] = positionals;
  if (!action || extra || (action !== 'query' && kind)) throw new Error('Choose init, register, append, or query. Use --help for examples.');
  const endpoint = selectEndpoint(values.cluster, values.rpc);
  const authority = address(required(values.authority, 'authority'));
  if (action === 'query') {
    if (values.submit || values.keypair || values['wire-spec-digest'] || values['verifier-id'] || values.commitment) throw new Error('Query accepts public identifiers only.');
    let query: RegistryQuery;
    if (kind === 'registry' && !values.version && !values['record-id']) query = { kind, authority };
    else if (kind === 'version' && !values['record-id']) query = { kind, authority, version: parseVersion(values.version) };
    else if (kind === 'checkpoint') query = { kind, authority, recordId: required(values['record-id'], 'record-id'), version: values.version === undefined ? undefined : parseVersion(values.version) };
    else throw new Error('Query specifies registry, version, or checkpoint and its matching identifiers.');
    print({ cluster: endpoint.cluster, program: PROGRAM_ID, ...await queryRecord(await openRpc(endpoint), query) });
    return;
  }

  if (Boolean(values.submit) !== Boolean(values.keypair)) throw new Error('--submit and --keypair must be supplied together.');
  let write: RegistryWrite;
  if (action === 'init' && !values.version && !values['wire-spec-digest'] && !values['verifier-id'] && !values['record-id'] && !values.commitment) write = { kind: action, authority };
  else if (action === 'register' && !values['record-id'] && !values.commitment) {
    write = { kind: action, authority, version: parseVersion(values.version), wireSpecDigest: required(values['wire-spec-digest'], 'wire-spec-digest'), verifierId: required(values['verifier-id'], 'verifier-id') };
  } else if (action === 'append' && !values['wire-spec-digest'] && !values['verifier-id']) {
    write = { kind: action, authority, version: parseVersion(values.version), recordId: required(values['record-id'], 'record-id'), commitment: required(values.commitment, 'commitment') };
  } else throw new Error('Write requires the identifiers for init, register, or append. Use --help for examples.');

  const built = await buildInstruction(write);
  if (!values.submit) {
    print({ cluster: endpoint.cluster, mode: 'offline instruction', address: built.account, instruction: {
      programAddress: built.instruction.programAddress, accounts: built.instruction.accounts, dataHex: Buffer.from(built.instruction.data).toString('hex'),
    } });
    return;
  }
  const rpc = await openRpc(endpoint);
  const signature = await submit(rpc, built.instruction, authority, required(values.keypair, 'keypair'));
  print({ cluster: endpoint.cluster, mode: 'confirmed', signature, address: built.account });
}

if (import.meta.main) {
  try {
    await main(process.argv.slice(2));
  } catch (error) {
    console.error(error instanceof Error ? error.message : 'Registry command failed.');
    process.exitCode = 1;
  }
}
