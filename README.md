# qubi protocol and SDK

The Node.js SDK and `qubi` CLI for post-quantum encrypted file delivery. An owner approves the files and recipients. qubi seals each file once, verifies the delivery with a local audit, and lets each recipient recover their own copy.

**Delivery format** [qubi batch v1](docs/PROTOCOL.md) · **Status** Research alpha · **Runtime** Node.js 26 or newer

The installed package uses private witness keys for local audits. Use synthetic data for evaluation. The public zero-knowledge proof work is available as a separate research replay. [Live demo](https://qubi-frontend-six.vercel.app/demo/) · [Developer guide](https://qubi-frontend-six.vercel.app/developers/) · [Source](https://github.com/qubi-protocol/protocol)

## Specification, implementation and SDK

| Layer | Source | Responsibility |
| --- | --- | --- |
| Batch v1 specification | [docs/PROTOCOL.md](docs/PROTOCOL.md) | Defines canonical bytes, trust pins and acceptance conditions for any compatible implementation. |
| TypeScript reference implementation | [src/protocol](src/protocol) | Encodes, signs, seals, audits and opens batch v1 and individual envelopes. |
| Published SDK and CLI | [src/sdk](src/sdk) and [src/cli](src/cli) | Exposes the application API and the operator workflow. The build emits ESM and TypeScript declarations. |
| Public proof research | [research/v14](research/v14) | Replays the archived one-recipient V14 experiment using the pinned verifier. |
| Solana Testnet registry | [programs/qubi-registry](programs/qubi-registry) | Records authorized protocol versions and opaque delivery checkpoints. |

The [frontend](https://github.com/qubi-protocol/frontend) uses the [Next.js API](https://github.com/qubi-protocol/backend) and the published SDK. See the [Solana registry architecture](docs/ARCHITECTURE-SOLANA.md) for the binary interface and how a Testnet checkpoint fits into an off-chain audit.

## Install

The published release is `0.1.2`. The `0.1.3` source build adds TypeScript declarations and is pending publication.

```bash
npm install --save-exact @qubi-protocol/sdk@0.1.2
```

The package is ESM with zero npm runtime dependencies. Installing it adds both the SDK import and the `qubi` command. Install Node type declarations in a TypeScript consumer project to use `Buffer` and `KeyObject` types. [Node.js cryptography API](https://nodejs.org/api/crypto.html)

## Run the CLI demo

```bash
npm exec --package @qubi-protocol/sdk@0.1.2 -- qubi demo
```

The demo creates temporary keys, seals two synthetic files, and checks that all three authorized opens recover the exact original bytes. After installing the SDK locally, use `npx qubi --help` for available commands.

## Seal, audit, and recover a file

```ts
import assert from 'node:assert/strict';
import {
  auditBatch, batchDigest, decodeBatch, encodeBatch, inventoryDigest,
  issueInventory, keygen, openBatchItem, sealBatch,
} from '@qubi-protocol/sdk';

const owner = keygen('authority');
const recipient = keygen('recipient');
const id = 'research-batch';
const epoch = 1;
const items = [{
  id: 'report-01',
  plaintext: Buffer.from('Synthetic report\n'),
  recipientPublicKeys: [recipient.publicKey],
}];

const inventory = issueInventory({ id, epoch, signingKey: owner.privateKey, items });
const trust = {
  id, epoch,
  authorityPublicKey: owner.publicKey,
  inventoryDigest: inventoryDigest(inventory.signedInventory),
};
const sealedBytes = encodeBatch(sealBatch({ inventory, trust, items }));
const batch = decodeBatch(sealedBytes);
const expectedDigest = batchDigest(batch);
auditBatch({ batch, inventory, trust, expectedDigest, recipientPrivateKeys: [recipient.privateKey] });
const recovered = openBatchItem({
  batch, trust, expectedDigest, itemId: 'report-01', privateKey: recipient.privateKey,
});
assert.deepEqual(recovered, items[0].plaintext);
```

The example holds all roles in one process. In a separated workflow, the auditor and recipient independently authenticate the owner's verification key, batch ID, epoch, and inventory digest. The recipient gets the exact accepted batch digest through a trusted application channel after the audit succeeds.

## SDK API

| SDK entry point | Result |
| --- | --- |
| `keygen` | ML-DSA-65 owner keys or ML-KEM-768 recipient keys, as Node `KeyObject`s. |
| `issueInventory` | Signed approval plus the private witness data for the approved contents and recipients. |
| `sealBatch` | One encrypted envelope per approved item, with a recovery entry for each recipient. |
| `encodeBatch` / `decodeBatch` | Convert an encrypted batch to and from its canonical wire bytes. |
| `encodeInventory` / `decodeInventory` | Serialize and parse the private inventory. |
| `inventoryDigest` / `batchDigest` | Compute the inventory and delivery digests used as trust pins. |
| `auditBatch` | Check coverage, approved rosters, and exact plaintext with controlled private keys. Return item counts and lengths. |
| `openBatchItem` | Authenticate and recover a plaintext `Buffer` for one item using a recipient key and the accepted digest. |

The SDK also exports single-envelope functions, `version` and TypeScript types for the batch and envelope inputs and results. The spec defines the input fields, transcript framing, and acceptance checks. [Batch v1 specification](docs/PROTOCOL.md)

## CLI commands

Use `npx qubi <command>` after installing locally, `qubi <command>` when the executable is on your `PATH`, or `npm run qubi -- <command>` from a source checkout.

| Command | Purpose |
| --- | --- |
| `demo` | Run an in-memory synthetic delivery end to end. |
| `keygen <authority\|recipient> <prefix>` | Create a public SPKI PEM and a private PKCS#8 PEM. |
| `issue <config.json> <inventory.qinv>` | Sign the inventory and print its digest. Keep the resulting inventory private. |
| `seal <config.json> <batch.qubi>` | Write the encrypted batch and print the digest to use when auditing it. |
| `audit-local <config.json>` | Check the batch against the private inventory using controlled recipient witness keys. |
| `open <config.json> <output>` | Open one item using the recipient key and independently accepted batch digest. |

Paths inside a JSON configuration resolve relative to that file. Command-line paths resolve from the working directory. The CLI creates outputs exclusively and uses file mode `0600` for private keys, inventories, and recovered plaintext where supported. [Full CLI walkthrough](docs/CLI.md)

## Batch v1 and integration

Place the SDK at your file export boundary. Store or transport the encrypted batch through your existing object store, queue, or file transfer. Keep the private inventory, witness keys, and trusted audit decision in controlled systems.

```mermaid
flowchart LR
  Owner[Owner signs inventory and policies] --> Sender[Sender seals approved files]
  Sender --> Batch[Canonical encrypted batch]
  Batch --> Audit[Local audit with private witnesses]
  Audit -->|Authenticated accepted digest| Recipient[Recipient opens one item]
  Batch --> Recipient
```

| Layer | Batch v1 primitive |
| --- | --- |
| Recipient key establishment | ML-KEM-768 |
| Owner signatures | ML-DSA-65 |
| Wrapping-key derivation | HKDF-SHA-384 |
| File-key wrap | AES-256-KW |
| File body | AES-256-GCM with authenticated header |
| Digests and commitments | SHA3-384 |

The application controls key distribution, trusted audit decisions, revocation, and freshness. Batch v1 exposes item identifiers, recipient fingerprints, and sizes. A later compromise of an addressed recipient's static key can expose previously captured deliveries. [Security scope](https://github.com/qubi-protocol/protocol/blob/v0.1.2/SECURITY.md) · [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) · [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)

## Upgrade path

SDK versions track the application package. The `0.1.3` source build retains the runtime exports, CLI commands and byte encoding of `0.1.2`. Existing batch v1 inventories, digests and encrypted batches remain readable. Applications can build and test the local candidate with `npm pack` before installing its tarball in a test project.

The wire version tracks the delivery format. A new wire version requires its own specification and interoperability vectors. An application would explicitly enable it and authenticate the accepted version and epoch through its trust configuration. The recipient continues to use the independently accepted digest of the actual delivery.

## Research evidence

The V14 experiment produced two receipts for one encrypted byte and one recipient. Its public verifier accepts both receipts for the exact primary delivery and rejects them for the other valid delivery. Both compiler arms emitted the same pinned guest, with 2,130,095 guest cycles and 3,051,165 bytes per receipt. Quantum soundness and proof-transcript privacy for the exact verifier remain open. [Live receipt checks](https://qubi-frontend-six.vercel.app/demo/#evidence) · [V14 artifacts and replay](https://github.com/qubi-protocol/protocol/tree/v0.1.2/research/v14)

## Source checks

From a source checkout, `npm test` builds the strict TypeScript implementation and runs 24 conformance and symbolic checks. `npm run test:json --silent` emits newline-delimited test events. The V14 research host scripts run as TypeScript on Node.js 26, while the archived native verifier still uses Rust and Cargo.

```sh
npm ci
npm test
npm run demo
npm run replay:v14
```
