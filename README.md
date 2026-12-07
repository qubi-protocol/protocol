# qubi protocol

qubi is research-alpha software for checking that an encrypted file batch follows its owner's signed instructions. The sender encrypts each file once. Every intended recipient gets a separate recovery entry for the same file key. The local auditor checks that the batch contains the exact approved bytes and all intended recovery entries. Each recipient opens their own entry after receiving a trusted digest for the audited batch.

This repository contains the Node SDK and CLI, the batch v1 format, and a public replay of the V14 research experiment. The interface and HTTP API live in companion repositories. [Frontend](https://github.com/qubi-protocol/frontend) · [Backend](https://github.com/qubi-protocol/backend) · [Protocol](https://github.com/qubi-protocol/protocol)

## Try the local workflow

Use Node.js 26 or newer. The archived tests ran on Node.js 26.3.0. The SDK uses Node's built-in ML-KEM-768 and ML-DSA-65 implementations and has no runtime dependencies. [Node.js cryptography API](https://nodejs.org/api/crypto.html) · [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) · [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)

```sh
npm test
npm run demo
npm run qubi -- --help
```

`npm test` runs 24 conformance and symbolic checks, including known-answer AES Key Wrap and ML-KEM vectors and malformed or substituted batch cases. `npm run test:json --silent` emits newline-delimited test events. `npm run demo` generates temporary keys in memory, issues and seals two synthetic files, audits the batch, and checks each authorized recovery against the original bytes.

```mermaid
flowchart LR
  Owner[Owner] -->|Signs inventory and each file policy| Sender[Sender]
  Sender -->|Seals exact file bytes and intended recovery entries| Batch[Canonical encrypted batch]
  Batch --> Auditor[Local auditor]
  Owner -->|Independent verification key, scope, epoch and inventory digest| Auditor
  Witnesses[Controlled recipient witness keys] --> Auditor
  Auditor -->|Accepted batch digest through a trusted channel| Recipient[Recipient]
  Batch --> Recipient
  Recipient -->|Own key and authenticated open| File[Original file bytes]
```

## SDK

The ESM package is `@qubi-protocol/sdk`. Use `npm install @qubi-protocol/sdk` once the package version is available on the registry. From a clone, the same API is available from `./sdk/index.mjs`. [npm profile](https://www.npmjs.com/~qubi-protocol) · [GitHub release](https://github.com/qubi-protocol/protocol/releases/tag/v0.1.0)

```sh
npm install https://github.com/qubi-protocol/protocol/releases/download/v0.1.0/qubi-protocol-sdk-0.1.0.tgz
npx qubi --help
```

```js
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
const recovered = openBatchItem({ batch, trust, expectedDigest, itemId: 'report-01', privateKey: recipient.privateKey });
assert.deepEqual(recovered, items[0].plaintext);
```

The example holds every role in one process. In a separated workflow, the auditor and recipient independently pin the owner's verification key, batch ID, epoch and inventory digest. The recipient obtains the accepted batch digest through a trusted application channel. Hashing a delivered file identifies its bytes. It supplies no evidence that an auditor accepted them.

| SDK entry point | Result |
| --- | --- |
| `keygen(role)` | Node `{ publicKey, privateKey }` key objects. `authority` uses ML-DSA-65 and `recipient` uses ML-KEM-768. |
| `issueInventory({ id, epoch, signingKey, items })` | Signed inventory plus private witness data for the approved contents and recipient lists. |
| `sealBatch({ inventory, trust, items })` | One encrypted envelope per approved item. `encodeBatch` produces the canonical delivery bytes. |
| `auditBatch({ batch, inventory, trust, expectedDigest, recipientPrivateKeys })` | Coverage, recovery and plaintext checks using controlled private keys. On success returns `itemCount` and item counts and lengths. |
| `openBatchItem({ batch, trust, expectedDigest, itemId, privateKey })` | Authenticated plaintext `Buffer` for the requested item and one recipient. |

The SDK also exports the inventory and batch codecs, digest helpers, envelope functions and package `version`. The [batch v1 specification](docs/PROTOCOL.md) defines the exact encodings and verifier checks.

## CLI

Invoke the executable as `qubi` from an installed package or `npm run qubi -- <command>` from this repository. Per-command file paths inside a JSON configuration resolve relative to that configuration file. Paths on the command line resolve from the current working directory. The CLI creates outputs exclusively and writes private keys, inventories and opened plaintext with file mode `0600` where supported.

| Command | Purpose |
| --- | --- |
| `keygen <authority\|recipient> <prefix>` | Create a public SPKI PEM and a private PKCS#8 PEM. |
| `issue <config.json> <inventory.qinv>` | Sign the inventory and print its digest. Keep the resulting inventory private. |
| `seal <config.json> <batch.qubi>` | Write the encrypted batch and print the digest to use when auditing it. |
| `audit-local <config.json>` | Check the batch against the private inventory using controlled recipient witness keys. |
| `open <config.json> <output>` | Open one item using the recipient key and independently accepted batch digest. |

See the [complete CLI walkthrough](docs/CLI.md) for each configuration field and a file-by-file run.

## V14 research evidence

V14 is a **one-file, one-recipient research control**, rated **8.5/10** in mentor review. Its receipt format and verifier are distinct from batch v1. The archived synthetic sample uses a two-slot recipient enrollment. Two genuine receipts accept the same primary delivery and reject the other valid slot. Each uses 2,130,095 guest cycles and a 3,051,165-byte proof on the same pinned RISC Zero guest image. The specialized and generic algorithms reduce to the same emitted schedule, so the paired runs give no evidence of an original performance advantage.

```sh
npm run replay:v14
```

Replay needs native Rust and Cargo in addition to Node. It authenticates the synthetic enrollment and approval, reconstructs the journal from the literal public bytes, and verifies each archived receipt. The repository ships the public fixture, receipts and ELF. See the [V14 replay record](research/v14/README.md) for exact pins, artifact hashes and reproduced compiler counts.

Exact-output adaptive quantum soundness for this concrete verifier remains open. Adaptive quantum zero knowledge also remains open. Composite proofs expose execution shape independently of the journal. The receipt checks and conditional ML-KEM model do not establish either security property. See the [security and research scope](SECURITY.md).

V15 is a proposed research milestone. Its gate is an argument for exact-output quantum soundness and transcript privacy under declared leakage for the same verifier. It also needs a measurable advantage over a matched alternative before claiming a new algorithm. V15 results are pending.
