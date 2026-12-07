# @qubi-protocol/sdk

**Node.js SDK and `qubi` CLI for owner-approved, post-quantum encrypted file delivery.**

An owner approves the exact files and who can recover each one. The sender encrypts each file once and adds a recovery entry for each approved recipient. An auditor checks the complete delivery using private witnesses. Each recipient can then open their own entry using their key and the accepted batch digest.

This is a **research alpha** for evaluation with synthetic data. The packaged audit runs locally using recipient private keys. The public zero-knowledge proof experiment can be replayed separately from the source repository. [Live demo](https://qubi-frontend-six.vercel.app/demo/) · [Developer guide](https://qubi-frontend-six.vercel.app/developers/) · [Source](https://github.com/qubi-protocol/protocol)

## Install

Use Node.js 26 or newer. The package is ESM, has zero npm runtime dependencies, and includes the `qubi` executable. [Node.js cryptography API](https://nodejs.org/api/crypto.html)

```sh
npm install --save-exact @qubi-protocol/sdk@0.1.1
npx qubi --help
npx qubi demo
```

The demo generates temporary keys in memory, seals two synthetic files, audits their recovery entries, and checks that each authorized open recovers the original bytes. Use `npm exec --package @qubi-protocol/sdk@0.1.1 -- qubi demo` to run it without adding the SDK to your project.

## Seal, audit, and recover a file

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
const recovered = openBatchItem({
  batch, trust, expectedDigest, itemId: 'report-01', privateKey: recipient.privateKey,
});
assert.deepEqual(recovered, items[0].plaintext);
```

The example holds all roles in one process. In a separated workflow, the auditor and recipient independently authenticate the owner's verification key, batch ID, epoch, and inventory digest. The recipient gets the exact accepted batch digest through a trusted application channel after the audit succeeds.

## SDK API

| SDK entry point | Result |
| --- | --- |
| `keygen(role)` | Node `{ publicKey, privateKey }` key objects. `authority` uses ML-DSA-65 and `recipient` uses ML-KEM-768. |
| `issueInventory({ id, epoch, signingKey, items })` | Signed inventory plus private witness data for the approved contents and recipient lists. |
| `sealBatch({ inventory, trust, items })` | One encrypted envelope per approved item. `encodeBatch` produces the canonical delivery bytes. |
| `encodeBatch` / `decodeBatch` | Convert an encrypted batch to and from its canonical wire bytes. |
| `inventoryDigest` / `batchDigest` | Compute the inventory and delivery digests used as trust pins. |
| `auditBatch({ batch, inventory, trust, expectedDigest, recipientPrivateKeys })` | Coverage, recovery and plaintext checks using controlled private keys. On success returns `itemCount` and item counts and lengths. |
| `openBatchItem({ batch, trust, expectedDigest, itemId, privateKey })` | Authenticated plaintext `Buffer` for the requested item and one recipient. |

The SDK also exports inventory codecs, single-envelope functions, and `version`. The batch v1 specification covers exact encodings, transcript framing, and acceptance rules. [Batch v1 specification](https://github.com/qubi-protocol/protocol/blob/v0.1.1/docs/PROTOCOL.md)

## CLI

Use `npx qubi <command>` after installing locally, `qubi <command>` when the executable is on your `PATH`, or `npm run qubi -- <command>` from a source checkout.

| Command | Purpose |
| --- | --- |
| `demo` | Run an in-memory synthetic delivery end to end. |
| `keygen <authority\|recipient> <prefix>` | Create a public SPKI PEM and a private PKCS#8 PEM. |
| `issue <config.json> <inventory.qinv>` | Sign the inventory and print its digest. Keep the resulting inventory private. |
| `seal <config.json> <batch.qubi>` | Write the encrypted batch and print the digest to use when auditing it. |
| `audit-local <config.json>` | Check the batch against the private inventory using controlled recipient witness keys. |
| `open <config.json> <output>` | Open one item using the recipient key and independently accepted batch digest. |

Paths inside a JSON configuration resolve relative to that configuration file. Paths on the command line resolve from the working directory. The CLI creates outputs exclusively and uses file mode `0600` for private keys, inventories, and recovered plaintext where supported. [Full CLI walkthrough](https://github.com/qubi-protocol/protocol/blob/v0.1.1/docs/CLI.md)

## Format and integration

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

The application supplies trusted key distribution, audit decisions, and revocation and freshness policy. Batch v1 exposes item identifiers, recipient fingerprints, and sizes. A later compromise of an addressed recipient's static key can expose previously captured deliveries. [Security scope](https://github.com/qubi-protocol/protocol/blob/v0.1.1/SECURITY.md) · [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) · [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)

## V14 research evidence

The V14 public replay verifies two saved receipts for one encrypted byte and one recipient. Both receipts verify against the exact primary delivery and fail against the other valid delivery. Each uses 2,130,095 guest cycles and 3,051,165 receipt bytes. Both compiler arms emitted the same pinned RISC Zero guest. The exact verifier's quantum soundness and proof-transcript privacy remain open. [Live receipt checks](https://qubi-frontend-six.vercel.app/demo/#evidence) · [V14 artifacts and replay](https://github.com/qubi-protocol/protocol/tree/v0.1.1/research/v14)

## Source checks

From a source checkout, `npm test` runs 24 conformance and symbolic checks, including cryptographic vectors and malformed or substituted deliveries. `npm run test:json --silent` emits newline-delimited test events. The native V14 replay also requires Rust and Cargo.

```sh
npm test
npm run demo
npm run replay:v14
```
