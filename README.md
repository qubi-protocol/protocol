# qubi protocol

qubi batch v1 specifies encrypted file delivery with owner approval and recipient recovery. This repository maintains the canonical wire specification, the Rust registry deployed on Solana Devnet, the TypeScript registry operator, and the V14 proof research. The project is a research alpha.

| Component | Scope |
| --- | --- |
| [Batch v1 wire specification](docs/PROTOCOL.md) | Canonical bytes, trust inputs, cryptographic transcripts, and delivery acceptance rules. |
| [Solana registry and architecture](docs/ARCHITECTURE-SOLANA.md) | Binary registry interface, Devnet deployment and records, and checkpoint verification. [Rust program](programs/qubi-registry/) |
| [Registry operator](scripts/solana/README.md) | TypeScript instructions, account derivation, and public registry reads. |
| [V14 proof research](research/v14/README.md) | Public replay of two archived receipts for one exact synthetic delivery. |

The TypeScript delivery implementation, Node.js SDK, and `qubi` CLI live in the SDK repository. Application developers can install the published npm package and use the examples in that repository. Wire versions and npm package releases are versioned independently. [SDK and CLI source](https://github.com/qubi-protocol/sdk) · [Published SDK](https://www.npmjs.com/package/@qubi-protocol/sdk)

The user interface and API are maintained separately. [Frontend](https://github.com/qubi-protocol/frontend) · [Next.js API](https://github.com/qubi-protocol/backend)

## Solana Devnet

The registry allows an authorized publisher to register protocol versions and append opaque commitments to deliveries. Files, private inventories, keys, and proof verification stay off-chain. A finalized record establishes ledger inclusion. Auditors use the exact delivery, authenticated owner approval, and off-chain verification to check acceptance and recovery. [Registry architecture and operating instructions](docs/ARCHITECTURE-SOLANA.md)

The program ID is `8Ycr8zFYo8EK3McFW5erzBkSJWGpXgpF54s6WKB6FoEL`. The initial deployment finalized at slot `530454164`. [Devnet program account](https://solscan.io/account/8Ycr8zFYo8EK3McFW5erzBkSJWGpXgpF54s6WKB6FoEL?cluster=devnet) · [Deployment transaction](https://solscan.io/tx/yf6mPf2YczxYyCfKmBx6SuVQH7BhGFDemWHxKeSPp8aP6Skx6wynhcPS8E2s2Dgj4RNxpfZbAMu8tDKJS7wU5iV?cluster=devnet)

The registered batch v1 manifest identifies the wire specification by its exact bytes at a pinned commit and identifies the published SDK local audit at `@qubi-protocol/sdk@0.1.2`. The local audit uses private witness keys. Use the pinned copy to verify the registered digest. [Verifier manifest](docs/solana/batch-v1-verifier.json) · [Pinned wire specification](https://github.com/qubi-protocol/protocol/blob/8d22b48962ff0fec45da857053deb7fbf7d97d11/docs/PROTOCOL.md)

## V14 research replay

V14 produced two receipts for one encrypted byte and one recipient. Both receipts use the same guest image and verify against the exact primary delivery. The verifier rejects both against the alternate valid delivery. Both compiler arms recorded 2,130,095 guest cycles and a 3,051,165-byte receipt. Quantum soundness and transcript privacy for the exact verifier remain open. [Artifacts and replay instructions](research/v14/README.md) · [Security scope](SECURITY.md)

## Local checks

Run the Rust registry tests from the repository root. The architecture guide includes the SBF build and local executable replay. [Registry build and verification](docs/ARCHITECTURE-SOLANA.md#build-and-verify)

```sh
cargo test --manifest-path programs/qubi-registry/Cargo.toml --locked
```

Install the operator's dependencies and run its tests with Node.js 26.

```sh
npm ci --prefix scripts/solana
npm --prefix scripts/solana test
```

Use Node.js 26 and native Rust and Cargo for the public V14 replay. The repository's root npm tooling typechecks the research scripts and runs the archived verifier. [Replay prerequisites](research/v14/README.md#reproduce-the-public-checks)

```sh
npm ci
npm run typecheck
npm run replay:v14
```
