# qubi on Solana Devnet

The qubi registry lets an authorized publisher register a wire version and append a public commitment to an exact private delivery. An auditor can verify the finalized checkpoint and compare it with a commitment opened by the application.

The registry authenticates its publishing authority and checks that each checkpoint names a registered version. Delivery files, recipient lists, keys, owner approval, and proof verification stay off-chain. The delivery owner and registry publisher serve independent roles. [Batch v1 wire specification](./PROTOCOL.md)

```mermaid
---
config:
  themeCSS: 'path.messageLine0, path.messageLine1 { visibility: hidden; }'
---
sequenceDiagram
    participant P as Publisher
    participant D as Solana Devnet
    participant A as Auditor
    participant E as Delivery application
    P->>D: Initialize the registry with a signed transaction
    P->>D: Register spec digest and verifier ID
    P->>D: Append a versioned commitment
    D->>D: Check signer, PDAs, owners, and version
    A->>D: Read finalized chain and registry state
    D-->>A: Genesis, ProgramData, and registry records
    A->>A: Match executable, authority, and record pins
    A->>E: Request exact delivery and opening
    E-->>A: Encrypted bytes and private opening
    A->>A: Match the commitment and audit the delivery off-chain
```

The Rust program defines the account and instruction formats. The TypeScript registry package derives addresses, encodes instructions, and decodes records for the operator. Tests check the TypeScript ABI. A disposable validator checks the compiled Rust program. [Rust program](../programs/qubi-registry/) · [TypeScript registry package](../packages/registry/) · [Operator](../scripts/registry.ts) · [Operator tests](../tests/registry.test.ts) · [Local validator replay](../scripts/test-localnet.ts)

## Devnet deployment

The initial SBPFv3 deployment finalized at slot `530454164`. A finalized program dump matched the tested executable byte for byte. The deployment metadata records the cluster genesis, program and ProgramData addresses, executable hash, authorities, and finalized registry records. [Deployment metadata](deployments/devnet.json) · [SBPFv3 activation](https://github.com/anza-xyz/agave/wiki/Feature-Gate-Tracker-Schedule)

| Devnet record | Account | Transaction |
| --- | --- | --- |
| Program | [`8Ycr8zFYo8EK3McFW5erzBkSJWGpXgpF54s6WKB6FoEL`](https://solscan.io/account/8Ycr8zFYo8EK3McFW5erzBkSJWGpXgpF54s6WKB6FoEL?cluster=devnet) | [Deploy](https://solscan.io/tx/yf6mPf2YczxYyCfKmBx6SuVQH7BhGFDemWHxKeSPp8aP6Skx6wynhcPS8E2s2Dgj4RNxpfZbAMu8tDKJS7wU5iV?cluster=devnet) |
| ProgramData | [`6yUq9snXwQgE19XP63pXSgWrx6M8Tfb6C9vqtxCxAovB`](https://solscan.io/account/6yUq9snXwQgE19XP63pXSgWrx6M8Tfb6C9vqtxCxAovB?cluster=devnet) | |
| Registry | [`G9boKM1yCwAnRW8e4hvDaTjufkfGWaW4oAXUG4Wn9MBD`](https://solscan.io/account/G9boKM1yCwAnRW8e4hvDaTjufkfGWaW4oAXUG4Wn9MBD?cluster=devnet) | [Initialize](https://solscan.io/tx/2HfnPBgF7BUGjsfegzanwuQa9o2RQKZbAsr9WLaK6mnfUedwudBS5J4FTqcoq1QhJNA1Wsqt3qWX5umaJyshBUVN?cluster=devnet) |
| Batch v1 version account | [`7Ta93st1sjbCbCCtDGF9E1j225N1nuJ3CojKtXSTusmz`](https://solscan.io/account/7Ta93st1sjbCbCCtDGF9E1j225N1nuJ3CojKtXSTusmz?cluster=devnet) | [Register v1](https://solscan.io/tx/3ngWfYAHBNjmkZj3qV73oij452jVwKYrNo1MSTuikv4dGWaiZV5o759d1f17NNk8zSEMD2UUkgZ5V4uQMGnv73xk?cluster=devnet) |
| Synthetic checkpoint | [`AEG69UgeHx9DFDpyfLmBcKfdHjgmnDoXRQ7VcbA8Uech`](https://solscan.io/account/AEG69UgeHx9DFDpyfLmBcKfdHjgmnDoXRQ7VcbA8Uech?cluster=devnet) | [Append checkpoint](https://solscan.io/tx/5nS48QxcYakn7oJrjssdC2gknzFM15MVs1ffb2ZRA1SvNgjSQnqF6kHMxH5zeM6tuTncQKxzHoYcKyd4Vyzu838x?cluster=devnet) |

The recorded upgrade and registry authority is `5ccERZFwC4CAqd2WAZUTiYLEjGvn5ApwuKYcFsPdzAfm`. The program uses the upgradeable loader. Check the deployed executable hash and current upgrade authority against independently trusted values before relying on the registry. The synthetic checkpoint commits to a one-file delivery that passed a local audit and recovery check. [Solana program deployment](https://solana.com/developers/docs/core/programs/program-deployment)

## Contract interface

| Instruction | Exact instruction bytes | Accounts in order |
| --- | --- | --- |
| Initialize | `00` | Authority (`SW`), registry (`W`), system program (`R`) |
| Register version | `01 \| u32le(version) \| wireSpecDigest[32] \| verifierId[32]` | Authority (`SW`), registry (`R`), version (`W`), system program (`R`) |
| Append checkpoint | `02 \| u32le(version) \| recordId[32] \| commitment[32]` | Authority (`SW`), registry (`R`), version (`R`), checkpoint (`W`), system program (`R`) |

`SW` is writable signer, `W` is writable, and `R` is read-only. The authority is a funded system account and pays record rent. Version zero and all-zero 32-byte fields are invalid. Instruction tags and seeds are literal bytes. An existing program-owned record cannot be overwritten. A checkpoint is unique by record ID within one registry, across all versions.

| Record | PDA seeds in order | Exact account bytes |
| --- | --- | --- |
| Registry | `registry`, authority public key | `QUBIREG1 \| authority[32]` (40 bytes) |
| Version | `version`, registry public key, `u32le(version)` | `QUBIVER1 \| registry[32] \| u32le(version) \| wireSpecDigest[32] \| verifierId[32]` (108 bytes) |
| Checkpoint | `checkpoint`, registry public key, `recordId[32]` | `QUBICPT1 \| registry[32] \| u32le(version) \| recordId[32] \| commitment[32]` (108 bytes) |

The program verifies the canonical PDA, account owner, registry authority, and exact version account before an append. It funds newly allocated accounts to the rent-exempt minimum. A pre-funded, empty system-owned PDA can still initialize. The contract exposes creation instructions only. Changing publishers requires clients to pin a different authority and registry.

## Auditing an anchored delivery

1. Pin the chain, program ID, publisher authority, and accepted version manifest independently. Derive all addresses from those pins. Read the account with finalized commitment and check its owner, exact length, discriminator, and fields.
2. Authenticate the spec and verifier manifest by hashing their exact published bytes using the manifest's hash definition. The registry stores their 32-byte identifiers and treats the values as opaque.
3. Ask the application for the delivery and its private commitment opening. Recompute the commitment over the exact delivery with the approved framing and compare it with the checkpoint. Use a fresh private random opening to protect low-entropy metadata, and use unrelated random checkpoint IDs. Never publish the opening or use an email, file name, or predictable counter as a checkpoint ID.
4. Authenticate the owner's approval and run the pinned off-chain verifier. Ledger inclusion tells the auditor that the publisher registered a commitment. Correct recovery and private-file claims depend on the separate delivery verifier.

Signers, instruction timing, record sizes, version identifiers, and opaque checkpoint IDs are public. An observer can correlate activity using this information. Dataset completeness, checkpoint selection, and freshness are rules for the application.

The registered batch v1 verifier manifest pins the published `@qubi-protocol/sdk@0.1.2` `auditBatch` entry point and package integrity. This local audit uses private witness keys. For this manifest, `wireSpecDigest` is SHA-256 of the exact wire specification bytes at the commit named in `wireSpecification.url`. The `verifierId` is SHA-256 of the exact manifest file bytes. [Batch v1 verifier manifest](./solana/batch-v1-verifier.json) · [Pinned wire specification](https://github.com/qubi-protocol/protocol/blob/8d22b48962ff0fec45da857053deb7fbf7d97d11/docs/PROTOCOL.md)

## Build and verify

From the repository root, build and test the registry with the Cargo workspace lockfile and Node.js 26 or newer. The local validator replay also needs the Solana CLI and `solana-test-validator` on your `PATH`.

```sh
cargo test -p qubi-registry --locked
CARGO_TARGET_SBPFV3_SOLANA_SOLANA_RUSTFLAGS='--remap-path-prefix=programs/qubi-registry=' \
  cargo build-sbf --workspace --tools-version v1.54 --arch v3 -- --locked
npm ci
npm test
npm run test:localnet -- target/deploy/qubi_registry.so
```

The local replay checks exact record bytes, pre-funded addresses, duplicate records, invalid versions, and authority checks. It simulates transactions with test identities on the disposable validator. The original source revision built a 70,576-byte ELF with Agave `cargo-build-sbf` 4.1.0 and platform-tools v1.54. The compiler flag above normalizes paths embedded in diagnostics so the workspace build matches the deployment hash. [Localnet results](verification/localnet.json) · [Initial registry source](https://github.com/qubi-protocol/protocol/commit/4038d30d5c611e87ff920e528fd901544c00fba3) · [Deployment metadata](deployments/devnet.json)

Inspect the current ProgramData and upgrade authority, then compare the executable hash from a finalized Devnet dump against `program.executable.sha256` in the deployment metadata.

```sh
solana --url devnet --commitment finalized program show \
  8Ycr8zFYo8EK3McFW5erzBkSJWGpXgpF54s6WKB6FoEL
solana --url devnet --commitment finalized program dump \
  8Ycr8zFYo8EK3McFW5erzBkSJWGpXgpF54s6WKB6FoEL devnet-qubi_registry.so
shasum -a 256 devnet-qubi_registry.so
```

Read the finalized registry for the pinned authority using the operator from the repository root. The operator checks the RPC genesis hash before accessing Devnet. [Registry operator guide](REGISTRY-OPERATOR.md)

```sh
npm run --silent registry -- query registry \
  --cluster devnet --authority 5ccERZFwC4CAqd2WAZUTiYLEjGvn5ApwuKYcFsPdzAfm
```

Use `--help` for version and checkpoint queries and for writing records. Writes default to printing an unsigned instruction. An authorized operator can supply a local signer file with `--submit --keypair <path>` to send a transaction.

Solana's wallet and consensus signatures are part of the chain trust model. Authenticate qubi's ML-DSA owner approval and accepted batch digest independently. [Solana post-quantum roadmap](https://solana.com/news/solana-is-going-post-quantum)

## Zero-knowledge receipts

The V14 research replay verifies an off-chain proof for one encrypted byte and one recipient. It binds the proof to the exact archived delivery and rejects a receipt checked against a second delivery. The receipt's exact quantum soundness and transcript privacy remain open. The Devnet registry records commitments and version IDs. An on-chain proof verifier would require a subsequent construction with its own review and tests. [V14 replay](../research/v14/README.md) · [Security scope](../SECURITY.md)
