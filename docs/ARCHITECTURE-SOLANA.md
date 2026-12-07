# qubi on Solana Devnet

qubi can record a public fingerprint of a private delivery. The Rust registry lets an authority register a protocol version and add a checkpoint under that version. An auditor can check when the checkpoint reached the ledger and compare it with a commitment opened by the application.

The files, recipient list, keys, and zero-knowledge proof stay off-chain. Encryption and owner approval work without Solana. The registry checks who may publish a record and whether it names a registered version. Recovery and proof verification are checks the auditor runs separately.

```mermaid
flowchart LR
    Owner[Owner signs the file inventory] --> Seal[Sender seals approved files]
    Seal --> Delivery[Encrypted delivery in existing storage]
    Delivery --> Recover[Recipient authenticates and opens one file]
    Delivery --> Audit[Auditor runs the pinned off-chain checks]
    Seal --> Commit[Application commits to the exact delivery]
    Commit --> Registry[Authorized publisher appends a Devnet checkpoint]
    Registry --> Audit
```

The layout follows Veyro's separation of on-chain programs and application clients. This repository defines the batch v1 wire format and maintains the Rust registry and its TypeScript operator. The delivery SDK and CLI implement batch v1 in their own repository. [Batch v1 wire specification](./PROTOCOL.md) · [Rust registry](../programs/qubi-registry/) · [Registry operator](../scripts/solana/) · [SDK and CLI source](https://github.com/qubi-protocol/sdk) · [Veyro protocol repository](https://github.com/veyro-real/veyro-protocol)

## Contract interface

Program ID `8Ycr8zFYo8EK3McFW5erzBkSJWGpXgpF54s6WKB6FoEL`. The deployment target is Solana Devnet with SBPFv3. This program ID is pinned in source. [Devnet program account](https://solscan.io/account/8Ycr8zFYo8EK3McFW5erzBkSJWGpXgpF54s6WKB6FoEL?cluster=devnet) · [SBPFv3 activation](https://github.com/anza-xyz/agave/wiki/Feature-Gate-Tracker-Schedule)

The initial deployment finalized at slot `530454164`. A finalized program dump matched the tested executable byte for byte. The registry, manifest, and checkpoint were then read back as finalized records through the TypeScript operator. [Deployment transaction](https://solscan.io/tx/yf6mPf2YczxYyCfKmBx6SuVQH7BhGFDemWHxKeSPp8aP6Skx6wynhcPS8E2s2Dgj4RNxpfZbAMu8tDKJS7wU5iV?cluster=devnet)

| Devnet record | Account |
| --- | --- |
| Registry | [`G9boKM1yCwAnRW8e4hvDaTjufkfGWaW4oAXUG4Wn9MBD`](https://solscan.io/account/G9boKM1yCwAnRW8e4hvDaTjufkfGWaW4oAXUG4Wn9MBD?cluster=devnet) |
| Batch v1 manifest | [`7Ta93st1sjbCbCCtDGF9E1j225N1nuJ3CojKtXSTusmz`](https://solscan.io/account/7Ta93st1sjbCbCCtDGF9E1j225N1nuJ3CojKtXSTusmz?cluster=devnet) |
| Synthetic checkpoint | [`AEG69UgeHx9DFDpyfLmBcKfdHjgmnDoXRQ7VcbA8Uech`](https://solscan.io/account/AEG69UgeHx9DFDpyfLmBcKfdHjgmnDoXRQ7VcbA8Uech?cluster=devnet) |

The deployer wallet `5ccERZFwC4CAqd2WAZUTiYLEjGvn5ApwuKYcFsPdzAfm` is the current upgrade and registry authority. The synthetic checkpoint carries an opaque commitment generated after the published SDK sealed, audited, and recovered a one-file test delivery locally.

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

The batch v1 verifier manifest identifies the published `@qubi-protocol/sdk@0.1.2` local audit, which uses private witness keys. For this manifest, `wireSpecDigest` is SHA-256 of the exact wire specification bytes at the commit named in `wireSpecification.url`. The `verifierId` is SHA-256 of the exact manifest file bytes. [Batch v1 verifier manifest](./solana/batch-v1-verifier.json) · [Pinned wire specification](https://github.com/qubi-protocol/protocol/blob/8d22b48962ff0fec45da857053deb7fbf7d97d11/docs/PROTOCOL.md)

## Build and verify

From the repository root, build and test the exact source using the Cargo lockfile. Compare the resulting `.so` against a finalized Devnet program dump.

```sh
cargo test --manifest-path programs/qubi-registry/Cargo.toml --locked
cargo build-sbf --manifest-path programs/qubi-registry/Cargo.toml --tools-version v1.54 --arch v3 -- --locked
node programs/qubi-registry/tests/sbf.ts programs/qubi-registry/target/deploy/qubi_registry.so
```

The local replay loads the executable into a disposable validator. It checks exact record bytes, pre-funded addresses, duplicate records, invalid versions, and authority checks. The [initial registry source revision](https://github.com/qubi-protocol/protocol/commit/4038d30) builds a 70,576-byte ELF with SHA-256 `c4c0e630c31a05e5bfad8ab2843743660b670030d0e179a01ed781163d381357` using Agave's `cargo-build-sbf` 4.1.0 and platform-tools v1.54.

The TypeScript [registry operator](../scripts/solana/) derives canonical accounts, encodes instructions, and checks ownership and contents when reading records. It ships separately from the npm encryption SDK. With Node 26, read the public Devnet registry for a pinned authority from the repository root.

```sh
npm ci --prefix scripts/solana
npm --prefix scripts/solana run --silent registry -- query registry \
  --cluster devnet --authority 5ccERZFwC4CAqd2WAZUTiYLEjGvn5ApwuKYcFsPdzAfm
```

Use `--help` for version and checkpoint reads and for writing records. Writes default to an unsigned instruction. An authorized operator can supply a local signer file with `--submit --keypair <path>` to send a transaction. The operator checks the Devnet genesis hash before sending or reading public state.

The Devnet program uses the upgradeable loader. Pin the deployed executable hash and review the current upgrade authority before trusting the program. Program rules can change under that authority. Solana's wallet and consensus signatures are part of the separate chain trust model. Use qubi's ML-DSA owner approval and batch digest checks independently. [Solana program deployment](https://solana.com/developers/docs/core/programs/program-deployment) · [Solana post-quantum roadmap](https://solana.com/news/solana-is-going-post-quantum)

## Zero-knowledge receipts

The V14 research replay verifies an off-chain proof for one encrypted byte and one recipient. It binds the proof to the exact archived delivery and rejects a receipt checked against a second delivery. The receipt's exact quantum soundness and transcript privacy remain open. The Devnet registry records commitments and version IDs. An on-chain proof verifier would require a subsequent construction with its own review and tests. [V14 replay](../research/v14/README.md) · [Security scope](../SECURITY.md)
