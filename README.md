# qubi — post-quantum zero-knowledge proof protocol

**Post-quantum encrypted delivery, owner-approved recovery, and public commitments to exact deliveries.**

[Plain English](#plain-english) · [Technical design](#technical-design) · [Advanced architecture](#advanced-architecture) · [Run the checks](#run-the-checks)

[Batch v1 specification](docs/PROTOCOL.md) · [Solana Devnet program](https://solscan.io/account/8Ycr8zFYo8EK3McFW5erzBkSJWGpXgpF54s6WKB6FoEL?cluster=devnet) · [V14 proof replay](research/v14/README.md)

## Plain English

An owner approves the exact files and the people allowed to open each one. qubi locks each file once and gives every approved recipient their own way to unlock it. The sender can keep using the same storage or transfer service. Someone who copies the delivery sees encrypted files and some routing information. The keys for opening files use a post-quantum standard designed for that long-term threat.

For example, a company can approve three reports for two departments. A full audit checks that all three reports arrived, that their contents match what the owner approved, and that each report reaches the right department. The company can also post a checkpoint on Solana so an auditor can match the delivery to a public record without putting the reports on-chain.

```mermaid
---
config:
  sequence:
    width: 68
    actorMargin: 12
    height: 40
    diagramMarginX: 6
    messageMargin: 20
    actorFontSize: 14
    messageFontSize: 14
    mirrorActors: true
---
sequenceDiagram
    participant O as Owner
    participant S as Sender
    participant R as Recipient
    O->>S: Approve files
    S->>S: Seal the batch
    S->>R: Encrypted delivery
    R->>R: Open file
```

Batch v1's full audit uses private witness keys. The public proof research asks how much an auditor can verify with public evidence alone. V14 replays that experiment for one encrypted byte and one recipient. [Security and research scope](SECURITY.md)

## Technical design

### Batch v1 delivery

The owner signs an inventory commitment and one recipient policy per item. The sender opens those commitments before sealing. It checks full item coverage, the plaintext digest for each item, and each exact authorized roster. One random 256-bit file key encrypts the body. Each recipient receives a distinct ML-KEM capsule and a wrap of that same file key.

| Function | Algorithm | Binding |
| --- | --- | --- |
| Owner approval | ML-DSA-65 | Canonical inventory and policy payloads, scoped to the batch, item, and epoch |
| Recipient key establishment | ML-KEM-768 | One encapsulation and shared secret per recovery slot |
| Wrapping-key derivation | HKDF-SHA-384 | Artifact ID as salt, with the policy digest, slot index, and capsule digest in the context |
| File-key wrap | AES-256-KW | The common 32-byte file key, wrapped separately for each approved recipient |
| Body encryption | AES-256-GCM | The encrypted bytes and a tag authenticating the hash of the exact envelope header |
| Commitments and wire digests | SHA3-384 | Domain-separated preimages and canonical UTF-8 array encodings |

```mermaid
---
config:
  sequence:
    width: 68
    actorMargin: 12
    height: 40
    diagramMarginX: 6
    messageMargin: 20
    actorFontSize: 14
    messageFontSize: 14
    mirrorActors: true
---
sequenceDiagram
    participant O as Owner
    participant S as Sender
    participant A as Auditor
    participant R as Recipient
    O->>S: Signed<br/>approval
    S->>S: Match files<br/>and roster
    S->>S: Seal files<br/>and slots
    S->>A: Sealed<br/>batch
    A->>A: Audit batch
    A-->>R: Accepted<br/>digest
    S->>R: Sealed batch
    R->>R: Open file
```

The wire decoder rejects noncanonical encodings, unknown versions, and other suites. The audit requires a bijection between approved inventory rows and delivered items. It unwraps every required entry, checks that the keys agree, authenticates the encrypted body, and compares the opened bytes with the approved digest. A recipient verifies the accepted batch digest and opens its own slot. [Wire format and acceptance rules](docs/PROTOCOL.md)

### Solana Devnet registry

An authority can create a registry, register a numbered version manifest, and append an opaque delivery commitment. Each account has a deterministic Solana program-derived address. Version records pin the wire spec and verifier by digest. Checkpoints inherit the registry scope and name a registered version. The program checks the signer, derived addresses, and account ownership before creating a record.

| Devnet record | Verified account |
| --- | --- |
| Executable program | [`8Ycr8zFYo8EK3McFW5erzBkSJWGpXgpF54s6WKB6FoEL`](https://solscan.io/account/8Ycr8zFYo8EK3McFW5erzBkSJWGpXgpF54s6WKB6FoEL?cluster=devnet) |
| Publisher registry | [`G9boKM1yCwAnRW8e4hvDaTjufkfGWaW4oAXUG4Wn9MBD`](https://solscan.io/account/G9boKM1yCwAnRW8e4hvDaTjufkfGWaW4oAXUG4Wn9MBD?cluster=devnet) |
| Batch v1 manifest | [`7Ta93st1sjbCbCCtDGF9E1j225N1nuJ3CojKtXSTusmz`](https://solscan.io/account/7Ta93st1sjbCbCCtDGF9E1j225N1nuJ3CojKtXSTusmz?cluster=devnet) |
| Synthetic delivery checkpoint | [`AEG69UgeHx9DFDpyfLmBcKfdHjgmnDoXRQ7VcbA8Uech`](https://solscan.io/account/AEG69UgeHx9DFDpyfLmBcKfdHjgmnDoXRQ7VcbA8Uech?cluster=devnet) |

The finalized executable at slot `530454164` matched the locally tested 70,576-byte SBPFv3 build byte for byte. [Deployment record](docs/deployments/devnet.json) · [Deployment transaction](https://solscan.io/tx/yf6mPf2YczxYyCfKmBx6SuVQH7BhGFDemWHxKeSPp8aP6Skx6wynhcPS8E2s2Dgj4RNxpfZbAMu8tDKJS7wU5iV?cluster=devnet)

## Advanced architecture

Eight sequence diagrams trace the authenticated bytes from owner approval to recovery, finalized registry publication, and public proof replay. Read from top to bottom. Arrows between roles show handoffs. Arrows that return to the same lifeline show local checks and computations.

[Approval](#authorize-the-exact-batch) · [Sealing](#seal-the-approved-bytes) · [Witness audit](#audit-completeness-and-recovery) · [Recipient recovery](#open-one-approved-file) · [Registry writes](#registry-state-machine-and-replay-boundaries) · [Anchored audit](#trust-paths-from-ledger-and-delivery-to-decision) · [Public statement](#public-proof-research) · [Receipt replay](#verify-the-archived-v14-receipts)

### Authorize the exact batch

The application authenticates the owner, batch ID, epoch, and inventory digest through a trusted channel. The owner signs both the inventory commitment and the individual recipient policies. Policy openings use a fresh 32-byte salt and commit to sorted recipient fingerprints in the allowlist domain. The separate inventory salt binds ordered item IDs, plaintext hashes, and policy hashes. Each policy signature binds the suite, batch and item scope, epoch, and allowlist commitment. [Canonical encodings and commitments](docs/PROTOCOL.md#commitments-and-digests)

```mermaid
---
config:
  sequence:
    width: 88
    actorMargin: 22
    height: 40
    diagramMarginX: 6
    messageMargin: 20
    actorFontSize: 14
    messageFontSize: 14
    mirrorActors: true
---
sequenceDiagram
    participant O as Owner
    participant S as Sender
    O->>O: Check IDs and epoch
    O->>O: Reject duplicate items<br/>and invalid rosters
    O->>O: Hash exact plaintext
    O->>O: Sort item IDs<br/>in ASCII order
    O->>O: SHA3-384 fingerprint<br/>of each SPKI-DER key
    O->>O: Salt and commit<br/>to sorted fingerprints
    O->>O: Sign each item's<br/>scoped policy
    O->>O: Commit to ID and<br/>content and policy hashes
    O->>O: Sign inventory<br/>with ML-DSA-65
    O->>S: Private inventory
    S->>S: Match owner key<br/>and inventory pins
```

### Seal the approved bytes

```mermaid
---
config:
  sequence:
    width: 88
    actorMargin: 22
    height: 40
    diagramMarginX: 6
    messageMargin: 20
    actorFontSize: 14
    messageFontSize: 14
    mirrorActors: true
---
sequenceDiagram
    participant S as Sender
    participant C as Crypto
    S->>S: Verify openings<br/>and exact coverage
    S->>S: Sample file key<br/>and artifact ID
    S->>C: Encapsulate per slot
    C-->>S: 32-byte secret<br/>1,088-byte capsule
    S->>C: Derive slot wrap key
    C-->>S: HKDF output
    S->>C: Wrap common file key
    C-->>S: 40-byte AES-KW wrap
    S->>S: Encode header with<br/>ordered slot entries
    S->>C: Seal body with<br/>header hash as AAD
    C-->>S: Nonce, body, tag
    S->>S: Encode signed batch
    S->>S: Hash exact wire bytes
```

The cryptographic calls in this sequence run locally inside the sender. Each file uses a fresh 32-byte key and 32-byte artifact ID. Each slot derives a 32-byte wrap key. The canonical header binds the suite, artifact ID, policy digest, and ordered fingerprints, capsules, and wraps. The body stores a 12-byte nonce, ciphertext, and 16-byte AES-GCM tag.

```text
wrapKey_i = HKDF-SHA384(ss_i, salt = artifactId, length = 32,
  info = "qubi/wrap/v1\0" || policyDigest || u32be(i) || SHA3-384(capsule_i))
```

### Audit completeness and recovery

```mermaid
---
config:
  sequence:
    width: 88
    actorMargin: 22
    height: 40
    diagramMarginX: 6
    messageMargin: 20
    actorFontSize: 14
    messageFontSize: 14
    mirrorActors: true
---
sequenceDiagram
    participant T as Application
    participant A as Auditor
    T->>A: Batch and pins
    T->>A: Private witnesses
    A->>A: Enforce canonical<br/>wire encoding
    A->>A: Validate owner,<br/>inventory and scope
    A->>A: Match pinned digest
    A->>A: Open inventory<br/>and match all items
    A->>A: Match signed policies<br/>and exact rosters
    A->>A: Decapsulate each slot<br/>with its witness key
    A->>A: Derive wrap keys<br/>and unwrap slots
    A->>A: Require one file key<br/>across all slots
    A->>A: Authenticate the body<br/>against header hash
    A->>A: Match plaintext hash
    A-->>T: Counts and lengths
```

For every approved item, the auditor checks this relation across the exact roster, header, and body.

```text
AES-256-KW.Unwrap(wrapKey_i, wrappedFileKey_i) = K_file   for every approved slot i
P = AES-256-GCM.Open(K_file, nonce, ciphertext, tag, aad = SHA3-384(canonicalHeader))
SHA3-384(P) = plaintextDigest in the authenticated inventory opening
```

The private inventory opening and recipient witnesses stay inside the controlled audit environment. On success, the application can pass the accepted batch digest to an intended recipient over a trusted channel.

### Open one approved file

The recipient starts with its own ML-KEM-768 private key and an independently accepted batch digest. The sender supplies the sealed batch. The accepted digest comes from the audit authority or a trusted equivalent decision. [Recovery and acceptance rules](docs/PROTOCOL.md#acceptance-conditions)

```mermaid
---
config:
  sequence:
    width: 88
    actorMargin: 22
    height: 40
    diagramMarginX: 6
    messageMargin: 20
    actorFontSize: 14
    messageFontSize: 14
    mirrorActors: true
---
sequenceDiagram
    participant A as Application
    participant R as Recipient
    A->>R: Accepted digest
    A->>R: Encrypted batch
    R->>R: Verify owner and<br/>inventory scope
    R->>R: Match batch digest
    R->>R: Find item and verify<br/>its signed policy
    R->>R: Fingerprint own key<br/>to find the slot
    R->>R: Decapsulate capsule
    R->>R: Derive slot wrap key
    R->>R: Authenticate and<br/>unwrap file key
    R->>R: Verify GCM tag<br/>with header hash
    R->>R: Release plaintext
```

The accepted digest binds the recipient to the prior full audit. Opening one slot establishes recovery for that recipient. Batch v1 exposes item IDs, sizes, and recipient fingerprints. A later compromise of an addressed static recipient key can expose its captured deliveries. [Security scope](SECURITY.md)

### Registry state machine and replay boundaries

Every registry write goes through the pinned program and requires the publishing authority to sign. Each record occupies its own account. Version and checkpoint writes use nonzero versions. Each 32-byte digest or ID field must be nonzero. A checkpoint ID is unique across versions in the same registry. The optional Solana checkpoint lets an auditor check that the publisher recorded a commitment. [Instruction tags, seeds, and exact account layouts](docs/ARCHITECTURE-SOLANA.md#contract-interface)

```mermaid
---
config:
  sequence:
    width: 88
    actorMargin: 22
    height: 40
    diagramMarginX: 6
    messageMargin: 20
    actorFontSize: 14
    messageFontSize: 14
    mirrorActors: true
---
sequenceDiagram
    participant P as Publisher
    participant G as Registry
    P->>G: Signed init, tag 00
    G->>G: Check system payer<br/>and authority PDA
    G-->>P: Registry created
    P->>G: Register version, tag 01
    G->>G: Check nonzero version<br/>and 32-byte fields
    G->>G: Derive version PDA<br/>with u32 LE version
    G-->>P: Manifest recorded
    P->>G: Signed append, tag 02
    G->>G: Check registry,<br/>authority and version
    G->>G: Derive checkpoint PDA<br/>from registry and ID
    G->>G: Require unused record<br/>and fund rent
    G-->>P: Checkpoint recorded
```

### Trust paths from ledger and delivery to decision

Authenticate the chain and publisher independently of the owner and verifier. The auditor joins the finalized registry records to the exact encrypted batch using an authenticated commitment opening, then runs the applicable off-chain verification. [Finalized Devnet deployment](docs/deployments/devnet.json)

```mermaid
---
config:
  sequence:
    width: 88
    actorMargin: 22
    height: 40
    diagramMarginX: 6
    messageMargin: 20
    actorFontSize: 14
    messageFontSize: 14
    mirrorActors: true
---
sequenceDiagram
    participant A as Auditor
    participant D as Devnet RPC
    A->>D: Read genesis
    D-->>A: Genesis hash
    A->>A: Match chain pin
    A->>D: Read finalized program
    D-->>A: Program and ProgramData
    A->>A: Match loader and<br/>upgrade authority
    A->>A: Hash exact executable
    A->>A: Derive canonical PDAs
    A->>D: Read finalized records
    D-->>A: Registry records
    A->>A: Check owners, tags<br/>and 40/108/108 bytes
    A->>A: Match registry,<br/>authority and record IDs
    A->>A: Match SHA-256 of<br/>spec and manifest
    A->>A: Open checkpoint<br/>against delivery bytes
    A->>A: Verify owner approval<br/>and run pinned audit
```

`batchDigest = SHA3-384("qubi/batch-artifact/v1\0" || canonicalBatch)` binds the exact encrypted batch. The checkpoint commitment is an application-defined 32-byte value recomputed over the delivery with its opening. The registered version's two 32-byte identifiers use SHA-256 over the exact pinned wire specification and verifier manifest. A chain record establishes ledger inclusion. Batch approval and recoverability are verified separately. [Anchored delivery verification](docs/ARCHITECTURE-SOLANA.md#auditing-an-anchored-delivery)

### Public proof research

V14 is an off-chain experiment for one encrypted byte and one recipient. The trust setting below is specific to the archived fixtures. The registry publishes commitments independently.

```mermaid
---
config:
  sequence:
    width: 88
    actorMargin: 22
    height: 40
    diagramMarginX: 6
    messageMargin: 20
    actorFontSize: 14
    messageFontSize: 14
    mirrorActors: true
---
sequenceDiagram
    participant H as Audit host
    participant N as Native verifier
    H->>H: Load public fixture
    H->>H: Check fields and<br/>exact byte lengths
    H->>H: Match key pins
    H->>N: Raw ML-KEM key
    N->>N: Hash key and<br/>expand matrix
    N-->>H: 3,488-byte prep
    H->>H: Match prep, matrix<br/>pins and slot index
    H->>H: Verify ML-DSA<br/>enrollment and approval
    H->>H: Frame approval, capsule,<br/>wrap, body and prep
    H->>H: Build 6,539-byte journal
```

The fixture supplies trust pins for this synthetic replay. The TypeScript host checks the raw ML-KEM-768 key against its pin and calls the native Rust verifier to recompute public preprocessing. The preprocessing is `SHA3-256(ek)` followed by the expanded transposed ML-KEM matrix packed at 12 bits per coefficient. The host verifies the ML-DSA-65 enrollment and approval signatures. It frames the approval payload with its nested enrollment, capsule, wrap, body, and preprocessing in the archive’s literal `qubi/v13/` namespace. [Replay source](research/v14/replay/replay.ts) · [Public fixtures and inputs](research/v14/README.md#reproduce-the-public-checks)

### Verify the archived V14 receipts

```mermaid
---
config:
  sequence:
    width: 88
    actorMargin: 22
    height: 40
    diagramMarginX: 6
    messageMargin: 20
    actorFontSize: 14
    messageFontSize: 14
    mirrorActors: true
---
sequenceDiagram
    participant H as Audit host
    participant N as Native verifier
    H->>N: Request profile
    N->>N: Derive image ID<br/>from ELF and V1 kernel
    N-->>H: Verifier identity
    H->>H: Match pinned profile<br/>and receipt image
    H->>N: Receipt + primary journal
    N->>N: Decode receipt and<br/>match literal journal
    N->>N: Check composite pins<br/>with dev mode disabled
    N->>N: Verify RISC Zero<br/>guest claim
    N-->>H: Primary accepted
    H->>H: Authenticate alternate<br/>and rebuild journal
    H->>N: Same receipt + alternate
    N->>N: Detect journal mismatch
    N-->>H: Alternate rejected
```

The generic and grouped receipts use the same guest image and each verifies for the exact primary delivery. The wrapper authenticates the alternate’s public record and then rejects each archived receipt at the native journal-byte comparison. Both receipts share one witness and publish shape metadata such as section indices, padded trace exponents, assumption receipt shape, and serialized size. Exact quantum soundness still needs a proof-transcript argument for segment continuation, the Keccak assumption, and exact journal binding. Adaptive quantum zero knowledge still needs a simulator for the actual transcript and declared leakage. [Native verifier source](research/v14/replay/src/main.rs) · [Security scope](SECURITY.md#v14-replay)

Each run recorded `2,130,095` guest cycles and a `3,051,165`-byte receipt. Replay evidence covers these exact archived public inputs. The recovery model has a separate ML-KEM failure term for honest key generation and a fixed independent set of eligible inputs. The modeled `2^-132.81` for one plan with `2^32` slots bounds that term alone. [Model and assumptions](SECURITY.md#v14-replay)

## Repository layout

| Path | Responsibility |
| --- | --- |
| [`programs/qubi-registry/`](programs/qubi-registry/) | Rust program, state encodings, PDA checks, and system-program calls |
| [`packages/registry/`](packages/registry/) | Private TypeScript workspace for the registry account and instruction ABI |
| [`scripts/`](scripts/) | Devnet registry operator and disposable local validator runner |
| [`tests/`](tests/) | ABI vectors and regression checks for instruction and record validation |
| [`docs/`](docs/) | Canonical wire rules, registry architecture, operator guide, and on-chain deployment pins |
| [`research/v14/`](research/v14/) | Archived receipts, exact public inputs, and pinned replay tooling |

## Run the checks

Use Node.js 26 for the TypeScript tools and Cargo for the Rust workspace. Use Agave's `cargo-build-sbf` with platform-tools v1.54 to reproduce the deployed SBPFv3 artifact. The localnet runner uses a disposable validator.

```sh
npm ci
npm run typecheck
npm test
cargo test --workspace --locked
CARGO_TARGET_SBPFV3_SOLANA_SOLANA_RUSTFLAGS='--remap-path-prefix=programs/qubi-registry=' \
  cargo build-sbf --workspace --tools-version v1.54 --arch v3 -- --locked
npm run test:localnet -- target/deploy/qubi_registry.so
npm run replay:v14
```

[Registry operator guide](docs/REGISTRY-OPERATOR.md) · [Localnet results](docs/verification/localnet.json) · [Binary build and verification](docs/ARCHITECTURE-SOLANA.md#build-and-verify) · [Replay prerequisites](research/v14/README.md#reproduce-the-public-checks)
