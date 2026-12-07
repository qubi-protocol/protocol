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
  themeCSS: 'path.messageLine0, path.messageLine1 { visibility: hidden; }'
---
sequenceDiagram
    participant O as Owner
    participant S as Sender
    participant T as Existing storage
    participant R as Recipient
    O->>S: Approve the files and who may open each one
    S->>S: Encrypt the files and prepare recipient recovery
    S->>T: Send the encrypted delivery
    R->>T: Request the delivery
    T-->>R: Return the encrypted delivery
    R->>R: Open the approved file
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
  themeCSS: 'path.messageLine0, path.messageLine1 { visibility: hidden; }'
---
sequenceDiagram
    participant O as Owner
    participant S as Sender
    participant A as Witness auditor
    participant R as Recipient
    O->>S: Signed inventory, signed policies, and openings
    S->>S: Match plaintext digests and exact recovery rosters
    S->>S: Encapsulate per slot, wrap one file key, seal authenticated body
    S->>A: Exact encrypted batch
    A->>A: Check trust pins, coverage, signatures, wraps, and each recovered plaintext
    A->>R: Authenticated acceptance of the exact batch digest
    S->>R: Exact encrypted batch
    R->>R: Check pins, decapsulate, unwrap, and authenticate body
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

Eight sequence diagrams trace the authenticated bytes from owner approval to recovery, finalized registry publication, and public proof replay. Arrows trace handoffs between named roles. Returns to the same lifeline show local checks and computations.

[Approval](#authorize-the-exact-batch) · [Sealing](#seal-the-approved-bytes) · [Witness audit](#audit-completeness-and-recovery) · [Recipient recovery](#open-one-approved-file) · [Registry writes](#registry-state-machine-and-replay-boundaries) · [Anchored audit](#trust-paths-from-ledger-and-delivery-to-decision) · [Public statement](#public-proof-research) · [Receipt replay](#verify-the-archived-v14-receipts)

### Authorize the exact batch

The application authenticates the owner, batch ID, epoch, and inventory digest through a trusted channel. The owner signs both the inventory commitment and the individual recipient policies. Policy openings use a fresh 32-byte salt and commit to sorted recipient fingerprints in the allowlist domain. The separate inventory salt binds ordered item IDs, plaintext hashes, and policy hashes. Each policy signature binds the suite, batch and item scope, epoch, and allowlist commitment. [Canonical encodings and commitments](docs/PROTOCOL.md#commitments-and-digests)

```mermaid
---
config:
  themeCSS: 'path.messageLine0, path.messageLine1 { visibility: hidden; }'
---
sequenceDiagram
    participant O as Owner
    participant T as Trusted application
    participant S as Sender
    O->>O: Validate batch ID, epoch, unique item IDs, and recipient lists
    O->>O: Hash exact plaintext and sort item IDs in ascending ASCII
    O->>O: Fingerprint recipient keys using SHA3-384 over SPKI-DER
    O->>O: Salt and commit to sorted recipient fingerprints
    O->>O: Sign each scoped recipient policy with ML-DSA-65
    O->>O: Commit to ordered item IDs, plaintext hashes, and policy hashes
    O->>O: Sign the canonical batch inventory
    O->>T: Provide the signed inventory and its scope
    T-->>S: Authenticate the owner key, batch scope, and inventory digest
    O->>S: Provide the private inventory and commitment openings
    S->>S: Verify signatures and openings against the trusted pins
```

### Seal the approved bytes

```mermaid
---
config:
  themeCSS: 'path.messageLine0, path.messageLine1 { visibility: hidden; }'
---
sequenceDiagram
    participant S as Sender
    participant C as Local crypto runtime
    participant T as Delivery transport
    S->>S: Match exact items, plaintext hashes, and approved rosters
    S->>S: Sample a fresh file key and artifact ID for each item
    S->>C: Encapsulate to the ML-KEM-768 key for each approved slot
    C-->>S: Return a 32-byte shared secret and 1,088-byte capsule
    S->>C: Derive a slot wrap key with context-bound HKDF-SHA384
    C-->>S: Return the 32-byte wrap key for the slot
    S->>C: Wrap the same file key for every approved slot
    C-->>S: Return a 40-byte AES-256-KW wrap
    S->>S: Encode the exact header and ordered slot entries
    S->>C: Seal the body with AES-256-GCM and authenticate the header hash
    C-->>S: Return nonce, ciphertext, and authentication tag
    S->>S: Encode the signed batch and hash its canonical bytes
    S->>T: Send the canonical encrypted batch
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
  themeCSS: 'path.messageLine0, path.messageLine1 { visibility: hidden; }'
---
sequenceDiagram
    participant T as Trusted application
    participant A as Witness auditor
    participant C as Local crypto runtime
    T->>A: Provide the exact batch, trust pins, and expected digest
    T->>A: Provide the private inventory and recipient witness keys
    A->>A: Enforce the canonical wire version and permitted suite
    A->>A: Check owner signature, batch scope, and inventory digest
    A->>A: Recompute the batch digest and compare it with the pin
    A->>A: Open the inventory and require exactly one match per approved item
    A->>A: Check each signed policy and its complete recovery roster
    A->>C: Decapsulate every slot with its matching private witness
    C-->>A: Return recovered shared secrets for the required slots
    A->>C: Derive the slot wrap keys and unwrap the file key from each slot
    C-->>A: Return recovered file keys
    A->>A: Require the same file key across every slot of the item
    A->>C: Authenticate and open the body against the exact header hash
    C-->>A: Return authenticated plaintext
    A->>A: Match the recovered plaintext hash against the signed approval
    A-->>T: Return audited item counts and plaintext lengths
```

For every approved item, the auditor checks this relation across the exact roster, header, and body.

```text
AES-256-KW.Unwrap(wrapKey_i, wrappedFileKey_i) = K_file   for every approved slot i
P = AES-256-GCM.Open(K_file, nonce, ciphertext, tag, aad = SHA3-384(canonicalHeader))
SHA3-384(P) = plaintextDigest in the authenticated inventory opening
```

The witness auditor runs its cryptographic calls locally. The private inventory opening and recipient witnesses stay inside the controlled audit environment. On success, the application can pass the accepted batch digest to an intended recipient over a trusted channel.

### Open one approved file

The recipient starts with its own ML-KEM-768 private key and an independently accepted batch digest. The sender supplies the sealed batch. The accepted digest comes from the audit authority or a trusted equivalent decision. [Recovery and acceptance rules](docs/PROTOCOL.md#acceptance-conditions)

```mermaid
---
config:
  themeCSS: 'path.messageLine0, path.messageLine1 { visibility: hidden; }'
---
sequenceDiagram
    participant A as Audit authority
    participant T as Delivery transport
    participant R as Recipient
    A-->>R: Provide the independently accepted digest
    R->>T: Request the exact encrypted batch
    T-->>R: Return canonical encrypted delivery bytes
    R->>R: Verify the signed inventory against owner and scope pins
    R->>R: Recompute the batch digest and match the accepted value
    R->>R: Select the requested item and authenticate its scoped policy
    R->>R: Derive the recipient key fingerprint and find its slot
    R->>R: Decapsulate that slot's actual ML-KEM capsule
    R->>R: Derive the wrap key with the policy, slot index, and capsule hash
    R->>R: Authenticate and unwrap the file key with AES-256-KW
    R->>R: Verify the AES-GCM tag against the exact header hash
    R->>R: Release plaintext after authentication succeeds
```

The accepted digest binds the recipient to the prior full audit. Opening one slot establishes recovery for that recipient. Batch v1 exposes item IDs, sizes, and recipient fingerprints. A later compromise of an addressed static recipient key can expose its captured deliveries. [Security scope](SECURITY.md)

### Registry state machine and replay boundaries

Every registry write goes through the pinned program and requires the publishing authority to sign. Each record occupies its own account. Version and checkpoint writes use nonzero versions. Each 32-byte digest or ID field must be nonzero. A checkpoint ID is unique across versions in the same registry. The optional Solana checkpoint lets an auditor check that the publisher recorded a commitment. [Instruction tags, seeds, and exact account layouts](docs/ARCHITECTURE-SOLANA.md#contract-interface)

```mermaid
---
config:
  themeCSS: 'path.messageLine0, path.messageLine1 { visibility: hidden; }'
---
sequenceDiagram
    participant P as Publisher
    participant G as Rust registry
    participant Y as Solana system program
    P->>G: Sign the initialize instruction with tag 00
    G->>G: Check the system payer and derive the authority's registry PDA
    G->>Y: Fund and allocate the registry account
    G-->>P: Registry created
    P->>G: Sign the version registration with tag 01
    G->>G: Check nonzero version, spec digest, and verifier identifier
    G->>G: Derive the version PDA using the registry and u32 LE version
    G->>Y: Allocate the separate version record
    G-->>P: Manifest recorded
    P->>G: Sign the checkpoint append with tag 02
    G->>G: Check the registry authority and exact registered version
    G->>G: Derive the checkpoint PDA from the registry and record ID
    G->>G: Require an unused checkpoint ID across versions
    G->>Y: Fund and allocate the checkpoint account
    G-->>P: Checkpoint recorded
```

### Trust paths from ledger and delivery to decision

Authenticate the chain and publisher independently of the owner and verifier. The auditor joins the finalized registry records to the exact encrypted batch using an authenticated commitment opening, then runs the applicable off-chain verification. [Finalized Devnet deployment](docs/deployments/devnet.json)

```mermaid
---
config:
  themeCSS: 'path.messageLine0, path.messageLine1 { visibility: hidden; }'
---
sequenceDiagram
    participant A as Auditor
    participant D as Devnet RPC
    participant T as Trusted application
    A->>D: Read the Devnet genesis hash
    D-->>A: Return observed chain identity
    A->>A: Match the independently authenticated genesis pin
    A->>D: Read finalized program and ProgramData accounts
    D-->>A: Return the loader, upgrade authority, and executable
    A->>A: Verify the program, loader, authority, and executable SHA-256
    A->>A: Derive canonical registry, version, and checkpoint PDAs
    A->>D: Read finalized accounts at the derived addresses
    D-->>A: Return the registry, version, and checkpoint records
    A->>A: Verify owners, discriminators, and 40/108/108-byte layouts
    A->>A: Match registry authority, parent registry, version, and record ID
    A->>A: Hash exact wire specification and verifier manifest bytes
    T->>A: Provide the exact delivery and private checkpoint opening
    A->>A: Recompute the commitment and match the finalized checkpoint
    A->>A: Verify owner approval and run the pinned off-chain audit
```

`batchDigest = SHA3-384("qubi/batch-artifact/v1\0" || canonicalBatch)` binds the exact encrypted batch. The checkpoint commitment is an application-defined 32-byte value recomputed over the delivery with its opening. The registered version's two 32-byte identifiers use SHA-256 over the exact pinned wire specification and verifier manifest. A chain record establishes ledger inclusion. Batch approval and recoverability are verified separately. [Anchored delivery verification](docs/ARCHITECTURE-SOLANA.md#auditing-an-anchored-delivery)

### Public proof research

V14 is an off-chain experiment for one encrypted byte and one recipient. The trust setting below is specific to the archived fixtures. The registry publishes commitments independently.

```mermaid
---
config:
  themeCSS: 'path.messageLine0, path.messageLine1 { visibility: hidden; }'
---
sequenceDiagram
    participant F as Public fixture archive
    participant H as TypeScript audit host
    participant N as Native Rust verifier
    H->>F: Load the archived public fixture and trust pins
    F-->>H: Return enrollment, approvals, and exact delivery fields
    H->>H: Decode exact wire fields and check public key pins
    H->>N: Request preprocessing for the raw ML-KEM key
    N->>N: Hash the public key and expand and pack its matrix
    N-->>H: Return exactly 3,488 bytes of public preprocessing
    H->>H: Compare the preprocessing, matrix pins, and slot index
    H->>H: Verify ML-DSA-65 enrollment and owner approval signatures
    H->>H: Frame approval payload, capsule, wrap, body, and preprocessing
    H->>H: Reconstruct the exact 6,539-byte journal
```

The fixture supplies trust pins for this synthetic replay. The TypeScript host checks the raw ML-KEM-768 key against its pin and calls the native Rust verifier to recompute public preprocessing. The preprocessing is `SHA3-256(ek)` followed by the expanded transposed ML-KEM matrix packed at 12 bits per coefficient. The host verifies the ML-DSA-65 enrollment and approval signatures. It frames the approval payload with its nested enrollment, capsule, wrap, body, and preprocessing in the archive’s literal `qubi/v13/` namespace. [Replay source](research/v14/replay/replay.ts) · [Public fixtures and inputs](research/v14/README.md#reproduce-the-public-checks)

### Verify the archived V14 receipts

```mermaid
---
config:
  themeCSS: 'path.messageLine0, path.messageLine1 { visibility: hidden; }'
---
sequenceDiagram
    participant F as Public receipt archive
    participant H as TypeScript audit host
    participant N as Native Rust verifier
    H->>N: Request the pinned verifier profile
    N->>N: Derive the guest image ID from the ELF and V1 kernel
    N-->>H: Return the guest identity and composite parameters
    F-->>H: Provide the generic and grouped archived receipts
    H->>H: Match the profile and both receipt image IDs against pins
    H->>N: Verify the archived receipt against the exact primary journal
    N->>N: Decode receipt and compare exact journal bytes
    N->>N: Enforce composite pins with developer mode disabled
    N->>N: Verify the RISC Zero claim for the pinned guest image
    N-->>H: Accept the exact primary delivery
    H->>H: Authenticate the alternate delivery and rebuild its journal
    H->>N: Check the same receipt against the valid alternate journal
    N->>N: Detect literal journal mismatch before proof verification
    N-->>H: Reject the alternate delivery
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
