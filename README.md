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
    width: 76
    actorMargin: 16
    height: 42
    diagramMarginX: 8
    noteFontSize: 14
    messageFontSize: 14
    mirrorActors: false
---
sequenceDiagram
    participant O as Owner
    participant S as Sender
    participant R as Recipient
    O->>S: Signed approval
    Note over S,R: Seal approved files<br/>Use existing transport
    S->>R: Encrypted files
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
    width: 76
    actorMargin: 16
    height: 42
    diagramMarginX: 8
    noteFontSize: 14
    messageFontSize: 14
    mirrorActors: false
---
sequenceDiagram
    participant S as Sender
    participant A as Auditor
    participant R as Recipient
    Note over S,A: Verify approval<br/>and seal batch
    S->>A: Sealed batch
    Note over S,A: Check roster, wraps,<br/>and exact plaintext
    A-->>R: Batch digest
    S->>R: Sealed batch
    Note over A,R: Match batch digest<br/>Open approved slot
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

Eight sequence diagrams trace the authenticated bytes from owner approval to recovery, finalized registry publication, and public proof replay. Each boxed checkpoint names a field, invariant, or verification step. Read each sequence down the page.

[Approval](#authorize-the-exact-batch) · [Sealing](#seal-the-approved-bytes) · [Witness audit](#audit-completeness-and-recovery) · [Recipient recovery](#open-one-approved-file) · [Registry writes](#registry-state-machine-and-replay-boundaries) · [Anchored audit](#trust-paths-from-ledger-and-delivery-to-decision) · [Public statement](#public-proof-research) · [Receipt replay](#verify-the-archived-v14-receipts)

### Authorize the exact batch

The application authenticates the owner, batch ID, epoch, and inventory digest through a trusted channel. The owner signs both the inventory commitment and the individual recipient policies. Openings supply the ingredients needed to verify each commitment. [Canonical encodings and commitments](docs/PROTOCOL.md#commitments-and-digests)

```mermaid
---
config:
  sequence:
    width: 104
    actorMargin: 24
    diagramMarginX: 8
    height: 38
    noteMargin: 8
    messageMargin: 18
    noteFontSize: 14
    messageFontSize: 14
    mirrorActors: false
---
sequenceDiagram
    participant O as Owner
    participant S as Sender
    Note over O,S: Use the canonical batch<br/>v1 spec<br/>and a trusted ML-DSA-65<br/>owner key
    Note over O,S: Validate batch ID and<br/>epoch<br/>Reject duplicate item<br/>IDs and<br/>empty or duplicate<br/>recipient keys
    Note over O,S: Hash exact plaintext<br/>with SHA3-384<br/>Order item IDs in<br/>ascending ASCII
    Note over O,S: Fingerprint each ML-KEM<br/>key<br/>SHA3-384 over SPKI-DER<br/>bytes
    Note over O,S: Commit to sorted<br/>fingerprints<br/>Use a fresh 32-byte<br/>policy salt<br/>and the allowlist domain
    Note over O,S: Sign each canonical<br/>policy<br/>Bind the suite, batch<br/>and item scope,<br/>epoch and allowlist<br/>commitment
    Note over O,S: Commit to ordered item<br/>records<br/>Item ID, plaintext hash,<br/>policy hash<br/>Use a separate 32-byte<br/>inventory salt
    Note over O,S: Sign the canonical<br/>inventory<br/>Bind batch ID, epoch and<br/>commitment
    O->>S: Private inventory
    Note over O,S: Authenticate the<br/>inventory hash<br/>and pin the owner, batch<br/>ID and epoch<br/>through the application<br/>trust channel
```

### Seal the approved bytes

```mermaid
---
config:
  sequence:
    width: 104
    actorMargin: 24
    diagramMarginX: 8
    height: 38
    noteMargin: 8
    messageMargin: 18
    noteFontSize: 14
    messageFontSize: 14
    mirrorActors: false
---
sequenceDiagram
    participant S as Sender
    participant C as Local crypto
    Note over S,C: Verify approval and its<br/>opening<br/>Match the full item set,<br/>content<br/>hashes and exact<br/>recipient lists
    Note over S,C: For each item, sample a<br/>32-byte<br/>file key and 32-byte<br/>artifact ID
    loop Each approved slot
        S->>C: Encapsulate public key
        C-->>S: Secret and capsule
        Note over S,C: ML-KEM-768 provides a<br/>32-byte<br/>shared secret and<br/>1088-byte capsule
        Note over S,C: HKDF-SHA384 derives 32<br/>bytes<br/>from that secret and<br/>artifact ID salt
        Note over S,C: HKDF info binds the wrap<br/>domain,<br/>policy hash, big-endian<br/>slot index<br/>and SHA3-384 of the<br/>capsule
        Note over S,C: AES-256-KW wraps the<br/>same file key<br/>for each slot in a<br/>40-byte wrap
    end
    Note over S,C: Header binds suite,<br/>artifact ID,<br/>policy hash and ordered<br/>entries<br/>Each entry has ID,<br/>capsule and wrap
    S->>C: Seal file with header hash
    C-->>S: Authenticated body
    Note over S,C: AES-256-GCM uses<br/>SHA3-384 of<br/>the exact header as<br/>associated data<br/>Body is 12-byte nonce,<br/>ciphertext, tag
    Note over S,C: Encode signed inventory<br/>and sealed<br/>items as one canonical<br/>batch<br/>Hash domain plus exact<br/>batch bytes
```

The slot index is encoded as a four-byte unsigned big-endian integer. The AES-GCM authentication tag is 16 bytes. Per-slot derivation binds a wrap to one canonical header slot and its capsule.

```text
wrapKey_i = HKDF-SHA384(ss_i, salt = artifactId, length = 32,
  info = "qubi/wrap/v1\0" || policyDigest || u32be(i) || SHA3-384(capsule_i))
```

### Audit completeness and recovery

```mermaid
---
config:
  sequence:
    width: 104
    actorMargin: 24
    diagramMarginX: 8
    height: 38
    noteMargin: 8
    messageMargin: 18
    noteFontSize: 14
    messageFontSize: 14
    mirrorActors: false
---
sequenceDiagram
    participant T as Application
    participant A as Local auditor
    T->>A: Batch and pins
    Note over T,A: Decode canonical batch<br/>bytes<br/>Reject unsupported wire<br/>versions<br/>and noncanonical<br/>encodings
    Note over T,A: Verify the inventory<br/>signature<br/>against the pinned owner<br/>key<br/>Check batch ID, epoch<br/>and inventory hash
    Note over T,A: Recompute the exact<br/>batch digest<br/>Compare to the<br/>independent expected pin
    Note over T,A: Open the private<br/>inventory commitment<br/>Require one delivered<br/>item for each<br/>approved ID and no extra<br/>items
    Note over T,A: Verify each signed item<br/>policy<br/>Check the fixed suite<br/>and full roster<br/>Reject duplicate or<br/>unauthorized slots
    loop Every recovery entry
        Note over T,A: Require the matching<br/>private witness<br/>Decapsulate and derive<br/>the slot key<br/>Unwrap the file key with<br/>AES-256-KW
        Note over T,A: Require every recovered<br/>file key<br/>to equal the first one<br/>for this item
    end
    Note over T,A: Open the body with its<br/>common key<br/>Verify GCM tag against<br/>exact header hash
    Note over T,A: Hash the recovered<br/>plaintext<br/>Require the approved<br/>content hash
    A-->>T: Item counts and lengths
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
    width: 104
    actorMargin: 24
    diagramMarginX: 8
    height: 38
    noteMargin: 8
    messageMargin: 18
    noteFontSize: 14
    messageFontSize: 14
    mirrorActors: false
---
sequenceDiagram
    participant A as Application
    participant R as Recipient
    A->>R: Trusted audit decision
    Note over A,R: Pin the accepted batch<br/>digest<br/>through the trust<br/>channel
    A->>R: Encrypted batch
    Note over A,R: Verify the signed<br/>inventory<br/>against owner and scope<br/>pins
    Note over A,R: Hash canonical batch<br/>bytes<br/>and match the accepted<br/>digest
    Note over A,R: Select the requested<br/>item<br/>and verify its signed<br/>policy<br/>for the pinned batch and<br/>epoch
    Note over A,R: Derive the key<br/>fingerprint<br/>and locate its recovery<br/>slot
    Note over A,R: Decapsulate the slot's<br/>capsule<br/>and derive its wrap key
    Note over A,R: Authenticate and unwrap<br/>the file key with<br/>AES-256-KW
    Note over A,R: Check the AES-GCM tag<br/>against the header hash<br/>before returning<br/>plaintext
```

The accepted digest binds the recipient to the prior full audit. Opening one slot establishes recovery for that recipient. Batch v1 exposes item IDs, sizes, and recipient fingerprints. A later compromise of an addressed static recipient key can expose its captured deliveries. [Security scope](SECURITY.md)

### Registry state machine and replay boundaries

Every registry write goes through the pinned program and requires the publishing authority to sign. Each record occupies its own account. The optional Solana checkpoint lets an auditor check that the publisher recorded a commitment. [Instruction tags, seeds, and exact account layouts](docs/ARCHITECTURE-SOLANA.md#contract-interface)

```mermaid
---
config:
  sequence:
    width: 104
    actorMargin: 24
    diagramMarginX: 8
    height: 38
    noteMargin: 8
    messageMargin: 18
    noteFontSize: 14
    messageFontSize: 14
    mirrorActors: false
---
sequenceDiagram
    participant P as Publisher
    participant R as Registry
    P->>R: Initialize registry
    Note over P,R: Tag 00, exactly 1 byte<br/>Writable system payer<br/>signs
    Note over P,R: Canonical registry PDA<br/>Seeds registry +<br/>authority
    R-->>P: Registry created
    P->>R: Register wire version
    Note over P,R: Tag 01, nonzero u32 LE<br/>version<br/>Two nonzero 32-byte<br/>fields
    Note over P,R: Seeds version + registry<br/>+ u32 LE<br/>Store spec hash and<br/>verifier ID
    R-->>P: Version recorded
    P->>R: Append checkpoint
    Note over P,R: Tag 02, u32 LE version<br/>Nonzero 32-byte ID and<br/>commitment
    Note over P,R: Check registry PDA and<br/>signer<br/>Require exact registered<br/>version
    Note over P,R: Seeds checkpoint +<br/>registry + ID<br/>ID unique across<br/>versions
    Note over P,R: Target empty and<br/>system-owned<br/>Top up pre-funded PDA<br/>rent
    R-->>P: Checkpoint recorded
    Note over P,R: Create-only under pinned<br/>code<br/>Devnet program is<br/>upgradeable
```

### Trust paths from ledger and delivery to decision

Authenticate the chain and publisher independently of the owner and verifier. The auditor joins the finalized registry records to the exact encrypted batch using an authenticated commitment opening, then runs the applicable off-chain verification. [Finalized Devnet deployment](docs/deployments/devnet.json)

```mermaid
---
config:
  sequence:
    width: 104
    actorMargin: 24
    diagramMarginX: 8
    height: 38
    noteMargin: 8
    messageMargin: 18
    noteFontSize: 14
    messageFontSize: 14
    mirrorActors: false
---
sequenceDiagram
    participant A as Auditor
    participant D as Devnet RPC
    A->>D: Request genesis hash
    D-->>A: Return chain identity
    Note over A,D: Match pinned Devnet<br/>genesis<br/>RPC provides the chain<br/>view
    A->>D: Read program state
    D-->>A: Return finalized state
    Note over A,D: Match program, loader,<br/>ProgramData and upgrade<br/>key
    Note over A,D: Hash exact executable<br/>bytes<br/>Compare with pinned<br/>SHA-256
    Note over A,D: Derive registry, version<br/>and<br/>checkpoint PDAs from<br/>trusted pins
    A->>D: Read canonical PDAs
    D-->>A: Return finalized records
    Note over A,D: Verify owner and data<br/>layout<br/>40 / 108 / 108 bytes and<br/>tags
    Note over A,D: Match authority,<br/>registry,<br/>version and checkpoint<br/>ID
    Note over A,D: Hash exact spec and<br/>manifest<br/>Match both version<br/>digests
    Note over A,D: Match commitment<br/>off-chain<br/>Use exact bytes and<br/>private opening
    Note over A,D: Check ML-DSA owner<br/>approval<br/>Run pinned off-chain<br/>verifier
```

`batchDigest = SHA3-384("qubi/batch-artifact/v1\0" || canonicalBatch)` binds the exact encrypted batch. The checkpoint commitment is an application-defined 32-byte value recomputed over the delivery with its opening. The registered version's two 32-byte identifiers use SHA-256 over the exact pinned wire specification and verifier manifest. A chain record establishes ledger inclusion. Batch approval and recoverability are verified separately. [Anchored delivery verification](docs/ARCHITECTURE-SOLANA.md#auditing-an-anchored-delivery)

### Public proof research

V14 is an off-chain experiment for one encrypted byte and one recipient. The trust setting below is specific to the archived fixtures. The registry publishes commitments independently.

```mermaid
---
config:
  sequence:
    width: 104
    actorMargin: 24
    diagramMarginX: 8
    height: 38
    noteMargin: 8
    messageMargin: 18
    noteFontSize: 14
    messageFontSize: 14
    mirrorActors: false
---
sequenceDiagram
    participant F as Archive
    participant H as Audit host
    Note over F: Primary and<br/>alternate delivery
    F->>H: Public fixture
    Note over H: Check fields<br/>and byte lengths
    Note over H: Match raw<br/>ML-KEM key
    Note over H: Rebuild 3,488 B<br/>of KEM prep
    Note over H: Check matrix<br/>pins and slot
    Note over H: Verify enrollment<br/>and owner signatures
    Note over H: Frame approval,<br/>capsule, wrap,<br/>body, and prep
    Note over H: Build exact<br/>6,539-byte journal
```

The fixture supplies trust pins for this synthetic replay. The host checks that the raw ML-KEM-768 key matches its pin. Public preprocessing is `SHA3-256(ek)` followed by the expanded transposed ML-KEM matrix packed at 12 bits per coefficient. The host verifies the ML-DSA-65 recipient enrollment and owner approval and applies the archive’s literal `qubi/v13/` framing. [Replay source](research/v14/replay/replay.ts) · [Public fixtures and inputs](research/v14/README.md#reproduce-the-public-checks)

### Verify the archived V14 receipts

```mermaid
---
config:
  sequence:
    width: 104
    actorMargin: 24
    diagramMarginX: 8
    height: 38
    noteMargin: 8
    messageMargin: 18
    noteFontSize: 14
    messageFontSize: 14
    mirrorActors: false
---
sequenceDiagram
    participant H as Audit host
    participant V as Verifier
    Note over H: Two receipts for<br/>one exact delivery
    H->>V: Proof + journal
    Note over V: ELF and V1 kernel<br/>derive image ID
    Note over V: Match exact<br/>journal bytes
    Note over V: Composite pins<br/>and dev mode off
    Note over V: Verify RISC Zero<br/>3.1.0 guest claim
    V-->>H: Primary accepts
    H->>V: Proof + alternate
    V-->>H: Journal mismatch
    Note over H,V: Proof shape and<br/>size are visible
    Note over H,V: Open exact quantum<br/>soundness argument
    Note over H,V: Open adaptive quantum<br/>zero-knowledge argument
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
