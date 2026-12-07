# qubi — post-quantum zero-knowledge proof protocol

**Post-quantum encrypted delivery, owner-approved recovery, and public commitments to exact deliveries.**

[Plain English](#plain-english) · [Technical design](#technical-design) · [Advanced architecture](#advanced-architecture) · [Run the checks](#run-the-checks)

[Batch v1 specification](docs/PROTOCOL.md) · [Solana Devnet program](https://solscan.io/account/8Ycr8zFYo8EK3McFW5erzBkSJWGpXgpF54s6WKB6FoEL?cluster=devnet) · [V14 proof replay](research/v14/README.md)

## Plain English

An owner approves the exact files and the people allowed to open each one. qubi locks each file once and gives every approved recipient their own way to unlock it. The sender can keep using the same storage or transfer service. Someone who copies the delivery sees encrypted files and some routing information. The keys for opening files use a post-quantum standard designed for that long-term threat.

For example, a company can approve three reports for two departments. A full audit checks that all three reports arrived, that their contents match what the owner approved, and that each report reaches the right department. The company can also post a checkpoint on Solana so an auditor can match the delivery to a public record without putting the reports on-chain.

```mermaid
sequenceDiagram
    autonumber
    actor O as Owner
    participant S as Sender
    participant T as Existing storage
    actor R as Recipient
    O->>S: Approved files and recipients
    S->>T: Store the encrypted delivery
    R->>T: Request the delivery
    T-->>R: Encrypted files for recovery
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
sequenceDiagram
    autonumber
    actor O as Owner
    participant S as Sender
    participant C as Local cryptography
    participant T as Transport
    participant A as Witness auditor
    actor R as Recipient
    O->>S: Signed inventory, policies, and openings
    S->>C: Encrypt approved files
    C-->>S: Capsules, wraps, and bodies
    S->>T: Publish the exact encrypted batch
    S->>A: Private inventory opening
    A->>T: Request the encrypted batch
    T-->>A: Canonical batch bytes
    A->>C: Check slot recovery with private witnesses
    C-->>A: Recovery results and authenticated bytes
    alt Audit accepted
        A-->>R: Authenticate the accepted batch digest
        R->>T: Fetch the accepted delivery
        T-->>R: Exact encrypted batch
        R->>C: Open own slot and authenticate body
        C-->>R: Approved file bytes
    else Audit rejected
        A-->>S: Reject delivery and withhold acceptance
    end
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

Eight sequence diagrams trace the authenticated bytes from owner approval to recovery, finalized registry publication, and public proof replay. Numbered arrows trace handoffs, dashed arrows show responses, and branches mark the conditions for each outcome. Cryptographic and codec calls run locally inside the role that invokes them.

[Approval](#authorize-the-exact-batch) · [Sealing](#seal-the-approved-bytes) · [Witness audit](#audit-completeness-and-recovery) · [Recipient recovery](#open-one-approved-file) · [Registry writes](#registry-state-machine-and-replay-boundaries) · [Anchored audit](#trust-paths-from-ledger-and-delivery-to-decision) · [Public statement](#public-proof-research) · [Receipt replay](#verify-the-archived-v14-receipts)

### Authorize the exact batch

The application authenticates the owner, batch ID, epoch, and inventory digest through a trusted channel. The owner signs both the inventory commitment and the individual recipient policies. Policy openings use a fresh 32-byte salt and commit to sorted recipient fingerprints in the allowlist domain. The separate inventory salt binds ordered item IDs, plaintext hashes, and policy hashes. Each policy signature binds the suite, batch and item scope, epoch, and allowlist commitment. [Canonical encodings and commitments](docs/PROTOCOL.md#commitments-and-digests)

```mermaid
sequenceDiagram
    autonumber
    actor O as Owner
    participant I as Inventory issuer
    participant C as Local cryptography
    participant T as Trusted application
    participant S as Sender
    O->>I: Batch scope, approved files, and recipient keys
    alt Valid scope and recipient rosters
        I->>C: Hash files and fingerprint SPKI-DER keys
        C-->>I: SHA3-384 digests and fingerprints
        I->>C: Commit to sorted, salted rosters and sign policies
        C-->>I: ML-DSA-65 policy signatures
        I->>C: Commit to ordered items and sign the inventory
        C-->>I: Signed inventory payload
        I-->>O: Inventory and private openings
        O->>T: Signed inventory and scope
        T-->>S: Authenticated owner key and inventory pins
        O->>S: Private inventory and openings
    else Invalid scope, item, or recipient list
        I-->>O: Reject issuance
    end
```

### Seal the approved bytes

```mermaid
sequenceDiagram
    autonumber
    actor S as Sender
    participant B as Batch sealer
    participant C as Local cryptography
    participant T as Existing transport
    S->>B: Approved inventory, files, and trust pins
    B->>C: Check signatures and commitment hashes
    C-->>B: Signature and digest results
    alt Inventory, exact files, and rosters match
        B->>C: Sample the file key and artifact ID
        C-->>B: Fresh 32-byte key and 32-byte artifact ID
        B->>C: Encapsulate, derive, and wrap for each slot
        C-->>B: 1,088-byte capsule and 40-byte wrap per slot
        B->>C: Seal the body with the exact header hash as AAD
        C-->>B: Nonce, ciphertext, and authentication tag
        B-->>S: Canonical batch and its digest
        S->>T: Transfer the exact encrypted bytes
    else Owner approval or approved input differs
        B-->>S: Reject sealing
    end
```

The cryptographic calls in this sequence run locally inside the sender. Each file uses a fresh 32-byte key and 32-byte artifact ID. Each slot derives a 32-byte wrap key. The canonical header binds the suite, artifact ID, policy digest, and ordered fingerprints, capsules, and wraps. The body stores a 12-byte nonce, ciphertext, and 16-byte AES-GCM tag.

```text
wrapKey_i = HKDF-SHA384(ss_i, salt = artifactId, length = 32,
  info = "qubi/wrap/v1\0" || policyDigest || u32be(i) || SHA3-384(capsule_i))
```

### Audit completeness and recovery

```mermaid
sequenceDiagram
    autonumber
    participant T as Trusted application
    actor W as Auditor
    participant A as Local batch audit
    participant C as Local cryptography
    T-->>W: Owner key, scope, and expected batch digest
    W->>A: Exact batch, private inventory, and witness keys
    A->>C: Check owner signatures, digest, and openings
    C-->>A: Authentication and exact-input results
    A->>C: Decapsulate and unwrap each required slot
    C-->>A: File keys or slot recovery error
    A->>C: If slots agree, open with the authenticated header
    C-->>A: Plaintext digest or authentication error
    alt Coverage, exact roster, and authenticated content match
        A-->>W: Audit counts and plaintext lengths
        W-->>T: Accept the exact batch digest
    else Any required check fails
        A-->>W: Reject without approving the batch
    end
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
sequenceDiagram
    autonumber
    participant T as Trusted application
    participant D as Existing transport
    actor R as Recipient
    participant O as Local opener
    participant C as Local cryptography
    T-->>R: Authenticated scope and accepted digest
    R->>D: Fetch the encrypted batch
    D-->>R: Exact encoded delivery
    R->>O: Request item with its recipient private key
    O->>C: Check signatures, digest, and key fingerprint
    C-->>O: Signature, digest, and fingerprint results
    O->>C: After pin checks, recover and open the selected slot
    C-->>O: Authenticated plaintext or recovery error
    alt Pins, slot, and body checks pass
        O-->>R: Release the approved item bytes
    else Any required check fails
        O-->>R: Reject the open request
    end
```

The accepted digest binds the recipient to the prior full audit. Opening one slot establishes recovery for that recipient. Batch v1 exposes item IDs, sizes, and recipient fingerprints. A later compromise of an addressed static recipient key can expose its captured deliveries. [Security scope](SECURITY.md)

### Registry state machine and replay boundaries

Every registry write goes through the pinned program and requires the publishing authority to sign. Each record occupies its own account. Version and checkpoint writes use nonzero versions. Each 32-byte digest or ID field must be nonzero. A checkpoint ID is unique across versions in the same registry. The optional Solana checkpoint lets an auditor check that the publisher recorded a commitment. [Instruction tags, seeds, and exact account layouts](docs/ARCHITECTURE-SOLANA.md#contract-interface)

```mermaid
sequenceDiagram
    autonumber
    actor P as Publisher
    participant C as Registry operator
    participant G as Rust registry
    participant Y as Solana system program
    P->>C: Authorize registry initialization
    C->>G: Submit signed initialize, tag 00
    G->>Y: Allocate the authority-derived registry PDA
    Y-->>G: Rent-exempt registry account
    G-->>C: Registry initialized
    P->>C: Supply version, spec hash, and verifier ID
    C->>G: Submit signed registration, tag 01
    G->>Y: Allocate the version PDA using u32 LE version
    Y-->>G: Program-owned version account
    G-->>C: Version recorded under the registry
    P->>C: Supply version, record ID, and commitment
    C->>G: Submit signed checkpoint append, tag 02
    alt Authorized, version registered, ID unused
        G->>Y: Allocate the canonical checkpoint PDA
        Y-->>G: Rent-exempt checkpoint account
        G-->>C: Commitment recorded under the version
        C-->>P: Confirmed transaction signature
    else Invalid instruction or existing record
        G-->>C: Reject the write
        C-->>P: Report the program error
    end
```

### Trust paths from ledger and delivery to decision

Authenticate the chain and publisher independently of the owner and verifier. The auditor joins the finalized registry records to the exact encrypted batch using an authenticated commitment opening, then runs the applicable off-chain verification. [Finalized Devnet deployment](docs/deployments/devnet.json)

```mermaid
sequenceDiagram
    autonumber
    actor A as Auditor
    participant D as Devnet RPC
    participant F as Protocol archive
    participant T as Trusted application
    participant V as Local verification
    A->>D: Read the chain genesis hash
    D-->>A: Observed chain identity
    A->>D: Fetch finalized program and ProgramData
    D-->>A: Loader, executable, and upgrade authority
    A->>D: Fetch the registry, version, and checkpoint PDAs
    D-->>A: Finalized records and account owners
    A->>F: Request the pinned spec and verifier manifest
    F-->>A: Exact spec and manifest bytes
    A->>T: Request the committed delivery and opening
    T-->>A: Exact encrypted bytes and private opening
    A->>V: Check authenticated pins, PDA layouts, and commitment
    V-->>A: Pass or fail the anchor checks
    alt Chain, manifest, and checkpoint match
        A->>V: Verify owner approval and run the pinned audit
        V-->>A: Accept approved bytes or report a delivery failure
    else A trust pin, record, or opening fails
        A-->>T: Reject the anchored delivery
    end
```

`batchDigest = SHA3-384("qubi/batch-artifact/v1\0" || canonicalBatch)` binds the exact encrypted batch. The checkpoint commitment is an application-defined 32-byte value recomputed over the delivery with its opening. The registered version's two 32-byte identifiers use SHA-256 over the exact pinned wire specification and verifier manifest. A chain record establishes ledger inclusion. Batch approval and recoverability are verified separately. [Anchored delivery verification](docs/ARCHITECTURE-SOLANA.md#auditing-an-anchored-delivery)

### Public proof research

V14 is an off-chain experiment for one encrypted byte and one recipient. The trust setting below is specific to the archived fixtures. The registry publishes commitments independently.

```mermaid
sequenceDiagram
    autonumber
    participant F as Public fixture archive
    participant H as TypeScript audit host
    participant N as Native Rust verifier
    H->>F: Read the archived fixture and public pins
    F-->>H: Enrollment, approvals, and exact delivery fields
    H->>N: Prepare the pinned raw ML-KEM key
    N-->>H: 3,488-byte key hash and packed matrix
    H->>F: Read the archived receipt
    F-->>H: Proof bytes and guest image ID
    H->>N: Receipt and exact 6,539-byte reconstructed journal
```

The fixture supplies trust pins for this synthetic replay. The TypeScript host checks the raw ML-KEM-768 key against its pin and calls the native Rust verifier to recompute public preprocessing. The preprocessing is `SHA3-256(ek)` followed by the expanded transposed ML-KEM matrix packed at 12 bits per coefficient. The host verifies the ML-DSA-65 enrollment and approval signatures. It frames the approval payload with its nested enrollment, capsule, wrap, body, and preprocessing in the archive’s literal `qubi/v13/` namespace. [Replay source](research/v14/replay/replay.ts) · [Public fixtures and inputs](research/v14/README.md#reproduce-the-public-checks)

### Verify the archived V14 receipts

```mermaid
sequenceDiagram
    autonumber
    participant F as Public receipt archive
    participant H as TypeScript audit host
    participant N as Native Rust verifier
    H->>N: Request verifier profile
    N->>F: Read archived guest ELF
    F-->>N: Guest image bytes
    N-->>H: V1 image ID and composite parameters
    H->>F: Load generic or grouped receipt
    F-->>H: Proof and image ID
    H->>N: Verify the same proof for each delivery journal
    N->>F: Read the pinned guest image
    F-->>N: Exact guest bytes
    alt Exact primary journal matches
        N-->>H: Verify the pinned proof and accept primary
    else Valid alternate journal differs
        N-->>H: Reject at literal journal comparison
    end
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
