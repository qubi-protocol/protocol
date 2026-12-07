# qubi protocol

**Post-quantum encrypted delivery, owner-approved recovery, and public commitments to exact deliveries.**

[Plain English](#plain-english) · [Technical design](#technical-design) · [Advanced architecture](#advanced-architecture) · [Run the checks](#run-the-checks)

[Batch v1 specification](docs/PROTOCOL.md) · [Solana Devnet program](https://solscan.io/account/8Ycr8zFYo8EK3McFW5erzBkSJWGpXgpF54s6WKB6FoEL?cluster=devnet) · [V14 proof replay](research/v14/README.md)

## Plain English

An owner approves the exact files and the people allowed to open each one. qubi locks each file once and gives every approved recipient their own way to unlock it. The sender can keep using the same storage or transfer service. Someone who copies the delivery sees encrypted files and some routing information. The keys for opening files use a post-quantum standard designed for that long-term threat.

For example, a company can approve three reports for two departments. A full audit checks that all three reports arrived, that their contents match what the owner approved, and that each report reaches the right department. The company can also post a checkpoint on Solana so an auditor can match the delivery to a public record without putting the reports on-chain.

```mermaid
flowchart LR
    O["Owner approves files and recipients"] --> S["Sender seals the approved batch"]
    S --> T["Existing storage or transfer"]
    T --> R["Recipient opens their file"]
    T --> A["Auditor checks against the approval"]
    S -. "Optional delivery commitment" .-> C["Public Solana checkpoint"]
    C --> A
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

### Trust paths from ledger and delivery to decision

An auditor starts with independent trust inputs for the chain and publisher, the owner and accepted inventory, and the verifier. A record chosen by an interested sender cannot authenticate its own publisher, authorize its own recipient roster, or pick its own acceptable proof program. The diagram traces where each trust input meets the bytes it authenticates.

```mermaid
flowchart TB
    subgraph Pins["Independently authenticated inputs"]
        P1["Cluster genesis · program and executable hash · publisher"]
        P2["Owner ML-DSA key · batch ID · epoch · inventory digest"]
        P3["Verifier identity · parameters · permitted disclosures"]
    end
    subgraph Chain["Finalized Solana registry"]
        R["Authority-derived registry PDA"] --> V["Version PDA: wire digest and verifier ID"]
        V --> C["Checkpoint PDA: unique record ID and opaque commitment"]
    end
    subgraph Delivery["Off-chain exact-byte checks"]
        E["Canonical encrypted batch"] --> H["Recompute digest and checkpoint opening"]
        E --> A["Authenticate inventory and policy; verify exact coverage"]
        A --> K["Every wrap yields a common file key; authenticate and hash body"]
    end
    P1 --> R
    P2 --> A
    P3 --> K
    C --> H
    V --> M["Match hash of pinned spec bytes and verifier manifest"]
    M --> K
    H --> D["Application accepts the exact delivery"]
    K --> D
    classDef trust fill:#172554,stroke:#93c5fd,color:#eff6ff
    classDef ledger fill:#082f49,stroke:#22d3ee,color:#ecfeff
    classDef accept fill:#064e3b,stroke:#6ee7b7,color:#ecfdf5
    class P1,P2,P3 trust
    class R,V,C ledger
    class D accept
```

`batchDigest = SHA3-384("qubi/batch-artifact/v1\0" || canonicalBatch)` binds the exact encrypted bytes the auditor accepts. The registry instead stores an application-defined 32-byte checkpoint commitment. An auditor recomputes that commitment from the exact delivery and its opening. The version account's 32-byte identifiers in the Devnet manifest use SHA-256 over the pinned spec and manifest file bytes. Keep those three inputs and their framing distinct. [Binary registry interface and anchor verification](docs/ARCHITECTURE-SOLANA.md)

### Recovery invariant

For an approved item and each recovery slot `i`, decapsulation of the actual capsule yields the shared secret used in `wrapKeyᵢ`. Its context commits the recovery path to the signed policy and to the capsule in that slot. The slot's file-key wrap and the header authenticated by the body join those paths to one exact plaintext.

```text
wrapKeyᵢ = HKDF-SHA384(ssᵢ, salt = artifactId,
             info = "qubi/wrap/v1\0" || policyDigest || u32be(i) || SHA3-384(capsuleᵢ),
             length = 32)

For every approved slot i: AES-256-KW.Unwrap(wrapKeyᵢ, wrappedFileKeyᵢ) = K_file
P = AES-256-GCM.Open(K_file, nonce, ciphertext, tag, aad = SHA3-384(canonicalHeader))
SHA3-384(P) = plaintextDigest in the authenticated inventory opening
```

The full batch audit requires that invariant for every approved item and every required slot, along with exact item and roster coverage. Batch v1 exposes item IDs, sizes, and recipient fingerprints. A later compromise of an addressed static recipient key can expose its captured deliveries. [Acceptance conditions](docs/PROTOCOL.md#acceptance-conditions) · [Security scope](SECURITY.md)

### Registry state machine and replay boundaries

```mermaid
stateDiagram-v2
    direction LR
    [*] --> Registry: Initialize with authority signature
    Registry --> Version: Register an unused nonzero version
    Version --> Checkpoint: Append an unused record ID
    note right of Checkpoint
        A record ID is unique across all versions
        in the same publisher registry.
    end note
```

The graph shows authorized creations. Each writes a separate account. The registry seed is `["registry", authority]`. Version seeds are `["version", registry, u32le(version)]`. Checkpoint seeds are `["checkpoint", registry, recordId]`. The Rust program validates the canonical bump, exact instruction encoding, signer, expected account program owner, exact state, and version scope. The authority funds created records to the rent-exempt minimum. The current program uses Solana's upgradeable loader, so consumers must also pin the executable and account for the upgrade authority. App-level rules still govern freshness, revocation, and omissions from the ledger.

### Public proof research

```mermaid
flowchart LR
    E["Authenticated enrollment and approval"] --> J["Reconstruct the exact public journal"]
    C["Literal capsule, wrap, and encrypted body"] --> J
    P["Recomputed public ML-KEM preprocessing"] --> J
    J --> V["Pinned RISC Zero 3.1.0 composite verifier"]
    I["Guest image ID and verifier parameters"] --> V
    R["Archived receipt"] --> V
    V --> A["Primary accepted"]
    V --> B["Alternate delivery rejected"]
```

V14 confirms that both archived receipts replay against the same exact synthetic delivery and fail against the alternate valid one. Each recorded `2,130,095` guest cycles and a `3,051,165`-byte receipt. This experiment covers one byte and one recipient. Exact quantum soundness and transcript privacy remain open. The on-chain registry publishes commitments. Proof verification runs off-chain, with a separate security model. [Receipt files, pin set, and replay](research/v14/README.md) · [Threat model](SECURITY.md)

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
