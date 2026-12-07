# V14 public replay

V14 is a research control for one file and one recipient per delivery. The two archived synthetic receipts cover the same exact primary delivery and use one pinned guest image. This directory contains only public verification inputs and the verifier. The npm package contains the batch v1 SDK and CLI.

## Reproduce the public checks

From the repository root, use Node.js 26.x and native Rust and Cargo. The archived verifier was replayed on Node.js 26.3.0 and Rust 1.96.0. The locked Rust build may fetch dependencies on the first run.

```sh
cd research/v14/results
shasum -a 256 -c SHA256SUMS
cd ../../..
npm run replay:v14
```

If the locked Rust dependencies are cached, use `npm run replay:v14 -- --offline`. The runner uses a native verifier build. It needs neither a RISC Zero guest toolchain nor a prover. A successful run reports `accepted_primary` and `rejected_alternate` for both `generic` and `grouped`. The clone includes one synthetic approval for each of two valid slots. Each archived receipt covers the same primary slot.

```mermaid
---
config:
  themeCSS: 'path.messageLine0, path.messageLine1 { visibility: hidden; }'
---
sequenceDiagram
    participant F as Public archive
    participant A as Audit host
    participant V as Native verifier
    F->>A: Public fixtures, guest ELF, and receipts
    A->>V: Prepare the pinned raw ML-KEM key
    V-->>A: Return exact public preprocessing
    A->>A: Verify signatures and reconstruct the primary journal
    A->>V: Archived receipt and primary journal
    V->>V: Match journal bytes, image ID, and composite parameters
    V->>V: Verify the receipt with developer mode disabled
    V-->>A: Accept the primary delivery
    A->>A: Authenticate the alternate fixture and reconstruct its journal
    A->>V: Same receipt and alternate journal
    V-->>A: Reject the alternate at journal comparison
```

The replay authenticates the ML-DSA-65 enrollment and owner approval with the fixture's public keys. It checks the exact raw ML-KEM-768 key against the fixture pin and independently recomputes 3,488 bytes of public preprocessing. Those bytes are `SHA3-256(ek)` followed by the transposed expanded ML-KEM matrix, packed at 12 bits per coefficient. The replay reconstructs the literal journal using the shared `qubi/v13/` frame namespace. The native verifier checks the exact journal bytes, pinned image and composite parameters with developer mode disabled.

| Pin or parameter | Value |
| --- | --- |
| Guest image ID with V1 compatibility kernel | `92dda4eb733a5a76f12ba0b73d9283181991eb5343fb4998097b9c9b15d1df29` |
| RISC Zero composite verifier parameter ID | `845fdbd075885618df947dbd97d955440b1eb3b06cdd7146f1b87deed50a2023` |
| RISC Zero | `3.1.0`, composite receipts, developer mode disabled |
| Original prover segment setting | `segment_limit_po2 = 18` |
| Journal length per receipt | 6,539 bytes |
| Proof length per receipt after base64 decoding | 3,051,165 bytes |

The fixture pins authorize this synthetic replay. Authenticate independently supplied deployment pins in a different trust setting. The original segment setting is provenance and does not impose a verifier-side fixed shape policy. See the [paired run report](results/report.json), [receipt shape observations](results/receipt-shapes.json) and [file checksums](results/SHA256SUMS).

## Reproduce the compiler comparison

From the repository root run the following. The TypeScript circuit checks 70 seed and nonce combinations against Node's SHAKE256 in each mode. Node.js 26 executes these scripts directly. After installing the repository's development dependencies, use `npx --no-install tsc -p tsconfig.research.json` to check the compiler replay and public verifier wrapper without emitting files.

```sh
node research/v14/v14-joint-shake.ts
node research/v14/v14-joint-shake.ts --squeeze-only
node research/v14/v14-joint-shake.ts 2 --round-two-map
```

| Seven SHAKE256 noise calls | Separate calls | Joint generic | V13 grouping |
| --- | ---: | ---: | ---: |
| Full round state | 268,800 | 251,086 | 251,086 |
| Only the 128-byte output of each call | 264,768 | 247,054 | 247,054 |

These are Boolean AND product counts. The generic circuit normalizes XOR forms and interns their products across all seven calls. It recovers the same first- and second-round sharing as V13. The evaluated pair shares one guest image and records 2,130,095 guest cycles in each arm. The cycle count measures the guest's full word-level execution. The two observed prover wall times were repeat runs of the same compiled work. [Full-state compiler report](v14-joint-shake-full.json) · [Output-only compiler report](v14-joint-shake-squeeze.json)

The functional replay supplies evidence for these exact synthetic statements. The [security scope](../../SECURITY.md) records the unresolved exact-output quantum soundness and adaptive quantum zero-knowledge arguments.
