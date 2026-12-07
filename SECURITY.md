# Security and research scope

qubi is a research alpha. Use generated keys and synthetic files for evaluation. The local v1 audit deliberately uses private recipient keys as witnesses. It exposes counts rather than the opened file in its result, while decrypting the file inside the audit process. A recipient who needs only one item uses `openBatchItem` with their own private key and a trusted accepted batch digest. See the [exact v1 format and acceptance rules](docs/PROTOCOL.md).

## Batch v1

The confidentiality target is an outside observer who captures an honestly sealed artifact and compares equal-length files under the same public policy and recipient metadata. The sketch relies on post-quantum ML-KEM key indistinguishability, HKDF, AES Key Wrap confidentiality for the derived keys, and nonce-respecting AES-GCM. The observer sees sizes and recipient fingerprints. A later compromise of any addressed static recipient key can expose the captured file. The local checks demonstrate functionality and rejection behavior for the test cases.

The signature and digest checks start from independently authenticated pins. Signature validation proves the declared issuer signed the bytes. The deployment supplies the trusted owner, epoch, policy scope and accepted digest, and manages key continuity and freshness. The SDK assumes secure randomness and Node's native cryptographic implementation. The composition and its use of established primitives have no production security certification. [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) · [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)

## V14 replay

The one-recipient V14 research receipt binds a signed enrollment, signed approval, literal capsule, wrapped key, encrypted body and public ML-KEM preprocessing in its journal. The public wrapper recomputes the exact journal and compares it to the receipt journal. RISC Zero 3.1.0 verifies the digest-level claim for a successful run of the pinned guest, pinned composite parameters and disabled developer mode.

Recovery against colluding owner and sender is conditional on honest recipient enrollment and seed independence, authenticated pins, commitment binding, exact verification and the stated ML-KEM correctness model. An owner can authorize any file. The relation covers the particular signed approval. For `J` eligible, bounded, fixed-index opportunities and `M` independent binding setups the modeled union bound is

```text
Pr[accept and actual recovery fails for the approved bytes]
  ≤ min(1, J·δ + M·2^-256 + ε_auth + ε_exact + ε_model)
```

Here `δ ≤ 2^-164.81` is a ROM/CBD honest-key, fixed-independent-message result for ML-KEM-768. One plan with `2^32` eligible slots contributes at most `2^-132.81` through that term. It averages over honest key generation and counts eligible slots including withheld attempts. The result supplies no per-installed-key bound. `ε_model` covers the unresolved translation to a concrete implementation, and `ε_exact` covers adaptive quantum false acceptance for the exact verifier. The archive supplies no concrete numerical value for either. [Duriez and Tommasini, Theorem 1](https://arxiv.org/pdf/2609.09983#page=3)

Exact quantum soundness needs an argument for the actual proof protocol and verification transcript, including segment continuation, the Keccak assumption, and the link between the digest-level program claim and exact journal bytes. Adaptive quantum zero knowledge needs a composable simulator for the actual transcript and the declared leakage. The paired composite receipts expose section indices, padded trace exponents, assumption receipt shape and serialized size. Both cover the same delivery and witness. Their observed matching shape supplies no comparison between different private inputs. [RISC Zero security model](https://dev.risczero.com/api/security-model) · [V14 public artifacts and replay](https://github.com/qubi-protocol/protocol/tree/v0.1.2/research/v14)

V15 is a proposed research gate for the exact-witness and transcript arguments and for a matched-alternative comparison of any new optimization. It includes no result in this release.
