# qubi deployment model

Keep encryption, recipient recovery, and verification independent of Solana. Consider an optional Solana anchor when multiple organizations need a shared public record of delivery commitments.

## What each layer owns

| Layer | Responsibility |
| --- | --- |
| Batch v1 specification | Defines the canonical delivery bytes, signed inventory, approved recovery entries, trust pins, and acceptance checks. Implementations in other languages can follow the same rules. |
| TypeScript protocol implementation | Encodes and validates those records. It uses ML-KEM-768 for recipient key establishment, ML-DSA-65 for owner approvals, and authenticated symmetric encryption for file contents. |
| npm SDK and CLI | Expose the reference implementation to applications and operators. An integration can keep its existing object store, API, or transfer service. |
| Public proof research | Replays the pinned V14 experiment. The concrete verifier's quantum soundness and transcript privacy remain open. |
| Optional Solana anchor | Could publish an opaque commitment and format version that other organizations can check for ledger inclusion and ordering. |

See the [batch v1 wire specification](./PROTOCOL.md), [NIST ML-KEM standard](https://csrc.nist.gov/pubs/fips/203/final), and [NIST ML-DSA standard](https://csrc.nist.gov/pubs/fips/204/final).

```mermaid
flowchart LR
    Owner[Owner signs approval] --> Seal[Sender seals files for approved recipients]
    Seal --> Storage[Existing storage or transfer service]
    Storage --> Open[Recipient authenticates and recovers the file]
    Storage --> Audit[Verifier checks trust pins and delivery]
    Audit -. Optional commitment only .-> Solana[Solana inclusion and ordering]
```

## What an anchor could establish

A verifier could independently obtain the sealed artifact and a matching commitment opening. It would verify the owner approval and check the exact protocol version and delivery under its own trust configuration. A matching finalized transaction would add evidence that someone published that commitment by the relevant ledger position. The verifier would still need to establish that a file was approved, that an intended recipient can recover it, and that any public proof is valid.

An anchor design would need domain separation, explicit version framing, and a hiding commitment where an observer could otherwise guess the input. Store only the commitment and the public fields needed to check inclusion. Keep files, keys, recipient rosters, private inventory data, and proof streams off-chain. Transaction timing and signer activity are public and can still correlate deliveries.

## Upgradeability and quantum security

An upgradeable Solana program has an authority that can change its behavior. An immutable program removes that authority. It can still contain a bug and depends on the chain's security and availability. If a public registry becomes necessary, first evaluate versioned immutable programs with explicit client pins. If in-place upgrades are an operational requirement, document which keys can authorize an upgrade, how reviewers can reproduce the deployed binary, and how clients decide when to trust a change. [Solana program deployment](https://solana.com/developers/docs/core/programs/program-deployment) · [Solana verified builds](https://solana.com/developers/docs/core/programs/verified-builds)

As of December 2026, Solana describes Ed25519 and BLS12-381 as current parts of its security model and announces a post-quantum migration plan. A future rollout or an on-chain commitment supplies no security guarantee for today's qubi delivery. Keep ML-DSA owner authorization and revision checks independent of wallet signatures. [Solana's December 2026 post-quantum update](https://solana.com/news/solana-is-going-post-quantum)
