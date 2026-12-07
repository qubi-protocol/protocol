# qubi Solana registry operator

This standalone Node.js 26 tool builds instructions for the Rust program `8Ycr8zFYo8EK3McFW5erzBkSJWGpXgpF54s6WKB6FoEL`, optionally submits them with an explicit local authority keypair, and reads finalized registry records. The program stores opaque digests and accepts writes through authority-signed transactions. The SDK handles encryption and recovery off-chain.

From this directory, install the pinned Solana Kit dependencies and see the command line reference.

```sh
npm ci
npm run --silent registry -- --help
npm run typecheck
npm test
```

## Prepare the instructions

Set `QUBI_AUTHORITY` to the funded Solana Testnet authority address. Version is a positive 32-bit integer. The other values are nonzero 32-byte hex strings. The wire specification and verifier digests must match identifiers your application trusts. A checkpoint ID is unique within its authority’s registry, even across wire versions.

```sh
npm run --silent registry -- init --cluster testnet --authority "$QUBI_AUTHORITY"

npm run --silent registry -- register --cluster testnet --authority "$QUBI_AUTHORITY" \
  --version 1 --wire-spec-digest "$QUBI_WIRE_DIGEST" --verifier-id "$QUBI_VERIFIER_ID"

npm run --silent registry -- append --cluster testnet --authority "$QUBI_AUTHORITY" \
  --version 1 --record-id "$QUBI_RECORD_ID" --commitment "$QUBI_COMMITMENT"
```

Writes print unsigned instruction JSON by default, including the canonical address, ordered Kit account roles, and instruction bytes in hex. To submit a write after the program is available, add `--submit --keypair "$QUBI_KEYPAIR"` to that command. The file must be a Solana JSON keypair for the same authority. The authority pays the transaction fee and account rent. Use a Testnet-only keypair.

## Read finalized records

```sh
npm run --silent registry -- query registry --cluster testnet --authority "$QUBI_AUTHORITY"

npm run --silent registry -- query version --cluster testnet --authority "$QUBI_AUTHORITY" --version 1

npm run --silent registry -- query checkpoint --cluster testnet --authority "$QUBI_AUTHORITY" \
  --record-id "$QUBI_RECORD_ID" --version 1
```

`record: null` means the PDA has no finalized account at the queried commitment. A confirmed write can take longer to finalize. The reader derives the canonical addresses and checks program ownership, the account type, and its expected identifiers. The RPC supplies the chain view. Testnet calls use the official endpoint and pinned genesis hash. [Solana cluster endpoints](https://solana.com/developers/docs/references/clusters)

For an isolated validator, replace `--cluster testnet` with `--cluster local` and optionally add `--rpc http://127.0.0.1:8899`. Preload the frozen program at its pinned ID and use a disposable funded authority. The local round trip exercised an initialization, version registration, and checkpoint append. It then read all three finalized records and verified that a second append could not replace the original checkpoint.
