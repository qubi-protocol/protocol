# Batch v1 wire format and verification

This specification defines the batch v1 wire format independently of a language or SDK release. The [TypeScript reference implementation](../src/protocol) applies these rules and the [SDK façade](../src/sdk) exposes its application API. The V14 receipt serializes a separate one-recipient research statement. [Archived experiment](https://github.com/qubi-protocol/protocol/tree/v0.1.2/research/v14)

## Roles and trust inputs

An owner controls an ML-DSA-65 signing key and issues a private inventory. A sender receives the inventory, input bytes and ML-KEM-768 public keys. A local auditor needs the inventory and the private key for every encoded recovery entry. A recipient needs one ML-KEM-768 private key and the independently accepted digest of the delivered batch. Keys passed to the SDK are Node `KeyObject` instances of the required algorithm and public or private type.

The application independently authenticates `trust = { authorityPublicKey, id, epoch, inventoryDigest }` for the batch. The audit and open functions accept a second application pin, `expectedDigest`, for the exact encrypted batch. Pinning a digest supplied by the sender describes an intended artifact. The recipient gets its accepted digest from the audit authority or a trusted equivalent decision. The inventory and envelope variants have separate scope and digest pins.

## Encodings

`J(x)` denotes the UTF-8 bytes returned by `JSON.stringify(x)` on the indicated arrays. The wire accepts exact canonical bytes, with no whitespace or alternate escaping or number representation. `hex(x)` is lowercase hexadecimal. `H(x)` is SHA3-384. `||` is byte concatenation, `\0` means one NUL byte, and `u32be` is a four-byte unsigned big-endian integer. The formats in this document use no JSON objects on the wire. Signatures operate on the raw canonical payload bytes.

Batch and item IDs match `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`. Epoch is a positive JavaScript safe integer. Decoded row IDs are distinct and strictly ascending in ASCII order. Fingerprints in a policy opening are distinct and strictly ascending. Recovery entries in an envelope preserve the caller's selected recipient order and use their ordinal positions for key derivation. Fingerprints identify each unique entry.

| Structure | Array fields in wire order |
| --- | --- |
| Signed object | `[hex(payload), hex(signature)]` |
| Inventory payload | `["qubi/inventory/v1", batchId, epoch, hex(inventoryCommitment)]` |
| Private inventory | `["qubi/private-inventory/v1", signedInventory, hex(inventorySalt), privateItems]` |
| Private item | `[itemId, hex(H(plaintext)), signedPolicy, policyOpening]` |
| Policy opening | `[hex(policySalt), fingerprints]` |
| Policy payload | `["qubi/policy/v1", suite, scope, epoch, hex(allowlistCommitment)]` |
| Encrypted batch | `["qubi/batch/v1", signedInventory, sealedItems]` |
| Sealed item | `[itemId, signedPolicy, hex(envelopeHeader), hex(encryptedBody)]` |
| Envelope header | `["qubi/envelope/v1", suite, hex(artifactId), hex(policyDigest), entries]` |
| Recovery entry | `[fingerprint, hex(kemCiphertext), hex(wrappedFileKey)]` |

For each batch policy `scope` is the JSON string representation of `[batchId, itemId]`. Its containing payload encodes that representation as a string. The standalone envelope API accepts arbitrary nonempty policy IDs. All v1 suite fields are exactly `ML-KEM-768+HKDF-SHA384+AES-256-KW+AES-256-GCM`. The canonical codecs check wire structure and canonical re-encoding. The audit and open entry points perform the signature, trust and cryptographic validation.

## Commitments and digests

The fingerprint of an ML-KEM public key is `hex(H(SPKI-DER(publicKey)))`. The sender and owner use fresh 32-byte policy and inventory salts at issuance. Digests and commitments are 48 bytes before hex encoding.

```text
policyDigest        = H(policyPayload)
inventoryDigest     = H(inventoryPayload)
allowlistCommitment = H("qubi/allowlist/v1\0" || policySalt || J(fingerprints))
inventoryCommitment = H("qubi/inventory-opening/v1\0" || inventorySalt || J(records))
batchDigest         = H("qubi/batch-artifact/v1\0" || canonicalEncodedBatch)
envelopeDigest      = H("qubi/artifact/v1\0" || policyDigest || H(policySignature)
                                                      || H(envelopeHeader) || H(encryptedBody))
```

`records` is the ordered array of `[itemId, hex(H(plaintext)), hex(policyDigest)]`. The inventory signature authenticates its canonical payload. Each policy is separately signed by the same owner. The signed batch inventory and exact policy digest pin the approved item policy for audit.

## Encryption and recovery

For each item the sender samples a fresh 32-byte file key and a fresh 32-byte artifact ID. ML-KEM-768 produces a 32-byte shared secret and 1,088-byte encapsulation ciphertext for each selected recipient. The wrap key uses `HKDF-SHA384` with the KEM shared secret as input keying material, the artifact ID as salt, a 32-byte output and the following context in encoded slot order.

```text
info = "qubi/wrap/v1\0" || policyDigest || u32be(slotIndex) || H(kemCiphertext)
```

The file key is wrapped with AES-256 Key Wrap and the standard eight-byte `A6` initial value. The output is 40 bytes. The body encrypts the file under AES-256-GCM with associated data `H(envelopeHeader)`. The body is the 12-byte nonce, ciphertext of the original plaintext length and 16-byte tag, concatenated in that order. [AES Key Wrap](https://www.rfc-editor.org/rfc/rfc3394.html) · [HKDF](https://www.rfc-editor.org/rfc/rfc5869.html) · [AES-GCM](https://csrc.nist.gov/pubs/sp/800/38/d/final)

## Acceptance conditions

- `issueInventory` signs policies and an inventory commitment. It checks batch and item IDs and rejects duplicate item IDs and recipient fingerprints for an item.
- `sealBatch` authenticates the inventory, opens its commitment and matches the input item set in full. For each item it checks the exact original plaintext digest and exact approved recipient set before sealing.
- `auditBatch` authenticates the batch's inventory signature and checks the pinned scope, inventory digest and batch digest. It verifies the supplied inventory opening, checks bijective item coverage, verifies each envelope's signed policy and exact roster, uses witness keys to unwrap every recovery entry, requires the recovered file keys to coincide, authenticates the body and checks the approved plaintext digest.
- `openBatchItem` checks the pins and signed scope of the batch and selected policy, locates the matching fingerprint, decapsulates and unwraps that entry, and returns plaintext only after successful GCM authentication. The accepted batch digest conveys the prior full audit's result.
- The standalone `sealEnvelope` supports a nonempty authorized subset. Its audit checks full allow-list coverage when `requireAllRecipients` is set. `auditBatch` always sets that flag.

Unknown format versions and unsupported suites fail validation. An application owns policy for minimum epochs, revocation and delivery freshness. Recipient key fingerprints, item IDs, row counts and sizes are visible in the v1 batch. The private inventory opening and private keys belong in controlled storage.
