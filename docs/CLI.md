# Batch v1 CLI walkthrough

Run from this repository with Node.js 26 or use the installed `qubi` binary. Substitute `qubi` for `npm run qubi --` when the executable is on your `PATH`.

Create keys and a file in a clean directory. These commands use synthetic material for the local witness audit.

```sh
mkdir -p demo-files
npm run qubi -- keygen authority demo-files/owner
npm run qubi -- keygen recipient demo-files/recipient
printf 'Synthetic report\n' > demo-files/report.txt
```

Each command prints a JSON object on success. Copy the printed digests into the later configurations. They are 48-byte SHA3-384 values encoded as 96 hexadecimal characters. Configuration digests accept either case. Encoded wire fields use lowercase hex.

## Issue an inventory

Save the following as `demo-files/issue.json`.

```json
{
  "id": "research-batch",
  "epoch": 1,
  "signingKey": "owner.private.pem",
  "items": [
    { "id": "report-01", "file": "report.txt", "recipients": ["recipient.public.pem"] }
  ]
}
```

```sh
npm run qubi -- issue demo-files/issue.json demo-files/inventory.qinv
```

The output includes `inventoryDigest`. Distribute that digest with the authenticated owner key, ID and epoch. The `.qinv` file includes approval openings, content digests and recipient fingerprints. Keep the file in controlled owner, sender and audit environments.

## Seal the approved items

Save the following as `demo-files/seal.json` and replace the placeholder digest.

```json
{
  "inventory": "inventory.qinv",
  "authority": "owner.public.pem",
  "id": "research-batch",
  "epoch": 1,
  "inventoryDigest": "<inventoryDigest from issue>",
  "items": [
    { "id": "report-01", "file": "report.txt", "recipients": ["recipient.public.pem"] }
  ]
}
```

```sh
npm run qubi -- seal demo-files/seal.json demo-files/batch.qubi
```

The output includes `expectedDigest`. The auditor checks the actual delivery bytes against that expected digest and independently authenticates the signed inventory and approved contents.

## Audit locally

Save the following as `demo-files/audit.json` and replace both placeholders.

```json
{
  "inventory": "inventory.qinv",
  "batch": "batch.qubi",
  "authority": "owner.public.pem",
  "id": "research-batch",
  "epoch": 1,
  "inventoryDigest": "<inventoryDigest from issue>",
  "expectedDigest": "<expectedDigest from seal>",
  "recipientKeys": ["recipient.private.pem"]
}
```

```sh
npm run qubi -- audit-local demo-files/audit.json
```

The local auditor needs a private witness key for every recovery entry. Use generated keys or an offline, controlled research environment. Authenticate the successful audit result and the exact accepted digest when making them available to the recipient.

## Open one item

Save the following as `demo-files/open.json`. The `expectedDigest` is the digest authenticated by the successful audit.

```json
{
  "batch": "batch.qubi",
  "authority": "owner.public.pem",
  "id": "research-batch",
  "epoch": 1,
  "inventoryDigest": "<inventoryDigest from issue>",
  "expectedDigest": "<accepted expectedDigest from audit>",
  "itemId": "report-01",
  "privateKey": "recipient.private.pem"
}
```

```sh
npm run qubi -- open demo-files/open.json demo-files/recovered.txt
cmp demo-files/report.txt demo-files/recovered.txt
```

The recipient verifies the pinned digest and the signed scope, unwraps the file key through the matching recipient entry, authenticates the body, and writes the recovered bytes. It relies on the trusted audit decision for full inventory coverage and the other recipients' entries.
