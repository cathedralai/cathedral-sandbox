# cathedral_sealed_hotels_v2

Wave 3A (SEC-08 A1, SEC-07 A3/A4). Code: `cathedral/sealed_hotels_v2.py` (publisher side and verifier),
`room-kit/verify_sealed_hotels.py` (standalone customer verifier), `broker/signed_list_verify.go` (broker),
`room-kit/verify_receipts.py --approved-list-schema v2`, `room-kit/verify_audit_bundle.py`.
v1 (`docs/SEALED_HOTELS_V1.md`) stays readable until the cutover below.

## Why v2

- **KMS size limit.** v1 signs the whole canonical document. AWS KMS `Sign` with `MessageType=RAW` takes at most
  4,096 bytes (about 10 hotels). v2 signs a fixed 59-byte input, so the list size no longer depends on KMS.
- **Zero-downtime key rotation.** `sealed-hotels-local-1` expires on 2027-02-15. v2 carries up to four signatures,
  so the publisher can sign with the old local key and the new KMS key while verifiers move from one pin to the other.
- **Signed policy per hotel.** Per-generation TCB floors and per-hotel capability flags are signed with the list,
  so a verifier no longer needs them as local flags.

## Document

```json
{
  "schema": "cathedral_sealed_hotels_v2",
  "release": 12,
  "generated_at": "2027-01-10T11:00:00Z",
  "valid_from": "2027-01-10T11:00:00Z",
  "valid_until": "2027-01-11T11:00:00Z",
  "min_tcb": {
    "genoa": {"bl": 9, "tee": 0, "snp": 23, "ucode": 72},
    "turin": {"fmc": 1, "bl": 1, "tee": 1, "snp": 3, "ucode": 72}
  },
  "hotels": {
    "nc-sealed": {
      "chip_id": "<128 lowercase hex>",
      "generation": "genoa",
      "measurements": ["<96 lowercase hex>"],
      "capabilities": {"guest_tls": true, "sealed_exec": true, "sealed_secrets": true, "sealed_stream": false}
    }
  },
  "signatures": [
    {"key_id": "sealed-hotels-kms-2", "algorithm": "ed25519", "value_base64": "..."},
    {"key_id": "sealed-hotels-local-1", "algorithm": "ed25519", "value_base64": "..."}
  ]
}
```

Rules (all verifiers):

- Bytes are canonical JSON of the whole document (sorted keys, no spaces, ASCII escapes); at most 64 KiB.
  Duplicate keys, floats, unknown and missing fields are refused.
- `min_tcb`: generations `milan`, `genoa`, `turin`. Milan and Genoa name `bl`, `tee`, `snp`, `ucode`; Turin also
  `fmc`. Integers 0 to 255. Byte offsets are `room-kit/verify_receipts.py` `TCB_COMPONENTS` (Milan uses Genoa's).
- Every hotel names its `generation`, and `min_tcb` must have a floor for it. A Turin `chip_id` is 8 bytes followed
  by 56 zero bytes (the Turin CHIP_ID layout).
- `capabilities` names exactly `guest_tls`, `sealed_exec`, `sealed_secrets`, `sealed_stream`, each `true`/`false`.
- Times, 24 h maximum age, `valid_from`/`valid_until` and the rollback / equivocation rule are v1's.

## Signing input (59 bytes)

```
b"cathedral_sealed_hotels_v2\x00"            27 bytes, domain separation
SHA-256(canonical JSON without "signatures")   32 bytes
```

Each signature is pure Ed25519 over these 59 bytes (`AwsKmsSigner`: `MessageType=RAW`, `ED25519_SHA_512`). A v2
signature cannot be replayed as a v1 signature: v1 signs canonical JSON, which starts with `{`.

## Signatures and rotation

- 1 to 4 entries, sorted by `key_id`, no `key_id` twice.
- A signature by a **pinned** key that does not verify refuses the list.
- A signature by a key the verifier does **not** pin is ignored.
- A pinned key counts only if its closed pin window holds `generated_at` and the check time.
- At least one signature must count.

Rotation plan (no downtime, each step reversible):

1. Fred creates the KMS key (`ECC_NIST_EDWARDS25519`, `SIGN_VERIFY`) and publishes its fingerprint next to the old
   one in `docs/keys/` and on the card. Add the pin `sealed-hotels-kms-2` to `docs/keys/sealed-hotels-pins.json`,
   `room-kit/verify_sealed_hotels.py` `PINNED_KEYS` and `broker/signed_measurements.go` defaults (one PR, reviewed).
2. Publisher signs v2 with both keys. Verifiers with either pin pass. Old verifiers that only read v1 keep reading
   the v1 list, which the publisher keeps publishing in parallel until step 4.
3. Brokers: watch `signed measurements: verified and loaded` on the canary, then one broker at a time.
4. Cutover: set broker `signed_measurements_refuse_v1: true`, customers use `--refuse-v1`; stop the v1 publication.
5. After 2027-02-15 the old pin's window is closed; the KMS signature alone carries the list. Drop the local key.

Rollback at any step: publish v1 again (verifiers accept v1 by default until step 4) and unset
`signed_measurements_refuse_v1`.

## Verifiers

- Customer: `python3 verify_sealed_hotels.py release.json [--pins pins.json] [--refuse-v1] [--json]`.
- Report + list: `verify_receipts.py --attestation att.json --ark-sha256 PIN --approved-list release.json
  --approved-list-schema v2 --hotel ID [--require-capability sealed_exec] [--check-ark-crl [--ark-crl crl.der]]`.
  v2 adds: the signed generation must be the report's CPUID processor; all four TCBs (current, reported,
  committed, launch) must reach that generation's signed floor; each required capability must be signed true.
- Offline audit: `verify_audit_bundle.py verify-bundle --offline BUNDLE_DIR` (layout in the script header). No
  network at all; the CRL and certificates are judged at the bundle's admission time.
- Broker: `signed_measurements_url` + `signed_measurements_admission` read v1 and v2 with the same rules
  (`broker/signed_list_verify.go`). `signed_measurements_refuse_v1` (default `false`) is the cutover flag.

## Hardening that ships with v2 (all verifiers)

- Broker default path (`signed_measurements_admission`): `valid_from`/`valid_until`, closed pin windows, canonical
  bytes and exact schema are now enforced (before: signature and an optional pin window only); release is monotonic
  (rollback and same-release-other-bytes refused); a list past `valid_until` or 24 h old never admits (local pin
  fallback only); a hotel id the list does not name is refused (the cross-hotel `c.all` fallback is gone).
- Every sealed admission and fresh report: VMPL 0 and no migration agent (MIGRATE_MA, policy bit 18), in the
  broker and in `verify_receipts.py`, not only under the strict flags.
- AMD ARK CRL: `verify_receipts.py --check-ark-crl [--ark-crl FILE]`; broker `amd_verifier.check_ark_crl`
  (default off). Turin (CPUID family 0x1A) is read everywhere; its ARK pin is in `broker/amd_chain.go` and
  `cathedral/verify/snp.py`.
