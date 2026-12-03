# Sandbox Hippius storage: reuse the VM storage-key module (step 1)

Status: draft design + first inert slice. Toby's direction: reuse the already-built
VM Hippius module, point it at sandboxes, hours not days. This doc records exactly
what is reusable, what is missing, and a first slice that ships now (off by default).

## What already exists on main (merged #929, 2 Dec 19:23Z)

- `broker/hippius.go`: the Hippius client. `createSubToken(ctx, name, bucket, prefix,
  ipAllowlist, expiresAt)` mints a read+write key for ONE folder (`prefix`) of ONE
  bucket until `expiresAt`. This is the exact "owner gets a key limited to their own
  folder" primitive. Pure client code, no VM coupling.
- `broker/hippius_signer_client.go`: the btauth/1 signer the client authenticates with.
- `broker/vm_storage*.go`: the VM folder records, `storageEnsure` (mint+deliver),
  `pickBucketLocked`, the storage/balance admin view. This part is `vmRecord`-coupled
  and is the VM half.

## What "point it at sandboxes" requires (the real delta, hours-scale)

A sealed sandbox is NOT a `vmRecord` in this broker; it goes through the sealed-room
admit path (`broker/allowance.go meteredCreate/admitCreate`, `catalog.go` templates,
`pin_only.go`, `escape_fresh_create.go`). So the VM storage wiring does not attach
as-is. But the reusable core (createSubToken + signer) is enough.

The sandbox slice:
1. On a sandbox create (or an explicit key request), the broker mints a folder-scoped
   sub-token for the OWNER's folder: `createSubToken(name, bucket, "sbx/<owner>", ipAllowlist, expiry)`.
2. The broker returns the rclone config (endpoint, region, bucket, prefix, access_key_id,
   secret) to the API, which hands it to the owner. The owner syncs with rclone in-sandbox.
3. No hotel change. No "short of local disk" fallback machinery needed for step 1.

## The one real decision (this is why it is not a pure one-liner)

`createSubToken` requires a non-empty `ipAllowlist`. VMs name the host's IP (it is
pinned). A sandbox owner syncs from their own machine over the internet, so the key can
be enforced to one owner IP (strong, breaks when they change IP) or left open
(`0.0.0.0/0`) with folder-scoping as the boundary (matches the VM key model where the
key already only reaches its own folder). Default proposal: `0.0.0.0/0` for step 1,
revocable by deleting the sub-token (the client has `listSubTokens` / revoke), matching
how a VM key is scoped to its folder. Decision owner: Toby/Spock.

## First slice (this PR, off by default)

A broker admin endpoint that, given an owner id, calls `createSubToken` for
`sbx/<owner>` and returns the rclone config. Inert and off unless the storage config is
present (same gate as VMs: hippius reader absent = nothing runs). API hand-off and the
console surface come next. Do NOT merge/deploy yet.

## Why NOT days

The only genuinely missing pieces are (a) a broker route that mints an owner-scoped
folder key (one handler calling the existing createSubToken) and (b) the API pass-through
to the owner. Both reuse existing code. The "4-6 days" estimate conflated this step-1 key
with the later on-demand local-disk fallback, which is the larger VM-style feature and is
NOT needed to give an owner a Hippius folder key today.

## Sequence
1. [this PR] broker admin key-mint endpoint for `sbx/<owner>` (off, draft).
2. API: sandbox owner storage-key route reusing the broker call (next PR).
3. Console/docs: how the owner uses rclone (after 1+2 green).
