# VM storage: Hippius as the disk fallback (tech spec r4, AB#1142 step 1)

**Status:** r4, 2 Dec 2026. Carries Toby's key decision ("yes key", Core 20490, 11:58Z) and Spock review r1 (B1, B2, fixes 1 to 4). Aligned with merged #918 (`broker/hippius.go`) and #922 (guest tool). Section numbers match r2, which #922 cites ("spec r2 4.2").
**r4:** 11.7 and 11.8 decided (Toby, Core 20526, "yes both"); 11.12 decided (Spock, #923); 4.1 delivers through a pending token so a failed or interrupted delivery retries (Reviewbot P2 on #923).
**Base:** main 4ce18fb; cathedral-router feature/gamma-gateway 00242ed; polariscomputer main 0255112. `STEP0 n` is line n of the step 0 results (2 Dec, outside this repo, as cited in `hippius.go:52`).
**Tags:** [V] read in code or step 0; [U] unverified; [E] estimate; [D owner] decision open. Paths are this repo's unless named.

## 0. Plan corrections found in code and step 0

| # | Plan says | Evidence | This spec |
|---|---|---|---|
| 1 | Local `/storage` "already built" | none in `room-kit/vm` or `room-kit/custom-guest` (grep) [V] | first boot makes it (5) |
| 2 | Token expiry renewed in place | sub-tokens: create, revoke, rotate only; rotate takes no body (openapi) [V] | renewal mints and delivers a new token (4.4) |
| 3 | `storage` field on vmRecord | `vms.json` decodes with DisallowUnknownFields (`vms.go:352-356`); the pool kept its own file for that (`vm_pool_state.go:17-21`) [V] | own file, in memory on the record (1.1) |
| 4 | "Disk is the only short resource" | host ledger raises disk before compute (`vm_capacity.py:1186-1190`) [V] | the 20 GiB retry is the test (2.2) |
| 5 | "Every VM host refuses" | create places on one host (`vms.go:1058,1299-1328`); a ledger refusal is final (`vms.go:1170-1177`) [V] | disk refusal: other hosts at full size first (2.2) |
| 6 | "From the host's IP only" | `ip_allowlist` stored, not enforced (STEP0 19, 39) [V] | not a control; prefix gate and expiry are (3.4) |
| 7 | `/v1/admin/storage/*` | no `/v1/admin` on the broker; other `/v1/` paths are guest-key routes (`main.go:3634`) [V] | `/v1/broker/storage/*` (6) |
| 8 | "The VM image changes once" | the key reaches the guest only by a host verb and mailbox slot (`vm_ctl.py:2310-2335`) [V] | host kit change too (4.2); Q4 |

## 1. State

### 1.1 Per-VM storage: `state_dir/vm-storage.json` (new `broker/vm_storage.go`)
- `vmStorage`: `VM`, `Kind` ("hippius"), `Bucket`, `Prefix` (`vm/<id>/`), `TokenID` (the delivered token, "" until the first delivery), `ExpiresAt` (its expiry, 4.4), `PendingTokenID` and `PendingExpiresAt` (minted, not yet delivered, 4.1), `PrevTokenID` (revoked at delete), `Seq` (last slot 6 seq used), `Created`, `OrderedDiskGiB` (2.3), `State` (`attaching`, `attached`, `deleting`), `RetryAt`.
- vmRecord (`vms.go:207-239`) gains `Storage *vmStorage \`json:"-"\``: memory only; nil means local. Local VMs never get an entry, so `vms.json` keeps today's shape and an older broker still starts on it.
- File `{"version":1,"vms":[...]}`: DisallowUnknownFields on read; writeFileDurable (`drains.go:76`, 0600) under `s.mu`, as savePoolStateLocked (`vm_pool_state.go:377-405`).
- **Load** in loadVMs after loadPoolStateAtStart (`vms.go:390`). Unreadable: OPS-ALERT, fallback off, no Hippius call, never overwritten (as `vm_pool_state.go:331-347`). An entry with no VM in `vms.json` goes to `deleting`.

### 1.2 Spaces and config
- `state_dir/hippius-buckets.json`: `{"version":1,"fallback_on":false,"buckets":[{"name","open","created"}],"post_day":"","balance_days":[{"day","usd"}]}` (last 8 days). Folder counts come from vm-storage.json, so they cannot drift. Not in `config.json`: a live write there makes every reload 409 (`reload.go:9-26`).
- `pickBucketLocked(pin)`: the pinned space if open; else the open bucket with the fewest entries, ties by name. None open: no fallback.
- New `hippius` config block (restart only, `reload.go:24-26`) beside `vms_enabled` (`main.go:317-322`), checked in validateVMConfig (`vms.go:137-204`): `api_url`, `s3_endpoint`, `s3_region`, `boot_disk_gib` (20), `hotkey_ss58` (public), `signer_socket`, `core_chat_id`, `topup_max_usd`, `balance_floor_usd`. No key and no key path (3.2).

## 2. Fallback branch (create path, `vms.go` createVM)

### 2.1 Gate: `storageFallbackLocked(req)`
- Config set, `fallback_on`, both state files loaded, the signer answering and under its cap, the master S3 key live (3.3), `req.DiskGiB > boot_disk_gib`, account not `pool:`, an open bucket, balance at or over the floor.
- The API sells 50, 100 and 150 GiB disk options (live 2 Dec; not re-read for this spec), so the gate can fire once step 2 ships.

### 2.2 Detection from today's answers
- **(A) Broker count:** after eviction (`vms.go:1059-1077`), before the 409 (`vms.go:1078-1082`), place again at 20 GiB. placeForLocked refuses on vCPU, memory, disk or ports (`vms.go:1314-1325`); only disk changed, so a place proves disk was the only short resource.
- **(B) Host ledger:** vmCallErr (`vms.go:552-557`) gains `resource`, set at the exit 5 map (`vms.go:580-586`; names `vm_capacity.py:119-120`).
  - In the refused branch (`vms.go:1170-1177`), on `no_vm_capacity` with `resource == "disk"` and the journal line written (`queue == nil`, `vms.go:1143-1153`): skip that host, place at full size elsewhere, then at 20 GiB.
  - At most 3 host create calls per request [E]; each may take 3 min (`vms.go:1138`). A 20 GiB retry refused on memory, asid or vcpu answers 409 as today; record and entry go (`vms.go:1172`).
- **Shape:** move `vms.go:1058-1187` into `createAttempt(disk, skip)` and loop. placeForLocked takes `skip`; placeLocked passes nil. Each attempt gets a new VM id (`vms.go:1146-1149,1172`).

### 2.3 Ordered size stays on the record (B2)
- **`rec.DiskGiB` is always the ordered size.** The API compares the broker's `(vcpus, mem_gib, disk_gib)` with the ordered row [V polariscomputer]: claim without proof (`customer_vms.py:1259`), `_claim_valid` (`:1324`), reconcile after a lost answer (`:1685`), the create answer (`vm_provisioning_broker.py:395`), the admission echo (`:362-365`, from `vms.go:1235`).
- **New `hostDiskLocked(r)`:** `boot_disk_gib` when `r.Storage != nil`, else `r.DiskGiB`, used in hostUseLocked (`vms.go:1276`), the only place the broker sums host disk [V grep]. With vm-storage.json unreadable every Storage is nil, so every VM counts full size: an over-count, which is safe.
- **Fallback create:** Storage is attached before `s.recs[id] = rec` (`vms.go:1092`), so the count and the place agree. The host call sends `--disk-gib <boot>` (`vms.go:1138-1140`; host takes 4 to 4096, `vm_ctl.py:1369`); the host's 20 stays inside `host_status` (`vms.go:846`), and the API reads the top-level field (`vm_provisioning_broker.py:128`). RequestHash and the reservation birth keep the ordered size (`vms.go:984-989,1115`), so a replay matches. The entry is saved before the `vms.json` save (`vms.go:1093`); a failed save drops it.
- **Claim:** the pool record stays 20 GiB through pick and claiming (`vm_pool_claim_route.go:105`, `vm_pool_keeper.go:41`); the entry, written at pick, holds `OrderedDiskGiB`.
  - poolClaimCommitLocked sets `rec.DiskGiB = OrderedDiskGiB` with the owner (`vm_pool_claim.go:306`); vmPoolClaimBirth (`:324-330`) uses the same value, so the journal checks (`vm_reservations_startup.go:237`, `vm_reservations_recovery.go:159`) see one size.
  - The keeper skips claimed VMs (`vm_pool_keeper.go:107-108,143-144`). While vm-storage.json is unreadable, a commit of a 20 GiB pool VM is refused (500, repeat).
- **Admission** (`vms.go:1210-1237`): same rule after eviction; adds `storage: "hippius"`, keeps `basis`, echoes the ordered size.
- **No token at create:** the VM is stopped and unpaid; the first authorize mints it (4.3).

## 3. Hippius client (`broker/hippius.go`, merged #918) and its signer

### 3.1 Auth: a btauth/1 signer service, not a token (B1)
- No API token on the account. Every management call is btauth/1, signed by the `gamma_pay` hotkey (sr25519), receiver pinned to `5G1Qj93F...zs6g` (router `suppliers.py:32`, STEP0 47-52) [V]. $0.001 per signed call; balance reads and S3 calls free (STEP0 52, 73) [V]. About 30 paid calls per Hippius VM-month [E].
- **The broker cannot hold this key.** It runs as `thinbroker` with `NoNewPrivileges=yes` (`thin-broker.service:6,24`), so neither it nor a helper it spawns can read a root-only file.
- **New `hippius-signer.service`** (`broker/hippius_signer/`, Python): own user; `LoadCredential=hotkey:/etc/hippius-signer/hotkey` (systemd reads the root-only file and hands it to this service alone); `PrivateNetwork=yes`, `NoNewPrivileges`, `ProtectSystem=strict`; bittensor-wallet 4.1.1 pinned by hash.
- **Socket** `/run/hippius-signer/sign.sock`, 0660, group `thinbroker`. Request `{method, target, body_sha256}`; answer the five `X-Bittensor-*` headers. The signer builds the payload (router `btauth.py:54-65`, pinned to STEP0 57's shape), makes the nonce and holds the receiver pin. It signs only targets under `/api/objectstore/` and `/api/billing/gamma/balance`: never an extrinsic, never a Gamma spend.
- **Daily cap** on paid signed calls, enforced in the signer: `max_paid_calls_per_day` (default 500 = $0.50 [E], Q14), UTC day, counter in its StateDirectory; balance reads not counted. Over the cap: refused. OPS-ALERT at 80% and at the cap.
- Why Python: it is the path step 0 proved (bittensor-wallet Keypair, router `btauth.py:41-50`, STEP0 49). Go has no sr25519 in stdlib, and we have not reviewed a Go library.

### 3.2 Key custody: decided
- **Decision** (Toby, Core 20490, "yes key"; Fred told and can still say "no key"): the `gamma_pay` hotkey lives on the broker host in a root-only 0600 file, `/etc/hippius-signer/hotkey`. Never inside a VM, never in `config.json`, never readable by `thinbroker`. Placed only when step 2 ships.
- **What the key can do:** sign `spend_gamma` of a deposit already minted to it (router `docs/AB1034_GAMMA_LANES.md:47-49`), but not mint (coldkey, Fred; router `READS-20261129.md:40`). The signer never spends: Gamma spend stays with Fred (6). If root on the host is lost, the exposure is the Hippius balance plus any unspent deposit, normally about 0 because Fred mints and spends in one sitting.
- Router staging uses the same hotkey (router `STAGING_HANDOFF_SPOCK.md:37`): one Hippius balance and floor for both.
- **"No key":** no folder can be made; the gate stays shut and disk-short VMs stay sold out, as today.

### 3.3 Master S3 key (deletes, sizes, bucket create)
- **Mint:** signed `POST /api/objectstore/master-tokens/ {name: "cathedral-broker-<unix>", expires_at: now + 7 d}` gives `{id, accessKeyId, secret}` (STEP0 59) [V]. Stored in `state_dir/hippius-master.json` (0600, thinbroker, writeFileDurable). Always one active: bucket create needs it (STEP0 45).
- **Rotation** (storage loop), under 2 days left or after a dead-key answer: mint; poll HeadBucket with the new key until 200 (up to 120 s); save and switch; revoke the old one at least 60 s later, over the 42 s master revoke lag (STEP0 40). A failed mint keeps the old key and retries each tick; OPS-ALERT under 1 day left.

### 3.4 Calls, and the change to merged #918
- **Kept:** createSubToken (`hippius.go:271`; `["read","write"]` at `:120`, STEP0 16-17 [V]; sends `ip_allowlist`, not a control), listSubTokens (`:333`), revokeSubToken (`:361`; 404 and 409 = done), createBucket (`:391`), bucketExists (`:415`), prefixSize (`:442`), deletePrefix (`:462`; reads per-key `Errors`, re-lists, fails if anything is left), SigV4 (`:919`), redaction (`:141-148`).
- **Change (step 2 PR):** apiCall (`:729-749`) takes the signer's headers instead of `Authorization: Token` (`:742`). Signing sits inside `build`, which `try` calls on each attempt (`:829`), so a retry gets a fresh nonce and counts against the cap. hippiusCredential (`:150-154`) drops `api_token`; loadHippiusCredential (`:224-254`) reads `hippius-master.json` (owner check `:235` kept). The header's Token claim (`:12,63-65`) goes.
- **Add:** mintMasterToken, revokeMasterToken, and gammaBalance: signed `GET /api/billing/gamma/balance?hotkey=<ss58>`, free. `credits/balance` did not move after real charges (STEP0 75) [V].
- **Prefix gate:** a sub-token is refused everywhere outside its prefix and bucket, 29 of 29 (STEP0 3, 26-35) [V]. A leaked VM key works from anywhere until revoked or `expires_at` (at most paid_through + 1 day).
- **Dead key:** `403 InvalidAccessKeyId` and `400 ExpiredToken` both (STEP0 41) [V]. Master: rotate; sub-token: wait for renewal. A minted secret stays in memory until the host write returns; files and journals hold token ids only.

## 4. Wiring

### 4.1 `b.storageEnsure(id)`, shared by claim, first boot and renewal
- Runs outside `s.mu` with its own `storageBusy[id]`; never takes `s.busy[id]` (`vms.go:1333-1350`), so no lifecycle call answers `vm_busy` because of it.
- **Needs a token when:** not `deleting`, `PaidThrough > now`, now past `RetryAt`, and `TokenID == ""`, `ExpiresAt < PaidThrough + 86400 - 43200`, or `PendingTokenID != ""`. `TokenID` and `ExpiresAt` change only after a delivery succeeds, so a failure leaves this true.
- **Steps:**
  1. A `PendingTokenID` left by a failed or interrupted delivery (its secret was memory only, 3.4): revoke it, clear both pending fields, save.
  2. Mint with `expires_at = PaidThrough + 86400`, name `cvm-<vm>-<unix>`. Save `PendingTokenID`, `PendingExpiresAt` and `Seq + 1` before the host write, so a restart finds the token and never reuses a seq.
  3. Host write (4.2) with that seq. On `written`: `PrevTokenID = TokenID`, `TokenID` and `ExpiresAt` from the pending pair, pending cleared, `attached`, save.
  4. On failure: revoke the pending token, clear it, `RetryAt = now + 10 min`. A restart between 2 and 3's save lands in step 1 on the next tick; if the guest had already applied that seq, its mount is refused until the re-mint lands (at most one tick).
- A lost create answer: listSubTokens by `cvm-<vm>-`, revoke any not in `TokenID`, `PrevTokenID` or `PendingTokenID`.
- **Callers (11.12):** the authorize hook (4.3, 4.4), the claim (4.2, after its own authorize), the loop and `POST revoke` (6). The last two mint only for a VM whose `DesiredState` (`vms.go:221`) is `starting` or `running`; a stopped VM waits for its next authorize. A mint that breaks this rule is refused with an OPS-ALERT. Teardown (revoke, deletePrefix) is exempt.

### 4.2 Claim (premade) and the slot 6 channel
- **Pick:** a claim takes an exact shape today (`vm_pool_claim_route.go:105`). New: when none is found (line 409), the gate passes, and a local VM would not place either (placeLocked at full size fails and poolEvictPickLocked finds no host, `vm_pool_evict.go:189`), pick at disk 20 via `poolClaimPickLocked(claim, vcpus, mem, 20)` (line 82). The entry (`attaching`, `OrderedDiskGiB`) is written before the front is asked; moving to the next VM drops it. Pool shapes: 2 vCPU / 4 GiB now (11.8).
- **SSH key** stays in the front-signed assign record (`vm_pool_claim.go:67`, `vm_pool_claim_route.go:221-239`). Storage stays out: the front would sign a secret, and Hippius would sit inside the under-1 s click.
- **After hand-over:** the 201 is written (lines 416-417), then `go b.storageEnsure(id)`. The claim's authorize (lines 247-253) has already set PaidThrough.
- **Channel:** new host verb `vm-ctl.sh storage <id>`, body on stdin like assign (`vm_ctl.py:2326-2333`; COMMANDS line 112). It writes mailbox kind 6 at 320 KiB under the VM lock, in any state. Slots 0 to 5 end at 320 KiB of 1 MiB (`vm_mailbox.py:41-43,197-199`); launch zeroes slot 5 only (`launch-vm.py:200-215,322`).
  - Body at most 4096 bytes: `{schema "cathedral.vm.storage/v1", vm_id, seq, endpoint, region, bucket, prefix, access_key_id, secret_access_key, expires_at}`, as the guest reads it (`vmstorage/record.go:31-34`). The answer is `{name, seq, written}`, never the body.

### 4.3 First boot (on demand)
- Create writes the entry with no token. The first accepted authorize calls storageEnsure after its 200 (`vms.go:1444-1450`). The guest polls every 30 s, so slot 6 may land before or after the first start.

### 4.4 Renewal: `expires_at` follows paid_through + 1 day
- Same hook on every accepted authorize. The claim's own authorize (`vm_pool_claim_route.go:248`) finds no entry yet, so nothing runs. With 12 h slack: about one mint a day per Hippius VM, none for an unpaid VM, no new timer. The old token lapses at its own `ExpiresAt`.

### 4.5 Delete
- **Step 4b** in deleteSteps (`vm_history.go:968`), after the host delete (`:1086-1104`), before the tombstone (`:1106`): mark the entry `deleting` (durable), then one try: revoke `TokenID`, `PrevTokenID` and `PendingTokenID`, deletePrefix, drop the entry. A Hippius failure never fails the delete; the loop finishes it. The disk holding the crypt key is gone after step 4, so teardown is about cost, not secrecy. Pool retire uses the same path (`vm_pool_keeper.go:264`).

### 4.6 Storage loop
- `go b.vms.storageLoop(ctx)` beside the VM loops (`main.go:3809-3817`), every 10 min: storageEnsure past `RetryAt`; teardown of `deleting` entries; master rotation (3.3); hourly balance sample; daily size pass per bucket (8).

## 5. VM side (Ubuntu 24.04 bundle)
- **Merged #922:** `cmd/cathedral-storage` (`sync`, `export-key`), `internal/vmstorage`, three units; not in any image yet (`docs/VM_GUEST.md:20`). Kind 6 framing lives in `vmstorage/record.go`, not `vmassign`, whose bytes the initrd pins (`record.go:24-28`).
  - Sync (timer, 30 s): on a new `seq`, make the crypt key once (`/var/lib/cathedral-storage/key`), write `rclone.conf`, restart the mount; on the first record, move local `/storage` files into the mount.
  - Mount: rclone crypt over `hippius:<bucket>/vm/<id>/` at `/storage`, retried every 30 s while Hippius is down or the key is dead. Config per step 0 (`vmstorage/rclone.go`): path style, region `decentralized`, `no_check_bucket`, `list_version = 2`, remote ending in `/`.
  - `sudo cathedral-storage export-key` prints the crypt section. Cathedral never holds the key.
- **Image (step 3):** `rclone` and `fuse3` join BASE_PKGS (`build-bundle.sh:35`), pinned by the snapshot and `packages.lock`; the units are enabled with the others (`build-bundle.sh:248`). [U] rclone 1.60 against Hippius on a real VM (Q10).
- **Local `/storage`:** first boot makes it (0755, the VM user's) in `internal/vmroot/tree.go`, beside the user it creates (line 117).

## 6. Admin API (new `broker/vm_storage_admin.go`)
- `/v1/broker/storage/...` routes to `handleStorageAdmin` in ServeHTTP beside the VM routes (`main.go:3626-3629`), before the catch-all (`main.go:3634`). isOperator (`hotels.go:301-308`); the read key (`hotels.go:322`) gets the GETs only.

| Route | Body | Does |
|---|---|---|
| `GET spaces` | | `[{name, open, created, folders, gib_used, read_at}]`, `fallback_on`, `hippius_vms`; gib_used cached 10 min |
| `POST spaces` | `{name, action: create\|open\|close}` | create: name `^cathedral-vm-[a-z0-9-]{3,40}$`, createBucket, open. close: no new folders |
| `POST assign` | `{vm, space}` | only while the entry is `attaching` with no token; else 409 `folder_exists` |
| `POST revoke` | `{vm}` | revoke `TokenID`, `PrevTokenID` and `PendingTokenID` at once and clear them, so 4.1 re-mints and delivers (11.12) |
| `POST fallback` | `{on}` | the switch (9) |
| `GET balance` | | `{remaining_usd, read_at, floor_usd, daily_use_usd, days_left, signed_calls_today, cap}` |
| `POST topup` | `{usd, by}` | a request for Fred, below |

- **Top-up: prepared, Fred signs (option b). The broker never spends Gamma.** `0 < usd <= topup_max_usd` (default 20, router `service.py:25`). The route appends `{at, by, usd, balance_before, state: requested}` to `state_dir/hippius-topups.jsonl` and posts to Fred's chat the command to run, `gamma_topup_plan.py hippius X --hotkey-name gamma_pay`, which re-checks the pin live and prints the mint and spend (router `scripts/gamma_topup_plan.py:1-8,44-61`).
- The balance sampler closes the line `done` when the balance rises by at least X within 24 h, else `expired`. `by` is the panel user; the operator key is shared, so it is recorded, not proven.
- **Panel:** the console admin page calls these routes through the API (polariscomputer, file [U]).

## 7. Console label, board count, Core post
- **Label:** view (`vms.go:764-790`) and claimViewLocked (`vm_pool_claim.go:344`) add `"storage": {"kind", "state"}`. Bucket, prefix and token ids never leave the broker. The console shows "Storage: local" or "Storage: Hippius" [U file].
- **Board:** addHostBlock (`host_probe.go:129`) adds `"storage": {"hippius_vms", "fallback_on", "balance_usd"}` to `GET /v1/broker/capacity`, readable with the read key (`broker/README.md:1284`).
- **Core post:** on the first fallback create or claim of the New York day, `b.alerts.send("STORAGE", core_chat_id, ...)` (`alerts.go:214`): "First Hippius fallback today: VM <id>, <N> GiB, local disk full on <hosts>." `post_day` is saved first, so a restart never repeats it. `core_chat_id` defaults to `alerts.ops_chat_id` (`alerts.go:109`).

## 8. Failure handling

| Case | Behavior |
|---|---|
| Hippius down at claim, first authorize or renewal | The claim (201) or authorize answers as today; ensure runs after. Entry keeps `RetryAt`; the loop retries. The guest mounts when slot 6 lands. A paid VM whose token has under 6 h left raises an OPS-ALERT |
| Signer down or over its cap; master key dead and not rotated | The gate closes: new disk-short creates are sold out as today. Renewals wait. OPS-ALERT. Live VM keys work until they expire |
| 402 or balance under the floor | The gate closes. Core alert once a day; panel |
| Slot 6 host write fails, or the broker restarts before it | Pending token revoked; `TokenID` and `ExpiresAt` unchanged, so the loop re-mints after `RetryAt` with a higher seq (4.1) |
| Delete fails partway | Entry `deleting`; each step idempotent (revoke 404, empty list = done). The loop retries; OPS-ALERT after 24 h. The VM delete answers 200 |
| Leaked VM key | Works from anywhere, prefix only, until revoke or `expires_at`; the data is ciphertext. `POST revoke {vm}` ends it and re-mints (6, 11.12) |
| Create outcome unknown | The entry stays with the `creating` record; DELETE clears both (`vms.go:1181-1186`) |
| State file unreadable | Fallback off, no Hippius calls, full-size disk count (2.3), OPS-ALERT, never overwritten |
| Folder over its ordered size | Daily pass, one listing per bucket grouped by prefix; over 110% is an OPS-ALERT. Sub-tokens have no quota. v1 alerts only; phase 2 blocks writes (11.7) |
| Fred says "no key" | Signer not installed; the gate stays shut; VMs stay sold out on disk as today |

## 9. Rollback
- **The switch:** `POST /v1/broker/storage/fallback {"on": false}`, saved in `hippius-buckets.json`; applies to the next create, claim and admission, no restart, no `config.json` write. Disk-short creates then answer 409 `no_vm_capacity` as today. Existing Hippius VMs keep renewals and deletes.
- **Binary rollback:** `vms.json` keeps its shape, so today's broker starts. It ignores the new files and counts every VM at its ordered size (an over-count). Tokens lapse at `ExpiresAt`; folders wait for a newer broker.
- **Key removal:** stop `hippius-signer` and delete `/etc/hippius-signer/hotkey`. The gate shuts; live keys lapse within 1 day after their paid_through.
- **Host kit and image:** the `storage` verb and slot 6 are used by Hippius VMs only.

## 10. Tests

| File | Unit tests |
|---|---|
| `broker/hippius_signer/test_signer.py` | payload bytes equal STEP0 57 and router `btauth.py:54-65`; receiver pin fixed; a target outside the allowlist refused; the cap counts paid calls only, survives a restart, refuses at the limit; key never in an answer, log or error; no start without the credential |
| `broker/hippius_test.go` (extend #918's) | apiCall carries the signer's headers and no Authorization; a retry asks for a new signature; signer refusal or cap: typed error, no Hippius call; master mint, HeadBucket check, revoke at least 60 s later, failed mint keeps the old; gammaBalance signs the query; `InvalidAccessKeyId` and `ExpiredToken` both dead |
| `broker/vm_storage_test.go` | missing files = empty; unknown field = fenced, start not stopped; local VMs leave `vms.json` byte-identical; pick = fewest folders among open; hostDiskLocked: 20 with an entry, ordered size without, full size for all when the file is unreadable |
| `broker/vm_storage_fallback_test.go` | disk-only by count: ordered `disk_gib` on the record, host call `--disk-gib 20`, host disk counted 20; vCPU short: 409 as today; ledger disk on A: full size on B first; ledger memory at 20 GiB: 409, no entry; 3-call cap; fallback off = today's answers; `pool:` never; replay same VM; admission echoes the ordered size, `basis` kept |
| `broker/vm_storage_api_shape_test.go` (B2) | top-level `(vcpus, mem_gib, disk_gib)` equals the order for each API check: claim 200 without proof (`customer_vms.py:1259`), claim 201 with proof (`:1324`), `GET /v1/broker/vms?account=` after a lost create (`:1685`), create 201 (`vm_provisioning_broker.py:395`); journal birth and record carry one size |
| `broker/vm_storage_wiring_test.go` | mint after authorize with `expires_at` = paid_through + 1 day; none inside the slack; host write fails: pending revoked, `TokenID` and `ExpiresAt` unchanged, the loop delivers after `RetryAt`; restart with a pending token: revoked, re-minted, higher seq; loop mint for a stopped VM: refused, OPS-ALERT; Hippius down: authorize 200 and `RetryAt`; no `vm_busy` for a start right after; claim fallback only when full size and eviction both fail; 201 before any Hippius call; delete revokes both tokens and empties the prefix; down at delete: 200 and `deleting`; restart resumes |
| `broker/vm_storage_admin_test.go` | 401 without the operator key; read key refused on POST; topup over the limit 409; a request is journaled and posted, never spent; `done` on a balance rise, `expired` after 24 h; assign after the folder exists 409; revoke ends all three tokens and a new one is delivered; Core post once a day across a restart |
| `room-kit/vm/tests` | `storage` writes slot 6 only; over 4096 bytes or another `vm_id` refused; body never echoed; launch leaves slot 6 alone; the body parses with `vmstorage/record.go` vectors |

**End-to-end** (Frankfurt canary, staging broker, signer and API, a test space):
1. The broker (thinbroker) reaches the signer socket under `ProtectSystem=strict` (`thin-broker.service:25`) [U], and cannot read `/etc/hippius-signer/hotkey`.
2. Set staging `max_disk_gib` so 100 GiB does not fit. Order 100 GiB through the API: the broker answers `disk_gib: 100`, `storage.kind: hippius`, `host_status.disk_gib: 20`, and the API records the VM (`customer_vms.py:1259,1324,1685` checks pass).
3. Start, SSH in, write 1 GiB to `/storage`. Hippius shows only ciphertext under `vm/<id>/`.
4. Stop and start: the mount returns. An authorize past the slack mints a new token; the mount keeps working.
5. Delete: the old key is dead (403 or 400) and the prefix lists empty. Signed calls for the run equal the signer's count.

## 11. Open questions
1. [U] Hippius: will `ip_allowlist` be enforced? Until then it is not a control.
2. [D Fred] Ask Hippius for a sub-token `expires_at` update; until then renewal mints a new token.
3. [U] Is S3 storage billed from the gamma-funded balance? Signed calls are (STEP0 73); storage was too small to see.
4. [D Toby] The `storage` verb and mailbox kind 6 need a VM host kit roll. Are VM host kits inside the AB#1115 freeze?
5. Decided: key custody (3.2). Reopens only if Fred says "no key".
6. [U] Python 3 and bittensor-wallet 4.1.1 on the broker host, for the signer only (top-ups run on Fred's machine).
7. Decided (Toby, Core 20526, "yes both"): over quota, v1 alerts only (8); phase 2 blocks writes.
8. Decided (Toby, Core 20526): premade Hippius claims use 20 GiB `vm_pool` entries in 2 vCPU / 4 GiB now, and 4 vCPU / 8 GiB when Frankfurt has room.
9. Done: 50, 100 and 150 GiB disk options are live on the API.
10. **[Gate] rclone speed from Frankfurt (and Chicago A) before step 3's canary** (not run in step 0, STEP0 9): MB/s, p50 and p95 per file.
11. [U] The Core chat id, if Core is not `alerts.ops_chat_id`; Fred's chat for top-up requests.
12. Decided (Spock, #923): accept the unsigned slot 6 for v1. A token read on the host or by the customer reaches only that VM's prefix, until expiry, and the data is ciphertext whose key stays in the VM. Plus `POST revoke {vm}` (6), the short expiry of 4.4, and an OPS-ALERT on any mint for a VM that is not running (4.1).
13. [U] polariscomputer files for the label, the panel and passing `storage` through.
14. [D Fred] `max_paid_calls_per_day` default 500 ($0.50/day) [E]. Router staging spends from the same balance (3.2).
