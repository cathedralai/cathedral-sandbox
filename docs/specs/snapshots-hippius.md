# Room snapshots on Hippius, with expiry and restore (tech spec r1, AB#1187)

**Status:** r2, 7 Dec 2026. Spec for review; step 1 code (a sealing module, not wired, switch off) is in the same PR.
**r2:** Toby's decisions (Core 22618/22619) on the four open questions: the 54 snapshots on nc-sealed-2 get both an owner note and a no-early-wipe update rule (9.1); banner + email 24 h before expiry (4); offload after 24 h unused or at 75% disk (2.3); escrow for cross-hotel restore is Fred's call (3.2). The 54 were read (0.13): their own bytes are small, the base images they pin are not.
**Base:** main 61e2f87.
**Asks:** Toby (reliability plan item 5, the 75% disk tier), msg3 "nc-sealed-2's disk is held by 54 customer snapshots".
**Later:** restore on another hotel is AB#897; this spec leaves room for it (8).
**Tags:** [V] read in code at the base; [U] not checked; [E] estimate; [D owner] decision open.

## 0. What is true today

| # | Fact | Evidence |
|---|---|---|
| 1 | A snapshot is two things: a `docker commit` image `cathedral-snap-<id>:latest` with the owner label, and a gzip tar of the room's `/work` (a bind mount, so not in the image) | `sandbox_guest.py:4122-4229` [V] |
| 2 | The tar sits in the provider's temp dir (`tempfile.mkdtemp` under `TMPDIR=$ROOM_DATA_DIR/work`); the image sits in the room daemon's store on the same disk | `sandbox_provider.py:498,1451`; `install.sh:435` [V] |
| 3 | The snapshot **records are in hotel API memory only**. `close` removes the temp dir (`sandbox_provider.py:2730`); after a start, `_reconcile_snapshot_images` removes every `cathedral-snap-*` image no record names (`sandbox_guest.py:5139-5155`). So a snapshot does not outlive a hotel API restart, let alone a guest restart or kit update | [V] |
| 4 | The disk is the scratch disk (fresh key per boot, `guest-boot.sh:53-56`) or the data volume where it opens (key bound to the build, `sealed-data.sh`) | [V] |
| 5 | Expiry exists: `ttl_seconds`, default 7 days, max 30 days (`sandbox_api.py:82-83`). Expired records go at the next list or sweep, their images at the next sweep (`sandbox_guest.py:5122-5137`). No notice is sent | [V] |
| 6 | Store cap per hotel: 100 GiB of layer + tar bytes (`CATHEDRAL_SANDBOX_SNAPSHOT_MAX_BYTES`) and 1,000 records (`MIN_SNAPSHOTS`, the floor the contract promises, used as the cap); over it: 429 `snapshot_store_sold_out` | `sandbox_provider.py:167-169,1440-1447` [V] |
| 7 | The receipts front signs each snapshot (`cathedral_snapshot_content_v1`: image id, work tar sha256, size) and remembers it in memory per boot. A fork of an id this boot did not sign is refused unsent, 404 | `room_receipts.py:2734-2749,3291-3304,3950-3966,4011` [V] |
| 8 | The broker id of a snapshot is `<hotel>.<snap id>`; a fork is placed only on that hotel (`pl.only`) | `broker/images.go:653` [V] |
| 9 | `roll.sh` refuses to roll a hotel that holds snapshots unless the operator accepts the loss; the broker lists them per guest | `ops/roll/roll.sh:286-300`, `broker/hotel_snapshots.go` (#991) [V] |
| 10 | The image GC never removes a snapshot image (owner label), so image cleanup cannot free snapshot bytes | `room_image_gc.py:139` [V] |
| 11 | Hippius already serves VMs (`vm/<id>/`) and sandbox extra disks (`sbx/<room>/`): spaces, the btauth signer (`gamma_pay` hotkey, root-only on the broker host), the master S3 key and its rotation, scoped sub-tokens (prefix-gated, 29 of 29, max 7 days), teardown by prefix. rclone 1.76.0 (upstream zip, sha256 pinned) is the client that works with Hippius (1.60.1 fails on `x-amz-acl`) | `broker/hippius.go`, `vm_storage*.go`, `room_storage.go`, `room-kit/vm/build-bundle.sh:35-43`, `docs/VM_HIPPIUS_STORAGE_SPEC.md` [V] |
| 12 | Encryption pieces in the guest already: AES-256-GCM and X25519 envelopes (`room_receipts.py:887-920`, `volume_agent.py:212-225`), the SNP derived key (`sealed_data_key.py`), the proposed attested rekey of the data volume before a roll (`SEALED_DATA_VOLUME.md` phase 2, not built) | [V] |
| 13 | **The 54 on nc-sealed-2** (read-only GETs, 7 Dec ~10:50Z: broker `GET /v1/broker/hotels/nc-sealed-2/snapshots`, then the customer guest's `GET /v1/snapshots`): all 54 belong to broker guest `cathedral-customer-sealed` (the customer API, environment `production`), all made by the API (names `cts-<row>`) between 6 Dec 22:59Z and 7 Dec 05:36Z, all with a TTL of 7 days + 1 h. So all end on their own by **14 Dec 06:36Z**. Their own bytes (commit layers + `/work` tars) total about 0.14 GiB. What holds the disk is the **base images they pin**: about 45 distinct bases, about 141 GiB (an image a snapshot was committed from cannot lose its layers while the snapshot image exists, and the image GC skips snapshot images, `room_image_gc.py:139`). The per-snapshot list (ids, API row ids, expiry) is kept outside this repo | [V] read |
| 14 | The customer API keeps its own snapshot rows, expiring 1 h before the hotel's TTL (`HOTEL_TTL_MARGIN_SECONDS`), and its sweeper deletes them first; a fork the broker answers `snapshot_not_found` marks the row `snapshot_lost` | polariscomputer `polaris/services/cathedral_sealed_snapshots.py` [V] |

Two consequences of 0.13: offloading must free the snapshot **image** (so its base layers can go), which is why the upload saves the whole image (2.2); and the freed space is mostly base images, not snapshot bytes. So the real gap is wider than "disk": a snapshot is lost at any hotel API restart. Hippius with a durable catalog fixes both: it frees the disk and it lets a snapshot outlive the boot that made it.

## 1. Goals and limits

- Free the hotel disk from snapshot bytes (the 75% tier of the space plan), without ever deleting a customer snapshot that has no verified copy.
- A snapshot outlives a hotel API restart and a guest restart (same build) in step 2, and a kit update in step 4.
- The snapshot is encrypted inside the sealed guest before it leaves it. The host, Hippius and the broker hold only ciphertext and wrapped keys they cannot open.
- Expiry stays the customer's `ttl_seconds`; the Hippius copy ends at the same moment.
- Every new behaviour behind a switch that defaults off. Merging changes nothing live; a measured image changes only when the hotel API pin moves.
- Not in scope: restore on another hotel (AB#897, 8), customer-held keys, longer retention than 30 days (a pricing decision).

## 2. Data flow

### 2.1 Capture (unchanged answer)
The snapshot call works as today and answers as today: pause, tar, commit, unpause, record. Nothing new is on the customer's path.

### 2.2 Upload (new, in the background, in the guest)
A worker thread in the hotel API (`sandbox_guest.py`), one upload at a time per hotel [E: a second one adds little on one uplink]:
1. Pick the oldest record in state `local` (2.5). A snapshot is uploaded once, soon after capture, so that a copy exists before the next restart, not only when the disk is full.
2. Make a per-snapshot data key `dek` (32 random bytes, `os.urandom`).
3. Stream three objects, each sealed with `dek` (3.1) and written with `rclone rcat` to `hippius:<bucket>/snap/<hotel>/<snap id>/<name>`:
   - `work.tar.gz.sealed`: the exact tar bytes (so the work sha256 the receipt signed still holds after restore);
   - `image.tar.sealed`: `docker save cathedral-snap-<id>:latest` (all layers: a restore then needs no pull, no registry login, no base image on the hotel; size choice in 10);
   - `manifest.sealed`: JSON with the record (id, name, labels, created_at, ttl_seconds, size_bytes), the owner (guest owner id and the sha256 of the creating API key, never the key), `committed_image_id`, `work_archive_sha256`, the plaintext and sealed sizes and sha256 of both objects, and the snapshot receipt bytes the front signed (7).
4. Verify (3.3). Only then is the record `stored`.
5. rclone runs with its config in environment variables (`RCLONE_CONFIG_HIPPIUS_*`) of the child process only: never argv, never a file, never a log. Options as the VM guest (`vmstorage/rclone.go`): path style, region `decentralized`, `no_check_bucket`, `list_version = 2`.

### 2.3 Free the local copy (the 75% tier)
In the existing sweep (`sandbox_guest.py:5092`), when the switch is on:
- A `stored` snapshot not used by a fork for `snapshot_cold_after` (default 24 h) is made `cold`: its tar is deleted and its image removed (`_remove_snapshot_image`). The record stays, with sizes, so list and delete answer as before.
- Decided (Toby, Core 22618/22619): offload after 24 h unused, or at 75% disk.
- At or over `snapshot_offload_pct` of the data disk (default 75, bounded 60 to 90 in code), `stored` snapshots are made `cold` oldest-used first regardless of age, until 70%.
- Never: a snapshot in `local`, `uploading` or `failed`; a snapshot a fork is unpacking or pinned (`_ForkPin`); a snapshot whose verify (3.3) has not passed in this boot or, after an import, whose manifest has not been read back.
- The 100 GiB store cap counts local bytes only. A `cold` snapshot counts 0 locally; a separate remote cap (default 500 GiB per hotel [E], 10) refuses new snapshots with 429 as today when Hippius is full for this hotel.

### 2.4 Restore on the same hotel (fork of a `cold` snapshot)
1. The fork is admitted as today (owner check, receipts front `admit_fork`).
2. The room enters the existing `creating` state ("its snapshot files are still being unpacked", `sandbox_provider.py:640`). The worker fetches `manifest`, `image`, `work` with `rclone cat`, opens each stream (3.1), checks sizes and sha256 against the manifest, `docker load`s the image and checks its id equals `committed_image_id`, writes the tar to its old path and checks `work_archive_sha256`. The record is `stored` again (local and remote).
3. The fork then runs the existing unpack and start. Any check that fails: 409 `snapshot_corrupt` as today, nothing started, the remote copy kept.
4. Hippius down or no live key: the fork answers 503 `snapshot_fetch_unavailable`, `retry_after` 30. Never a "sold out".
5. A restored copy goes `cold` again after `snapshot_cold_after` without forks.

### 2.5 States of one snapshot (hotel API, in memory, rebuilt by import 2.6)
`local` -> `uploading` -> `stored` (local + remote) -> `cold` (remote only) -> `fetching` -> `stored` ...; `failed` (upload failed 3 times; stays local, retried hourly, alert); `deleting`. Expiry or a customer delete from any state.

### 2.6 Import after a restart (the catalog)
The hotel forgets everything at a restart (0.3). The **broker** keeps a catalog, `state_dir/snapshot-store.json`, own file like `sandbox-storage.json` (DisallowUnknownFields, an older broker ignores it): per snapshot `{hotel, guest, snap_id, bucket, prefix, state, created_at, expires_at, sealed_bytes, key_wraps}`. `key_wraps` are the wrapped data keys (4), opaque to the broker. No secret, no plaintext sizes beyond what list already shows.
- The hotel reports each change (`stored`, `cold`, `deleted`) in its answer to the broker's existing per-guest snapshot list (`hotel_snapshots.go`), so the broker learns it by polling; no new push channel.
- After the hotel API (re)starts and the broker sees a new boot (the binding changes), the broker posts that hotel's catalog lines, per guest, to a new route `POST /v1/snapshots/import` (operator key, sealed guest TLS only). The hotel opens each `key_wrap` it can (4), reads the manifest, checks it names this hotel and the guest asking, and makes a `cold` record with the original id, name, labels, created_at and ttl. A line whose wrap it cannot open stays in the catalog as `unopenable` (shown to ops, never deleted by this path).
- The receipts front learns the import (7) so a fork of an imported id is admitted.

### 2.7 Delete and expiry
- Customer delete: as today on the hotel; the record goes at once. The broker marks the catalog line `deleting` (from the hotel's answer) and its storage loop deletes the prefix with the master key (`deletePrefix`, re-lists until empty), as for `sbx/`. The hotel's key never needs delete rights.
- Expiry: `expires_at = created_at + ttl_seconds`, as today. The hotel drops the record at expiry (today's sweep); the broker deletes the prefix at `expires_at` + 1 h grace, even if the hotel is down or gone. So nothing on Hippius outlives the customer's TTL by more than one loop tick (10 min) plus the grace.
- Hippius has no lifecycle rules we rely on [U]; the broker loop is the only deleter, and its daily size pass alerts on any `snap/<hotel>/<id>/` prefix with no live catalog line (orphans).

## 3. Encryption

### 3.1 Object format (`cathedral/snapshot_seal.py`, step 1 in this PR)
- AES-256-GCM over 1 MiB chunks. Header: magic `CSNAP1`, chunk size, 8 random bytes of salt.
- The chunk key is `HKDF-SHA256(dek, salt, info = "cathedral.snapshot.object.v1" + snap id + object name)`: each object of each snapshot has its own key, so one leaked object key opens nothing else.
- Nonce: 4 zero bytes + 8 byte big-endian chunk index. AAD: header, chunk index, last-chunk flag. A swapped, reordered, dropped, truncated or extended chunk, an object moved under another name or another snapshot, and a missing last chunk all fail to open.
- The host sees the stream through the guest's network (TLS to Hippius) and Hippius stores it; neither has `dek`.

### 3.2 Who holds `dek`
`dek` never leaves the guest in plaintext. It is stored only as wraps:

| Wrap | Key | Opens on | Survives | Status |
|---|---|---|---|---|
| **K1 build key** | `HKDF(SNP derived key, "cathedral.snapshot-kek.v1")`, the same derivation as `sealed_data_key.py` with its own label (measurement + policy + chip + HOST_DATA) | the same build on the same chip | API restart, guest restart, host reboot | step 2, no new party |
| **K2 carried key** | a random hotel snapshot key kept on the sealed data volume (`/srv/sealed-data/snapshot-kek`, 0600) | whatever build opens that volume | additionally a kit update, once the data volume's attested rekey (phase 2, plan item 4) hands the volume key to the next build | step 4, rides plan item 4 |
| **K3 escrow** | X25519 to a Cathedral snapshot escrow public key pinned in the measured `room.env`; the escrow re-seals only to an attested guest's install key (the AB#825 key-envelope flow) | any attested Cathedral guest the escrow approves | everything, including a dead hotel; needed for another hotel (AB#897) | [D Fred] custody; not before AB#897 |

- K1 is enough for steps 1 to 3 and for the disk. K2 makes snapshots outlive kit updates without anyone outside a guest ever holding a key. K3 is the only way to restore when the source hotel is gone; it is a standing ability to open snapshots, so it needs Fred's yes (key custody) and is not proposed for v1.
- The guest takes K1 at boot: `sealed-hotel-boot` (root) derives it and hands it to the API as a 0400 file on `/run` (tmpfs, guest memory), group `poolroom`, as the data volume key is handled. Never logged, never in a status.
- A hotel with no SNP derived key (not sealed) never turns the switch on: the API refuses to start the worker (`snapshot_offload_nokey` in health).

### 3.3 Verified copy (the rule for every local delete)
- During upload the guest computes sha256 of the sealed bytes it sends. After upload it reads each object back in full (`rclone cat`) and compares sha256 and length; it also opens the manifest read back. Only both matches make the snapshot `stored`.
- Read-back doubles the bytes moved once per snapshot [E: 1 to 5 GiB per snapshot, minutes]. It is the only check that does not trust Hippius's ETag (multipart ETags are not a content hash) [V `VM_HIPPIUS_STORAGE_SPEC.md` 5, multipart passed with sha256 match].
- A local copy is freed only by 2.3, only from `stored`, and only in the boot that verified it or after an import that read the manifest back.

### 3.4 The Hippius key the guest uses
- The broker mints one sub-token per hotel for `snap/<hotel>/`, actions `read` and `write`, `expires_at` now + 2 days, renewed under 1 day left, IP allowlist the hotel's `egress_ip` label (not a control, `VM_HIPPIUS_STORAGE_SPEC.md` 11.1). One mint per hotel per day: about 8 paid signed calls a day for 8 hotels [E], inside the signer cap.
- Delivery: `PUT /v1/snapshot-store/key` on the hotel API (operator key), body `{seq, endpoint, region, bucket, prefix, access_key_id, secret_access_key, expires_at}`, only to a hotel joined over attested guest TLS (`hotels.go:527-557`), so the host cannot read it on the way. The guest keeps it in memory only; a restart waits for the next delivery (the broker re-sends on a new boot). Same pending / prev token bookkeeping as `roomStorageEnsure` (`room_storage.go:829-1000`).
- A leaked hotel token reaches only `snap/<hotel>/`, ciphertext, until revoke or expiry.

## 4. Expiry and the customer notice

- **Rule:** a snapshot lives `ttl_seconds` from its creation (default 7 days, max 30), on the hotel and on Hippius alike. No change to the API contract.
- **List answer gains** (additive): `expires_at`, and `storage: {"copy": "none|uploading|stored|failed", "local": true|false}`. A `cold` snapshot forks more slowly; the field lets a customer see why.
- **Notice (decided, Toby, Core 22618/22619):** one console banner and one email 24 h before a snapshot expires, for snapshots with `ttl_seconds` of 3 days or more, with the snapshot name, the date and "fork it to keep it". The API (polariscomputer) owns it: it holds the owner and its own expiry (0.14).
  - **How:** reuse the pre-expiry email pattern of AB#1188 if it is merged when this step starts (none was open on 7 Dec). Otherwise a hook in the API's snapshot sweeper: on each pass, rows with `expires_at` inside the next 24 h and no `expiry_notice_at` get one banner and one email, then `expiry_notice_at` is set in the same transaction, so a restart never sends twice. Switch off by default.
  - Text (one issue only, plain words):
    ```
    Subject: Your snapshot <name> expires on <date>

    Your snapshot <name> will be deleted on <date, time UTC>, when its keep time ends.
    To keep its files, start a sandbox from it before then.
    ```
- **Docs line** (customer docs, one issue only): "Snapshots now survive hotel updates. A snapshot is kept for its ttl_seconds (default 7 days, up to 30 days), then deleted. A fork of a snapshot not used for a day can take up to a minute longer to start."

## 5. What changes in the measured guest

| Piece | Where | Measured? |
|---|---|---|
| `snapshot_seal.py` (3.1) | `cathedral/` package | yes, when the hotel API pin moves (`room-kit/versions.lock`) |
| Upload worker, states, cold tier, fetch, import route, key route | `cathedral/sandbox_guest.py`, `sandbox_server.py` | same pin |
| rclone 1.76.0, the same upstream zip and sha256 as the VM bundle | sealed guest root (`room-kit/sealed/build-guest.sh`) | yes: a new binary in the image |
| K1 derivation at boot, `/run` key file | `sealed_data_key.py` (new label), boot script | yes |
| `ROOM_SNAPSHOT_OFFLOAD=0|1`, `ROOM_SNAPSHOT_S3_HOST` (the one endpoint host the guest will talk to), bounds of the marks | measured `room.env` | yes: so a host cannot switch the guest to another endpoint or turn the switch on |
| Receipts front: imported snapshot admission (7) | `room-kit/room_receipts.py`, `verify_receipts.py`, `cmd/cathedral-snp-verifier/snpverify/snapshots.go` | yes |

Switch off (`ROOM_SNAPSHOT_OFFLOAD=0`, the default): no worker, no rclone call, no new route answers anything but 404, the list answer has no new fields. The image still changes (new files), so it still rides a one-hotel-at-a-time update.

## 6. Failure modes

| Case | What happens |
|---|---|
| Hippius down during upload | Snapshot stays `local` (or back to it), retried with backoff (1 min to 1 h); after 3 failures `failed` + alert. Nothing local is freed |
| Hippius down at a fork of a `cold` snapshot | 503 `snapshot_fetch_unavailable`, retry_after 30; never sold out; alert after 10 min |
| Hippius loses or changes an object | Read back or fetch fails the sha256 or GCM check: 409 `snapshot_corrupt`, remote copy kept for ops, alert. Disk was only freed after a verified copy, so the loss is Hippius's durability, as for VM storage [U Hippius durability terms] |
| Key not delivered or expired | Uploads and fetches wait; `local` snapshots stay local; health shows `snapshot_store: no_key` |
| Disk over the mark but nothing `stored` | Nothing is deleted. The broker's 80/85/86% tiers still stop new rooms there |
| Guest restart before upload finished | Today's loss, for that snapshot only (it was `local`). The upload starts within seconds of capture to keep this window short [E: minutes] |
| Guest restart after upload | Broker imports the catalog (2.6); K1 opens on the same build |
| Kit update before step 4 | K1 does not open on the new build: lines become `unopenable`. Rolling back to the old build opens them. The roll gate (9) counts them as at risk |
| Broker catalog unreadable | Import off, no prefix deletes, alert, file never overwritten (as `vm-storage.json`, `VM_HIPPIUS_STORAGE_SPEC.md` 1.1) |
| Broker down at expiry | The hotel still drops the record; the prefix delete runs when the broker is back (expires_at + grace is a floor, not a deadline) |
| Customer delete while uploading or fetching | The worker checks the record under the provider lock before each step; a deleted record stops it and the broker deletes the prefix |
| Signer cap or balance floor | No new mints; existing hotel tokens work until expiry; uploads then wait; alert (same gate as VM storage) |
| Hotel API answers old shape (no `storage` field) | The broker treats it as switch off for that hotel; nothing is imported to it |

## 7. Receipts

- The fork receipt names the snapshot receipt sha256 and content sha256 of the boot that made it (`room_receipts.py:6296-6298`). Restore keeps the image id and work tar bytes exactly, so the content sha256 is unchanged.
- **Same boot** (cold, then fetch): the front still holds the snapshot receipt; nothing changes.
- **After an import** (new boot): the front holds nothing and refuses the fork (0.7). New receipt kind `snapshot_import`: the new boot signs `{snapshot_id, snapshot_content_sha256, source_receipt_sha256, source_binding_sha256}` after checking the source receipt from the manifest against the source binding (the same hotel's earlier binding, same chip). `admit_fork` then admits the id with that import receipt. The offline checker (`verify_receipts.py`, `snapshots.go`) accepts a fork that names an import receipt whose source receipt verifies. This is the largest single piece (10) and must land before the import route is switched on. Until then, step 2 frees disk and survives nothing new: an import is off.

## 8. Another hotel (AB#897), later

The objects and the manifest are already hotel-neutral except for `snap/<hotel>/`. Cross-hotel needs: the broker to place a fork of `<hotel>.<snap>` on another hotel (`images.go:653` today pins it), a read-only token for one snapshot prefix ([U] `actions ["read"]` not tried, `VM_HIPPIUS_STORAGE_SPEC.md` 11.3a), and a wrap the target can open: K3, or a guest-to-guest re-seal while the source is alive (the source guest seals `dek` to the target's attested install key, checked as in `SEALED_DATA_VOLUME.md` phase 2 step 4). The import receipt (7) then names a source binding on another chip.

## 9. Rollout, one hotel at a time

1. Merge steps 1 to 3 with the switch off. Broker side ships with its own switch off (`snapshot_store_on` per hotel in the catalog file, not `config.json`, so no reload 409).
2. The code reaches a hotel only with the next measured-image update of that hotel (plan step 3: stop new rooms, wait for rooms to end, update, reopen). `ROOM_SNAPSHOT_OFFLOAD=1` in that hotel's measured `room.env`.
3. First hotel: one with no customer snapshots (read `GET /v1/broker/hotels/<id>/snapshots`), so nothing can be lost. Test: snapshot, wait for `stored`, force `cold`, fork, compare files and the fork receipt; restart the hotel API, import, fork again; delete; expiry with a 1 h TTL; Hippius blocked by a test allowlist during upload and fork.
4. Then one hotel per day, the busiest disk last (nc-sealed-2, see 9.1).
5. Roll gate (`roll.sh` `snapshot_gate`): counts only snapshots not safe across the roll. Before step 4 that is all of them (K1 does not open on a new build); after step 4, only those not `stored`/`cold`.
6. Rollback: `ROOM_SNAPSHOT_OFFLOAD=0` needs a new image (it is measured); the fast stop is broker side: stop delivering the key (catalog switch off). Without a key the guest uploads and fetches nothing; `cold` snapshots answer 503 on fork until the key returns. Nothing is deleted.

### 9.1 The 54 snapshots on nc-sealed-2
They live on that hotel's disk under today's code. Any code that could upload them must reach the hotel through a measured-image update, and that update ends the boot that holds them (0.3). So no code path can migrate them in place. Rule: never delete a customer snapshot without a verified copy.
**Decided (Toby, Core 22618/22619): both.**
- **Owner note now.** Toby sends it. Owners are the customer API's row owners for the API row ids in the list (0.13); account ids, never emails, in any shared place. Text (one issue only, plain words, sent alone):
  ```
  Your snapshot <name> on Cathedral is kept until <date, time UTC>.
  To keep its files after that, start a sandbox from it before then.
  ```
- **No early wipe.** nc-sealed-2 takes its measured-image update only when `GET /v1/broker/hotels/nc-sealed-2/snapshots` answers `count: 0` with `count_known: true`, that is, every snapshot there was forked and deleted by its owner or has expired. All 54 end by 14 Dec 06:36Z (0.13), so the earliest date is **14 Dec 2026, after 07:36Z** (one sweep plus the API's 1 h margin), and the 30-day cap bounds the wait for any snapshot made later. `roll.sh` already refuses a roll while the count is not 0 (#991); `--accept-snapshot-loss` is not used for this hotel.
- **Meanwhile:** new rooms spill to other hotels at the broker's 85/86% lines, and image cleanup (#1000, #1002) frees what the snapshots do not pin. New snapshots on nc-sealed-2 keep coming and each lives up to 30 days, so the count may not reach 0 on 14 Dec by itself. If it does not, the next step is Toby's call: stop new snapshots on that hotel (a broker refusal, off by default, not built) or wait.
- **Not proposed:** an operator export (fork into a room and copy `/work` out). It reads customer data outside the guest.

## 10. Size of work

| Step | What | Size [E] | Live change |
|---|---|---|---|
| 1 | `snapshot_seal.py`: object format, manifest, K1 wrap, switch parser, tests (this PR) | S, done | none (not imported by the hotel API) |
| 2 | Hotel API: states, upload worker (rclone), verify, cold tier, fetch on fork, key route, list fields; rclone 1.76.0 and K1 in the sealed image; measured `room.env` settings | L (2 to 3 days) | none until a hotel's image updates with the switch on |
| 3 | Broker: catalog file, per-hotel token mint and delivery, prefix delete at expiry and delete, size pass, orphan alert, `hotel_snapshots` shows copy state, roll gate counts | M (1 to 2 days) | none until the per-hotel switch is on |
| 4 | Import route + `snapshot_import` receipt + offline checker + Go verifier | L (2 days) | none until switched |
| 5 | K2 on the data volume, riding plan item 4's attested rekey | M after plan item 4 | rides that |
| 6 | Customer notice (polariscomputer) | S | API deploy |
| 7 | AB#897 cross-hotel | L | later |

Sizes: Hippius at about $6 per TB-month (`VM_HIPPIUS_STORAGE_SPEC.md` STEP0 8): the whole fleet's snapshots at the 100 GiB cap per hotel, full images saved, are under 2 TB [E], about $10 a month. Image saves are the bulk; saving only the snapshot's top layer and pulling the base by digest would cut it but needs the base pullable with no login at restore. Not v1.

## 11. Open questions

1. Decided (Toby): both; update only at count 0, never early (9.1). Open: whether to stop new snapshots on nc-sealed-2 if the count does not reach 0 (9.1).
2. [D Fred] K3 escrow custody, only when AB#897 starts (3.2). Toby: Fred's call.
3. Decided (Toby): banner + email 24 h before expiry (4); AB#1188 pattern or a sweeper hook.
4. [U] Hippius sub-token `actions ["read"]` (needed for AB#897, not v1).
5. [U] Upload speed from each hotel to Hippius (the VM spec's gate 11.10 was Frankfurt and Chicago A only): needed to size the "restart before upload" window.
6. [U] Is the S3 storage billed from the shared gamma balance (`VM_HIPPIUS_STORAGE_SPEC.md` 11.3)? Same answer applies here.
7. Decided (Toby): 24 h unused or 75% disk (2.3).
