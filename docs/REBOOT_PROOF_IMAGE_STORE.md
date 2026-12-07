# Reboot-proof image store for sealed hotels (spec)

Status: **SPEC, not built.** Affine item 8 ("reboot-surviving store; refill
covers it for now"). Asked for by Toby (Core 22565). Code references are to
`main` at 61e2f87 (7 Dec 2026).

## 1. Problem

A sealed hotel guest keeps every pulled image (and every snapshot) on its
scratch disk. The scratch disk is encrypted with a key the guest makes from
`/dev/urandom` at each boot:

- `room-kit/sealed/guest-boot.sh:55-56`: `cryptsetup open --type plain ...
  --key-file /dev/urandom` on `virtio-sealed-scratch`.
- `room-kit/sealed/build-guest.sh:424-426`: the measured room.env sets
  `ROOM_DATA_DIR=/srv/room-sealed`, `ROOM_DATA_DEVICE=/dev/mapper/sealed-scratch`,
  `ROOM_DATA_DEVICE_WIPE=yes`. `room-kit/install.sh:157-159` then runs
  `mkfs.xfs` on it at every boot.
- `room-kit/install.sh:276`: the room dockerd `data-root` is
  `$ROOM_DATA_DIR/docker`. Images, container layers and room `/work` are all on
  this one file system.
- The image owner table is on the same disk
  (`room-kit/profiles/v1.sh:65`, `docs/AB650_PART2_IMAGE_SCOPING.md` "Where the
  owner table lives"). Pins are on the guest root, which is RAM
  (`room-kit/profiles/v1.sh:68`).

So every guest restart (same build: needrestart, OOM, KHO reboot, power loss)
and every new build (kit roll) starts with an empty image store.

Today the broker's refill puts images back (`broker/refill.go:1-37`). On
come-up it takes the newest `refill_images` refs from each guest's want list
(`guestWant`, `refillJobsLocked`, `broker/refill.go:198`), asks the hotel
`GET /v1/images/<ref>` as that guest, and pulls each missing ref again from its
registry. Limits:

- It is slow. Every byte comes from the upstream registry (ghcr.io, Docker Hub
  or a Hub mirror). The Desktop image is large. At most `refillPullsMax = 2`
  refill pulls run at once (`broker/refill.go:58`), and they never take a slot
  a create waits for.
- It costs registry bandwidth at every restart, on every hotel.
- A create that comes before the refill reaches its image pulls cold. The
  customer sees a slow first start.
- Images with a registry login are never refilled (`broker/refill.go:180`,
  `pl.registryAuth`). Snapshots and hotel builds are never refilled either.

The data volume (`room-kit/sealed/sealed-data.sh`, `sealed_data_key.py`) does
persist, but only for workspaces, and only for the same build: its key is the
SNP derived key over POLICY and MEASUREMENT
(`room-kit/sealed/sealed_data_key.py:56`) plus HOST_DATA. A new build cannot
open it (`room-kit/sealed/install-sealed.sh:255-266`, "reset" or "keep").

### How often is "a new build"?

Each hotel API pin in `room-kit/versions.lock` that a hotel seals is a new
measurement. The pin moved on 2, 3, 4, 5 (twice) and 7 Dec. Many restarts are
therefore new builds, not same-build restarts. A store that survives only a
same-build restart is empty again after most rolls.

## 2. Goal

1. After a guest restart of the **same build**, the images the hotel held are
   usable again without a download from the upstream registry.
2. After a **new build**, the new guest can reuse the images without trusting
   the host. The host must never be able to change the bytes of a layer, a
   config or a manifest that a room runs.
3. A private registry image (one pulled with a customer login) stays
   confidential from the host, and is given only to a guest that proves its
   own registry access (as #968 does today).
4. No new way to fail a create: if the store is unavailable, the hotel pulls
   from the registry as today.

Out of scope: snapshots (`docker commit` images with the owner label) and
hotel builds. They are not in any registry and stay per boot.

## 3. Options

### (a) Images on a persistent, measurement-bound volume (same build only)

Make the image store a LUKS2 volume with a key like the data volume's
(SNP derived key over MEASUREMENT and POLICY, plus HOST_DATA), instead of the
per-boot plain dm-crypt key.

- Good: a same-build restart keeps every image, the owner table and private
  images. Refill then costs one `GET /v1/images/<ref>` per ref and no pull
  (`broker/refill.go:18-21`). Confidential and integrity-protected by the
  key (with the `verify_header` null-cipher check of `sealed-data.sh`).
- Bad: a new build cannot open it (same as workspaces). With rolls almost
  daily, it pays off for hours or days, then it is empty again.
- Bad: Docker keeps images and container layers in one `data-root`
  (`room-kit/install.sh:276`). A persistent `data-root` also keeps every old
  room's writable layer and `/work` (encrypted, but no longer crypto-erased at
  boot). The kit would need to delete all containers at each boot and lose the
  "a new boot makes old room data unreadable" property, or Docker must move to
  a split store (containerd image store), which is a large engine change.
- Bad: a second large disk per hotel, or the scratch split in two, with its
  own size limit and GC.

### (b) Content-addressed image cache outside the guest, verified by digest

Keep the guest's image store on the per-boot scratch, as today. Add a cache of
registry blobs (manifests, configs, layers, keyed by sha256) **outside** the
guest: on the host disk, or later in Hippius S3. The guest pulls from it **only
by digest**, and Docker verifies each object against its digest before it uses
it.

- Good: works across builds, because integrity comes from the digest, not from
  a key. A host that changes one byte gets a digest mismatch; Docker refuses
  the object and the hotel pulls from the registry instead.
- Good: one cache on a host serves every guest on that host and every
  restart. Registry bytes fall to one download per digest per host.
- Good: small change. The hotel API already has a "pull from another name,
  then tag" path for mirrors (`cathedral/sandbox_guest.py:1157-1165`) and for
  Hub logins (`:1134-1155`).
- Bad: images are not "still there" after a restart; they come back at host
  disk / link speed, and Docker must still unpack them. (Measure; see 6.)
- Bad: the host learns which public digests the hotel pulls. It can see this
  today from the guest's registry traffic, so this is no new leak for public
  images.
- Private images need encryption (see 4.4) or must stay out of the cache.

### (c) Shared read-only image store on the host, mounted into the guest

A host disk with unpacked layers, shared by all guests, mounted read-only,
protected by dm-verity (or per-file digests).

- The dm-verity root hash must come from a source the host cannot change.
  For a new build that is again a digest (from the manifest) or a key-bound
  record, so (c) needs the same trust root as (b).
- dockerd with overlay2 has no "additional read-only image store" (that is a
  containers/storage feature of Podman/CRI-O). Using one means the containerd
  image store plus a remote snapshotter (stargz, nydus, EROFS + dm-verity).
  That is a container-engine change inside the measured guest, with a new
  attack surface (a block device or FUSE the host feeds at run time).
- Good later: lazy start (a room starts before the whole Desktop image is
  local). Keep as a follow-up, not as this item.

### Rejected: make the host cache answer as ghcr.io

Point `ghcr.io` at the host cache inside the guest (hosts file plus a CA in
`certs.d`), so Docker records the normal names. Rejected: dockerd would send
customer registry logins to the host, and the host would answer tag lookups.

## 4. Recommendation: (b), digest-only pulls from a host cache

### 4.1 Design

```
 guest (measured)                                     host (untrusted)
 ---------------------------------------------------  ------------------------
 hotel API ensure_image(ref)
  1. no login, cache set?                    no ----> normal pull (today)
  2. digest D = ref's digest, or, for a tag,
     ask the upstream registry over TLS
     (dockerd GET /distribution/<ref>/json,
      as registry_access does, :1168-1200)
  3. docker pull <cache>/<registry>/<repo>@D  ------> pull-through cache on the
     Docker checks: sha256(manifest) == D,           link IP; fills from the
     each blob == its descriptor digest              upstream on a miss
  4. any failure (refused, timeout, mismatch) -----> normal pull (today)
  5. record ref -> image id; docker tag for a tag ref
```

Rules:

- **Digest only.** The API never sends a tag to the cache. Tags are resolved
  against the upstream registry (step 2), never the cache, so the host cannot
  choose what a tag means.
- **No login, ever.** A pull with `registry_auth` never uses the cache (phase
  1). The cache endpoint takes no credentials.
- **Fallback is the old path.** A cache error is logged and counted, then the
  normal pull runs. A digest mismatch is also an alert (it is a hostile or
  broken host).
- **Short budget.** The cache pull gets its own timeout (proposed 120 s with no
  progress), so a host that holds the connection open cannot stall a create
  for the full 600 s of `pull()` (`cathedral/sandbox_guest.py:1078`).
- Plain HTTP on the guest-host link is acceptable: confidentiality is not
  needed for public blobs, integrity comes from the digests. dockerd needs
  `insecure-registries` for that one address only.

### 4.2 Names after a cache pull

Docker records the RepoDigest under the name it pulled
(`<cache>/ghcr.io/cathedralai/cathedral-desktop@sha256:...`), not the original
ref, and `docker tag` cannot target a digest ref (see the comment at
`cathedral/sandbox_guest.py:1143-1146`). The hotel API already handles one
such case for Hub logins (`_inspect_pulled_image`, `:3043-3058`). Generalise
it:

- One resolver `local_names(ref)` = `[ref, hub_direct_ref(ref), cache_ref(ref)]`
  used by `image_exists`, `image_inspect` on create, `GET /v1/images/<ref>`
  (the refill's probe), pins and `delete_image`.
- Tag refs: `docker tag <cache name>@D <ref>`, as the mirror path does.
- Rooms already run by the inspected image Id (#457), so the start path does
  not depend on the name.

### 4.3 What changes where

Measured (room-kit and the API tarball; needs a re-seal):

| File | Change |
| --- | --- |
| `room-kit/sealed/build-guest.sh` (near the mirrors block, `:130-141`, and room.env `:423`) | New `SEALED_ROOM_IMAGE_CACHE` -> `ROOM_IMAGE_CACHE=http://<SEALED_HOST_IP>:<port>` in the measured room.env. Validated like the mirrors (one origin, no path, no login). Unset = off; the measured room.env stays byte-identical. |
| `room-kit/install.sh` (`ROOM_KEYS` `:126`, daemon.json `:268-292`) | Pass `ROOM_IMAGE_CACHE`; add its host:port to `insecure-registries` only when set. |
| `room-kit/profiles/v1.sh` | Export `CATHEDRAL_SANDBOX_IMAGE_CACHE` to the API. |
| `cathedral/sandbox_guest.py` | `cache_ref()` (digest refs and resolved tags only, `None` with a login); cache step in `ensure_image` (`:1118`) before the mirror and direct pulls; `local_names()` in the lookups above; counters for hit, miss, fallback, mismatch in `/room/health`. |
| `room-kit/room_image_gc.py` | No logic change: cache-pulled images have a RepoDigest (removable, `:137`), pins match by image Id (`:199`). Add a test that proves it. |
| `room-kit/versions.lock` | New API pin. |

Host (not measured; trusted for nothing but availability):

| File | Change |
| --- | --- |
| `room-kit/sealed/install-sealed.sh` | Install and start a pull-through cache bound to `SEALED_HOST_IP`, with an LRU size cap (for example 200 GiB) under the `SEALED_MIN_HOST_FREE_GIB` check (`:64-69`). |
| `room-kit/sealed/host-net.sh` (`:213`) | One more INPUT accept: guest -> host link IP, cache port only (today only the broker port is open). |

Broker:

| File | Change |
| --- | --- |
| `broker/refill.go` | No change to what it refills. Optional, after measurement: raise `refillPullsMax` (`:58`) on hotels whose health reports a working cache, since a cache pull is cheaper. |
| hotel health view | Show cache hit/miss/mismatch counters per hotel (from `/room/health`). |

Cache software (open question 1): CNCF `distribution` (`registry:2`) in proxy
mode needs one instance per upstream (ghcr.io, Docker Hub); zot supports
several upstreams with on-demand sync. The guest's trust does not depend on
this choice.

### 4.4 Private images (phase 2, not in the first PR)

Phase 1 keeps them out of the cache, which matches today's refill (it never
refills them). Phase 2 choices:

- **(a) for private images only:** keep encrypted private blobs on the data
  volume (same-build key). Survives same-build restarts only.
- **Encrypted blobs in the host cache:** the guest encrypts each private blob
  (AES-GCM, key per image digest, wrapped by a fleet key the broker releases
  to an admitted guest over attested TLS, as for `POST /room/hotel-key`), and
  stores it by the digest of the ciphertext. A new build gets the fleet key
  after attestation and reuses the blobs.
- In both: the hotel still calls the registry with the caller's login before
  start (`registry_access`, #968). A cache hit never replaces that check.
- Decision needed (open question 3).

### 4.5 Interaction with GC, pins, image delete and refill

- **Refill** stays the brain; the cache is only a faster source. Refill still
  pulls as each guest, so the per-guest owner grants (AB#650) are made again
  after each boot, and pins come back from `refillRef.Pinned`.
- **Guest image GC (#1002)** is unchanged. Because a re-pull from the cache is
  cheap, the GC marks may later be lowered (open question 4). The host cache
  has its own LRU, independent of the guest GC.
- **Pins** live in guest RAM and are re-made by the refill. Pins match by image
  Id, so the cache name does not matter. The host cache should keep catalog
  digests (Desktop pool images, `broker/catalog.go:188-191`) out of its LRU.
- **Image delete (#1000)** removes the guest's image and grant, and the broker
  drops the ref from `guestWant` so the refill does not bring it back. It does
  not purge the host cache: the blobs are public and content-addressed, and
  may serve other guests. `delete_image` must remove the cache-named RepoDigest
  too (it removes every name in `RepoDigests`, `:5317`; add a test).

### 4.6 Threats

| Host action | Result |
| --- | --- |
| Changes a layer, config or manifest | Digest mismatch; Docker refuses; normal pull; alert. |
| Serves an old image for a tag | Not possible: tags are resolved upstream, never at the cache. |
| Refuses, slows or holds a connection | Fallback after the cache budget; create keeps working. |
| Reads the cache | Sees public blobs only (phase 1). |
| Reads which digests a hotel uses | Accepted; visible from registry traffic today. |
| Fills the guest disk | Same `pull_gate` disk floor as any pull (AB#861). |

Related finding (not changed here): for an anonymous **Hub tag**, dockerd asks
its `registry-mirrors` first (`build-guest.sh:131`, default
`https://mirror.gcr.io`; `mirror-chi` on the Chicago box for const). Docker
takes the mirror's answer for what the tag means. Step 2 above inherits that
for Hub tags. Pulling Hub refs by digest, or resolving Hub tags at
`registry-1.docker.io`, would close it.

## 5. Rollout

1. Host first: cache service and the INPUT rule on one staging SNP host. No
   guest change; nothing uses it yet.
2. Build with `SEALED_ROOM_IMAGE_CACHE` set on that host only. This is a kit
   update, so it ships only with a guest restart (re-seal, measurement list
   entry, the normal roll guard).
3. The **first** boot of that build has an empty host cache: pulls go through
   the cache and fill it, at today's speed. The payoff starts at the **second**
   restart (same build or a later build).
4. Then one production hotel, then the rest, each at its next planned roll. No
   extra restart is made for this.
5. Phase 2 (private images) and (c) (lazy start) only after the numbers in 6.

## 6. Measurements

Before (today) and after, on the same hotel, for a restart with the refill on:

- Time from "hotel up" to "refill done", and to "Desktop pool image present".
- Desktop image pull time: upstream vs host cache, and the unpack share.
- Upstream registry bytes per restart (host cache logs; expect one download per
  digest per host).
- First create after a restart: time to running, p50 and p95, by image.
- Cache counters from `/room/health`: hit, miss, fallback, mismatch (mismatch
  must stay 0).

Go/no-go: a second restart brings the Desktop image back at least 3x faster
than today, with 0 upstream bytes for it, and no create fails because of the
cache.

## 7. Tests

Unit (no host; `tests/fake_docker_cli.py`):

- `cache_ref`: digest refs map; tag refs never map; a login never maps.
- `ensure_image`: cache hit; cache failure falls back to the old pull; a tag is
  resolved upstream before the cache pull; the cache never gets a tag.
- Names: after a cache pull, `image_exists(ref)`, `GET /v1/images/<ref>`, pins
  and `delete_image(ref)` all find the image; `delete_image` removes the cache
  name too.
- `room_image_gc`: a cache-pulled image is removable, a pinned one is kept.
- build-guest: `SEALED_ROOM_IMAGE_CACHE` unset leaves the measured room.env
  byte-identical; invalid values are refused (like
  `tests/test_ab854_sealed_registry_mirrors.py`).

On a staging SNP host:

- Restart the guest twice; measure 6.
- Tamper: change one byte of a cached layer on the host; the next pull must
  fail the digest check, fall back to upstream, count a mismatch, and the room
  must run the real image.
- Cache down (stop the service, and blackhole the port): creates still succeed
  within the budget.
- New build: roll, and show the Desktop image comes from the cache.

## 8. Open questions

1. Cache software: `distribution` per upstream, or zot? Host-local only, or
   with Hippius S3 behind it so every host shares one copy?
2. Cache size cap per host, given scratch 900 GiB and 600 GiB minimum free
   (`room-kit/sealed/sealed.env.example:19-20`).
3. Private images: phase 2 with (a) (same build only) or with encrypted blobs
   and a broker-released fleet key? Is the broker trusted for that key?
4. Lower the guest GC marks once re-pulls are cheap?
5. Do we also fix the Hub tag trust in the mirrors (section 4.6)?
6. Is lazy start, option (c), wanted for the Desktop image later?
