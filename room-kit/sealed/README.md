# Sealed hotel (room kit, sealed mode)

A sealed hotel is one AMD SEV-SNP guest on a host. The rooms run under gVisor
(runsc, systrap platform) inside that guest. The guest runs the same room kit
and the same hotel API as an unsealed hotel. It also signs a receipt for each
create, exec, process start, network change and delete that comes through the
API, with a key that an SNP attestation report binds to the guest. Rooms that
expire get no receipt (see "Not covered yet").

One command on the host:

```
sudo ./install.sh --sealed sealed.env
```

## What the command does

1. **Assess.** It checks that SEV-SNP is on (`kvm_amd sev_snp=Y`, `/dev/sev`),
   that the hotel key file exists, and that the host keeps
   `SEALED_MIN_HOST_FREE_GIB` free after the scratch and data disks are full.
2. **Host packages.** QEMU with `sev-snp-guest`, OVMF (AmdSev build),
   mmdebstrap, zstd, cpio, python3-venv.
3. **Build** (`build-guest.sh`). It makes three files:
   - `vmlinuz`: the Ubuntu kernel.
   - `initrd.cpio.zst`: the WHOLE root file system (Ubuntu minbase, Docker,
     containerd, the room kit, the guest `room.env`). There is no root disk.
   - `cmdline`: the kernel command line.
   It writes `manifest.json` with the sha256 of each file and of OVMF. It
   computes the expected launch measurement with `sev-snp-measure` (pinned).
   With `SEALED_SNAPSHOT` set (AB#383) the packages come from that
   snapshot.ubuntu.com snapshot, release pocket only; the build writes
   `packages.lock` (name, version, architecture and archive sha256 of every
   installed package) next to the image and stops if it differs from
   `SEALED_PACKAGES_LOCK`. The kernel is the one the lock names, the guest's
   apt sources are a constant line, and `base_rootfs` in `manifest.json` is
   the lock's sha256. Unset, the build uses `SEALED_MIRROR` as before.
   With `SEALED_REPRO_BUILD=1` (SEC-06, see "Reproducible build" below) the
   image also boots with no download.
4. **Unit** `room-sealed-<name>.service`:
   - `host-net.sh up`: a tap device with a /30, NAT to the internet, own
     iptables chains only.
   - `launch-guest.sh`: QEMU with `kernel-hashes=on`, the scratch disk, the
     data disk (`SEALED_DATA_GIB` > 0), the tap link and the hotel key in fw_cfg.
5. **Check.** Before the restart it refuses to go on while the running guest
   has rooms (`SEALED_RESTART_WITH_ROOMS=1` overrides). It waits for
   `GET /room/attestation` from the guest and compares the measurement in
   the report with the build. On a mismatch it stops and disables the unit,
   points `images/current` back at the previous image and exits 1. A timer
   checks the host link rules every minute and restores them after a
   firewall reload.

Inside the guest, `sealed-hotel.service` runs at every boot:

1. It encrypts the scratch disk with dm-crypt (plain, AES-XTS-512) and a random
   key from the guest's `/dev/urandom`. The key exists only in guest memory.
   Docker, the room file systems and `/work` live there; all of it ends at
   the next boot.
2. With a data disk (`SEALED_DATA_GIB` > 0, which needs
   `SEALED_ROOM_WORKSPACES=1`), `sealed-data.sh` opens the persistent data
   volume: LUKS2 (AES-XTS-512) with a key the AMD secure processor derives
   for this chip, this measurement and this policy, mixed with HOST_DATA
   (`sealed_data_key.py`). Workspaces live there and outlive a restart of the
   same build. A new build cannot open it (see "Data volume" below).
3. It reads the hotel key from fw_cfg.
4. It runs `install.sh` with the guest `room.env` (`ROOM_RECEIPTS=1`). This
   is the same installer as on an unsealed hotel.

### Data volume

Design, threat model, upgrade path and the proof on an SNP host:
[docs/SEALED_DATA_VOLUME.md](../../docs/SEALED_DATA_VOLUME.md).

- Boot states (health `workspaces_storage`, the serial log `[sealed-data]`):
  `new`, `open`, `locked` (a volume this build cannot open), `tampered` (the
  header is not our layout), `broken` (including an existing volume with no `fs: xfs` token),
  `absent`, `nokey`, `error`. In every state but `new` and `open`, this boot
  keeps workspaces on the scratch disk.
- After open, the guest verifies the LUKS2 header (cipher, sector size, key
  slot) and refuses a null-cipher edit; it needs cryptsetup 2.8.1 or newer.
- The guest formats only a blank disk (every byte zero, read whole at the
  first boot); any other non-LUKS content, such as damaged LUKS2 signatures or
  a zeroed header over a payload, is `broken` and left untouched. mkfs runs only in the
  same boot that proved the disk blank, ran luksFormat and opened the new volume; an
  existing volume with no `fs: xfs` token is `broken`, whatever `blkid` says. If a
  first boot stopped before the token was written, the next boot is `broken`: the
  operator removes `$SEALED_DIR/data.raw` and boots again. To start empty, stop the guest and remove `$SEALED_DIR/data.raw`.
- A roll to a new launch identity: `install.sh --sealed` stops unless a one-line
  choice is in `$SEALED_DIR/data-on-new-build`: `reset` (the old volume becomes
  `data.raw.prev`, restored on any failure until the measurement checks; refuses
  to overwrite an existing `data.raw.prev` without `SEALED_DATA_OVERWRITE_PREV=1`)
  or `keep` (leave it; the new build runs with workspaces on the scratch disk).
- A miner hotel keeps its guest-internal API key on the volume, so workspace
  owners (a hash of that key) are the same after a restart.
- The `/v1/workspaces` answer carries `persistent` on a sealed hotel: false when
  the volume did not open, so a customer sees that a restart would drop it.

## What the measurement covers

| Item | In the measurement | How |
|---|---|---|
| OVMF firmware | Yes | SNP launch digest |
| Kernel, initrd, command line | Yes | OVMF kernel hashes (`kernel-hashes=on`) |
| Root file system: Ubuntu packages, Docker, the room kit, `room.env` | Yes | It is inside the initrd |
| vCPU count and CPU model | Yes | One VMSA per vCPU |
| Guest policy (no debug, `0x30000`) | Yes | In the report |
| Debug access | Yes | `cathedral.debug=0/1` in the command line |
| systemd credentials from the host (fw_cfg, SMBIOS) | No, refused | `systemd.import_credentials=no` in the measured command line (AB#383): systemd imports no credential the host passes, so a host cannot add a unit or network config that way |
| Files the kit downloads at boot (gVisor, uv, Python, Caddy, the pinned API wheel set) | No, but pinned | The installer refuses a file whose sha256 or sha512 differs from `versions.lock` and `requirements.lock`, which are in the measured initrd |
| Room images (for example `alpine:3.20`) | No | Pulled at create. The receipt records the image reference and the image id |
| Hotel name | No | QEMU fw_cfg `opt/cathedral/hotel-name`, checked against `^[a-z0-9][a-z0-9-]{0,58}$`; the guest refuses to start without it. The receipts front puts it in the attested binding (REPORT_DATA covers the binding). Two hotels of one build share one measurement |
| Host IP, guest IP, guest MAC | No | `SEALED_HOST_IP` / `SEALED_GUEST_IP` / `SEALED_GUEST_MAC` in `sealed.env`, default 10.215.0.1, 10.215.0.2, 52:54:00:5e:a1:ed (`guest-constants.sh`). One /30 per guest, so several guests fit one host; the installer refuses a /30 another interface or sealed hotel on the host uses, and a move of a running guest's link. The pair goes to the guest in QEMU fw_cfg `opt/cathedral/link` (AB#432). `sealed-link.sh` (`guest-link.sh`, measured) checks it in the guest with the same `guest-constants.sh` rules, then writes the `.network` file, the uplink guard (host IP) and the listen addresses under `/run`; a missing or bad pair keeps the uplink closed and the hotel down. The guest names its one virtio NIC by driver, so the MAC is only on the QEMU command line. Hotels of one build share one measurement whatever their link |
| DNS | Yes, as an image constant | `guest-constants.sh`; the same on every host, not read from `sealed.env` |
| Hotel API key | No | Config hotel: fw_cfg. It authenticates the broker. The host gives it, so the host can call the API too; each create, exec, process start, network change and delete gets a receipt. Miner hotel: never from the host (see "Miner hotel") |
| Miner hotel settings (`ROOM_MINER`, TLS port, install signers) | Yes | In the guest `room.env`, and the HTTPS port rule in the guest firewall; only when `SEALED_MINER=1` |
| HOST_DATA | No (host chooses it at launch; the chip signs it and nobody can change it after) | Shared machine: the sha256 of `manifest.json`, so a report names the build it claims. Dedicated machine: also the owner key (see "Dedicated machine") |
| Owner key and manifest digest (dedicated only) | No | fw_cfg. The guest checks them against HOST_DATA and stops if they differ |

## What the host cannot do

- It cannot read room memory or the receipt key. SEV-SNP encrypts guest memory.
- It cannot read room data on disk. The scratch disk is encrypted with a key
  from inside the guest, made at each boot. The data volume is encrypted with
  a key that only this build on this chip can make; the host holds only
  ciphertext and the LUKS2 header.
- It cannot log in. A production build has no SSH, no console login and no
  getty. `cathedral.debug=1` (a debug build) adds root SSH from the host on
  the tap link, and the measurement shows it.
- It cannot change the guest software without changing the measurement.

What the host of a config hotel can do besides availability (a miner hotel
keeps the key and the traffic from the host; see "Miner hotel"):

- It holds the hotel API key, so it can create rooms, run commands and read
  files through the API. Create (a fork is a create), exec, process start
  and stop, network change, delete, bulk delete, file and tar read and write,
  freeze, thaw, expose, snapshot and snapshot delete pass the signing front
  and get a receipt. Stat, wait and process logs do not: the host can read a
  file's metadata or a process log in a room with no receipt.
- The broker reaches the API over plain HTTP on the tap link. The host can
  read that traffic (commands, outputs, files) without leaving a receipt.
- On a dedicated machine the host still holds the hotel key, but it cannot
  start a room or an image build that the owner did not sign (see below).

The host still controls availability: it can stop the guest, drop the
network, or refuse the scratch disk. It can also delete, corrupt or roll back
the data disk: XTS has no integrity and the volume has no freshness check.

## Dedicated machine (one owner)

A shared sealed machine keeps the host and Cathedral out; gVisor separates
the customers inside it. A dedicated machine also proves to its one customer
that no other customer's rooms run in it, without trusting Cathedral, the
broker or the host.

Set `SEALED_OWNER_PUBKEY_FILE` in `sealed.env` to a file with the 32 raw bytes
of the owner's Ed25519 public key. The owner keeps the private key.

```
openssl genpkey -algorithm ed25519 -out owner.pem          # the owner, on their side
python3 owner_sign.py --key owner.pem --public --raw-out owner.pub
```

### Dedicated guest TUN (AB#938)

For an owner-bound sealed guest that needs TUN, build with
`SEALED_HOTEL_TENANCY=dedicated` and `SEALED_ROOM_ALLOW_TUN=1`.
These settings enter the measured `room.env`; the installer passes them to
both the loopback API and the receipt front. The build also loads the guest
kernel's `tun` module. Shared builds default to TUN off.

Launch with `SEALED_OWNER_PUBKEY_FILE` as above. If the configured dedicated
guest has no valid owner binding in its SNP report, the front refuses startup,
including on an unsealed host. It cannot silently fall back to shared tenancy.
Creates still need the owner's signature. TUN exposes only `/dev/net/tun`
with `NET_ADMIN`. Dedicated builds also bind-mount `/dev/sev-guest` into rooms
(when the device exists; opt out with `ROOM_EXPOSE_SEV_GUEST=0`) and set
`ROOM_RUNSC_FLAGS` to `--character-device-policy=prefer-emulated` so the open
goes through the gofer. Shared builds stay `emulated-only` and never mount
`/dev/sev-guest`. Docker `--device` alone is not enough under runsc: the sentry
puts a stub on `/dev` and opens fail with `ENXIO`.

This dedicates the sealed guest to one owner, not the physical server. It is
not a rollout or availability claim. Use separate capacity without customer
work; approve and pin the new measurement before live testing. Acceptance
must verify the owner-bound attestation, unsigned-create rejection, TUN/UDP,
renewal and shared-pool refusal on that exact build.

#### Open owner gate (AB#962)

`SEALED_OWNER_GATE=open` (with `SEALED_HOTEL_TENANCY=dedicated`) builds a
dedicated guest that may launch without `SEALED_OWNER_PUBKEY_FILE`. It adds
`CATHEDRAL_OWNER_GATE=open` to the measured `room.env`, so it changes the
measurement; the host cannot set it through fw_cfg, HOST_DATA or its own
environment. Launched without a key, HOST_DATA is the shared-form manifest
digest, no create needs an owner signature, and the binding says
`"tenancy": "dedicated"` and `"owner_gate": "open"`. Who may place work there
is then the broker reservation's job, not the guest's. `verify_receipts.py`
reports it under `attestation.tenancy` and fails `--owner-pubkey` against it.
An owner key supplied at launch turns the owner gate on as on a `required`
build. Unset or `required` builds exactly as before.

### The trust chain

1. **AMD signs the report.** The verifier checks ARK, ASK, VCEK and the report
   signature, as for any sealed hotel.
2. **MEASUREMENT covers the gate.** `room_receipts.py` is in the measured
   initrd. It is the only listener the host can reach in the guest
   (`sealed-guard.nft` lets in port 18090 on the uplink, and the room API
   listens on 127.0.0.1). Check the measurement with `--expected-measurement`
   against the published build.
3. **HOST_DATA names the owner.** `launch-guest.sh` sets
   `HOST_DATA = sha256("cathedral-dedicated-v1\0" || sha256(manifest.json) || owner key)`
   and puts the key and the manifest digest in fw_cfg
   (`opt/cathedral/owner-pubkey`, `opt/cathedral/manifest-sha256`). At start the
   front recomputes HOST_DATA from those two files and compares it with its
   own report. A mismatch, a key that is not 32 bytes, or a key with no
   manifest digest: the front does not start (`REFUSING TO SERVE` on the guest
   console, the serial log on the host), so the hotel stays down. No key in
   fw_cfg: a shared machine.
4. **Every create is owner-signed.** On a dedicated machine the front refuses
   `POST /v1/sandboxes` and `POST /v1/images/build` (a build runs Dockerfile
   steps in the guest) with 403 `owner_signature_required` or
   `owner_signature_invalid` unless they carry `X-Cathedral-Owner-Timestamp`
   (unix seconds, within 300 s of the guest clock) and
   `X-Cathedral-Owner-Signature` (base64 Ed25519 by the owner key) over
   `"cathedral-owner-<create|build>-v1\n" || timestamp || "\n" || owner_request_sha256`.
   The refused request never reaches the room API. A refused create still
   gets a receipt (status 403).
5. **The binding says so.** It carries `"tenancy": "dedicated"`,
   `owner_ed25519_b64` and `manifest_sha256` (shared machines: `"tenancy": "shared"`),
   so anyone can recompute HOST_DATA from published fields. REPORT_DATA
   commits to the binding as before.
6. **Each create receipt shows the signature.** A create receipt carries
   `owner_request_sha256`, `owner_timestamp` and `owner_signature_b64`.

### What the owner signs

`owner_request_sha256` is the sha256 of the canonical JSON (sorted keys, no
spaces, whole numbers without `.0`) of the create as the hotel receives it,
minus the `broker_batch` label. The broker changes a create on the way:

| Broker change | In the signed document |
|---|---|
| Removes `hotels`, `hotel_labels`, `exclude_hotel_labels`, `sealed`, `placement`, `count` | No (removed first) |
| Sets `network` to `deny_all` when it is missing or names no mode (`{}`, `"mode": null`) | Yes, as `deny_all` |
| Adds label `broker_guest: <guest id>` | Yes: the room cannot be moved to another guest's workspaces or secrets |
| Adds label `broker_batch: <random id>` | No (the hotel leaves it out) |
| Rewrites a `<hotel>.<name>` workspace to `<name>` | Yes, as `<name>` |
| Rewrites `template` and `snapshot_id` | Not signable yet: name the image; no snapshot forks |

`owner_sign.py` makes these changes and prints the two headers:

```
python3 owner_sign.py --key owner.pem --guest <broker guest id> --body create.json
curl -H @<(python3 owner_sign.py --key owner.pem --guest acme --body create.json) \
  -H "Authorization: Bearer $KEY" --data @create.json https://<broker>/v1/sandboxes
```

One signature covers every room of a `count` batch (each room gets the same
body) and any repeat of the same create within 300 s.

### The customer's check

```
python3 verify_receipts.py --broker https://<broker> --key-file KEY --hotel <id> \
  --owner-pubkey <base64 key> --expected-measurement <published build> --ark-sha256 <pin>
```

It fails unless the binding says dedicated and names this key, the report's
HOST_DATA equals the recomputed value, and every successful create receipt
carries an owner signature that verifies.

### What the broker or host can and cannot do on a dedicated machine

Cannot:
- Start a room or an image build the owner did not sign. A signature covers
  the image, command, env, resources, network, workspace, labels and count.
- Name another owner without a relaunch. HOST_DATA is fixed at launch; a
  relaunch is a new guest (new memory, new receipt key, new REPORT_ID) whose
  binding names the other key, so the owner's check fails.
- Hide the owner check: a key in fw_cfg that HOST_DATA does not name stops
  the front; no key while HOST_DATA names the owner gives a binding that says
  shared; a changed front changes MEASUREMENT.

Can:
- Replay a signed create within 300 s (the tap link is plain HTTP). The guest
  clock comes from the host, so a host that moves it can replay later too.
  Either way it only starts more copies of a room the owner asked for.
- Run the other room operations with the hotel key: exec, process start,
  files, tar, terminals, network change, snapshot, delete, workspaces and
  secrets are not gated.
- Stop the guest or refuse to route creates (availability).

The broker passes the two headers through on `POST /v1/sandboxes` only.
Image builds through the broker are not signed, so a dedicated machine
refuses them; build elsewhere and push to a registry. The broker's capability
probe (`POST /v1/broker/probe`) is also refused there.

The broker admits the machine only if its HOST_DATA is in `sealed_host_data`
(when that list is set). `install.sh --sealed` prints the value
(`tenancy dedicated host_data <hex>`); add it to the broker config.

## Receipts

`room_receipts.py` runs inside the guest. It fronts the API and health on
`ROOM_RECEIPTS_LISTEN`:

- At start it makes an Ed25519 key in memory. It writes a binding document:
  hotel, boot id, receipt public key, measurement, chip id, TCB, policy,
  HOST_DATA, kernel command line, kit and API commits.
- It asks the AMD secure processor for a report with
  `REPORT_DATA = sha256(canonical(binding)) || 32 zero bytes`.
- For each create, exec, background process start, delete, network
  policy switch, file read/write (`GET`/`PUT` …/files), tar read/write (`GET`/`PUT` …/tar), background
  process stop, snapshot, freeze, thaw and expose, it signs a statement. The statement has the same core fields as the staging lane:
  `operation_id`, `action`, `target`, `customer_request_sha256`,
  `command_sha256`, `result_sha256`, `sequence`, `previous_receipt_sha256`,
  `issued_at`. It adds `hotel`, `sandbox_id`, `image`, `image_digest`,
  `status` and `binding_sha256`. Receipt 1 links to the binding. Each next
  receipt links to the receipt before it.
- Create and network switch receipts also carry `network_policy` (the
  canonical policy the hotel applied: mode and sorted allowlist) and
  `network_policy_sha256`. The egress rules run inside the guest, so the host
  cannot change them.
- A create receipt also carries `cathedral_sandbox_id` when the create's
  labels name one as a lower-case UUID (AB#389). The Cathedral API sets that
  label to the sandbox id its customer holds, and refuses it from customers,
  so the customer can check that the room was created for their sandbox
  without taking the API's word. Any other value is not signed. Receipts
  without the field (older guests, other callers) stay valid.
- A snapshot receipt (`POST /v1/sandboxes/<id>/snapshot`, action `snapshot`) takes
  the room's next number. On a 2xx answer it carries `snapshot_id`,
  `snapshot_image_id`, `snapshot_work_archive_sha256`, `snapshot_size_bytes` and
  `snapshot_content_sha256`. The front computes the last one as the sha256 of
  the canonical document `cathedral_snapshot_content_v1` with the image id and
  the tar hash. It covers the image id and the hash of the tar of `/work`; the
  image's layers are not hashed again at a fork. The front signs it only from a
  complete machine answer for that room. Any other 2xx answer is answered 502
  `snapshot_unsigned`, signed with status 502 and no snapshot member, and the
  snapshot is not remembered. A failed snapshot carries none of the members.
- A fork is a create that names `snapshot_id`. If it succeeds, its create
  receipt carries `snapshot_id`, `snapshot_content_sha256`,
  `snapshot_receipt_sha256` (the `receipt_sha256` of the first snapshot
  receipt that signed it) and `snapshot_source_sandbox_id`. The front takes
  them from its own memory of the snapshots it signed, not from the request.
  The fork's room starts its own numbering at 1. A fork of a snapshot this
  front did not sign since it started (for example after a restart) is refused
  unsent with 404 `snapshot_not_found`; a fork that carries the `cathedral_pool`
  label is refused by the pre-made room rule, 400 `pool_create_invalid`.
- `DELETE /v1/snapshots/<id>` is signed as `snapshot_delete`, with a null
  `sandbox_id` and `snapshot_id`; `snapshot_source_sandbox_id` is there when the
  front still remembers the snapshot. A delete is a delete request, not a
  statement that bytes are erased. A push of a snapshot to a registry is refused
  with 403 `snapshot_push_refused`, unsent.
- Once a 2xx `snapshot_delete` is signed, that id is dead for the rest of the
  boot: a snapshot answer naming it is 502 `snapshot_unsigned` and a fork of it
  is 404, unsent. So every fork names the first snapshot receipt of its id and
  no fork follows the delete of its id, as the offline checker requires.
- A fork and a delete of the same snapshot never overlap: a delete while a fork
  of that id is in flight is 409 `snapshot_fork_in_flight`, and a fork while a
  delete of it is in flight is 409 `snapshot_delete_in_flight`, both unsent and
  unsigned. Retry after the other ends.
- A snapshot request whose `name` has the shape of a snapshot id (`snap_` and
  letters or digits) is refused 400 `snapshot_name_invalid`, unsent. The machine
  resolves a fork's `snapshot_id` as an id and then as a name, so such a name
  could stand in for an expired id under that id's signed receipt. Forking by
  name is not possible through this front at all: only ids it signed are known.
- An id pushed out of the 4,096-entry record counts as deleted for the boot.
- The front keeps up to 65,536 deleted ids per boot. When full, new snapshots
  are refused 503 `snapshots_sold_out`, unsent, until the front restarts; a
  delete that already ran is still recorded past that number.

Routes (through the broker):

| Route | Gives |
|---|---|
| `X-Room-Receipt` header on create, exec, process start, network change and delete | The signed receipt, base64url of canonical JSON |
| `GET /v1/sandboxes/<id>/receipts` | The receipts of one room |
| `GET /v1/hotels/<id>/attestation` | Binding, binding sha256, SNP report |
| `GET /v1/hotels/<id>/receipts?after=&limit=` | The chain of this boot |

`result_sha256` is the sha256 of the hotel's own response body. The broker
changes room ids in response bodies (`<hotel>.<id>`), so a guest can check
`result_sha256` only against the body the hotel sent, not against the body
the broker sends.

### Verify

```
python3 verify_receipts.py --attestation attestation.json --receipts chain.json \
  --expected-measurement <from manifest build>
```

Through the broker: `--broker https://<broker> --key-file KEY --hotel <id>`
(`--hotel` has no default). Add `--require-sealed` so a level 1 (unsealed)
binding fails even without `--expected-measurement`. `--sandbox <id>` lists
one room's receipts while the room exists. `--cathedral-sandbox <id>` fails
unless a successful create receipt names that Cathedral sandbox id; the
output's `room_links` maps each room to the id its create receipt signed.

It checks the binding digest, REPORT_DATA, that the guest is not a debug
build (`cathedral.debug=1` on the measured command line fails), the AMD chain
(ARK, ASK and VCEK from AMD KDS, RSA-PSS SHA-384; pin the ARK with
`--ark-sha256`, repeated to accept any of several roots, or the KDS answer and the local cache are trusted), the VCEK chip id and TCB extensions, the
report signature (ECDSA P-384), each receipt signature (Ed25519) and the
chain links. It prints the policy timeline of each room
(`policy_timeline`) and checks each policy sha256.

A dedicated machine's create receipts also carry `owner_request_sha256`,
`owner_timestamp` and `owner_signature_b64`; `--owner-pubkey` checks them.

### Not covered yet

- **Image approval.** The verifier proves which measurement signed the
  receipts. `--approved-list FILE --approved-list-schema v1 --hotel <id>`
  (AB#968) checks that Cathedral's signed list v1 names this hotel with the
  report's chip and measurement. That is Cathedral's word, not proof that
  the build matches the source. List v1 has no policy, tenancy, HOST_DATA or
  release id, so those are not checked against it and `--require-release`
  fails; list v2 with reproducible release entries (plan PR 5) and
  `--release-file` are not built yet.
- A new boot makes a new key and a new chain. A restart of
  `room-sealed-receipts.service` inside the guest also makes a new key and a
  new binding.
- A room past its TTL is deleted by the receipts front with a signed
  `delete` receipt (`reason: "ttl"`, room-kit/README.md "TTL deletes through
  the front"). A room the API removes by itself (the front was down past the
  API's 300 s grace, an idle window, a revoked key) gets a `room_end`, not a
  delete receipt. Rooms that a bulk delete or an API restart removes one by
  one get no receipt of their own.
- After a restart of the receipts service, the broker serves the new
  binding only. Receipts signed under the old one verify only against an
  attestation saved at the time (`verify_receipts.py --save`).
- Broker to guest traffic is plain HTTP on the tap on a config hotel (see
  above). A miner hotel serves HTTPS from the guest; the broker pin is still open.
- The verifier does not pin the AMD ARK by default and has no minimum TCB
  unless you give one: `--min-tcb genoa:bl=12,tee=0,snp=30,ucode=88` (with
  `--ark-sha256`) checks every component of the current, reported, committed
  and launch TCB, refuses a processor the floor does not name, a report
  before version 3 and a VMPL other than 0 (AB#968). `--expected-chip-id`
  pins the chip. A policy that allows a migration agent (bit 18) always
  fails. The floor does not prove OEM platform firmware fixes beyond the SPL
  bytes.
- The broker's own records (placement, queue) are not signed.

## Miner hotel

A founding-miner hotel (AB#57) runs on a host the miner controls. The host is
not trusted with the hotel key or with room traffic. `SEALED_MINER=1` in
`sealed.env` builds a guest that keeps both inside.
Operator procedure (requirements, entry points, testnet and production steps,
open gaps): [docs/MINER_HOTEL.md](../../docs/MINER_HOTEL.md). The settings:

```
SEALED_MINER=1
SEALED_HOTEL_KEY_INSTALL_SIGNERS="<base64 Ed25519 public key of the control plane install key>"
SEALED_MINER_TLS_PORT=18443      # guest HTTPS port (measured)
SEALED_MINER_PUBLIC_PORT=9443    # host port forwarded to it (not measured)
```

### At boot, inside the guest

1. `guest-boot.sh` does not read a hotel key from fw_cfg. If the host puts
   one there, the guest logs it and ignores it, and `launch-guest.sh` passes
   none. The guest makes a guest-internal API key from its own
   `/dev/urandom`. Only the API, the health service and the reaper inside
   the guest use it. It never leaves the guest.
2. The receipts front makes three things in memory: the receipt key (as
   before), a P-256 TLS key with a self-issued certificate, and an X25519
   install key. The binding names all three, plus the pinned signers:

   | Binding field | Value |
   |---|---|
   | `tls_spki_sha256` | sha256 of the TLS key's DER SubjectPublicKeyInfo |
   | `hotel_key_install_x25519_b64` | the install key |
   | `hotel_key_install_signers_ed25519_b64` | the control plane keys from the measured `room.env` |
   | `hotel_key_source` | `"install"` |

   `REPORT_DATA = sha256(canonical(binding)) || 32 zero bytes`, as before,
   so the AMD-signed report commits to the TLS key and the install key.
3. The front serves every route over HTTPS on `SEALED_MINER_TLS_PORT` with
   that key. Plain HTTP on the tap (`:18090`) serves `GET /room/attestation`
   only. Anything else gets 403 `https_required`, and its body is not read.
   No bearer and no room traffic crosses the tap in the clear.
4. Until a key is installed, every call is 401 and nothing reaches the API.
   After that the front accepts only the installed key. It puts the
   guest-internal key on each call it passes to the API. The internal key is
   not a hotel key on the front.

A new boot, or a restart of the receipts service, makes new keys and a new
binding. The installed key is in memory only, so it is gone too. The control
plane treats that as a new boot: drain, then a fresh join with a new key.

### Join (control plane: polariscomputer #1588)

1. The miner signs an offer with `https://<public ip>:<SEALED_MINER_PUBLIC_PORT>`
   and the `binding_sha256` of this boot.
2. The control plane fetches `GET /room/attestation` over TLS. The peer SPKI
   must equal `binding.tls_spki_sha256`. The report must commit to the
   binding, the AMD chain must verify, and the measurement must be on the
   published list.
3. `GET /room/hotel-key-install-key`, over the same pinned TLS. The guest
   answers `{algorithm, binding_sha256, purpose: "hotel-key-install",
   x25519_public_b64, signature_b64}`, signed by the binding's receipt key
   over the canonical four fields.
4. `POST /room/hotel-key` with:

   ```json
   {"schema": "cathedral_hotel_key_install_v1", "binding_sha256": "<this boot>",
    "hotel_id": "miner-<id>", "key_sha256": "<sha256 of the key>", "issued_at": <unix seconds>,
    "envelope": {"algorithm": "x25519-hkdf-sha256-aes256gcm-v1", "ephemeral_public_b64": "...",
                 "nonce_b64": "...", "ciphertext_b64": "..."},
    "signature_b64": "<Ed25519, a pinned signer, over canonical(request without signature_b64)>"}
   ```

   The envelope uses the Escape plant construction: X25519, then HKDF-SHA256
   with salt = AAD and info = `cathedral.hotel-key-install.v1` || ephemeral
   || recipient, then AES-256-GCM. AAD = `hotel-key-install:<binding_sha256>`.

   The guest refuses the request in these cases:

   | Code | Status | Cause |
   |---|---|---|
   | `install_fields_invalid` | 400 | The field set is not exact |
   | `install_signature_invalid` | 403 | No pinned signer verifies the signature |
   | `install_wrong_binding` | 409 | The request names another boot |
   | `install_not_fresh` | 409 | `issued_at` is more than 900 s old or more than 300 s ahead |
   | `install_replayed` | 409 | `issued_at` is not newer than the last install |
   | `install_envelope_does_not_open` | 400 | Sealed to another key or under another AAD |
   | `install_key_invalid` | 400 | The key is not 32 to 256 of `[A-Za-z0-9_-]` |
   | `install_key_digest_mismatch` | 400 | The key's sha256 is not `key_sha256` |

   The exact request that installed the current key answers 200
   `"unchanged"`, so a retry after a lost answer is safe. A newer install
   replaces the key at once. The answer is `{key_sha256, hotel_id,
   issued_at, status}`. A receipt (`hotel_key_install`) records `key_sha256`
   and the signer, never the key.
5. The control plane joins the broker with the scoped miner enrollment key
   (#365) and the per-hotel key. The broker uses that key as the bearer to
   the guest.

### On the host

`host-net.sh` (run by the unit) adds, in miner mode only:

- a DNAT of `SEALED_MINER_PUBLIC_PORT` on this host's own addresses to the
  guest's HTTPS port, in nat PREROUTING (connections from elsewhere) and nat
  OUTPUT (connections this host opens, such as a broker on the same host,
  AB#822);
- a FORWARD accept for new connections to that port;
- the answers on those connections.

Nothing else comes in. The minute timer puts the rules back. The miner must
also do the following:

- Open the public port in any firewall outside this path: a cloud security
  group, a router port-forward, or an nftables forward chain with a drop
  policy.
- Have a public IPv4 address.
- Check from the host itself with `https://<guest ip>:<SEALED_MINER_TLS_PORT>`
  or the public origin; both reach the guest. A guest TLS key on the public
  origin does not prove the port is open from outside (the cloud firewall is
  not on this path): check that from another machine.

`install-sealed.sh` cannot count rooms in a running miner guest, because the
host has no key. A restart needs `SEALED_RESTART_WITH_ROOMS=1`, after the
control plane drains the hotel.

A debug build (`SEALED_DEBUG_SSH_PUBKEY`) gives the host root in the guest,
and so the hotel key. The measured command line shows `cathedral.debug=1`,
and #1588 and `verify_receipts.py` refuse it.

### Verify

```
python3 verify_receipts.py --origin https://<public ip>:<port> --require-sealed \
  --expected-measurement <from the build> --ark-sha256 <pin>
```

This makes one TLS connection to the guest, with no reconnect. It fetches the
attestation and the install key, and checks:

- that the TLS peer is the key the binding names;
- that the install key is signed by the binding's receipt key and is the one
  the binding names;
- everything a sealed attestation is checked for.

With a saved attestation, use `--tls-spki-sha256 <peer SPKI sha256>`, or
`--require-tls` to fail a binding that names no TLS key.

### Config hotel on guest TLS (AB#378)

Nothing in this mode is miner specific: `ROOM_MINER=1` turns on the guest TLS
key, the install key and the installed hotel key. A config (operator) hotel
uses it to keep the hotel key off the host too:

1. Build and install with `SEALED_MINER=1` and
   `SEALED_HOTEL_KEY_INSTALL_SIGNERS`; no `SEALED_API_KEY_FILE`. The host
   never holds the hotel key, and a key in fw_cfg is ignored.
2. In the broker config entry set `"sealed": true, "guest_tls": true` and
   point `api` and `health` at the guest's `https://` port. The broker pins
   the attested key (`broker/README.md`, "Guest TLS for config hotels").
3. Set `"hotel_key_install_signing_key_file"` on that broker entry (AB#817).
   The broker installs its `key_file` key with `POST /room/hotel-key` right
   after it pins each new guest key, so after every boot, and admits the
   hotel only after a good install (`broker/README.md`). The seed's public
   key is the `SEALED_HOTEL_KEY_INSTALL_SIGNERS` value of step 1.
4. `install-sealed.sh` cannot count rooms (no key on the host): drain the
   hotel before a restart and set `SEALED_RESTART_WITH_ROOMS=1`.

### Still open

- **fw_cfg hotel key.** The config-hotel path that reads the hotel key from
  fw_cfg (`guest-boot.sh`, `launch-guest.sh`, `install-sealed.sh`) goes once
  every config hotel runs guest TLS. It is a measured change: a re-seal.
- **`amd_verifier` TLS flag.** The broker checks `tls_spki_sha256` and
  `hotel_key_source` itself (`verifyMinerTLSBinding`); it does not yet pass
  `--tls-spki-sha256 <peer>` to the `amd_verifier` command.
- **`admission_policy`.** The broker must report it in operator capacity
  (#1588 checklist).

## Preview URL ingress on the host (AB#423)

`SEALED_GUEST_INGRESS=1` in `sealed.env` makes `host-net.sh` add, the same
way as the miner port:

- a DNAT of `SEALED_INGRESS_PUBLIC_PORT` (default 443) on this host's own
  addresses to the guest's ingress port `SEALED_INGRESS_TLS_PORT` (default
  8443);
- a FORWARD accept for new connections to that port, and the answers on them.

Host side only: not measured, no re-seal. TLS ends in the guest, with a key
made there; the certificate is the hotel's Let's Encrypt wildcard, proven over
DNS-01 through the broker (broker README, "Preview URL certificates"). Before
turning it on: nothing else on the host may need port 443 on its own
addresses, the port must be open in any outer firewall, and `*.<hotel
id>.<zone>` must point at this host. `down` removes every port forward tagged
for this hotel, whatever `sealed.env` says now, so turning ingress off or
editing the public port leaves no old forward behind; `up` and `check` drop
such a leftover too (`check` only once the guest unit is inactive or failed,
never while it is activating or deactivating), and `down` (or `check` for a
stopped guest) exits non-zero if it could not. A forward matches every local address, so `up`
refuses a public port that another sealed hotel on this host already
forwards, and refuses to add one when it cannot list the rules. The check and
the add hold a host-wide lock (`/run/lock/sealed-hotel-dnat.lock`), so two
hotels starting together cannot both take one port.

## Preview URL ingress in the guest (AB#422)

`SEALED_ROOM_GUEST_INGRESS=1` makes the front create the ingress TLS key in
the guest and name its SPKI sha256 in the binding (`guest_ingress`). Add
`SEALED_INGRESS_ZONE` (the broker's `acme_dns` zone; the planned zone is
`hotels.cathedralusercontent.com`, not live yet) and `SEALED_INGRESS_BROKER_URL` (the broker's
https origin) and the guest also serves on that key:

- `build-guest.sh` writes `ROOM_INGRESS_ZONE`, `ROOM_INGRESS_BROKER_URL`,
  `ROOM_INGRESS_TLS_LISTEN` (`${SEALED_LINK_GUEST_IP}:SEALED_INGRESS_TLS_PORT`, the guest IP
  from the fw_cfg link at boot, so not a per-hotel value in the image),
  `ROOM_INGRESS_PUBLIC_PORT` (`${SEALED_LINK_INGRESS_PUBLIC_PORT}`: `SEALED_INGRESS_PUBLIC_PORT`
  through fw_cfg `opt/cathedral/ingress-public-port`, since two ingress hotels on one host
  forward two public ports) and `ROOM_ACME_DIRECTORY` (default Let's Encrypt)
  into the measured room.env, and adds a guest nft accept for
  `SEALED_INGRESS_TLS_PORT` on the uplink from any source, like the miner
  port. Without a zone neither is written: room.env and the firewall are byte
  for byte what they were. `SEALED_INGRESS_TLS_PORT` is now in the
  measurement too: keep it equal to the host's value.
- The binding's `guest_ingress` also names the `zone`, so a verifier can check
  an expose URL's host.
- `room_ingress.py` (in the front's process) serves HTTPS on that port with
  the ingress key. The key stays in the front's memory; `load_cert_chain`
  reads it from a root-only file in `/run/room-receipts` (tmpfs, guest memory)
  that is removed at once. Until a certificate arrives, the same key serves
  its self-issued certificate.
- `room_acme.py` gets a certificate for `<hotel id>.<zone>` and
  `*.<hotel id>.<zone>` (RFC 8555, ES256 account key made per process and
  never written). DNS-01 goes through `PUT /v1/broker/acme-challenge`, signed
  with the receipt key (broker README, "Preview URL certificates"); the
  record is removed after each order. The broker answers 403 until it has
  admitted this boot's binding, so the first tries back off (30 s doubling to
  1 h). Renewal is two thirds into the certificate's life.
- `POST /v1/sandboxes/<id>/expose {"port": n}` is answered by the front, not
  the API (which still answers 501): for a running room it returns
  `https://<room id with _ as ->-<port>.<hotel id>.<zone>/` (`:<public port>`
  when not 443) and an `X-Room-Receipt` that names `expose_port`,
  `expose_url`, `expose_host` and `ingress_tls_spki_sha256`. Before the
  certificate it answers `503 ingress_not_ready`; a serial room answers `409
  room_serial_unsigned` (its traffic would be unsigned). Every answer to a caller
  with the key is signed. `verify_receipts.py --receipt-header <value>
  --ingress-spki-sha256 <peer>` checks the receipt against the binding and the
  served key against `guest_ingress.tls_spki_sha256`.
- A request to an exposed host goes, as one request and answer, to the room
  API's guest port dial (`ports/<port>/http`, AB#605) for `127.0.0.1:<port>`
  inside the room. A host nothing exposed answers 404; a deleted room's URLs
  end with it. No WebSocket or streamed answer yet (the dial buffers, 16 MiB
  request cap), and the dial drops cookies.

Before turning it on: the broker needs `acme_dns` for the zone, `<hotel
id>.<zone>` and `*.<hotel id>.<zone>` must point at the host (A records), and
the host needs `SEALED_GUEST_INGRESS=1` (above). Every boot (and every restart of
the front) makes a new key, so each orders a new certificate: Let's Encrypt allows 5 for the same
names per week, so a hotel that restarts more often than that waits for the
limit (the old URLs serve the self-issued certificate meanwhile). Every
hotel in the zone also shares Let's Encrypt's 50 certificates per week for the
registered domain (cathedralusercontent.com for the planned
hotels.cathedralusercontent.com). A
certificate that expires without a renewal turns expose off again (503) until
the next one arrives. Point
`SEALED_ACME_DIRECTORY` at Let's Encrypt staging for trials.

Still open: a live run after the re-seal (https to a room port answered with
the key the binding names, the expose receipt verified); WebSocket and
streamed answers on Preview URLs; the broker's `acme_dns` config and the DNS
records on the live zone.

## Premade VM slot signer (AB 1033)

`SEALED_ROOM_VM_SIGNER=1` turns on two bearer routes on the front, for shared,
non-miner hotels only (`build-guest.sh` refuses the others):

- `POST /room/vm-slot-key {"slot_id": "slot-<12 hex>"}` makes an Ed25519 slot
  key in memory and answers it with a `cathedral.vm.slot-key/v1` statement
  signed by the receipt key. The same slot id gets the same bytes.
- `POST /room/vm-assign` with `slot_id`, `identity_b64`, `assignment_id` and
  `authorized_keys_b64`: the slot key signs its one assignment, the slot drops
  its reference to the key, and the answer is `{proof_b64, proof_sha256}`, a
  `cathedral.vm.slot-proof/v1` that `scripts/vm_slot_proof_ref.py` verifies
  offline. The same four inputs get the same bytes; others get `409
  already_assigned`.

Slots live in the front's memory only: after a restart every slot is `404
slot_unknown`. At start the front checks its own launch with the verifier's
rule (`verify_receipts.sealed_policy_problem`) and refuses to sign (`403
vm_signer_refused` with a `reason`) on a debug or migration policy, a debug
build, a miner, a dedicated hotel, or a binding the proof cannot carry. Rooms
still serve. Off adds nothing to the measured room.env; on appends the one line
`ROOM_VM_SIGNER=1`, so it changes the measurement at that build.

## Host image cache (reboot-proof images, phase 1)

The guest's image store is on the per-boot scratch, so every guest restart and
every new build starts with no images (docs/REBOOT_PROOF_IMAGE_STORE.md, PR
#1005). `SEALED_ROOM_IMAGE_CACHE=1` makes them come back from this host's disk:

- **Host** (`image-cache.sh`, run by `install-sealed.sh`; not measured): one
  CNCF distribution `registry` (pinned 3.1.3, sha256 checked) per upstream in
  pull-through mode, ghcr.io on port 5101 and Docker Hub on 5102, on the
  host-only address `10.215.255.254` (dummy interface `cathcache0`), data in
  `SEALED_IMAGE_CACHE_DIR`. No upstream login. A host INPUT chain drops the
  ports from non-private sources; `host-net.sh` opens them to this hotel's
  guest only. `image_cache_guard.py` (timer, every minute) evicts the least
  recently read blobs above `SEALED_IMAGE_CACHE_CAP_GIB` (200) and keeps
  `SEALED_MIN_HOST_FREE_GIB` free after every sealed disk is full, stopping the
  cache if it must. Manifest digests in `/etc/cathedral-image-cache/keep.txt`
  are never evicted. `image-cache.sh status sealed.env` prints the guard's last
  run; `image-cache.sh remove sealed.env` turns it off (blobs stay on disk).
- **Guest** (measured): one appended room.env line, `ROOM_IMAGE_CACHE`. dockerd
  trusts plain HTTP to the two cache endpoints only. The hotel API pulls an
  image with no login from the cache **by digest only**; a tag is resolved at
  the real registry first (Hub tags at `registry-1.docker.io`, not a mirror),
  then the image is recorded under its real name (a manifest-only pull: the
  layers are already local). dockerd checks every byte against its digest.
- **Fallback**: a cache error, an idle cache pull (120 s with no progress), a
  tag that does not resolve, or a digest mismatch runs the normal pull. A
  mismatch also logs `ALERT digest mismatch`. Counters are in `/v1/quota`
  under `image_cache`. Images with a registry login never use the cache.

The first boot with the cache fills it at today's speed; the payoff starts at
the second restart, same build or not.

## Remove

```
sudo systemctl disable --now room-sealed-<name>-net.timer # or it puts the host link back every minute
sudo systemctl disable --now room-sealed-<name>.service   # stops the guest, removes the host link rules
sudo rm -f /etc/systemd/system/room-sealed-<name>.service /etc/systemd/system/room-sealed-<name>-net.{service,timer}
sudo systemctl daemon-reload
sudo rm -rf $SEALED_DIR                                    # images, scratch and data disks, venv
```

Remove the hotel from the broker config. The apt packages stay.

## Reproducible build (SEC-06, W3-C)

`SEALED_REPRO_BUILD=1` in sealed.env (default 0: the build is as before):

- needs `SEALED_SNAPSHOT` and its committed `SEALED_PACKAGES_LOCK`
  (`SEALED_PACKAGES_LOCK_UPDATE=1` is refused), and `SEALED_OVMF_SHA256`:
  the build stops unless the firmware is that file.
- bakes into `/opt/pool-room` in the measured initrd what `install.sh` used to
  download at every boot: the pinned gVisor, uv and Caddy archives (restic and
  rclone when their features are on) under the cache names `install.sh` checks,
  the Python runtime the pinned uv installs, and the wheels of
  `files/requirements.lock` (by hash). `repro_relocate.py` turns the build path
  uv writes into the runtime into `/opt/pool-room`, so it is not in the image.
- writes `ROOM_OFFLINE_INSTALL=1` into the measured `room.env`. `install.sh`
  then never calls curl: a missing or wrong file stops the boot install with a
  message, and uv runs with `UV_OFFLINE=1` and `--no-index --find-links`.
- removes per-run files and runs `host_leaks` from `vm/build-bundle.sh` (the
  same check the VM bundle uses) before packing; packs with one zstd thread.
- adds `"reproducible": {"offline_boot": true, "zstd_threads": 1}` to
  `manifest.json`.

Check it before publishing:

    verify-reproducible.sh sealed.env [WORK_DIR]       # two builds from nothing, as root
    verify-reproducible.sh --compare IMAGE_A IMAGE_B   # two images from two rebuilders

Both compare `OVMF.amdsev.fd`, `vmlinuz`, `initrd.cpio.zst`, `cmdline`,
`manifest.json` and `packages.lock` byte for byte and check that each image says
`ROOM_OFFLINE_INSTALL=1` in the room.env inside its initrd.

Still from the network at boot, out of this switch: the room daemon pulls the
probe image (`PROBE_IMAGE`) from the registry mirrors, and the guest's runtime
traffic (ACME, volumes, snapshots) is unchanged.
