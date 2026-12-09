# Sealed data volume: persistent workspaces the host cannot read

Status: phase 1 in this change. Not on any live hotel. A live hotel gets it
only through a roll in a window Toby approves.

## The problem

A sealed hotel is one AMD SEV-SNP guest. SEV-SNP encrypts guest memory. The
guest's disks are files on the host.

What the code did before this change (every sealed build since 9594d48):

- The guest has one disk, the scratch disk. At every boot `guest-boot.sh`
  opens it with dm-crypt (plain, AES-XTS-512) and a random key from the
  guest's `/dev/urandom`. The key lives only in guest memory.
- Docker, the room file systems, `/work` and workspaces live on the scratch.
- So the host already sees only ciphertext. But nothing survives a restart:
  at the next boot the old key is gone and the scratch is formatted again.
  Persistent workspaces lasted until the next guest restart or roll.

This comes from the code and the proof below; no live hotel's host disk was
inspected. By the code, the security table line "the machine does not
encrypt stored data" is wrong for the scratch disk. The true gap was that
encrypted data could not persist.

## What this change does

1. A second disk, `$SEALED_DIR/data.raw` (sparse, `SEALED_DATA_GIB`), virtio
   serial `sealed-data`. Only a build with `SEALED_DATA_GIB` > 0 and
   `SEALED_ROOM_WORKSPACES=1` uses it. The switch is in the measured
   `room.env` (`ROOM_WORKSPACES_SOURCE=/srv/sealed-data/workspaces`) and in
   `manifest.json` (`data_volume`).
2. At every boot, before the room kit install, `sealed-data.sh` makes the
   key with `sealed_data_key.py` and opens the disk as LUKS2. The first boot
   formats it (LUKS2, then xfs). It mounts it at `/srv/sealed-data` with
   `nosuid,nodev,noexec`.
3. `room-data.sh` binds `/srv/sealed-data/workspaces` at
   `$ROOM_DATA_DIR/workspaces`. The API, its mount check, the owner layout
   and `meta.json` are unchanged; they now sit on the data volume.
4. Everything else stays on the scratch disk with its per-boot key. Only the
   data that must persist is under the long-lived key.

## Threat model

Protects the confidentiality of workspace data against anyone who reads the
host's disk: the host operator, a host backup or snapshot, the provider's
storage layer, a disk that leaves the machine. They get the LUKS2 header and
ciphertext.

The host can also write the disk, and the LUKS2 header lives on it, so the
host can edit the header. The header carries the key slot (the volume key
encrypted under the derived passphrase, which the host cannot read without the
key), the segment cipher and sector size, and a cathedral token (the build's
launch identity and a `key_id` label, not the key). None of these reveal the
data, but a host could edit the cipher to a null cipher (Trail of Bits,
2025-10-30) to make the guest write in clear. So the guest does not trust the
header: after open, `verify_header()` proves the mapping is our
`aes-xts-plain64` / 4096-byte-sector / 512-bit layout (device-mapper table and
header JSON), refuses a key slot or segment with a null cipher, refuses to
format a decrypted device that already holds a file system, and requires
cryptsetup 2.8.1 or newer. On any mismatch the volume is closed and left
untouched (status `tampered`). A sparse `data.raw` still reveals which blocks
were written (we issue no discards, so it does not leak the free map, but the
backing file's allocation does), which is metadata, not content.

Trusted: the AMD secure processor and its firmware, the measured guest build
(OVMF, kernel, initrd, command line), cryptsetup and dm-crypt in that build,
and the people who publish a build.

Not protected (see "Still not covered"): availability, integrity and
freshness of the data (the host can corrupt or roll back ciphertext blocks;
XTS has no authentication), and what the host can do through the hotel API.

## Key source

`sealed_data_key.py` runs inside the guest with the system python3 only.

1. `MSG_KEY_REQ` through the `SNP_GET_DERIVED_KEY` ioctl on `/dev/sev-guest`:
   - root key: VCEK (`root_key_select` 0). The key is unique to the chip.
     Another machine cannot make it.
   - `guest_field_select` = `0x9`: GUEST_POLICY and MEASUREMENT. Another
     build (any change to OVMF, kernel, initrd, command line or vCPU count),
     a debug policy, or a debug build (`cathedral.debug=1` is on the measured
     command line) gets another key.
   - VMPL 0, GUEST_SVN 0, TCB_VERSION 0.
2. HOST_DATA from the guest's own report (configfs-tsm, the same path as
   `room_receipts.py`). The chip signs the report, so the host cannot change
   HOST_DATA after launch.
3. Passphrase = HKDF-SHA256(salt `cathedral-sealed-data-v1`, IKM = the chip
   key, info = `luks2-passphrase\0` || field select (8 bytes LE) || HOST_DATA),
   32 bytes. `key_id` uses info `key-id\0` || the same, 8 bytes, hex.

Why these fields and not others:

| Field | In the key | Why |
|---|---|---|
| Chip (VCEK root) | Yes | A copied disk is useless on another machine |
| MEASUREMENT | Yes | Only this exact build opens the volume |
| GUEST_POLICY | Yes | A debug or migratable policy gets another key |
| HOST_DATA | Yes, by HKDF in the guest | No field select bit exists. On a dedicated machine HOST_DATA names the owner: a relaunch naming another owner gets another key. On a shared machine it is the manifest digest |
| FAMILY_ID, IMAGE_ID | No | They come from the ID block. The host signs the ID block with an ID key of its own choice, and no field select bit covers the ID key (bits 0 to 6: policy, image ID, family ID, measurement, SVN, TCB, launch mitigation vector). A host could launch its own image with our IDs and get the same key |
| GUEST_SVN | No | Also from the ID block; we launch without one |
| TCB_VERSION | No | A host firmware update would change the key and strand the volume. The cost: a key made under an old TCB stays valid after the update |

LUKS2 settings: `aes-xts-plain64`, 512-bit key, 4 KiB sectors, one key slot,
PBKDF2 with 1,000 iterations. The passphrase is a uniform 256-bit key, so a
slow KDF adds nothing. We issue no discards, so the mapping does not pass the
free-block map to the host; the sparse backing file still shows which blocks
were ever written, which is metadata, not content. At boot the guest verifies
the header against this layout before it trusts the device (see the threat
model).

The key goes to stdout only. `sealed-data.sh` keeps it in a 0600 file on
`/run` (tmpfs, so guest memory) while cryptsetup runs, then removes it. No
log, status file or receipt holds it.

## Boot states

`sealed-data.sh` writes `/run/sealed-data.status`. Health shows it as
`workspaces_storage`; the serial log shows `[sealed-data]` lines.

| State | Meaning | Workspaces this boot |
|---|---|---|
| `new` | A blank disk (every byte zero): formatted now | Data volume |
| `open` | Opened with this build's key, header verified | Data volume |
| `locked` | A LUKS2 volume no key slot of which opens with this key (another build, chip or HOST_DATA). Left untouched | Scratch (gone at next boot) |
| `tampered` | The header is not our layout (null cipher, wrong sector, extra segment). Closed, left untouched | Scratch |
| `broken` | The disk holds data that is not a LUKS2 volume (not all zero, for example damaged LUKS2 signatures or a zeroed header over a payload), a disk that could not be read to its end, a LUKS header cryptsetup cannot read, an existing volume whose token does not say `fs: xfs` (closed, never formatted, whatever `blkid` says), or xfs does not mount. Left untouched | Scratch |
| `absent` | No data disk attached | Scratch |
| `nokey` | The secure processor gave no key | Scratch |
| `error` | A step failed, or cryptsetup is older than 2.8.1 (serial log); the boot goes on | Scratch |

Rules:

- The guest formats only on positive evidence of a blank disk: every byte of
  the device reads as zero, as a fresh sparse `data.raw` does. A zero header is
  not enough: a disk whose first 16 MiB were zeroed can still hold a payload
  that a header backup would restore. Anything else that is not LUKS (for
  example damaged LUKS2 signatures, or a zeroed header over a payload), and a
  disk that cannot be read to its end, is `broken` and left untouched. A disk
  with data stops the read at its first nonzero byte; only a blank disk is
  read whole, once, at its first boot. It runs mkfs only in the same boot that
  proved the disk blank, ran luksFormat and opened the new volume. A volume
  from an earlier boot whose token does not say `fs: xfs` is `broken`: it is
  closed and nothing is written, because the token sits in the host-held LUKS
  header and a lost token must not turn into a format of customer data.
- Recovery after a first boot that stopped between luksFormat and the token
  (power loss, mkfs failure): the next boot reports `broken`. Such a volume never
  served a room, so an operator stops the guest, removes `data.raw` and boots
  again. A person decides; the guest never does.
- A locked or broken volume does not stop the hotel. Rooms without a
  workspace work; a create that names an old workspace answers 404
  `workspace_not_found`.
- To start empty: stop the guest and remove `data.raw`.

## Miner hotels

Workspace owners are a hash of the API key the API sees. On a miner hotel
that is the guest-internal key, made at every boot. With the data volume
open, `guest-boot.sh` makes it once and keeps it at
`/srv/sealed-data/hotel/internal-api-key` (0600), so owners stay the same
after a restart. Without the volume it is made per boot, as before.

## Upgrade path

A roll changes the measurement, so the new build cannot open the old volume.

### Phase 1 (this change): explicit choice at every roll

`install.sh --sealed` reads the launch identity (measurement, policy and
HOST_DATA) from `data.raw`'s own LUKS token and compares it with the launch
identity the new build would run with. It gets the new build's HOST_DATA from
`launch-guest.sh` itself, so the two never disagree. The read runs `cryptsetup
token export` on the host, so the host needs `cryptsetup` (the installer adds
`cryptsetup-bin` to its apt packages when a data volume is configured). If the
binary is still missing, the installer stops before any choice, changes nothing
and says to install it: an unreadable token is never treated as another build's
volume, so `reset` is never offered for a volume that could not be read. When
the identities match,
the new build opens the volume and the roll proceeds. When they differ, it
stops unless the operator has written a one-line choice to
`$SEALED_DIR/data-on-new-build` (consumed by the run that uses it, so it never
silently applies to a later roll):

- `reset`: `data.raw` becomes `data.raw.prev` and the new build starts an empty
  volume. It refuses to overwrite an existing `data.raw.prev` unless
  `SEALED_DATA_OVERWRITE_PREV=1`, so an earlier owner's volume is never lost.
  Until the new build's measurement checks, an EXIT trap puts the owner's
  volume back on every failure path (a measurement mismatch, a guest that never
  attests, any error), not only a mismatch. On success `data.raw.prev` stays
  for the operator to remove once the new build is vouched for.
- `keep`: `data.raw` stays. The new build boots `locked` and keeps workspaces
  on the scratch. Rolling back to the old build opens it again.

So in phase 1, workspaces outlive restarts of the same build (host reboot,
guest crash, unit restart, `SEALED_SKIP_BUILD=1` reinstall), not a roll.
That is better than before (nothing outlived a restart) and a roll can no
longer drop or strand data without the operator saying so.

### Phase 2 (Option A — decision locked 9 Dec 2026): attested rekey before a roll

Decision: Option A (guest→guest on the same chip). Option B (key outside the
guest) rejected. Build starts switched off (`SEALED_DATA_HANDOVER=0`); first
handover-capable roll carries no files; dead machine still loses the disk.
Details: `docs/decisions/2026-12-09-auto-slots-and-key-handover.md`.
Code: `room-kit/sealed/data_handover.py` + `cathedral/data_successor.py` +
mailbox helpers in `room-kit/sealed/data_handover_mailbox.py`.
`POST /room/data/successor` answers `501 handover_off` until the flag is on;
when on, M1 verifies the approval/offer and seals the LUKS volume key to M2
(steps 3–4). Host rekey guest + `luksAddKey` soak (steps 1–2, 5–6) stay ops/
canary behind the same switch.

LUKS2 holds up to 32 key slots, so one volume can carry a slot for the old
build and one for the next. Only a guest of the next build on this chip can
make the next key, so that guest must take part:

1. Build M2. A release key signs `{hotel, from: M1, to: M2}`. Its public key
   is pinned in the measured `room.env` (`SEALED_DATA_SUCCESSOR_SIGNERS`), in
   the same way as `SEALED_HOTEL_KEY_INSTALL_SIGNERS`.
2. The host starts M2 as a short rekey guest: the same vCPU count (the
   measurement needs it) and the same HOST_DATA as its real boot, little
   memory, no network card, a small mailbox disk. An fw_cfg flag selects rekey mode; in that mode the guest never
   starts the hotel.
3. M2 makes an X25519 key and a report with REPORT_DATA = sha256 of its
   offer, and writes the offer to the mailbox.
4. The operator posts the offer and the approval to M1
   (`POST /room/data/successor`). M1 checks: a pinned signer signed the
   approval; it names M1's own measurement as `from` and the report's as
   `to`; the report chains to a pinned AMD ARK; CHIP_ID equals M1's;
   policy equals M1's; REPORT_DATA covers the offer. M1 then seals the LUKS
   volume key to M2's X25519 key (the hotel-key install envelope:
   X25519, HKDF-SHA256, AES-256-GCM).
5. M2 opens it, makes K(M2), and writes AES-GCM(HKDF(K(M2)), volume key) to
   the mailbox. Only an M2 guest on this chip can open that wrap, so the host
   may keep it. M2 stops.
6. The roll boots M2 with the wrap in fw_cfg. M2 finds no slot for its key,
   opens the wrap, and adds its slot (`cryptsetup luksAddKey
   --volume-key-file`). After a soak the M1 slot is removed.

Trust: whoever holds the release key can approve a build that reads the data.
That is the trust a release already needs, and the volume key never leaves an
SNP guest on that chip. Decision needed: who holds the signer (custody).

Rejected:

- A key bound to FAMILY_ID and IMAGE_ID: not safe (the host signs the ID
  block; see the table above).
- An escrow key off the machine: a standing ability to open any copy of the
  disk.
- Customer export and import of workspaces: product work; a later phase for
  customers who want their own copies.

## Synced volumes: signed generation chain (AB#395, phase 1 contract)

Status: protocol and tests only (`cathedral/volume_chain.py`,
`tests/test_ab395_volume_chain.py`). Nothing runs on a hotel. It is in the
cathedral package, not `room-kit/`, so the measured guest does not change until
a deliberate pin move.

A synced volume is an encrypted restic repo that one sealed guest writes and
another may restore. Storage and hosts are not trusted, so its history is a
chain of Ed25519-signed statements, each signed over a fixed label plus its
canonical JSON (a room receipt signed by the same key is never a commit):

- **volume** (registry): its digest is the parent of generation 1.
- **lease** (registry): one write lease per volume, to one boot. It names the
  boot's `receipt_key_ed25519_b64`, the binding digest and the measurement.
  The registry grants only to a sealed binding whose SNP report the verifier
  already checked. Renewal by the same key keeps `lease_id` and `lease_seq`; a
  reboot is a new key, so a new lease once the old one ends or is released.
- **commit** (lease holder's receipt key): restic repo id and snapshot id at
  generation head + 1 on top of the head digest. The registry accepts it only
  from the current, unexpired lease (Decision 6, 4 Nov). An exact resend of
  the head commit returns the same head, even after its lease expired or was
  handed over, so a holder that lost the answer learns its write landed.
- **head** (registry): signed on every accept.

Restore checks the whole chain against a registry-signed head: links,
generations, lease order (each new lease starts at the head it was granted on,
with a higher `lease_seq`) and every signature. A prefix short of the head, or
a commit a former holder signed after its lease ended, is refused. The
restoring guest must fetch the head from the registry over an authenticated
channel, not from storage: an older signed head with its matching prefix would
otherwise pass. Lease expiry is not checked at restore time.

Not in this phase: the pinned restic and the volume agent, the guest route by
which the agent gets a commit signed by the receipt key (and who may call it),
volume-key-install through key release (AB#392), the storage gateway that calls
the sub-token check (cathedral/volume_subtoken.py: prefix, IP, expiry, no delete;
the token and its check are built, enforcement on Hippius (AB#394) is not), the control plane's
persistent registry, and the live proof: a workspace written on one sealed
hotel restores on another host.

### Turning synced volumes on in a sealed build (AB#789)

`build-guest.sh` writes the volume agent's settings into the measured
`room.env` only when `sealed.env` sets `SEALED_ROOM_VOLUMES=1`:

| sealed.env | room.env | Check before the build |
|---|---|---|
| `SEALED_ROOM_VOLUMES` | `ROOM_VOLUMES=1` | 0 or 1; 1 needs `SEALED_DATA_GIB > 0` |
| `SEALED_ROOM_VOLUME_REGISTRY_URL` | `ROOM_VOLUME_REGISTRY_URL` | https, lower-case host, no login, query or trailing slash |
| `SEALED_ROOM_VOLUME_GATEWAY_URL` | `ROOM_VOLUME_GATEWAY_URL` | same |
| `SEALED_ROOM_VOLUME_REGISTRY_KEYS` | `ROOM_VOLUME_REGISTRY_KEYS` | 1 to 4 comma-separated base64 Ed25519 public keys |
| `SEALED_ROOM_VOLUME_COMMIT_SECONDS` | `ROOM_VOLUME_COMMIT_SECONDS` | empty, 0 or 30..86400 |

All five are measured, so a guest trusts only the registry keys and origins
its measurement names. With `SEALED_ROOM_VOLUMES` 0 or unset no volume line is
written and the `room.env` bytes (and the measurement) are as before.

## Still not covered

- **Integrity and freshness (tracked separately, see AB#396).** XTS has no
  authentication. `verify_header()` checks the LUKS2 header layout, but not the
  data blocks: the host can corrupt sectors (the guest reads garbage) or put
  back an older copy of the whole disk, and the guest does not notice.
  dm-integrity or AEAD would catch corruption, not an old copy; a generation
  counter is needed for rollback. For volumes synced off the machine, the
  signed generation chain below (AB#395) is that counter.
  AB#1176 adds the corruption part behind a measured setting, default off:
  `SEALED_DISK_INTEGRITY=data|all` makes new volumes (and with `all` the
  scratch) LUKS2 with hmac-sha256 integrity, so a changed block fails its read
  and raises an alert (docs/SEALED_DISK_INTEGRITY.md). Rollback is still open.
- **Availability.** The host can delete `data.raw`. There is no backup and
  no replica.
- **The hotel API.** On a config hotel the host holds the hotel key and can
  read and write room files through the API with no receipt
  (`sealed/README.md`). Encryption at rest does not change that. A miner
  hotel (the key arrives over attested TLS) does.
- **Firmware updates.** The key does not mix in TCB_VERSION. Not yet tested
  across a real host firmware update.
- **Unclean stop.** `systemctl stop` sends SIGTERM to QEMU, which is a power
  cut for the guest. XFS replays its log; writes from the last ~30 s that a
  room did not fsync can be lost. A graceful ACPI shutdown is a follow-up.
- **A guest compromise.** Root in the guest (for example a gVisor escape)
  can read the open volume and the key, as it can read all room data today.
- **Owner keys.** Owners are a hash of the hotel API key. Rotating a config
  hotel's key hides its workspaces (true on unsealed hotels too).
- **Size.** Fixed when `data.raw` is made; no grow. No byte quota per
  workspace (as before).
- **First boot time.** The first boot reads the whole blank disk before it
  formats it, before the room API starts, so the time grows with
  `SEALED_DATA_GIB`. `install.sh --sealed` waits 15 min for the first
  attestation. The read rate inside an SNP guest is not measured yet: measure
  it on the canary before a large disk.
- **The `poolroom` uid.** It is stable across restarts of one build. Phase 2
  must pin it, because a new build could give it another uid.
- **Miner hotel path.** Unit-tested only; the proof below is a config hotel.

## Rollout (Toby)

1. Review and merge. Nothing changes on a hotel until it is rebuilt.
2. Canary, one hotel, in an approved window. Pick a shared config hotel (the
   proof drives the hotel API with the host's hotel key, so not a miner hotel
   and not a dedicated one). Steps:
   - Set `SEALED_DATA_GIB` and `SEALED_ROOM_WORKSPACES=1` (the disk check counts
     the data disk). Size it so the first boot fits the 15 min attestation wait
     of `install.sh --sealed`: the first boot reads the whole blank disk.
   - Rebuild and measure. Both settings are in the measured `room.env`, so the
     measurement and the shared HOST_DATA change: the new measurement goes into
     `approved-measurements.json` (cathedral-site PR) and the broker's
     `sealed_host_data` before the roll.
   - Cordon or drain the canary in the broker, then roll. The first roll needs
     no `data-on-new-build` choice: there is no `data.raw` yet.
   - Copy `scripts/sealed_data_proof.py` to the host (one file, standard
     library only), run the restart proof and paste its output on the card:

     ```
     sudo python3 scripts/sealed_data_proof.py restart --env /srv/sealed-hotel/sealed.env
     ```

     It refuses (exit 2, nothing done) on a miner or dedicated hotel, with the
     data volume off, when health `workspaces_storage` is not `new` or `open`,
     or with live rooms (`--allow-live-rooms` overrides; those rooms end with
     no delete receipt). It then writes a random marker and 20,000 marker lines
     to a new workspace and a copy onto the room's own root file system (the
     scratch disk), waits 45 s for writeback (a unit stop is a power cut for
     the guest), restarts `room-sealed-<name>.service`, waits for a new
     `boot_id`, and checks: the same measurement and HOST_DATA, health `open`,
     `persistent` true, the same `key_id`, the workspace listed, a new room
     reading the marker and the 20,000 lines back (sha256 of the whole file). On the host it counts the
     marker in the allocated extents of `data.raw` and `scratch.raw` (must be
     0), checks the LUKS2 magic and samples the entropy of the written sectors
     after the header. It deletes its rooms and the workspace (unless
     `--keep-workspace`). Exit 0 and `Result: PASS` only if every step passes.
     The hotel key is never printed.
   - Uncordon.
3. Copy for customers: workspaces on sealed hotels last until the next
   re-seal (phase 1), not forever.

## Proof on an SNP host (c48)

Run 3, 7 Nov 2026 07:19 to 07:24 UTC, the `room-kit/` tree of cc842db.
A non-production guest `diskproof` (4 vCPU, 8 GiB, a 40 GiB scratch, a
4 GiB data disk) built with this kit's `build-guest.sh` and started with
this kit's `launch-guest.sh` as a transient unit, on its own tap `sdc0`,
with a random test hotel key. Never joined to a broker. The driver scripts
(`proof.sh`, `run2.sh`) are in the pull request's proof comment.

Setup (once): the base root file system with `mmdebstrap` from the Ubuntu
`.deb` unpacked under `/root/snptest/disk-crypt/tools` (nothing installed on
the host), the pinned API tarball (`make-dist.sh 20d81fb`, sha256 equals
`versions.lock`), `sev-snp-measure==0.0.12` in a venv.

```
build-guest.sh sd/sealed.env           # build 1
build-guest.sh sd/sealed-build2.env    # build 2: SEALED_ROOM_MAX_SLOTS 21, another measured room.env
build 1 fa3c9bd3bc421e40e1c1fafe48da3c290e24af87359f48db783be12a5fe773209c9fb8a10f3e036833480fed1868d728
build 2 ca8b23df2206df3c2f1df577de8580b5c01b566831076f36c1f71d05a34a04eb61a2ce49199d9b02503f601b84289e75
host-net.sh up sd/sealed.env
systemd-run --unit=diskproof-guest ... launch-guest.sh sd/sealed.env
```

**Boot A, build 1: a blank data disk.** The report's measurement equals the build.

```
[sealed-data] no volume on the data disk: making one (key_id b347e4ae2df1d798)
[sealed-data] new: LUKS2 volume mounted at /srv/sealed-data (4211081216 bytes)
measurement fa3c9bd3...d728   expected fa3c9bd3...d728
workspaces_storage {"key_id": "b347e4ae2df1d798", "persistent": true, "state": "new", ...}
```

A room (`alpine:3.20`, workspace `proof`) writes a marker file and 20,000
marker lines to `/workspace`, and a copy of them to its own root file system
(on the scratch disk), then `sync`:

```
POST /v1/workspaces {"name":"proof"}                                  201
POST /v1/sandboxes {"image":"alpine:3.20","workspace":"proof"}       running
exec: printf MARK > /workspace/marker.txt; 20000 lines > /workspace/bulk.txt; cp to /root/scratch-copy.txt; sync
-rw-r--r-- 1 root root 968890 /root/scratch-copy.txt
-rw-r--r-- 1 root root 968890 /workspace/bulk.txt
-rw-r--r-- 1 root root     38 /workspace/marker.txt
CATHEDRAL-DISK-PROOF-f71e2bab1964fdc7
```

**The host side, after 45 s and a stop of the guest:**

```
grep -a -c -F CATHEDRAL-DISK-PROOF-f71e2bab1964fdc7 sd/data.raw      0   (4.0G apparent, 82M on disk)
grep -a -c -F CATHEDRAL-DISK-PROOF-f71e2bab1964fdc7 sd/scratch.raw   0   (40G apparent, 74M on disk)
head -c 6 sd/data.raw                                                L U K S 272 276
blkid -p sd/data.raw                                                 TYPE=crypto_LUKS VERSION=2 LABEL=cathedral-sealed-data
written 4 KiB sectors after the LUKS2 header: 16408 sampled, entropy 8.0000 bits/byte
```

`cryptsetup luksDump sd/data.raw` (run 1, the same format): data segment
`aes-xts-plain64`, sector 4096, offset 16 MiB; one key slot, 512-bit key,
PBKDF2 sha256; token 0 `cathedral-sealed-data`. Nothing else is readable.

**Boot B, build 1 again: the restart.** A new boot id, the same key:

```
[sealed-data] open: LUKS2 volume mounted at /srv/sealed-data (4211081216 bytes)
workspaces_storage {"key_id": "b347e4ae2df1d798", "persistent": true, "state": "open", ...}
GET /v1/workspaces                          proof
a new room on workspace proof: cat /workspace/marker.txt    CATHEDRAL-DISK-PROOF-f71e2bab1964fdc7
grep -c line /workspace/bulk.txt            20000
```

**Boot C, build 2 with build 1's HOST_DATA:** another measurement only. A
proof-only copy of `launch-guest.sh` sets HOST_DATA to build 1's value.

```
[sealed-data] locked: a LUKS2 volume is on the data disk but no key slot opens with this build's key (cryptsetup exit 2); left untouched
measurement ca8b23df...9e75   host_data 8013c175...9d39 (as boot A)
workspaces_storage {"key_id": "d8a2826072e119cd", "persistent": false, "state": "locked", ...}
GET /v1/workspaces                          (none)
sha256 of data.raw before C 9554e17714bbbcca, after C 9554e17714bbbcca
```

In run 1 the same create answered `404 workspace_not_found`.

**Boot D, build 1 again:** `open`, key_id `b347e4ae2df1d798`, the marker and
20,000 lines are back. The locked boot did not touch the volume.

**Run 1 (06:18 to 07:05 UTC, the same key code before two shell fixes):**
build 1 with another HOST_DATA (a dedicated-owner key in fw_cfg, the same
measurement) also booted `locked` with another key_id (`e1103419bcefb151`
against `e76c631a4b7a462c`). So HOST_DATA and the measurement each change
the key.

**Teardown:** the unit stopped after each boot, `host-net.sh down`, tap
`sdc0` gone, no `sealed-hotel:diskproof` rule left, no proof QEMU left. The
four other guests on c48 were not touched.

Not shown on hardware: the miner hotel path, the `install-sealed.sh` roll
guard (both unit-tested), and a host firmware update.

### Review round 1 (header verification and the roll-guard rework)

The fixes from the first independent review (header verification against a
null-cipher edit, the cryptsetup 2.8.1 floor, the `blkid` guard, the one-time
reset choice with the EXIT-trap restore, launch-identity ownership, the
`persistent` field, the miner-key fsync) are covered by
`tests/test_room_kit_sealed_data.py`. They were not re-run on c48: the next c48
window fell inside the 15:00 to 17:00 UTC escape rehearsal on 7 Nov, which is
off limits. The real-kernel `cipher_null` check runs on a throwaway non-production guest
(c48), never on a hotel that holds customer workspaces. Boot the build once so
its volume is `open`, then:

```
sudo python3 scripts/sealed_data_proof.py null-cipher --throwaway --env sd/sealed.env \
  --stop-cmd 'systemctl stop diskproof-guest' --start-cmd '<the systemd-run line>'
```

It refuses a guest that holds workspaces (`--allow-workspaces` overrides) or
has live rooms. It stops the guest, saves both LUKS2 headers to
`data.raw.luks-header-<stamp>`, sets segment 0 to `cipher_null-ecb` in both
headers with valid checksums, hashes the allocated extents of `data.raw`,
boots, and reads health. Verdicts:

| State after the boot | Verdict |
|---|---|
| `tampered`, persistent false | PASS: `verify_header()` refused the header |
| `locked`, persistent false | PASS: cryptsetup refused to activate the edited volume |
| `broken`, persistent false | FAIL, inconclusive: `broken` can also come from a disk read or mount error before cryptsetup evaluates the header |
| `new`, `open` or `unknown`, or persistent true | FAIL: the guest used the edited volume |
| `absent`, `nokey` or `error` | FAIL, inconclusive: no data disk, no key, or cryptsetup below the floor, so the edited header was never tried |
| any state, but the measurement or HOST_DATA changed | FAIL, inconclusive: another build has another key, so `locked` says nothing |

It then stops the guest again and requires the hash of `data.raw` to be
unchanged (no mkfs, no write). The paste carries the `[sealed-data]` serial
lines, which show the branch the guest took. `--target keyslot` edits key slot
0's area instead; that is a negative control (a null key slot area never
decrypts the key, so `locked` is expected with or without the 2.8.1 refusal).
There `locked` is PASS, `broken` is SAFE, and any other state is FAIL.
Every run that got as far as saving the header ends with a `Restore:` line,
including one whose `--start-cmd` failed or that was interrupted.
Restore with `sealed_data_proof.py edit-header data.raw --restore <backup>`.
`edit-header` alone edits or restores a header in place (both copies,
checksums recomputed; it refuses anything but two equal, valid sha256 LUKS2
headers, so cryptsetup has nothing to repair on the next open).

## Volume head log, shred and prune (AB#398)

`cathedral/volume_log.py` defines the append-only log of volume heads
(Decision 6, 4 Nov) and the shred receipt. `VolumeRegistry`
(`cathedral/volume_chain.py`) writes it: every accepted head appends a `head`
entry, an exact resend appends nothing, and a refused commit leaves the log and
the head unchanged. The log is in memory like the rest of the registry and is
not published.

- Entry `cathedral_volume_log_entry_v1`: `seq`, `prev_entry_sha256`, `kind`
  (`head` or `shred`), `volume_id`, `generation`, `manifest_sha256`,
  `commit_receipt_sha256` (the 395 commit receipt), `logged_at`.
- `verify_log`: contiguous `seq`, hash chain, a volume's heads run 1, 2, 3
  with no repeat or skip (head+1), a shred names the current head and is the
  volume's last entry.
- `verify_extends(old, new)`: the new log holds the old one as its exact
  prefix. A reader who kept an older copy sees a rollback or a rewrite here.
- `verify_extends_checkpoint(checkpoint, entries)`: the same check for a
  reader who kept only an older signed checkpoint.
- `check_restore`: only the latest logged head restores; a shredded volume
  never does.
- Checkpoint `cathedral_volume_log_checkpoint_v1` and shred receipt
  `cathedral_volume_shred_receipt_v1`: Ed25519 over canonical JSON.

Not covered by the format: a log operator showing two readers two different
logs. Readers comparing checkpoints (`verify_extends_checkpoint`) catch it. The log
is not published (19 Nov), so today no outside reader holds a checkpoint.

Registry wiring:

- Head entry: `manifest_sha256` is `volume_chain.manifest_sha256(commit)`, the
  digest of the restic repo id and snapshot id (`volume_chain.canonical`);
  `commit_receipt_sha256` is the digest of the lease holder's signed commit.
- Restore: a restoring guest runs `verify_chain`, then `check_restore` on the
  log with the head commit's manifest digest. Storage still holds a shredded
  volume's chain, so `verify_chain` alone passes; `check_restore` refuses it.
- `VolumeRegistry.shred(volume_id, owner=..., key_id=..., destroy_key=...,
  timeout_seconds=10)`: under the registry lock it checks, in order, the
  timeout (0.1 to 60 seconds, else `bad_timeout`), that the volume exists
  (`volume_unknown`), that `owner` is the owner given to `create` (`not_owner`),
  then answers a shredded volume (same `key_id`: the stored receipt; another:
  `volume_shredded`), refuses a second shred while one is waiting on the key
  service (`shred_in_progress`), checks the volume has a committed head
  (`nothing_to_shred`) and that `key_id` is the volume's key (recorded by
  `create(..., key_id=...)` or `bind_key`, set once; otherwise `key_not_bound`
  or `shred_key_mismatch`). It then ends the lease and freezes the volume
  (`shred_pending`, with the pending `key_id`: grant, accept and head refuse,
  and a retry with another `key_id` refuses `shred_key_mismatch`), releases the
  lock and calls `destroy_key(volume_id, key_id)` on a worker thread, waiting at
  most `timeout_seconds` (`key_service_timeout`). Only when that returns `True`
  does it take the lock again, build and log the shred entry and return a signed
  `cathedral_volume_shred_receipt_v1`. When the key service refuses, times out
  or its answer is lost, nothing is logged and the volume stays frozen, since
  the key may already be gone; retrying `shred` finishes it. After a shred,
  grant, accept (including a resend) and head refuse `volume_shredded`; `shred`
  again by the owner with the same `key_id` returns the same receipt.
- The receipt attests that the key service confirmed destroying `key_id`.
  `destroy_key` is the key release service's call (AB#392, not built); it must
  raise on an unknown key and be idempotent (an already destroyed key returns
  `True`), so a retry after a lost answer succeeds. It is given `volume_id` too
  and must refuse a key that is not that volume's.
- Shred rules (AB#825):
  - One key, one volume: `create` and `bind_key` refuse a key id already bound
    to another volume (`key_bound_elsewhere`), live or shredded. The registry
    never frees a key id, so a receipt's `key_id` names one volume forever. This
    relies on key ids coming from the key service, never from a customer
    request (relevant to a customer-held key mode later).
  - Owner first: `not_owner` comes before every other check on the volume,
    including the resend of a finished shred, so a non-owner gets no receipt and
    learns nothing about the shred state. The registry does not authenticate;
    the host passes the owner it authenticated.
  - Bounded wait, lock not held: a hung key service no longer holds the single
    registry lock, so grant, accept, head and shred on other volumes go on.
    One worker per volume: the worker clears `shred_in_progress` before it wakes
    the caller, so an immediate retry after `key_not_destroyed` is never refused
    as in progress. `destroy_key` must carry its own bounded network timeout; a
    call that never returns pins the volume in `shred_in_progress`.
  - Guarantee change: the shred entry used to be built before the key was
    touched. It is now built after the key is destroyed, against the log as it
    is then (other volumes may have appended while the lock was free). A
    `log_refused` there is practically unreachable (the volume is frozen, only
    other volumes append) and leaves the volume `shred_pending`.
- Shred request handler (`cathedral/volume_shred.py`, AB#825): framework free,
  mounted nowhere yet. A registry host will mount it at
  `POST /v1/sealed-volumes/{volume_id}/shred`; it takes `enabled` from the host
  and answers 404 when false. Body, exact fields: `schema`
  (`cathedral_volume_shred_request_v1`), `key_id`, `confirm_volume_id` (must
  equal the path `volume_id`). 200 is `{"status": "shredded", "receipt": ...}`,
  the same on every resend; a refusal is `{"status": "refused", "code": ...,
  "retryable": ...}` and never carries the key service's error text. Checks run
  in this order:

  | Condition | HTTP | code | retryable |
  |---|---|---|---|
  | `enabled` false | 404 | `not_found` | false |
  | caller owner missing or empty | 401 | `unauthenticated` | false |
  | body not exactly the fields above, wrong schema, bad key id, confirm mismatch, bad path volume id | 400 | `bad_request` | false |
  | `volume_unknown` or `not_owner` (same body, no existence oracle) | 404 | `volume_not_found` | false |
  | `nothing_to_shred`, `key_not_bound`, `shred_key_mismatch`, `key_bound_elsewhere` | 409 | the registry code | false |
  | `shred_in_progress` | 409 | `shred_in_progress` | true |
  | `volume_shredded` (another key) | 410 | `volume_shredded` | false |
  | `key_not_destroyed` | 502 | `key_not_destroyed` | true |
  | `key_service_timeout` | 504 | `key_service_timeout` | true |
  | `log_refused`, any other refusal | 500 | `internal` | true |

- Provisional until Fred decides who holds the log key: the registry signs the
  shred receipt with its own key, `signing_key_id` `registry:<first 16 hex of
  sha256(public key)>`. That receipt is Ed25519 over canonical JSON with no
  label, an exception to the registry's labelled statements above. It cannot
  collide with them: a labelled message starts with `c`, canonical JSON with `{`.
- Prune token `cathedral_volume_prune_token_v1`
  (`volume_subtoken.issue_prune`, `VolumeRegistry.issue_prune_token`,
  `authorize_prune`): its own label, never issued against a lease, bound to
  `volumes/<volume_id>/` (built from the volume id, never taken from the
  caller, so it cannot cover another volume), the prune runner's address and at most one hour. It is the only
  token that carries `delete`; it also carries get, put and list, because restic
  prune reads packs and writes index and lock files. The guest sub-token
  (`authorize`) never allows delete, and neither token passes the other's check.
  It is still issued after a shred, so the data can be cleaned up.

A volume with no accepted commit cannot be shredded yet (`nothing_to_shred`):
the log format has no shred entry without a head. Packs a guest uploaded before
its first commit was accepted are left to prune.

AB#825 decisions (Fred, 24 Nov): Hippius holds the sealed volume storage
(small test bucket first); Cathedral holds the volume key by default, a
customer-held key is an option.

Built for AB#825 (stacked on AB#789 and AB#790, flags off):

- Timer commit (this repo, `cathedral/volume_agent.py` `CommitTimer`): every
  `ROOM_VOLUME_COMMIT_SECONDS` (default 300, 0 off, else 30..86400; a bad value
  keeps volumes off) the front commits each attached volume whose workspace
  changed (path, size, mtime digest taken before the backup). The receipt is
  the registry-signed head the commit returns, kept per volume and read at
  `GET /room/volume-status` (bearer). A lost answer is resent as the same
  commit next tick. An unchanged volume still asks the registry for a
  sub-token each tick, so a shred or handover is seen without a write:
  `volume_shredded` detaches the volume and drops its key from memory;
  `lease_not_current` detaches it and keeps the key. An expired lease pauses
  commits (`lease_expired` in the status) until the owner renews it (900 s
  lease by default).
- Key mode and the mounted shred route (polariscomputer, AB#790 registry):
  `key_mode` `cathedral` (default) keeps a random 32-byte key per volume,
  wrapped at rest (`CATHEDRAL_VOLUME_KEY_WRAP_KEY`), sealed only to the live
  lease holder's volume-key-install key
  (`POST /v1/cathedral/volumes/{id}/key-envelope`); `customer` keeps no key and
  the owner seals their own with `seal_volume_key`. The guest takes both at
  `/room/volume-key`. `POST /v1/cathedral/volumes/{id}/shred` takes this
  repo's `cathedral_volume_shred_request_v1` body, deletes the key row in the
  same transaction that marks the volume shredded, ends the lease and returns
  a registry-signed `cathedral_volume_registry_shred_v1` receipt
  (`cathedral_key_destroyed` false in customer mode). After it every lease,
  sub-token, commit, chain and key route answers 410 `volume_shredded`.

Still open for AB#825:

- Merge and ship: AB#790 (API), AB#789 (sandbox), then these two PRs; prod
  `CATHEDRAL_VOLUME_KEY_WRAP_KEY` and the registry signing key.
- The storage gateway in front of the Hippius test bucket (AB#394), and
  deleting a shredded volume's objects there (prune). Needs the funded
  bucket's credentials (Fred).
- A live timer commit and restore-after-shred on two sealed hotels: the AB#789
  re-seal batch and a Toby window.
- Who holds the log key (Fred).
