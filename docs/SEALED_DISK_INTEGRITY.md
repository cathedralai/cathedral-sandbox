# Tamper check on room disks (AB#1176)

Status: built, default off. Nothing changes on a hotel until it is rebuilt with
the setting on. It changes the measured guest, so it rides the next kit update
only.

## The gap

A sealed hotel's disks are files on the host. Both are encrypted with
AES-XTS and no integrity layer:

- the scratch (`guest-boot.sh`, dm-crypt plain, a fresh random key per boot);
- the data volume (`sealed-data.sh`, LUKS2, the SNP-derived key).

XTS hides the data but does not prove it. The host can change any 4 KiB
block of ciphertext and the guest reads back garbage with no error. Docker,
room file systems and workspaces then run on data the host chose to damage.
AB#396 named "integrity-protected scratch later"; it was never built.

## What this change does

One measured setting, `SEALED_DISK_INTEGRITY` in `sealed.env`, written to the
measured `room.env` as `ROOM_DISK_INTEGRITY` only when it is on:

| Value | Data volume | Scratch |
|---|---|---|
| `off` (default, or unset) | as before: LUKS2 aes-xts-plain64 | as before: plain aes-xts-plain64 |
| `data` | a NEW volume is LUKS2 aes-xts-plain64 + hmac-sha256 integrity | as before |
| `all` | as `data` | LUKS2 aes-xts-plain64 + hmac-sha256 integrity, every boot |

`off` writes `room.env` byte for byte as before, adds no unit and no module.

With the setting on:

1. **Format.** The layout is the one the custom guest's data volume already
   uses (`room-kit/custom-guest/internal/datavolume/cryptsetup_linux_amd64.go`):
   `cryptsetup luksFormat --type luks2 --cipher aes-xts-plain64 --key-size 512
   --sector-size 4096 --integrity hmac-sha256`. dm-crypt computes an
   HMAC-SHA256 tag over each encrypted 4 KiB sector and its sector number;
   dm-integrity stores the tags. The HMAC key is part of the volume key, so the
   host cannot make a valid tag.
2. **Header check.** `verify_header()` in `sealed-data.sh` now requires the
   integrity layout too: the crypt target is
   `capi:authenc(hmac(sha256),xts(aes))-plain64` with `integrity:32:aead`, the
   layer under it is dm-integrity with 32-byte tags in journal mode, the header
   segment names `hmac(sha256)` with no journal crypto, and the key slot holds a
   96-byte key (64 XTS + 32 HMAC). A host that strips the integrity from the
   header (a downgrade to plain XTS) gets `tampered`: closed, left untouched.
   An off build keeps requiring the plain layout and refuses a header that
   names integrity.
   With the setting on, the guest also copies the LUKS2 header into guest
   memory first (`luksHeaderBackup` to `/run`, as the custom guest's
   `snapshotHeader` does) and checks, opens (`--header`) and reads the token
   from that copy only. A host that swaps the on-disk header after the check
   changes nothing the guest uses. The LUKS magic scan looks at the primary
   offset and all nine LUKS2 secondary offsets (16 KiB to 4 MiB), not two.
   `guest-boot.sh` fails closed on a `tampered` data volume: it prints
   `[sealed-integrity] ALERT tampered: the data volume header ...` and does not
   start the hotel. With the setting off, all three stay as before.
3. **Scratch (`all`).** The scratch header is written to `/run` (guest memory,
   `--header`), never to the host disk, so the host cannot edit it between
   format and open. The key is 32 random bytes in `/run`, removed after open.
   The block refuses to start the hotel if the active mapping is not the AEAD
   cipher.
4. **A tampered read fails loudly.** A block whose tag does not match fails its
   read with an I/O error (EIO to the program, the file system sees a failed
   read), and the kernel logs
   `device-mapper: crypt: dm-N: INTEGRITY AEAD ERROR, sector S`.
   `sealed-integrity-watch.py` (unit `sealed-integrity-watch.service`, only in
   a build with the setting on) follows the kernel log and for each such line:
   - prints `[sealed-integrity] ALERT tampered: sealed-data (dm-N) sector S ...`
     to the journal and the serial console;
   - rewrites `/run/sealed-integrity.status` (0644).
   `room_health.py` shows it as `disk_integrity` (`mode`, `watching`, `alerts`,
   `devices`), only on a build with the setting on. No status file shows
   `watching: false, alerts: null`, never zero alerts. The kernel rate-limits
   these lines, so counts are a lower bound.

## Choice: hmac-sha256, not an AEAD mode

| | hmac-sha256 + aes-xts (chosen) | aes-gcm-random | chacha20-random + poly1305 |
|---|---|---|---|
| Tag bytes per 4 KiB sector | 32 | 28 (12 IV + 16 tag) | 28 |
| Space lost to tags | 0.78% | 0.68% | 0.68% |
| Nonce limit | none (deterministic, per-sector XTS) | random 96-bit IV per write: NIST caps one key at 2^32 writes, about 16 TiB of 4 KiB writes; a busy workspace volume reaches that over its life | the same random-IV limit |
| CPU | AES-NI XTS plus SHA-256 (SHA-NI on EPYC) | AES-NI GCM, faster | slower than AES-NI on EPYC |
| Already reviewed here | yes (custom guest, `header.go` policy) | no | no |
| cryptsetup status | stable | documented as experimental | documented as experimental |

The data volume lives for months and takes every workspace write, so a
nonce limit tied to write count is the wrong risk for it. hmac-sha256 has
none and is the layout the custom guest already ships and checks. The cost is
4 more tag bytes per sector and some CPU.

## Cost

- **Disk space in the guest.** Tags take 32 bytes per 4 KiB (0.78%), plus the
  dm-integrity superblock and journal (the journal is sized by cryptsetup, a
  few tens of MiB on these disk sizes). The room kit sizes slots from the
  mapper size, so it sees the smaller disk on its own.
- **Disk space on the host.** The format writes every tag, so `data.raw`
  (and with `all`, `scratch.raw`) is fully allocated on the host from its
  first boot, not sparse. The installer's disk check already counts the full
  `SEALED_DATA_GIB` and `SEALED_SCRATCH_GIB`.
- **Write speed.** The data volume keeps the dm-integrity journal on: every
  write goes to the journal and then to its place, so about twice the bytes
  hit the host disk, plus the HMAC. Without the journal, a power cut (a unit
  stop is a power cut for the guest) could leave a block whose tag does not
  match, and that block would then read as tampered forever. The scratch
  never outlives a boot, so it runs with `--integrity-no-journal`: one write
  per block plus the HMAC.
  Measured on the GitHub runner (512 MiB loop device on the runner's disk, not
  an SNP guest, cryptsetup 2.8.4, four runs, noisy), direct 64 MiB writes:
  data volume with integrity 83 to 207 MiB/s against 154 to 691 MiB/s plain
  (about 0.3x to 0.75x); scratch without journal 176 to 585 MiB/s. First boot
  of a 512 MiB data volume (blank read, tags, mkfs) 2.7 to 5.1 s against 0.8 to
  1.2 s plain; scratch tags 1.7 to 3.5 s per 512 MiB. Measure inside an SNP
  guest on the canary before a large disk.
- **Read speed.** Every read checks its tag: one HMAC per 4 KiB.
- **First format time (data volume).** `virgin_disk()` already reads the
  whole blank disk before the first format, before the room API starts. With
  integrity on, luksFormat then writes the whole disk once more (the tags).
  We do not skip the wipe (`--integrity-no-wipe`): a block never written
  would then fail its read like a tampered one, and a tamper alarm must mean
  tampering. So the first boot of a new volume is one full read plus one full
  write. `install.sh --sealed` waits 15 min for the first attestation: size
  `SEALED_DATA_GIB` so read plus write fit, and measure the rate on the canary.
  Later boots of the same volume pay nothing extra.
- **Every boot (scratch, `all` only).** The scratch key is new at each boot,
  so its tags are written at each boot: one full write of the scratch before
  the room kit installs. That is the price of `all` and the reason `data`
  exists. The time grows with `SEALED_SCRATCH_GIB`; the unit allows 30 min
  (`TimeoutStartSec=1800`). Measure on the canary before turning `all` on for a
  hotel with a large scratch.

## What it does not cover

- **Rollback of a block or of the whole disk.** A tag proves a block was
  written by this key at this sector, not that it is the latest write. The
  host can put back an older copy of the same block, or of the whole disk.
  `SEALED_DATA_ROLLBACK=1` (below) catches a header, or a volume from two or
  more boots ago, put back on its own. A whole backing file put back still
  needs a witness outside the host (AB#396; for synced volumes the signed
  generation chain of AB#395).
- **Availability.** The host can still delete or damage the disk. With
  integrity on, damage turns into I/O errors and an alert instead of silent
  garbage; the data is still lost.
- **Recovery.** A tampered block stays unreadable. XFS may shut the file
  system down on a failed metadata read. Rooms on that boot see errors; the
  operator reads the alert and the hotel is treated as compromised.
- **The broker does not read `disk_integrity` yet.** The alert is in the serial
  log, the guest journal and health. Wiring health `disk_integrity.alerts > 0`
  into the broker's OPS-ALERT path is a follow-up.

## Rollback check on the data volume (SEC-05 A5/F7)

Status: built, default off. `SEALED_DATA_ROLLBACK=1` in `sealed.env` (needs
`SEALED_DISK_INTEGRITY=data` or `all` and a data volume) writes
`ROOM_DATA_ROLLBACK=1` to the measured `room.env`. `0` (default) writes
`room.env` byte for byte as before and installs nothing new.

With it on, `sealed_data_generation.py` keeps a generation number in two
places the host can roll back separately:

- **in the volume**: `/srv/sealed-data/.cathedral/generation`, and next to it
  a random 32-byte MAC key made at the first boot. Both are under the volume
  key (encrypted and integrity-checked), so a key handover carries them.
- **in the header**: LUKS2 token 1, `{"generation", "uuid", "mac"}`, the MAC
  over the LUKS UUID and the number with the key above. The host can replay
  an old token but cannot make one for a number it never saw.

At each boot, after the mount and before any workspace is made, the two must
agree (header = volume, or header = volume + 1 after a power cut between the
two writes). Then both count one up: header first, volume second. A stale
header, a stale volume record, a forged or flipped token, a token from
another volume or a stripped record closes the volume as `tampered` (detail
`rollback: ...`), and `guest-boot.sh` stops the hotel. Any error in the check
also fails closed. The number is in `/run/sealed-data.status` and in health
(`workspaces_storage.generation`).

**Limit: one count per boot.** The number moves only at boot. A volume
copy made after this boot's count (or in the last boot, because of the
power-cut allowance above) agrees with the header, so the host can still put
back what the volume held earlier in the current or the last boot. The check
stops older copies: anything from two or more boots ago.

**Limit: the whole file.** A whole `data.raw` put back (header and data from
the same earlier time) agrees with itself. The tool takes `--floor N` (the lowest number a
witness allows) and refuses anything below it, but no attested channel
delivers that floor yet. Next step: the broker records the highest generation
it saw per hotel and key in attested health, and sends it as the floor with
the attested hotel-key install; until then the broker can alarm on a
generation that goes down.

**Turning it on.** As for the integrity setting: it changes the measurement,
so it rides a roll. A volume made by a build without it has no record and
fails closed under a build with it, so turn it on with a `reset` roll (new
volume) or together with `SEALED_DISK_INTEGRITY` itself. Roll back: a build
with `SEALED_DATA_ROLLBACK=0` ignores the record and the token (it is a new
measurement, so it opens the volume only through a key handover, as at any
roll).

## Turning it on (per hotel, in an approved window)

1. In `sealed.env`: `SEALED_DISK_INTEGRITY=data` (hotels with a data volume) or
   `all`. Rebuild and measure: the measurement and the shared HOST_DATA change,
   so the new measurement goes to `approved-measurements.json` and the broker's
   `sealed_host_data` before the roll, as for any build change.
2. The build stops if the guest kernel has no `dm-integrity` module.
3. Roll at the hotel's next update. Never a roll of its own.

### Moving a hotel without losing customer data

- **Scratch.** Nothing to move: the scratch is new at every boot. The first
  boot of the new build formats it with integrity.
- **Data volume.** Integrity cannot be added to an existing volume in place
  (the tags change the on-disk layout). It does not need to be: a build with
  the setting on has a new measurement, so it has a new key and cannot open the
  old volume anyway. That is the known key handover gap of every roll
  (`docs/SEALED_DATA_VOLUME.md`, "Upgrade path"); this change does not make it
  worse and does not change `install-sealed.sh`. The roll guard asks the same
  question as at any roll:
  - `keep`: `data.raw` stays as it is. The new build boots `locked`, workspaces
    stay on the scratch for that build, and a roll back opens the old volume
    with its data, unchanged.
  - `reset`: `data.raw` becomes `data.raw.prev` (kept, never overwritten
    without `SEALED_DATA_OVERWRITE_PREV=1`, put back on any failure path), and
    the new build makes a blank `data.raw` with integrity. Workspaces start
    empty on the new volume, as at any reset roll; synced volumes (AB#789)
    restore from the registry as they do at any roll.
  So a hotel moves to the new mode at the same roll, with the same choice and
  the same data protection it has today. When phase 2 (attested rekey) is
  built, a plain volume carried across a roll stays plain: phase 2 must then
  accept the plain layout for an existing volume and only require integrity
  for one it formats (one line in `verify_header`, with a test).

## Tests

- `tests/test_sealed_disk_integrity.py` (no root, every CI shard): the format
  flags on and off, the header and table checks (stripped integrity, other
  hash, journal crypto, key size, plain volume under an integrity build,
  integrity header under an off build), a positive control (with
  `verify_header` reduced to `return 0` the downgrade opens), the scratch block
  on, off and with a wrong mapping, the build setting check and its
  `room.env` line, the watcher's alert line and status, and health.
- `tests/test_sealed_disk_integrity_root.py` (CI job
  `sealed-disk-integrity-root`, GitHub-hosted, as root): the real
  `sealed-data.sh` and the real scratch block on loop devices with the real
  kernel. It changes 1 MiB of ciphertext behind the mapping, as a host would,
  and requires an I/O error on read, `INTEGRITY AEAD ERROR` in the kernel log
  and the watcher's ALERT line. Negative control: the same change on today's
  plain layout reads back with no error. It prints format and write times.

### Manual test on a Linux test box (root, not a hotel host)

```
sudo modprobe dm_mod dm_crypt dm_integrity loop
sudo env CATHEDRAL_ROOT_TESTS=1 python3 -m pytest -s -v tests/test_sealed_disk_integrity_root.py
```

`CATHEDRAL_INTEGRITY_TEST_MIB` sets the loop disk size (default 512; mkfs.xfs needs more than 300 MB) for a
timing run. On the canary SNP hotel, after the roll: `journalctl -u
sealed-hotel` shows `integrity tags written over the whole disk in N s`
(data) and `scratch integrity tags written in N s` (scratch), and health shows
`disk_integrity.watching: true, alerts: 0`.
