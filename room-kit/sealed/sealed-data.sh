#!/bin/bash
# Runs INSIDE the sealed guest at every boot, from sealed-hotel-boot.sh, before
# the room kit install. Only when the measured room.env sets ROOM_WORKSPACES_SOURCE.
#
# Opens the persistent data volume: the virtio disk with serial sealed-data, LUKS2
# (AES-XTS-512), with a key that only this guest build on this machine can make
# (sealed_data_key.py: the SNP derived key, then HOST_DATA). Mounts it at
# /srv/sealed-data with nosuid,nodev,noexec.
#
# The LUKS2 header is on the host disk, so the host can edit it. The host cannot
# forge the key slot without the key, but it can edit the data segment to a null
# cipher (Trail of Bits, 2025-10-30), which cryptsetup does not refuse. So after
# open, and before any mkfs or mount, verify_header() proves the mapping is
# exactly the aes-xts-plain64 / 4096-byte-sector / 512-bit layout we make;
# otherwise the volume is closed and left untouched (status tampered). The host
# then holds only ciphertext and a header that cannot change what the guest
# writes.
#
# State in /run/sealed-data.status (JSON, read by room_health.py):
#   new       the disk was blank (every byte zero): made a volume now
#   open      the volume opened: workspaces persist across restarts of this build
#   locked    a volume is there but no key slot opens with this build's key
#             (another build, another machine, another HOST_DATA): left untouched.
#             With the measured ROOM_KEY_HANDOVER=1 and a handover blob the detail
#             may end in a reason word (see handover_rekey below).
#   tampered  the volume opened but its header is not our layout, or it holds a
#             file system with no cathedral token: closed, left untouched
#   broken    the disk holds data that is not a LUKS2 volume (not all zero, for example
#             damaged LUKS2 signatures or a zeroed header over a payload), a disk that
#             could not be read to its end, a LUKS header cryptsetup cannot read, or a
#             volume whose file system did not mount: left untouched
#   absent    no data disk
#   nokey     the secure processor gave no key (not an SNP guest?)
#   error     a step failed, or cryptsetup is too old (serial log); exits non-zero
# In every state but new and open the volume is not mounted and room-data.sh
# keeps workspaces on the scratch disk, which is gone at the next boot.
# A disk is formatted only when every byte reads as zero (a fresh sparse data.raw).
#
# Tamper check (AB#1176, docs/SEALED_DISK_INTEGRITY.md): with ROOM_DISK_INTEGRITY=data
# or all in the measured room.env, a NEW volume is LUKS2 with hmac-sha256 integrity
# (dm-integrity under dm-crypt, as the custom guest's datavolume does): a block the
# host changed fails its read with an I/O error and the kernel logs
# "INTEGRITY AEAD ERROR" (sealed-integrity-watch.py raises the alert). The first
# format then also writes the whole disk once (integrity tags), after virgin_disk()
# read it. The setting is measured, so a build with it on has its own key and only
# ever opens volumes it made itself: it requires the integrity layout, and a build
# with it off requires the plain layout, as before. Unset: nothing changes.
# Also only with the setting on (the custom guest's datavolume rules):
# - the header is copied into guest memory (luksHeaderBackup to /run) before
#   anything reads it, and the copy is what is checked, opened (--header) and
#   read for the token, so a host that swaps the on-disk header after the check
#   changes nothing the guest uses;
# - the LUKS magic scan looks at the primary offset and all nine LUKS2
#   secondary offsets, not two, before calling a disk "not LUKS".
set -euo pipefail
log() { echo "[sealed-data] $*"; }

DEV=${SEALED_DATA_DEV:-/dev/disk/by-id/virtio-sealed-data}
MNT=${SEALED_DATA_MNT:-/srv/sealed-data}
STATUS=${SEALED_DATA_STATUS:-/run/sealed-data.status}
KEYTOOL=${SEALED_DATA_KEYTOOL:-/usr/local/sbin/sealed_data_key.py}
RUNDIR=${SEALED_DATA_RUNDIR:-/run}
NAME=sealed-data
MAP=${SEALED_DATA_MAP:-/dev/mapper/$NAME}   # the tests point this at a regular file
TOKEN_TYPE=cathedral-sealed-data
# The layout we make and require: anything else after open is tampering.
ENC=aes-xts-plain64
SECTOR=4096
KEY_SIZE=64            # bytes (512-bit XTS key)
MIN_CRYPTSETUP=2.8.1   # 2.8.1+ refuses null ciphers on key slots (not on data segments; verify_header covers those)
ROOM_ENV=${SEALED_DATA_ROOM_ENV:-/opt/room-kit/room.env}  # measured; the tests point this at a file
INTEGRITY=0
grep -qxE 'ROOM_DISK_INTEGRITY=(data|all)' "$ROOM_ENV" 2>/dev/null && INTEGRITY=1
# Key handover, successor side (the rekey branch, handover_rekey below). Exists ONLY with the measured
# ROOM_KEY_HANDOVER=1; with it off nothing below that names HANDOVER or BLOB_FILE is ever reached.
# BLOB_FILE is the fw_cfg file the host fills (guest-boot.sh exports its name once); empty = no blob.
HANDOVER=0
grep -qx 'ROOM_KEY_HANDOVER=1' "$ROOM_ENV" 2>/dev/null && HANDOVER=1
BLOB_FILE=${SEALED_DATA_HANDOVER_BLOB_FILE:-}
if [ "$INTEGRITY" = 1 ]; then
  # LUKS2 authenticated mode: the volume key is the 512-bit XTS key plus a 256-bit HMAC key.
  KEY_SIZE=96
  DM_CIPHER='capi:authenc(hmac(sha256),xts(aes))-plain64'
  LAYOUT="$ENC + hmac-sha256 integrity"
else
  DM_CIPHER=$ENC
  LAYOUT=$ENC
fi
# No udev sync for device-mapper in this minimal guest: libdevmapper makes the node itself.
export DM_DISABLE_UDEV=1

KEY_ID=""
KEYFILE=""
REKEYED=0  # handover only: 1 after a good rekey in this boot (the status detail says so)
OLDKEY=""  # handover only: the old volume key, in a file on /run (tmpfs), removed on every exit path
HDRDIR=""  # integrity on: the private /run directory that holds the header copy
HDR=""     # integrity on: the header copy every LUKS read and the open use; off: empty (the disk, as before)
STATUS_SET=0
status() { # status <state> <detail>; "integrity" only with the setting on, so an off build writes what it did
  python3 -c 'import json,sys; s,d,k,i=sys.argv[1:]; doc={"state": s, "persistent": s in ("new", "open"), "key_id": k or None, "detail": d}
if i=="1": doc["integrity"]="hmac-sha256"
print(json.dumps(doc, sort_keys=True))' \
    "$1" "$2" "$KEY_ID" "$INTEGRITY" > "$STATUS"
  STATUS_SET=1
  log "$1: $2"
}
on_exit() {
  local rc=$?
  [ -z "$KEYFILE" ] || rm -f "$KEYFILE"
  [ -z "$OLDKEY" ] || rm -f "$OLDKEY"
  [ -z "$HDRDIR" ] || rm -rf "$HDRDIR"
  if [ "$rc" != 0 ] && [ "$STATUS_SET" = 0 ]; then status error "a step failed (exit $rc); see [sealed-data] in the serial log"; fi
}
trap on_exit EXIT

cryptsetup_version_ok() {
  cryptsetup --version 2>/dev/null | awk 'NR==1{print $2}' \
    | python3 -c 'import sys
want=tuple(int(x) for x in sys.argv[1].split("."))
raw=sys.stdin.readline().strip().split("-")[0]
try:
    cur=tuple(int(x) for x in raw.split(".")[:3])
except ValueError:
    sys.exit(1)
cur=cur+(0,)*(3-len(cur))
sys.exit(0 if cur>=want else 1)' "$MIN_CRYPTSETUP"
}

verify_header() {
  # Prove the mapping we opened is exactly our layout, so a header edited to a
  # null cipher cannot make us write workspaces in clear. Two independent reads:
  # the active device-mapper table, and the on-disk LUKS2 metadata.
  # With integrity on, the crypt target must carry the 32-byte AEAD tag over a
  # dm-integrity device, and the header must name hmac(sha256) with no journal
  # crypto; with it off, the header must name no integrity at all.
  local table cipher json
  table=$(dmsetup table "$NAME" 2>/dev/null) || return 1
  cipher=$(awk '$3=="crypt"{print $4; f=1} END{exit !f}' <<<"$table") || return 1
  [ "$cipher" = "$DM_CIPHER" ] || return 1
  grep -qE "sector_size:$SECTOR($|[^0-9])" <<<"$table" || return 1
  if [ "$INTEGRITY" = 1 ]; then
    grep -qE "(^| )integrity:32:aead($| )" <<<"$table" || return 1
    dmsetup table "${NAME}_dif" 2>/dev/null | awk '$3=="integrity" && $6==32 && $7=="J"{f=1} END{exit !f}' || return 1
  fi
  json=$(cryptsetup luksDump --dump-json-metadata "${HDR:-$DEV}" 2>/dev/null) || return 1
  printf '%s' "$json" | python3 -c 'import json,sys
m=json.load(sys.stdin); enc,sector,ksize,integ=sys.argv[1],int(sys.argv[2]),int(sys.argv[3]),sys.argv[4]=="1"
seg=m.get("segments",{})
if set(seg)!={"0"}: sys.exit(1)
s=seg["0"]
if s.get("type")!="crypt" or s.get("encryption")!=enc or int(s.get("sector_size",0))!=sector: sys.exit(1)
i=s.get("integrity")
if integ:
    if not isinstance(i,dict) or i.get("type")!="hmac(sha256)" or i.get("journal_encryption")!="none" \
       or i.get("journal_integrity")!="none": sys.exit(1)
    if "key_size" in i and int(i["key_size"])!=32: sys.exit(1)
elif i is not None: sys.exit(1)
ks=m.get("keyslots",{})
if "0" not in ks or int(ks["0"].get("key_size",0))!=ksize: sys.exit(1)
for slot in ks.values():
    if "null" in str(slot.get("area",{}).get("encryption","")).lower(): sys.exit(1)
sys.exit(0)' "$ENC" "$SECTOR" "$KEY_SIZE" "$INTEGRITY"
}

close_untouched() { # close_untouched <state> <detail>
  cryptsetup close "$NAME" 2>/dev/null || true
  [ "$INTEGRITY" = 0 ] || dmsetup remove "${NAME}_dif" 2>/dev/null || true
  status "$1" "$2"
  exit 0
}

# A block device; the tests (tests/test_room_kit_sealed_data.py) use a regular file.
is_disk() { [ -b "$1" ] || { [ "${SEALED_DATA_FAKE_DISK:-0}" = 1 ] && [ -f "$1" ]; }; }
for _ in $(seq 30); do is_disk "$DEV" && break; sleep 1; done
if ! is_disk "$DEV"; then
  status absent "no data disk (virtio serial $NAME); workspaces stay on the scratch disk until the next boot"
  exit 0
fi

if ! cryptsetup_version_ok; then
  status error "cryptsetup $(cryptsetup --version 2>/dev/null | awk 'NR==1{print $2}') is older than $MIN_CRYPTSETUP: it does not refuse null-cipher key slots; not opening the data volume"
  exit 0
fi

KEYFILE=$(mktemp "$RUNDIR/sealed-data.key.XXXXXX")  # /run is tmpfs: guest memory only; mode 0600
INFO=$("$KEYTOOL" info 2>&1) && "$KEYTOOL" key > "$KEYFILE" || {
  status nokey "the secure processor gave no key: $(echo "$INFO" | tail -1)"
  exit 0
}
KEYLEN=$(wc -c < "$KEYFILE" | tr -d ' ')
if [ "$KEYLEN" != 32 ]; then
  status nokey "the key tool gave $KEYLEN bytes, not 32"
  exit 0
fi
field() { python3 -c 'import json,sys; print(json.loads(sys.argv[1])[sys.argv[2]])' "$INFO" "$1"; }
KEY_ID=$(field key_id)
MEASUREMENT=$(field measurement)
POLICY=$(field policy)
HOST_DATA_HEX=$(field host_data)
# The launch identity the key is bound to: measurement, policy and HOST_DATA.
# install-sealed.sh reads this from the token to decide if a new build owns the volume.
LAUNCH_ID=$(python3 -c 'import hashlib,sys; print(hashlib.sha256((":".join(sys.argv[1:4])).encode()).hexdigest())' "$MEASUREMENT" "$POLICY" "$HOST_DATA_HEX")

fs_token() { # the file system token, or nothing before the first mkfs finished
  cryptsetup token export --token-id 0 "${HDR:-$DEV}" 2>/dev/null \
    | python3 -c 'import json,sys; t=json.load(sys.stdin); print(t.get("fs","") if t.get("type")==sys.argv[1] else "")' "$TOKEN_TYPE" 2>/dev/null || true
}

luks_magic() { # a LUKS header (primary at 0, LUKS2 secondary at 16 KiB), even one cryptsetup cannot read
  if [ "$INTEGRITY" = 1 ]; then
    # Every LUKS2 secondary offset (16 KiB to 4 MiB), as the custom guest's datavolume scans.
    python3 -c 'import os, sys
fd = os.open(sys.argv[1], os.O_RDONLY)
try:
    if os.pread(fd, 6, 0) == b"LUKS\xba\xbe": sys.exit(0)
    for off in (0x4000, 0x8000, 0x10000, 0x20000, 0x40000, 0x80000, 0x100000, 0x200000, 0x400000):
        if os.pread(fd, 6, off) == b"SKUL\xba\xbe": sys.exit(0)
finally:
    os.close(fd)
sys.exit(1)' "$DEV"
    return
  fi
  [ "$(dd if="$DEV" bs=6 count=1 2>/dev/null | od -An -tx1 | tr -d ' \n')" = 4c554b53babe ] \
    || [ "$(dd if="$DEV" bs=16384 skip=1 count=1 2>/dev/null | head -c 6 | od -An -tx1 | tr -d ' \n')" = 534b554cbabe ]
}

virgin_disk() { # positive evidence of a blank disk: every byte of the device reads as zero
  # A disk whose first 16 MiB were zeroed can still hold an encrypted payload that a header backup would restore,
  # so a zero header is not proof the disk is new: the whole device is read. A disk with data stops at its first
  # nonzero byte. Only a blank disk is read to its end, once, at its first boot (the time grows with SEALED_DATA_GIB).
  # Exit 0: all zero. 1: a nonzero byte. 2: the device could not be read to its end (short read, I/O error).
  python3 -c 'import os, sys
CHUNK = 8 << 20
ZERO = bytes(CHUNK)
try:
    fd = os.open(sys.argv[1], os.O_RDONLY)
    size = os.lseek(fd, 0, os.SEEK_END)
    os.lseek(fd, 0, os.SEEK_SET)
    if size <= 0:
        sys.exit(2)
    done = 0
    while done < size:
        b = os.read(fd, min(CHUNK, size - done))
        if not b:
            sys.exit(2)  # the device ended before its size: not proven blank
        if b != ZERO[:len(b)]:
            sys.exit(1)
        done += len(b)
except OSError:
    sys.exit(2)' "$DEV"
}

snapshot_header() { # integrity on: copy the on-disk header into guest memory; HDR is then the only header used
  [ "$INTEGRITY" = 1 ] || return 0
  [ -n "$HDRDIR" ] || HDRDIR=$(mktemp -d "$RUNDIR/sealed-data.hdr.XXXXXX")
  HDR=$HDRDIR/header
  rm -f "$HDR"
  cryptsetup luksHeaderBackup "$DEV" --header-backup-file "$HDR"
}
open_args() { [ -z "$HDR" ] || printf '%s\0' --header "$HDR"; }

# ---- key handover, successor side. Called ONLY where the own key failed to open an existing volume, with
# ROOM_KEY_HANDOVER=1 and a blob present. Every failure ends the script: status locked, exit 0, and a reason word in the
# detail (no key, no blob, no path in any line). Slot 0 is KEPT: no luksKillSlot and no luksRemoveKey anywhere.
have_blob() { # a readable, non-empty blob file (fw_cfg); an empty or missing one is "no blob"
  [ -n "$BLOB_FILE" ] && [ -r "$BLOB_FILE" ] && [ -n "$(head -c 1 "$BLOB_FILE" 2>/dev/null | od -An -tx1 | tr -d ' \n')" ]
}
handover_locked() { # handover_locked <reason word> <changed 0|1>
  if [ "$2" = 1 ]; then
    status locked "a LUKS2 volume is on the data disk but no key slot opens with this build's key; key handover: $1; the old key slot is kept and still opens it"
  else
    status locked "a LUKS2 volume is on the data disk but no key slot opens with this build's key; key handover: $1; left untouched"
  fi
  exit 0
}
add_token_slot() { # the token (id 0) gets an entry for THIS build (this KEY_ID) at the next free slot number; others and fs stay
  # Exit 0: added. 2: an entry with this KEY_ID is there already (nothing written). 3: the token is not ours (type, fs xfs,
  # a slots map): nothing written. 1: the token could not be read or written.
  local tok new rc=0
  tok=$(cryptsetup token export --token-id 0 "${HDR:-$DEV}" 2>/dev/null) || return 1
  new=$(python3 -c 'import json,sys
t,m,p,h,k,lid=sys.argv[2:]
d=json.loads(sys.argv[1])
if d.get("type")!=t or d.get("fs")!="xfs" or not isinstance(d.get("slots"),dict): sys.exit(3)
s=d["slots"]
if any(isinstance(v,dict) and v.get("key_id")==k for v in s.values()): sys.exit(2)
n=0
while str(n) in s: n+=1
s[str(n)]={"measurement": m, "policy": p, "host_data": h, "key_id": k, "launch_id": lid}
print(json.dumps(d))' "$tok" "$TOKEN_TYPE" "$MEASUREMENT" "$POLICY" "$HOST_DATA_HEX" "$KEY_ID" "$LAUNCH_ID") || rc=$?
  [ "$rc" = 0 ] || return "$rc"
  printf '%s' "$new" | cryptsetup token import --token-id 0 --token-replace --json-file - "$DEV" || return 1
}
handover_rekey() {
  local rc=0
  OLDKEY=$(mktemp "$RUNDIR/sealed-data.old.XXXXXX")  # same tmpfs as KEYFILE, mode 0600; the exit trap removes it
  # (c) the blob (stdin) opens to the old volume key (stdout, 32 raw bytes, into the file)
  "$KEYTOOL" blob-open "${ROOM_HOTEL_NAME:-}" < "$BLOB_FILE" > "$OLDKEY" 2>/dev/null || rc=$?
  [ "$rc" = 0 ] || handover_locked blob_open_failed 0
  [ "$(wc -c < "$OLDKEY" | tr -d ' ')" = 32 ] || handover_locked blob_bad_length 0
  # (d) the opened key must open the volume, on the header copy where there is one. No pass, no write.
  rc=0
  cryptsetup open --test-passphrase --type luks2 "${HDR_ARGS[@]}" --key-file "$OLDKEY" --keyfile-size 32 "$DEV" || rc=$?
  [ "$rc" = 0 ] || handover_locked old_key_rejected 0
  # (e) own key as the SECOND slot, the old key authorizes. It goes to the real header ($DEV, as the custom
  # guest's addKey does); with the integrity layout the copy in guest memory is then taken again.
  rc=0
  cryptsetup luksAddKey --batch-mode --pbkdf pbkdf2 --pbkdf-force-iterations 1000 --hash sha256 \
    --key-file "$OLDKEY" --keyfile-size 32 --new-keyfile-size 32 "$DEV" "$KEYFILE" || rc=$?
  rm -f "$OLDKEY"; OLDKEY=""   # not needed any more; the trap would also remove it
  [ "$rc" = 0 ] || handover_locked rekey_add_failed 1
  snapshot_header || handover_locked rekey_header_copy_failed 1
  mapfile -d '' HDR_ARGS < <(open_args)
  # PROVE the own key, on the header the guest will use. (f) a failed proof ends the branch: no second try.
  rc=0
  cryptsetup open --test-passphrase --type luks2 "${HDR_ARGS[@]}" --key-file "$KEYFILE" --keyfile-size 32 "$DEV" || rc=$?
  [ "$rc" = 0 ] || handover_locked rekey_proof_failed 1
  rc=0
  add_token_slot || rc=$?
  { [ "$rc" = 0 ] || [ "$rc" = 2 ]; } || handover_locked rekey_token_failed 1
  snapshot_header || handover_locked rekey_header_copy_failed 1
  mapfile -d '' HDR_ARGS < <(open_args)
  REKEYED=1
  log "key handover: own key slot added and proven"
}

STATE=open
CREATED_HERE=0  # 1 only in the boot that proved the disk blank, ran luksFormat and opened the new volume
if [ ! -e "$MAP" ]; then
  if ! cryptsetup isLuks "$DEV" && luks_magic; then
    status broken "the data disk has a LUKS header that cryptsetup cannot read; left untouched"
    exit 0
  fi
  if cryptsetup isLuks "$DEV"; then
    if ! snapshot_header; then
      status broken "the LUKS2 header could not be copied into guest memory; left untouched"
      exit 0
    fi
    rc=0
    mapfile -d '' HDR_ARGS < <(open_args)
    cryptsetup open --type luks2 "${HDR_ARGS[@]}" --key-file "$KEYFILE" --keyfile-size 32 "$DEV" "$NAME" || rc=$?
    if [ "$rc" != 0 ]; then
      # The rekey branch only for a bad passphrase (cryptsetup exit 2). Any other code: locked as today, no blob read.
      if [ "$HANDOVER" = 1 ] && [ "$rc" = 2 ] && have_blob; then
        handover_rekey
        rc=0
        cryptsetup open --type luks2 "${HDR_ARGS[@]}" --key-file "$KEYFILE" --keyfile-size 32 "$DEV" "$NAME" || rc=$?
        [ "$rc" = 0 ] || handover_locked rekey_open_failed 1
      else
        status locked "a LUKS2 volume is on the data disk but no key slot opens with this build's key (cryptsetup exit $rc); left untouched"
        exit 0
      fi
    fi
  else
    # Format only on positive evidence of a blank disk. Not LUKS and not all zero (for example a
    # header whose two signatures were damaged but whose key slots a backup could still use): never
    # format it.
    log "no LUKS2 volume on the data disk: reading all of it to prove it is blank before the first format"
    started=$SECONDS
    vrc=0
    virgin_disk || vrc=$?
    if [ "$vrc" = 2 ]; then
      status broken "the data disk could not be read to its end, so it is not proven blank; left untouched"
      exit 0
    elif [ "$vrc" != 0 ]; then
      status broken "the data disk holds data that is not a LUKS2 volume; left untouched"
      exit 0
    fi
    log "the data disk is blank (read in $((SECONDS - started)) s): making a volume (key_id $KEY_ID, $LAYOUT)"
    INTEGRITY_ARGS=()
    # The integrity tags are written over the whole disk now (no --integrity-no-wipe: a
    # read of a block never written would fail like a tampered one). The journal stays
    # on, so a power cut never leaves a block whose tag does not match its data.
    [ "$INTEGRITY" = 0 ] || INTEGRITY_ARGS=(--integrity hmac-sha256)
    started=$SECONDS
    cryptsetup luksFormat --type luks2 --batch-mode --cipher "$ENC" --key-size 512 --sector-size "$SECTOR" \
      "${INTEGRITY_ARGS[@]}" \
      --pbkdf pbkdf2 --pbkdf-force-iterations 1000 --hash sha256 --label cathedral-sealed-data \
      --key-file "$KEYFILE" --keyfile-size 32 "$DEV"
    [ "$INTEGRITY" = 0 ] || log "integrity tags written over the whole disk in $((SECONDS - started)) s"
    snapshot_header
    mapfile -d '' HDR_ARGS < <(open_args)
    cryptsetup open --type luks2 "${HDR_ARGS[@]}" --key-file "$KEYFILE" --keyfile-size 32 "$DEV" "$NAME"
    STATE=new
    CREATED_HERE=1
  fi
fi

# The key slot unlocked, but the header is on the host disk. Prove the mapping
# is our cipher and sector size before we trust the device (null-cipher attack).
if [ -e "$MAP" ] && ! verify_header; then
  close_untouched tampered "the opened volume is not our $LAYOUT / ${SECTOR}-byte / 512-bit layout; the LUKS2 header was changed on the host (null-cipher attack?); closed, left untouched"
fi

# Key handover, token repair: a volume the own key opens but whose token has no entry for this build (a rekey that
# stopped at the token step) gets the entry now. Never locks: a failure is one reason word in the log, status stays open.
# Only with the measured flag, only on the normal path (not a new volume, not the boot that just rekeyed).
if [ "$HANDOVER" = 1 ] && [ "$CREATED_HERE" = 0 ] && [ "$REKEYED" = 0 ] && [ -e "$MAP" ]; then
  rc=0
  add_token_slot || rc=$?
  if [ "$rc" = 0 ]; then
    if snapshot_header; then mapfile -d '' HDR_ARGS < <(open_args); else log "key handover: token_repair_failed"; fi
  elif [ "$rc" = 1 ]; then
    log "key handover: token_repair_failed"
  fi
fi

# mkfs runs only in the boot that created this volume (CREATED_HERE). A volume
# from an earlier boot with no xfs token is never formatted, whatever blkid says:
# the token lives in the host-held LUKS header, so a lost token plus a damaged
# xfs signature would otherwise send customer workspaces to mkfs. Recovery is a
# person: a volume that never served a room is removed (data.raw) and rebooted.
if [ "$(fs_token)" != xfs ]; then
  if [ "$CREATED_HERE" != 1 ]; then
    close_untouched broken "an existing volume has no file system token; not formatting (if it never served a room, remove data.raw to start fresh; see docs/SEALED_DATA_VOLUME.md)"
  fi
  mkfs.xfs -f -q "$MAP"
  python3 -c 'import json,sys
t,m,p,h,k,lid=sys.argv[1:]
print(json.dumps({"type": t, "keyslots": [], "fs": "xfs", "schema": "cathedral_sealed_data_v1",
  "slots": {"0": {"measurement": m, "policy": p, "host_data": h, "key_id": k, "launch_id": lid}}}))' \
    "$TOKEN_TYPE" "$MEASUREMENT" "$POLICY" "$HOST_DATA_HEX" "$KEY_ID" "$LAUNCH_ID" \
    | cryptsetup token import --token-id 0 --token-replace --json-file - "$DEV"
  STATE=new
fi

mkdir -p "$MNT"
if ! mountpoint -q "$MNT"; then
  # prjquota: the API caps each workspace with an xfs project quota (AB#396).
  if ! mount -t xfs -o nosuid,nodev,noexec,noatime,prjquota "$MAP" "$MNT"; then
    status broken "the volume opened but its xfs file system did not mount; left untouched"
    exit 0
  fi
fi
install -d -m 0700 "$MNT/workspaces" "$MNT/hotel"
NOTE=""
[ "$REKEYED" = 0 ] || NOTE="; key handover: own key slot added"
status "$STATE" "LUKS2 volume mounted at $MNT ($(df -B1 --output=size "$MNT" | tail -1 | tr -d ' ') bytes)$NOTE"
