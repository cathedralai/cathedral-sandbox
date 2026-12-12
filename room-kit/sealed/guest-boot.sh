#!/bin/bash
# Runs INSIDE the sealed guest at every boot (sealed-hotel.service).
# 1. Encrypt the scratch disk with a fresh random key that exists only in guest
#    memory (dm-crypt plain, AES-XTS). The host sees only ciphertext.
#    ROOM_DISK_INTEGRITY=all in the measured room.env: LUKS2 with hmac-sha256
#    integrity instead, so a block the host changes fails its read (AB#1176).
#    Persistent workspaces (ROOM_WORKSPACES_SOURCE in the measured room.env):
#    open the data volume with sealed-data.sh (LUKS2, a key only this build on
#    this machine can make). It outlives a restart of the same build.
# 2. The API key file for the install:
#    - config hotel: the hotel API key from QEMU fw_cfg (host-provided, not measured);
#    - miner hotel (ROOM_MINER=1 in the measured room.env): a guest-internal key
#      made here from the guest's /dev/urandom. It never leaves the guest. The
#      hotel key the broker uses arrives later, only through the attested
#      POST /room/hotel-key. A key the host puts in fw_cfg is never read.
#      With the data volume open, the internal key is kept on it: workspace
#      owners are a hash of the API key, so they stay the same after a restart.
# 3. Install the room kit with the room.env that is part of the measured initrd.
set -euo pipefail
log() { echo "[sealed-hotel] $*"; }

# Hotel name: from QEMU fw_cfg (host-provided, not measured, one fingerprint per
# build). It is echoed into the attested binding by the receipts service. A
# missing or malformed name stops the boot: no silent default hotel.
read_hotel_name() {
  local f=$1 name=""
  for _ in $(seq 30); do [ -r "$f" ] && break; sleep 1; done
  [ -r "$f" ] || { log "no hotel name in fw_cfg (opt/cathedral/hotel-name); refusing to start"; return 1; }
  name=$(cat "$f")
  [[ "$name" =~ ^[a-z0-9][a-z0-9-]{0,58}$ ]] || { log "hotel name in fw_cfg is not valid (want ^[a-z0-9][a-z0-9-]{0,58}$); refusing to start"; return 1; }
  printf '%s' "$name"
}
ROOM_HOTEL_NAME=$(read_hotel_name /sys/firmware/qemu_fw_cfg/by_name/opt/cathedral/hotel-name/raw)
export ROOM_HOTEL_NAME
hostname "room-$ROOM_HOTEL_NAME"
log "hotel $ROOM_HOTEL_NAME"

# Link: from fw_cfg too (AB#432), checked by sealed-link.sh before the network
# came up. The measured room.env takes the listen addresses from it. No checked
# link: the uplink is closed, so stop here.
LINK_ENV=/run/sealed-link/link.env
grep -qE '^SEALED_LINK_GUEST_IP=[0-9.]+$' "$LINK_ENV" 2>/dev/null \
  || { log "no checked link from sealed-link.sh ($LINK_ENV); refusing to start"; exit 1; }
SEALED_LINK_GUEST_IP=$(sed -n 's/^SEALED_LINK_GUEST_IP=//p' "$LINK_ENV")
export SEALED_LINK_GUEST_IP
if grep -qE '^SEALED_LINK_INGRESS_PUBLIC_PORT=[0-9]+$' "$LINK_ENV"; then
  SEALED_LINK_INGRESS_PUBLIC_PORT=$(sed -n 's/^SEALED_LINK_INGRESS_PUBLIC_PORT=//p' "$LINK_ENV")
  export SEALED_LINK_INGRESS_PUBLIC_PORT
fi
log "guest IP $SEALED_LINK_GUEST_IP"

# Handover mode (key handover successor, H mode): from QEMU fw_cfg like the hotel name, host-provided and not
# measured. Looked at ONLY when the measured room.env has ROOM_KEY_HANDOVER=1: with the flag off the file is never
# read. One value counts, HANDOVER_MODE_SUCCESSOR; anything else, or no file, is the normal boot.
HANDOVER_MODE_FILE=/sys/firmware/qemu_fw_cfg/by_name/opt/cathedral/handover-mode/raw
HANDOVER_MODE_SUCCESSOR=successor
H_MODE=0
if grep -qx 'ROOM_KEY_HANDOVER=1' /opt/room-kit/room.env && [ -r "$HANDOVER_MODE_FILE" ] \
   && [ "$(cat "$HANDOVER_MODE_FILE")" = "$HANDOVER_MODE_SUCCESSOR" ]; then
  H_MODE=1
  log "handover successor (H mode): no data volume, only the receipts front"
fi
# Key handover blob (successor rekey, sealed-data.sh handover_rekey): the fw_cfg file the host fills while a blob exists.
# The name is set here once; sealed-data.sh reads the file only with the measured ROOM_KEY_HANDOVER=1.
export SEALED_DATA_HANDOVER_BLOB_FILE=/sys/firmware/qemu_fw_cfg/by_name/opt/cathedral/handover-blob/raw

DEV=/dev/disk/by-id/virtio-sealed-scratch
for _ in $(seq 60); do [ -b "$DEV" ] && break; sleep 1; done
[ -b "$DEV" ] || { log "no scratch disk"; exit 1; }
# >>> scratch open (tests/test_sealed_disk_integrity.py runs this block)
if [ ! -e /dev/mapper/sealed-scratch ]; then
  if grep -qx 'ROOM_DISK_INTEGRITY=all' /opt/room-kit/room.env; then
    # Tamper check (AB#1176, docs/SEALED_DISK_INTEGRITY.md): LUKS2 with hmac-sha256
    # integrity and a fresh random key. The header stays in guest memory (--header on
    # /run), so the host never holds it. The integrity tags are written over the whole
    # disk at every boot (no --integrity-no-wipe: a never-written block would fail like a
    # tampered one). No journal: the scratch never outlives a boot, so a power cut has
    # nothing to keep. A block the host changes then fails its read with an I/O error.
    install -d -m 0700 /run/sealed-scratch
    install -m 0600 /dev/null /run/sealed-scratch/key
    head -c 32 /dev/urandom > /run/sealed-scratch/key
    started=$SECONDS
    DM_DISABLE_UDEV=1 cryptsetup luksFormat --type luks2 --batch-mode --header /run/sealed-scratch/header \
      --cipher aes-xts-plain64 --key-size 512 --sector-size 4096 --integrity hmac-sha256 --integrity-no-journal \
      --pbkdf pbkdf2 --pbkdf-force-iterations 1000 --hash sha256 \
      --key-file /run/sealed-scratch/key --keyfile-size 32 "$DEV"
    DM_DISABLE_UDEV=1 cryptsetup open --type luks2 --header /run/sealed-scratch/header --integrity-no-journal \
      --key-file /run/sealed-scratch/key --keyfile-size 32 "$DEV" sealed-scratch
    rm -f /run/sealed-scratch/key
    dmsetup table sealed-scratch | grep -qF 'capi:authenc(hmac(sha256),xts(aes))-plain64' \
      || { log "scratch mapping is not hmac-sha256 + aes-xts; refusing to start"; exit 1; }
    log "scratch integrity tags written in $((SECONDS - started)) s"
  else
    # No udev sync for device-mapper in this minimal guest: libdevmapper makes the node itself.
    DM_DISABLE_UDEV=1 cryptsetup open --type plain --cipher aes-xts-plain64 --key-size 512 --hash plain \
      --key-file /dev/urandom --keyfile-size 64 --sector-size 4096 "$DEV" sealed-scratch
  fi
fi
# <<< scratch open
log "scratch encrypted: $(blockdev --getsize64 /dev/mapper/sealed-scratch) bytes"
if [ "$H_MODE" = 1 ]; then
  # H mode: the data volume is not opened, formatted, created or tamper-checked, with or without a disk.
  # Same status file shape as sealed-data.sh; the new state word says why.
  python3 -c 'import json; print(json.dumps({"state": "handover_successor", "persistent": False, "key_id": None, "detail": "H mode: the data volume is not touched on this boot"}, sort_keys=True))' > /run/sealed-data.status
elif grep -q '^ROOM_WORKSPACES_SOURCE=/' /opt/room-kit/room.env; then
  # A data volume that fails must not keep the hotel down: workspaces then
  # stay on the scratch disk for this boot, and health says why.
  /usr/local/sbin/sealed-data.sh || log "sealed-data.sh failed (exit $?): workspaces stay on the scratch disk this boot"
  # >>> data volume tamper stop (tests/test_sealed_disk_integrity.py runs this block)
  # Tamper check on (AB#1176): a data volume whose header is not our layout means the
  # host changed it. Fail closed: raise the alert and do not start the hotel.
  if grep -qxE 'ROOM_DISK_INTEGRITY=(data|all)' /opt/room-kit/room.env \
     && python3 -c 'import json,sys; sys.exit(json.load(open(sys.argv[1])).get("state") != "tampered")' /run/sealed-data.status 2>/dev/null; then
    echo "[sealed-integrity] ALERT tampered: the data volume header is not our layout (the host changed it); the volume is closed and untouched; refusing to start the hotel"
    exit 1
  fi
  # <<< data volume tamper stop
fi

KEY=/sys/firmware/qemu_fw_cfg/by_name/opt/cathedral/room-api-key/raw
DATA=/srv/sealed-data  # sealed-data.sh mounts the data volume here
if grep -qx 'ROOM_MINER=1' /opt/room-kit/room.env; then
  [ -e "$KEY" ] && log "miner hotel: a hotel key in fw_cfg is ignored; the control plane installs the key over attested TLS"
  install -m 0600 /dev/null /run/room-api-key
  if mountpoint -q "$DATA" && [ -d "$DATA/hotel" ]; then
    [ -s "$DATA/hotel/internal-api-key" ] || {
      install -m 0600 /dev/null "$DATA/hotel/internal-api-key.tmp"
      head -c 32 /dev/urandom | base64 | tr '+/' '-_' | tr -d '=\n' > "$DATA/hotel/internal-api-key.tmp"
      sync "$DATA/hotel/internal-api-key.tmp"          # on disk before the rename, so a crash never leaves it empty
      mv "$DATA/hotel/internal-api-key.tmp" "$DATA/hotel/internal-api-key"
      sync "$DATA/hotel"                               # persist the rename
    }
    cat "$DATA/hotel/internal-api-key" > /run/room-api-key
  else
    head -c 32 /dev/urandom | base64 | tr '+/' '-_' | tr -d '=\n' > /run/room-api-key
  fi
else
  for _ in $(seq 30); do [ -r "$KEY" ] && break; sleep 1; done
  install -m 0600 /dev/null /run/room-api-key
  cat "$KEY" > /run/room-api-key
fi

log "installing the room kit"
if grep -qx 'ROOM_SNAPSHOT_OFFLOAD=1' /opt/room-kit/room.env; then
  # Derive K1 (spec 3.2: HKDF-SHA256(SNP derived root, salt=0*32, info="cathedral.snapshot-kek.v1"))
  # into /run (tmpfs, guest memory only; never logged, never on disk). install.sh sets group poolroom 0440.
  install -m 0400 /dev/null /run/sealed-snapshot-kek
  if /usr/local/sbin/sealed_data_key.py key | python3 -c '
import hashlib, hmac, sys
root = sys.stdin.buffer.read()
if len(root) != 32:
    sys.exit(1)
prk = hmac.new(bytes(32), root, hashlib.sha256).digest()
kek = hmac.new(prk, b"cathedral.snapshot-kek.v1\x01", hashlib.sha256).digest()
sys.stdout.buffer.write(kek)
' > /run/sealed-snapshot-kek; then
    chmod 0400 /run/sealed-snapshot-kek
  else
    rm -f /run/sealed-snapshot-kek
    log "snapshot K1 derivation failed: snapshot offload will answer snapshot_offload_nokey this boot"
  fi
fi
# H mode: the mark install.sh and the receipts unit take (never in room.env, which is measured).
[ "$H_MODE" != 1 ] || export ROOM_KEY_HANDOVER_SUCCESSOR=1
/opt/room-kit/install.sh /opt/room-kit/room.env
rm -f /run/room-api-key
log "ready"
