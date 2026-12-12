#!/bin/bash
# Start the sealed guest in the foreground (systemd unit room-sealed-<name>.service).
# Usage: launch-guest.sh sealed.env
set -euo pipefail
# shellcheck disable=SC1090
source "$(readlink -f "${1:?sealed.env}")"
# shellcheck disable=SC1091
source "$(dirname "$(readlink -f "$0")")/guest-constants.sh"
# The name is the broker hotel id and rides fw_cfg, never the measured image.
# Max 59 bytes so "room-" + name fits the 64 byte hostname limit.
[[ "${SEALED_NAME:-}" =~ ^[a-z0-9][a-z0-9-]{0,58}$ ]] || { echo "SEALED_NAME must match ^[a-z0-9][a-z0-9-]{0,58}$" >&2; exit 1; }
# Key handover (flag off: none of these is set and nothing below changes). SEALED_NAME stays
# the unit and QEMU name; SEALED_HOTEL_NAME is the hotel name the guest gets by fw_cfg (unset =
# SEALED_NAME). The short successor guest H runs under its own SEALED_NAME, with the hotel's
# name in SEALED_HOTEL_NAME, its own sealed.env (SEALED_TAP, SEALED_HOST_IP, SEALED_GUEST_IP,
# SEALED_GUEST_MAC), and its own SEALED_RUN_DIR and SEALED_SCRATCH_FILE.
HOTEL_NAME=${SEALED_HOTEL_NAME:-$SEALED_NAME}
[[ "$HOTEL_NAME" =~ ^[a-z0-9][a-z0-9-]{0,58}$ ]] || { echo "SEALED_HOTEL_NAME must match ^[a-z0-9][a-z0-9-]{0,58}$" >&2; exit 1; }
HANDOVER_MODE=${SEALED_HANDOVER_MODE:-}
[ -z "$HANDOVER_MODE" ] || [ "$HANDOVER_MODE" = successor ] \
  || { echo "SEALED_HANDOVER_MODE must be empty or successor" >&2; exit 1; }
if [ -n "${SEALED_HANDOVER_BLOB_FILE:-}" ]; then
  [ -z "$HANDOVER_MODE" ] || { echo "SEALED_HANDOVER_BLOB_FILE is for the real boot, not the successor guest" >&2; exit 1; }
  [ -f "$SEALED_HANDOVER_BLOB_FILE" ] || { echo "SEALED_HANDOVER_BLOB_FILE $SEALED_HANDOVER_BLOB_FILE is not a file" >&2; exit 1; }
fi
IMG=$(readlink -f "$SEALED_DIR/images/current")
RUN=${SEALED_RUN_DIR:-$SEALED_DIR/run}
SCRATCH=${SEALED_SCRATCH_FILE:-$SEALED_DIR/scratch.raw}
mkdir -p "$RUN"
# HOST_DATA (in the report, chosen by the host, not measured, fixed at launch).
# Shared machine: the manifest digest, so a report names the guest build it claims to be.
# Dedicated machine (SEALED_OWNER_PUBKEY_FILE set, 32 raw bytes of the owner's Ed25519
# public key): sha256("cathedral-dedicated-v1\0" || sha256(manifest.json) || owner key),
# so every report also names the one owner. The guest gets the key and the manifest
# digest in fw_cfg, recomputes this value and refuses to serve when its own report
# differs; it then refuses every create the owner did not sign.
# Bootstrap (AB#963, SEALED_BOOTSTRAP_SHA256 = 64 hex, needs the owner key): v2,
# sha256("cathedral-dedicated-v2\0" || manifest sha || owner key || bootstrap sha);
# the guest then starts no room but the owner-signed create with that digest
# (owner_sign.py --bootstrap-digest). A new digest is a new HOST_DATA, so a new data key.
OWNER_FW_CFG=()
if [ -n "${SEALED_BOOTSTRAP_SHA256:-}" ] && [ -z "${SEALED_OWNER_PUBKEY_FILE:-}" ]; then
  echo "SEALED_BOOTSTRAP_SHA256 needs SEALED_OWNER_PUBKEY_FILE" >&2; exit 1
fi
if [ -n "${SEALED_OWNER_PUBKEY_FILE:-}" ]; then
  HOST_DATA=$(python3 - "$IMG/manifest.json" "$SEALED_OWNER_PUBKEY_FILE" "$RUN/manifest.sha256" \
    "${SEALED_BOOTSTRAP_SHA256:-}" "$RUN/bootstrap.sha256" <<'EOF'
import base64, hashlib, os, re, sys
manifest, key_file, digest_out = sys.argv[1:4]
bootstrap_hex, bootstrap_out = (sys.argv[4:6] + ["", ""])[:2]
key = open(key_file, "rb").read()
if len(key) != 32:
    sys.exit(f"SEALED_OWNER_PUBKEY_FILE {key_file} has {len(key)} bytes; it must hold the 32 raw bytes of an Ed25519 public key")
digest = hashlib.sha256(open(manifest, "rb").read()).digest()
open(digest_out, "wb").write(digest)
if bootstrap_hex:
    if not re.fullmatch(r"[0-9a-f]{64}", bootstrap_hex):
        sys.exit("SEALED_BOOTSTRAP_SHA256 must be 64 lowercase hex digits")
    open(bootstrap_out, "wb").write(bytes.fromhex(bootstrap_hex))
    value = hashlib.sha256(b"cathedral-dedicated-v2\0" + digest + key + bytes.fromhex(bootstrap_hex)).digest()
else:
    if bootstrap_out and os.path.exists(bootstrap_out):
        os.remove(bootstrap_out)  # a v1 launch never hands the guest an old digest
    value = hashlib.sha256(b"cathedral-dedicated-v1\0" + digest + key).digest()
print(base64.b64encode(value).decode())
EOF
)
  OWNER_FW_CFG=(-fw_cfg "name=opt/cathedral/owner-pubkey,file=$SEALED_OWNER_PUBKEY_FILE"
                -fw_cfg "name=opt/cathedral/manifest-sha256,file=$RUN/manifest.sha256")
  if [ -n "${SEALED_BOOTSTRAP_SHA256:-}" ]; then
    OWNER_FW_CFG+=(-fw_cfg "name=opt/cathedral/bootstrap-sha256,file=$RUN/bootstrap.sha256")
  fi
else
  HOST_DATA=$(python3 -c 'import base64,hashlib,sys;print(base64.b64encode(hashlib.sha256(open(sys.argv[1],"rb").read()).digest()).decode())' "$IMG/manifest.json")
fi
# install-sealed.sh asks for the HOST_DATA this build would launch with, to decide
# whether a new build can open the data volume. Print it and stop before any disk
# or QEMU, so the two never disagree on the value.
if [ "${LAUNCH_PRINT_HOST_DATA:-0}" = 1 ]; then printf '%s\n' "$HOST_DATA"; exit 0; fi
[ -f "$SCRATCH" ] || truncate -s "${SEALED_SCRATCH_GIB}G" "$SCRATCH"
# Persistent data volume (SEALED_DATA_GIB > 0): the guest formats it once (LUKS2)
# and opens it at every boot with a key only it can make. The host keeps the
# file; it holds ciphertext only. The size is fixed when the file is made.
DATA_DRIVE=()
# The successor guest H never gets the data disk, whatever SEALED_DATA_GIB says.
if [ "${SEALED_DATA_GIB:-0}" != 0 ]; then
  if [ "$HANDOVER_MODE" != successor ]; then
  [ -f "$SEALED_DIR/data.raw" ] || truncate -s "${SEALED_DATA_GIB}G" "$SEALED_DIR/data.raw"
  DATA_DRIVE=(-drive "if=none,id=data,format=raw,file=$SEALED_DIR/data.raw,cache=none,aio=io_uring"
              -device "virtio-blk-pci,drive=data,serial=sealed-data,disable-legacy=on,iommu_platform=true")
  fi
fi
# One QEMU per data.raw, made mechanical: a non-blocking flock on data.raw.lock, taken before
# QEMU starts. The fd stays open through exec, so QEMU holds the lock for its whole life and
# the kernel frees it when QEMU ends, however it ends. No wait, no retry loop. Only a launch
# with a data disk takes it. A lock file that cannot be made stops the start (fail closed).
if [ "${#DATA_DRIVE[@]}" -gt 0 ]; then
  DATA_LOCK=$SEALED_DIR/data.raw.lock
  { exec {DATA_LOCK_FD}>>"$DATA_LOCK"; } 2>/dev/null \
    || { echo "sealed: cannot make the lock file $DATA_LOCK; not starting" >&2; exit 1; }
  flock -n "$DATA_LOCK_FD" \
    || { echo "sealed: $SEALED_DIR/data.raw is already in use by another guest (lock $DATA_LOCK held); not starting a second one" >&2; exit 1; }
fi
ln -sfn "$IMG" "$RUN/booted-image"
# Config hotel: the broker's hotel key goes in through fw_cfg. Miner hotel: the
# host holds no hotel key; the control plane installs it in the guest over the
# guest's attested TLS, and the guest would ignore a fw_cfg key anyway.
if [ "${SEALED_MINER:-0}" = 1 ]; then
  FW_CFG=()
else
  FW_CFG=(-fw_cfg "name=opt/cathedral/room-api-key,file=$SEALED_API_KEY_FILE")
fi
FW_CFG+=(-fw_cfg "name=opt/cathedral/hotel-name,string=$HOTEL_NAME")
# The link (AB#432): per hotel, so outside the measured image. guest-link.sh checks it
# in the guest with the same guest-constants.sh rules sourced above.
FW_CFG+=(-fw_cfg "name=opt/cathedral/link,string=$SEALED_HOST_IP $SEALED_GUEST_IP")
# The public port of guest ingress (AB#422) is per hotel too: it names the port in a
# Preview URL. Always passed; the guest reads it only when its measured room.env has a zone.
INGRESS_PUBLIC_PORT=${SEALED_INGRESS_PUBLIC_PORT:-443}
[[ "$INGRESS_PUBLIC_PORT" =~ ^[1-9][0-9]{0,4}$ ]] && [ "$INGRESS_PUBLIC_PORT" -le 65535 ] \
  || { echo "SEALED_INGRESS_PUBLIC_PORT must be a TCP port" >&2; exit 1; }
FW_CFG+=(-fw_cfg "name=opt/cathedral/ingress-public-port,string=$INGRESS_PUBLIC_PORT")
# Key handover entries: absent unless asked for, so the default command line is unchanged.
if [ "$HANDOVER_MODE" = successor ]; then
  FW_CFG+=(-fw_cfg "name=opt/cathedral/handover-mode,string=successor")
fi
if [ -n "${SEALED_HANDOVER_BLOB_FILE:-}" ]; then
  FW_CFG+=(-fw_cfg "name=opt/cathedral/handover-blob,file=$SEALED_HANDOVER_BLOB_FILE")
fi
exec /usr/bin/qemu-system-x86_64 -no-user-config -nodefaults -name "sealed-$SEALED_NAME" \
  -enable-kvm -cpu "$SEALED_CPU_MODEL" -smp "$SEALED_VCPUS" -m "${SEALED_MEM_GIB}G" \
  -machine q35,confidential-guest-support=sev0,memory-backend=ram1 \
  -object "memory-backend-memfd,id=ram1,size=${SEALED_MEM_GIB}G,share=true,prealloc=false" \
  -object "sev-snp-guest,id=sev0,policy=0x30000,cbitpos=51,reduced-phys-bits=1,kernel-hashes=on,host-data=$HOST_DATA" \
  -bios "$IMG/OVMF.amdsev.fd" -kernel "$IMG/vmlinuz" -initrd "$IMG/initrd.cpio.zst" -append "$(cat "$IMG/cmdline")" \
  -drive "if=none,id=scratch,format=raw,file=$SCRATCH,cache=none,aio=io_uring" \
  -device virtio-blk-pci,drive=scratch,serial=sealed-scratch,disable-legacy=on,iommu_platform=true \
  ${DATA_DRIVE[@]+"${DATA_DRIVE[@]}"} \
  -netdev "tap,id=net0,ifname=$SEALED_TAP,script=no,downscript=no,vhost=on" \
  -device "virtio-net-pci,netdev=net0,mac=$SEALED_GUEST_MAC,disable-legacy=on,iommu_platform=true,romfile=" \
  ${FW_CFG[@]+"${FW_CFG[@]}"} ${OWNER_FW_CFG[@]+"${OWNER_FW_CFG[@]}"} \
  -display none -vga none -monitor none -serial "file:$RUN/serial.log"
